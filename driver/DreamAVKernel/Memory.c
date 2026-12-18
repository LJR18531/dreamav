/*
 * Kernel-mode memory scanner for DreamAV.
 *
 * This file deliberately keeps the risky operations in the driver:
 *   - open the target process with kernel handles;
 *   - enumerate committed private executable regions with ZwQueryVirtualMemory;
 *   - attach to the target address space and read the first 64 KiB of a region;
 *   - terminate a process only through an explicit IOCTL.
 *
 * It is not an anti-malware PPL component and cannot open PPL/protected
 * processes. It is also not a pre-execution hook: it finds evidence after a
 * private executable mapping exists, then user mode applies the configured
 * record / prompt / terminate policy.
 */
#include "Driver.h"
/* ExAllocatePoolWithTag 仍在用：ExAllocatePool2 只在 Windows 10 2004+ 导出，
 * 会让驱动在更早的 Win10（1507~1909）上因缺导入而无法加载。 */
#pragma warning(disable: 4996)


/* The scanner reads target user memory by attaching to the target address
 * space at PASSIVE_LEVEL and probing the range. This avoids depending on the
 * undocumented MmCopyVirtualMemory export and lets SEH handle a racing unmap.
 */

#define DREAMAV_MEMORY_SCANNER_VERSION 1u
#define DREAMAV_PROCESS_TERMINATE 0x0001u
#define DREAMAV_PROCESS_VM_READ 0x0010u
#define DREAMAV_PROCESS_QUERY_INFORMATION 0x0400u
#define DREAMAV_MEMORY_SHELLCODE_PREFIX_0 0xFCu
#define DREAMAV_MEMORY_SHELLCODE_PREFIX_1 0xE8u
#define DREAMAV_MEMORY_SLED_MIN 512u
#define DREAMAV_MEMORY_DIVERSITY_MIN 240u
#define DREAMAV_MEMORY_DIVERSITY_BYTES 16384u
#define DREAMAV_MEMORY_MARKER_BYTES 8192u

typedef struct _DREAMAV_ASCII_MARKER {
    const char *Text;
    ULONG Length;
} DREAMAV_ASCII_MARKER, *PDREAMAV_ASCII_MARKER;

#define DREAMAV_MARKER(text) { text, (ULONG)(sizeof(text) - 1) }

static const DREAMAV_ASCII_MARKER g_MemoryMarkers[] = {
    DREAMAV_MARKER("virtualalloc"),
    DREAMAV_MARKER("virtualprotect"),
    DREAMAV_MARKER("createthread"),
    DREAMAV_MARKER("loadlibrarya"),
    DREAMAV_MARKER("getprocaddress"),
    DREAMAV_MARKER("urldownloadtofile"),
    DREAMAV_MARKER("winexec"),
    DREAMAV_MARKER("cmd.exe"),
    DREAMAV_MARKER("powershell"),
};

static LONG g_MemoryScannedProcesses = 0;
static LONG g_MemoryTotalFindings = 0;
static LONG g_MemoryDeniedProcesses = 0;
static LONG g_MemoryLastScanStatus = 0;
static LONG g_MemoryLastScanProcessId = 0;
static LONG g_MemoryLastScanRegions = 0;
static LONG g_MemoryLastScanFindings = 0;
static LONG g_MemoryLastScanElapsedMs = 0;

static BOOLEAN DreamAVIsExecutableProtect(_In_ ULONG Protect)
{
    ULONG base = Protect & 0xFFu;
    return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

static BOOLEAN DreamAVLooksLikePe(_In_reads_bytes_(Length) const UCHAR *Data,
                                  _In_ ULONG Length)
{
    ULONG e_lfanew = 0;

    if (Data == NULL || Length < 0x40u) {
        return FALSE;
    }
    RtlCopyMemory(&e_lfanew, Data + 0x3Cu, sizeof(e_lfanew));
    if (e_lfanew < 0x40u || e_lfanew > Length - 4u) {
        return FALSE;
    }
    return Data[e_lfanew] == 'P' && Data[e_lfanew + 1] == 'E' &&
           Data[e_lfanew + 2] == 0 && Data[e_lfanew + 3] == 0;
}

static BOOLEAN DreamAVAsciiEqualsIgnoreCase(_In_ UCHAR Left, _In_ UCHAR Right)
{
    if (Left >= 'A' && Left <= 'Z') {
        Left = (UCHAR)(Left + ('a' - 'A'));
    }
    if (Right >= 'A' && Right <= 'Z') {
        Right = (UCHAR)(Right + ('a' - 'A'));
    }
    return Left == Right;
}

static BOOLEAN DreamAVContainsMarker(_In_reads_bytes_(Length) const UCHAR *Data,
                                     _In_ ULONG Length,
                                     _In_ const DREAMAV_ASCII_MARKER *Marker)
{
    ULONG offset;

    if (Data == NULL || Marker == NULL || Length < Marker->Length) {
        return FALSE;
    }
    for (offset = 0; offset + Marker->Length <= Length; offset++) {
        ULONG index;
        for (index = 0; index < Marker->Length; index++) {
            if (!DreamAVAsciiEqualsIgnoreCase(Data[offset + index],
                                              (UCHAR)Marker->Text[index])) {
                break;
            }
        }
        if (index == Marker->Length) {
            return TRUE;
        }
    }
    return FALSE;
}

static ULONG DreamAVCountMarkers(_In_reads_bytes_(Length) const UCHAR *Data,
                                 _In_ ULONG Length)
{
    ULONG count = 0;
    ULONG index;

    for (index = 0; index < RTL_NUMBER_OF(g_MemoryMarkers); index++) {
        if (DreamAVContainsMarker(Data, Length, &g_MemoryMarkers[index])) {
            count++;
        }
    }
    return count;
}

static ULONG DreamAVLongestSled(_In_reads_bytes_(Length) const UCHAR *Data,
                                _In_ ULONG Length)
{
    ULONG best = 0;
    ULONG current = 0;
    ULONG index;

    for (index = 0; index < Length; index++) {
        if (Data[index] == 0x90u || Data[index] == 0xCCu) {
            current++;
            if (current > best) {
                best = current;
            }
        } else {
            current = 0;
        }
    }
    return best;
}

static ULONG DreamAVDistinctBytes(_In_reads_bytes_(Length) const UCHAR *Data,
                                  _In_ ULONG Length)
{
    UCHAR seen[256];
    ULONG count = 0;
    ULONG index;

    RtlZeroMemory(seen, sizeof(seen));
    for (index = 0; index < Length; index++) {
        UCHAR value = Data[index];
        if (seen[value] == 0) {
            seen[value] = 1;
            count++;
        }
    }
    return count;
}

static NTSTATUS DreamAVReadProcessMemory(_In_ PEPROCESS Process,
                                         _In_ PVOID Address,
                                         _Out_writes_bytes_(Size) PVOID Buffer,
                                         _In_ SIZE_T Size,
                                         _Out_ PSIZE_T Read)
{
    NTSTATUS status = STATUS_SUCCESS;
    KAPC_STATE apcState;

    *Read = 0;
    if (Process == NULL || Address == NULL || Buffer == NULL || Size == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (PsGetProcessExitStatus(Process) != STATUS_PENDING) {
        return STATUS_PROCESS_IS_TERMINATING;
    }

    KeStackAttachProcess(Process, &apcState);
    __try {
        ProbeForRead(Address, Size, 1);
        RtlCopyMemory(Buffer, Address, Size);
        *Read = Size;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        *Read = 0;
    }
    KeUnstackDetachProcess(&apcState);
    return status;
}

static ULONG DreamAVComputeConfidence(_In_ ULONG Signature, _In_ BOOLEAN HasPe)
{
    if ((Signature & DREAMAV_MEMORY_SIG_MZ) != 0) {
        return HasPe ? 95u : 90u;
    }
    if ((Signature & DREAMAV_MEMORY_SIG_SHELLCODE) != 0) {
        return 40u;
    }
    if ((Signature & DREAMAV_MEMORY_SIG_SLED) != 0) {
        return 25u;
    }
    if ((Signature & DREAMAV_MEMORY_SIG_HIGH_DIVERSITY) != 0) {
        return 20u;
    }
    return 0;
}

static ULONG DreamAVClassifyRegion(_In_reads_bytes_(Length) const UCHAR *Data,
                                   _In_ ULONG Length,
                                   _In_ ULONG Protect,
                                   _In_ ULONG Flags,
                                   _Out_ BOOLEAN *HasPe)
{
    ULONG signature = 0;
    BOOLEAN hasPe = FALSE;

    *HasPe = FALSE;
    if (Data == NULL || Length < 2) {
        return 0;
    }

    if (Data[0] == 'M' && Data[1] == 'Z') {
        signature |= DREAMAV_MEMORY_SIG_MZ;
        hasPe = DreamAVLooksLikePe(Data, Length);
        if (hasPe) {
            signature |= DREAMAV_MEMORY_SIG_PE;
        }
        *HasPe = hasPe;
        return signature;
    }

    /* Deep mode adds low-confidence clues. They are never auto-terminated by
     * the Guard policy because only MZ/PE is treated as high confidence. */
    if ((Flags & DREAMAV_MEMORY_SCAN_DEEP) == 0) {
        return 0;
    }

    {
        ULONG markerBytes = min(Length, DREAMAV_MEMORY_MARKER_BYTES);
        ULONG markerHits = DreamAVCountMarkers(Data, markerBytes);
        BOOLEAN stagerPrefix = Length >= 2 &&
            Data[0] == DREAMAV_MEMORY_SHELLCODE_PREFIX_0 &&
            Data[1] == DREAMAV_MEMORY_SHELLCODE_PREFIX_1;
        if (markerHits >= 2 || (stagerPrefix && markerHits >= 1)) {
            signature |= DREAMAV_MEMORY_SIG_SHELLCODE;
        }
    }

    if (DreamAVLongestSled(Data, Length) >= DREAMAV_MEMORY_SLED_MIN) {
        signature |= DREAMAV_MEMORY_SIG_SLED;
    }

    if ((Protect & 0xFFu) == PAGE_EXECUTE_READWRITE &&
        Length >= DREAMAV_MEMORY_DIVERSITY_BYTES &&
        DreamAVDistinctBytes(Data, DREAMAV_MEMORY_DIVERSITY_BYTES) >=
            DREAMAV_MEMORY_DIVERSITY_MIN) {
        signature |= DREAMAV_MEMORY_SIG_HIGH_DIVERSITY;
    }

    return signature;
}

static VOID DreamAVRecordFinding(_Inout_ PDREAMAV_MEMORY_SCAN_OUTPUT Output,
                                 _In_ ULONG MaxFindings,
                                 _In_ ULONG64 BaseAddress,
                                 _In_ ULONG64 RegionSize,
                                 _In_ ULONG Protect,
                                 _In_ ULONG Type,
                                 _In_ ULONG Signature,
                                 _In_ BOOLEAN HasPe)
{
    ULONG index = Output->Count;

    Output->SuspiciousRegions++;
    if (index >= MaxFindings || index >= DREAMAV_MAX_MEMORY_FINDINGS) {
        Output->Flags |= DREAMAV_MEMORY_FLAG_TRUNCATED;
        return;
    }
    Output->Findings[index].BaseAddress = BaseAddress;
    Output->Findings[index].RegionSize = RegionSize;
    Output->Findings[index].Protect = Protect;
    Output->Findings[index].Type = Type;
    Output->Findings[index].Signature = Signature;
    Output->Findings[index].Confidence = DreamAVComputeConfidence(Signature, HasPe);
    Output->Findings[index].Flags = 0;
    Output->Findings[index].Reserved = 0;
    Output->Count = index + 1;
}

VOID DreamAVGetMemoryStatus(_Out_ PDREAMAV_MEMORY_STATUS Status)
{
    if (Status == NULL) {
        return;
    }
    RtlZeroMemory(Status, sizeof(*Status));
    Status->Available = 1;
    Status->ScannerVersion = DREAMAV_MEMORY_SCANNER_VERSION;
    Status->MaxRegions = DREAMAV_MEMORY_MAX_REGIONS;
    Status->MaxReadBytes = DREAMAV_MEMORY_MAX_READ;
    Status->ScannedProcesses = (ULONG)InterlockedCompareExchange(
        &g_MemoryScannedProcesses, 0, 0);
    Status->TotalFindings = (ULONG)InterlockedCompareExchange(
        &g_MemoryTotalFindings, 0, 0);
    Status->DeniedProcesses = (ULONG)InterlockedCompareExchange(
        &g_MemoryDeniedProcesses, 0, 0);
    Status->LastScanStatus = (ULONG)InterlockedCompareExchange(
        &g_MemoryLastScanStatus, 0, 0);
    Status->LastScanProcessId = (ULONG)InterlockedCompareExchange(
        &g_MemoryLastScanProcessId, 0, 0);
    Status->LastScanRegions = (ULONG)InterlockedCompareExchange(
        &g_MemoryLastScanRegions, 0, 0);
    Status->LastScanFindings = (ULONG)InterlockedCompareExchange(
        &g_MemoryLastScanFindings, 0, 0);
    Status->LastScanElapsedMs = (ULONG)InterlockedCompareExchange(
        &g_MemoryLastScanElapsedMs, 0, 0);
}

NTSTATUS DreamAVMemoryScan(_In_ const DREAMAV_MEMORY_SCAN_INPUT *Input,
                           _Out_ PDREAMAV_MEMORY_SCAN_OUTPUT Output)
{
    NTSTATUS status = STATUS_SUCCESS;
    NTSTATUS openStatus = STATUS_SUCCESS;
    NTSTATUS scanStatus = STATUS_SUCCESS;
    HANDLE processHandle = NULL;
    PEPROCESS process = NULL;
    CLIENT_ID clientId;
    OBJECT_ATTRIBUTES objectAttributes;
    PUCHAR buffer = NULL;
    ULONG maxRegions;
    ULONG maxFindings;
    ULONG regionCount = 0;
    SIZE_T totalRead = 0;
    LARGE_INTEGER started;
    LARGE_INTEGER finished;
    ULONG elapsedMs = 0;

    if (Input == NULL || Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));
    Output->ProcessId = Input->ProcessId;
    if (Input->ProcessId == 0 || Input->ProcessId == 4) {
        Output->NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }

    maxRegions = Input->MaxRegions;
    if (maxRegions == 0 || maxRegions > DREAMAV_MEMORY_MAX_REGIONS) {
        maxRegions = DREAMAV_MEMORY_MAX_REGIONS;
    }
    maxFindings = Input->MaxFindings;
    if (maxFindings == 0 || maxFindings > DREAMAV_MAX_MEMORY_FINDINGS) {
        maxFindings = DREAMAV_MAX_MEMORY_FINDINGS;
    }

    KeQuerySystemTime(&started);
    InitializeObjectAttributes(&objectAttributes, NULL, OBJ_KERNEL_HANDLE,
                               NULL, NULL);
    clientId.UniqueProcess = (HANDLE)(ULONG_PTR)Input->ProcessId;
    clientId.UniqueThread = NULL;
    openStatus = ZwOpenProcess(&processHandle,
                               DREAMAV_PROCESS_QUERY_INFORMATION |
                                   DREAMAV_PROCESS_VM_READ,
                               &objectAttributes, &clientId);
    if (!NT_SUCCESS(openStatus)) {
        Output->Flags |= DREAMAV_MEMORY_FLAG_DENIED;
        Output->NtStatus = (ULONG)openStatus;
        scanStatus = openStatus;
        InterlockedIncrement(&g_MemoryDeniedProcesses);
        goto Finish;
    }
    openStatus = PsLookupProcessByProcessId(
        (HANDLE)(ULONG_PTR)Input->ProcessId, &process);
    if (!NT_SUCCESS(openStatus)) {
        Output->Flags |= DREAMAV_MEMORY_FLAG_DENIED;
        Output->NtStatus = (ULONG)openStatus;
        scanStatus = openStatus;
        InterlockedIncrement(&g_MemoryDeniedProcesses);
        goto Finish;
    }

    Output->CreateTime = (ULONG64)PsGetProcessCreateTimeQuadPart(process);
    buffer = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx,
                                           DREAMAV_MEMORY_MAX_READ, DREAMAV_TAG);
    if (buffer == NULL) {
        Output->NtStatus = (ULONG)STATUS_INSUFFICIENT_RESOURCES;
        scanStatus = STATUS_INSUFFICIENT_RESOURCES;
        goto Finish;
    }

    {
        ULONG_PTR address = 0;
        while (regionCount < maxRegions) {
            MEMORY_BASIC_INFORMATION info;
            SIZE_T returnLength = 0;
            ULONG_PTR baseAddress;
            SIZE_T regionSize;
            SIZE_T readSize;
            SIZE_T read = 0;
            ULONG signature;
            BOOLEAN hasPe = FALSE;

            RtlZeroMemory(&info, sizeof(info));
            status = ZwQueryVirtualMemory(processHandle, (PVOID)address,
                                          MemoryBasicInformation, &info,
                                          sizeof(info), &returnLength);
            if (status == STATUS_INVALID_PARAMETER) {
                break;
            }
            if (!NT_SUCCESS(status)) {
                Output->Flags |= DREAMAV_MEMORY_FLAG_PARTIAL;
                Output->NtStatus = (ULONG)status;
                scanStatus = status;
                break;
            }

            baseAddress = (ULONG_PTR)info.BaseAddress;
            regionSize = info.RegionSize;
            if (regionSize == 0) {
                break;
            }
            regionCount++;
            Output->ScannedRegions = regionCount;
            Output->LastBaseAddress = (ULONG64)baseAddress;
            Output->LastRegionSize = (ULONG64)regionSize;
            if (info.State == MEM_COMMIT) {
                Output->CommitRegions++;
            }
            if (info.Type == MEM_PRIVATE) {
                Output->PrivateRegions++;
            }
            if (DreamAVIsExecutableProtect(info.Protect)) {
                Output->ExecutableRegions++;
            }

            if (info.State == MEM_COMMIT &&
                (info.Type == MEM_PRIVATE ||
                 ((Input->Flags & DREAMAV_MEMORY_SCAN_INCLUDE_MAPPED) != 0 &&
                  info.Type == MEM_MAPPED &&
                  (info.Protect & 0xFFu) == PAGE_EXECUTE_READWRITE)) &&
                DreamAVIsExecutableProtect(info.Protect) &&
                (info.Protect & PAGE_GUARD) == 0) {
                readSize = min(regionSize, (SIZE_T)DREAMAV_MEMORY_MAX_READ);
                Output->PrivateExecutableRegions++;
                if (readSize >= 2 &&
                    totalRead + readSize <= DREAMAV_MEMORY_MAX_TOTAL_READ) {
                    status = DreamAVReadProcessMemory(process,
                                                      (PVOID)baseAddress,
                                                      buffer, readSize, &read);
                    if (NT_SUCCESS(status) && read >= 2) {
                        signature = DreamAVClassifyRegion(
                            buffer, (ULONG)read, info.Protect,
                            Input->Flags, &hasPe);
                        if (signature != 0) {
                            DreamAVRecordFinding(Output, maxFindings,
                                                 (ULONG64)baseAddress,
                                                 (ULONG64)regionSize,
                                                 info.Protect, info.Type,
                                                 signature, hasPe);
                        }
                        totalRead += read;
                    } else {
                        Output->ReadFailures++;
                        Output->Flags |= DREAMAV_MEMORY_FLAG_PARTIAL;
                        if (!NT_SUCCESS(status)) {
                            Output->NtStatus = (ULONG)status;
                        }
                    }
                } else if (readSize >= 2) {
                    Output->Flags |= DREAMAV_MEMORY_FLAG_TRUNCATED;
                    break;
                }
            }

            if (baseAddress + regionSize <= address) {
                break;
            }
            address = baseAddress + regionSize;
        }
        if (regionCount >= maxRegions) {
            Output->Flags |= DREAMAV_MEMORY_FLAG_PARTIAL;
        }
    }

Finish:
    KeQuerySystemTime(&finished);
    if (finished.QuadPart >= started.QuadPart) {
        elapsedMs = (ULONG)((finished.QuadPart - started.QuadPart) / 10000);
    }
    if (buffer != NULL) {
        ExFreePoolWithTag(buffer, DREAMAV_TAG);
    }
    if (process != NULL) {
        ObDereferenceObject(process);
    }
    if (processHandle != NULL) {
        ZwClose(processHandle);
    }
    if (NT_SUCCESS(openStatus)) {
        InterlockedIncrement(&g_MemoryScannedProcesses);
    }
    if (Output->SuspiciousRegions != 0) {
        InterlockedExchangeAdd(&g_MemoryTotalFindings,
                               (LONG)Output->SuspiciousRegions);
    }
    InterlockedExchange(&g_MemoryLastScanStatus, (LONG)scanStatus);
    InterlockedExchange(&g_MemoryLastScanProcessId, (LONG)Input->ProcessId);
    InterlockedExchange(&g_MemoryLastScanRegions, (LONG)Output->ScannedRegions);
    InterlockedExchange(&g_MemoryLastScanFindings,
                        (LONG)Output->SuspiciousRegions);
    InterlockedExchange(&g_MemoryLastScanElapsedMs, (LONG)elapsedMs);
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVMemoryTerminate(_In_ const DREAMAV_MEMORY_TERMINATE_INPUT *Input,
                                _Out_ PDREAMAV_MEMORY_TERMINATE_OUTPUT Output)
{
    NTSTATUS status;
    PEPROCESS process = NULL;
    HANDLE processHandle = NULL;
    CLIENT_ID clientId;
    OBJECT_ATTRIBUTES objectAttributes;

    if (Input == NULL || Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));
    Output->ProcessId = Input->ProcessId;
    if (Input->ProcessId == 0 || Input->ProcessId == 4 ||
        Input->ProcessId == (ULONG)(ULONG_PTR)PsGetCurrentProcessId()) {
        Output->NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }

    status = PsLookupProcessByProcessId(
        (HANDLE)(ULONG_PTR)Input->ProcessId, &process);
    if (!NT_SUCCESS(status)) {
        Output->NtStatus = (ULONG)status;
        return STATUS_SUCCESS;
    }
    if (Input->CreateTime != 0 &&
        (ULONG64)PsGetProcessCreateTimeQuadPart(process) != Input->CreateTime) {
        ObDereferenceObject(process);
        Output->NtStatus = (ULONG)STATUS_NOT_FOUND;
        return STATUS_SUCCESS;
    }

    InitializeObjectAttributes(&objectAttributes, NULL, OBJ_KERNEL_HANDLE,
                               NULL, NULL);
    clientId.UniqueProcess = (HANDLE)(ULONG_PTR)Input->ProcessId;
    clientId.UniqueThread = NULL;
    status = ZwOpenProcess(&processHandle, DREAMAV_PROCESS_TERMINATE,
                           &objectAttributes, &clientId);
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(process);
        Output->NtStatus = (ULONG)status;
        return STATUS_SUCCESS;
    }

    status = ZwTerminateProcess(processHandle, DREAMAV_EXIT_MEMORY_BLOCKED);
    Output->NtStatus = (ULONG)status;
    Output->Terminated = NT_SUCCESS(status) ? 1u : 0u;
    ZwClose(processHandle);
    ObDereferenceObject(process);
    return STATUS_SUCCESS;
}
