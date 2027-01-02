/*
 * Kernel-mode memory scanner for DreamAV.
 *
 * This file deliberately keeps the risky operations in the driver:
 *   - open the target process with kernel handles;
 *   - enumerate committed private executable regions with ZwQueryVirtualMemory;
 *   - attach once per region and read the first 64 KiB, or up to four
 *     distributed 64 KiB chunks for large regions in deep mode (scanner v3);
 *   - validate PE headers at the region/chunk start and at embedded offsets,
 *     and scan full chunks for low-confidence injection clues;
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

#define DREAMAV_MEMORY_SCANNER_VERSION 3u
#define DREAMAV_MEMORY_DEEP_CHUNKS 4u
#define DREAMAV_MEMORY_PEB_PATTERN_BYTES 8192u
#define DREAMAV_MEMORY_EMBEDDED_PE_CANDIDATES 256u
#define DREAMAV_PROCESS_TERMINATE 0x0001u
#define DREAMAV_PROCESS_VM_READ 0x0010u
#define DREAMAV_PROCESS_QUERY_INFORMATION 0x0400u
#define DREAMAV_MEMORY_SHELLCODE_PREFIX_0 0xFCu
#define DREAMAV_MEMORY_SHELLCODE_PREFIX_1 0xE8u
#define DREAMAV_MEMORY_SLED_MIN 512u
#define DREAMAV_MEMORY_DIVERSITY_MIN 240u
#define DREAMAV_MEMORY_DIVERSITY_BYTES 16384u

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
    DREAMAV_MARKER("writeprocessmemory"),
    DREAMAV_MARKER("createremotethread"),
    DREAMAV_MARKER("queueuserapc"),
    DREAMAV_MARKER("setthreadcontext"),
    DREAMAV_MARKER("resumethread"),
    DREAMAV_MARKER("rtlcreateuserthread"),
    DREAMAV_MARKER("mapviewofsection"),
    DREAMAV_MARKER("ntwritevirtualmemory"),
    DREAMAV_MARKER("ntprotectvirtualmemory"),
    DREAMAV_MARKER("allocatevirtualmemory"),
    DREAMAV_MARKER("queueapcthread"),
    DREAMAV_MARKER("ldrloaddll"),
    DREAMAV_MARKER("ldrgetprocedureaddress"),
    DREAMAV_MARKER("setwindowshookex"),
    DREAMAV_MARKER("createsection"),
};
/* Note: virtualalloc/virtualprotect/createthread are intentionally listed only
 * once each because they already match their Ex/Nt variants as substrings.
 * Keeping one entry per distinct family avoids one API string counting twice
 * and pushing markerHits over the >=2 threshold by itself. */

static LONG g_MemoryScannedProcesses = 0;
static LONG g_MemoryTotalFindings = 0;
static LONG g_MemoryDeniedProcesses = 0;
static LONG g_MemoryLastScanStatus = 0;
static LONG g_MemoryLastScanProcessId = 0;
static LONG g_MemoryLastScanRegions = 0;
static LONG g_MemoryLastScanFindings = 0;
static LONG g_MemoryLastScanElapsedMs = 0;
static volatile LONG g_MemoryGuardMode = DREAMAV_MEMORY_GUARD_DISABLED;
static volatile LONG g_MemoryGuardObserved = 0;
static volatile LONG g_MemoryGuardReduced = 0;
static volatile LONG g_MemoryGuardEnablePid = 0;

static USHORT DreamAVReadU16(_In_reads_bytes_(2) const UCHAR *Data)
{
    return (USHORT)((USHORT)Data[0] | ((USHORT)Data[1] << 8));
}

static ULONG DreamAVReadU32(_In_reads_bytes_(4) const UCHAR *Data)
{
    return (ULONG)Data[0] | ((ULONG)Data[1] << 8) |
           ((ULONG)Data[2] << 16) | ((ULONG)Data[3] << 24);
}

static BOOLEAN DreamAVIsExecutableProtect(_In_ ULONG Protect)
{
    ULONG base = Protect & 0xFFu;
    return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

static BOOLEAN DreamAVLooksLikePe(_In_reads_bytes_(Length) const UCHAR *Data,
                                  _In_ ULONG Length)
{
    ULONG e_lfanew;
    ULONG optionalOffset;
    ULONG sectionTableOffset;
    ULONG index;
    USHORT machine;
    USHORT sectionCount;
    USHORT optionalSize;
    USHORT magic;
    ULONG sizeOfImage;
    ULONG numberOfRvaAndSizes;
    UCHAR signature[4];
    const UCHAR *pe;

    if (Data == NULL || Length < 0x40u) {
        return FALSE;
    }
    if (Data[0] != 'M' || Data[1] != 'Z') {
        return FALSE;
    }
    e_lfanew = DreamAVReadU32(Data + 0x3Cu);
    if (e_lfanew < 0x40u || e_lfanew > Length || (Length - e_lfanew) < 24u) {
        return FALSE;
    }
    pe = Data + e_lfanew;
    signature[0] = pe[0];
    signature[1] = pe[1];
    signature[2] = pe[2];
    signature[3] = pe[3];
    if (signature[0] != 'P' || signature[1] != 'E' ||
        signature[2] != 0 || signature[3] != 0) {
        return FALSE;
    }
    machine = DreamAVReadU16(Data + e_lfanew + 4u);
    if (machine != 0x014Cu && machine != 0x8664u &&
        machine != 0xAA64u && machine != 0x01C0u && machine != 0x01C4u) {
        return FALSE;
    }
    sectionCount = DreamAVReadU16(Data + e_lfanew + 6u);
    if (sectionCount == 0 || sectionCount > 96u) {
        return FALSE;
    }
    optionalSize = DreamAVReadU16(Data + e_lfanew + 20u);
    if (optionalSize < 0x60u) {
        return FALSE;
    }
    optionalOffset = e_lfanew + 24u;
    if (optionalOffset > Length || optionalSize > Length - optionalOffset) {
        return FALSE;
    }
    magic = DreamAVReadU16(Data + optionalOffset);
    if (magic == 0x010Bu) {
        if (optionalSize < 96u) {
            return FALSE;
        }
    } else if (magic == 0x020Bu) {
        if (optionalSize < 112u) {
            return FALSE;
        }
    } else {
        return FALSE;
    }
    sizeOfImage = DreamAVReadU32(Data + optionalOffset + 56u);
    if (sizeOfImage < 0x1000u || sizeOfImage > 0x40000000u) {
        return FALSE;
    }
    numberOfRvaAndSizes = DreamAVReadU32(
        Data + optionalOffset + (magic == 0x020Bu ? 108u : 92u));
    if (numberOfRvaAndSizes > 16u) {
        return FALSE;
    }
    sectionTableOffset = optionalOffset + optionalSize;
    if (sectionTableOffset > Length ||
        (ULONG)sectionCount * 40u > Length - sectionTableOffset) {
        return FALSE;
    }
    /* A valid PE header has a bounded section table with plausible RVAs.
     * Packed images still satisfy these checks; random MZ/PE lookalikes do not. */
    for (index = 0; index < sectionCount; index++) {
        const UCHAR *section = Data + sectionTableOffset + index * 40u;
        ULONG virtualSize = DreamAVReadU32(section + 8u);
        ULONG virtualAddress = DreamAVReadU32(section + 12u);
        if (virtualAddress > sizeOfImage || virtualSize > 0x40000000u) {
            return FALSE;
        }
    }
    return TRUE;
}

/* Look for a structurally valid PE image embedded inside a scanned chunk
 * rather than at the chunk start. Manual mappings and loaders often place the
 * image at a page/offset inside a larger allocation. Only 256 "MZ" candidates
 * per 64 KiB chunk are validated so crafted marker floods stay bounded. */
static BOOLEAN DreamAVFindEmbeddedPe(_In_reads_bytes_(Length) const UCHAR *Data,
                                     _In_ ULONG Length,
                                     _Out_ ULONG *Offset)
{
    ULONG index;
    ULONG candidates = 0;

    if (Offset != NULL) {
        *Offset = 0;
    }
    if (Data == NULL || Length < 0x40u + 1u) {
        return FALSE;
    }
    for (index = 1; index + 0x40u <= Length; index++) {
        if (Data[index] != 'M' || Data[index + 1] != 'Z') {
            continue;
        }
        candidates++;
        if (candidates > DREAMAV_MEMORY_EMBEDDED_PE_CANDIDATES) {
            return FALSE;
        }
        if (DreamAVLooksLikePe(Data + index, Length - index)) {
            if (Offset != NULL) {
                *Offset = index;
            }
            return TRUE;
        }
    }
    return FALSE;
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

static BOOLEAN DreamAVMarkerAt(_In_reads_bytes_(Length) const UCHAR *Data,
                               _In_ ULONG Length,
                               _In_ const DREAMAV_ASCII_MARKER *Marker)
{
    ULONG index;

    if (Data == NULL || Marker == NULL || Length < Marker->Length ||
        Marker->Length == 0) {
        return FALSE;
    }
    for (index = 0; index < Marker->Length; index++) {
        if (!DreamAVAsciiEqualsIgnoreCase(Data[index],
                                          (UCHAR)Marker->Text[index])) {
            return FALSE;
        }
    }
    return TRUE;
}

static ULONG DreamAVCountMarkers(_In_reads_bytes_(Length) const UCHAR *Data,
                                 _In_ ULONG Length)
{
    UCHAR head[256];
    UCHAR next[RTL_NUMBER_OF(g_MemoryMarkers)];
    UCHAR matched[RTL_NUMBER_OF(g_MemoryMarkers)];
    ULONG count = 0;
    ULONG index;
    ULONG markerIndex;

    if (Data == NULL || Length == 0) {
        return 0;
    }
    /* Single-pass, first-byte-indexed scan of the whole chunk. Only markers
     * sharing the current first character are compared, so scanning 64 KiB
     * stays cheap while finding strings deeper than the old 8 KiB window.
     * Each marker family is counted at most once even if the string repeats. */
    RtlFillMemory(head, sizeof(head), 0xFFu);
    RtlZeroMemory(matched, sizeof(matched));
    for (markerIndex = 0; markerIndex < RTL_NUMBER_OF(g_MemoryMarkers);
         markerIndex++) {
        UCHAR first = (UCHAR)g_MemoryMarkers[markerIndex].Text[0];
        if (first >= 'A' && first <= 'Z') {
            first = (UCHAR)(first + ('a' - 'A'));
        }
        next[markerIndex] = head[first];
        head[first] = (UCHAR)markerIndex;
    }
    for (index = 0; index < Length; index++) {
        UCHAR current = Data[index];
        UCHAR candidate;
        if (current >= 'A' && current <= 'Z') {
            current = (UCHAR)(current + ('a' - 'A'));
        }
        candidate = head[current];
        if (candidate == 0xFFu) {
            continue;
        }
        while (candidate != 0xFFu) {
            const DREAMAV_ASCII_MARKER *marker =
                &g_MemoryMarkers[candidate];
            if (Length - index >= marker->Length &&
                DreamAVMarkerAt(Data + index, Length - index, marker)) {
                if (matched[candidate] == 0) {
                    matched[candidate] = 1;
                    count++;
                    if (count >= 2u) {
                        return count;
                    }
                }
                break; /* one marker per start offset avoids prefix double-count */
            }
            candidate = next[candidate];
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

/* A successful probe does not pin the user pages. Handle only faults
 * expected from probing and copying them, not unrelated exceptions. */
static LONG DreamAVMemoryExceptionFilter(_In_ NTSTATUS Code)
{
    return (Code == STATUS_ACCESS_VIOLATION || Code == STATUS_IN_PAGE_ERROR ||
            Code == STATUS_GUARD_PAGE_VIOLATION || Code == STATUS_DATATYPE_MISALIGNMENT)
        ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

/* Caller must already be attached to the target address space at
 * PASSIVE_LEVEL. Keeping the attach around the whole region (up to four
 * chunks) avoids repeated KeStackAttachProcess teardown on deep scans. */
static NTSTATUS DreamAVReadProcessMemoryAttached(_In_ PVOID Address,
                                                 _Out_writes_bytes_(Size) PVOID Buffer,
                                                 _In_ SIZE_T Size,
                                                 _Out_ PSIZE_T Read)
{
    NTSTATUS status = STATUS_SUCCESS;

    *Read = 0;
    if (Address == NULL || Buffer == NULL || Size == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        ProbeForRead(Address, Size, 1);
        RtlCopyMemory(Buffer, Address, Size);
        *Read = Size;
    } __except (DreamAVMemoryExceptionFilter(GetExceptionCode())) {
        status = GetExceptionCode();
        *Read = 0;
    }
    return status;
}

static BOOLEAN DreamAVLooksLikePebWalk(_In_reads_bytes_(Length) const UCHAR *Data,
                                       _In_ ULONG Length)
{
    ULONG limit;
    ULONG index;

    if (Data == NULL || Length < 6u) {
        return FALSE;
    }
    limit = min(Length, DREAMAV_MEMORY_PEB_PATTERN_BYTES);
    /* x64: mov r64, gs:[0x60] -> 65 48 8B <modrm rm=100> 25 60 00 00 00 */
    for (index = 0; index + 9u <= limit; index++) {
        if (Data[index] == 0x65u && Data[index + 1] == 0x48u &&
            Data[index + 2] == 0x8Bu &&
            (Data[index + 3] & 0xC7u) == 0x04u &&
            Data[index + 4] == 0x25u &&
            Data[index + 5] == 0x60u && Data[index + 6] == 0u &&
            Data[index + 7] == 0u && Data[index + 8] == 0u) {
            return TRUE;
        }
    }
    /* x86: mov eax, fs:[0x30] -> 64 A1 30 00 00 00
     * or mov r32, fs:[0x30] -> 64 8B <modrm rm=101> 30 00 00 00 */
    for (index = 0; index + 6u <= limit; index++) {
        if (Data[index] != 0x64u) {
            continue;
        }
        if (Data[index + 1] == 0xA1u &&
            Data[index + 2] == 0x30u && Data[index + 3] == 0u &&
            Data[index + 4] == 0u && Data[index + 5] == 0u) {
            return TRUE;
        }
        if (index + 7u <= limit && Data[index + 1] == 0x8Bu &&
            (Data[index + 2] & 0xC7u) == 0x05u &&
            Data[index + 3] == 0x30u && Data[index + 4] == 0u &&
            Data[index + 5] == 0u && Data[index + 6] == 0u) {
            return TRUE;
        }
    }
    return FALSE;
}

static ULONG DreamAVComputeConfidence(_In_ ULONG Signature, _In_ BOOLEAN HasPe)
{
    if ((Signature & DREAMAV_MEMORY_SIG_MZ) != 0) {
        /* MZ without a structurally valid PE header is only a medium-confidence
         * clue so random executable data or truncated headers never trigger
         * automatic process termination. */
        if (!HasPe) {
            return 60u;
        }
        /* Embedded PE (not at the chunk start) is reported at medium confidence
         * to keep legitimate unpackers/JIT/self-loader edge cases from being
         * auto-terminated; it still surfaces in the monitor/record path. */
        if ((Signature & DREAMAV_MEMORY_SIG_EMBEDDED_PE) != 0) {
            return 85u;
        }
        return 95u;
    }
    if ((Signature & DREAMAV_MEMORY_SIG_SHELLCODE) != 0) {
        return 40u;
    }
    if ((Signature & DREAMAV_MEMORY_SIG_PEB_WALK) != 0) {
        return 35u;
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
                                   _Out_ BOOLEAN *HasPe,
                                   _Out_ ULONG *EmbeddedOffset)
{
    ULONG signature = 0;
    BOOLEAN hasPe = FALSE;

    *HasPe = FALSE;
    if (EmbeddedOffset != NULL) {
        *EmbeddedOffset = 0;
    }
    if (Data == NULL || Length < 2) {
        return 0;
    }

    if (Data[0] == 'M' && Data[1] == 'Z') {
        signature |= DREAMAV_MEMORY_SIG_MZ;
        hasPe = DreamAVLooksLikePe(Data, Length);
        if (hasPe) {
            signature |= DREAMAV_MEMORY_SIG_PE;
            *HasPe = TRUE;
            return signature;
        }
        *HasPe = FALSE;
        if ((Flags & DREAMAV_MEMORY_SCAN_DEEP) != 0) {
            ULONG offset = 0;
            if (DreamAVFindEmbeddedPe(Data, Length, &offset)) {
                signature |= DREAMAV_MEMORY_SIG_PE |
                             DREAMAV_MEMORY_SIG_EMBEDDED_PE;
                *HasPe = TRUE;
                if (EmbeddedOffset != NULL) {
                    *EmbeddedOffset = offset;
                }
            }
        }
        return signature;
    }

    /* Deep mode adds embedded-PE and low-confidence clues. Low-confidence
     * clues are never auto-terminated because only (non-embedded) MZ/PE is
     * treated as high confidence. */
    if ((Flags & DREAMAV_MEMORY_SCAN_DEEP) == 0) {
        return 0;
    }

    {
        ULONG embeddedOffset = 0;
        if (DreamAVFindEmbeddedPe(Data, Length, &embeddedOffset)) {
            *HasPe = TRUE;
            if (EmbeddedOffset != NULL) {
                *EmbeddedOffset = embeddedOffset;
            }
            return DREAMAV_MEMORY_SIG_MZ | DREAMAV_MEMORY_SIG_PE |
                   DREAMAV_MEMORY_SIG_EMBEDDED_PE;
        }
    }

    {
        ULONG markerHits = DreamAVCountMarkers(Data, Length);
        BOOLEAN stagerPrefix = Length >= 2 &&
            Data[0] == DREAMAV_MEMORY_SHELLCODE_PREFIX_0 &&
            Data[1] == DREAMAV_MEMORY_SHELLCODE_PREFIX_1;
        if (markerHits >= 2 || (stagerPrefix && markerHits >= 1)) {
            signature |= DREAMAV_MEMORY_SIG_SHELLCODE;
        }
    }

    if (DreamAVLooksLikePebWalk(Data, Length)) {
        signature |= DREAMAV_MEMORY_SIG_PEB_WALK;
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
                                 _In_ BOOLEAN HasPe,
                                 _In_ ULONG FindingFlags)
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
    Output->Findings[index].Flags = FindingFlags;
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
    BOOLEAN processReady = FALSE;
    BOOLEAN stopScan = FALSE;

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

    processReady = TRUE;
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
                ULONG chunkCount = 1;
                ULONG chunkIndex;
                ULONG64 totalChunks = 1;
                BOOLEAN scatterChunks = FALSE;
                BOOLEAN attached = FALSE;
                KAPC_STATE apcState;

                Output->PrivateExecutableRegions++;
                totalChunks =
                    ((ULONG64)regionSize + DREAMAV_MEMORY_MAX_READ - 1u) /
                    DREAMAV_MEMORY_MAX_READ;
                if (totalChunks == 0) {
                    totalChunks = 1;
                }
                if ((Input->Flags & DREAMAV_MEMORY_SCAN_DEEP) != 0 &&
                    regionSize > DREAMAV_MEMORY_MAX_READ) {
                    if (totalChunks <= DREAMAV_MEMORY_DEEP_CHUNKS) {
                        chunkCount = (ULONG)totalChunks;
                    } else {
                        /* Large region: sample the first and last 64 KiB plus two
                         * evenly spaced interior blocks instead of only the first
                         * 256 KiB. Payloads appended at the tail are now covered. */
                        chunkCount = DREAMAV_MEMORY_DEEP_CHUNKS;
                        scatterChunks = TRUE;
                    }
                }
                if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
                    Output->Flags |= DREAMAV_MEMORY_FLAG_PARTIAL;
                    Output->NtStatus = (ULONG)STATUS_PROCESS_IS_TERMINATING;
                    scanStatus = STATUS_PROCESS_IS_TERMINATING;
                    stopScan = TRUE;
                } else {
                    KeStackAttachProcess(process, &apcState);
                    attached = TRUE;
                }
                for (chunkIndex = 0;
                     attached && chunkIndex < chunkCount && !stopScan;
                     chunkIndex++) {
                    ULONG64 logicalChunk = chunkIndex;
                    ULONG64 chunkOffset;
                    ULONG64 chunkAddress;
                    SIZE_T chunkSize;
                    ULONG embeddedOffset = 0;

                    if (scatterChunks) {
                        if (chunkIndex == 0) {
                            logicalChunk = 0;
                        } else if (chunkIndex + 1u >= chunkCount) {
                            logicalChunk = totalChunks - 1u;
                        } else {
                            logicalChunk = ((totalChunks - 1u) *
                                            (ULONG64)chunkIndex) /
                                           (ULONG64)(chunkCount - 1u);
                        }
                    }
                    chunkOffset = logicalChunk * DREAMAV_MEMORY_MAX_READ;
                    if (chunkOffset >= (ULONG64)regionSize) {
                        break;
                    }
                    chunkSize = (SIZE_T)min(
                        (ULONG64)regionSize - chunkOffset,
                        (ULONG64)DREAMAV_MEMORY_MAX_READ);
                    if (chunkSize < 2) {
                        break;
                    }
                    if (totalRead + chunkSize > DREAMAV_MEMORY_MAX_TOTAL_READ) {
                        Output->Flags |= DREAMAV_MEMORY_FLAG_TRUNCATED;
                        stopScan = TRUE;
                        break;
                    }
                    chunkAddress = (ULONG64)baseAddress + chunkOffset;
                    read = 0;
                    status = DreamAVReadProcessMemoryAttached(
                        (PVOID)(ULONG_PTR)chunkAddress,
                        buffer, chunkSize, &read);
                    if (NT_SUCCESS(status) && read >= 2) {
                        signature = DreamAVClassifyRegion(
                            buffer, (ULONG)read, info.Protect,
                            Input->Flags, &hasPe, &embeddedOffset);
                        if (signature != 0) {
                            ULONG findingFlags = chunkIndex == 0 ? 0u :
                                DREAMAV_MEMORY_FINDING_FLAG_DEEP_CHUNK;
                            ULONG64 findingAddress = chunkAddress;
                            SIZE_T findingSize = chunkSize;
                            if ((signature & DREAMAV_MEMORY_SIG_EMBEDDED_PE) != 0) {
                                findingFlags |=
                                    DREAMAV_MEMORY_FINDING_FLAG_EMBEDDED_PE;
                                findingAddress += (ULONG64)embeddedOffset;
                                if (embeddedOffset < chunkSize) {
                                    findingSize = chunkSize - embeddedOffset;
                                }
                            }
                            DreamAVRecordFinding(
                                Output, maxFindings, findingAddress,
                                (ULONG64)findingSize, info.Protect, info.Type,
                                signature, hasPe, findingFlags);
                        }
                        totalRead += read;
                    } else {
                        Output->ReadFailures++;
                        Output->Flags |= DREAMAV_MEMORY_FLAG_PARTIAL;
                        if (!NT_SUCCESS(status)) {
                            Output->NtStatus = (ULONG)status;
                        }
                        break;
                    }
                }
                if (attached) {
                    KeUnstackDetachProcess(&apcState);
                }
                if (stopScan) {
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
    if (processReady) {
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

BOOLEAN DreamAVMemoryGuardActive(VOID)
{
    /* Single aligned volatile read on the object-callback hot path. */
    return *(volatile LONG *)&g_MemoryGuardMode != DREAMAV_MEMORY_GUARD_DISABLED;
}

ULONG DreamAVMemoryGuardMode(VOID)
{
    return (ULONG)InterlockedCompareExchange(&g_MemoryGuardMode, 0, 0);
}

VOID DreamAVMemoryGuardNoteObserved(VOID)
{
    InterlockedIncrement(&g_MemoryGuardObserved);
}

VOID DreamAVMemoryGuardNoteReduced(VOID)
{
    InterlockedIncrement(&g_MemoryGuardReduced);
}

NTSTATUS DreamAVSetMemoryGuard(_In_ const DREAMAV_MEMORY_GUARD_INPUT *Input)
{
    if (Input == NULL || Input->Flags != 0 ||
        (Input->Mode != DREAMAV_MEMORY_GUARD_DISABLED &&
         Input->Mode != DREAMAV_MEMORY_GUARD_MONITOR &&
         Input->Mode != DREAMAV_MEMORY_GUARD_BLOCK)) {
        return STATUS_INVALID_PARAMETER;
    }
    InterlockedExchange(&g_MemoryGuardMode, (LONG)Input->Mode);
    InterlockedExchange(&g_MemoryGuardEnablePid,
                        (LONG)(ULONG_PTR)PsGetCurrentProcessId());
    return STATUS_SUCCESS;
}

VOID DreamAVGetMemoryGuardStatus(_Out_ PDREAMAV_MEMORY_GUARD_STATUS Status)
{
    if (Status == NULL) {
        return;
    }
    RtlZeroMemory(Status, sizeof(*Status));
    Status->Mode = (ULONG)InterlockedCompareExchange(&g_MemoryGuardMode, 0, 0);
    Status->Active = Status->Mode != DREAMAV_MEMORY_GUARD_DISABLED ? 1u : 0u;
    Status->Observed = (ULONG)InterlockedCompareExchange(
        &g_MemoryGuardObserved, 0, 0);
    Status->Reduced = (ULONG)InterlockedCompareExchange(
        &g_MemoryGuardReduced, 0, 0);
    Status->EnablePid = (ULONG)InterlockedCompareExchange(
        &g_MemoryGuardEnablePid, 0, 0);
}
