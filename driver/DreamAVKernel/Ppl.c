/*
 * Experimental per-process PPL-like protection (0.13.18).
 *
 * This is NOT a Microsoft PPL/ELAM grant. It patches the target process'
 * EPROCESS Protection / SignatureLevel / SectionSignatureLevel bytes after
 * resolving their offsets from the exported PsGetProcessProtection and
 * PsGetProcessSignatureLevel accessors and validating them against the live
 * bytes of the current process. Only a bounded number of non-system,
 * currently-unprotected processes can be tracked; the original bytes are
 * kept and restored on clear, target exit, or driver unload.
 *
 * All semantic failures are reported through Output->NtStatus/Reason while
 * the IOCTL itself returns STATUS_SUCCESS, so user mode can distinguish
 * unsupported builds from access/state conflicts without transport errors.
 */
#include "Driver.h"

#define DREAMAV_PPL_LIGHT 0x01u
#define DREAMAV_PPL_FULL 0x02u
#define DREAMAV_PPL_MAX_EPROCESS_OFFSET 0x3000u

typedef UCHAR (NTAPI *DREAMAV_PS_GET_PROCESS_PROTECTION_FN)(
    _In_ PEPROCESS Process);
typedef UCHAR (NTAPI *DREAMAV_PS_GET_PROCESS_SIGNATURE_LEVEL_FN)(
    _In_ PEPROCESS Process,
    _Out_opt_ PUCHAR SectionSignatureLevel);

typedef struct _DREAMAV_PPL_ENTRY {
    PEPROCESS Process;
    ULONG ProcessId;
    ULONGLONG CreateTime;
    ULONG Level;
    UCHAR OldProtection;
    UCHAR OldSignature;
    UCHAR OldSection;
    BOOLEAN Active;
} DREAMAV_PPL_ENTRY, *PDREAMAV_PPL_ENTRY;

static EX_PUSH_LOCK g_PplLock;
static BOOLEAN g_PplInitialized = FALSE;
static BOOLEAN g_PplReady = FALSE;
static ULONG g_PplProtectionOffset = 0;
static ULONG g_PplSignatureOffset = 0;
static ULONG g_PplSectionSignatureOffset = 0;
static DREAMAV_PPL_ENTRY g_PplEntries[DREAMAV_MAX_PPL_PROCESSES];

static const CHAR *const g_PplDeniedImages[] = {
    "system", "registry", "memcompression", "secure system", "idle",
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
    "lsass.exe", "lsaiso.exe", "svchost.exe", "fontdrvhost.exe", "dwm.exe",
    NULL
};

static NTSTATUS DreamAVPplReadByte(_In_ PEPROCESS Process, _In_ ULONG Offset,
                                   _Out_ PUCHAR Value)
{
    *Value = 0;
    if (Process == NULL || Offset >= DREAMAV_PPL_MAX_EPROCESS_OFFSET) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        RtlCopyMemory(Value, (PUCHAR)Process + Offset, sizeof(*Value));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return STATUS_SUCCESS;
}

static NTSTATUS DreamAVPplWriteByte(_In_ PEPROCESS Process, _In_ ULONG Offset,
                                    _In_ UCHAR Value)
{
    if (Process == NULL || Offset >= DREAMAV_PPL_MAX_EPROCESS_OFFSET) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        RtlCopyMemory((PUCHAR)Process + Offset, &Value, sizeof(Value));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return STATUS_SUCCESS;
}

static BOOLEAN DreamAVPplParseByteLoad(_In_reads_bytes_(8) const UCHAR *Code,
                                       _Out_ ULONG *Offset)
{
    *Offset = 0;
    if (Code[0] == 0x8Au && Code[1] == 0x41u) {
        *Offset = Code[2];
        return TRUE;
    }
    if (Code[0] == 0x8Au && Code[1] == 0x81u) {
        RtlCopyMemory(Offset, Code + 2, sizeof(*Offset));
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN DreamAVPplResolveOffsets(VOID)
{
    DREAMAV_PS_GET_PROCESS_PROTECTION_FN protectionFn;
    DREAMAV_PS_GET_PROCESS_SIGNATURE_LEVEL_FN signatureFn;
    UNICODE_STRING name;
    PEPROCESS current;
    UCHAR expectedProtection;
    UCHAR expectedSignature;
    UCHAR expectedSection = 0;
    UCHAR observed = 0;
    ULONG protectionOffset = 0;
    ULONG signatureOffset = 0;
    ULONG sectionOffset = 0;
    ULONG offset;

    current = PsGetCurrentProcess();
    if (current == NULL) {
        return FALSE;
    }

    RtlInitUnicodeString(&name, L"PsGetProcessProtection");
    protectionFn = (DREAMAV_PS_GET_PROCESS_PROTECTION_FN)
        MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"PsGetProcessSignatureLevel");
    signatureFn = (DREAMAV_PS_GET_PROCESS_SIGNATURE_LEVEL_FN)
        MmGetSystemRoutineAddress(&name);
    if (protectionFn == NULL || signatureFn == NULL) {
        return FALSE;
    }

    if (!DreamAVPplParseByteLoad((const UCHAR *)protectionFn, &protectionOffset) ||
        protectionOffset >= DREAMAV_PPL_MAX_EPROCESS_OFFSET) {
        return FALSE;
    }
    expectedProtection = protectionFn(current);
    if (!NT_SUCCESS(DreamAVPplReadByte(current, protectionOffset, &observed)) ||
        observed != expectedProtection) {
        return FALSE;
    }

    expectedSignature = signatureFn(current, &expectedSection);
    {
        ULONG firstCandidate = 0;
        ULONG lastCandidate = 0;
        for (offset = 0; offset < 0x40; offset++) {
            ULONG candidate = 0;
            if (!DreamAVPplParseByteLoad((const UCHAR *)signatureFn + offset, &candidate)) {
                continue;
            }
            if (candidate >= DREAMAV_PPL_MAX_EPROCESS_OFFSET ||
                candidate == protectionOffset) {
                continue;
            }
            if (firstCandidate == 0) {
                firstCandidate = candidate;
            }
            lastCandidate = candidate;
        }
        if (firstCandidate == 0 || lastCandidate == 0 ||
            lastCandidate + 1 != firstCandidate) {
            return FALSE;
        }
        {
            UCHAR sig = 0;
            UCHAR sec = 0;
            if (!NT_SUCCESS(DreamAVPplReadByte(current, lastCandidate, &sig)) ||
                !NT_SUCCESS(DreamAVPplReadByte(current, firstCandidate, &sec)) ||
                sig != expectedSignature || sec != expectedSection) {
                return FALSE;
            }
            signatureOffset = lastCandidate;
            sectionOffset = firstCandidate;
        }
    }
    if (signatureOffset == 0 || sectionOffset == 0 ||
        signatureOffset == protectionOffset || sectionOffset == protectionOffset) {
        return FALSE;
    }

    g_PplProtectionOffset = protectionOffset;
    g_PplSignatureOffset = signatureOffset;
    g_PplSectionSignatureOffset = sectionOffset;
    return TRUE;
}

static BOOLEAN DreamAVPplIsProtectedByte(_In_ UCHAR Protection)
{
    ULONG type = Protection & 0x07u;
    ULONG signer = (Protection >> 4) & 0x0Fu;
    return (type == DREAMAV_PPL_LIGHT || type == DREAMAV_PPL_FULL) && signer != 0;
}

static CHAR DreamAVPplLowerAscii(_In_ CHAR Ch)
{
    return (Ch >= 'A' && Ch <= 'Z') ? (CHAR)(Ch - 'A' + 'a') : Ch;
}

static BOOLEAN DreamAVPplNameEquals(_In_ const CHAR *Left, _In_ const CHAR *Right)
{
    while (*Left != '\0' && *Right != '\0') {
        if (DreamAVPplLowerAscii(*Left) != DreamAVPplLowerAscii(*Right)) {
            return FALSE;
        }
        Left++;
        Right++;
    }
    return *Left == '\0' && *Right == '\0';
}

static BOOLEAN DreamAVPplIsDeniedImage(_In_ PEPROCESS Process)
{
    PUNICODE_STRING imageName = NULL;
    NTSTATUS status;
    const WCHAR *base = NULL;
    ULONG length;
    ULONG index;
    ULONG start = 0;
    CHAR ascii[32];
    ULONG out = 0;
    ULONG denied;

    status = SeLocateProcessImageName(Process, &imageName);
    if (!NT_SUCCESS(status) || imageName == NULL || imageName->Buffer == NULL ||
        imageName->Length == 0) {
        if (imageName != NULL) {
            ExFreePool(imageName);
        }
        return TRUE; /* fail closed when the image cannot be identified */
    }
    base = imageName->Buffer;
    length = imageName->Length / sizeof(WCHAR);
    for (index = 0; index < length; index++) {
        if (base[index] == L'\\' || base[index] == L'/') {
            start = index + 1;
        }
    }
    for (index = start; index < length && out + 1 < RTL_NUMBER_OF(ascii); index++) {
        WCHAR ch = base[index];
        if (ch == L'\0' || ch > 0x7F) {
            break;
        }
        ascii[out++] = (CHAR)ch;
    }
    ascii[out] = '\0';
    ExFreePool(imageName);

    if (out == 0) {
        return TRUE;
    }
    for (denied = 0; g_PplDeniedImages[denied] != NULL; denied++) {
        if (DreamAVPplNameEquals(ascii, g_PplDeniedImages[denied])) {
            return TRUE;
        }
    }
    return FALSE;
}

static VOID DreamAVPplWriteBytesToOutput(_Inout_ PDREAMAV_PROCESS_PPL_OUTPUT Output,
                                         _In_ UCHAR Protection,
                                         _In_ UCHAR Signature,
                                         _In_ UCHAR Section)
{
    Output->Protection = (ULONG)Protection;
    Output->SignatureLevel = (ULONG)Signature;
    Output->SectionSignatureLevel = (ULONG)Section;
}

static PDREAMAV_PPL_ENTRY DreamAVPplFindByProcessLocked(_In_ PEPROCESS Process)
{
    ULONG index;
    for (index = 0; index < DREAMAV_MAX_PPL_PROCESSES; index++) {
        if (g_PplEntries[index].Active && g_PplEntries[index].Process == Process) {
            return &g_PplEntries[index];
        }
    }
    return NULL;
}

NTSTATUS DreamAVProcessPplInitialize(VOID)
{
    ExInitializePushLock(&g_PplLock);
    RtlZeroMemory(g_PplEntries, sizeof(g_PplEntries));
    g_PplInitialized = TRUE;
    g_PplReady = DreamAVPplResolveOffsets();
    return STATUS_SUCCESS;
}

VOID DreamAVProcessPplShutdown(VOID)
{
    PEPROCESS toRelease[DREAMAV_MAX_PPL_PROCESSES];
    ULONG releaseCount = 0;
    ULONG index;

    if (!g_PplInitialized) {
        return;
    }
    RtlZeroMemory(toRelease, sizeof(toRelease));

    DreamAVAcquireExclusiveLock(&g_PplLock);
    for (index = 0; index < DREAMAV_MAX_PPL_PROCESSES; index++) {
        PDREAMAV_PPL_ENTRY entry = &g_PplEntries[index];
        if (!entry->Active || entry->Process == NULL) {
            continue;
        }
        if (g_PplReady) {
            (VOID)DreamAVPplWriteByte(entry->Process, g_PplProtectionOffset,
                                      entry->OldProtection);
            (VOID)DreamAVPplWriteByte(entry->Process, g_PplSignatureOffset,
                                      entry->OldSignature);
            (VOID)DreamAVPplWriteByte(entry->Process, g_PplSectionSignatureOffset,
                                      entry->OldSection);
        }
        toRelease[releaseCount++] = entry->Process;
        entry->Process = NULL;
        entry->Active = FALSE;
    }
    DreamAVReleaseExclusiveLock(&g_PplLock);

    for (index = 0; index < releaseCount; index++) {
        if (toRelease[index] != NULL) {
            ObDereferenceObject(toRelease[index]);
        }
    }
}

VOID DreamAVProcessPplProcessExit(_In_ PEPROCESS Process)
{
    PEPROCESS toRelease = NULL;
    ULONG index;

    if (Process == NULL || !g_PplInitialized) {
        return;
    }
    DreamAVAcquireExclusiveLock(&g_PplLock);
    for (index = 0; index < DREAMAV_MAX_PPL_PROCESSES; index++) {
        PDREAMAV_PPL_ENTRY entry = &g_PplEntries[index];
        if (entry->Active && entry->Process == Process) {
            toRelease = entry->Process;
            entry->Process = NULL;
            entry->Active = FALSE;
            break;
        }
    }
    DreamAVReleaseExclusiveLock(&g_PplLock);
    if (toRelease != NULL) {
        ObDereferenceObject(toRelease);
    }
}

NTSTATUS DreamAVGetProcessPpl(_In_ const DREAMAV_PROCESS_ID_INPUT *Input,
                              _Out_ PDREAMAV_PROCESS_PPL_OUTPUT Output)
{
    PEPROCESS process = NULL;
    PDREAMAV_PPL_ENTRY entry;
    UCHAR protection = 0;
    UCHAR signature = 0;
    UCHAR section = 0;
    NTSTATUS status;

    if (Input == NULL || Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));
    Output->ProcessId = Input->ProcessId;
    Output->Supported = g_PplReady ? 1u : 0u;
    if (Input->ProcessId == 0) {
        Output->NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
        Output->Reason = DREAMAV_PPL_REASON_INVALID;
        return STATUS_SUCCESS;
    }
    if (Input->ProcessId == 4) {
        Output->NtStatus = (ULONG)STATUS_ACCESS_DENIED;
        Output->Reason = DREAMAV_PPL_REASON_FORBIDDEN;
        return STATUS_SUCCESS;
    }
    if (!g_PplReady) {
        Output->NtStatus = (ULONG)STATUS_PROCEDURE_NOT_FOUND;
        Output->Reason = DREAMAV_PPL_REASON_UNSUPPORTED;
        return STATUS_SUCCESS;
    }
    status = PsLookupProcessByProcessId(ULongToHandle(Input->ProcessId), &process);
    if (!NT_SUCCESS(status)) {
        Output->NtStatus = (ULONG)status;
        Output->Reason = DREAMAV_PPL_REASON_INVALID;
        return STATUS_SUCCESS;
    }
    status = DreamAVPplReadByte(process, g_PplProtectionOffset, &protection);
    if (NT_SUCCESS(status)) {
        status = DreamAVPplReadByte(process, g_PplSignatureOffset, &signature);
    }
    if (NT_SUCCESS(status)) {
        status = DreamAVPplReadByte(process, g_PplSectionSignatureOffset, &section);
    }
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(process);
        Output->NtStatus = (ULONG)status;
        Output->Reason = DREAMAV_PPL_REASON_INVALID;
        return STATUS_SUCCESS;
    }
    DreamAVPplWriteBytesToOutput(Output, protection, signature, section);
    DreamAVAcquireSharedLock(&g_PplLock);
    entry = DreamAVPplFindByProcessLocked(process);
    if (entry != NULL) {
        Output->Tracked = 1u;
        Output->Applied = 1u;
        Output->OriginalProtection = (ULONG)entry->OldProtection;
        Output->OriginalSignatureLevel = (ULONG)entry->OldSignature;
        Output->OriginalSectionSignatureLevel = (ULONG)entry->OldSection;
    } else {
        Output->Tracked = 0u;
        Output->Applied = DreamAVPplIsProtectedByte(protection) ? 1u : 0u;
    }
    DreamAVReleaseSharedLock(&g_PplLock);
    ObDereferenceObject(process);
    Output->NtStatus = (ULONG)STATUS_SUCCESS;
    Output->Reason = DREAMAV_PPL_REASON_NONE;
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVSetProcessPpl(_In_ const DREAMAV_PROCESS_PPL_INPUT *Input,
                              _Out_ PDREAMAV_PROCESS_PPL_OUTPUT Output)
{
    PEPROCESS process = NULL;
    PEPROCESS releasedTracked = NULL;
    PDREAMAV_PPL_ENTRY entry;
    UCHAR protection = 0;
    UCHAR signature = 0;
    UCHAR section = 0;
    UCHAR verify = 0;
    ULONG index;
    BOOLEAN enable;
    NTSTATUS status;

    if (Input == NULL || Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));
    Output->ProcessId = Input->ProcessId;
    Output->Supported = g_PplReady ? 1u : 0u;

    if (Input->ProcessId == 0 || Input->Enable > 1u) {
        Output->NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
        Output->Reason = DREAMAV_PPL_REASON_INVALID;
        return STATUS_SUCCESS;
    }
    enable = Input->Enable != 0u;
    if (enable && (Input->Flags & DREAMAV_PPL_FLAG_CONFIRMED) == 0u) {
        Output->NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
        Output->Reason = DREAMAV_PPL_REASON_INVALID;
        return STATUS_SUCCESS;
    }
    if (enable && Input->Level != 0u && Input->Level != DREAMAV_PPL_LEVEL_ANTIMALWARE) {
        Output->NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
        Output->Reason = DREAMAV_PPL_REASON_INVALID;
        return STATUS_SUCCESS;
    }
    if (Input->ProcessId == 4) {
        Output->NtStatus = (ULONG)STATUS_ACCESS_DENIED;
        Output->Reason = DREAMAV_PPL_REASON_FORBIDDEN;
        return STATUS_SUCCESS;
    }
    if (!g_PplReady) {
        Output->NtStatus = (ULONG)STATUS_PROCEDURE_NOT_FOUND;
        Output->Reason = DREAMAV_PPL_REASON_UNSUPPORTED;
        return STATUS_SUCCESS;
    }
    status = PsLookupProcessByProcessId(ULongToHandle(Input->ProcessId), &process);
    if (!NT_SUCCESS(status)) {
        Output->NtStatus = (ULONG)status;
        Output->Reason = DREAMAV_PPL_REASON_INVALID;
        return STATUS_SUCCESS;
    }
    if (process == PsInitialSystemProcess) {
        ObDereferenceObject(process);
        Output->NtStatus = (ULONG)STATUS_ACCESS_DENIED;
        Output->Reason = DREAMAV_PPL_REASON_FORBIDDEN;
        return STATUS_SUCCESS;
    }
    if (enable && DreamAVPplIsDeniedImage(process)) {
        ObDereferenceObject(process);
        Output->NtStatus = (ULONG)STATUS_ACCESS_DENIED;
        Output->Reason = DREAMAV_PPL_REASON_FORBIDDEN;
        return STATUS_SUCCESS;
    }
    if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
        ObDereferenceObject(process);
        Output->NtStatus = (ULONG)STATUS_PROCESS_IS_TERMINATING;
        Output->Reason = DREAMAV_PPL_REASON_INVALID;
        return STATUS_SUCCESS;
    }
    status = DreamAVPplReadByte(process, g_PplProtectionOffset, &protection);
    if (NT_SUCCESS(status)) {
        status = DreamAVPplReadByte(process, g_PplSignatureOffset, &signature);
    }
    if (NT_SUCCESS(status)) {
        status = DreamAVPplReadByte(process, g_PplSectionSignatureOffset, &section);
    }
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(process);
        Output->NtStatus = (ULONG)status;
        Output->Reason = DREAMAV_PPL_REASON_INVALID;
        return STATUS_SUCCESS;
    }

    DreamAVAcquireExclusiveLock(&g_PplLock);
    entry = DreamAVPplFindByProcessLocked(process);
    if (enable) {
        if (entry != NULL) {
            Output->Tracked = 1u;
            Output->Applied = 1u;
            Output->OriginalProtection = (ULONG)entry->OldProtection;
            Output->OriginalSignatureLevel = (ULONG)entry->OldSignature;
            Output->OriginalSectionSignatureLevel = (ULONG)entry->OldSection;
            DreamAVPplWriteBytesToOutput(Output, protection, signature, section);
            Output->NtStatus = (ULONG)STATUS_SUCCESS;
            Output->Reason = DREAMAV_PPL_REASON_NONE;
            DreamAVReleaseExclusiveLock(&g_PplLock);
            ObDereferenceObject(process);
            return STATUS_SUCCESS;
        }
        if (protection != 0u || DreamAVPplIsProtectedByte(protection)) {
            DreamAVReleaseExclusiveLock(&g_PplLock);
            ObDereferenceObject(process);
            Output->Applied = 1u;
            Output->NtStatus = (ULONG)STATUS_ACCESS_DENIED;
            Output->Reason = DREAMAV_PPL_REASON_ALREADY_PROTECTED;
            DreamAVPplWriteBytesToOutput(Output, protection, signature, section);
            return STATUS_SUCCESS;
        }
        for (index = 0; index < DREAMAV_MAX_PPL_PROCESSES; index++) {
            if (!g_PplEntries[index].Active) {
                break;
            }
        }
        if (index >= DREAMAV_MAX_PPL_PROCESSES) {
            DreamAVReleaseExclusiveLock(&g_PplLock);
            ObDereferenceObject(process);
            Output->NtStatus = (ULONG)STATUS_QUOTA_EXCEEDED;
            Output->Reason = DREAMAV_PPL_REASON_QUOTA;
            return STATUS_SUCCESS;
        }
        entry = &g_PplEntries[index];
        entry->OldProtection = protection;
        entry->OldSignature = signature;
        entry->OldSection = section;
        status = DreamAVPplWriteByte(process, g_PplProtectionOffset,
                                     DREAMAV_PPL_PROTECTION_ANTIMALWARE);
        if (NT_SUCCESS(status)) {
            status = DreamAVPplWriteByte(process, g_PplSignatureOffset,
                                         DREAMAV_PPL_SIGNATURE_ANTIMALWARE);
        }
        if (NT_SUCCESS(status)) {
            status = DreamAVPplWriteByte(process, g_PplSectionSignatureOffset,
                                         DREAMAV_PPL_SECTION_ANTIMALWARE);
        }
        if (NT_SUCCESS(status)) {
            status = DreamAVPplReadByte(process, g_PplProtectionOffset, &verify);
        }
        if (!NT_SUCCESS(status) || verify != DREAMAV_PPL_PROTECTION_ANTIMALWARE) {
            (VOID)DreamAVPplWriteByte(process, g_PplProtectionOffset, protection);
            (VOID)DreamAVPplWriteByte(process, g_PplSignatureOffset, signature);
            (VOID)DreamAVPplWriteByte(process, g_PplSectionSignatureOffset, section);
            RtlZeroMemory(entry, sizeof(*entry));
            DreamAVReleaseExclusiveLock(&g_PplLock);
            ObDereferenceObject(process);
            Output->NtStatus = (ULONG)(NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status);
            Output->Reason = DREAMAV_PPL_REASON_BUSY;
            DreamAVPplWriteBytesToOutput(Output, protection, signature, section);
            return STATUS_SUCCESS;
        }
        entry->Process = process;
        entry->ProcessId = Input->ProcessId;
        entry->CreateTime = (ULONGLONG)PsGetProcessCreateTimeQuadPart(process);
        entry->Level = Input->Level ? Input->Level : DREAMAV_PPL_LEVEL_ANTIMALWARE;
        entry->Active = TRUE;
        process = NULL; /* reference transferred to the tracking slot */
        Output->Tracked = 1u;
        Output->Applied = 1u;
        Output->OriginalProtection = (ULONG)entry->OldProtection;
        Output->OriginalSignatureLevel = (ULONG)entry->OldSignature;
        Output->OriginalSectionSignatureLevel = (ULONG)entry->OldSection;
        DreamAVPplWriteBytesToOutput(Output,
                                     DREAMAV_PPL_PROTECTION_ANTIMALWARE,
                                     DREAMAV_PPL_SIGNATURE_ANTIMALWARE,
                                     DREAMAV_PPL_SECTION_ANTIMALWARE);
        Output->NtStatus = (ULONG)STATUS_SUCCESS;
        Output->Reason = DREAMAV_PPL_REASON_NONE;
        DreamAVReleaseExclusiveLock(&g_PplLock);
        return STATUS_SUCCESS;
    }

    /* Disable / restore original bytes. */
    if (entry == NULL) {
        DreamAVReleaseExclusiveLock(&g_PplLock);
        ObDereferenceObject(process);
        DreamAVPplWriteBytesToOutput(Output, protection, signature, section);
        Output->Tracked = 0u;
        Output->Applied = DreamAVPplIsProtectedByte(protection) ||
                          protection != 0u ? 1u : 0u;
        if (Output->Applied) {
            Output->NtStatus = (ULONG)STATUS_ACCESS_DENIED;
            Output->Reason = DREAMAV_PPL_REASON_ALREADY_PROTECTED;
        } else {
            Output->NtStatus = (ULONG)STATUS_SUCCESS;
            Output->Reason = DREAMAV_PPL_REASON_NONE;
        }
        return STATUS_SUCCESS;
    }
    Output->Tracked = 1u;
    Output->OriginalProtection = (ULONG)entry->OldProtection;
    Output->OriginalSignatureLevel = (ULONG)entry->OldSignature;
    Output->OriginalSectionSignatureLevel = (ULONG)entry->OldSection;
    status = DreamAVPplWriteByte(process, g_PplProtectionOffset, entry->OldProtection);
    if (NT_SUCCESS(status)) {
        status = DreamAVPplWriteByte(process, g_PplSignatureOffset, entry->OldSignature);
    }
    if (NT_SUCCESS(status)) {
        status = DreamAVPplWriteByte(process, g_PplSectionSignatureOffset,
                                     entry->OldSection);
    }
    if (NT_SUCCESS(status)) {
        status = DreamAVPplReadByte(process, g_PplProtectionOffset, &verify);
    }
    if (!NT_SUCCESS(status) || verify != entry->OldProtection) {
        /* Restore the protected bytes if the revert did not complete. */
        (VOID)DreamAVPplWriteByte(process, g_PplProtectionOffset,
                                  DREAMAV_PPL_PROTECTION_ANTIMALWARE);
        (VOID)DreamAVPplWriteByte(process, g_PplSignatureOffset,
                                  DREAMAV_PPL_SIGNATURE_ANTIMALWARE);
        (VOID)DreamAVPplWriteByte(process, g_PplSectionSignatureOffset,
                                  DREAMAV_PPL_SECTION_ANTIMALWARE);
        DreamAVReleaseExclusiveLock(&g_PplLock);
        ObDereferenceObject(process);
        Output->NtStatus = (ULONG)(NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status);
        Output->Reason = DREAMAV_PPL_REASON_BUSY;
        DreamAVPplWriteBytesToOutput(Output,
                                     DREAMAV_PPL_PROTECTION_ANTIMALWARE,
                                     DREAMAV_PPL_SIGNATURE_ANTIMALWARE,
                                     DREAMAV_PPL_SECTION_ANTIMALWARE);
        return STATUS_SUCCESS;
    }
    releasedTracked = entry->Process;
    RtlZeroMemory(entry, sizeof(*entry));
    DreamAVReleaseExclusiveLock(&g_PplLock);
    ObDereferenceObject(process);
    if (releasedTracked != NULL) {
        ObDereferenceObject(releasedTracked);
    }
    DreamAVPplWriteBytesToOutput(Output, protection, signature, section);
    /* Output reflects the restored (original) bytes rather than the old protected ones. */
    Output->Protection = Output->OriginalProtection;
    Output->SignatureLevel = Output->OriginalSignatureLevel;
    Output->SectionSignatureLevel = Output->OriginalSectionSignatureLevel;
    Output->Tracked = 0u;
    Output->Applied = DreamAVPplIsProtectedByte((UCHAR)Output->Protection) ? 1u : 0u;
    Output->NtStatus = (ULONG)STATUS_SUCCESS;
    Output->Reason = DREAMAV_PPL_REASON_NONE;
    return STATUS_SUCCESS;
}