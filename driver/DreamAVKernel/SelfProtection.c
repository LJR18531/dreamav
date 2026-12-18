/*
 * Experimental self-only PPL-like protection.
 *
 * This is deliberately not a general "set any process to PPL" interface. It
 * patches the calling process' EPROCESS.Protection / SignatureLevel /
 * SectionSignatureLevel bytes only after the caller has explicitly confirmed
 * the action. It is a PPLcontrol-style kernel patch, NOT a Microsoft
 * PPL/ELAM grant; an administrator/driver can revert it.
 */
#include "Driver.h"

#define DREAMAV_PPL_LIGHT 0x01u
#define DREAMAV_PPL_FULL 0x02u
#define DREAMAV_PPL_ANTIMALWARE 0x03u
#define DREAMAV_PPL_SIGNATURE_ANTIMALWARE 0x07u
#define DREAMAV_MAX_EPROCESS_OFFSET 0x3000u

typedef UCHAR (NTAPI *DREAMAV_PS_GET_PROCESS_PROTECTION_FN)(
    _In_ PEPROCESS Process);
typedef UCHAR (NTAPI *DREAMAV_PS_GET_PROCESS_SIGNATURE_LEVEL_FN)(
    _In_ PEPROCESS Process,
    _Out_opt_ PUCHAR SectionSignatureLevel);

static BOOLEAN g_PplAttempted = FALSE;
static BOOLEAN g_PplReady = FALSE;
static ULONG g_PplProtectionOffset = 0;
static ULONG g_PplSignatureOffset = 0;
static ULONG g_PplSectionSignatureOffset = 0;

static BOOLEAN g_SelfPplActive = FALSE;
static PEPROCESS g_SelfPplProcess = NULL;
static ULONG g_SelfPplProcessId = 0;
static ULONGLONG g_SelfPplCreateTime = 0;
static UCHAR g_SelfPplOldProtection = 0;
static UCHAR g_SelfPplOldSignature = 0;
static UCHAR g_SelfPplOldSectionSignature = 0;

static NTSTATUS DreamAVReadProcessByte(_In_ PEPROCESS Process,
                                       _In_ ULONG Offset,
                                       _Out_ PUCHAR Value)
{
    *Value = 0;
    if (Process == NULL || Offset >= DREAMAV_MAX_EPROCESS_OFFSET) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        RtlCopyMemory(Value, (PUCHAR)Process + Offset, sizeof(*Value));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return STATUS_SUCCESS;
}

static NTSTATUS DreamAVWriteProcessByte(_In_ PEPROCESS Process,
                                        _In_ ULONG Offset,
                                        _In_ UCHAR Value)
{
    if (Process == NULL || Offset >= DREAMAV_MAX_EPROCESS_OFFSET) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        RtlCopyMemory((PUCHAR)Process + Offset, &Value, sizeof(Value));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return STATUS_SUCCESS;
}

static BOOLEAN DreamAVParseByteLoad(_In_reads_bytes_(8) const UCHAR *Code,
                                    _Out_ ULONG *Offset)
{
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

static BOOLEAN DreamAVResolvePplOffsets(VOID)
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

    if (g_PplAttempted) {
        return g_PplReady;
    }
    g_PplAttempted = TRUE;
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

    if (!DreamAVParseByteLoad((const UCHAR *)protectionFn, &protectionOffset) ||
        protectionOffset >= DREAMAV_MAX_EPROCESS_OFFSET ||
        !NT_SUCCESS(DreamAVReadProcessByte(current, protectionOffset, &observed)) ||
        observed != protectionFn(current)) {
        return FALSE;
    }

    expectedProtection = protectionFn(current);
    expectedSignature = signatureFn(current, &expectedSection);
    if (!NT_SUCCESS(DreamAVReadProcessByte(current, protectionOffset, &observed)) ||
        observed != expectedProtection) {
        return FALSE;
    }

    /* PsGetProcessSignatureLevel loads SectionSignatureLevel first and
     * SignatureLevel second on current builds. The two fields are adjacent,
     * and both can legitimately be zero, so matching byte values alone is
     * ambiguous. Use the accessor's load order: first load = section, last
     * load = signature, then require the fields to be adjacent. */
    {
        ULONG firstCandidate = 0;
        ULONG lastCandidate = 0;
        for (offset = 0; offset < 0x40; offset++) {
            ULONG candidate = 0;
            if (!DreamAVParseByteLoad((const UCHAR *)signatureFn + offset, &candidate)) {
                continue;
            }
            if (candidate >= DREAMAV_MAX_EPROCESS_OFFSET ||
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
            if (!NT_SUCCESS(DreamAVReadProcessByte(current, lastCandidate, &sig)) ||
                !NT_SUCCESS(DreamAVReadProcessByte(current, firstCandidate, &sec)) ||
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
    g_PplReady = TRUE;
    return TRUE;
}

static BOOLEAN DreamAVIsProtectedByte(_In_ UCHAR Protection)
{
    ULONG type = Protection & 0x07u;
    ULONG signer = (Protection >> 4) & 0x0Fu;
    return (type == DREAMAV_PPL_LIGHT || type == DREAMAV_PPL_FULL) && signer != 0;
}

static VOID DreamAVFillSelfProtection(_In_ PEPROCESS Process,
                                      _Out_ PDREAMAV_SELF_PROTECTION_OUTPUT Output)
{
    UCHAR protection = 0;
    UCHAR signature = 0;
    UCHAR section = 0;

    Output->ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    Output->Applied = 0;
    Output->NtStatus = (ULONG)STATUS_SUCCESS;
    if (Process == NULL || !g_PplReady) {
        Output->NtStatus = (ULONG)STATUS_PROCEDURE_NOT_FOUND;
        return;
    }
    if (!NT_SUCCESS(DreamAVReadProcessByte(Process, g_PplProtectionOffset, &protection)) ||
        !NT_SUCCESS(DreamAVReadProcessByte(Process, g_PplSignatureOffset, &signature)) ||
        !NT_SUCCESS(DreamAVReadProcessByte(Process, g_PplSectionSignatureOffset, &section))) {
        Output->NtStatus = (ULONG)STATUS_ACCESS_VIOLATION;
        return;
    }
    Output->Protection = protection;
    Output->SignatureLevel = signature;
    Output->SectionSignatureLevel = section;
    Output->Applied = DreamAVIsProtectedByte(protection) ? 1u : 0u;
}

NTSTATUS DreamAVGetSelfProtection(_Out_ PDREAMAV_SELF_PROTECTION_OUTPUT Output)
{
    if (Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));
    DreamAVResolvePplOffsets();
    DreamAVFillSelfProtection(PsGetCurrentProcess(), Output);
    return STATUS_SUCCESS;
}

static BOOLEAN DreamAVSelfPplRecordAlive(VOID)
{
    PEPROCESS process = NULL;
    BOOLEAN alive = FALSE;

    if (!g_SelfPplActive || g_SelfPplProcessId == 0) {
        return FALSE;
    }
    if (NT_SUCCESS(PsLookupProcessByProcessId(
            ULongToHandle(g_SelfPplProcessId), &process))) {
        alive = (process == g_SelfPplProcess) &&
            (ULONG64)PsGetProcessCreateTimeQuadPart(process) == g_SelfPplCreateTime;
        ObDereferenceObject(process);
    }
    return alive;
}

NTSTATUS DreamAVSetSelfProtection(_In_ const DREAMAV_SELF_PROTECTION_INPUT *Input,
                                  _Out_ PDREAMAV_SELF_PROTECTION_OUTPUT Output)
{
    PEPROCESS current;
    ULONG processId;
    ULONGLONG createTime;
    UCHAR oldProtection = 0;
    UCHAR oldSignature = 0;
    UCHAR oldSection = 0;
    UCHAR protection = 0;
    NTSTATUS status = STATUS_SUCCESS;

    if (Input == NULL || Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));
    current = PsGetCurrentProcess();
    processId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    createTime = (ULONGLONG)PsGetProcessCreateTimeQuadPart(current);
    Output->ProcessId = processId;
    if (processId == 0 || processId <= 4 || Input->Enable > 1) {
        Output->NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }
    if (!DreamAVResolvePplOffsets()) {
        Output->NtStatus = (ULONG)STATUS_PROCEDURE_NOT_FOUND;
        return STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(DreamAVReadProcessByte(current, g_PplProtectionOffset, &protection)) ||
        !NT_SUCCESS(DreamAVReadProcessByte(current, g_PplSignatureOffset, &oldSignature)) ||
        !NT_SUCCESS(DreamAVReadProcessByte(current, g_PplSectionSignatureOffset, &oldSection))) {
        Output->NtStatus = (ULONG)STATUS_ACCESS_VIOLATION;
        return STATUS_SUCCESS;
    }
    oldProtection = protection;

    if (Input->Enable == 0) {
        if (!g_SelfPplActive || g_SelfPplProcess != current ||
            g_SelfPplProcessId != processId ||
            g_SelfPplCreateTime != createTime) {
            Output->NtStatus = (ULONG)STATUS_INVALID_DEVICE_STATE;
            DreamAVFillSelfProtection(current, Output);
            return STATUS_SUCCESS;
        }
        status = DreamAVWriteProcessByte(current, g_PplProtectionOffset,
                                         g_SelfPplOldProtection);
        if (NT_SUCCESS(status)) {
            status = DreamAVWriteProcessByte(current, g_PplSignatureOffset,
                                             g_SelfPplOldSignature);
        }
        if (NT_SUCCESS(status)) {
            status = DreamAVWriteProcessByte(current, g_PplSectionSignatureOffset,
                                             g_SelfPplOldSectionSignature);
        }
        if (NT_SUCCESS(status)) {
            UCHAR verify;
            if (!NT_SUCCESS(DreamAVReadProcessByte(current, g_PplProtectionOffset, &verify)) ||
                verify != g_SelfPplOldProtection) {
                status = STATUS_UNSUCCESSFUL;
            }
        }
        if (!NT_SUCCESS(status)) {
            Output->NtStatus = (ULONG)status;
            DreamAVFillSelfProtection(current, Output);
            return STATUS_SUCCESS;
        }
        g_SelfPplActive = FALSE;
        g_SelfPplProcess = NULL;
        g_SelfPplProcessId = 0;
        g_SelfPplCreateTime = 0;
        DreamAVFillSelfProtection(current, Output);
        Output->NtStatus = (ULONG)STATUS_SUCCESS;
        return STATUS_SUCCESS;
    }

    if ((Input->Flags & DREAMAV_SELF_PROTECTION_FLAG_CONFIRMED) == 0) {
        Output->NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }
    if (DreamAVSelfPplRecordAlive() && g_SelfPplProcess != current) {
        Output->NtStatus = (ULONG)STATUS_DEVICE_BUSY;
        DreamAVFillSelfProtection(current, Output);
        return STATUS_SUCCESS;
    }
    if (g_SelfPplActive && g_SelfPplProcess == current &&
        g_SelfPplProcessId == processId && g_SelfPplCreateTime == createTime) {
        DreamAVFillSelfProtection(current, Output);
        Output->NtStatus = (ULONG)STATUS_SUCCESS;
        return STATUS_SUCCESS;
    }

    g_SelfPplOldProtection = oldProtection;
    g_SelfPplOldSignature = oldSignature;
    g_SelfPplOldSectionSignature = oldSection;
    status = DreamAVWriteProcessByte(current, g_PplProtectionOffset,
                                     DREAMAV_SELF_PROTECTION_LEVEL);
    if (NT_SUCCESS(status)) {
        status = DreamAVWriteProcessByte(current, g_PplSignatureOffset,
                                         DREAMAV_SELF_PROTECTION_SIGNATURE);
    }
    if (NT_SUCCESS(status)) {
        status = DreamAVWriteProcessByte(current, g_PplSectionSignatureOffset,
                                         DREAMAV_SELF_PROTECTION_SECTION_SIGNATURE);
    }
    if (NT_SUCCESS(status)) {
        UCHAR verify;
        if (!NT_SUCCESS(DreamAVReadProcessByte(current, g_PplProtectionOffset, &verify)) ||
            verify != DREAMAV_SELF_PROTECTION_LEVEL) {
            status = STATUS_UNSUCCESSFUL;
        }
    }
    if (!NT_SUCCESS(status)) {
        (VOID)DreamAVWriteProcessByte(current, g_PplProtectionOffset, oldProtection);
        (VOID)DreamAVWriteProcessByte(current, g_PplSignatureOffset, oldSignature);
        (VOID)DreamAVWriteProcessByte(current, g_PplSectionSignatureOffset, oldSection);
        Output->NtStatus = (ULONG)status;
        DreamAVFillSelfProtection(current, Output);
        return STATUS_SUCCESS;
    }

    g_SelfPplActive = TRUE;
    g_SelfPplProcess = current;
    g_SelfPplProcessId = processId;
    g_SelfPplCreateTime = createTime;
    DreamAVFillSelfProtection(current, Output);
    Output->NtStatus = (ULONG)STATUS_SUCCESS;
    return STATUS_SUCCESS;
}
