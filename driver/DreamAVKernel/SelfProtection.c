/* Preserve the legacy self-protection IOCTL ABI without modifying EPROCESS. */
#include "Driver.h"

NTSTATUS DreamAVGetSelfProtection(_Out_ PDREAMAV_SELF_PROTECTION_OUTPUT Output)
{
    if (Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));
    Output->ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    Output->NtStatus = (ULONG)STATUS_NOT_SUPPORTED;
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVSetSelfProtection(_In_ const DREAMAV_SELF_PROTECTION_INPUT *Input,
                                  _Out_ PDREAMAV_SELF_PROTECTION_OUTPUT Output)
{
    if (Input == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    return DreamAVGetSelfProtection(Output);
}
