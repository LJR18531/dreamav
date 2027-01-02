/* Compatibility only. Do not inspect or modify private kernel structures. */
#include "Driver.h"

NTSTATUS DreamAVProcessPplInitialize(VOID) { return STATUS_SUCCESS; }
VOID DreamAVProcessPplShutdown(VOID) { }
VOID DreamAVProcessPplProcessExit(_In_ PEPROCESS Process)
{
    UNREFERENCED_PARAMETER(Process);
}

static NTSTATUS DreamAVPplUnavailable(_In_ ULONG ProcessId,
                                     _Out_ PDREAMAV_PROCESS_PPL_OUTPUT Output)
{
    RtlZeroMemory(Output, sizeof(*Output));
    Output->ProcessId = ProcessId;
    Output->NtStatus = (ULONG)STATUS_NOT_SUPPORTED;
    Output->Reason = DREAMAV_PPL_REASON_UNSUPPORTED;
    /* The legacy protocol reports semantic errors in the reply. */
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVGetProcessPpl(_In_ const DREAMAV_PROCESS_ID_INPUT *Input,
                             _Out_ PDREAMAV_PROCESS_PPL_OUTPUT Output)
{
    return DreamAVPplUnavailable(Input->ProcessId, Output);
}

NTSTATUS DreamAVSetProcessPpl(_In_ const DREAMAV_PROCESS_PPL_INPUT *Input,
                             _Out_ PDREAMAV_PROCESS_PPL_OUTPUT Output)
{
    return DreamAVPplUnavailable(Input->ProcessId, Output);
}
