/* Retain the thread-disposition IOCTL ABI without calling private kernel code. */
#include "Driver.h"

NTSTATUS DreamAVTerminateThread(_In_ const DREAMAV_THREAD_TERMINATE_INPUT *Input,
                                _Out_ PDREAMAV_THREAD_TERMINATE_OUTPUT Output)
{
    if (Input == NULL || Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));
    Output->ProcessId = Input->ProcessId;
    Output->ThreadId = Input->ThreadId;
    Output->NtStatus = (ULONG)STATUS_NOT_SUPPORTED;
    return STATUS_SUCCESS;
}
