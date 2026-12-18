/*
 * Kernel thread termination for the process-protection surface.
 *
 * The target is selected by PID + thread ID, and optional process/thread
 * creation timestamps bind the request to the observed object instances. A
 * thread is only terminated after confirming that it belongs to the resolved
 * process; this prevents a recycled PID/TID pair from hitting an unrelated
 * process.
 *
 * This is an explicit administrator-only control operation, not a detection
 * callback. Consumer policy decides when to call it.
 */
#include "Driver.h"
#include <ntimage.h>

NTKERNELAPI
PVOID
RtlPcToFileHeader(
    _In_ PVOID PcValue,
    _Out_ PVOID *BaseOfImage
    );

NTKERNELAPI
PIMAGE_NT_HEADERS
RtlImageNtHeader(
    _In_ PVOID Base
    );

#define DREAMAV_THREAD_TERMINATE 0x0001u
#define DREAMAV_THREAD_SCAN_MAX_BYTES 0x240u
#define DREAMAV_THREAD_CALL_MAX_DELTA 0x400000u

#ifndef STATUS_THREAD_IS_TERMINATING
#define STATUS_THREAD_IS_TERMINATING ((NTSTATUS)0xC000004Bu)
#endif
#ifndef STATUS_PROCESS_IS_TERMINATING
#define STATUS_PROCESS_IS_TERMINATING ((NTSTATUS)0xC000010Au)
#endif

typedef NTSTATUS (NTAPI *DREAMAV_PSP_TERMINATE_THREAD_FN)(
    _In_ PETHREAD Thread,
    _In_ NTSTATUS ExitStatus,
    _In_ BOOLEAN SelfTerminate,
    _In_opt_ PVOID Reserved);

static BOOLEAN DreamAVHasSelfTerminateHint(_In_reads_bytes_(Offset) const UCHAR *Routine,
                                           _In_ ULONG Offset)
{
    ULONG start = Offset > 48u ? Offset - 48u : 0u;
    ULONG index;

    for (index = start; index < Offset; index++) {
        if (index + 3u <= Offset && Routine[index] == 0x41u &&
            Routine[index + 1u] == 0xB0u && Routine[index + 2u] == 0x01u) {
            return TRUE;
        }
        if (index + 6u <= Offset && Routine[index] == 0x41u &&
            Routine[index + 1u] == 0xB8u && Routine[index + 2u] == 0x01u &&
            Routine[index + 3u] == 0x00u && Routine[index + 4u] == 0x00u &&
            Routine[index + 5u] == 0x00u) {
            return TRUE;
        }
    }
    return FALSE;
}

/*
 * Some Windows builds do not export Zw/NtTerminateThread. PsTerminateSystemThread
 * is exported and historically calls the private PspTerminateThreadByPointer
 * with SelfTerminate=TRUE. Resolve that private routine by scanning the exported
 * wrapper for a near CALL preceded by the r8=1 setup, then require both the
 * wrapper and the candidate to belong to the same kernel image.
 *
 * This is intentionally narrow and version-dependent: if the pattern or image
 * validation fails, the IOCTL reports unsupported instead of guessing a target.
 */
static DREAMAV_PSP_TERMINATE_THREAD_FN DreamAVResolvePspTerminateThread(VOID)
{
    static DREAMAV_PSP_TERMINATE_THREAD_FN cached = NULL;
    static BOOLEAN attempted = FALSE;
    UNICODE_STRING routineName;
    PUCHAR routine;
    PVOID routineBase = NULL;
    PIMAGE_NT_HEADERS headers;
    ULONG imageSize;
    PUCHAR candidate = NULL;

    if (attempted) {
        return cached;
    }
    attempted = TRUE;

    RtlInitUnicodeString(&routineName, L"PsTerminateSystemThread");
    routine = (PUCHAR)MmGetSystemRoutineAddress(&routineName);
    if (routine == NULL ||
        RtlPcToFileHeader(routine, &routineBase) == NULL ||
        routineBase == NULL) {
        return NULL;
    }
    headers = RtlImageNtHeader(routineBase);
    if (headers == NULL) {
        return NULL;
    }
    imageSize = headers->OptionalHeader.SizeOfImage;
    if (imageSize < DREAMAV_THREAD_SCAN_MAX_BYTES) {
        return NULL;
    }

    {
        ULONG offset;
        for (offset = 0; offset + 5u < DREAMAV_THREAD_SCAN_MAX_BYTES; offset++) {
            LONG displacement;
            PUCHAR target;
            PVOID targetBase = NULL;

            if (routine[offset] == 0xC3u || routine[offset] == 0xCCu) {
                break;
            }
            if (routine[offset] != 0xE8u ||
                !DreamAVHasSelfTerminateHint(routine, offset)) {
                continue;
            }
            RtlCopyMemory(&displacement, routine + offset + 1u,
                          sizeof(displacement));
            target = routine + offset + 5u + displacement;
            if ((ULONG_PTR)target < (ULONG_PTR)routineBase ||
                (ULONG_PTR)target >= (ULONG_PTR)routineBase + imageSize ||
                !MmIsAddressValid(target)) {
                continue;
            }
            if (RtlPcToFileHeader(target, &targetBase) == NULL ||
                targetBase != routineBase ||
                target[0] == 0xCCu || target[0] == 0xC3u) {
                continue;
            }
            candidate = target;
            break;
        }
    }

    cached = (DREAMAV_PSP_TERMINATE_THREAD_FN)candidate;
    return cached;
}

NTSTATUS DreamAVTerminateThread(_In_ const DREAMAV_THREAD_TERMINATE_INPUT *Input,
                                _Out_ PDREAMAV_THREAD_TERMINATE_OUTPUT Output)
{
    NTSTATUS status = STATUS_SUCCESS;
    NTSTATUS terminateStatus = STATUS_SUCCESS;
    PEPROCESS process = NULL;
    PETHREAD thread = NULL;
    DREAMAV_PSP_TERMINATE_THREAD_FN terminate;

    if (Input == NULL || Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));
    Output->ProcessId = Input->ProcessId;
    Output->ThreadId = Input->ThreadId;

    if (Input->ProcessId == 0 || Input->ProcessId == 4 ||
        Input->ThreadId == 0 ||
        Input->ProcessId == (ULONG)(ULONG_PTR)PsGetCurrentProcessId() ||
        Input->ThreadId == (ULONG)(ULONG_PTR)PsGetCurrentThreadId()) {
        Output->NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }

    status = PsLookupProcessByProcessId(
        (HANDLE)(ULONG_PTR)Input->ProcessId, &process);
    if (!NT_SUCCESS(status)) {
        Output->NtStatus = (ULONG)status;
        return STATUS_SUCCESS;
    }
    if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
        Output->NtStatus = (ULONG)STATUS_PROCESS_IS_TERMINATING;
        ObDereferenceObject(process);
        return STATUS_SUCCESS;
    }
    if (Input->ProcessCreateTime != 0 &&
        (ULONG64)PsGetProcessCreateTimeQuadPart(process) !=
            Input->ProcessCreateTime) {
        Output->NtStatus = (ULONG)STATUS_NOT_FOUND;
        ObDereferenceObject(process);
        return STATUS_SUCCESS;
    }

    status = PsLookupThreadByThreadId(
        (HANDLE)(ULONG_PTR)Input->ThreadId, &thread);
    if (!NT_SUCCESS(status)) {
        Output->NtStatus = (ULONG)status;
        ObDereferenceObject(process);
        return STATUS_SUCCESS;
    }
    if (PsGetThreadProcess(thread) != process ||
        (ULONG)(ULONG_PTR)PsGetThreadId(thread) != Input->ThreadId) {
        Output->NtStatus = (ULONG)STATUS_NOT_FOUND;
        ObDereferenceObject(thread);
        ObDereferenceObject(process);
        return STATUS_SUCCESS;
    }
    if (Input->ThreadCreateTime != 0 &&
        (ULONG64)PsGetThreadCreateTime(thread) != Input->ThreadCreateTime) {
        Output->NtStatus = (ULONG)STATUS_NOT_FOUND;
        ObDereferenceObject(thread);
        ObDereferenceObject(process);
        return STATUS_SUCCESS;
    }
    if (PsGetThreadExitStatus(thread) != STATUS_PENDING) {
        Output->NtStatus = (ULONG)STATUS_THREAD_IS_TERMINATING;
        ObDereferenceObject(thread);
        ObDereferenceObject(process);
        return STATUS_SUCCESS;
    }

    terminate = DreamAVResolvePspTerminateThread();
    if (terminate == NULL) {
        Output->NtStatus = (ULONG)STATUS_PROCEDURE_NOT_FOUND;
        ObDereferenceObject(thread);
        ObDereferenceObject(process);
        return STATUS_SUCCESS;
    }

    terminateStatus = terminate(thread, DREAMAV_EXIT_THREAD_BLOCKED, FALSE, NULL);
    Output->NtStatus = (ULONG)terminateStatus;
    Output->Terminated = (NT_SUCCESS(terminateStatus) ||
                          terminateStatus == STATUS_THREAD_IS_TERMINATING ||
                          terminateStatus == STATUS_PROCESS_IS_TERMINATING)
                             ? 1u : 0u;

    ObDereferenceObject(thread);
    ObDereferenceObject(process);
    return STATUS_SUCCESS;
}
