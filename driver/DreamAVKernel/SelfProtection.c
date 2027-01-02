#include "Driver.h"

/*
 * Kernel-level self-protection (0.13.16).
 *
 * Unlike the old self-PPL experiment this does not patch private EPROCESS
 * fields and does not touch PatchGuard-protected structures. Instead it makes
 * the Guard process a sticky anchor in R0:
 *   - process/thread object callbacks strip terminate/suspend/VM_WRITE/
 *     CREATE_THREAD/SET_INFORMATION access for every other process;
 *   - the anchor stays protected even if the generic protected-process list
 *     or protection mode is changed;
 *   - destructive control IOCTLs (clear lists, disable mode, change policy,
 *     terminate via driver, etc.) are refused for every process except the
 *     anchor while protection is active.
 *
 * Do not change the unload entry point at runtime. The I/O manager does not
 * take our private lock when it reads that pointer. Normal unload releases
 * the anchor after callbacks have drained.
 */

static EX_PUSH_LOCK g_KernelSelfLock;
static PEPROCESS g_KernelSelfProcess = NULL;
static HANDLE g_KernelSelfProcessId = NULL;
static volatile LONG g_KernelSelfActive = 0;
static volatile LONG g_KernelSelfControlRejected = 0;
static volatile LONG g_KernelSelfEnableRejected = 0;
static volatile LONG g_KernelSelfRegistryBlocked = 0;

VOID DreamAVKernelSelfProtectionInitialize(VOID)
{
    ExInitializePushLock(&g_KernelSelfLock);
    g_KernelSelfProcess = NULL;
    g_KernelSelfProcessId = NULL;
    InterlockedExchange(&g_KernelSelfActive, 0);
    InterlockedExchange(&g_KernelSelfControlRejected, 0);
    InterlockedExchange(&g_KernelSelfEnableRejected, 0);
    InterlockedExchange(&g_KernelSelfRegistryBlocked, 0);
}

VOID DreamAVKernelSelfProtectionShutdown(VOID)
{
    PEPROCESS anchor = NULL;

    DreamAVAcquireExclusiveLock(&g_KernelSelfLock);
    if (InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) != 0) {
        anchor = g_KernelSelfProcess;
        g_KernelSelfProcess = NULL;
        g_KernelSelfProcessId = NULL;
        InterlockedExchange(&g_KernelSelfActive, 0);
    }
    DreamAVReleaseExclusiveLock(&g_KernelSelfLock);

    if (anchor != NULL) {
        ObDereferenceObject(anchor);
    }
}

BOOLEAN DreamAVIsKernelSelfProtectedProcess(_In_opt_ PEPROCESS Process)
{
    BOOLEAN isProtected = FALSE;

    if (Process == NULL ||
        InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) == 0) {
        return FALSE;
    }
    DreamAVAcquireSharedLock(&g_KernelSelfLock);
    if (InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) != 0 &&
        g_KernelSelfProcess == Process) {
        isProtected = TRUE;
    }
    DreamAVReleaseSharedLock(&g_KernelSelfLock);
    return isProtected;
}

BOOLEAN DreamAVKernelSelfProtectionActive(VOID)
{
    return InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) != 0;
}

BOOLEAN DreamAVKernelSelfProtectionCurrentAnchor(VOID)
{
    BOOLEAN anchor = FALSE;
    if (!DreamAVKernelSelfProtectionActive()) {
        return FALSE;
    }
    DreamAVAcquireSharedLock(&g_KernelSelfLock);
    if (InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) != 0 &&
        g_KernelSelfProcess != NULL &&
        g_KernelSelfProcess == PsGetCurrentProcess()) {
        anchor = TRUE;
    }
    DreamAVReleaseSharedLock(&g_KernelSelfLock);
    return anchor;
}

VOID DreamAVKernelSelfProtectionNoteRegistryBlock(VOID)
{
    InterlockedIncrement(&g_KernelSelfRegistryBlocked);
}

BOOLEAN DreamAVKernelSelfProtectionDenied(VOID)
{
    BOOLEAN denied = FALSE;

    if (InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) == 0) {
        return FALSE;
    }
    DreamAVAcquireSharedLock(&g_KernelSelfLock);
    if (InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) != 0 &&
        g_KernelSelfProcess != NULL &&
        g_KernelSelfProcess != PsGetCurrentProcess()) {
        denied = TRUE;
        InterlockedIncrement(&g_KernelSelfControlRejected);
    }
    DreamAVReleaseSharedLock(&g_KernelSelfLock);
    return denied;
}

VOID DreamAVKernelSelfProtectionProcessExit(_In_ PEPROCESS Process)
{
    PEPROCESS anchor = NULL;

    if (Process == NULL ||
        InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) == 0) {
        return;
    }
    DreamAVAcquireExclusiveLock(&g_KernelSelfLock);
    if (InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) != 0 &&
        g_KernelSelfProcess == Process) {
        anchor = g_KernelSelfProcess;
        g_KernelSelfProcess = NULL;
        g_KernelSelfProcessId = NULL;
        InterlockedExchange(&g_KernelSelfActive, 0);
    }
    DreamAVReleaseExclusiveLock(&g_KernelSelfLock);

    if (anchor != NULL) {
        if (DreamAVGetProtectedProcessCount() == 0) {
            InterlockedExchange((volatile LONG *)&g_ProtectionMode,
                                (LONG)DREAMAV_PROTECTION_DISABLED);
        }
        ObDereferenceObject(anchor);
    }
}

NTSTATUS DreamAVGetKernelSelfProtection(
    _Out_ PDREAMAV_KERNEL_SELF_PROTECTION_OUTPUT Output)
{
    LONG active;

    if (Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));
    Output->CallbackStatus = (ULONG)g_ObjectCallbackStatus;
    Output->HandleAccessReduced =
        (ULONG)InterlockedCompareExchange(&g_HandleAccessReduced, 0, 0);
    Output->ControlRejected =
        (ULONG)InterlockedCompareExchange(&g_KernelSelfControlRejected, 0, 0);
    Output->EnableRejected =
        (ULONG)InterlockedCompareExchange(&g_KernelSelfEnableRejected, 0, 0);
    Output->RegistryBlocked =
        (ULONG)InterlockedCompareExchange(&g_KernelSelfRegistryBlocked, 0, 0);
    Output->ProtectionMode =
        (ULONG)InterlockedCompareExchange((volatile LONG *)&g_ProtectionMode, 0, 0);

    DreamAVAcquireSharedLock(&g_KernelSelfLock);
    active = InterlockedCompareExchange(&g_KernelSelfActive, 0, 0);
    Output->Active = active != 0 ? 1u : 0u;
    if (active != 0) {
        Output->ProcessId = (ULONG)(ULONG_PTR)g_KernelSelfProcessId;
        Output->SelfProtected =
            (g_ObjectCallbacksRegistered && g_ObjectCallbackHandle != NULL) ? 1u : 0u;
        Output->ControlLocked = 1u;
        Output->UnloadLocked = 0; /* ABI field retained; no unload interlock. */
    }
    DreamAVReleaseSharedLock(&g_KernelSelfLock);

    Output->ProtectedProcesses = DreamAVGetProtectedProcessCount();
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVSetKernelSelfProtection(
    _In_ const DREAMAV_KERNEL_SELF_PROTECTION_INPUT *Input,
    _Out_ PDREAMAV_KERNEL_SELF_PROTECTION_OUTPUT Output)
{
    NTSTATUS status = STATUS_SUCCESS;
    PEPROCESS process = NULL;
    HANDLE currentId = PsGetCurrentProcessId();

    if (Input == NULL || Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Input->Enable != 0) {
        if ((Input->Flags & DREAMAV_KERNEL_SELF_FLAG_CONFIRMED) == 0) {
            status = STATUS_INVALID_PARAMETER;
            goto Done;
        }
        if (!g_ObjectCallbacksRegistered || g_ObjectCallbackHandle == NULL) {
            status = (g_ObjectCallbackStatus == STATUS_SUCCESS)
                         ? STATUS_NOT_SUPPORTED
                         : g_ObjectCallbackStatus;
            goto Done;
        }
        status = PsLookupProcessByProcessId(currentId, &process);
        if (!NT_SUCCESS(status)) {
            goto Done;
        }
        if (process == PsInitialSystemProcess) {
            status = STATUS_INVALID_PARAMETER;
            goto Done;
        }

        DreamAVAcquireExclusiveLock(&g_KernelSelfLock);
        if (InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) != 0) {
            if (g_KernelSelfProcess == process) {
                /* Idempotent re-enable from the anchor itself. */
                DreamAVReleaseExclusiveLock(&g_KernelSelfLock);
                status = STATUS_SUCCESS;
                goto Done;
            }
            InterlockedIncrement(&g_KernelSelfEnableRejected);
            DreamAVReleaseExclusiveLock(&g_KernelSelfLock);
            status = STATUS_ACCESS_DENIED;
            goto Done;
        }
        DreamAVReleaseExclusiveLock(&g_KernelSelfLock);

        status = DreamAVAddProtectedProcess(currentId);
        if (!NT_SUCCESS(status)) {
            goto Done;
        }

        DreamAVAcquireExclusiveLock(&g_KernelSelfLock);
        if (InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) != 0) {
            if (g_KernelSelfProcess == process) {
                DreamAVReleaseExclusiveLock(&g_KernelSelfLock);
                status = STATUS_SUCCESS;
                goto Done;
            }
            InterlockedIncrement(&g_KernelSelfEnableRejected);
            DreamAVReleaseExclusiveLock(&g_KernelSelfLock);
            DreamAVRemoveProtectedProcess(process);
            status = STATUS_ACCESS_DENIED;
            goto Done;
        }
        g_KernelSelfProcess = process;
        g_KernelSelfProcessId = currentId;
        process = NULL; /* reference transferred to the anchor slot */
        InterlockedExchange(&g_KernelSelfActive, 1);
        DreamAVReleaseExclusiveLock(&g_KernelSelfLock);
        InterlockedExchange((volatile LONG *)&g_ProtectionMode,
                            (LONG)DREAMAV_PROTECTION_ENABLED);
        status = STATUS_SUCCESS;
    } else {
        PEPROCESS anchor = NULL;

        DreamAVAcquireExclusiveLock(&g_KernelSelfLock);
        if (InterlockedCompareExchange(&g_KernelSelfActive, 0, 0) != 0) {
            if (g_KernelSelfProcess != PsGetCurrentProcess()) {
                InterlockedIncrement(&g_KernelSelfControlRejected);
                DreamAVReleaseExclusiveLock(&g_KernelSelfLock);
                status = STATUS_ACCESS_DENIED;
                goto Done;
            }
            anchor = g_KernelSelfProcess;
            g_KernelSelfProcess = NULL;
            g_KernelSelfProcessId = NULL;
            InterlockedExchange(&g_KernelSelfActive, 0);
        }
        DreamAVReleaseExclusiveLock(&g_KernelSelfLock);

        if (anchor != NULL) {
            DreamAVRemoveProtectedProcess(anchor);
            if (DreamAVGetProtectedProcessCount() == 0) {
                InterlockedExchange((volatile LONG *)&g_ProtectionMode,
                                    (LONG)DREAMAV_PROTECTION_DISABLED);
            }
            ObDereferenceObject(anchor);
        }
        status = STATUS_SUCCESS;
    }

Done:
    if (process != NULL) {
        ObDereferenceObject(process);
    }
    DreamAVGetKernelSelfProtection(Output);
    return status;
}

/* Legacy self-PPL ABI is intentionally kept as an explicit stub: 0.13.15+
 * no longer patches EPROCESS fields or calls unofficial kernel routines. */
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
    UNREFERENCED_PARAMETER(Input);
    if (Output == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Output, sizeof(*Output));
    Output->ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    Output->Applied = 0;
    Output->NtStatus = (ULONG)STATUS_NOT_SUPPORTED;
    return STATUS_SUCCESS;
}
