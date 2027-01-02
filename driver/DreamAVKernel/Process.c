/*
 * Process creation callback. The callback can veto creation through
 * PS_CREATE_NOTIFY_INFO.CreationStatus, which is the R0 pre-execution hook
 * available without a minifilter. The driver image must be built with
 * /INTEGRITYCHECK or PsSetCreateProcessNotifyRoutineEx rejects registration.
 */
#include "Driver.h"

static OB_OPERATION_REGISTRATION g_ObjectOperations[2];
static OB_CALLBACK_REGISTRATION g_ObjectRegistration;

/* Ob 回调只允许清除 WDK 列出的权限位。 */
#define DREAMAV_PROCESS_HANDLE_STRIP_MASK ((ACCESS_MASK)( \
    0x0001u /* TERMINATE */ | 0x0002u /* CREATE_THREAD */ | \
    0x0008u /* VM_OPERATION */ | 0x0010u /* VM_READ */ | \
    0x0020u /* VM_WRITE */ | \
    0x0040u /* DUP_HANDLE */ | 0x0080u /* CREATE_PROCESS */ | \
    0x0100u /* SET_QUOTA */ | 0x0200u /* SET_INFORMATION */ | \
    0x0400u /* QUERY_INFORMATION */ | 0x0800u /* SUSPEND_RESUME */ | \
    0x1000u /* QUERY_LIMITED_INFORMATION */))
#define DREAMAV_THREAD_HANDLE_STRIP_MASK ((ACCESS_MASK)( \
    0x0001u /* TERMINATE */ | 0x0002u /* SUSPEND_RESUME */ | \
    0x0010u /* SET_CONTEXT */ | 0x0020u /* SET_INFORMATION */ | \
    0x0080u /* SET_THREAD_TOKEN */ | 0x0100u /* IMPERSONATE */ | \
    0x0200u /* DIRECT_IMPERSONATION */ | 0x0400u /* SET_LIMITED_INFORMATION */))

static BOOLEAN DreamAVIsProtectedProcess(_In_ PEPROCESS Process)
{
    PLIST_ENTRY cursor;
    BOOLEAN found = FALSE;
    DreamAVAcquireSharedLock(&g_ProtectedProcessLock);
    for (cursor = g_ProtectedProcessList.Flink;
         cursor != &g_ProtectedProcessList; cursor = cursor->Flink) {
        PDREAMAV_PROTECTED_PROCESS_ENTRY entry =
            CONTAINING_RECORD(cursor, DREAMAV_PROTECTED_PROCESS_ENTRY, List);
        if (entry->Process == Process) {
            found = TRUE;
            break;
        }
    }
    DreamAVReleaseSharedLock(&g_ProtectedProcessLock);
    return found;
}

static OB_PREOP_CALLBACK_STATUS DreamAVObjectPreOperation(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    PEPROCESS targetProcess;
    PACCESS_MASK desiredAccess;
    ACCESS_MASK stripMask;
    ACCESS_MASK originalAccess;
    ACCESS_MASK appliedMask = 0;
    BOOLEAN selfProtected;
    BOOLEAN listedProtected = FALSE;
    BOOLEAN threadGuardActive;
    BOOLEAN memoryGuardActive;
    BOOLEAN processGuardEligible;
    BOOLEAN threadHandleGuardEligible;
    BOOLEAN memoryGuardEligible;
    BOOLEAN remoteThreadStripped = FALSE;
    BOOLEAN threadHandleStripped = FALSE;
    BOOLEAN memoryGuardObserved = FALSE;
    BOOLEAN memoryGuardStripped = FALSE;
    ULONG targetType;
    ULONG operation;
    ULONG targetPid;

    UNREFERENCED_PARAMETER(RegistrationContext);
    if (OperationInformation->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }

    if (OperationInformation->ObjectType == *PsProcessType) {
        targetProcess = (PEPROCESS)OperationInformation->Object;
        stripMask = DREAMAV_PROCESS_HANDLE_STRIP_MASK;
        targetType = DREAMAV_HANDLE_TARGET_PROCESS;
    } else if (OperationInformation->ObjectType == *PsThreadType) {
        targetProcess = PsGetThreadProcess((PETHREAD)OperationInformation->Object);
        stripMask = DREAMAV_THREAD_HANDLE_STRIP_MASK;
        targetType = DREAMAV_HANDLE_TARGET_THREAD;
    } else {
        return OB_PREOP_SUCCESS;
    }
    selfProtected = DreamAVIsKernelSelfProtectedProcess(targetProcess);
    threadGuardActive = DreamAVThreadGuardActive();
    memoryGuardActive = DreamAVMemoryGuardActive();
    processGuardEligible = (targetType == DREAMAV_HANDLE_TARGET_PROCESS) && threadGuardActive;
    threadHandleGuardEligible = (targetType == DREAMAV_HANDLE_TARGET_THREAD) && threadGuardActive;
    memoryGuardEligible = (targetType == DREAMAV_HANDLE_TARGET_PROCESS) && memoryGuardActive;
    if (!selfProtected && !processGuardEligible && !threadHandleGuardEligible &&
        !memoryGuardEligible &&
        InterlockedCompareExchange((volatile LONG *)&g_ProtectionMode, 0, 0) !=
            DREAMAV_PROTECTION_ENABLED) {
        return OB_PREOP_SUCCESS;
    }
    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        if (targetProcess == PsGetCurrentProcess()) {
            return OB_PREOP_SUCCESS;
        }
        desiredAccess = &OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;
        originalAccess =
            OperationInformation->Parameters->CreateHandleInformation.OriginalDesiredAccess;
        operation = DREAMAV_HANDLE_OP_CREATE;
    } else if (OperationInformation->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        POB_PRE_DUPLICATE_HANDLE_INFORMATION duplicate =
            &OperationInformation->Parameters->DuplicateHandleInformation;
        if (targetProcess == duplicate->TargetProcess) {
            return OB_PREOP_SUCCESS;
        }
        desiredAccess = &duplicate->DesiredAccess;
        originalAccess = duplicate->OriginalDesiredAccess;
        operation = DREAMAV_HANDLE_OP_DUPLICATE;
    } else {
        return OB_PREOP_SUCCESS;
    }
    if (InterlockedCompareExchange((volatile LONG *)&g_ProtectionMode, 0, 0) ==
        DREAMAV_PROTECTION_ENABLED) {
        listedProtected = DreamAVIsProtectedProcess(targetProcess);
    }
    if ((*desiredAccess & stripMask) != 0 && (selfProtected || listedProtected)) {
        appliedMask = *desiredAccess & stripMask;
        *desiredAccess &= ~stripMask;
        InterlockedIncrement(&g_HandleAccessReduced);
    }
    /* Opt-in remote-thread guard 2.0 (0.15.0):
     * - cross-process process handles lose PROCESS_CREATE_THREAD (0x0002);
     * - cross-process thread handles lose control-write rights (context,
     *   suspend, terminate, impersonation, set-information) so APC/context
     *   hijacking cannot be reached through newly opened or duplicated handles.
     * Already opened handles are unaffected; this is a policy boundary, not a
     * retroactive revocation. */
    if (processGuardEligible && (*desiredAccess & 0x0002u) != 0) {
        appliedMask |= 0x0002u;
        *desiredAccess &= ~0x0002u;
        remoteThreadStripped = TRUE;
        DreamAVThreadGuardNoteReduced();
    }
    if (threadHandleGuardEligible) {
        ACCESS_MASK guardBits = *desiredAccess & DREAMAV_THREAD_HANDLE_STRIP_MASK;
        if (guardBits != 0) {
            appliedMask |= guardBits;
            *desiredAccess &= ~guardBits;
            threadHandleStripped = TRUE;
            DreamAVThreadGuardNoteThreadReduced();
        }
    }
    /* Opt-in kernel memory write guard (0.18.0): cross-process process
     * handles with PROCESS_VM_OPERATION (0x0008) or PROCESS_VM_WRITE (0x0020)
     * are audited in monitor mode and stripped before handle creation in
     * block mode. Self-target opens are already exempt above; kernel handles
     * and already-open handles are outside this callback. */
    if (memoryGuardEligible) {
        ACCESS_MASK memoryBits = *desiredAccess & DREAMAV_MEMORY_GUARD_ACCESS_MASK;
        if (memoryBits != 0) {
            memoryGuardObserved = TRUE;
            DreamAVMemoryGuardNoteObserved();
            if (DreamAVMemoryGuardMode() == DREAMAV_MEMORY_GUARD_BLOCK) {
                appliedMask |= memoryBits;
                *desiredAccess &= ~memoryBits;
                memoryGuardStripped = TRUE;
                DreamAVMemoryGuardNoteReduced();
            }
        }
    }
    if (appliedMask != 0 || memoryGuardObserved) {
        targetPid = (ULONG)(ULONG_PTR)PsGetProcessId(targetProcess);
        DreamAVHandleAuditPush(
            targetType, operation, targetPid, originalAccess, *desiredAccess,
            (selfProtected ? DREAMAV_HANDLE_FLAG_SELF_PROTECTED : 0u) |
            (listedProtected ? DREAMAV_HANDLE_FLAG_PROTECTED_LIST : 0u) |
            (remoteThreadStripped ? DREAMAV_HANDLE_FLAG_REMOTE_THREAD_GUARD : 0u) |
            (threadHandleStripped ? DREAMAV_HANDLE_FLAG_THREAD_HANDLE_GUARD : 0u) |
            (memoryGuardObserved ? DREAMAV_HANDLE_FLAG_MEMORY_GUARD : 0u) |
            (memoryGuardStripped ? DREAMAV_HANDLE_FLAG_MEMORY_GUARD_BLOCKED : 0u));
    }
    return OB_PREOP_SUCCESS;
}

NTSTATUS DreamAVObjectInitialize(VOID)
{
    NTSTATUS status;
    RtlZeroMemory(g_ObjectOperations, sizeof(g_ObjectOperations));
    RtlZeroMemory(&g_ObjectRegistration, sizeof(g_ObjectRegistration));

    g_ObjectOperations[0].ObjectType = PsProcessType;
    g_ObjectOperations[0].Operations = OB_OPERATION_HANDLE_CREATE |
                                       OB_OPERATION_HANDLE_DUPLICATE;
    g_ObjectOperations[0].PreOperation = DreamAVObjectPreOperation;
    g_ObjectOperations[1].ObjectType = PsThreadType;
    g_ObjectOperations[1].Operations = OB_OPERATION_HANDLE_CREATE |
                                       OB_OPERATION_HANDLE_DUPLICATE;
    g_ObjectOperations[1].PreOperation = DreamAVObjectPreOperation;

    RtlInitUnicodeString(&g_ObjectRegistration.Altitude, L"385201.132");
    g_ObjectRegistration.Version = OB_FLT_REGISTRATION_VERSION;
    g_ObjectRegistration.OperationRegistrationCount = RTL_NUMBER_OF(g_ObjectOperations);
    g_ObjectRegistration.OperationRegistration = g_ObjectOperations;

    status = ObRegisterCallbacks(&g_ObjectRegistration, &g_ObjectCallbackHandle);
    g_ObjectCallbackStatus = status;
    if (NT_SUCCESS(status)) {
        g_ObjectCallbacksRegistered = TRUE;
    } else {
        g_ObjectCallbackHandle = NULL;
    }
    return status;
}

VOID DreamAVObjectShutdown(VOID)
{
    if (g_ObjectCallbackHandle != NULL) {
        ObUnRegisterCallbacks(g_ObjectCallbackHandle);
        g_ObjectCallbackHandle = NULL;
        g_ObjectCallbacksRegistered = FALSE;
    }
}

static VOID DreamAVStripDosPrefix(_Inout_ PUNICODE_STRING Path)
{
    UNICODE_STRING prefix;
    RtlInitUnicodeString(&prefix, L"\\??\\");
    if (Path->Length >= prefix.Length && RtlPrefixUnicodeString(&prefix, Path, TRUE)) {
        Path->Buffer += prefix.Length / sizeof(WCHAR);
        Path->Length = (USHORT)(Path->Length - prefix.Length);
        Path->MaximumLength = (USHORT)(Path->MaximumLength - prefix.Length);
    }
}

static BOOLEAN DreamAVCopyCountedString(_Out_writes_(Cch) PWCHAR Destination, _In_ ULONG Cch,
                                        _In_ PCUNICODE_STRING Source, _Out_ PUNICODE_STRING Result)
{
    ULONG chars;
    RtlZeroMemory(Result, sizeof(*Result));
    if (Source == NULL || Source->Buffer == NULL || Cch == 0) {
        return FALSE;
    }
    chars = Source->Length / sizeof(WCHAR);
    if (chars >= Cch) {
        chars = Cch - 1;
    }
    if (chars != 0) {
        RtlCopyMemory(Destination, Source->Buffer, chars * sizeof(WCHAR));
    }
    Destination[chars] = L'\0';
    Result->Buffer = Destination;
    Result->Length = (USHORT)(chars * sizeof(WCHAR));
    Result->MaximumLength = (USHORT)(Cch * sizeof(WCHAR));
    return chars != 0;
}

static BOOLEAN DreamAVGetDosImagePath(_In_ PPS_CREATE_NOTIFY_INFO CreateInfo,
                                      _Out_writes_(Cch) PWCHAR Buffer, _In_ ULONG Cch,
                                      _Out_ PUNICODE_STRING Path)
{
    POBJECT_NAME_INFORMATION dosInfo = NULL;
    BOOLEAN copied = FALSE;
    if (CreateInfo != NULL && CreateInfo->FileObject != NULL &&
        NT_SUCCESS(IoQueryFileDosDeviceName(CreateInfo->FileObject, &dosInfo)) &&
        dosInfo != NULL) {
        DreamAVStripDosPrefix(&dosInfo->Name);
        copied = DreamAVCopyCountedString(Buffer, Cch, &dosInfo->Name, Path);
        ExFreePool(dosInfo);
    }
    if (!copied && CreateInfo != NULL) {
        copied = DreamAVCopyCountedString(Buffer, Cch, CreateInfo->ImageFileName, Path);
    }
    return copied;
}

static VOID DreamAVProcessNotify(_In_ PEPROCESS Process, _In_ HANDLE ProcessId,
                                 _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    PWCHAR imageBuffer;
    UNICODE_STRING imagePath;
    ULONG action = DREAMAV_ACTION_OBSERVED;
    BOOLEAN knownPath = FALSE;

    if (CreateInfo == NULL) {
        DreamAVQueueEvent(DREAMAV_EVENT_PROCESS_EXIT, DREAMAV_ACTION_OBSERVED,
                          (ULONG)(ULONG_PTR)ProcessId, 0, NULL, NULL, NULL);
        DreamAVProcessQueuePush(DREAMAV_ACTION_OBSERVED, (ULONG)(ULONG_PTR)ProcessId, 0,
                                NULL, NULL, DREAMAV_PROCESS_FLAG_EXIT);
        DreamAVRemoveProtectedProcess(Process);
        DreamAVKernelSelfProtectionProcessExit(Process);
        DreamAVProcessPplProcessExit(Process);
        return;
    }

    RtlZeroMemory(&imagePath, sizeof(imagePath));
    /* Keep the down-level allocator; initialize explicitly on all Win10 builds. */
    imageBuffer = (PWCHAR)ExAllocatePoolUninitialized(
        NonPagedPoolNx, DREAMAV_MAX_PROCESS_CHARS * sizeof(WCHAR), DREAMAV_TAG);
    if (imageBuffer != NULL) {
        RtlZeroMemory(imageBuffer, DREAMAV_MAX_PROCESS_CHARS * sizeof(WCHAR));
        knownPath = DreamAVGetDosImagePath(CreateInfo, imageBuffer,
                                           DREAMAV_MAX_PROCESS_CHARS, &imagePath);
    }

    if ((ULONG)InterlockedCompareExchange((volatile LONG *)&g_Mode, 0, 0) ==
            DREAMAV_MODE_BLOCK && knownPath && DreamAVIsProcessBlocked(&imagePath)) {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        action = DREAMAV_ACTION_BLOCKED;
        InterlockedIncrement(&g_ProcessBlocked);
    }

    DreamAVQueueEvent(DREAMAV_EVENT_PROCESS, action,
                      (ULONG)(ULONG_PTR)ProcessId,
                      (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId,
                      knownPath ? &imagePath : CreateInfo->ImageFileName,
                      NULL, NULL);
    /* Preserve the real command line for the R3 system-callback bridge. */
    DreamAVProcessQueuePush(action, (ULONG)(ULONG_PTR)ProcessId,
                            (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId,
                            knownPath ? &imagePath : CreateInfo->ImageFileName,
                            CreateInfo->CommandLine, 0);
    if (imageBuffer != NULL) {
        ExFreePoolWithTag(imageBuffer, DREAMAV_TAG);
    }
}

NTSTATUS DreamAVProcessInitialize(VOID)
{
    NTSTATUS status = PsSetCreateProcessNotifyRoutineEx(DreamAVProcessNotify, FALSE);
    if (NT_SUCCESS(status)) {
        g_ProcessRegistered = TRUE;
    }
    return status;
}

VOID DreamAVProcessShutdown(VOID)
{
    if (g_ProcessRegistered) {
        PsSetCreateProcessNotifyRoutineEx(DreamAVProcessNotify, TRUE);
        g_ProcessRegistered = FALSE;
    }
}
