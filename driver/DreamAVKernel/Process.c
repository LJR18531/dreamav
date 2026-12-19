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
    BOOLEAN selfProtected;

    UNREFERENCED_PARAMETER(RegistrationContext);
    if (OperationInformation->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }

    if (OperationInformation->ObjectType == *PsProcessType) {
        targetProcess = (PEPROCESS)OperationInformation->Object;
        stripMask = DREAMAV_PROCESS_HANDLE_STRIP_MASK;
    } else if (OperationInformation->ObjectType == *PsThreadType) {
        targetProcess = PsGetThreadProcess((PETHREAD)OperationInformation->Object);
        stripMask = DREAMAV_THREAD_HANDLE_STRIP_MASK;
    } else {
        return OB_PREOP_SUCCESS;
    }
    selfProtected = DreamAVIsKernelSelfProtectedProcess(targetProcess);
    if (!selfProtected &&
        InterlockedCompareExchange((volatile LONG *)&g_ProtectionMode, 0, 0) !=
            DREAMAV_PROTECTION_ENABLED) {
        return OB_PREOP_SUCCESS;
    }
    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        if (targetProcess == PsGetCurrentProcess()) {
            return OB_PREOP_SUCCESS;
        }
        desiredAccess = &OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;
    } else if (OperationInformation->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        POB_PRE_DUPLICATE_HANDLE_INFORMATION duplicate =
            &OperationInformation->Parameters->DuplicateHandleInformation;
        if (targetProcess == duplicate->TargetProcess) {
            return OB_PREOP_SUCCESS;
        }
        desiredAccess = &duplicate->DesiredAccess;
    } else {
        return OB_PREOP_SUCCESS;
    }
    if ((*desiredAccess & stripMask) != 0 &&
        (selfProtected || DreamAVIsProtectedProcess(targetProcess))) {
        *desiredAccess &= ~stripMask;
        InterlockedIncrement(&g_HandleAccessReduced);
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
    WCHAR imageBuffer[DREAMAV_MAX_PROCESS_CHARS];
    UNICODE_STRING imagePath;
    ULONG action = DREAMAV_ACTION_OBSERVED;
    BOOLEAN knownPath;

    if (CreateInfo == NULL) {
        DreamAVQueueEvent(DREAMAV_EVENT_PROCESS_EXIT, DREAMAV_ACTION_OBSERVED,
                          (ULONG)(ULONG_PTR)ProcessId, 0, NULL, NULL, NULL);
        DreamAVRemoveProtectedProcess(Process);
        DreamAVKernelSelfProtectionProcessExit(Process);
        DreamAVProcessPplProcessExit(Process);
        return;
    }

    knownPath = DreamAVGetDosImagePath(CreateInfo, imageBuffer, RTL_NUMBER_OF(imageBuffer),
                                       &imagePath);

    if (g_Mode == DREAMAV_MODE_BLOCK && knownPath && DreamAVIsProcessBlocked(&imagePath)) {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        action = DREAMAV_ACTION_BLOCKED;
        InterlockedIncrement(&g_ProcessBlocked);
    }

    DreamAVQueueEvent(DREAMAV_EVENT_PROCESS, action,
                      (ULONG)(ULONG_PTR)ProcessId,
                      (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId,
                      knownPath ? &imagePath : CreateInfo->ImageFileName,
                      NULL, NULL);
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

