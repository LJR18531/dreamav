/*
 * Registry pre-operation policy.
 *
 * Only mutating operations are intercepted. RegNtPreCreateKeyEx is deliberately
 * not blocked: it also fires when an existing key is opened, so denying it would
 * break reads. New keys themselves are harmless; their values are covered by
 * RegNtPreSetValueKey.
 */
#include "Driver.h"
/* ExAllocatePoolWithTag 仍在用：ExAllocatePool2 只在 Windows 10 2004+ 导出，
 * 会让驱动在更早的 Win10（1507~1909）上因缺导入而无法加载。 */
#pragma warning(disable: 4996)

static EX_CALLBACK_FUNCTION DreamAVRegistryCallback;
static UNICODE_STRING g_Altitude;

static VOID DreamAVInitUnicodeFromBuffer(_Out_ PUNICODE_STRING Destination,
                                         _Inout_updates_(Cch) PWCHAR Buffer, _In_ ULONG Cch)
{
    size_t length = 0;
    while (length < Cch && Buffer[length] != L'\0') {
        length++;
    }
    Destination->Buffer = Buffer;
    Destination->Length = (USHORT)(length * sizeof(WCHAR));
    Destination->MaximumLength = (USHORT)(Cch * sizeof(WCHAR));
}

static VOID DreamAVQueueRegistryEvent(_In_ ULONG Action, _In_opt_ PCUNICODE_STRING KeyPath,
                                      _In_opt_ PCUNICODE_STRING ValueName)
{
    PWCHAR processBuffer;
    UNICODE_STRING processPath;
    processBuffer = (PWCHAR)ExAllocatePoolWithTag(
        NonPagedPoolNx, DREAMAV_MAX_PROCESS_CHARS * sizeof(WCHAR), DREAMAV_TAG);
    if (processBuffer == NULL) {
        DreamAVQueueEvent(DREAMAV_EVENT_REGISTRY, Action,
                          (ULONG)(ULONG_PTR)PsGetCurrentProcessId(), 0,
                          NULL, KeyPath, ValueName);
        return;
    }
    DreamAVGetCurrentProcessPath(processBuffer, DREAMAV_MAX_PROCESS_CHARS);
    DreamAVInitUnicodeFromBuffer(&processPath, processBuffer, DREAMAV_MAX_PROCESS_CHARS);
    DreamAVQueueEvent(DREAMAV_EVENT_REGISTRY, Action,
                      (ULONG)(ULONG_PTR)PsGetCurrentProcessId(), 0,
                      &processPath, KeyPath, ValueName);
    ExFreePoolWithTag(processBuffer, DREAMAV_TAG);
}

static NTSTATUS DreamAVGetKeyObjectName(_In_ PVOID Object, _Out_ PCUNICODE_STRING *Name)
{
    if (Object == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *Name = NULL;
    return CmCallbackGetKeyObjectIDEx(&g_CmCookie, Object, NULL, Name, 0);
}

static BOOLEAN DreamAVCurrentProcessAllowed(VOID)
{
    PWCHAR buffer;
    UNICODE_STRING path;
    BOOLEAN allowed;
    buffer = (PWCHAR)ExAllocatePoolWithTag(
        NonPagedPoolNx, DREAMAV_MAX_PROCESS_CHARS * sizeof(WCHAR), DREAMAV_TAG);
    if (buffer == NULL) {
        return FALSE;
    }
    DreamAVGetCurrentProcessPath(buffer, DREAMAV_MAX_PROCESS_CHARS);
    DreamAVInitUnicodeFromBuffer(&path, buffer, DREAMAV_MAX_PROCESS_CHARS);
    allowed = path.Length != 0 && DreamAVIsProcessAllowed(&path);
    ExFreePoolWithTag(buffer, DREAMAV_TAG);
    return allowed;
}

static BOOLEAN DreamAVServiceImagePathBlocked(_In_ const VOID *ValueData, _In_ ULONG ValueDataSize)
{
    PWCHAR imageBuffer;
    UNICODE_STRING image;
    ULONG chars;
    BOOLEAN blocked = FALSE;

    imageBuffer = (PWCHAR)ExAllocatePoolWithTag(
        NonPagedPoolNx, DREAMAV_MAX_PATH_CHARS * sizeof(WCHAR), DREAMAV_TAG);
    if (imageBuffer == NULL) {
        return FALSE;
    }
    chars = ValueDataSize / sizeof(WCHAR);
    if (chars > DREAMAV_MAX_PATH_CHARS) {
        chars = DREAMAV_MAX_PATH_CHARS;
    }
    RtlCopyMemory(imageBuffer, ValueData, chars * sizeof(WCHAR));
    while (chars > 0 && imageBuffer[chars - 1] == L'\0') {
        chars--;
    }
    if (chars > 0) {
        image.Buffer = imageBuffer;
        image.Length = (USHORT)(chars * sizeof(WCHAR));
        image.MaximumLength = image.Length;
        blocked = DreamAVShouldBlockDriverImage(&image);
    }
    ExFreePoolWithTag(imageBuffer, DREAMAV_TAG);
    return blocked;
}

static BOOLEAN DreamAVValueIsImagePath(_In_opt_ PCUNICODE_STRING ValueName)
{
    UNICODE_STRING expected;
    if (ValueName == NULL || ValueName->Buffer == NULL) {
        return FALSE;
    }
    RtlInitUnicodeString(&expected, L"ImagePath");
    return RtlEqualUnicodeString(ValueName, &expected, TRUE);
}

_Use_decl_annotations_
static NTSTATUS DreamAVRegistryCallback(PVOID CallbackContext, PVOID Argument1, PVOID Argument2)
{
    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PCUNICODE_STRING keyName = NULL;
    PCUNICODE_STRING valueName = NULL;
    UNICODE_STRING keyNameStorage;
    ULONG protectFlags = 0;
    ULONG action = DREAMAV_ACTION_OBSERVED;
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN mutating = FALSE;
    BOOLEAN checkValue = FALSE;
    PVOID valueData = NULL;
    ULONG valueDataSize = 0;
    ULONG valueType = 0;

    UNREFERENCED_PARAMETER(CallbackContext);

    switch (notifyClass) {
    case RegNtPreSetValueKey: {
        PREG_SET_VALUE_KEY_INFORMATION info = (PREG_SET_VALUE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        if (!NT_SUCCESS(DreamAVGetKeyObjectName(info->Object, &keyName))) {
            return STATUS_SUCCESS;
        }
        valueName = info->ValueName;
        valueData = info->Data;
        valueDataSize = info->DataSize;
        valueType = info->Type;
        mutating = TRUE;
        checkValue = TRUE;
        break;
    }
    case RegNtPreDeleteValueKey: {
        PREG_DELETE_VALUE_KEY_INFORMATION info = (PREG_DELETE_VALUE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        if (!NT_SUCCESS(DreamAVGetKeyObjectName(info->Object, &keyName))) {
            return STATUS_SUCCESS;
        }
        valueName = info->ValueName;
        mutating = TRUE;
        checkValue = TRUE;
        break;
    }
    case RegNtPreDeleteKey: {
        PREG_DELETE_KEY_INFORMATION info = (PREG_DELETE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        if (!NT_SUCCESS(DreamAVGetKeyObjectName(info->Object, &keyName))) {
            return STATUS_SUCCESS;
        }
        mutating = TRUE;
        break;
    }
    case RegNtPreRenameKey: {
        PREG_RENAME_KEY_INFORMATION info = (PREG_RENAME_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        if (!NT_SUCCESS(DreamAVGetKeyObjectName(info->Object, &keyName))) {
            return STATUS_SUCCESS;
        }
        mutating = TRUE;
        break;
    }
    case RegNtPreSetKeySecurity: {
        PREG_SET_KEY_SECURITY_INFORMATION info = (PREG_SET_KEY_SECURITY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        if (!NT_SUCCESS(DreamAVGetKeyObjectName(info->Object, &keyName))) {
            return STATUS_SUCCESS;
        }
        mutating = TRUE;
        break;
    }
    case RegNtPreRestoreKey: {
        PREG_RESTORE_KEY_INFORMATION info = (PREG_RESTORE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        if (!NT_SUCCESS(DreamAVGetKeyObjectName(info->Object, &keyName))) {
            return STATUS_SUCCESS;
        }
        mutating = TRUE;
        break;
    }
    default:
        return STATUS_SUCCESS;
    }

    if (!mutating || keyName == NULL) {
        if (keyName != NULL) {
            CmCallbackReleaseKeyObjectIDEx(keyName);
        }
        return STATUS_SUCCESS;
    }

    keyNameStorage = *keyName;
    /* Kernel self-protection shield: while the anchor is active, only the
     * anchor itself may mutate DreamAV driver service keys or DreamAV
     * software configuration keys. This applies regardless of the generic
     * allow-process list and registry mode, closing the "edit the allow list,
     * disable the service, replace the driver" bypass. */
    if (DreamAVKernelSelfProtectionActive() &&
        !DreamAVKernelSelfProtectionCurrentAnchor() &&
        DreamAVSelfServiceKey(&keyNameStorage)) {
        DreamAVKernelSelfProtectionNoteRegistryBlock();
        DreamAVQueueRegistryEvent(DREAMAV_ACTION_BLOCKED, &keyNameStorage, valueName);
        CmCallbackReleaseKeyObjectIDEx(keyName);
        return STATUS_ACCESS_DENIED;
    }
    if (DreamAVCurrentProcessAllowed()) {
        CmCallbackReleaseKeyObjectIDEx(keyName);
        return STATUS_SUCCESS;
    }

    /* BYOVD: reject driver-service ImagePath writes while the driver policy is
     * enabled. This runs before the driver is loaded (NtLoadDriver reads
     * ImagePath), so the .sys never reaches PsSetLoadImageNotifyRoutine. */
    if (checkValue && valueData != NULL && valueDataSize > 0 &&
        valueDataSize <= DREAMAV_MAX_PATH_CHARS * sizeof(WCHAR) &&
        (valueType == REG_SZ || valueType == REG_EXPAND_SZ) &&
        DreamAVDriverPolicyActive() && DreamAVIsServiceKey(&keyNameStorage) &&
        DreamAVValueIsImagePath(valueName)) {
        if (DreamAVServiceImagePathBlocked(valueData, valueDataSize)) {
            InterlockedIncrement((volatile LONG *)&g_DriverBlockedLoads);
            DreamAVQueueRegistryEvent(DREAMAV_ACTION_BLOCKED,
                                      &keyNameStorage, valueName);
            CmCallbackReleaseKeyObjectIDEx(keyName);
            return STATUS_ACCESS_DENIED;
        }
    }

    if (DreamAVIsKeyProtected(&keyNameStorage, valueName, checkValue, &protectFlags)) {
        if ((ULONG)InterlockedCompareExchange((volatile LONG *)&g_Mode, 0, 0) ==
            DREAMAV_MODE_BLOCK) {
            action = DREAMAV_ACTION_BLOCKED;
            status = STATUS_ACCESS_DENIED;
            InterlockedIncrement(&g_RegistryBlocked);
        }
        DreamAVQueueRegistryEvent(action, &keyNameStorage, valueName);
    }
    CmCallbackReleaseKeyObjectIDEx(keyName);
    return status;
}

NTSTATUS DreamAVRegistryInitialize(VOID)
{
    NTSTATUS status;
    RtlInitUnicodeString(&g_Altitude, L"385200");
    status = CmRegisterCallbackEx(DreamAVRegistryCallback, &g_Altitude,
                                  g_DeviceObject->DriverObject, NULL, &g_CmCookie, NULL);
    if (NT_SUCCESS(status)) {
        g_CmRegistered = TRUE;
    }
    return status;
}

VOID DreamAVRegistryShutdown(VOID)
{
    if (g_CmRegistered) {
        CmUnRegisterCallback(g_CmCookie);
        g_CmRegistered = FALSE;
    }
}
