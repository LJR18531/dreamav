/*
 * Registry pre-operation policy.
 *
 * Only mutating operations are intercepted. RegNtPreCreateKeyEx is deliberately
 * not blocked: it also fires when an existing key is opened, so denying it would
 * break reads. New keys themselves are harmless; their values are covered by
 * RegNtPreSetValueKey.
 */
#include "Driver.h"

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
    WCHAR processBuffer[DREAMAV_MAX_PROCESS_CHARS];
    UNICODE_STRING processPath;
    DreamAVGetCurrentProcessPath(processBuffer, RTL_NUMBER_OF(processBuffer));
    DreamAVInitUnicodeFromBuffer(&processPath, processBuffer, RTL_NUMBER_OF(processBuffer));
    DreamAVQueueEvent(DREAMAV_EVENT_REGISTRY, Action,
                      (ULONG)(ULONG_PTR)PsGetCurrentProcessId(), 0,
                      &processPath, KeyPath, ValueName);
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
    WCHAR buffer[DREAMAV_MAX_PROCESS_CHARS];
    UNICODE_STRING path;
    DreamAVGetCurrentProcessPath(buffer, RTL_NUMBER_OF(buffer));
    DreamAVInitUnicodeFromBuffer(&path, buffer, RTL_NUMBER_OF(buffer));
    return path.Length != 0 && DreamAVIsProcessAllowed(&path);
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

static BOOLEAN DreamAVCaptureValueName(_In_opt_ PCUNICODE_STRING Source,
                                       _Out_writes_(Cch) PWCHAR Buffer,
                                       _In_ ULONG Cch,
                                       _Out_ PUNICODE_STRING Destination,
                                       _Out_ PBOOLEAN TooLong)
{
    USHORT length;
    PWCHAR sourceBuffer;
    ULONG chars;

    RtlZeroMemory(Destination, sizeof(*Destination));
    *TooLong = FALSE;
    if (Source == NULL) {
        return TRUE;
    }
    __try {
        length = Source->Length;
        sourceBuffer = Source->Buffer;
        if ((length % sizeof(WCHAR)) != 0 ||
            (length != 0 && sourceBuffer == NULL)) {
            return FALSE;
        }
        if (length > (Cch - 1) * sizeof(WCHAR)) {
            *TooLong = TRUE;
            return TRUE;
        }
        chars = length / sizeof(WCHAR);
        if (chars != 0) {
            RtlCopyMemory(Buffer, sourceBuffer, length);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
    Buffer[chars] = L'\0';
    Destination->Buffer = Buffer;
    Destination->Length = length;
    Destination->MaximumLength = (USHORT)(Cch * sizeof(WCHAR));
    return TRUE;
}

NTSTATUS DreamAVRegistryCallback(_In_ PVOID CallbackContext, _In_ PVOID Argument1,
                                 _In_ PVOID Argument2)
{
    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PCUNICODE_STRING keyName = NULL;
    PCUNICODE_STRING valueName = NULL;
    UNICODE_STRING valueNameStorage = { 0 };
    WCHAR valueNameBuffer[DREAMAV_MAX_VALUE_CHARS];
    UNICODE_STRING keyNameStorage;
    ULONG protectFlags = 0;
    ULONG action = DREAMAV_ACTION_OBSERVED;
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN mutating = FALSE;
    BOOLEAN checkValue = FALSE;
    BOOLEAN valueNameTooLong = FALSE;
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

    /* CmCallbackGetKeyObjectIDEx gives us a callback-owned, stable name buffer;
     * retain its reference through the checks and release it on every path. */
    keyNameStorage = *keyName;
    if (checkValue &&
        !DreamAVCaptureValueName(valueName, valueNameBuffer,
                                 RTL_NUMBER_OF(valueNameBuffer),
                                 &valueNameStorage, &valueNameTooLong)) {
        CmCallbackReleaseKeyObjectIDEx(keyName);
        return STATUS_INVALID_PARAMETER;
    }
    if (checkValue) {
        valueName = (!valueNameTooLong && valueNameStorage.Buffer != NULL)
            ? &valueNameStorage : NULL;
    }
    if (DreamAVCurrentProcessAllowed()) {
        CmCallbackReleaseKeyObjectIDEx(keyName);
        return STATUS_SUCCESS;
    }

    /* BYOVD: reject driver-service ImagePath writes while the driver policy is
     * enabled. This runs before the driver is loaded (NtLoadDriver reads
     * ImagePath), so the .sys never reaches PsSetLoadImageNotifyRoutine. */
    if (checkValue && DreamAVDriverPolicyActive() &&
        DreamAVIsServiceKey(&keyNameStorage) && DreamAVValueIsImagePath(valueName)) {
        WCHAR imageBuffer[DREAMAV_MAX_PATH_CHARS];
        UNICODE_STRING image;
        ULONG chars;
        if (valueData == NULL || valueDataSize == 0 ||
            valueDataSize >= DREAMAV_MAX_PATH_CHARS * sizeof(WCHAR) ||
            valueDataSize % sizeof(WCHAR) != 0 ||
            (valueType != REG_SZ && valueType != REG_EXPAND_SZ)) {
            /* Malformed/oversized service ImagePath writes must not bypass the
             * early BYOVD gate merely because they cannot be parsed here. */
            CmCallbackReleaseKeyObjectIDEx(keyName);
            return STATUS_ACCESS_DENIED;
        }
        __try {
            /* REG_SET_VALUE_KEY_INFORMATION::Data can refer to caller memory.
             * Probe/copy under SEH because another thread may unmap or change
             * the buffer after Configuration Manager's validation. */
            RtlCopyMemory(imageBuffer, valueData, valueDataSize);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
            CmCallbackReleaseKeyObjectIDEx(keyName);
            return status;
        }
        /* Match the string the service loader will observe; ignore any bytes
         * following the first terminator rather than treating them as path. */
        for (chars = 0; chars < valueDataSize / sizeof(WCHAR) &&
             imageBuffer[chars] != L'\0'; chars++) {
        }
        if (chars == 0) {
            CmCallbackReleaseKeyObjectIDEx(keyName);
            return STATUS_ACCESS_DENIED;
        }
        image.Buffer = imageBuffer;
        image.Length = (USHORT)(chars * sizeof(WCHAR));
        image.MaximumLength = image.Length;
        if (DreamAVShouldBlockDriverImage(&image)) {
            InterlockedIncrement((volatile LONG *)&g_DriverBlockedLoads);
            DreamAVQueueRegistryEvent(DREAMAV_ACTION_BLOCKED,
                                      &keyNameStorage, valueName);
            CmCallbackReleaseKeyObjectIDEx(keyName);
            return STATUS_ACCESS_DENIED;
        }
    }

    if (DreamAVIsKeyProtected(&keyNameStorage, valueName, checkValue, &protectFlags)) {
        if (g_Mode == DREAMAV_MODE_BLOCK) {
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
