/*
 * DreamAVApiGuard interception callbacks.
 *
 * Supported kernel API paths:
 *   - ObRegisterCallbacks: NtOpenProcess / NtOpenThread / duplicate-handle
 *     access stripping for process and thread objects;
 *   - CmRegisterCallbackEx: NtSetValueKey / NtDeleteValueKey / NtCreateKey /
 *     NtDeleteKey / NtRenameKey / NtSetKeySecurity / NtRestoreKey;
 *   - PsSetCreateProcessNotifyRoutineEx: CreateProcess / NtCreateUserProcess.
 *
 * No SSDT, KiServiceTable, IDT or ntoskrnl code patching is performed.
 */
#include "Driver.h"

static OB_OPERATION_REGISTRATION g_ApigObOperations[2];
static OB_CALLBACK_REGISTRATION g_ApigObRegistration;
static UNICODE_STRING g_ApigObAltitude;
static UNICODE_STRING g_ApigCmAltitude;
static LARGE_INTEGER g_ApigCmCookie;
static PVOID g_ApigObHandle = NULL;
static BOOLEAN g_ApigObRegistered = FALSE;
static BOOLEAN g_ApigCmRegistered = FALSE;
static BOOLEAN g_ApigProcessNotifyRegistered = FALSE;

static OB_PREOP_CALLBACK_STATUS ApigObjectPreOperation(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    PEPROCESS targetProcess;
    PACCESS_MASK desiredAccess;
    ACCESS_MASK originalAccess;
    ACCESS_MASK blockMask = 0;
    BOOLEAN threadTarget;
    BOOLEAN isDuplicate;
    ULONG operationBit;
    ULONG targetPid;
    ULONG owner;
    ULONG matchCount = 0;
    ULONG matchOwners[DREAMAV_APIG_MAX_OWNERS];
    ULONG ruleIndices[DREAMAV_APIG_MAX_OWNERS];
    ULONG ruleActions[DREAMAV_APIG_MAX_OWNERS];
    WCHAR callerPath[DREAMAV_APIG_MAX_PATTERN];
    WCHAR targetPath[DREAMAV_APIG_MAX_PATTERN];

    UNREFERENCED_PARAMETER(RegistrationContext);
    if (OperationInformation->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }
    if (ApigRead32(&g_ApigProcessRuleCount) == 0) {
        return OB_PREOP_SUCCESS;
    }
    if (OperationInformation->ObjectType == *PsProcessType) {
        targetProcess = (PEPROCESS)OperationInformation->Object;
        threadTarget = FALSE;
    } else if (OperationInformation->ObjectType == *PsThreadType) {
        targetProcess = PsGetThreadProcess((PETHREAD)OperationInformation->Object);
        threadTarget = TRUE;
    } else {
        return OB_PREOP_SUCCESS;
    }
    if (targetProcess == NULL || targetProcess == PsGetCurrentProcess()) {
        return OB_PREOP_SUCCESS;
    }
    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        desiredAccess = &OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;
        originalAccess =
            OperationInformation->Parameters->CreateHandleInformation.OriginalDesiredAccess;
        operationBit = DREAMAV_APIG_PROC_OP_CREATE;
        isDuplicate = FALSE;
    } else if (OperationInformation->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        POB_PRE_DUPLICATE_HANDLE_INFORMATION duplicate =
            &OperationInformation->Parameters->DuplicateHandleInformation;
        desiredAccess = &duplicate->DesiredAccess;
        originalAccess = duplicate->OriginalDesiredAccess;
        operationBit = DREAMAV_APIG_PROC_OP_DUPLICATE;
        isDuplicate = TRUE;
    } else {
        return OB_PREOP_SUCCESS;
    }
    if ((*desiredAccess &
         (DREAMAV_APIG_PROC_STRIP_MASK | DREAMAV_APIG_THREAD_STRIP_MASK)) == 0) {
        return OB_PREOP_SUCCESS;
    }

    callerPath[0] = L'\0';
    targetPath[0] = L'\0';
    ApigGetProcessImagePath(PsGetCurrentProcess(), callerPath, DREAMAV_APIG_MAX_PATTERN);
    ApigGetProcessImagePath(targetProcess, targetPath, DREAMAV_APIG_MAX_PATTERN);

    for (owner = 0; owner < DREAMAV_APIG_MAX_OWNERS; owner++) {
        ULONG ruleIndex = 0;
        ULONG ruleAction = 0;
        ULONG ruleMask = 0;
        ACCESS_MASK matched;
        if (!ApigFindProcessRule(owner, operationBit, callerPath, targetPath, threadTarget,
                                 &ruleIndex, &ruleAction, &ruleMask)) {
            continue;
        }
        matched = *desiredAccess & ruleMask;
        if (matched == 0) {
            continue;
        }
        matchOwners[matchCount] = owner;
        ruleIndices[matchCount] = ruleIndex;
        ruleActions[matchCount] = ruleAction;
        if (ruleAction == DREAMAV_APIG_ACTION_BLOCK &&
            ApigRead32(&g_ApigOwnerModes[owner]) == DREAMAV_APIG_MODE_BLOCK) {
            blockMask |= matched;
        }
        matchCount++;
    }
    if (matchCount == 0) {
        return OB_PREOP_SUCCESS;
    }
    if (blockMask != 0) {
        *desiredAccess &= ~blockMask;
        InterlockedIncrement(&g_ApigProcessAccessBlocked);
    }
    targetPid = (ULONG)(ULONG_PTR)PsGetProcessId(targetProcess);
    for (owner = 0; owner < matchCount; owner++) {
        ULONG matchedOwner = matchOwners[owner];
        BOOLEAN blocked = FALSE;
        NTSTATUS resultStatus = STATUS_SUCCESS;
        ULONG flags = (threadTarget ? DREAMAV_APIG_EVENT_FLAG_THREAD_TARGET : 0u) |
                      (isDuplicate ? DREAMAV_APIG_EVENT_FLAG_DUPLICATE : 0u);
        if (ruleActions[owner] == DREAMAV_APIG_ACTION_BLOCK) {
            if (ApigRead32(&g_ApigOwnerModes[matchedOwner]) == DREAMAV_APIG_MODE_BLOCK) {
                blocked = TRUE;
            } else {
                flags |= DREAMAV_APIG_EVENT_FLAG_WOULD_BLOCK;
            }
        }
        if (blocked) {
            resultStatus = STATUS_ACCESS_DENIED;
        }
        InterlockedIncrement(&g_ApigProcessAccessChecks);
        ApigPushEvent(matchedOwner, DREAMAV_APIG_RULE_PROCESS_ACCESS,
                      ruleActions[owner], operationBit, ruleIndices[owner],
                      (ULONG)(ULONG_PTR)PsGetCurrentProcessId(), targetPid,
                      (ULONG)originalAccess, (ULONG)(*desiredAccess), resultStatus,
                      flags, callerPath, targetPath, L"");
    }
    return OB_PREOP_SUCCESS;
}

static NTSTATUS ApigRegistryCallback(_In_ PVOID CallbackContext, _In_ PVOID Argument1,
                                     _In_ PVOID Argument2)
{
    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PCUNICODE_STRING keyName = NULL;
    PCUNICODE_STRING rawKeyName = NULL;
    PCUNICODE_STRING rawValueName = NULL;
    PVOID keyObject = NULL;
    ULONG operationBit = 0;
    BOOLEAN blockActive = FALSE;
    ULONG owner;
    ULONG matchCount = 0;
    ULONG matchOwners[DREAMAV_APIG_MAX_OWNERS];
    ULONG ruleIndices[DREAMAV_APIG_MAX_OWNERS];
    ULONG ruleActions[DREAMAV_APIG_MAX_OWNERS];
    NTSTATUS status = STATUS_SUCCESS;
    WCHAR keyBuffer[DREAMAV_APIG_MAX_PATTERN];
    WCHAR valueBuffer[DREAMAV_APIG_MAX_VALUE];
    WCHAR callerPath[DREAMAV_APIG_MAX_PATTERN];

    UNREFERENCED_PARAMETER(CallbackContext);
    if (ApigRead32(&g_ApigRegistryRuleCount) == 0) {
        return STATUS_SUCCESS;
    }

    switch (notifyClass) {
    case RegNtPreSetValueKey: {
        PREG_SET_VALUE_KEY_INFORMATION info = (PREG_SET_VALUE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        rawValueName = info->ValueName;
        operationBit = DREAMAV_APIG_REG_OP_SET_VALUE;
        break;
    }
    case RegNtPreDeleteValueKey: {
        PREG_DELETE_VALUE_KEY_INFORMATION info =
            (PREG_DELETE_VALUE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        rawValueName = info->ValueName;
        operationBit = DREAMAV_APIG_REG_OP_DELETE_VALUE;
        break;
    }
    case RegNtPreDeleteKey: {
        PREG_DELETE_KEY_INFORMATION info = (PREG_DELETE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        operationBit = DREAMAV_APIG_REG_OP_DELETE_KEY;
        break;
    }
    case RegNtPreRenameKey: {
        PREG_RENAME_KEY_INFORMATION info = (PREG_RENAME_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        operationBit = DREAMAV_APIG_REG_OP_RENAME_KEY;
        break;
    }
    case RegNtPreSetKeySecurity: {
        PREG_SET_KEY_SECURITY_INFORMATION info =
            (PREG_SET_KEY_SECURITY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        operationBit = DREAMAV_APIG_REG_OP_SET_SECURITY;
        break;
    }
    case RegNtPreRestoreKey: {
        PREG_RESTORE_KEY_INFORMATION info = (PREG_RESTORE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        operationBit = DREAMAV_APIG_REG_OP_RESTORE;
        break;
    }
    case RegNtPreCreateKeyEx: {
        PREG_CREATE_KEY_INFORMATION_V1 info =
            (PREG_CREATE_KEY_INFORMATION_V1)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        rawKeyName = info->CompleteName;
        operationBit = DREAMAV_APIG_REG_OP_CREATE_KEY;
        break;
    }
    default:
        return STATUS_SUCCESS;
    }

    keyBuffer[0] = L'\0';
    valueBuffer[0] = L'\0';
    callerPath[0] = L'\0';
    if (rawKeyName != NULL) {
        ApigCopyUnicode(keyBuffer, DREAMAV_APIG_MAX_PATTERN, rawKeyName);
    } else if (keyObject != NULL) {
        if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&g_ApigCmCookie, keyObject, NULL,
                                                   &keyName, 0)) || keyName == NULL) {
            return STATUS_SUCCESS;
        }
        ApigCopyUnicode(keyBuffer, DREAMAV_APIG_MAX_PATTERN, keyName);
        CmCallbackReleaseKeyObjectIDEx(keyName);
    } else {
        return STATUS_SUCCESS;
    }
    if (keyBuffer[0] == L'\0') {
        return STATUS_SUCCESS;
    }
    if (rawValueName != NULL) {
        ApigCopyUnicode(valueBuffer, DREAMAV_APIG_MAX_VALUE, rawValueName);
    }
    ApigGetProcessImagePath(PsGetCurrentProcess(), callerPath, DREAMAV_APIG_MAX_PATTERN);
    for (owner = 0; owner < DREAMAV_APIG_MAX_OWNERS; owner++) {
        ULONG ruleIndex = 0;
        ULONG ruleAction = 0;
        if (!ApigFindRegistryRule(owner, operationBit, callerPath, keyBuffer, valueBuffer,
                                  &ruleIndex, &ruleAction)) {
            continue;
        }
        matchOwners[matchCount] = owner;
        ruleIndices[matchCount] = ruleIndex;
        ruleActions[matchCount] = ruleAction;
        if (ruleAction == DREAMAV_APIG_ACTION_BLOCK &&
            ApigRead32(&g_ApigOwnerModes[owner]) == DREAMAV_APIG_MODE_BLOCK) {
            blockActive = TRUE;
        }
        matchCount++;
    }
    if (matchCount == 0) {
        return STATUS_SUCCESS;
    }
    if (blockActive) {
        status = STATUS_ACCESS_DENIED;
        InterlockedIncrement(&g_ApigRegistryBlocked);
    }
    for (owner = 0; owner < matchCount; owner++) {
        ULONG matchedOwner = matchOwners[owner];
        ULONG flags = 0;
        if (ruleActions[owner] == DREAMAV_APIG_ACTION_BLOCK &&
            ApigRead32(&g_ApigOwnerModes[matchedOwner]) != DREAMAV_APIG_MODE_BLOCK) {
            flags |= DREAMAV_APIG_EVENT_FLAG_WOULD_BLOCK;
        }
        InterlockedIncrement(&g_ApigRegistryChecks);
        ApigPushEvent(matchedOwner, DREAMAV_APIG_RULE_REGISTRY, ruleActions[owner],
                      operationBit, ruleIndices[owner],
                      (ULONG)(ULONG_PTR)PsGetCurrentProcessId(), 0, 0, 0, status, flags,
                      callerPath, keyBuffer, valueBuffer);
    }
    return status;
}

static VOID ApigProcessNotify(_In_ PEPROCESS Process, _In_ HANDLE ProcessId,
                              _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    WCHAR imagePath[DREAMAV_APIG_MAX_PATTERN];
    WCHAR callerPath[DREAMAV_APIG_MAX_PATTERN];
    WCHAR commandLine[DREAMAV_APIG_MAX_PATTERN];
    BOOLEAN blockActive = FALSE;
    ULONG owner;
    ULONG matchCount = 0;
    ULONG matchOwners[DREAMAV_APIG_MAX_OWNERS];
    ULONG ruleIndices[DREAMAV_APIG_MAX_OWNERS];
    ULONG ruleActions[DREAMAV_APIG_MAX_OWNERS];
    NTSTATUS resultStatus = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(Process);
    if (CreateInfo == NULL) {
        return;
    }
    if (ApigRead32(&g_ApigProcessCreateRuleCount) == 0) {
        return;
    }
    imagePath[0] = L'\0';
    callerPath[0] = L'\0';
    commandLine[0] = L'\0';
    if (Process != NULL) {
        ApigGetProcessImagePath(Process, imagePath, DREAMAV_APIG_MAX_PATTERN);
    }
    if (imagePath[0] != L'\\') {
        WCHAR rawImage[DREAMAV_APIG_MAX_PATTERN];
        rawImage[0] = L'\0';
        ApigCopyUnicode(rawImage, DREAMAV_APIG_MAX_PATTERN, CreateInfo->ImageFileName);
        ApigNormalizeImagePath(rawImage, DREAMAV_APIG_MAX_PATTERN);
        if (rawImage[0] != L'\0') {
            ApigCopyChars(imagePath, DREAMAV_APIG_MAX_PATTERN, rawImage,
                          ApigWideLength(rawImage, DREAMAV_APIG_MAX_PATTERN));
        }
    }
    if (imagePath[0] == L'\0') {
        return;
    }
    ApigGetProcessImagePath(PsGetCurrentProcess(), callerPath, DREAMAV_APIG_MAX_PATTERN);
    if (CreateInfo->CommandLine != NULL) {
        ApigCopyUnicode(commandLine, DREAMAV_APIG_MAX_PATTERN, CreateInfo->CommandLine);
    }
    for (owner = 0; owner < DREAMAV_APIG_MAX_OWNERS; owner++) {
        ULONG ruleIndex = 0;
        ULONG ruleAction = 0;
        if (!ApigFindProcessCreateRule(owner, callerPath, imagePath, commandLine,
                                       &ruleIndex, &ruleAction)) {
            continue;
        }
        matchOwners[matchCount] = owner;
        ruleIndices[matchCount] = ruleIndex;
        ruleActions[matchCount] = ruleAction;
        if (ruleAction == DREAMAV_APIG_ACTION_BLOCK &&
            ApigRead32(&g_ApigOwnerModes[owner]) == DREAMAV_APIG_MODE_BLOCK) {
            blockActive = TRUE;
        }
        matchCount++;
    }
    if (matchCount == 0) {
        return;
    }
    if (blockActive) {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        resultStatus = STATUS_ACCESS_DENIED;
        InterlockedIncrement(&g_ApigProcessCreateBlocked);
    }
    for (owner = 0; owner < matchCount; owner++) {
        ULONG matchedOwner = matchOwners[owner];
        ULONG flags = 0;
        if (ruleActions[owner] == DREAMAV_APIG_ACTION_BLOCK &&
            ApigRead32(&g_ApigOwnerModes[matchedOwner]) != DREAMAV_APIG_MODE_BLOCK) {
            flags |= DREAMAV_APIG_EVENT_FLAG_WOULD_BLOCK;
        }
        InterlockedIncrement(&g_ApigProcessCreateChecks);
        ApigPushEvent(matchedOwner, DREAMAV_APIG_RULE_PROCESS_CREATE,
                      ruleActions[owner], 0, ruleIndices[owner],
                      (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId,
                      (ULONG)(ULONG_PTR)ProcessId, 0, 0, resultStatus, flags,
                      callerPath, imagePath, commandLine);
    }
}

VOID ApigRegisterInterceptors(_In_ PDRIVER_OBJECT DriverObject)
{
    NTSTATUS status;
    LONG mask = 0;
    LONG lastError = 0;

    RtlZeroMemory(g_ApigObOperations, sizeof(g_ApigObOperations));
    RtlZeroMemory(&g_ApigObRegistration, sizeof(g_ApigObRegistration));
    RtlZeroMemory(&g_ApigCmCookie, sizeof(g_ApigCmCookie));

    g_ApigObOperations[0].ObjectType = PsProcessType;
    g_ApigObOperations[0].Operations = OB_OPERATION_HANDLE_CREATE |
                                       OB_OPERATION_HANDLE_DUPLICATE;
    g_ApigObOperations[0].PreOperation = ApigObjectPreOperation;
    g_ApigObOperations[1].ObjectType = PsThreadType;
    g_ApigObOperations[1].Operations = OB_OPERATION_HANDLE_CREATE |
                                       OB_OPERATION_HANDLE_DUPLICATE;
    g_ApigObOperations[1].PreOperation = ApigObjectPreOperation;

    RtlInitUnicodeString(&g_ApigObAltitude, L"385202.100");
    g_ApigObRegistration.Version = OB_FLT_REGISTRATION_VERSION;
    g_ApigObRegistration.OperationRegistrationCount = RTL_NUMBER_OF(g_ApigObOperations);
    g_ApigObRegistration.Altitude = g_ApigObAltitude;
    g_ApigObRegistration.OperationRegistration = g_ApigObOperations;
    status = ObRegisterCallbacks(&g_ApigObRegistration, &g_ApigObHandle);
    if (NT_SUCCESS(status)) {
        g_ApigObRegistered = TRUE;
        mask |= DREAMAV_APIG_CB_PROCESS_HANDLE | DREAMAV_APIG_CB_THREAD_HANDLE;
    } else {
        g_ApigObHandle = NULL;
        lastError = status;
    }

    RtlInitUnicodeString(&g_ApigCmAltitude, L"385202");
    status = CmRegisterCallbackEx(ApigRegistryCallback, &g_ApigCmAltitude,
                                  DriverObject, NULL, &g_ApigCmCookie, NULL);
    if (NT_SUCCESS(status)) {
        g_ApigCmRegistered = TRUE;
        mask |= DREAMAV_APIG_CB_REGISTRY;
    } else {
        lastError = status;
    }

    status = PsSetCreateProcessNotifyRoutineEx(ApigProcessNotify, FALSE);
    if (NT_SUCCESS(status)) {
        g_ApigProcessNotifyRegistered = TRUE;
        mask |= DREAMAV_APIG_CB_PROCESS_CREATE;
    } else {
        lastError = status;
    }

    InterlockedExchange(&g_ApigCallbackMask, mask);
    if (lastError != 0) {
        InterlockedExchange(&g_ApigLastError, lastError);
    }
}

VOID ApigUnregisterInterceptors(VOID)
{
    if (g_ApigProcessNotifyRegistered) {
        (VOID)PsSetCreateProcessNotifyRoutineEx(ApigProcessNotify, TRUE);
        g_ApigProcessNotifyRegistered = FALSE;
    }
    if (g_ApigCmRegistered) {
        (VOID)CmUnRegisterCallback(g_ApigCmCookie);
        g_ApigCmRegistered = FALSE;
    }
    if (g_ApigObRegistered && g_ApigObHandle != NULL) {
        ObUnRegisterCallbacks(g_ApigObHandle);
        g_ApigObHandle = NULL;
        g_ApigObRegistered = FALSE;
    }
    InterlockedExchange(&g_ApigCallbackMask, 0);
}