/*
 * DreamAVApiGuard interception callbacks.
 *
 * Supported kernel API paths:
 *   - ObRegisterCallbacks: NtOpenProcess / NtOpenThread / duplicate-handle
 *     access stripping for process and thread objects;
 *   - CmRegisterCallbackEx: NtSetValueKey / NtDeleteValueKey / NtCreateKey /
 *     NtDeleteKey / NtRenameKey / NtSetKeySecurity / NtRestoreKey; 1.5.0 adds
 *     NtLoadKey / NtUnLoadKey / NtReplaceKey / NtSaveKey hive lifecycle hooks;
 *   - PsSetCreateProcessNotifyRoutineEx: CreateProcess / NtCreateUserProcess;
 *   - 1.4.0 PsSetLoadImageNotifyRoutine: system-wide kernel/user image load hook;
 *   - 1.4.0 PsSetCreateThreadNotifyRoutine: system-wide remote thread create hook.
 *
 * No SSDT, KiServiceTable, IDT or ntoskrnl code patching is performed.
 */
#include "Driver.h"

static EX_CALLBACK_FUNCTION ApigRegistryCallback;

/* These notifications can nest on an already busy kernel stack. One private
 * nonpaged scratch block per invocation, including synchronous reentry. */
typedef struct _APIG_PATHS {
    WCHAR Caller[DREAMAV_APIG_MAX_PATTERN];
    WCHAR Target[DREAMAV_APIG_MAX_PATTERN];
    WCHAR Extra[DREAMAV_APIG_MAX_PATTERN];
} APIG_PATHS;

_Must_inspect_result_ _Ret_maybenull_
static APIG_PATHS *ApigAllocatePaths(VOID)
{
    APIG_PATHS *paths = ExAllocatePoolUninitialized(NonPagedPoolNx, sizeof(*paths), DREAMAV_APIG_TAG);
    if (paths == NULL) {
        InterlockedExchange(&g_ApigLastError, STATUS_INSUFFICIENT_RESOURCES);
    } else {
        /* Older Win10 kernels do not provide native pool zeroing. */
        RtlZeroMemory(paths, sizeof(*paths));
    }
    return paths;
}

static OB_OPERATION_REGISTRATION g_ApigObOperations[2];
static OB_CALLBACK_REGISTRATION g_ApigObRegistration;
static UNICODE_STRING g_ApigObAltitude;
static UNICODE_STRING g_ApigCmAltitude;
static LARGE_INTEGER g_ApigCmCookie;
static PVOID g_ApigObHandle = NULL;
static BOOLEAN g_ApigObRegistered = FALSE;
static BOOLEAN g_ApigCmRegistered = FALSE;
static BOOLEAN g_ApigProcessNotifyRegistered = FALSE;
static BOOLEAN g_ApigImageNotifyRegistered = FALSE;
static BOOLEAN g_ApigThreadNotifyRegistered = FALSE;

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
    BOOLEAN matchBlocked[DREAMAV_APIG_MAX_OWNERS];
    APIG_PATHS *paths;
    PWCHAR callerPath, targetPath;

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

    paths = ApigAllocatePaths();
    if (paths == NULL) {
        return OB_PREOP_SUCCESS;
    }
    callerPath = paths->Caller;
    targetPath = paths->Target;
    ApigGetProcessImagePath(PsGetCurrentProcess(), callerPath, DREAMAV_APIG_MAX_PATTERN);
    ApigGetProcessImagePath(targetProcess, targetPath, DREAMAV_APIG_MAX_PATTERN);

    for (owner = 0; owner < DREAMAV_APIG_MAX_OWNERS; owner++) {
        ULONG ruleIndex = 0;
        ULONG ruleAction = 0;
        ULONG ruleMask = 0;
        ACCESS_MASK matched;
        if (!ApigFindProcessRule(owner, operationBit, callerPath, targetPath, threadTarget,
                                 *desiredAccess, &ruleIndex, &ruleAction, &ruleMask)) {
            continue;
        }
        matched = *desiredAccess & ruleMask;
        if (matched == 0) {
            continue;
        }
        matchOwners[matchCount] = owner;
        ruleIndices[matchCount] = ruleIndex;
        ruleActions[matchCount] = ruleAction;
        /* The mode can change before event emission. Record the decision. */
        matchBlocked[matchCount] = ruleAction == DREAMAV_APIG_ACTION_BLOCK &&
            ApigRead32(&g_ApigOwnerModes[owner]) == DREAMAV_APIG_MODE_BLOCK;
        if (matchBlocked[matchCount]) {
            blockMask |= matched;
        }
        matchCount++;
    }
    if (blockMask != 0) {
        *desiredAccess &= ~blockMask;
        InterlockedIncrement(&g_ApigProcessAccessBlocked);
    }
    targetPid = (ULONG)(ULONG_PTR)PsGetProcessId(targetProcess);
    for (owner = 0; owner < matchCount; owner++) {
        ULONG matchedOwner = matchOwners[owner];
        NTSTATUS resultStatus = STATUS_SUCCESS;
        ULONG flags = (threadTarget ? DREAMAV_APIG_EVENT_FLAG_THREAD_TARGET : 0u) |
                      (isDuplicate ? DREAMAV_APIG_EVENT_FLAG_DUPLICATE : 0u);
        if (matchBlocked[owner]) {
            resultStatus = STATUS_ACCESS_DENIED;
        } else if (ruleActions[owner] == DREAMAV_APIG_ACTION_BLOCK) {
            flags |= DREAMAV_APIG_EVENT_FLAG_WOULD_BLOCK;
        }
        InterlockedIncrement(&g_ApigProcessAccessChecks);
        ApigPushEvent(matchedOwner, DREAMAV_APIG_RULE_PROCESS_ACCESS,
                      ruleActions[owner], operationBit, ruleIndices[owner],
                      (ULONG)(ULONG_PTR)PsGetCurrentProcessId(), targetPid,
                      (ULONG)originalAccess, (ULONG)(*desiredAccess), resultStatus,
                      flags, callerPath, targetPath, L"");
    }
    ExFreePoolWithTag(paths, DREAMAV_APIG_TAG);
    return OB_PREOP_SUCCESS;
}

static BOOLEAN ApigRegistryObjectPath(_In_ PVOID KeyObject,
                                      _Out_writes_(Cch) PWCHAR Buffer, _In_ ULONG Cch)
{
    PCUNICODE_STRING keyName = NULL;
    if (Buffer == NULL || Cch == 0) {
        return FALSE;
    }
    Buffer[0] = L'\0';
    if (KeyObject == NULL) {
        return FALSE;
    }
    if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&g_ApigCmCookie, KeyObject, NULL,
                                               &keyName, 0)) || keyName == NULL) {
        return FALSE;
    }
    ApigCopyUnicode(Buffer, Cch, keyName);
    CmCallbackReleaseKeyObjectIDEx(keyName);
    return Buffer[0] != L'\0';
}

_Use_decl_annotations_
static NTSTATUS ApigRegistryCallback(PVOID CallbackContext, PVOID Argument1, PVOID Argument2)
{
    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PCUNICODE_STRING rawKeyName = NULL;
    PCUNICODE_STRING rawValueName = NULL;
    PVOID keyObject = NULL;
    HANDLE extraFileHandle = NULL;
    ULONG operationBit = 0;
    ULONG originalAccess = 0;
    ULONG appliedAccess = 0;
    BOOLEAN blockActive = FALSE;
    ULONG owner;
    ULONG matchCount = 0;
    ULONG matchOwners[DREAMAV_APIG_MAX_OWNERS];
    ULONG ruleIndices[DREAMAV_APIG_MAX_OWNERS];
    ULONG ruleActions[DREAMAV_APIG_MAX_OWNERS];
    BOOLEAN matchBlocked[DREAMAV_APIG_MAX_OWNERS];
    NTSTATUS status = STATUS_SUCCESS;
    APIG_PATHS *paths;
    PWCHAR keyBuffer, valueBuffer, callerPath;
    ULONG keyChars;
    ULONG suffixChars;
    ULONG copyChars;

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
        rawValueName = info->NewName;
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
        extraFileHandle = info->FileHandle;
        operationBit = DREAMAV_APIG_REG_OP_RESTORE;
        break;
    }
    case RegNtPreLoadKey: {
        PREG_LOAD_KEY_INFORMATION info = (PREG_LOAD_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        rawKeyName = info->KeyName;
        rawValueName = info->SourceFile;
        operationBit = DREAMAV_APIG_REG_OP_LOAD_KEY;
        break;
    }
    case RegNtPreUnLoadKey: {
        PREG_UNLOAD_KEY_INFORMATION info = (PREG_UNLOAD_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        operationBit = DREAMAV_APIG_REG_OP_UNLOAD_KEY;
        break;
    }
    case RegNtPreReplaceKey: {
        PREG_REPLACE_KEY_INFORMATION info = (PREG_REPLACE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        rawValueName = info->NewFileName != NULL ? info->NewFileName : info->OldFileName;
        operationBit = DREAMAV_APIG_REG_OP_REPLACE_KEY;
        break;
    }
    case RegNtPreSaveKey: {
        PREG_SAVE_KEY_INFORMATION info = (PREG_SAVE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        extraFileHandle = info->FileHandle;
        operationBit = DREAMAV_APIG_REG_OP_SAVE_KEY;
        break;
    }
    case RegNtPreQueryKey: {
        PREG_QUERY_KEY_INFORMATION info = (PREG_QUERY_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        operationBit = DREAMAV_APIG_REG_OP_QUERY_KEY;
        break;
    }
    case RegNtPreQueryValueKey: {
        PREG_QUERY_VALUE_KEY_INFORMATION info =
            (PREG_QUERY_VALUE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        rawValueName = info->ValueName;
        operationBit = DREAMAV_APIG_REG_OP_QUERY_VALUE;
        break;
    }
    case RegNtPreEnumerateKey: {
        PREG_ENUMERATE_KEY_INFORMATION info =
            (PREG_ENUMERATE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        operationBit = DREAMAV_APIG_REG_OP_ENUMERATE_KEY;
        break;
    }
    case RegNtPreEnumerateValueKey: {
        PREG_ENUMERATE_VALUE_KEY_INFORMATION info =
            (PREG_ENUMERATE_VALUE_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        operationBit = DREAMAV_APIG_REG_OP_ENUMERATE_VALUE;
        break;
    }
    case RegNtPreOpenKey: {
        /* This legacy notification contains CompleteName only. DesiredAccess
         * belongs to the extended notification below. */
        PREG_PRE_OPEN_KEY_INFORMATION info = (PREG_PRE_OPEN_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        rawKeyName = info->CompleteName;
        operationBit = DREAMAV_APIG_REG_OP_OPEN_KEY;
        break;
    }
    case RegNtPreOpenKeyEx: {
        PREG_OPEN_KEY_INFORMATION_V1 info =
            (PREG_OPEN_KEY_INFORMATION_V1)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        /* 1.7.0: RegOpenKeyExW/winreg 以根键句柄 + 相对路径调用 NtOpenKey，
         * CompleteName 可能是相对路径；用 RootObject 补全完整原生路径。 */
        keyObject = info->RootObject;
        rawKeyName = info->CompleteName;
        originalAccess = (ULONG)info->DesiredAccess;
        operationBit = DREAMAV_APIG_REG_OP_OPEN_KEY;
        break;
    }
    case RegNtPreSetInformationKey: {
        PREG_SET_INFORMATION_KEY_INFORMATION info =
            (PREG_SET_INFORMATION_KEY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        operationBit = DREAMAV_APIG_REG_OP_SET_INFORMATION_KEY;
        break;
    }
    case RegNtPreQueryKeySecurity: {
        PREG_QUERY_KEY_SECURITY_INFORMATION info =
            (PREG_QUERY_KEY_SECURITY_INFORMATION)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        keyObject = info->Object;
        operationBit = DREAMAV_APIG_REG_OP_QUERY_SECURITY;
        break;
    }
    case RegNtPreCreateKeyEx: {
        PREG_CREATE_KEY_INFORMATION_V1 info =
            (PREG_CREATE_KEY_INFORMATION_V1)Argument2;
        if (info == NULL) {
            return STATUS_SUCCESS;
        }
        /* RegCreateKeyExW passes a root key handle plus a relative subkey,
         * just like RegOpenKeyExW.  Resolve RootObject so create_key rules
         * match the full native path instead of a bare relative leaf. */
        keyObject = info->RootObject;
        rawKeyName = info->CompleteName;
        operationBit = DREAMAV_APIG_REG_OP_CREATE_KEY;
        break;
    }
    default:
        return STATUS_SUCCESS;
    }
    /* 1.6.0/1.7.0: 无显式只读审计（查询/枚举/打开键/安全描述符查询）规则时跳过
     * 路径解析与规则扫描，避免读热路径开销。 */
    if ((operationBit & DREAMAV_APIG_REG_OP_READ_AUDIT_MASK) != 0 &&
        ApigRead32(&g_ApigRegistryQueryRuleCount) == 0) {
        return STATUS_SUCCESS;
    }

    paths = ApigAllocatePaths();
    if (paths == NULL) {
        return STATUS_SUCCESS;
    }
    keyBuffer = paths->Target;
    valueBuffer = paths->Extra;
    callerPath = paths->Caller;
    if (keyObject != NULL) {
        (VOID)ApigRegistryObjectPath(keyObject, keyBuffer, DREAMAV_APIG_MAX_PATTERN);
    }
    if (rawKeyName != NULL && rawKeyName->Buffer != NULL && rawKeyName->Length > 0) {
        if (keyBuffer[0] == L'\0' || rawKeyName->Buffer[0] == L'\\') {
            ApigCopyUnicode(keyBuffer, DREAMAV_APIG_MAX_PATTERN, rawKeyName);
        } else {
            /* 1.5.0: RegLoadKey carries the root key object plus a relative
             * KeyName; compose the full native key path for rule matching. */
            keyChars = ApigWideLength(keyBuffer, DREAMAV_APIG_MAX_PATTERN);
            suffixChars = rawKeyName->Length / sizeof(WCHAR);
            if (keyChars + 1 < DREAMAV_APIG_MAX_PATTERN) {
                keyBuffer[keyChars++] = L'\\';
                copyChars = suffixChars;
                if (keyChars + copyChars >= DREAMAV_APIG_MAX_PATTERN) {
                    copyChars = DREAMAV_APIG_MAX_PATTERN - keyChars - 1;
                }
                RtlCopyMemory(keyBuffer + keyChars, rawKeyName->Buffer,
                              copyChars * sizeof(WCHAR));
                keyBuffer[keyChars + copyChars] = L'\0';
            }
        }
    }
    if (keyBuffer[0] == L'\0') {
        goto Cleanup;
    }
    if (rawValueName != NULL && rawValueName->Buffer != NULL) {
        ApigCopyUnicode(valueBuffer, DREAMAV_APIG_MAX_PATTERN, rawValueName);
    } else if (extraFileHandle != NULL) {
        ApigGetFileHandlePath(extraFileHandle, valueBuffer, DREAMAV_APIG_MAX_PATTERN);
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
        matchBlocked[matchCount] = ruleAction == DREAMAV_APIG_ACTION_BLOCK &&
            ApigRead32(&g_ApigOwnerModes[owner]) == DREAMAV_APIG_MODE_BLOCK;
        if (matchBlocked[matchCount]) {
            blockActive = TRUE;
        }
        matchCount++;
    }
    if (matchCount == 0) {
        goto Cleanup;
    }
    if (blockActive) {
        status = STATUS_ACCESS_DENIED;
        InterlockedIncrement(&g_ApigRegistryBlocked);
    }
    /* 1.7.0: open_key 事件用 OriginalAccess/AppliedAccess 记录期望与最终访问权限；
     * 其他注册表操作保持 0，不改动既有事件语义。 */
    if (operationBit == DREAMAV_APIG_REG_OP_OPEN_KEY) {
        appliedAccess = blockActive ? 0 : originalAccess;
    }
    for (owner = 0; owner < matchCount; owner++) {
        ULONG matchedOwner = matchOwners[owner];
        ULONG flags = 0;
        if (ruleActions[owner] == DREAMAV_APIG_ACTION_BLOCK && !matchBlocked[owner]) {
            flags |= DREAMAV_APIG_EVENT_FLAG_WOULD_BLOCK;
        }
        InterlockedIncrement(&g_ApigRegistryChecks);
        /* AppliedAccess reflects the aggregate result; ResultStatus, as with
         * process access, reports only this owner's enforcement decision. */
        ApigPushEvent(matchedOwner, DREAMAV_APIG_RULE_REGISTRY, ruleActions[owner],
                      operationBit, ruleIndices[owner],
                      (ULONG)(ULONG_PTR)PsGetCurrentProcessId(), 0, originalAccess,
                      appliedAccess, matchBlocked[owner] ? STATUS_ACCESS_DENIED : STATUS_SUCCESS,
                      flags, callerPath, keyBuffer, valueBuffer);
    }
Cleanup:
    ExFreePoolWithTag(paths, DREAMAV_APIG_TAG);
    return status;
}

static VOID ApigProcessNotify(_In_ PEPROCESS Process, _In_ HANDLE ProcessId,
                              _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    APIG_PATHS *paths;
    PWCHAR imagePath, callerPath, extra;
    BOOLEAN blockActive = FALSE;
    ULONG owner;
    ULONG matchCount = 0;
    ULONG matchOwners[DREAMAV_APIG_MAX_OWNERS];
    ULONG ruleIndices[DREAMAV_APIG_MAX_OWNERS];
    ULONG ruleActions[DREAMAV_APIG_MAX_OWNERS];
    BOOLEAN matchBlocked[DREAMAV_APIG_MAX_OWNERS];

    if (CreateInfo == NULL) {
        return;
    }
    if (ApigRead32(&g_ApigProcessCreateRuleCount) == 0) {
        return;
    }
    paths = ApigAllocatePaths();
    if (paths == NULL) {
        return;
    }
    imagePath = paths->Target;
    callerPath = paths->Caller;
    extra = paths->Extra;
    if (Process != NULL) {
        ApigGetProcessImagePath(Process, imagePath, DREAMAV_APIG_MAX_PATTERN);
    }
    if (imagePath[0] != L'\\') {
        /* Reuse the event scratch buffer before it holds the command line. */
        PWCHAR rawImage = extra;
        ApigCopyUnicode(rawImage, DREAMAV_APIG_MAX_PATTERN, CreateInfo->ImageFileName);
        ApigNormalizeImagePath(rawImage, DREAMAV_APIG_MAX_PATTERN);
        if (rawImage[0] != L'\0') {
            ApigCopyChars(imagePath, DREAMAV_APIG_MAX_PATTERN, rawImage,
                          ApigWideLength(rawImage, DREAMAV_APIG_MAX_PATTERN));
        }
    }
    if (imagePath[0] == L'\0') {
        goto Cleanup;
    }
    ApigGetProcessImagePath(PsGetCurrentProcess(), callerPath, DREAMAV_APIG_MAX_PATTERN);
    for (owner = 0; owner < DREAMAV_APIG_MAX_OWNERS; owner++) {
        ULONG ruleIndex = 0;
        ULONG ruleAction = 0;
        /* 1.7.2: match against the full length-delimited command line; no
         * 260-character pre-truncation bypass. */
        if (!ApigFindProcessCreateRule(owner, callerPath, imagePath,
                                       CreateInfo->CommandLine,
                                       &ruleIndex, &ruleAction)) {
            continue;
        }
        matchOwners[matchCount] = owner;
        ruleIndices[matchCount] = ruleIndex;
        ruleActions[matchCount] = ruleAction;
        matchBlocked[matchCount] = ruleAction == DREAMAV_APIG_ACTION_BLOCK &&
            ApigRead32(&g_ApigOwnerModes[owner]) == DREAMAV_APIG_MODE_BLOCK;
        if (matchBlocked[matchCount]) {
            blockActive = TRUE;
        }
        matchCount++;
    }
    if (matchCount == 0) {
        goto Cleanup;
    }
    /* Event payload is bounded to 260 chars; copy only when an event is
     * actually emitted (keeps the no-match hot path copy-free). */
    ApigCopyUnicode(extra, DREAMAV_APIG_MAX_PATTERN, CreateInfo->CommandLine);
    if (blockActive) {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        InterlockedIncrement(&g_ApigProcessCreateBlocked);
    }
    for (owner = 0; owner < matchCount; owner++) {
        ULONG matchedOwner = matchOwners[owner];
        ULONG flags = 0;
        if (ruleActions[owner] == DREAMAV_APIG_ACTION_BLOCK && !matchBlocked[owner]) {
            flags |= DREAMAV_APIG_EVENT_FLAG_WOULD_BLOCK;
        }
        InterlockedIncrement(&g_ApigProcessCreateChecks);
        ApigPushEvent(matchedOwner, DREAMAV_APIG_RULE_PROCESS_CREATE,
                      ruleActions[owner], 0, ruleIndices[owner],
                      (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId,
                      (ULONG)(ULONG_PTR)ProcessId, 0, 0,
                      matchBlocked[owner] ? STATUS_ACCESS_DENIED : STATUS_SUCCESS,
                      flags, callerPath, imagePath, extra);
    }
Cleanup:
    ExFreePoolWithTag(paths, DREAMAV_APIG_TAG);
}

/* 1.4.0: system-wide image-load hook.  Runs at PASSIVE_LEVEL; path lookups are
 * still IRQL-guarded because the notify contract is conservative.  Notify
 * callbacks cannot veto a load, so only monitor rules are accepted for this
 * type (validated in ApigValidateRule). */
static VOID ApigImageNotify(_In_opt_ PUNICODE_STRING FullImageName,
                            _In_ HANDLE ProcessId, _In_ PIMAGE_INFO ImageInfo)
{
    APIG_PATHS *paths;
    PWCHAR imagePath, callerPath;
    PCWSTR kind;
    BOOLEAN kernelImage;
    ULONG owner;

    if (ApigRead32(&g_ApigKernelImageRuleCount) == 0 ||
        FullImageName == NULL || FullImageName->Buffer == NULL ||
        FullImageName->Length == 0) {
        return;
    }
    kernelImage = (ImageInfo != NULL && ImageInfo->SystemModeImage) ||
                  ProcessId == NULL;
    kind = kernelImage ? L"kernel" : L"user";
    paths = ApigAllocatePaths();
    if (paths == NULL) {
        return;
    }
    imagePath = paths->Target;
    callerPath = paths->Caller;
    ApigCopyUnicode(imagePath, DREAMAV_APIG_MAX_PATTERN, FullImageName);
    ApigNormalizeImagePath(imagePath, DREAMAV_APIG_MAX_PATTERN);
    if (imagePath[0] == L'\0') {
        goto Cleanup;
    }
    ApigGetProcessImagePath(PsGetCurrentProcess(), callerPath,
                            DREAMAV_APIG_MAX_PATTERN);
    for (owner = 0; owner < DREAMAV_APIG_MAX_OWNERS; owner++) {
        ULONG ruleIndex = 0;
        ULONG ruleAction = 0;
        if (!ApigFindKernelImageRule(owner, callerPath, imagePath, kind,
                                     &ruleIndex, &ruleAction)) {
            continue;
        }
        ApigPushEvent(owner, DREAMAV_APIG_RULE_KERNEL_IMAGE, ruleAction,
                      DREAMAV_APIG_IMAGE_OP_LOAD, ruleIndex,
                      (ULONG)(ULONG_PTR)PsGetCurrentProcessId(),
                      (ULONG)(ULONG_PTR)ProcessId, 0, 0, STATUS_SUCCESS, 0,
                       callerPath, imagePath, kind);
    }
Cleanup:
    ExFreePoolWithTag(paths, DREAMAV_APIG_TAG);
}

/* 1.4.0: system-wide thread-creation hook.  Only cross-process creations are
 * recorded; same-process and system-idle threads return immediately.  The
 * callback runs on every system/user thread, so keep the no-match path cheap
 * and avoid lookups when the rule list is empty.  Cannot veto creation; handle
 * open interception remains in ApigObjectPreOperation. */
static VOID ApigThreadNotify(_In_ HANDLE ProcessId, _In_ HANDLE ThreadId,
                             _In_ BOOLEAN Create)
{
    APIG_PATHS *paths;
    PWCHAR callerPath, targetPath;
    WCHAR extra[24];
    PEPROCESS targetProcess = NULL;
    ULONG callerPid;
    ULONG owner;

    /* Thread notifications may run at APC_LEVEL. The Unicode matcher uses
     * RtlUpcaseUnicodeChar, which requires PASSIVE_LEVEL, even on a miss. */
    if (!Create || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        ApigRead32(&g_ApigThreadCreateRuleCount) == 0) {
        return;
    }
    callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if (ProcessId == NULL || ProcessId == (HANDLE)(ULONG_PTR)callerPid ||
        ProcessId == (HANDLE)(ULONG_PTR)4) {
        return;
    }
    paths = ApigAllocatePaths();
    if (paths == NULL) {
        return;
    }
    callerPath = paths->Caller;
    targetPath = paths->Target;
    extra[0] = L'\0';
    ApigGetProcessImagePath(PsGetCurrentProcess(), callerPath,
                            DREAMAV_APIG_MAX_PATTERN);
    if (NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &targetProcess)) &&
        targetProcess != NULL) {
        ApigGetProcessImagePath(targetProcess, targetPath,
                                DREAMAV_APIG_MAX_PATTERN);
        ObDereferenceObject(targetProcess);
    }
    (VOID)RtlStringCchPrintfW(extra, RTL_NUMBER_OF(extra), L"%lu",
                              (ULONG)(ULONG_PTR)ThreadId);
    for (owner = 0; owner < DREAMAV_APIG_MAX_OWNERS; owner++) {
        ULONG ruleIndex = 0;
        ULONG ruleAction = 0;
        if (!ApigFindThreadCreateRule(owner, callerPath, targetPath,
                                      &ruleIndex, &ruleAction)) {
            continue;
        }
        ApigPushEvent(owner, DREAMAV_APIG_RULE_THREAD_CREATE, ruleAction,
                      DREAMAV_APIG_THREAD_OP_CREATE, ruleIndex,
                      callerPid, (ULONG)(ULONG_PTR)ProcessId, 0, 0,
                       STATUS_SUCCESS, 0, callerPath, targetPath, extra);
    }
    ExFreePoolWithTag(paths, DREAMAV_APIG_TAG);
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

    status = PsSetLoadImageNotifyRoutine(ApigImageNotify);
    if (NT_SUCCESS(status)) {
        g_ApigImageNotifyRegistered = TRUE;
        mask |= DREAMAV_APIG_CB_IMAGE_LOAD;
    } else {
        lastError = status;
    }

    status = PsSetCreateThreadNotifyRoutine(ApigThreadNotify);
    if (NT_SUCCESS(status)) {
        g_ApigThreadNotifyRegistered = TRUE;
        mask |= DREAMAV_APIG_CB_THREAD_CREATE;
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
    if (g_ApigThreadNotifyRegistered) {
        (VOID)PsRemoveCreateThreadNotifyRoutine(ApigThreadNotify);
        g_ApigThreadNotifyRegistered = FALSE;
    }
    if (g_ApigImageNotifyRegistered) {
        (VOID)PsRemoveLoadImageNotifyRoutine(ApigImageNotify);
        g_ApigImageNotifyRegistered = FALSE;
    }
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
