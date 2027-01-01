/*
 * DreamAVApiGuard: kernel-mode API interception driver control plane.
 *
 * The driver exposes a small control device for the partner loader:
 *   - rule snapshot upload (max 512 rules in the shared pool, max 480 per
 *     tenant with 32 slots reserved for the other owner, no built-ins);
 *   - monitor/block mode and anchor PID self-protection;
 *   - bounded event ring for matched API primitive interceptions.
 *
 * Interception itself lives in Intercept.c and uses only documented Windows
 * kernel callbacks (ObRegisterCallbacks / CmRegisterCallbackEx /
 * PsSetCreateProcessNotifyRoutineEx / PsSetLoadImageNotifyRoutine /
 * PsSetCreateThreadNotifyRoutine; 1.5.0 extends CmRegisterCallbackEx with
 * registry hive load/unload/replace/save lifecycle notifications; 1.6.0 adds
 * opt-in registry read/query/enumerate monitor or block hooks). No SSDT,
 * KiServiceTable or ntoskrnl code patching.
 */
#include "Driver.h"

#pragma warning(disable: 4996) /* ExAllocatePoolWithTag for older Win10 support */

DECLARE_CONST_UNICODE_STRING(ApigDeviceSddl,
    L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;IU)");

C_ASSERT(sizeof(DREAMAV_APIG_VERSION) == 32);
C_ASSERT(sizeof(DREAMAV_APIG_STATUS) == 88);
C_ASSERT(sizeof(DREAMAV_APIG_RULE) == 1320);
C_ASSERT(sizeof(DREAMAV_APIG_SET_RULES_INPUT) == 675848);
C_ASSERT(sizeof(DREAMAV_APIG_GET_RULES_OUTPUT) == 675848);
C_ASSERT(sizeof(DREAMAV_APIG_MODE_INPUT) == 8);
C_ASSERT(sizeof(DREAMAV_APIG_ANCHOR_INPUT) == 8);
C_ASSERT(sizeof(DREAMAV_APIG_OWNER_INPUT) == 8);
C_ASSERT(sizeof(DREAMAV_APIG_EVENT) == 1608);
C_ASSERT(sizeof(DREAMAV_APIG_EVENTS_INPUT) == 8);
C_ASSERT(sizeof(DREAMAV_APIG_EVENTS_OUTPUT) == 25736);
C_ASSERT(FIELD_OFFSET(DREAMAV_APIG_EVENT, Caller) == 48);
C_ASSERT(FIELD_OFFSET(DREAMAV_APIG_EVENT, Target) == 568);
C_ASSERT(FIELD_OFFSET(DREAMAV_APIG_EVENT, Extra) == 1088);

PDEVICE_OBJECT g_ApiGuardDevice = NULL;
EX_PUSH_LOCK g_ApigRuleLock;
DREAMAV_APIG_RULE g_ApigRules[DREAMAV_APIG_MAX_RULES];
#define APIG_RULE_TYPE_SLOTS 5u
static ULONG g_ApigTypeRuleIndex[DREAMAV_APIG_MAX_OWNERS][APIG_RULE_TYPE_SLOTS]
                                [DREAMAV_APIG_MAX_RULES];
static ULONG g_ApigTypeRuleCount[DREAMAV_APIG_MAX_OWNERS][APIG_RULE_TYPE_SLOTS];
static ULONG g_ApigRuleLocalIndex[DREAMAV_APIG_MAX_RULES];
volatile LONG g_ApigRuleCount = 0;
volatile LONG g_ApigProcessRuleCount = 0;
volatile LONG g_ApigRegistryRuleCount = 0;
/* 1.6.0 起为查询/枚举规则数；1.7.0 扩展为全部只读审计（查询/枚举/打开键/
 * 安全描述符查询）规则数，用于读热路径快速返回。 */
volatile LONG g_ApigRegistryQueryRuleCount = 0;
volatile LONG g_ApigProcessCreateRuleCount = 0;
volatile LONG g_ApigKernelImageRuleCount = 0;
volatile LONG g_ApigThreadCreateRuleCount = 0;
volatile LONG g_ApigRuleGeneration = 0;
volatile LONG g_ApigOwnerModes[DREAMAV_APIG_MAX_OWNERS];
volatile LONG g_ApigAnchorPid[DREAMAV_APIG_MAX_OWNERS];
volatile LONG g_ApigProcessAccessChecks = 0;
volatile LONG g_ApigProcessAccessBlocked = 0;
volatile LONG g_ApigRegistryChecks = 0;
volatile LONG g_ApigRegistryBlocked = 0;
volatile LONG g_ApigProcessCreateChecks = 0;
volatile LONG g_ApigProcessCreateBlocked = 0;
volatile LONG g_ApigCallbackMask = 0;
volatile LONG g_ApigLastError = 0;

static KSPIN_LOCK g_ApigEventLock;
static PDREAMAV_APIG_EVENT g_ApigEvents = NULL;
static ULONG g_ApigEventHead[DREAMAV_APIG_MAX_OWNERS];
static ULONG g_ApigEventTail[DREAMAV_APIG_MAX_OWNERS];
static volatile LONG g_ApigEventCount[DREAMAV_APIG_MAX_OWNERS];
static volatile LONG g_ApigEventDropped[DREAMAV_APIG_MAX_OWNERS];
static UNICODE_STRING g_ApigDeviceName;
static UNICODE_STRING g_ApigSymbolicLinkName;
static const GUID g_ApigDeviceClassGuid =
    {0x6d2f0ea1, 0x7b3c, 0x4f52, {0x9f, 0x2a, 0x51, 0x6c, 0x3d, 0x72, 0x84, 0x25}};

ULONG ApigRead32(_In_ volatile LONG *Value)
{
    return (ULONG)InterlockedCompareExchange(Value, 0, 0);
}

static BOOLEAN ApigOwnerValid(_In_ ULONG Owner)
{
    return Owner < DREAMAV_APIG_MAX_OWNERS;
}

ULONG ApigWideLength(_In_opt_ PCWSTR Text, _In_ ULONG MaxChars)
{
    ULONG index = 0;
    if (Text == NULL) {
        return 0;
    }
    while (index < MaxChars && Text[index] != L'\0') {
        index++;
    }
    return index;
}

VOID ApigCopyChars(_Out_writes_(Cch) PWCHAR Destination, _In_ ULONG Cch,
                   _In_opt_ PCWSTR Source, _In_ ULONG SourceChars)
{
    ULONG count;
    if (Destination == NULL || Cch == 0) {
        return;
    }
    if (Source == NULL) {
        SourceChars = 0;
    }
    count = SourceChars;
    if (count >= Cch) {
        count = Cch - 1;
    }
    if (count != 0) {
        RtlCopyMemory(Destination, Source, count * sizeof(WCHAR));
    }
    Destination[count] = L'\0';
}

VOID ApigCopyUnicode(_Out_writes_(Cch) PWCHAR Destination, _In_ ULONG Cch,
                     _In_opt_ PCUNICODE_STRING Source)
{
    ULONG chars = 0;
    if (Source != NULL && Source->Buffer != NULL) {
        chars = Source->Length / sizeof(WCHAR);
    }
    ApigCopyChars(Destination, Cch, Source != NULL ? Source->Buffer : NULL, chars);
}

static BOOLEAN ApigTerminated(_In_ const WCHAR *Text, _In_ ULONG MaxChars)
{
    return ApigWideLength(Text, MaxChars) < MaxChars;
}

static WCHAR ApigUpcase(_In_ WCHAR Ch)
{
    return (WCHAR)RtlUpcaseUnicodeChar(Ch);
}

static BOOLEAN ApigCharEqual(_In_ WCHAR Left, _In_ WCHAR Right)
{
    if (Left == Right) {
        return TRUE;
    }
    /* 1.7.3: a backslash in a rule pattern (path rules such as *\users\public\*)
     * also matches a forward slash in the text, because Win32 command lines and
     * image paths accept both separators.  The equivalence is deliberately
     * one-way: a literal '/' in a rule (switch patterns such as *\/clear*, URL
     * patterns such as *://*) keeps matching only a real forward slash and is
     * never confused with a path backslash like C:\clear-backup.csv. */
    if (Left == L'\\' && Right == L'/') {
        return TRUE;
    }
    return ApigUpcase(Left) == ApigUpcase(Right);
}

BOOLEAN ApigWildcardMatch(_In_ PCWSTR Pattern, _In_ ULONG PatternChars,
                          _In_ PCWSTR Text, _In_ ULONG TextChars)
{
    ULONG pi = 0;
    ULONG ti = 0;
    ULONG star = 0xFFFFFFFFu;
    ULONG mark = 0;
    if (Pattern == NULL || PatternChars == 0) {
        return TRUE;
    }
    if (Text == NULL) {
        TextChars = 0;
    }
    while (ti < TextChars) {
        if (pi < PatternChars && Pattern[pi] == L'*') {
            star = pi++;
            mark = ti;
        } else if (pi < PatternChars &&
                   (Pattern[pi] == L'?' || ApigCharEqual(Pattern[pi], Text[ti]))) {
            pi++;
            ti++;
        } else if (star != 0xFFFFFFFFu) {
            pi = star + 1;
            ti = ++mark;
        } else {
            return FALSE;
        }
    }
    while (pi < PatternChars && Pattern[pi] == L'*') {
        pi++;
    }
    return pi == PatternChars;
}

BOOLEAN ApigMatchTextPattern(_In_ PCWSTR Pattern, _In_opt_ PCWSTR Text)
{
    ULONG patternChars = ApigWideLength(Pattern, DREAMAV_APIG_MAX_PATTERN);
    ULONG textChars;
    if (patternChars == 0) {
        return TRUE;
    }
    if (Text == NULL) {
        Text = L"";
    }
    textChars = ApigWideLength(Text, DREAMAV_APIG_MAX_PATTERN);
    return ApigWildcardMatch(Pattern, patternChars, Text, textChars);
}

/* 1.7.2: length-aware matching for process command lines.  The event output
 * keeps a bounded 260-character copy, but rule matching must inspect the full
 * UNICODE_STRING so an attacker cannot push a malicious switch past 260 chars
 * with benign padding. */
static BOOLEAN ApigMatchTextPatternLength(_In_ PCWSTR Pattern,
                                          _In_opt_ PCWSTR Text,
                                          _In_ ULONG TextChars)
{
    ULONG patternChars = ApigWideLength(Pattern, DREAMAV_APIG_MAX_PATTERN);
    if (patternChars == 0) {
        return TRUE;
    }
    if (Text == NULL) {
        Text = L"";
        TextChars = 0;
    }
    return ApigWildcardMatch(Pattern, patternChars, Text, TextChars);
}

static PCWSTR ApigBaseName(_In_opt_ PCWSTR Path)
{
    PCWSTR base = Path;
    PCWSTR cursor;
    if (Path == NULL) {
        return L"";
    }
    for (cursor = Path; *cursor != L'\0'; cursor++) {
        if (*cursor == L'\\' || *cursor == L'/') {
            base = cursor + 1;
        }
    }
    return base;
}

BOOLEAN ApigMatchProcessPattern(_In_ PCWSTR Pattern, _In_ PCWSTR FullPath)
{
    ULONG patternChars = ApigWideLength(Pattern, DREAMAV_APIG_MAX_PATTERN);
    ULONG index;
    BOOLEAN hasSeparator = FALSE;
    if (patternChars == 0) {
        return TRUE;
    }
    for (index = 0; index < patternChars; index++) {
        if (Pattern[index] == L'\\' || Pattern[index] == L'/' || Pattern[index] == L':') {
            hasSeparator = TRUE;
            break;
        }
    }
    if (!hasSeparator) {
        PCWSTR base = ApigBaseName(FullPath);
        return ApigWildcardMatch(Pattern, patternChars, base,
                                 ApigWideLength(base, DREAMAV_APIG_MAX_PATTERN));
    }
    if (FullPath == NULL) {
        FullPath = L"";
    }
    return ApigWildcardMatch(Pattern, patternChars, FullPath,
                             ApigWideLength(FullPath, DREAMAV_APIG_MAX_PATTERN));
}

BOOLEAN ApigDosPathToNative(_In_ PCWSTR DosPath, _Out_writes_(Cch) PWCHAR Out, _In_ ULONG Cch)
{
    WCHAR linkBuffer[8];
    UNICODE_STRING linkName;
    OBJECT_ATTRIBUTES attributes;
    HANDLE handle = NULL;
    WCHAR targetBuffer[DREAMAV_APIG_MAX_PATTERN];
    UNICODE_STRING target;
    NTSTATUS status;
    ULONG chars;

    if (Out == NULL || Cch < 4 || DosPath == NULL) {
        return FALSE;
    }
    Out[0] = L'\0';
    if (DosPath[0] == L'\0' || DosPath[1] != L':' || DosPath[2] != L'\\') {
        return FALSE;
    }
    if (DosPath[0] == L'\\' || DosPath[0] == L'?') {
        return FALSE;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }
    linkBuffer[0] = L'\\';
    linkBuffer[1] = L'?';
    linkBuffer[2] = L'?';
    linkBuffer[3] = L'\\';
    linkBuffer[4] = (WCHAR)RtlUpcaseUnicodeChar(DosPath[0]);
    linkBuffer[5] = L':';
    linkBuffer[6] = L'\0';
    RtlInitUnicodeString(&linkName, linkBuffer);
    InitializeObjectAttributes(&attributes, &linkName,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwOpenSymbolicLinkObject(&handle, SYMBOLIC_LINK_QUERY, &attributes);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }
    target.Buffer = targetBuffer;
    target.Length = 0;
    target.MaximumLength = (USHORT)((DREAMAV_APIG_MAX_PATTERN - 1) * sizeof(WCHAR));
    status = ZwQuerySymbolicLinkObject(handle, &target, NULL);
    ZwClose(handle);
    if (!NT_SUCCESS(status) || target.Length == 0) {
        return FALSE;
    }
    chars = target.Length / sizeof(WCHAR);
    if (chars + 2 >= Cch) {
        chars = Cch - 3;
    }
    RtlCopyMemory(Out, targetBuffer, chars * sizeof(WCHAR));
    Out[chars] = L'\0';
    {
        ULONG restChars = ApigWideLength(DosPath + 2, DREAMAV_APIG_MAX_PATTERN);
        if (chars + 1 + restChars >= Cch) {
            restChars = Cch - chars - 2;
        }
        RtlCopyMemory(Out + chars, DosPath + 2, restChars * sizeof(WCHAR));
        Out[chars + restChars] = L'\0';
    }
    return TRUE;
}

VOID ApigNormalizeImagePath(_Inout_updates_(Cch) PWCHAR Buffer, _In_ ULONG Cch)
{
    WCHAR converted[DREAMAV_APIG_MAX_PATTERN];
    ULONG length;
    if (Buffer == NULL || Cch == 0) {
        return;
    }
    if (Cch >= 4 && Buffer[0] == L'\\' && Buffer[1] == L'?' &&
        Buffer[2] == L'?' && Buffer[3] == L'\\') {
        length = ApigWideLength(Buffer + 4, Cch - 4);
        ApigCopyChars(Buffer, Cch, Buffer + 4, length);
    }
    if (Cch >= 3 && Buffer[0] != L'\0' && Buffer[1] == L':' && Buffer[2] == L'\\') {
        if (ApigDosPathToNative(Buffer, converted, DREAMAV_APIG_MAX_PATTERN)) {
            length = ApigWideLength(converted, DREAMAV_APIG_MAX_PATTERN);
            if (length >= Cch) {
                length = Cch - 1;
            }
            ApigCopyChars(Buffer, Cch, converted, length);
        }
    }
}

VOID ApigGetProcessImagePath(_In_opt_ PEPROCESS Process,
                             _Out_writes_(Cch) PWCHAR Buffer, _In_ ULONG Cch)
{
    PUNICODE_STRING imageName = NULL;
    ULONG chars;
    NTSTATUS status;
    if (Buffer == NULL || Cch == 0) {
        return;
    }
    Buffer[0] = L'\0';
    if (Process == NULL) {
        return;
    }
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        status = SeLocateProcessImageName(Process, &imageName);
        if (NT_SUCCESS(status) && imageName != NULL && imageName->Buffer != NULL) {
            chars = imageName->Length / sizeof(WCHAR);
            ApigCopyChars(Buffer, Cch, imageName->Buffer, chars);
            ExFreePool(imageName);
            ApigNormalizeImagePath(Buffer, Cch);
            if (Buffer[0] != L'\0') {
                return;
            }
        } else if (imageName != NULL) {
            ExFreePool(imageName);
        }
    }
    }

/* 1.5.0: resolve a registry hive file handle (RegSaveKey / RegRestoreKey) to a
 * normalized path so rules can match source/destination hive files with the
 * same wildcard semantics as image paths.  Best-effort and PASSIVE-only. */
VOID ApigGetFileHandlePath(_In_ HANDLE FileHandle,
                           _Out_writes_(Cch) PWCHAR Buffer, _In_ ULONG Cch)
{
    PFILE_OBJECT fileObject = NULL;
    PDEVICE_OBJECT device = NULL;
    UNICODE_STRING dosName;
    WCHAR ch = L'\0';
    ULONG pos = 0;
    ULONG i;
    ULONG chars;
    ULONG start;
    ULONG nameChars;
    NTSTATUS status;

    if (Buffer == NULL || Cch == 0) {
        return;
    }
    Buffer[0] = L'\0';
    if (FileHandle == NULL || KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }
    status = ObReferenceObjectByHandle(FileHandle, 0, *IoFileObjectType, KernelMode,
                                       (PVOID *)&fileObject, NULL);
    if (!NT_SUCCESS(status) || fileObject == NULL) {
        return;
    }
    RtlZeroMemory(&dosName, sizeof(dosName));
    device = fileObject->DeviceObject;
    if (fileObject->Vpb != NULL && fileObject->Vpb->DeviceObject != NULL) {
        device = fileObject->Vpb->DeviceObject;
    }
    if (device != NULL &&
        NT_SUCCESS(IoVolumeDeviceToDosName(device, &dosName)) &&
        dosName.Buffer != NULL && dosName.Length > 0) {
        ULONG maxChars = dosName.MaximumLength / sizeof(WCHAR);
        ULONG lenChars = dosName.Length / sizeof(WCHAR);
        if (lenChars > maxChars) {
            lenChars = maxChars;
        }
        _Analysis_assume_(dosName.MaximumLength >= lenChars * sizeof(WCHAR));
        start = 0;
        if (lenChars >= 4 && dosName.Buffer[0] == L'\\' && dosName.Buffer[1] == L'?' &&
            dosName.Buffer[2] == L'?' && dosName.Buffer[3] == L'\\') {
            start = 4;
        }
        /* PREfast 将 IoVolumeDeviceToDosName 返回的 MaximumLength 误判为 0；
         * 上面已把 lenChars 夹到 MaximumLength / sizeof(WCHAR) 以内。 */
#pragma warning(push)
#pragma warning(disable: 6385)
        for (i = start; i < lenChars && pos + 1 < Cch; i++) {
            Buffer[pos++] = dosName.Buffer[i];
        }
#pragma warning(pop)
        if (dosName.Buffer != NULL) {
            ExFreePool(dosName.Buffer);
            dosName.Buffer = NULL;
        }
        nameChars = fileObject->FileName.Length / sizeof(WCHAR);
        if (pos > 0 && fileObject->FileName.Buffer != NULL && nameChars > 0) {
            if (Buffer[pos - 1] != L'\\' && fileObject->FileName.Buffer[0] != L'\\' &&
                pos + 1 < Cch) {
                Buffer[pos++] = L'\\';
            }
            for (i = 0; i < nameChars && pos + 1 < Cch; i++) {
                ch = fileObject->FileName.Buffer[i];
                if (ch != L'\0') {
                    Buffer[pos++] = ch;
                }
            }
        }
        Buffer[pos] = L'\0';
    } else if (fileObject->FileName.Buffer != NULL && fileObject->FileName.Length > 0) {
        ApigCopyUnicode(Buffer, Cch, &fileObject->FileName);
    }
    if (dosName.Buffer != NULL) {
        ExFreePool(dosName.Buffer);
    }
    ObDereferenceObject(fileObject);
    if (Buffer[0] != L'\0') {
        ApigNormalizeImagePath(Buffer, Cch);
    }
}

BOOLEAN ApigFindProcessRule(_In_ ULONG Owner, _In_ ULONG OperationBit,
                            _In_ PCWSTR CallerPath, _In_ PCWSTR TargetPath,
                            _In_ BOOLEAN ThreadTarget, _In_ ACCESS_MASK DesiredAccess,
                            _Out_ PULONG RuleIndex, _Out_ PULONG RuleAction,
                            _Out_ PULONG RuleAccessMask)
{
    BOOLEAN found = FALSE;
    ULONG count;
    ULONG listIndex;
    ACCESS_MASK allowedMask = ThreadTarget ? DREAMAV_APIG_THREAD_STRIP_MASK
                                           : DREAMAV_APIG_PROC_STRIP_MASK;
    *RuleIndex = 0;
    *RuleAction = 0;
    *RuleAccessMask = 0;
    if (!ApigOwnerValid(Owner)) {
        return FALSE;
    }
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&g_ApigRuleLock);
    count = g_ApigTypeRuleCount[Owner][DREAMAV_APIG_RULE_PROCESS_ACCESS - 1u];
    if (count > DREAMAV_APIG_MAX_RULES) {
        count = DREAMAV_APIG_MAX_RULES;
    }
    for (listIndex = 0; listIndex < count; listIndex++) {
        ULONG globalIndex =
            g_ApigTypeRuleIndex[Owner][DREAMAV_APIG_RULE_PROCESS_ACCESS - 1u][listIndex];
        const DREAMAV_APIG_RULE *rule;
        ACCESS_MASK effectiveMask;
        if (globalIndex >= DREAMAV_APIG_MAX_RULES) {
            continue;
        }
        rule = &g_ApigRules[globalIndex];
        if ((rule->Operations & OperationBit) == 0 ||
            !ApigMatchProcessPattern(rule->Caller, CallerPath) ||
            !ApigMatchProcessPattern(rule->Target, TargetPath)) {
            continue;
        }
        effectiveMask = (rule->AccessMask != 0 ? rule->AccessMask
                                               : (ULONG)allowedMask) & allowedMask;
        /* 1.7.1: a matching path/operation rule whose mask has no intersection
         * with the requested access must not shadow a later intersecting rule
         * in the same tenant (e.g. a narrow caller rule followed by a monitor
         * target rule).  Skip it and keep scanning in rule order. */
        if (effectiveMask == 0 || (effectiveMask & DesiredAccess) == 0) {
            continue;
        }
        *RuleIndex = g_ApigRuleLocalIndex[globalIndex];
        *RuleAction = rule->Action;
        *RuleAccessMask = effectiveMask;
        found = TRUE;
        break;
    }
    ExReleasePushLockShared(&g_ApigRuleLock);
    KeLeaveCriticalRegion();
    return found;
}

BOOLEAN ApigFindRegistryRule(_In_ ULONG Owner, _In_ ULONG OperationBit,
                             _In_ PCWSTR CallerPath, _In_ PCWSTR KeyPath,
                             _In_ PCWSTR ValueName,
                             _Out_ PULONG RuleIndex, _Out_ PULONG RuleAction)
{
    BOOLEAN found = FALSE;
    ULONG count;
    ULONG listIndex;
    *RuleIndex = 0;
    *RuleAction = 0;
    if (!ApigOwnerValid(Owner)) {
        return FALSE;
    }
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&g_ApigRuleLock);
    count = g_ApigTypeRuleCount[Owner][DREAMAV_APIG_RULE_REGISTRY - 1u];
    if (count > DREAMAV_APIG_MAX_RULES) {
        count = DREAMAV_APIG_MAX_RULES;
    }
    for (listIndex = 0; listIndex < count; listIndex++) {
        ULONG globalIndex =
            g_ApigTypeRuleIndex[Owner][DREAMAV_APIG_RULE_REGISTRY - 1u][listIndex];
        const DREAMAV_APIG_RULE *rule;
        if (globalIndex >= DREAMAV_APIG_MAX_RULES) {
            continue;
        }
        rule = &g_ApigRules[globalIndex];
        if ((rule->Operations & OperationBit) == 0 ||
            !ApigMatchProcessPattern(rule->Caller, CallerPath)) {
            continue;
        }
        if (rule->Target[0] != L'\0' &&
            !ApigWildcardMatch(rule->Target, ApigWideLength(rule->Target, DREAMAV_APIG_MAX_PATTERN),
                               KeyPath, ApigWideLength(KeyPath, DREAMAV_APIG_MAX_PATTERN))) {
            continue;
        }
        if (!ApigMatchTextPattern(rule->Value, ValueName)) {
            continue;
        }
        *RuleIndex = g_ApigRuleLocalIndex[globalIndex];
        *RuleAction = rule->Action;
        found = TRUE;
        break;
    }
    ExReleasePushLockShared(&g_ApigRuleLock);
    KeLeaveCriticalRegion();
    return found;
}

BOOLEAN ApigFindProcessCreateRule(_In_ ULONG Owner, _In_ PCWSTR CallerPath,
                                  _In_ PCWSTR ImagePath,
                                  _In_opt_ PCUNICODE_STRING CommandLine,
                                  _Out_ PULONG RuleIndex, _Out_ PULONG RuleAction)
{
    BOOLEAN found = FALSE;
    ULONG count;
    ULONG listIndex;
    PCWSTR commandLine = L"";
    ULONG commandLineChars = 0;
    *RuleIndex = 0;
    *RuleAction = 0;
    if (!ApigOwnerValid(Owner)) {
        return FALSE;
    }
    if (CommandLine != NULL && CommandLine->Buffer != NULL &&
        CommandLine->Length != 0) {
        commandLine = CommandLine->Buffer;
        commandLineChars = CommandLine->Length / sizeof(WCHAR);
    }
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&g_ApigRuleLock);
    count = g_ApigTypeRuleCount[Owner][DREAMAV_APIG_RULE_PROCESS_CREATE - 1u];
    if (count > DREAMAV_APIG_MAX_RULES) {
        count = DREAMAV_APIG_MAX_RULES;
    }
    for (listIndex = 0; listIndex < count; listIndex++) {
        ULONG globalIndex =
            g_ApigTypeRuleIndex[Owner][DREAMAV_APIG_RULE_PROCESS_CREATE - 1u][listIndex];
        const DREAMAV_APIG_RULE *rule;
        if (globalIndex >= DREAMAV_APIG_MAX_RULES) {
            continue;
        }
        rule = &g_ApigRules[globalIndex];
        if (!ApigMatchProcessPattern(rule->Caller, CallerPath) ||
            !ApigMatchProcessPattern(rule->Target, ImagePath) ||
            !ApigMatchTextPatternLength(rule->Value, commandLine,
                                        commandLineChars)) {
            continue;
        }
        *RuleIndex = g_ApigRuleLocalIndex[globalIndex];
        *RuleAction = rule->Action;
        found = TRUE;
        break;
    }
    ExReleasePushLockShared(&g_ApigRuleLock);
    KeLeaveCriticalRegion();
    return found;
}

BOOLEAN ApigFindKernelImageRule(_In_ ULONG Owner, _In_ PCWSTR CallerPath,
                                _In_ PCWSTR ImagePath, _In_ PCWSTR Kind,
                                _Out_ PULONG RuleIndex, _Out_ PULONG RuleAction)
{
    BOOLEAN found = FALSE;
    ULONG count;
    ULONG listIndex;
    *RuleIndex = 0;
    *RuleAction = 0;
    if (!ApigOwnerValid(Owner)) {
        return FALSE;
    }
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&g_ApigRuleLock);
    count = g_ApigTypeRuleCount[Owner][DREAMAV_APIG_RULE_KERNEL_IMAGE - 1u];
    if (count > DREAMAV_APIG_MAX_RULES) {
        count = DREAMAV_APIG_MAX_RULES;
    }
    for (listIndex = 0; listIndex < count; listIndex++) {
        ULONG globalIndex =
            g_ApigTypeRuleIndex[Owner][DREAMAV_APIG_RULE_KERNEL_IMAGE - 1u][listIndex];
        const DREAMAV_APIG_RULE *rule;
        if (globalIndex >= DREAMAV_APIG_MAX_RULES) {
            continue;
        }
        rule = &g_ApigRules[globalIndex];
        if (!ApigMatchProcessPattern(rule->Caller, CallerPath) ||
            !ApigMatchProcessPattern(rule->Target, ImagePath) ||
            !ApigMatchTextPattern(rule->Value, Kind)) {
            continue;
        }
        *RuleIndex = g_ApigRuleLocalIndex[globalIndex];
        *RuleAction = rule->Action;
        found = TRUE;
        break;
    }
    ExReleasePushLockShared(&g_ApigRuleLock);
    KeLeaveCriticalRegion();
    return found;
}

BOOLEAN ApigFindThreadCreateRule(_In_ ULONG Owner, _In_ PCWSTR CallerPath,
                                 _In_ PCWSTR TargetImagePath,
                                 _Out_ PULONG RuleIndex, _Out_ PULONG RuleAction)
{
    BOOLEAN found = FALSE;
    ULONG count;
    ULONG listIndex;
    *RuleIndex = 0;
    *RuleAction = 0;
    if (!ApigOwnerValid(Owner)) {
        return FALSE;
    }
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&g_ApigRuleLock);
    count = g_ApigTypeRuleCount[Owner][DREAMAV_APIG_RULE_THREAD_CREATE - 1u];
    if (count > DREAMAV_APIG_MAX_RULES) {
        count = DREAMAV_APIG_MAX_RULES;
    }
    for (listIndex = 0; listIndex < count; listIndex++) {
        ULONG globalIndex =
            g_ApigTypeRuleIndex[Owner][DREAMAV_APIG_RULE_THREAD_CREATE - 1u][listIndex];
        const DREAMAV_APIG_RULE *rule;
        if (globalIndex >= DREAMAV_APIG_MAX_RULES) {
            continue;
        }
        rule = &g_ApigRules[globalIndex];
        if (!ApigMatchProcessPattern(rule->Caller, CallerPath) ||
            !ApigMatchProcessPattern(rule->Target, TargetImagePath)) {
            continue;
        }
        *RuleIndex = g_ApigRuleLocalIndex[globalIndex];
        *RuleAction = rule->Action;
        found = TRUE;
        break;
    }
    ExReleasePushLockShared(&g_ApigRuleLock);
    KeLeaveCriticalRegion();
    return found;
}

VOID ApigPushEvent(_In_ ULONG Owner, _In_ ULONG Type, _In_ ULONG Action,
                   _In_ ULONG Operation, _In_ ULONG RuleIndex,
                   _In_ ULONG CallerPid, _In_ ULONG TargetPid,
                   _In_ ULONG OriginalAccess, _In_ ULONG AppliedAccess,
                   _In_ NTSTATUS ResultStatus, _In_ ULONG Flags,
                   _In_opt_ PCWSTR Caller, _In_opt_ PCWSTR Target, _In_opt_ PCWSTR Extra)
{
    DREAMAV_APIG_EVENT *event;
    LARGE_INTEGER timestamp;
    KIRQL oldIrql;
    ULONG base;
    ULONG callerChars = Caller != NULL
                            ? ApigWideLength(Caller, DREAMAV_APIG_MAX_PATTERN) : 0;
    ULONG targetChars = Target != NULL
                            ? ApigWideLength(Target, DREAMAV_APIG_MAX_PATTERN) : 0;
    ULONG extraChars = Extra != NULL
                           ? ApigWideLength(Extra, DREAMAV_APIG_MAX_PATTERN) : 0;

    if (!ApigOwnerValid(Owner)) {
        return;
    }
    base = Owner * DREAMAV_APIG_EVENTS_PER_OWNER;
    KeQuerySystemTime(&timestamp);
    KeAcquireSpinLock(&g_ApigEventLock, &oldIrql);
    if (g_ApigEvents == NULL ||
        g_ApigEventCount[Owner] >= (LONG)DREAMAV_APIG_EVENTS_PER_OWNER) {
        InterlockedIncrement(&g_ApigEventDropped[Owner]);
    } else {
        event = &g_ApigEvents[base + g_ApigEventTail[Owner]];
        RtlZeroMemory(event, sizeof(*event));
        event->Timestamp = timestamp;
        event->Type = Type;
        event->Action = Action;
        event->Operation = Operation;
        event->RuleIndex = RuleIndex;
        event->CallerPid = CallerPid;
        event->TargetPid = TargetPid;
        event->OriginalAccess = OriginalAccess;
        event->AppliedAccess = AppliedAccess;
        event->ResultStatus = (ULONG)ResultStatus;
        event->Flags = Flags |
                       ((Owner & DREAMAV_APIG_OWNER_MASK) << DREAMAV_APIG_EVENT_OWNER_SHIFT);
        ApigCopyChars(event->Caller, DREAMAV_APIG_MAX_PATTERN, Caller, callerChars);
        ApigCopyChars(event->Target, DREAMAV_APIG_MAX_PATTERN, Target, targetChars);
        ApigCopyChars(event->Extra, DREAMAV_APIG_MAX_PATTERN, Extra, extraChars);
        g_ApigEventTail[Owner] = (g_ApigEventTail[Owner] + 1) % DREAMAV_APIG_EVENTS_PER_OWNER;
        g_ApigEventCount[Owner]++;
    }
    KeReleaseSpinLock(&g_ApigEventLock, oldIrql);
}

static ULONG ApigPopEvents(_In_ ULONG Owner, _In_ ULONG Limit,
                           _Out_ PDREAMAV_APIG_EVENTS_OUTPUT Output)
{
    KIRQL oldIrql;
    ULONG count = 0;
    ULONG capacity;
    ULONG base;
    if (Limit > DREAMAV_APIG_EVENT_BATCH) {
        capacity = DREAMAV_APIG_EVENT_BATCH;
    } else {
        capacity = Limit;
    }
    Output->Count = 0;
    Output->Dropped = 0;
    base = Owner * DREAMAV_APIG_EVENTS_PER_OWNER;
    KeAcquireSpinLock(&g_ApigEventLock, &oldIrql);
    while (count < capacity && g_ApigEvents != NULL && g_ApigEventCount[Owner] > 0) {
        RtlCopyMemory(&Output->Events[count],
                      &g_ApigEvents[base + g_ApigEventHead[Owner]],
                      sizeof(DREAMAV_APIG_EVENT));
        g_ApigEventHead[Owner] =
            (g_ApigEventHead[Owner] + 1) % DREAMAV_APIG_EVENTS_PER_OWNER;
        g_ApigEventCount[Owner]--;
        count++;
    }
    Output->Count = count;
    Output->Dropped = ApigRead32(&g_ApigEventDropped[Owner]);
    KeReleaseSpinLock(&g_ApigEventLock, oldIrql);
    return count;
}

static VOID ApigClearEvents(_In_ ULONG Owner)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ApigEventLock, &oldIrql);
    g_ApigEventHead[Owner] = 0;
    g_ApigEventTail[Owner] = 0;
    g_ApigEventCount[Owner] = 0;
    KeReleaseSpinLock(&g_ApigEventLock, oldIrql);
}

static VOID ApigFillVersion(_Out_ PDREAMAV_APIG_VERSION Version)
{
    RtlZeroMemory(Version, sizeof(*Version));
    Version->AbiVersion = DREAMAV_APIG_ABI_VERSION;
    Version->DriverVersion = DREAMAV_APIG_DRIVER_VERSION;
    Version->MaxRules = DREAMAV_APIG_MAX_RULES;
    Version->MaxEvents = DREAMAV_APIG_MAX_EVENTS;
    Version->EventBatch = DREAMAV_APIG_EVENT_BATCH;
    Version->CallbackMask = ApigRead32(&g_ApigCallbackMask);
    Version->MaxOwners = DREAMAV_APIG_MAX_OWNERS;
    Version->EventsPerOwner = DREAMAV_APIG_EVENTS_PER_OWNER;
}

static ULONG ApigBlockOwnerMask(VOID)
{
    ULONG mask = 0;
    ULONG owner;
    for (owner = 0; owner < DREAMAV_APIG_MAX_OWNERS; owner++) {
        if (ApigRead32(&g_ApigOwnerModes[owner]) == DREAMAV_APIG_MODE_BLOCK) {
            mask |= (1u << owner);
        }
    }
    return mask;
}

static VOID ApigFillStatus(_Out_ PDREAMAV_APIG_STATUS Status, _In_ ULONG Owner, _In_ BOOLEAN Scoped)
{
    ULONG totalCount = ApigRead32(&g_ApigRuleCount);
    ULONG totalDropped = 0;
    ULONG totalEvents = 0;
    ULONG owner;
    if (totalCount > DREAMAV_APIG_MAX_RULES) {
        totalCount = DREAMAV_APIG_MAX_RULES;
    }
    for (owner = 0; owner < DREAMAV_APIG_MAX_OWNERS; owner++) {
        totalDropped += ApigRead32(&g_ApigEventDropped[owner]);
        totalEvents += ApigRead32(&g_ApigEventCount[owner]);
    }
    RtlZeroMemory(Status, sizeof(*Status));
    Status->AbiVersion = DREAMAV_APIG_ABI_VERSION;
    Status->DriverVersion = DREAMAV_APIG_DRIVER_VERSION;
    Status->Enabled = 1;
    Status->RuleGeneration = ApigRead32(&g_ApigRuleGeneration);
    Status->ProcessAccessChecks = ApigRead32(&g_ApigProcessAccessChecks);
    Status->ProcessAccessBlocked = ApigRead32(&g_ApigProcessAccessBlocked);
    Status->RegistryChecks = ApigRead32(&g_ApigRegistryChecks);
    Status->RegistryBlocked = ApigRead32(&g_ApigRegistryBlocked);
    Status->ProcessCreateChecks = ApigRead32(&g_ApigProcessCreateChecks);
    Status->ProcessCreateBlocked = ApigRead32(&g_ApigProcessCreateBlocked);
    Status->CallbackMask = ApigRead32(&g_ApigCallbackMask);
    Status->LastError = ApigRead32(&g_ApigLastError);
    Status->BlockOwnerMask = ApigBlockOwnerMask();

    if (Scoped && ApigOwnerValid(Owner)) {
        ULONG processCount;
        ULONG registryCount;
        ULONG createCount;
        ULONG imageCount;
        ULONG threadCount;
        KeEnterCriticalRegion();
        ExAcquirePushLockShared(&g_ApigRuleLock);
        processCount = g_ApigTypeRuleCount[Owner][DREAMAV_APIG_RULE_PROCESS_ACCESS - 1u];
        registryCount = g_ApigTypeRuleCount[Owner][DREAMAV_APIG_RULE_REGISTRY - 1u];
        createCount = g_ApigTypeRuleCount[Owner][DREAMAV_APIG_RULE_PROCESS_CREATE - 1u];
        imageCount = g_ApigTypeRuleCount[Owner][DREAMAV_APIG_RULE_KERNEL_IMAGE - 1u];
        threadCount = g_ApigTypeRuleCount[Owner][DREAMAV_APIG_RULE_THREAD_CREATE - 1u];
        ExReleasePushLockShared(&g_ApigRuleLock);
        KeLeaveCriticalRegion();
        Status->Mode = ApigRead32(&g_ApigOwnerModes[Owner]);
        Status->RuleCount = processCount + registryCount + createCount +
                            imageCount + threadCount;
        Status->ProcessRuleCount = processCount;
        Status->RegistryRuleCount = registryCount;
        Status->ProcessCreateRuleCount = createCount;
        Status->EventCount = ApigRead32(&g_ApigEventCount[Owner]);
        Status->EventCapacity = DREAMAV_APIG_EVENTS_PER_OWNER;
        Status->EventDropped = ApigRead32(&g_ApigEventDropped[Owner]);
        Status->AnchorPid = ApigRead32(&g_ApigAnchorPid[Owner]);
    } else {
        Status->Mode = Status->BlockOwnerMask != 0
                           ? DREAMAV_APIG_MODE_BLOCK : DREAMAV_APIG_MODE_MONITOR;
        Status->RuleCount = totalCount;
        Status->ProcessRuleCount = ApigRead32(&g_ApigProcessRuleCount);
        Status->RegistryRuleCount = ApigRead32(&g_ApigRegistryRuleCount);
        Status->ProcessCreateRuleCount = ApigRead32(&g_ApigProcessCreateRuleCount);
        Status->EventCount = totalEvents;
        Status->EventCapacity = DREAMAV_APIG_MAX_EVENTS;
        Status->EventDropped = totalDropped;
        Status->AnchorPid = ApigRead32(&g_ApigAnchorPid[DREAMAV_APIG_OWNER_SYSTEM]);
    }
}

static NTSTATUS ApigRequireOwnerAllowed(_In_ ULONG Owner)
{
    ULONG anchor;
    ULONG current = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if (!ApigOwnerValid(Owner)) {
        return STATUS_INVALID_PARAMETER;
    }
    anchor = ApigRead32(&g_ApigAnchorPid[Owner]);
    if (anchor != 0 && anchor != current) {
        return STATUS_ACCESS_DENIED;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ApigValidateRule(_In_ const DREAMAV_APIG_RULE *Rule, _In_ ULONG Owner,
                                 _Out_ PULONG Operations)
{
    ULONG ops;
    if (Rule->Type < DREAMAV_APIG_RULE_PROCESS_ACCESS ||
        Rule->Type > DREAMAV_APIG_RULE_THREAD_CREATE) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Rule->Action != DREAMAV_APIG_ACTION_MONITOR &&
        Rule->Action != DREAMAV_APIG_ACTION_BLOCK) {
        return STATUS_INVALID_PARAMETER;
    }
    /* Image-load / thread-create notify callbacks cannot veto the operation.
     * Reject block rules for them instead of pretending to enforce. */
    if ((Rule->Type == DREAMAV_APIG_RULE_KERNEL_IMAGE ||
         Rule->Type == DREAMAV_APIG_RULE_THREAD_CREATE) &&
        Rule->Action != DREAMAV_APIG_ACTION_MONITOR) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Rule->Flags != 0 ||
        (Rule->OwnerId != 0 && Rule->OwnerId != Owner)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!ApigTerminated(Rule->Caller, DREAMAV_APIG_MAX_PATTERN) ||
        !ApigTerminated(Rule->Target, DREAMAV_APIG_MAX_PATTERN) ||
        !ApigTerminated(Rule->Value, DREAMAV_APIG_MAX_VALUE)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Rule->Target[0] == L'\0') {
        return STATUS_INVALID_PARAMETER;
    }
    switch (Rule->Type) {
    case DREAMAV_APIG_RULE_PROCESS_ACCESS:
        ops = Rule->Operations != 0 ? Rule->Operations : DREAMAV_APIG_PROC_OP_ALL;
        if ((ops & ~DREAMAV_APIG_PROC_OP_ALL) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        if ((Rule->AccessMask &
             ~(DREAMAV_APIG_PROC_STRIP_MASK | DREAMAV_APIG_THREAD_STRIP_MASK)) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        break;
    case DREAMAV_APIG_RULE_REGISTRY:
        if (Rule->AccessMask != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        ops = Rule->Operations != 0 ? Rule->Operations : DREAMAV_APIG_REG_OP_ALL;
        if ((ops & ~DREAMAV_APIG_REG_OP_VALID_MASK) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        break;
    case DREAMAV_APIG_RULE_PROCESS_CREATE:
        if (Rule->AccessMask != 0 || Rule->Operations != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        ops = 0;
        break;
    case DREAMAV_APIG_RULE_KERNEL_IMAGE:
        if (Rule->AccessMask != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        ops = Rule->Operations != 0 ? Rule->Operations : DREAMAV_APIG_IMAGE_OP_ALL;
        if ((ops & ~DREAMAV_APIG_IMAGE_OP_ALL) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        break;
    case DREAMAV_APIG_RULE_THREAD_CREATE:
        if (Rule->AccessMask != 0 || Rule->Value[0] != L'\0') {
            return STATUS_INVALID_PARAMETER;
        }
        ops = Rule->Operations != 0 ? Rule->Operations : DREAMAV_APIG_THREAD_OP_ALL;
        if ((ops & ~DREAMAV_APIG_THREAD_OP_ALL) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        break;
    default:
        return STATUS_INVALID_PARAMETER;
    }
    *Operations = ops;
    return STATUS_SUCCESS;
}

static VOID ApigRecalcRuleCountsLocked(VOID)
{
    ULONG index;
    ULONG owner;
    ULONG slot;
    ULONG localPerOwner[DREAMAV_APIG_MAX_OWNERS];
    ULONG total = 0;
    ULONG processCount = 0;
    ULONG registryCount = 0;
    ULONG registryQueryCount = 0;
    ULONG createCount = 0;
    ULONG imageCount = 0;
    ULONG threadCount = 0;
    RtlZeroMemory(localPerOwner, sizeof(localPerOwner));
    RtlZeroMemory(g_ApigTypeRuleCount, sizeof(g_ApigTypeRuleCount));
    RtlZeroMemory(g_ApigTypeRuleIndex, sizeof(g_ApigTypeRuleIndex));
    RtlZeroMemory(g_ApigRuleLocalIndex, sizeof(g_ApigRuleLocalIndex));
    for (index = 0; index < DREAMAV_APIG_MAX_RULES; index++) {
        const DREAMAV_APIG_RULE *rule = &g_ApigRules[index];
        ULONG position;
        if (rule->Type < DREAMAV_APIG_RULE_PROCESS_ACCESS ||
            rule->Type > DREAMAV_APIG_RULE_THREAD_CREATE ||
            !ApigOwnerValid(rule->OwnerId)) {
            continue;
        }
        total++;
        if (rule->Type == DREAMAV_APIG_RULE_PROCESS_ACCESS) {
            processCount++;
        } else if (rule->Type == DREAMAV_APIG_RULE_REGISTRY) {
            registryCount++;
            if ((rule->Operations & DREAMAV_APIG_REG_OP_READ_AUDIT_MASK) != 0) {
                registryQueryCount++;
            }
        } else if (rule->Type == DREAMAV_APIG_RULE_PROCESS_CREATE) {
            createCount++;
        } else if (rule->Type == DREAMAV_APIG_RULE_KERNEL_IMAGE) {
            imageCount++;
        } else {
            threadCount++;
        }
        owner = rule->OwnerId;
        g_ApigRuleLocalIndex[index] = localPerOwner[owner]++;
        slot = rule->Type - 1u;
        position = g_ApigTypeRuleCount[owner][slot];
        if (position < DREAMAV_APIG_MAX_RULES) {
            g_ApigTypeRuleIndex[owner][slot][position] = index;
            g_ApigTypeRuleCount[owner][slot] = position + 1u;
        }
    }
    InterlockedExchange(&g_ApigRuleCount, (LONG)total);
    InterlockedExchange(&g_ApigProcessRuleCount, (LONG)processCount);
    InterlockedExchange(&g_ApigRegistryRuleCount, (LONG)registryCount);
    InterlockedExchange(&g_ApigRegistryQueryRuleCount, (LONG)registryQueryCount);
    InterlockedExchange(&g_ApigProcessCreateRuleCount, (LONG)createCount);
    InterlockedExchange(&g_ApigKernelImageRuleCount, (LONG)imageCount);
    InterlockedExchange(&g_ApigThreadCreateRuleCount, (LONG)threadCount);
}

static NTSTATUS ApigSetRules(_In_ const DREAMAV_APIG_SET_RULES_INPUT *Input,
                             _In_ ULONG InputLength)
{
    ULONG owner;
    ULONG required;
    ULONG index;
    ULONG currentCount;
    ULONG otherCount = 0;
    ULONG writeIndex;
    NTSTATUS status;

    if (Input == NULL ||
        InputLength < (ULONG)FIELD_OFFSET(DREAMAV_APIG_SET_RULES_INPUT, Rules)) {
        return STATUS_INVALID_PARAMETER;
    }
    owner = Input->Flags & DREAMAV_APIG_OWNER_MASK;
    if ((Input->Flags & ~DREAMAV_APIG_OWNER_MASK) != 0 || !ApigOwnerValid(owner)) {
        return STATUS_INVALID_PARAMETER;
    }
    status = ApigRequireOwnerAllowed(owner);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (Input->Count > DREAMAV_APIG_MAX_RULES) {
        return STATUS_INVALID_PARAMETER;
    }
    required = FIELD_OFFSET(DREAMAV_APIG_SET_RULES_INPUT, Rules) +
               Input->Count * (ULONG)sizeof(DREAMAV_APIG_RULE);
    if (InputLength < required) {
        return STATUS_INVALID_PARAMETER;
    }
    for (index = 0; index < Input->Count; index++) {
        ULONG normalizedOps = 0;
        status = ApigValidateRule(&Input->Rules[index], owner, &normalizedOps);
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_ApigRuleLock);
    currentCount = ApigRead32(&g_ApigRuleCount);
    if (currentCount > DREAMAV_APIG_MAX_RULES) {
        currentCount = DREAMAV_APIG_MAX_RULES;
    }
    for (index = 0; index < currentCount; index++) {
        if (g_ApigRules[index].OwnerId != owner) {
            otherCount++;
        }
    }
    /* 1.8.0: each tenant is capped at MAX_OWNER_RULES (480) so the other tenant
     * always keeps at least 32 slots (512 - 480), while both still share the
     * 512-entry total pool. */
    if (Input->Count > DREAMAV_APIG_MAX_OWNER_RULES ||
        otherCount + Input->Count > DREAMAV_APIG_MAX_RULES) {
        ExReleasePushLockExclusive(&g_ApigRuleLock);
        KeLeaveCriticalRegion();
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* 仅替换本租户规则：保留其他租户的规则并保持其相对顺序。 */
    writeIndex = 0;
    for (index = 0; index < currentCount; index++) {
        if (g_ApigRules[index].OwnerId == owner) {
            continue;
        }
        if (writeIndex != index) {
            /* Overlapping compaction toward lower indices: RtlMoveMemory is
             * explicitly overlap-safe (RtlCopyMemory assumes non-overlapping). */
            RtlMoveMemory(&g_ApigRules[writeIndex], &g_ApigRules[index],
                          sizeof(DREAMAV_APIG_RULE));
        }
        writeIndex++;
    }
    for (index = 0; index < Input->Count; index++) {
        ULONG normalizedOps = 0;
        RtlZeroMemory(&g_ApigRules[writeIndex], sizeof(DREAMAV_APIG_RULE));
        RtlCopyMemory(&g_ApigRules[writeIndex], &Input->Rules[index],
                      sizeof(DREAMAV_APIG_RULE));
        (VOID)ApigValidateRule(&g_ApigRules[writeIndex], owner, &normalizedOps);
        g_ApigRules[writeIndex].Operations = normalizedOps;
        g_ApigRules[writeIndex].OwnerId = owner;
        writeIndex++;
    }
    for (index = writeIndex; index < DREAMAV_APIG_MAX_RULES; index++) {
        RtlZeroMemory(&g_ApigRules[index], sizeof(DREAMAV_APIG_RULE));
    }
    ApigRecalcRuleCountsLocked();
    InterlockedIncrement(&g_ApigRuleGeneration);
    ExReleasePushLockExclusive(&g_ApigRuleLock);
    KeLeaveCriticalRegion();
    return STATUS_SUCCESS;
}

static VOID ApigGetRules(_Out_ PDREAMAV_APIG_GET_RULES_OUTPUT Output, _In_ ULONG Owner)
{
    ULONG count;
    ULONG index;
    ULONG outputCount = 0;
    RtlZeroMemory(Output, sizeof(*Output));
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&g_ApigRuleLock);
    count = ApigRead32(&g_ApigRuleCount);
    if (count > DREAMAV_APIG_MAX_RULES) {
        count = DREAMAV_APIG_MAX_RULES;
    }
    Output->Generation = ApigRead32(&g_ApigRuleGeneration);
    for (index = 0; index < count && outputCount < DREAMAV_APIG_MAX_RULES; index++) {
        if (g_ApigRules[index].OwnerId == Owner) {
            RtlCopyMemory(&Output->Rules[outputCount], &g_ApigRules[index],
                          sizeof(DREAMAV_APIG_RULE));
            outputCount++;
        }
    }
    Output->Count = outputCount;
    ExReleasePushLockShared(&g_ApigRuleLock);
    KeLeaveCriticalRegion();
}

static VOID ApigClearRules(_In_ ULONG Owner)
{
    ULONG count;
    ULONG index;
    ULONG writeIndex = 0;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_ApigRuleLock);
    count = ApigRead32(&g_ApigRuleCount);
    if (count > DREAMAV_APIG_MAX_RULES) {
        count = DREAMAV_APIG_MAX_RULES;
    }
    for (index = 0; index < count; index++) {
        if (g_ApigRules[index].OwnerId == Owner) {
            continue;
        }
        if (writeIndex != index) {
            /* Overlapping compaction toward lower indices; use the documented
             * overlap-safe kernel routine instead of RtlCopyMemory. */
            RtlMoveMemory(&g_ApigRules[writeIndex], &g_ApigRules[index],
                          sizeof(DREAMAV_APIG_RULE));
        }
        writeIndex++;
    }
    for (index = writeIndex; index < DREAMAV_APIG_MAX_RULES; index++) {
        RtlZeroMemory(&g_ApigRules[index], sizeof(DREAMAV_APIG_RULE));
    }
    ApigRecalcRuleCountsLocked();
    InterlockedIncrement(&g_ApigRuleGeneration);
    ExReleasePushLockExclusive(&g_ApigRuleLock);
    KeLeaveCriticalRegion();
}

static NTSTATUS ApigSetMode(_In_ const DREAMAV_APIG_MODE_INPUT *Input)
{
    ULONG owner;
    NTSTATUS status;
    owner = Input->Flags & DREAMAV_APIG_OWNER_MASK;
    if ((Input->Flags & ~DREAMAV_APIG_OWNER_MASK) != 0 || !ApigOwnerValid(owner) ||
        (Input->Mode != DREAMAV_APIG_MODE_MONITOR && Input->Mode != DREAMAV_APIG_MODE_BLOCK)) {
        return STATUS_INVALID_PARAMETER;
    }
    status = ApigRequireOwnerAllowed(owner);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    InterlockedExchange(&g_ApigOwnerModes[owner], (LONG)Input->Mode);
    return STATUS_SUCCESS;
}

static NTSTATUS ApigSetAnchor(_In_ const DREAMAV_APIG_ANCHOR_INPUT *Input)
{
    ULONG owner;
    ULONG anchor;
    ULONG current = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    owner = Input->Flags & DREAMAV_APIG_OWNER_MASK;
    if ((Input->Flags & ~DREAMAV_APIG_OWNER_MASK) != 0 || !ApigOwnerValid(owner)) {
        return STATUS_INVALID_PARAMETER;
    }
    anchor = ApigRead32(&g_ApigAnchorPid[owner]);
    if (anchor != 0 && anchor != current) {
        return STATUS_ACCESS_DENIED;
    }
    InterlockedExchange(&g_ApigAnchorPid[owner], (LONG)Input->ProcessId);
    return STATUS_SUCCESS;
}

static NTSTATUS ApigParseOwnerInput(_In_opt_ const VOID *Buffer, _In_ ULONG InputLength,
                                    _In_ BOOLEAN AllowEmpty, _Out_ PULONG OwnerOut)
{
    DREAMAV_APIG_OWNER_INPUT input;
    if (InputLength == 0 && AllowEmpty) {
        *OwnerOut = DREAMAV_APIG_OWNER_SYSTEM;
        return STATUS_SUCCESS;
    }
    if (Buffer == NULL || InputLength < sizeof(input)) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlCopyMemory(&input, Buffer, sizeof(input));
    if (input.Flags != 0 || !ApigOwnerValid(input.OwnerId)) {
        return STATUS_INVALID_PARAMETER;
    }
    *OwnerOut = input.OwnerId;
    return STATUS_SUCCESS;
}

static NTSTATUS ApigCreateClose(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS ApigUnsupported(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_INVALID_DEVICE_REQUEST;
}

static NTSTATUS ApigDeviceControl(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    PIO_STACK_LOCATION stack;
    ULONG code;
    ULONG inputLength;
    ULONG outputLength;
    PVOID buffer;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG information = 0;
    DREAMAV_APIG_VERSION version;
    DREAMAV_APIG_STATUS snapshot;

    UNREFERENCED_PARAMETER(DeviceObject);
    stack = IoGetCurrentIrpStackLocation(Irp);
    code = stack->Parameters.DeviceIoControl.IoControlCode;
    inputLength = stack->Parameters.DeviceIoControl.InputBufferLength;
    outputLength = stack->Parameters.DeviceIoControl.OutputBufferLength;
    buffer = Irp->AssociatedIrp.SystemBuffer;

    switch (code) {
    case DREAMAV_APIG_IOCTL_GET_VERSION:
        if (buffer == NULL || outputLength < sizeof(version)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            ApigFillVersion(&version);
            RtlCopyMemory(buffer, &version, sizeof(version));
            information = sizeof(version);
            status = STATUS_SUCCESS;
        }
        break;

    case DREAMAV_APIG_IOCTL_GET_STATUS: {
        ULONG owner = DREAMAV_APIG_OWNER_SYSTEM;
        BOOLEAN scoped = FALSE;
        if (buffer == NULL || outputLength < sizeof(snapshot)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (inputLength == 0) {
            scoped = FALSE;
        } else if (inputLength >= sizeof(DREAMAV_APIG_OWNER_INPUT)) {
            status = ApigParseOwnerInput(buffer, inputLength, FALSE, &owner);
            if (!NT_SUCCESS(status)) {
                break;
            }
            scoped = TRUE;
        } else {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        ApigFillStatus(&snapshot, owner, scoped);
        RtlCopyMemory(buffer, &snapshot, sizeof(snapshot));
        information = sizeof(snapshot);
        status = STATUS_SUCCESS;
        break;
    }

    case DREAMAV_APIG_IOCTL_SET_MODE: {
        DREAMAV_APIG_MODE_INPUT input;
        if (inputLength < sizeof(input) || buffer == NULL) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            RtlCopyMemory(&input, buffer, sizeof(input));
            status = ApigSetMode(&input);
            if (NT_SUCCESS(status) && outputLength >= sizeof(snapshot)) {
                ApigFillStatus(&snapshot, input.Flags & DREAMAV_APIG_OWNER_MASK, TRUE);
                RtlCopyMemory(buffer, &snapshot, sizeof(snapshot));
                information = sizeof(snapshot);
            }
        }
        break;
    }

    case DREAMAV_APIG_IOCTL_SET_RULES: {
        ULONG owner = DREAMAV_APIG_OWNER_SYSTEM;
        if (buffer == NULL ||
            inputLength < (ULONG)FIELD_OFFSET(DREAMAV_APIG_SET_RULES_INPUT, Rules)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            ULONG inputFlags = 0;
            RtlCopyMemory(&inputFlags,
                          (PUCHAR)buffer + FIELD_OFFSET(DREAMAV_APIG_SET_RULES_INPUT, Flags),
                          sizeof(inputFlags));
            status = ApigSetRules((const DREAMAV_APIG_SET_RULES_INPUT *)buffer, inputLength);
            if (NT_SUCCESS(status)) {
                owner = inputFlags & DREAMAV_APIG_OWNER_MASK;
                if (outputLength >= sizeof(snapshot)) {
                    ApigFillStatus(&snapshot, owner, TRUE);
                    RtlCopyMemory(buffer, &snapshot, sizeof(snapshot));
                    information = sizeof(snapshot);
                }
            }
        }
        break;
    }

    case DREAMAV_APIG_IOCTL_GET_RULES: {
        ULONG owner = DREAMAV_APIG_OWNER_SYSTEM;
        if (buffer == NULL ||
            outputLength < sizeof(DREAMAV_APIG_GET_RULES_OUTPUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        status = ApigParseOwnerInput(buffer, inputLength, TRUE, &owner);
        if (!NT_SUCCESS(status)) {
            break;
        }
        ApigGetRules((PDREAMAV_APIG_GET_RULES_OUTPUT)buffer, owner);
        information = sizeof(DREAMAV_APIG_GET_RULES_OUTPUT);
        status = STATUS_SUCCESS;
        break;
    }

    case DREAMAV_APIG_IOCTL_CLEAR_RULES: {
        ULONG owner = DREAMAV_APIG_OWNER_SYSTEM;
        status = ApigParseOwnerInput(buffer, inputLength, TRUE, &owner);
        if (NT_SUCCESS(status)) {
            status = ApigRequireOwnerAllowed(owner);
        }
        if (NT_SUCCESS(status)) {
            ApigClearRules(owner);
            if (outputLength >= sizeof(snapshot) && buffer != NULL) {
                ApigFillStatus(&snapshot, owner, TRUE);
                RtlCopyMemory(buffer, &snapshot, sizeof(snapshot));
                information = sizeof(snapshot);
            }
            status = STATUS_SUCCESS;
        }
        break;
    }

    case DREAMAV_APIG_IOCTL_GET_EVENTS: {
        DREAMAV_APIG_EVENTS_INPUT input;
        ULONG owner;
        if (buffer == NULL || inputLength < sizeof(input)) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        RtlCopyMemory(&input, buffer, sizeof(input));
        owner = input.Flags & DREAMAV_APIG_OWNER_MASK;
        if ((input.Flags & ~DREAMAV_APIG_OWNER_MASK) != 0 || !ApigOwnerValid(owner) ||
            input.Limit == 0 || input.Limit > DREAMAV_APIG_MAX_EVENTS) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        status = ApigRequireOwnerAllowed(owner);
        if (!NT_SUCCESS(status)) {
            break;
        }
        if (outputLength < sizeof(DREAMAV_APIG_EVENTS_OUTPUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        (VOID)ApigPopEvents(owner, input.Limit, (PDREAMAV_APIG_EVENTS_OUTPUT)buffer);
        information = sizeof(DREAMAV_APIG_EVENTS_OUTPUT);
        status = STATUS_SUCCESS;
        break;
    }

    case DREAMAV_APIG_IOCTL_CLEAR_EVENTS: {
        ULONG owner = DREAMAV_APIG_OWNER_SYSTEM;
        status = ApigParseOwnerInput(buffer, inputLength, TRUE, &owner);
        if (NT_SUCCESS(status)) {
            status = ApigRequireOwnerAllowed(owner);
        }
        if (NT_SUCCESS(status)) {
            ApigClearEvents(owner);
            if (outputLength >= sizeof(snapshot) && buffer != NULL) {
                ApigFillStatus(&snapshot, owner, TRUE);
                RtlCopyMemory(buffer, &snapshot, sizeof(snapshot));
                information = sizeof(snapshot);
            }
            status = STATUS_SUCCESS;
        }
        break;
    }

    case DREAMAV_APIG_IOCTL_SET_ANCHOR: {
        DREAMAV_APIG_ANCHOR_INPUT input;
        if (inputLength < sizeof(input) || buffer == NULL) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            RtlCopyMemory(&input, buffer, sizeof(input));
            status = ApigSetAnchor(&input);
            if (NT_SUCCESS(status) && outputLength >= sizeof(snapshot)) {
                ApigFillStatus(&snapshot, input.Flags & DREAMAV_APIG_OWNER_MASK, TRUE);
                RtlCopyMemory(buffer, &snapshot, sizeof(snapshot));
                information = sizeof(snapshot);
            }
        }
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID ApigUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    ApigUnregisterInterceptors();
    if (g_ApiGuardDevice != NULL) {
        IoDeleteSymbolicLink(&g_ApigSymbolicLinkName);
        IoDeleteDevice(g_ApiGuardDevice);
        g_ApiGuardDevice = NULL;
    }
    if (g_ApigEvents != NULL) {
        ExFreePoolWithTag(g_ApigEvents, DREAMAV_APIG_TAG);
        g_ApigEvents = NULL;
    }
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    ULONG majorFunction;
    ULONG owner;

    UNREFERENCED_PARAMETER(RegistryPath);
    ExInitializePushLock(&g_ApigRuleLock);
    KeInitializeSpinLock(&g_ApigEventLock);
    for (owner = 0; owner < DREAMAV_APIG_MAX_OWNERS; owner++) {
        InterlockedExchange(&g_ApigOwnerModes[owner], DREAMAV_APIG_MODE_MONITOR);
        InterlockedExchange(&g_ApigAnchorPid[owner], 0);
        g_ApigEventHead[owner] = 0;
        g_ApigEventTail[owner] = 0;
        InterlockedExchange(&g_ApigEventCount[owner], 0);
        InterlockedExchange(&g_ApigEventDropped[owner], 0);
    }
    InterlockedExchange(&g_ApigRuleGeneration, 0);

    g_ApigEvents = (PDREAMAV_APIG_EVENT)ExAllocatePoolWithTag(
        NonPagedPoolNx,
        (SIZE_T)DREAMAV_APIG_MAX_OWNERS * DREAMAV_APIG_EVENTS_PER_OWNER *
            sizeof(DREAMAV_APIG_EVENT),
        DREAMAV_APIG_TAG);
    if (g_ApigEvents == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_ApigEvents,
                  (SIZE_T)DREAMAV_APIG_MAX_OWNERS * DREAMAV_APIG_EVENTS_PER_OWNER *
                      sizeof(DREAMAV_APIG_EVENT));

    RtlInitUnicodeString(&g_ApigDeviceName, DREAMAV_APIG_DEVICE_NAME);
    RtlInitUnicodeString(&g_ApigSymbolicLinkName, DREAMAV_APIG_SYMLINK_NAME);

    for (majorFunction = 0; majorFunction <= IRP_MJ_MAXIMUM_FUNCTION; majorFunction++) {
        DriverObject->MajorFunction[majorFunction] = ApigUnsupported;
    }
    DriverObject->MajorFunction[IRP_MJ_CREATE] = ApigCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = ApigCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = ApigCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ApigDeviceControl;
    DriverObject->DriverUnload = ApigUnload;

    status = IoCreateDeviceSecure(DriverObject, 0, &g_ApigDeviceName,
                                  FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                                  FALSE, &ApigDeviceSddl, &g_ApigDeviceClassGuid,
                                  &g_ApiGuardDevice);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(g_ApigEvents, DREAMAV_APIG_TAG);
        g_ApigEvents = NULL;
        return status;
    }

    ApigRegisterInterceptors(DriverObject);

    status = IoCreateSymbolicLink(&g_ApigSymbolicLinkName, &g_ApigDeviceName);
    if (!NT_SUCCESS(status)) {
        ApigUnregisterInterceptors();
        IoDeleteDevice(g_ApiGuardDevice);
        g_ApiGuardDevice = NULL;
        ExFreePoolWithTag(g_ApigEvents, DREAMAV_APIG_TAG);
        g_ApigEvents = NULL;
        return status;
    }
    return STATUS_SUCCESS;
}