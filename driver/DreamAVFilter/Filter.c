#include <ntifs.h>
#include <fltkernel.h>
#include "FilterProtocol.h"
/* ExAllocatePoolWithTag 仍在用：ExAllocatePool2 只在 Windows 10 2004+ 导出，
 * 会让驱动在更早的 Win10（1507~1909）上因缺导入而无法加载。 */
#pragma warning(disable: 4996)


#define DREAMAV_FILTER_TAG 'lADm'
#define DREAMAV_MAX_PENDING 8

typedef struct _DREAMAV_CONNECTION {
    PFLT_PORT Port;
    PEPROCESS Process;
    ULONG ProcessId;
    EX_RUNDOWN_REF Rundown;
    BOOLEAN StatusOnly;
    BOOLEAN ProtectOnly;
    BOOLEAN BackupOnly;
} DREAMAV_CONNECTION, *PDREAMAV_CONNECTION;

typedef struct _DREAMAV_INSTANCE {
    BOOLEAN Detaching;
} DREAMAV_INSTANCE, *PDREAMAV_INSTANCE;

/* 高级文件保护：规则池与每条规则的授权程序数组均按需动态扩容，不设固定条数上限，
 * 仅受系统内存限制（规则路径与程序路径长度上限保持不变）。 */
typedef struct _DREAMAV_ACCESS_PROCESS {
    ULONG Permissions; /* bit0=读取, bit1=修改, bit2=删除, bit3=重命名/移动 */
    USHORT PathChars;
    WCHAR Path[DREAMAV_ACCESS_PROC_PATH_CHARS];
} DREAMAV_ACCESS_PROCESS, *PDREAMAV_ACCESS_PROCESS;

typedef struct _DREAMAV_ACCESS_RULE {
    PFLT_INSTANCE Instance;
    ULONG Flags; /* bit0=目录（含子项），否则仅精确文件 */
    USHORT PathChars;
    ULONG ProcessCount;
    ULONG ProcessCapacity;
    PDREAMAV_ACCESS_PROCESS Processes;
    WCHAR Path[DREAMAV_ACCESS_RULE_PATH_CHARS];
} DREAMAV_ACCESS_RULE, *PDREAMAV_ACCESS_RULE;

typedef struct _DREAMAV_ACCESS_SET {
    ULONG Count;
    ULONG Capacity;
    PDREAMAV_ACCESS_RULE *Rules;
} DREAMAV_ACCESS_SET, *PDREAMAV_ACCESS_SET;

typedef struct _DREAMAV_HANDLE_CONTEXT {
    ULONG Generation;
    ULONG RuleIndexPlusOne; /* 0=当前策略代未命中保护规则 */
} DREAMAV_HANDLE_CONTEXT, *PDREAMAV_HANDLE_CONTEXT;

static PFLT_FILTER g_Filter;
static PFLT_PORT g_ServerPort;
static PFLT_PORT g_StatusPort;
static PFLT_PORT g_ProtectPort;
static PFLT_PORT g_BackupPort;
static PDREAMAV_CONNECTION g_Broker;
static PDREAMAV_CONNECTION g_ProtectClient;
static PDREAMAV_CONNECTION g_BackupClient;
static KSPIN_LOCK g_BackupLock;
static LARGE_INTEGER g_BackupLastTime;
static ULONG g_BackupLastChars;
static UINT64 g_BackupLastHash;
static EX_PUSH_LOCK g_StateLock;
static BOOLEAN g_Unloading;
static volatile LONG g_RequestId;
static volatile LONG g_Pending;
static DREAMAV_FILTER_STATUS g_Status;
static WCHAR g_TestPath[DREAMAV_MAX_FILE_CHARS];
static WCHAR g_ProtectedRoot[DREAMAV_MAX_FILE_CHARS];
static USHORT g_ProtectedRootBytes;
static ULONG g_ProtectedGeneration;
static PFLT_INSTANCE g_ProtectedInstance;
static DREAMAV_ACCESS_SET g_AccessActive;
static DREAMAV_ACCESS_SET g_AccessStaging;
static volatile ULONG g_AccessEnabled;
static ULONG g_AccessGeneration;
static DREAMAV_ACCESS_STATUS g_AccessStats;

C_ASSERT(sizeof(DREAMAV_FILE_MESSAGE) == 4136);
C_ASSERT(sizeof(DREAMAV_SCAN_REPLY) == 16);
C_ASSERT(sizeof(DREAMAV_REPLY_PACKET) == 32);
C_ASSERT(sizeof(DREAMAV_CONTROL) == 2080);
C_ASSERT(FIELD_OFFSET(DREAMAV_CONTROL, Path) == 32);
C_ASSERT(sizeof(DREAMAV_FILTER_STATUS) == 252);
C_ASSERT(sizeof(DREAMAV_ACCESS_STATUS) == 80);
C_ASSERT(FIELD_OFFSET(DREAMAV_FILTER_STATUS, EventBuildErrors) == 100);
C_ASSERT(FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) ==
         FIELD_OFFSET(FILE_LINK_INFORMATION, FileName));
C_ASSERT(FIELD_OFFSET(FILE_RENAME_INFORMATION, FileNameLength) ==
         FIELD_OFFSET(FILE_LINK_INFORMATION, FileNameLength));
C_ASSERT(FIELD_OFFSET(FILE_RENAME_INFORMATION, RootDirectory) ==
         FIELD_OFFSET(FILE_LINK_INFORMATION, RootDirectory));

static PDREAMAV_FILE_MESSAGE DreamAVBuildMessage(
    _In_ PFLT_CALLBACK_DATA Data, _In_ ULONG Type, _In_ ULONG Operation,
    _In_ ULONG RequestId, _Out_ PNTSTATUS Status);

static VOID DreamAVLock(VOID)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_StateLock);
}

static VOID DreamAVUnlock(VOID)
{
    ExReleasePushLockExclusive(&g_StateLock);
    KeLeaveCriticalRegion();
}

static VOID DreamAVClearProtectedRoot(VOID)
{
    WriteULongRelease(&g_Status.ProtectedRootEnabled, 0);
    g_ProtectedInstance = NULL;
    g_ProtectedRootBytes = 0;
    ++g_ProtectedGeneration;
}

static VOID DreamAVResetPolicy(VOID)
{
    DreamAVClearProtectedRoot();
    g_Status.GateEnabled = 0;
    g_Status.FailClosed = 0;
    g_Status.TestMode = 0;
    g_Status.TimeoutMs = DREAMAV_GATE_TIMEOUT_MS;
    g_TestPath[0] = L'\0';
    ++g_Status.Generation;
}

static BOOLEAN DreamAVCaptureProtection(
    _In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_ PULONG Generation)
{
    BOOLEAN active;
    *Generation = 0;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || Data->RequestorMode != UserMode ||
        FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) ||
        !ReadULongAcquire(&g_Status.ProtectedRootEnabled)) {
        return FALSE;
    }
    DreamAVLock();
    active = g_Status.ProtectedRootEnabled != 0 && g_ProtectedInstance == FltObjects->Instance;
    *Generation = g_ProtectedGeneration;
    DreamAVUnlock();
    return active;
}

static BOOLEAN DreamAVContainsPath(_In_ PCUNICODE_STRING Root, _In_ PCUNICODE_STRING Name)
{
    UNICODE_STRING prefix;
    WCHAR boundary;
    if (Name->Length < Root->Length) {
        return FALSE;
    }
    if (Name->Length > Root->Length) {
        boundary = Name->Buffer[Root->Length / sizeof(WCHAR)];
        if (boundary != L'\\' && boundary != L':') {
            return FALSE;
        }
    }
    prefix = *Name;
    prefix.Length = Root->Length;
    return RtlEqualUnicodeString(Root, &prefix, TRUE);
}

static BOOLEAN DreamAVMatchesProtectedPath(_In_ PCUNICODE_STRING Name, _In_ BOOLEAN Ancestors)
{
    UNICODE_STRING root;
    root.Buffer = g_ProtectedRoot;
    root.Length = g_ProtectedRootBytes;
    root.MaximumLength = g_ProtectedRootBytes;
    return DreamAVContainsPath(&root, Name) ||
        (Ancestors && Name->Length != 0 && DreamAVContainsPath(Name, &root));
}

static BOOLEAN DreamAVBlockProtectedMutation(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ ULONG Generation, _In_ BOOLEAN Ancestors, _In_opt_ PFILE_RENAME_INFORMATION Target)
{
    const FLT_FILE_NAME_OPTIONS options = FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT;
    PFLT_FILE_NAME_INFORMATION source = NULL;
    PFLT_FILE_NAME_INFORMATION destination = NULL;
    NTSTATUS sourceStatus;
    NTSTATUS destinationStatus = STATUS_SUCCESS;
    BOOLEAN block = FALSE;

    // 查名可能进入文件系统，不能持有策略锁。
    sourceStatus = FltGetFileNameInformation(Data, options, &source);
    if (Target != NULL) {
        destinationStatus = FltGetDestinationFileNameInformation(
            FltObjects->Instance, FltObjects->FileObject, Target->RootDirectory,
            Target->FileName, Target->FileNameLength, options, &destination);
    }
    DreamAVLock();
    if (g_Status.ProtectedRootEnabled != 0 && g_ProtectedGeneration == Generation) {
        if (!NT_SUCCESS(sourceStatus) || !NT_SUCCESS(destinationStatus)) {
            ++g_Status.ProtectedNameErrors;
        }
        block = (NT_SUCCESS(sourceStatus) && DreamAVMatchesProtectedPath(&source->Name, Ancestors)) ||
            (Target != NULL && NT_SUCCESS(destinationStatus) &&
             DreamAVMatchesProtectedPath(&destination->Name, Ancestors));
        if (block && !FLT_IS_FASTIO_OPERATION(Data)) {
            ++g_Status.ProtectedWritesBlocked;
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
        }
    }
    DreamAVUnlock();
    if (NT_SUCCESS(sourceStatus)) {
        FltReleaseFileNameInformation(source);
    }
    if (Target != NULL && NT_SUCCESS(destinationStatus)) {
        FltReleaseFileNameInformation(destination);
    }
    return block;
}

/* ===================== 高级文件保护（多路径 + 按进程授权） ===================== */

#define DREAMAV_ACCESS_INC(Field) \
    InterlockedIncrement((volatile LONG *)&g_AccessStats.Field)

static VOID DreamAVFreeAccessRule(_In_ PDREAMAV_ACCESS_RULE Rule)
{
    if (Rule->Processes != NULL) {
        ExFreePoolWithTag(Rule->Processes, DREAMAV_FILTER_TAG);
    }
    ExFreePoolWithTag(Rule, DREAMAV_FILTER_TAG);
}

/* 调用者持有 g_StateLock 且处于 PASSIVE_LEVEL；动态规则池与授权程序数组均在
 * NonPagedPoolNx 中按需扩展，在锁内释放避免长栈变量与悬空指针。 */
static VOID DreamAVFreeAccessSetLocked(_Inout_ PDREAMAV_ACCESS_SET Set)
{
    ULONG index;
    if (Set->Rules != NULL) {
        for (index = 0; index < Set->Count; ++index) {
            if (Set->Rules[index] != NULL) {
                DreamAVFreeAccessRule(Set->Rules[index]);
            }
        }
        ExFreePoolWithTag(Set->Rules, DREAMAV_FILTER_TAG);
    }
    RtlZeroMemory(Set, sizeof(*Set));
}

/* Both active and staged rules own their process arrays. Compact under g_StateLock. */
static BOOLEAN DreamAVRemoveInstanceRulesLocked(_Inout_ PDREAMAV_ACCESS_SET Set,
                                                _In_ PFLT_INSTANCE Instance)
{
    ULONG readIndex;
    ULONG writeIndex = 0;
    for (readIndex = 0; readIndex < Set->Count; ++readIndex) {
        PDREAMAV_ACCESS_RULE rule = Set->Rules[readIndex];
        if (rule->Instance == Instance) {
            DreamAVFreeAccessRule(rule);
        } else {
            Set->Rules[writeIndex++] = rule;
        }
    }
    if (writeIndex == Set->Count) {
        return FALSE;
    }
    for (readIndex = writeIndex; readIndex < Set->Count; ++readIndex) {
        Set->Rules[readIndex] = NULL;
    }
    Set->Count = writeIndex;
    return TRUE;
}

/* 规则指针数组扩容；调用者持有 g_StateLock 且处于 PASSIVE_LEVEL。不设固定上限，
 * 容量按需翻倍，只有内存分配失败（STATUS_INSUFFICIENT_RESOURCES）才会失败。 */
static NTSTATUS DreamAVAccessSetReserveLocked(_Inout_ PDREAMAV_ACCESS_SET Set, _In_ ULONG Required)
{
    ULONG newCapacity;
    PDREAMAV_ACCESS_RULE *newRules;

    if (Required == 0) {
        return STATUS_INTEGER_OVERFLOW; /* Count + 1 wrapped. */
    }
    if (Required <= Set->Capacity) {
        return STATUS_SUCCESS;
    }
    newCapacity = Set->Capacity != 0 ? Set->Capacity : 16;
    while (newCapacity < Required) {
        if (newCapacity > 0x20000000UL) {
            newCapacity = Required;
            break;
        }
        newCapacity *= 2;
    }
    newRules = ExAllocatePoolWithTag(NonPagedPoolNx,
                                     (SIZE_T)newCapacity * sizeof(*newRules),
                                     DREAMAV_FILTER_TAG);
    if (newRules == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if (Set->Rules != NULL) {
        if (Set->Count > newCapacity) {
            ExFreePoolWithTag(newRules, DREAMAV_FILTER_TAG);
            return STATUS_INVALID_PARAMETER;
        }
        if (Set->Count != 0) {
            RtlCopyMemory(newRules, Set->Rules, (SIZE_T)Set->Count * sizeof(*newRules));
        }
        ExFreePoolWithTag(Set->Rules, DREAMAV_FILTER_TAG);
    }
    Set->Rules = newRules;
    Set->Capacity = newCapacity;
    return STATUS_SUCCESS;
}

/* 单条规则的授权程序数组扩容；调用者持有 g_StateLock 且处于 PASSIVE_LEVEL。 */
static NTSTATUS DreamAVAccessRuleReserveProcessesLocked(_Inout_ PDREAMAV_ACCESS_RULE Rule,
                                                         _In_ ULONG Required)
{
    ULONG newCapacity;
    PDREAMAV_ACCESS_PROCESS newProcesses;

    if (Required == 0) {
        return STATUS_INTEGER_OVERFLOW; /* ProcessCount + 1 wrapped. */
    }
    if (Required <= Rule->ProcessCapacity) {
        return STATUS_SUCCESS;
    }
    newCapacity = Rule->ProcessCapacity != 0 ? Rule->ProcessCapacity : 4;
    while (newCapacity < Required) {
        if (newCapacity > 0x20000000UL) {
            newCapacity = Required;
            break;
        }
        newCapacity *= 2;
    }
    newProcesses = ExAllocatePoolWithTag(NonPagedPoolNx,
                                         (SIZE_T)newCapacity * sizeof(*newProcesses),
                                         DREAMAV_FILTER_TAG);
    if (newProcesses == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if (Rule->Processes != NULL) {
        if (Rule->ProcessCount > newCapacity) {
            ExFreePoolWithTag(newProcesses, DREAMAV_FILTER_TAG);
            return STATUS_INVALID_PARAMETER;
        }
        if (Rule->ProcessCount != 0) {
            RtlCopyMemory(newProcesses, Rule->Processes,
                          (SIZE_T)Rule->ProcessCount * sizeof(*newProcesses));
        }
        ExFreePoolWithTag(Rule->Processes, DREAMAV_FILTER_TAG);
    }
    Rule->Processes = newProcesses;
    Rule->ProcessCapacity = newCapacity;
    return STATUS_SUCCESS;
}

static BOOLEAN DreamAVAccessIsControllerLocked(_In_opt_ PEPROCESS Process)
{
    if (Process == NULL) {
        return FALSE;
    }
    if (g_ProtectClient != NULL && g_ProtectClient->Process == Process) {
        return TRUE;
    }
    if (g_Broker != NULL && g_Broker->Process == Process) {
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN DreamAVValidateAccessPath(_In_reads_(Chars) PCWSTR Path, _In_ ULONG Chars,
                                         _In_ ULONG MaxChars)
{
    static const WCHAR prefix[] = L"\\Device\\HarddiskVolume";
    ULONG index;
    ULONG digits;
    const ULONG prefixChars = RTL_NUMBER_OF(prefix) - 1;

    if (Path == NULL || Chars == 0 || Chars > MaxChars || Chars <= prefixChars + 2) {
        return FALSE;
    }
    if (Path[Chars - 1] == L'\\') {
        return FALSE;
    }
    for (index = 0; index < prefixChars; ++index) {
        if (RtlUpcaseUnicodeChar(Path[index]) != RtlUpcaseUnicodeChar(prefix[index])) {
            return FALSE;
        }
    }
    digits = 0;
    for (index = prefixChars; index < Chars && Path[index] >= L'0' && Path[index] <= L'9'; ++index) {
        ++digits;
    }
    if (digits == 0 || index + 1 >= Chars || Path[index] != L'\\') {
        return FALSE;
    }
    for (++index; index < Chars; ++index) {
        if (Path[index] == L'\0') {
            return FALSE;
        }
        if (Path[index] == L'\\' && index + 1 < Chars && Path[index + 1] == L'\\') {
            return FALSE;
        }
    }
    return TRUE;
}

static NTSTATUS DreamAVResolveAccessInstance(_In_reads_(Chars) PCWSTR Path, _In_ ULONG Chars,
                                             _Out_ PFLT_INSTANCE *OutInstance,
                                             _Out_ PFLT_CONTEXT *OutContext)
{
    const ULONG prefixChars = 22; /* L"\\Device\\HarddiskVolume" */
    UNICODE_STRING volumeName;
    PFLT_VOLUME volume = NULL;
    PFLT_INSTANCE instance = NULL;
    ULONG index;
    NTSTATUS status;

    *OutInstance = NULL;
    *OutContext = NULL;
    for (index = prefixChars; index < Chars && Path[index] >= L'0' && Path[index] <= L'9'; ++index) {
    }
    if (index == prefixChars || index >= Chars || Path[index] != L'\\') {
        return STATUS_INVALID_PARAMETER;
    }
    volumeName.Buffer = (PWCHAR)Path;
    volumeName.Length = (USHORT)(index * sizeof(WCHAR));
    volumeName.MaximumLength = volumeName.Length;
    status = FltGetVolumeFromName(g_Filter, &volumeName, &volume);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FltGetVolumeInstanceFromName(g_Filter, volume, NULL, &instance);
    FltObjectDereference(volume);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FltGetInstanceContext(instance, OutContext);
    if (!NT_SUCCESS(status)) {
        FltObjectDereference(instance);
        return status;
    }
    *OutInstance = instance;
    return STATUS_SUCCESS;
}

static BOOLEAN DreamAVAccessRuleMatchesPath(_In_ const DREAMAV_ACCESS_RULE *Rule,
                                            _In_ PCUNICODE_STRING Name)
{
    UNICODE_STRING prefix;
    UNICODE_STRING root;
    USHORT rootChars;

    if (Rule == NULL || Name == NULL || Name->Length == 0) {
        return FALSE;
    }
    rootChars = Rule->PathChars;
    if (rootChars == 0 || rootChars > DREAMAV_ACCESS_RULE_PATH_CHARS) {
        return FALSE;
    }
    if (Name->Length < (ULONG)rootChars * sizeof(WCHAR)) {
        return FALSE;
    }
    prefix = *Name;
    prefix.Length = (USHORT)(rootChars * sizeof(WCHAR));
    prefix.MaximumLength = prefix.Length;
    root.Buffer = (PWCHAR)Rule->Path;
    root.Length = prefix.Length;
    root.MaximumLength = prefix.Length;
    if (!RtlEqualUnicodeString(&prefix, &root, TRUE)) {
        return FALSE;
    }
    if (Name->Length == prefix.Length) {
        return TRUE;
    }
    if ((Rule->Flags & DREAMAV_ACCESS_FLAG_DIRECTORY) != 0) {
        return Name->Buffer[rootChars] == L'\\';
    }
    /* 文件规则同时匹配自身命名流（file.txt:stream）。 */
    return Name->Buffer[rootChars] == L':';
}

/* 写前备份只覆盖“高级文件保护”中明确受保护的路径，避免对全盘所有写入/删除
 * 做跨内核-用户态请求和复制。必须在 PASSIVE_LEVEL 调用。 */
static BOOLEAN DreamAVBackupPathIsProtected(_In_ PCUNICODE_STRING Name, _Out_ PULONG Generation)
{
    ULONG index;
    BOOLEAN matched = FALSE;
    *Generation = 0;
    if (Name == NULL || Name->Length == 0 ||
        ReadULongAcquire(&g_AccessEnabled) == 0) {
        return FALSE;
    }
    DreamAVLock();
    if (ReadULongAcquire(&g_AccessEnabled) != 0) {
        for (index = 0; index < g_AccessActive.Count; ++index) {
            if (DreamAVAccessRuleMatchesPath(g_AccessActive.Rules[index], Name)) {
                *Generation = g_AccessGeneration;
                matched = TRUE;
                break;
            }
        }
    }
    DreamAVUnlock();
    return matched;
}

static BOOLEAN DreamAVAccessRuleAtOrBelow(_In_ const DREAMAV_ACCESS_RULE *Rule,
                                          _In_ PCUNICODE_STRING Name)
{
    UNICODE_STRING prefix;
    UNICODE_STRING root;
    USHORT nameChars;

    if (Rule == NULL || Name == NULL || Name->Length == 0 ||
        Rule->PathChars == 0 || Rule->PathChars > DREAMAV_ACCESS_RULE_PATH_CHARS) {
        return FALSE;
    }
    nameChars = (USHORT)(Name->Length / sizeof(WCHAR));
    while (nameChars > 0 && Name->Buffer[nameChars - 1] == L'\\') {
        --nameChars;
    }
    if (nameChars == 0 || Rule->PathChars < nameChars) {
        return FALSE;
    }
    prefix = *Name;
    prefix.Length = (USHORT)(nameChars * sizeof(WCHAR));
    prefix.MaximumLength = prefix.Length;
    root.Buffer = (PWCHAR)Rule->Path;
    root.Length = prefix.Length;
    root.MaximumLength = prefix.Length;
    if (!RtlEqualUnicodeString(&prefix, &root, TRUE)) {
        return FALSE;
    }
    if (Rule->PathChars == nameChars) {
        return TRUE;
    }
    if (Rule->PathChars <= nameChars || nameChars >= DREAMAV_ACCESS_RULE_PATH_CHARS) {
        return FALSE;
    }
    {
        ULONG index = (ULONG)nameChars;
        if (index >= RTL_NUMBER_OF(Rule->Path)) {
            return FALSE;
        }
        return Rule->Path[index] == L'\\';
    }
}

static BOOLEAN DreamAVImageEqualsPath(_In_opt_ PCUNICODE_STRING Image, _In_reads_(Chars) PCWSTR Path,
                                      _In_ USHORT Chars)
{
    UNICODE_STRING target;
    if (Image == NULL || Image->Length != (ULONG)Chars * sizeof(WCHAR)) {
        return FALSE;
    }
    target.Buffer = (PWCHAR)Path;
    target.Length = (USHORT)(Chars * sizeof(WCHAR));
    target.MaximumLength = target.Length;
    return RtlEqualUnicodeString(Image, &target, TRUE);
}

static BOOLEAN DreamAVProcessAuthorizedLocked(_In_ const DREAMAV_ACCESS_RULE *Rule,
                                              _In_opt_ PCUNICODE_STRING Image, _In_ ULONG Need)
{
    ULONG index;
    if (Rule == NULL || Image == NULL || Rule->Processes == NULL) {
        return FALSE;
    }
    for (index = 0; index < Rule->ProcessCount; ++index) {
        const DREAMAV_ACCESS_PROCESS *process = &Rule->Processes[index];
        if (process->PathChars > DREAMAV_ACCESS_PROC_PATH_CHARS) {
            continue;
        }
        if ((Need == 0 || (process->Permissions & Need) == Need) &&
            DreamAVImageEqualsPath(Image, process->Path, process->PathChars)) {
            return TRUE;
        }
    }
    return FALSE;
}

/* 调用者持有 g_StateLock。返回 TRUE=放行，FALSE=拒绝。
 * 命中多条嵌套规则时以最长（最具体）路径为准；对祖先目录执行删除/重命名等
 * 影响子项的操作时，其下所有受保护规则都必须具备本次需要的权限位。 */
static BOOLEAN DreamAVAccessCheckNameLocked(_In_ PFLT_INSTANCE Instance, _In_ PCUNICODE_STRING Name,
                                            _In_opt_ PCUNICODE_STRING Image, _In_ ULONG Need,
                                            _In_ BOOLEAN AffectDescendants,
                                            _Out_opt_ PULONG MatchedIndexPlusOne)
{
    const DREAMAV_ACCESS_RULE *best = NULL;
    ULONG bestChars = 0;
    ULONG bestIndex = 0;
    ULONG index;

    if (MatchedIndexPlusOne != NULL) {
        *MatchedIndexPlusOne = 0;
    }
    for (index = 0; index < g_AccessActive.Count; ++index) {
        const DREAMAV_ACCESS_RULE *rule = g_AccessActive.Rules[index];
        if (rule == NULL || rule->Instance != Instance) {
            continue;
        }
        if (DreamAVAccessRuleMatchesPath(rule, Name) && rule->PathChars > bestChars) {
            best = rule;
            bestChars = rule->PathChars;
            bestIndex = index;
        }
        if (AffectDescendants && DreamAVAccessRuleAtOrBelow(rule, Name) &&
            !DreamAVProcessAuthorizedLocked(rule, Image, Need)) {
            return FALSE;
        }
    }
    if (best == NULL) {
        return TRUE;
    }
    if (MatchedIndexPlusOne != NULL) {
        *MatchedIndexPlusOne = bestIndex + 1;
    }
    return DreamAVProcessAuthorizedLocked(best, Image, Need);
}

static BOOLEAN DreamAVAccessCheckInfo(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                      _In_ PFLT_FILE_NAME_INFORMATION Info,
                                      _In_opt_ PEPROCESS Requestor, _In_ ULONG Need,
                                      _In_ BOOLEAN AffectDescendants,
                                      _Out_opt_ PULONG MatchedIndexPlusOne)
{
    PUNICODE_STRING image = NULL;
    BOOLEAN allowed = TRUE;
    NTSTATUS imageStatus;

    if (MatchedIndexPlusOne != NULL) {
        *MatchedIndexPlusOne = 0;
    }
    if (Requestor == NULL) {
        return TRUE;
    }
    DreamAVLock();
    if (ReadULongAcquire(&g_AccessEnabled) == 0 || g_AccessActive.Count == 0 ||
        DreamAVAccessIsControllerLocked(Requestor)) {
        DreamAVUnlock();
        return TRUE;
    }
    DreamAVUnlock();

    imageStatus = SeLocateProcessImageName(Requestor, &image);
    if (!NT_SUCCESS(imageStatus) || image == NULL) {
        image = NULL;
        DREAMAV_ACCESS_INC(ProcessPathErrors);
    }
    DreamAVLock();
    if (ReadULongAcquire(&g_AccessEnabled) != 0 && g_AccessActive.Count != 0 &&
        !DreamAVAccessIsControllerLocked(Requestor)) {
        allowed = DreamAVAccessCheckNameLocked(FltObjects->Instance, &Info->Name, image, Need,
                                               AffectDescendants, MatchedIndexPlusOne);
    }
    DreamAVUnlock();
    if (image != NULL) {
        ExFreePool(image);
    }
    return allowed;
}

static BOOLEAN DreamAVAccessNameIsProtectedDirectoryRootLocked(_In_ PFLT_INSTANCE Instance,
                                                               _In_ PCUNICODE_STRING Name)
{
    USHORT nameChars = (USHORT)(Name->Length / sizeof(WCHAR));
    ULONG index;
    while (nameChars > 0 && Name->Buffer[nameChars - 1] == L'\\') {
        --nameChars;
    }
    if (nameChars == 0) {
        return FALSE;
    }
    for (index = 0; index < g_AccessActive.Count; ++index) {
        const DREAMAV_ACCESS_RULE *rule = g_AccessActive.Rules[index];
        UNICODE_STRING name;
        UNICODE_STRING root;
        if (rule == NULL || rule->Instance != Instance ||
            (rule->Flags & DREAMAV_ACCESS_FLAG_DIRECTORY) == 0 ||
            rule->PathChars == 0 || rule->PathChars > DREAMAV_ACCESS_RULE_PATH_CHARS ||
            rule->PathChars != nameChars) {
            continue;
        }
        name.Buffer = Name->Buffer;
        name.Length = (USHORT)(nameChars * sizeof(WCHAR));
        name.MaximumLength = name.Length;
        root.Buffer = (PWCHAR)rule->Path;
        root.Length = name.Length;
        root.MaximumLength = name.Length;
        if (RtlEqualUnicodeString(&name, &root, TRUE)) {
            return TRUE;
        }
    }
    return FALSE;
}

static ULONG DreamAVAccessComputeOpenNeed(_In_ ACCESS_MASK Access, _In_ ULONG CreateOptions,
                                          _In_ BOOLEAN RelaxDirectoryAddBits)
{
    const ACCESS_MASK readAccess = FILE_READ_DATA | FILE_READ_EA |
        FILE_EXECUTE | GENERIC_READ | GENERIC_EXECUTE;
    const ACCESS_MASK mutateAccess = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
        FILE_WRITE_ATTRIBUTES | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY |
        GENERIC_WRITE;
    const ACCESS_MASK deleteAccess = DELETE | FILE_DELETE_CHILD;
    const ACCESS_MASK fullAccess = GENERIC_ALL | MAXIMUM_ALLOWED;
    ACCESS_MASK effectiveAccess = Access;
    ULONG need = 0;

    /* 目录句柄上的 FILE_WRITE_DATA / FILE_APPEND_DATA 是 FILE_ADD_FILE /
     * FILE_ADD_SUBDIRECTORY：只是打开目录句柄，不直接修改内容。真正的子项
     * 创建、写入、删除、重命名会在各自 CREATE / SET_INFORMATION 中按权限位校验，
     * 因此这里不要求「修改」，否则只有「重命名」权限的程序无法在其目录内改名。 */
    if (RelaxDirectoryAddBits) {
        effectiveAccess &= ~(FILE_WRITE_DATA | FILE_APPEND_DATA);
    }
    if ((Access & fullAccess) != 0) {
        need = DREAMAV_ACCESS_PERM_ALL;
    } else {
        if ((effectiveAccess & readAccess) != 0) {
            need |= DREAMAV_ACCESS_PERM_READ;
        }
        if ((effectiveAccess & mutateAccess) != 0) {
            need |= DREAMAV_ACCESS_PERM_WRITE;
        }
        if ((effectiveAccess & deleteAccess) != 0) {
            need |= DREAMAV_ACCESS_PERM_DELETE;
        }
    }
    if ((CreateOptions >> 24) != FILE_OPEN) {
        need |= DREAMAV_ACCESS_PERM_WRITE;
    }
    if ((CreateOptions & FILE_DELETE_ON_CLOSE) != 0) {
        need |= DREAMAV_ACCESS_PERM_DELETE;
    }
    return need;
}

static BOOLEAN DreamAVAccessBlockCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                        _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    const FLT_FILE_NAME_OPTIONS options = FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT;
    const ACCESS_MASK fullAccess = GENERIC_ALL | MAXIMUM_ALLOWED;
    PIO_SECURITY_CONTEXT security;
    PEPROCESS requestor;
    PFLT_FILE_NAME_INFORMATION info = NULL;
    ULONG createOptions;
    ACCESS_MASK access;
    ULONG need;
    BOOLEAN affectDescendants;
    BOOLEAN relaxDirectoryAddBits;
    BOOLEAN allowed;
    NTSTATUS status;

    if (ReadULongAcquire(&g_AccessEnabled) == 0 || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        Data->RequestorMode != UserMode) {
        return FALSE;
    }
    createOptions = Data->Iopb->Parameters.Create.Options;
    security = Data->Iopb->Parameters.Create.SecurityContext;
    access = security != NULL ? security->DesiredAccess : 0;
    affectDescendants = (access & FILE_DELETE_CHILD) != 0;
    /* need==0 表示仅请求 FILE_READ_ATTRIBUTES 等元数据（如 GetFileAttributes /
     * 存在性探测）：任意已被授权的程序都放行，未授权程序仍然拒绝；内容读取、
     * 写入、删除、重命名分别按各自权限位校验。 */
    requestor = FltGetRequestorProcess(Data);
    if (requestor == NULL) {
        return FALSE;
    }
    status = FltGetFileNameInformation(Data, options, &info);
    if (!NT_SUCCESS(status) || info == NULL) {
        DREAMAV_ACCESS_INC(NameErrors);
        return FALSE;
    }
    relaxDirectoryAddBits = (createOptions & FILE_DIRECTORY_FILE) != 0;
    if (!relaxDirectoryAddBits && (access & fullAccess) == 0 &&
        (access & (FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0) {
        DreamAVLock();
        if (ReadULongAcquire(&g_AccessEnabled) != 0 && g_AccessActive.Count != 0 &&
            DreamAVAccessNameIsProtectedDirectoryRootLocked(FltObjects->Instance, &info->Name)) {
            relaxDirectoryAddBits = TRUE;
        }
        DreamAVUnlock();
    }
    need = DreamAVAccessComputeOpenNeed(access, createOptions, relaxDirectoryAddBits);
    allowed = DreamAVAccessCheckInfo(FltObjects, info, requestor, need, affectDescendants, NULL);
    FltReleaseFileNameInformation(info);
    if (allowed) {
        DREAMAV_ACCESS_INC(AllowedOpen);
        return FALSE;
    }
    DREAMAV_ACCESS_INC(BlockedOpen);
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return TRUE;
}

/* 处理已打开句柄上的写/属性/ACL 操作。写路径使用句柄上下文缓存“未受保护”
 * 结果，避免保护开启后对系统所有写 IO 都做路径解析；受保护文件仍按进程授权表校验。
 * 这里只要求「修改」权限，拥有修改权限但没有读取权限的程序也可以写入。 */
static BOOLEAN DreamAVAccessBlockWrite(_Inout_ PFLT_CALLBACK_DATA Data,
                                       _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    const ULONG need = DREAMAV_ACCESS_PERM_WRITE;
    const FLT_FILE_NAME_OPTIONS nameOptions = FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT;
    PEPROCESS requestor;
    PFLT_FILE_NAME_INFORMATION info = NULL;
    PUNICODE_STRING image = NULL;
    PFLT_CONTEXT context = NULL;
    PDREAMAV_HANDLE_CONTEXT handleContext;
    ULONG generation;
    ULONG matched = 0;
    BOOLEAN allowed = TRUE;
    BOOLEAN bypass;
    BOOLEAN canCache = FALSE;
    NTSTATUS status;

    if (ReadULongAcquire(&g_AccessEnabled) == 0 || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        Data->RequestorMode != UserMode) {
        return FALSE;
    }
    requestor = FltGetRequestorProcess(Data);
    if (requestor == NULL) {
        return FALSE;
    }
    DreamAVLock();
    bypass = ReadULongAcquire(&g_AccessEnabled) == 0 || g_AccessActive.Count == 0 ||
        DreamAVAccessIsControllerLocked(requestor);
    DreamAVUnlock();
    if (bypass) {
        return FALSE;
    }
    generation = ReadULongAcquire(&g_AccessGeneration);
    status = FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject, &context);
    if (NT_SUCCESS(status) && context != NULL) {
        handleContext = (PDREAMAV_HANDLE_CONTEXT)context;
        if (handleContext->Generation == generation && handleContext->RuleIndexPlusOne == 0) {
            FltReleaseContext(context);
            return FALSE;
        }
        if (handleContext->Generation == generation &&
            handleContext->RuleIndexPlusOne > 0) {
            ULONG index = handleContext->RuleIndexPlusOne - 1;
            BOOLEAN ruleChecked = FALSE;
            PUNICODE_STRING img = NULL;
            status = SeLocateProcessImageName(requestor, &img);
            if (!NT_SUCCESS(status) || img == NULL) {
                img = NULL;
                DREAMAV_ACCESS_INC(ProcessPathErrors);
            }
            DreamAVLock();
            if (ReadULongAcquire(&g_AccessEnabled) != 0 &&
                ReadULongAcquire(&g_AccessGeneration) == generation &&
                index < g_AccessActive.Count && g_AccessActive.Rules[index] != NULL) {
                allowed = DreamAVProcessAuthorizedLocked(g_AccessActive.Rules[index], img, need);
                ruleChecked = TRUE;
            }
            DreamAVUnlock();
            if (img != NULL) {
                ExFreePool(img);
            }
            FltReleaseContext(context);
            if (ruleChecked) {
                if (allowed) {
                    DREAMAV_ACCESS_INC(AllowedWrite);
                    return FALSE;
                }
                DREAMAV_ACCESS_INC(BlockedWrite);
                if (!FLT_IS_FASTIO_OPERATION(Data)) {
                    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                    Data->IoStatus.Information = 0;
                }
                return TRUE;
            }
        } else {
            FltReleaseContext(context);
        }
    }

    status = FltGetFileNameInformation(Data, nameOptions, &info);
    if (!NT_SUCCESS(status) || info == NULL) {
        DREAMAV_ACCESS_INC(NameErrors);
        return FALSE;
    }
    status = SeLocateProcessImageName(requestor, &image);
    if (!NT_SUCCESS(status) || image == NULL) {
        image = NULL;
        DREAMAV_ACCESS_INC(ProcessPathErrors);
    }
    DreamAVLock();
    if (ReadULongAcquire(&g_AccessEnabled) != 0 && g_AccessActive.Count != 0 &&
        !DreamAVAccessIsControllerLocked(requestor)) {
        allowed = DreamAVAccessCheckNameLocked(FltObjects->Instance, &info->Name, image, need,
                                               FALSE, &matched);
        canCache = TRUE;
    }
    generation = ReadULongAcquire(&g_AccessGeneration);
    DreamAVUnlock();
    if (image != NULL) {
        ExFreePool(image);
    }
    FltReleaseFileNameInformation(info);

    if (canCache && ReadULongAcquire(&g_AccessEnabled) != 0) {
        PFLT_CONTEXT newContext = NULL;
        if (NT_SUCCESS(FltAllocateContext(g_Filter, FLT_STREAMHANDLE_CONTEXT,
                                          sizeof(DREAMAV_HANDLE_CONTEXT),
                                          NonPagedPoolNx, &newContext))) {
            handleContext = (PDREAMAV_HANDLE_CONTEXT)newContext;
            handleContext->Generation = generation;
            handleContext->RuleIndexPlusOne = matched;
            (VOID)FltSetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject,
                                            FLT_SET_CONTEXT_REPLACE_IF_EXISTS,
                                            newContext, NULL);
            FltReleaseContext(newContext);
        }
    }
    if (allowed) {
        DREAMAV_ACCESS_INC(AllowedWrite);
        return FALSE;
    }
    DREAMAV_ACCESS_INC(BlockedWrite);
    if (!FLT_IS_FASTIO_OPERATION(Data)) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
    }
    return TRUE;
}

/* SetInformation / SetSecurity / SetEa 的权限校验；rename/link 可附带目标路径。
 * Need 由具体操作决定：删除=DELETE，重命名/链接=RENAME，其余修改/ACL/属性=WRITE。 */
static BOOLEAN DreamAVAccessBlockSetInfo(_Inout_ PFLT_CALLBACK_DATA Data,
                                         _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                         _In_opt_ PFILE_RENAME_INFORMATION Target,
                                         _In_ BOOLEAN AffectDescendants,
                                         _In_ ULONG Need)
{
    const FLT_FILE_NAME_OPTIONS options = FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT;
    PFLT_FILE_NAME_INFORMATION source = NULL;
    PFLT_FILE_NAME_INFORMATION destination = NULL;
    PEPROCESS requestor;
    NTSTATUS sourceStatus;
    NTSTATUS destinationStatus = STATUS_SUCCESS;
    BOOLEAN bypass;
    BOOLEAN allowed = TRUE;

    if (ReadULongAcquire(&g_AccessEnabled) == 0 || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        Data->RequestorMode != UserMode) {
        return FALSE;
    }
    requestor = FltGetRequestorProcess(Data);
    if (requestor == NULL) {
        return FALSE;
    }
    DreamAVLock();
    bypass = ReadULongAcquire(&g_AccessEnabled) == 0 || g_AccessActive.Count == 0 ||
        DreamAVAccessIsControllerLocked(requestor);
    DreamAVUnlock();
    if (bypass) {
        return FALSE;
    }
    sourceStatus = FltGetFileNameInformation(Data, options, &source);
    if (Target != NULL) {
        destinationStatus = FltGetDestinationFileNameInformation(
            FltObjects->Instance, FltObjects->FileObject, Target->RootDirectory,
            Target->FileName, Target->FileNameLength, options, &destination);
    }
    if (NT_SUCCESS(sourceStatus) && source != NULL) {
        allowed = DreamAVAccessCheckInfo(FltObjects, source, requestor, Need,
                                         AffectDescendants, NULL);
    } else {
        DREAMAV_ACCESS_INC(NameErrors);
    }
    if (allowed && Target != NULL) {
        if (NT_SUCCESS(destinationStatus) && destination != NULL) {
            allowed = DreamAVAccessCheckInfo(FltObjects, destination, requestor, Need,
                                             AffectDescendants, NULL);
        } else {
            DREAMAV_ACCESS_INC(NameErrors);
            allowed = FALSE;
        }
    }
    if (NT_SUCCESS(sourceStatus) && source != NULL) {
        FltReleaseFileNameInformation(source);
    }
    if (NT_SUCCESS(destinationStatus) && destination != NULL) {
        FltReleaseFileNameInformation(destination);
    }
    if (allowed) {
        return FALSE;
    }
    DREAMAV_ACCESS_INC(BlockedSetInfo);
    if (!FLT_IS_FASTIO_OPERATION(Data)) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
    }
    return TRUE;
}

static UINT64 DreamAVHashBackupPath(_In_reads_(chars) const WCHAR *path, ULONG chars)
{
    UINT64 hash = 0xCBF29CE484222325ULL;
    ULONG i;
    for (i = 0; i < chars; ++i) {
        hash ^= (UINT64)(UINT16)path[i];
        hash *= 0x100000001B3ULL;
    }
    return hash;
}

static BOOLEAN DreamAVBackupThrottled(_In_reads_(chars) const WCHAR *path, ULONG chars)
{
    KIRQL oldIrql;
    LARGE_INTEGER now;
    UINT64 hash;
    LONGLONG delta;
    BOOLEAN throttled = FALSE;
    if (path == NULL || chars == 0 || chars > DREAMAV_MAX_FILE_CHARS) return FALSE;
    hash = DreamAVHashBackupPath(path, chars);
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_BackupLock, &oldIrql);
    delta = now.QuadPart - g_BackupLastTime.QuadPart;
    if (g_BackupLastTime.QuadPart != 0 && g_BackupLastChars == chars &&
        g_BackupLastHash == hash && delta >= 0 && delta < 20000000LL) { /* 2 seconds */
        throttled = TRUE;
    }
    if (!throttled) {
        g_BackupLastHash = hash;
        g_BackupLastChars = chars;
        g_BackupLastTime = now;
    }
    KeReleaseSpinLock(&g_BackupLock, oldIrql);
    return throttled;
}

static PDREAMAV_CONNECTION DreamAVReferenceBackup(_In_ PFLT_CALLBACK_DATA Data)
{
    PDREAMAV_CONNECTION connection = NULL;
    if (KeGetCurrentIrql() > APC_LEVEL) return NULL;
    DreamAVLock();
    if (g_BackupClient != NULL && !g_Unloading &&
        FltGetRequestorProcess(Data) != g_BackupClient->Process &&
        PsGetCurrentProcess() != g_BackupClient->Process &&
        ExAcquireRundownProtection(&g_BackupClient->Rundown)) {
        connection = g_BackupClient;
    }
    DreamAVUnlock();
    return connection;
}

/* 写前同步询问用户态勒索备份 broker；仅当 broker 明确返回 BLOCK 才阻断写入，
 * 超时/端口断开/非法响应一律快速放行，避免驱动拖死系统 I/O。
 * 仅对高级文件保护规则覆盖的受保护路径发起请求；未配置受保护路径时不产生
 * 任何备份 I/O。普通删除/重命名是否复制由用户态 broker 的显式策略决定。 */
static BOOLEAN DreamAVSendBackupRequest(_In_ PFLT_CALLBACK_DATA Data,
                                        _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                        _In_ ULONG Operation)
{
    PDREAMAV_CONNECTION connection;
    PDREAMAV_FILE_MESSAGE request;
    DREAMAV_SCAN_REPLY reply;
    UNICODE_STRING pathName;
    LARGE_INTEGER timeout;
    ULONG replyLength = sizeof(reply);
    ULONG requestId;
    ULONG generation;
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN block = FALSE;
    UNREFERENCED_PARAMETER(FltObjects);
    if (FLT_IS_FASTIO_OPERATION(Data) || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        Data->RequestorMode != UserMode ||
        ReadULongAcquire(&g_AccessEnabled) == 0) {
        return FALSE;
    }
    if (Operation == DREAMAV_FILE_OP_WRITE &&
        Data->Iopb->MajorFunction == IRP_MJ_WRITE &&
        Data->Iopb->Parameters.Write.Length == 0) {
        return FALSE;
    }
    connection = DreamAVReferenceBackup(Data);
    if (connection == NULL) return FALSE;
    requestId = (ULONG)InterlockedIncrement(&g_RequestId);
    request = DreamAVBuildMessage(Data, DREAMAV_MESSAGE_BACKUP_REQUEST,
                                  Operation, requestId, &status);
    if (request != NULL) {
        pathName.Buffer = request->Path;
        pathName.Length = (USHORT)(request->PathChars * sizeof(WCHAR));
        pathName.MaximumLength = pathName.Length;
        if (DreamAVBackupPathIsProtected(&pathName, &generation) &&
            !DreamAVBackupThrottled(request->Path, request->PathChars)) {
            RtlZeroMemory(&reply, sizeof(reply));
            KeQuerySystemTime(&timeout);
            timeout.QuadPart += (LONGLONG)DREAMAV_BACKUP_TIMEOUT_MS * 10000;
            status = FltSendMessage(g_Filter, &connection->Port, request,
                                    sizeof(*request), &reply, &replyLength, &timeout);
            if (status == STATUS_SUCCESS && replyLength == sizeof(reply) &&
                reply.Size == sizeof(reply) &&
                reply.Version == DREAMAV_FILTER_PROTOCOL_VERSION &&
                reply.RequestId == requestId &&
                reply.Decision == DREAMAV_DECISION_BLOCK) {
                /* Rundown keeps the allocation alive, not the connection or policy current. */
                DreamAVLock();
                block = !g_Unloading && g_BackupClient == connection &&
                    ReadULongAcquire(&g_AccessEnabled) != 0 && g_AccessGeneration == generation;
                DreamAVUnlock();
            }
        }
        ExFreePoolWithTag(request, DREAMAV_FILTER_TAG);
    }
    ExReleaseRundownProtection(&connection->Rundown);
    return block;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI DreamAVPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext)
{
    ULONG generation;
    *CompletionContext = NULL;
    if (DreamAVCaptureProtection(Data, FltObjects, &generation) &&
        DreamAVBlockProtectedMutation(Data, FltObjects, generation, FALSE, NULL)) {
        return FLT_IS_FASTIO_OPERATION(Data) ? FLT_PREOP_DISALLOW_FASTIO : FLT_PREOP_COMPLETE;
    }
    if (DreamAVAccessBlockWrite(Data, FltObjects)) {
        return FLT_IS_FASTIO_OPERATION(Data) ? FLT_PREOP_DISALLOW_FASTIO : FLT_PREOP_COMPLETE;
    }
    if (DreamAVSendBackupRequest(Data, FltObjects, DREAMAV_FILE_OP_WRITE)) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI DreamAVPreSetSecurity(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
    return DreamAVAccessBlockSetInfo(Data, FltObjects, NULL, FALSE,
                                     DREAMAV_ACCESS_PERM_WRITE) ?
        FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI DreamAVPreSetEa(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
    return DreamAVAccessBlockSetInfo(Data, FltObjects, NULL, FALSE,
                                     DREAMAV_ACCESS_PERM_WRITE) ?
        FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI DreamAVPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext)
{
    const FLT_PARAMETERS *parameters = &Data->Iopb->Parameters;
    const ULONG nameOffset = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
    ULONG length = parameters->SetFileInformation.Length;
    PVOID buffer = parameters->SetFileInformation.InfoBuffer;
    PFILE_RENAME_INFORMATION target = NULL;
    BOOLEAN ancestors = FALSE;
    BOOLEAN hasRoot;
    ULONG generation = 0;
    ULONG need;
    ULONG backupOp = 0;

    *CompletionContext = NULL;
    if (!FLT_IS_IRP_OPERATION(Data) || buffer == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    switch (parameters->SetFileInformation.FileInformationClass) {
    case FileDispositionInformation:
        if (length < sizeof(FILE_DISPOSITION_INFORMATION) ||
            !((PFILE_DISPOSITION_INFORMATION)buffer)->DeleteFile) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        ancestors = TRUE;
        need = DREAMAV_ACCESS_PERM_DELETE;
        backupOp = DREAMAV_FILE_OP_DELETE;
        break;
    case FileDispositionInformationEx:
        if (length < sizeof(FILE_DISPOSITION_INFORMATION_EX) ||
            !FlagOn(((PFILE_DISPOSITION_INFORMATION_EX)buffer)->Flags, FILE_DISPOSITION_DELETE)) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        ancestors = TRUE;
        need = DREAMAV_ACCESS_PERM_DELETE;
        backupOp = DREAMAV_FILE_OP_DELETE;
        break;
    case FileRenameInformation:
    case FileRenameInformationEx:
    case FileLinkInformation:
    case FileLinkInformationEx:
        ancestors = parameters->SetFileInformation.FileInformationClass == FileRenameInformation ||
            parameters->SetFileInformation.FileInformationClass == FileRenameInformationEx;
        target = buffer;
        need = DREAMAV_ACCESS_PERM_RENAME;
        if (length < nameOffset || target->FileNameLength == 0 ||
            target->FileNameLength % sizeof(WCHAR) != 0 ||
            target->FileNameLength > length - nameOffset) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        if (ancestors) {
            backupOp = DREAMAV_FILE_OP_RENAME;
        }
        break;
    case FileAllocationInformation:
    case FileEndOfFileInformation:
    case FileValidDataLengthInformation:
        need = DREAMAV_ACCESS_PERM_WRITE;
        backupOp = DREAMAV_FILE_OP_TRUNCATE;
        break;
    case FileBasicInformation:
        need = DREAMAV_ACCESS_PERM_WRITE;
        break;
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    hasRoot = DreamAVCaptureProtection(Data, FltObjects, &generation);
    if (hasRoot && DreamAVBlockProtectedMutation(Data, FltObjects, generation, ancestors, target)) {
        return FLT_PREOP_COMPLETE;
    }
    if (ReadULongAcquire(&g_AccessEnabled) != 0 &&
        DreamAVAccessBlockSetInfo(Data, FltObjects, target, ancestors, need)) {
        return FLT_PREOP_COMPLETE;
    }
    if (backupOp != 0 && DreamAVSendBackupRequest(Data, FltObjects, backupOp)) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static PDREAMAV_CONNECTION DreamAVReferenceBroker(
    _In_ PFLT_CALLBACK_DATA Data, _In_ BOOLEAN ForGate, _Out_ PDREAMAV_FILTER_STATUS Snapshot)
{
    PDREAMAV_CONNECTION connection = NULL;
    RtlZeroMemory(Snapshot, sizeof(*Snapshot));
    DreamAVLock();
    if (g_Broker != NULL && !g_Unloading &&
        (!ForGate || g_Status.GateEnabled != 0) &&
        FltGetRequestorProcess(Data) != g_Broker->Process &&
        PsGetCurrentProcess() != g_Broker->Process &&
        ExAcquireRundownProtection(&g_Broker->Rundown)) {
        connection = g_Broker;
        *Snapshot = g_Status;
    }
    DreamAVUnlock();
    return connection;
}

static BOOLEAN DreamAVExtensionMatches(_In_ PUNICODE_STRING Extension,
                                       _In_ PCWSTR Dotted)
{
    UNICODE_STRING dotted;
    UNICODE_STRING bare;
    RtlInitUnicodeString(&dotted, Dotted);
    RtlInitUnicodeString(&bare, Dotted + 1);
    /* Windows versions differ on whether FLT_FILE_NAME_INFORMATION.Extension
     * keeps the leading period; accept both forms. */
    return RtlEqualUnicodeString(Extension, &dotted, TRUE) ||
           RtlEqualUnicodeString(Extension, &bare, TRUE);
}

static BOOLEAN DreamAVIsInteresting(_In_ PFLT_FILE_NAME_INFORMATION Info)
{
    static const PCWSTR extensions[] = {
        L".exe", L".dll", L".sys", L".scr", L".com", L".ps1", L".bat", L".cmd",
        L".js", L".jse", L".vbs", L".vbe", L".wsf", L".hta", L".lnk", L".msi"
    };
    ULONG index;
    for (index = 0; index < RTL_NUMBER_OF(extensions); ++index) {
        if (DreamAVExtensionMatches(&Info->Extension, extensions[index])) {
            return TRUE;
        }
    }
    return FALSE;
}

static PDREAMAV_FILE_MESSAGE DreamAVBuildMessage(
    _In_ PFLT_CALLBACK_DATA Data, _In_ ULONG Type, _In_ ULONG Operation,
    _In_ ULONG RequestId, _Out_ PNTSTATUS Status)
{
    PFLT_FILE_NAME_INFORMATION info = NULL;
    PDREAMAV_FILE_MESSAGE message = NULL;
    ULONG chars;

    *Status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED |
                                       FLT_FILE_NAME_QUERY_DEFAULT, &info);
    if (!NT_SUCCESS(*Status)) {
        return NULL;
    }
    *Status = FltParseFileNameInformation(info);
    if (!NT_SUCCESS(*Status)) {
        goto cleanup;
    }
    if (Type == DREAMAV_MESSAGE_EVENT) {
        BOOLEAN interesting = DreamAVIsInteresting(info);
        if (Operation == DREAMAV_FILE_OP_OPEN) {
            USHORT extensionChars = info->Extension.Length / sizeof(WCHAR);
            DreamAVLock();
            if (interesting) {
                ++g_Status.OpenInteresting;
            } else {
                ++g_Status.OpenNotInteresting;
            }
            if (extensionChars > RTL_NUMBER_OF(g_Status.LastOpenExt) - 1) {
                extensionChars = RTL_NUMBER_OF(g_Status.LastOpenExt) - 1;
            }
            RtlZeroMemory(g_Status.LastOpenExt, sizeof(g_Status.LastOpenExt));
            if (extensionChars != 0) {
                RtlCopyMemory(g_Status.LastOpenExt, info->Extension.Buffer,
                              extensionChars * sizeof(WCHAR));
            }
            g_Status.LastOpenExtChars = extensionChars;
            DreamAVUnlock();
        }
        if (!interesting) {
            goto cleanup;
        }
    }
    chars = info->Name.Length / sizeof(WCHAR);
    if (chars == 0 || chars >= DREAMAV_MAX_FILE_CHARS) {
        *Status = STATUS_NAME_TOO_LONG;
        goto cleanup;
    }
    message = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*message), DREAMAV_FILTER_TAG);
    if (message == NULL) {
        *Status = STATUS_INSUFFICIENT_RESOURCES;
        goto cleanup;
    }
    RtlZeroMemory(message, sizeof(*message));
    message->Size = sizeof(*message);
    message->Version = DREAMAV_FILTER_PROTOCOL_VERSION;
    message->MessageType = Type;
    message->RequestId = RequestId;
    message->Operation = Operation;
    message->ProcessId = FltGetRequestorProcessId(Data);
    if (Operation == DREAMAV_FILE_OP_OPEN) {
        message->DesiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
        message->CreateOptions = Data->Iopb->Parameters.Create.Options;
    }
    message->PathChars = chars;
    RtlCopyMemory(message->Path, info->Name.Buffer, info->Name.Length);
    if (Type == DREAMAV_MESSAGE_EVENT && Operation == DREAMAV_FILE_OP_OPEN) {
        DreamAVLock();
        ++g_Status.OpenBuilt;
        DreamAVUnlock();
    }

cleanup:
    FltReleaseFileNameInformation(info);
    return message;
}

static VOID DreamAVSendFileEvent(_In_ PFLT_CALLBACK_DATA Data, _In_ ULONG Operation)
{
    DREAMAV_FILTER_STATUS snapshot;
    PDREAMAV_CONNECTION connection;
    PDREAMAV_FILE_MESSAGE message = NULL;
    BOOLEAN built = FALSE;
    LARGE_INTEGER timeout;
    NTSTATUS status = STATUS_UNSUCCESSFUL;

    /* -20 ms: relative wait; without it a client that is momentarily scanning
     * makes every event fail with STATUS_TIMEOUT. */
    timeout.QuadPart = -200000;
    DreamAVLock();
    if (Operation == DREAMAV_FILE_OP_OPEN) {
        ++g_Status.EventCallsOpen;
    } else {
        ++g_Status.EventCallsClose;
    }
    DreamAVUnlock();
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        if (Operation == DREAMAV_FILE_OP_OPEN) {
            DreamAVLock();
            ++g_Status.OpenSkippedIrql;
            DreamAVUnlock();
        }
        return;
    }
    if (Operation == DREAMAV_FILE_OP_OPEN &&
        Data->Iopb->Parameters.Create.SecurityContext == NULL) {
        DreamAVLock();
        ++g_Status.OpenSkippedSecurity;
        DreamAVUnlock();
        return;
    }
    connection = DreamAVReferenceBroker(Data, FALSE, &snapshot);
    if (connection == NULL) {
        if (Operation == DREAMAV_FILE_OP_OPEN) {
            DreamAVLock();
            ++g_Status.OpenSkippedBroker;
            if (g_Broker == NULL) {
                ++g_Status.OpenSkippedNoBroker;
            } else {
                ++g_Status.OpenSkippedSelf;
            }
            DreamAVUnlock();
        }
        return;
    }
    message = DreamAVBuildMessage(Data, DREAMAV_MESSAGE_EVENT, Operation, 0, &status);
    built = message != NULL;
    if (message != NULL) {
        status = FltSendMessage(g_Filter, &connection->Port, message, sizeof(*message),
                                NULL, NULL, &timeout);
        ExFreePoolWithTag(message, DREAMAV_FILTER_TAG);
        message = NULL;
    }
    if (status != STATUS_SUCCESS) {
        DreamAVLock();
        ++g_Status.DroppedEvents;
        if (built) {
            ++g_Status.EventSendErrors;
        } else {
            ++g_Status.EventBuildErrors;
        }
        g_Status.LastEventStatus = status;
        if (Operation == DREAMAV_FILE_OP_OPEN) {
            if (built) {
                ++g_Status.OpenSendErrors;
            } else {
                ++g_Status.OpenBuildErrors;
            }
            g_Status.LastOpenStatus = status;
        } else {
            if (built) {
                ++g_Status.CloseSendErrors;
            } else {
                ++g_Status.CloseBuildErrors;
            }
            g_Status.LastCloseStatus = status;
        }
        DreamAVUnlock();
    } else if (built) {
        DreamAVLock();
        if (Operation == DREAMAV_FILE_OP_OPEN) {
            ++g_Status.OpenSent;
        } else {
            ++g_Status.CloseSent;
        }
        DreamAVUnlock();
    }
    ExReleaseRundownProtection(&connection->Rundown);
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI DreamAVPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext)
{
    DREAMAV_FILTER_STATUS snapshot;
    UNICODE_STRING testName;
    PFLT_FILE_NAME_INFORMATION info;
    PDREAMAV_CONNECTION connection;
    PDREAMAV_FILE_MESSAGE request;
    DREAMAV_SCAN_REPLY replyPacket = { 0 };
    LARGE_INTEGER timeout;
    ULONG replyLength = sizeof(replyPacket);
    ULONG requestId;
    ULONG options = Data->Iopb->Parameters.Create.Options;
    PIO_SECURITY_CONTEXT security = Data->Iopb->Parameters.Create.SecurityContext;
    ACCESS_MASK access = security != NULL ? security->DesiredAccess : 0;
    const ACCESS_MASK mutationAccess = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
        FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE |
        GENERIC_ALL | MAXIMUM_ALLOWED;
    BOOLEAN deleteOnClose = FlagOn(options, FILE_DELETE_ON_CLOSE) != 0;
    ULONG generation;
    NTSTATUS status;
    BOOLEAN block = FALSE;
    BOOLEAN fallback = TRUE;
    enum { GateReply, GateName, GateBusy } stage;

    *CompletionContext = NULL;
    if (DreamAVAccessBlockCreate(Data, FltObjects)) {
        return FLT_PREOP_COMPLETE;
    }
    if (((options >> 24) != FILE_OPEN || deleteOnClose || FlagOn(access, mutationAccess)) &&
        DreamAVCaptureProtection(Data, FltObjects, &generation) &&
        DreamAVBlockProtectedMutation(Data, FltObjects, generation, deleteOnClose, NULL)) {
        return FLT_PREOP_COMPLETE;
    }
    /* 以 FILE_SUPERSEDE/OVERWRITE/OVERWRITE_IF 打开会先截断原文件，必须在这里
     * 先备份；否则等到 IRP_MJ_WRITE 时原内容已经丢失。 */
    if (((options >> 24) == FILE_SUPERSEDE || (options >> 24) == FILE_OVERWRITE ||
         (options >> 24) == FILE_OVERWRITE_IF) &&
        DreamAVSendBackupRequest(Data, FltObjects, DREAMAV_FILE_OP_WRITE)) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || Data->RequestorMode != UserMode ||
        (options >> 24) != FILE_OPEN || (options & FILE_DIRECTORY_FILE) != 0 ||
        (access & FILE_EXECUTE) == 0) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }
    connection = DreamAVReferenceBroker(Data, TRUE, &snapshot);
    if (connection == NULL) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    if (snapshot.TestMode != 0) {
        BOOLEAN pathMatches;
        status = FltGetFileNameInformation(Data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info);
        if (!NT_SUCCESS(status)) {
            ExReleaseRundownProtection(&connection->Rundown);
            DreamAVLock();
            ++g_Status.NameErrors;
            g_Status.LastStatus = status;
            DreamAVUnlock();
            return FLT_PREOP_SUCCESS_WITH_CALLBACK;
        }
        DreamAVLock();
        if (g_Status.TestMode == 0 || g_Status.Generation != snapshot.Generation) {
            DreamAVUnlock();
            FltReleaseFileNameInformation(info);
            ExReleaseRundownProtection(&connection->Rundown);
            return FLT_PREOP_SUCCESS_WITH_CALLBACK;
        }
        RtlInitUnicodeString(&testName, g_TestPath);
        pathMatches = RtlEqualUnicodeString(&info->Name, &testName, TRUE);
        DreamAVUnlock();
        FltReleaseFileNameInformation(info);
        if (!pathMatches) {
            ExReleaseRundownProtection(&connection->Rundown);
            return FLT_PREOP_SUCCESS_WITH_CALLBACK;
        }
    }

    requestId = (ULONG)InterlockedIncrement(&g_RequestId);
    if (InterlockedIncrement(&g_Pending) > DREAMAV_MAX_PENDING) {
        stage = GateBusy;
        status = STATUS_DEVICE_BUSY;
    } else {
        request = DreamAVBuildMessage(Data, DREAMAV_MESSAGE_SCAN_REQUEST,
                                      DREAMAV_FILE_OP_OPEN, requestId, &status);
        stage = GateName;
        if (request != NULL) {
            stage = GateReply;
            // 绝对截止时间给投递和等待应答共用；关闭端口使用同一个 Port 字段。
            KeQuerySystemTime(&timeout);
            timeout.QuadPart += (LONGLONG)snapshot.TimeoutMs * 10000;
            status = FltSendMessage(g_Filter, &connection->Port, request, sizeof(*request),
                                    &replyPacket, &replyLength, &timeout);
            ExFreePoolWithTag(request, DREAMAV_FILTER_TAG);
        }
    }
    InterlockedDecrement(&g_Pending);

    DreamAVLock();
    if (g_Broker == connection && !g_Unloading && g_Status.GateEnabled != 0 &&
        g_Status.Generation == snapshot.Generation && status != STATUS_PORT_DISCONNECTED) {
        if (stage == GateBusy) {
            ++g_Status.Busy;
        } else if (stage == GateName) {
            ++g_Status.NameErrors;
        } else if (status == STATUS_TIMEOUT) {
            ++g_Status.Timeouts;
        } else if (status != STATUS_SUCCESS) {
            ++g_Status.SendErrors;
        } else if (replyLength != sizeof(replyPacket) ||
                   replyPacket.Size != sizeof(replyPacket) ||
                   replyPacket.Version != DREAMAV_FILTER_PROTOCOL_VERSION ||
                   replyPacket.RequestId != requestId ||
                   replyPacket.Decision > DREAMAV_DECISION_ERROR) {
            /* Filter Manager strips the FILTER_REPLY_HEADER from the user
             * reply before copying it into the minifilter's ReplyBuffer, so
             * the kernel buffer starts with the custom reply payload. */
            g_Status.LastReplyLength = replyLength;
            g_Status.LastReplySize = replyPacket.Size;
            g_Status.LastReplyVersion = replyPacket.Version;
            g_Status.LastReplyRequestId = replyPacket.RequestId;
            g_Status.LastReplyDecision = replyPacket.Decision;
            g_Status.LastReplyMessageStatus = (ULONG)status;
            g_Status.LastReplyStatus = (LONG)status;
            status = STATUS_DATA_ERROR;
            ++g_Status.InvalidReplies;
        } else if (replyPacket.Decision == DREAMAV_DECISION_ERROR) {
            status = STATUS_UNSUCCESSFUL;
            ++g_Status.BrokerErrors;
        } else {
            fallback = FALSE;
            block = replyPacket.Decision == DREAMAV_DECISION_BLOCK;
        }
        if (fallback) {
            g_Status.LastStatus = status;
            g_Status.LastRequestId = requestId;
            block = snapshot.FailClosed != 0;
            if (block) {
                ++g_Status.FallbackBlocked;
            } else {
                ++g_Status.FallbackAllowed;
            }
        }
        if (block) {
            ++g_Status.Blocked;
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
        } else {
            ++g_Status.Allowed;
        }
    } else if (status == STATUS_PORT_DISCONNECTED && g_Broker == connection &&
               g_Status.GateEnabled != 0) {
        ++g_Status.SendErrors;
        g_Status.LastStatus = status;
        g_Status.LastRequestId = requestId;
        DreamAVResetPolicy();
    }
    DreamAVUnlock();
    ExReleaseRundownProtection(&connection->Rundown);
    return block ? FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

static FLT_POSTOP_CALLBACK_STATUS FLTAPI DreamAVPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    if (!(Flags & FLTFL_POST_OPERATION_DRAINING) && NT_SUCCESS(Data->IoStatus.Status) &&
        Data->IoStatus.Status != STATUS_REPARSE) {
        DreamAVSendFileEvent(Data, DREAMAV_FILE_OP_OPEN);
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static NTSTATUS FLTAPI DreamAVConnect(
    _In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext, _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    PDREAMAV_CONNECTION connection;
    NTSTATUS status = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionCookie = NULL;

    connection = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*connection), DREAMAV_FILTER_TAG);
    if (connection == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(connection, sizeof(*connection));
    connection->Port = ClientPort;
    ExInitializeRundownProtection(&connection->Rundown);
    connection->StatusOnly = ServerPortCookie == &g_StatusPort;
    connection->ProtectOnly = ServerPortCookie == &g_ProtectPort;
    connection->BackupOnly = ServerPortCookie == &g_BackupPort;
    connection->Process = PsGetCurrentProcess();
    connection->ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    ObReferenceObject(connection->Process);
    DreamAVLock();
    if (g_Unloading) {
        status = STATUS_DEVICE_BUSY;
    } else if (connection->BackupOnly) {
        if (g_BackupClient != NULL) {
            status = STATUS_DEVICE_BUSY;
        } else {
            g_BackupClient = connection;
        }
    } else if (connection->ProtectOnly) {
        if (g_ProtectClient != NULL) {
            status = STATUS_DEVICE_BUSY;
        } else {
            g_ProtectClient = connection;
        }
    } else if (!connection->StatusOnly) {
        if (g_Broker != NULL) {
            status = STATUS_DEVICE_BUSY;
        } else {
            DreamAVResetPolicy();
            g_Broker = connection;
            g_Status.Connected = 1;
            g_Status.BrokerPid = connection->ProcessId;
        }
    }
    DreamAVUnlock();
    if (NT_SUCCESS(status)) {
        *ConnectionCookie = connection;
    } else {
        ObDereferenceObject(connection->Process);
        ExFreePoolWithTag(connection, DREAMAV_FILTER_TAG);
    }
    return status;
}

static VOID FLTAPI DreamAVDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    PDREAMAV_CONNECTION connection = ConnectionCookie;

    if (connection == NULL) {
        return;
    }
    if (connection->BackupOnly) {
        DreamAVLock();
        if (g_BackupClient == connection) {
            g_BackupClient = NULL;
        }
        DreamAVUnlock();
    } else if (connection->ProtectOnly) {
        DreamAVLock();
        if (g_ProtectClient == connection) {
            g_ProtectClient = NULL;
            DreamAVFreeAccessSetLocked(&g_AccessActive);
            DreamAVFreeAccessSetLocked(&g_AccessStaging);
            WriteULongRelease(&g_AccessEnabled, 0);
            ++g_AccessGeneration;
        }
        DreamAVUnlock();
    } else if (!connection->StatusOnly) {
        DreamAVLock();
        if (g_Broker == connection) {
            g_Broker = NULL;
            g_Status.Connected = 0;
            ++g_Status.Disconnects;
            DreamAVResetPolicy();
        }
        DreamAVUnlock();
    }
    FltCloseClientPort(g_Filter, &connection->Port);
    ExWaitForRundownProtectionRelease(&connection->Rundown);
    ObDereferenceObject(connection->Process);
    ExFreePoolWithTag(connection, DREAMAV_FILTER_TAG);
}

static NTSTATUS FLTAPI DreamAVInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType, _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    PFLT_CONTEXT context;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(Flags);
    if (VolumeDeviceType == FILE_DEVICE_DISK_FILE_SYSTEM && VolumeFilesystemType == FLT_FSTYPE_NTFS) {
        status = FltAllocateContext(FltObjects->Filter, FLT_INSTANCE_CONTEXT,
                                    sizeof(DREAMAV_INSTANCE), NonPagedPoolNx, &context);
        if (NT_SUCCESS(status)) {
            ((PDREAMAV_INSTANCE)context)->Detaching = FALSE;
            (VOID)FltSetInstanceContext(FltObjects->Instance, FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                        context, NULL);
            FltReleaseContext(context);
        }
    }
    return STATUS_SUCCESS;
}

static VOID FLTAPI DreamAVInstanceTeardownStart(
    _In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_TEARDOWN_FLAGS Reason)
{
    PFLT_CONTEXT context = NULL;
    NTSTATUS status;
    BOOLEAN removedActive;
    BOOLEAN removedStaging;
    UNREFERENCED_PARAMETER(Reason);
    status = FltGetInstanceContext(FltObjects->Instance, &context);
    DreamAVLock();
    if (NT_SUCCESS(status)) {
        ((PDREAMAV_INSTANCE)context)->Detaching = TRUE;
    }
    if (g_ProtectedInstance == FltObjects->Instance) {
        DreamAVClearProtectedRoot();
    }
    removedActive = DreamAVRemoveInstanceRulesLocked(&g_AccessActive, FltObjects->Instance);
    removedStaging = DreamAVRemoveInstanceRulesLocked(&g_AccessStaging, FltObjects->Instance);
    if (g_AccessActive.Count == 0) {
        WriteULongRelease(&g_AccessEnabled, 0);
    }
    if (removedActive || removedStaging) {
        ++g_AccessGeneration;
    }
    DreamAVUnlock();
    if (NT_SUCCESS(status)) {
        FltReleaseContext(context);
    }
}

static BOOLEAN DreamAVOwnsBroker(_In_ PDREAMAV_CONNECTION Connection)
{
    return !g_Unloading && g_Broker != NULL &&
        PsGetCurrentProcess() == g_Broker->Process &&
        (Connection->StatusOnly || g_Broker == Connection);
}

static BOOLEAN DreamAVOwnsProtectionLocked(_In_ PDREAMAV_CONNECTION Connection)
{
    return !g_Unloading && g_ProtectClient == Connection;
}

static NTSTATUS DreamAVSetProtectedRoot(
    _In_ PDREAMAV_CONNECTION Connection, _In_ const DREAMAV_CONTROL *Control)
{
    static const UNICODE_STRING devicePrefix = RTL_CONSTANT_STRING(L"\\Device\\HarddiskVolume");
    const ULONG prefixChars = devicePrefix.Length / sizeof(WCHAR);
    UNICODE_STRING volumeName;
    PFLT_VOLUME volume;
    PFLT_INSTANCE instance;
    PFLT_CONTEXT context;
    ULONG index;
    NTSTATUS status;

    if (Connection->StatusOnly || Connection->ProtectOnly) {
        return STATUS_ACCESS_DENIED;
    }
    if (Control->PathChars == 0) {
        DreamAVLock();
        status = DreamAVOwnsBroker(Connection) ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
        if (NT_SUCCESS(status)) {
            DreamAVClearProtectedRoot();
        }
        DreamAVUnlock();
        return status;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || Control->PathChars <= prefixChars + 2 ||
        Control->Path[Control->PathChars - 1] == L'\\') {
        return STATUS_INVALID_PARAMETER;
    }
    volumeName.Buffer = (PWCHAR)Control->Path;
    volumeName.Length = devicePrefix.Length;
    volumeName.MaximumLength = devicePrefix.Length;
    if (!RtlEqualUnicodeString(&volumeName, &devicePrefix, TRUE)) {
        return STATUS_INVALID_PARAMETER;
    }
    for (index = prefixChars; index < Control->PathChars &&
         Control->Path[index] >= L'0' && Control->Path[index] <= L'9'; ++index) {
    }
    if (index == prefixChars || index >= Control->PathChars - 1 || Control->Path[index] != L'\\') {
        return STATUS_INVALID_PARAMETER;
    }
    volumeName.Length = (USHORT)(index * sizeof(WCHAR));
    volumeName.MaximumLength = volumeName.Length;
    status = FltGetVolumeFromName(g_Filter, &volumeName, &volume);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FltGetVolumeInstanceFromName(g_Filter, volume, NULL, &instance);
    FltObjectDereference(volume);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FltGetInstanceContext(instance, &context);
    if (NT_SUCCESS(status)) {
        DreamAVLock();
        if (!DreamAVOwnsBroker(Connection)) {
            status = STATUS_ACCESS_DENIED;
        } else if (((PDREAMAV_INSTANCE)context)->Detaching) {
            status = STATUS_FLT_DELETING_OBJECT;
        } else {
            g_ProtectedRootBytes = (USHORT)(Control->PathChars * sizeof(WCHAR));
            RtlCopyMemory(g_ProtectedRoot, Control->Path, g_ProtectedRootBytes);
            g_ProtectedInstance = instance;
            ++g_ProtectedGeneration;
            WriteULongRelease(&g_Status.ProtectedRootEnabled, 1);
        }
        DreamAVUnlock();
        FltReleaseContext(context);
    }
    FltObjectDereference(instance);
    return status;
}

static BOOLEAN DreamAVSamePath(_In_reads_(CharsA) PCWSTR PathA, _In_ USHORT CharsA,
                               _In_reads_(CharsB) PCWSTR PathB, _In_ USHORT CharsB)
{
    UNICODE_STRING a;
    UNICODE_STRING b;
    if (CharsA != CharsB) {
        return FALSE;
    }
    a.Buffer = (PWCHAR)PathA;
    a.Length = (USHORT)(CharsA * sizeof(WCHAR));
    a.MaximumLength = a.Length;
    b.Buffer = (PWCHAR)PathB;
    b.Length = a.Length;
    b.MaximumLength = a.Length;
    return RtlEqualUnicodeString(&a, &b, TRUE);
}

static NTSTATUS DreamAVAccessBegin(_In_ PDREAMAV_CONNECTION Connection,
                                   _In_ const DREAMAV_CONTROL *Control)
{
    BOOLEAN owner = FALSE;

    if (!Connection->ProtectOnly) {
        return STATUS_ACCESS_DENIED;
    }
    if (Control->GateEnabled || Control->FailClosed || Control->TimeoutMs ||
        Control->TestMode || Control->PathChars) {
        return STATUS_INVALID_PARAMETER;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    DreamAVLock();
    if (DreamAVOwnsProtectionLocked(Connection)) {
        DreamAVFreeAccessSetLocked(&g_AccessStaging);
        owner = TRUE;
    }
    DreamAVUnlock();
    return owner ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

static NTSTATUS DreamAVAccessAddRule(_In_ PDREAMAV_CONNECTION Connection,
                                     _In_ const DREAMAV_CONTROL *Control)
{
    PDREAMAV_ACCESS_RULE rule = NULL;
    PFLT_INSTANCE instance = NULL;
    PFLT_CONTEXT context = NULL;
    NTSTATUS status;
    BOOLEAN duplicate = FALSE;
    ULONG index;

    if (!Connection->ProtectOnly) {
        return STATUS_ACCESS_DENIED;
    }
    if (Control->GateEnabled > DREAMAV_ACCESS_FLAG_DIRECTORY || Control->FailClosed ||
        Control->TimeoutMs || Control->TestMode) {
        return STATUS_INVALID_PARAMETER;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL ||
        !DreamAVValidateAccessPath(Control->Path, Control->PathChars,
                                   DREAMAV_ACCESS_RULE_PATH_CHARS)) {
        return STATUS_INVALID_PARAMETER;
    }
    status = DreamAVResolveAccessInstance(Control->Path, Control->PathChars, &instance, &context);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    rule = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*rule), DREAMAV_FILTER_TAG);
    if (rule == NULL) {
        FltReleaseContext(context);
        FltObjectDereference(instance);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(rule, sizeof(*rule));
    rule->Instance = instance;
    rule->Flags = Control->GateEnabled;
    rule->PathChars = (USHORT)Control->PathChars;
    RtlCopyMemory(rule->Path, Control->Path, Control->PathChars * sizeof(WCHAR));

    DreamAVLock();
    if (!DreamAVOwnsProtectionLocked(Connection)) {
        status = STATUS_ACCESS_DENIED;
    } else if (((PDREAMAV_INSTANCE)context)->Detaching) {
        /* Serialize the final check and insertion with DreamAVInstanceTeardownStart. */
        status = STATUS_FLT_INSTANCE_NOT_FOUND;
    } else {
        for (index = 0; index < g_AccessStaging.Count; ++index) {
            if (DreamAVSamePath(g_AccessStaging.Rules[index]->Path,
                                g_AccessStaging.Rules[index]->PathChars,
                                rule->Path, rule->PathChars)) {
                duplicate = TRUE;
                break;
            }
        }
        if (duplicate) {
            status = STATUS_OBJECT_NAME_COLLISION;
        } else {
            status = DreamAVAccessSetReserveLocked(&g_AccessStaging, g_AccessStaging.Count + 1);
            if (NT_SUCCESS(status)) {
                g_AccessStaging.Rules[g_AccessStaging.Count++] = rule;
                rule = NULL;
            }
        }
    }
    DreamAVUnlock();
    if (rule != NULL) {
        /* Not published: only a subsequent AddProcess can allocate Processes. */
        ExFreePoolWithTag(rule, DREAMAV_FILTER_TAG);
    }
    FltReleaseContext(context);
    FltObjectDereference(instance);
    return status;
}

static NTSTATUS DreamAVAccessAddProcess(_In_ PDREAMAV_CONNECTION Connection,
                                        _In_ const DREAMAV_CONTROL *Control)
{
    PDREAMAV_ACCESS_RULE rule;
    PDREAMAV_ACCESS_PROCESS process = NULL;
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN found = FALSE;
    ULONG index;

    if (!Connection->ProtectOnly) {
        return STATUS_ACCESS_DENIED;
    }
    if (Control->TimeoutMs || Control->TestMode ||
        Control->FailClosed == 0 ||
        (Control->FailClosed & ~DREAMAV_ACCESS_PERM_ALL) != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!DreamAVValidateAccessPath(Control->Path, Control->PathChars,
                                   DREAMAV_ACCESS_PROC_PATH_CHARS)) {
        return STATUS_INVALID_PARAMETER;
    }
    DreamAVLock();
    if (!DreamAVOwnsProtectionLocked(Connection)) {
        status = STATUS_ACCESS_DENIED;
    } else if (Control->GateEnabled >= g_AccessStaging.Count) {
        status = STATUS_INVALID_PARAMETER;
    } else {
        rule = g_AccessStaging.Rules[Control->GateEnabled];
        for (index = 0; index < rule->ProcessCount; ++index) {
            process = &rule->Processes[index];
            if (DreamAVSamePath(process->Path, process->PathChars,
                                Control->Path, (USHORT)Control->PathChars)) {
                process->Permissions = Control->FailClosed;
                found = TRUE;
                break;
            }
        }
        if (!found) {
            status = DreamAVAccessRuleReserveProcessesLocked(rule, rule->ProcessCount + 1);
            if (NT_SUCCESS(status)) {
                process = &rule->Processes[rule->ProcessCount++];
                RtlZeroMemory(process, sizeof(*process));
                process->Permissions = Control->FailClosed;
                process->PathChars = (USHORT)Control->PathChars;
                RtlCopyMemory(process->Path, Control->Path,
                              Control->PathChars * sizeof(WCHAR));
            }
        }
    }
    DreamAVUnlock();
    return status;
}

static NTSTATUS DreamAVAccessCommit(_In_ PDREAMAV_CONNECTION Connection,
                                    _In_ const DREAMAV_CONTROL *Control)
{
    BOOLEAN owner = FALSE;

    if (!Connection->ProtectOnly) {
        return STATUS_ACCESS_DENIED;
    }
    if (Control->GateEnabled || Control->FailClosed || Control->TimeoutMs ||
        Control->TestMode || Control->PathChars) {
        return STATUS_INVALID_PARAMETER;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    DreamAVLock();
    if (DreamAVOwnsProtectionLocked(Connection)) {
        DreamAVFreeAccessSetLocked(&g_AccessActive);
        g_AccessActive = g_AccessStaging;
        RtlZeroMemory(&g_AccessStaging, sizeof(g_AccessStaging));
        WriteULongRelease(&g_AccessEnabled, g_AccessActive.Count > 0 ? 1 : 0);
        ++g_AccessGeneration;
        owner = TRUE;
    }
    DreamAVUnlock();
    return owner ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

static NTSTATUS DreamAVAccessClear(_In_ PDREAMAV_CONNECTION Connection,
                                   _In_ const DREAMAV_CONTROL *Control)
{
    BOOLEAN owner = FALSE;

    if (!Connection->ProtectOnly) {
        return STATUS_ACCESS_DENIED;
    }
    if (Control->GateEnabled || Control->FailClosed || Control->TimeoutMs ||
        Control->TestMode || Control->PathChars) {
        return STATUS_INVALID_PARAMETER;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    DreamAVLock();
    if (DreamAVOwnsProtectionLocked(Connection)) {
        DreamAVFreeAccessSetLocked(&g_AccessActive);
        DreamAVFreeAccessSetLocked(&g_AccessStaging);
        WriteULongRelease(&g_AccessEnabled, 0);
        ++g_AccessGeneration;
        owner = TRUE;
    }
    DreamAVUnlock();
    return owner ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

/* FltMgr probes but does not lock either message buffer. A page can be
 * unmapped, guarded or fail to page in between the probe and the copy. */
static LONG DreamAVMessageExceptionFilter(_In_ NTSTATUS Code)
{
    return (Code == STATUS_ACCESS_VIOLATION || Code == STATUS_IN_PAGE_ERROR ||
            Code == STATUS_GUARD_PAGE_VIOLATION || Code == STATUS_DATATYPE_MISALIGNMENT)
        ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

static NTSTATUS DreamAVAccessGetStatus(_In_ PDREAMAV_CONNECTION Connection,
                                       _Out_writes_bytes_to_opt_(OutputBufferLength, sizeof(DREAMAV_ACCESS_STATUS)) PVOID OutputBuffer,
                                       _In_ ULONG OutputBufferLength,
                                       _Out_ PULONG ReturnOutputBufferLength)
{
    DREAMAV_ACCESS_STATUS snapshot;
    ULONG index;
    ULONG processCount = 0;

    if (!Connection->ProtectOnly) {
        return STATUS_ACCESS_DENIED;
    }
    if (OutputBuffer == NULL || OutputBufferLength < sizeof(snapshot)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    DreamAVLock();
    snapshot = g_AccessStats;
    snapshot.Size = sizeof(snapshot);
    snapshot.Version = DREAMAV_FILTER_PROTOCOL_VERSION;
    snapshot.ControllerConnected = g_ProtectClient != NULL ? 1 : 0;
    snapshot.ControllerPid = g_ProtectClient != NULL ? g_ProtectClient->ProcessId : 0;
    snapshot.Enabled = ReadULongAcquire(&g_AccessEnabled) != 0 ? 1 : 0;
    snapshot.Generation = g_AccessGeneration;
    snapshot.RuleCount = g_AccessActive.Count;
    for (index = 0; index < g_AccessActive.Count; ++index) {
        if (g_AccessActive.Rules[index] != NULL) {
            processCount += g_AccessActive.Rules[index]->ProcessCount;
        }
    }
    snapshot.ProcessCount = processCount;
    DreamAVUnlock();
    __try {
        RtlCopyMemory(OutputBuffer, &snapshot, sizeof(snapshot));
    } __except (DreamAVMessageExceptionFilter(GetExceptionCode())) {
        return GetExceptionCode();
    }
    *ReturnOutputBufferLength = sizeof(snapshot);
    return STATUS_SUCCESS;
}

static NTSTATUS DreamAVDispatchControl(
    _In_ PDREAMAV_CONNECTION connection, _In_ const DREAMAV_CONTROL *control,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength, _Out_ PULONG ReturnOutputBufferLength)
{
    DREAMAV_FILTER_STATUS snapshot;
    ULONG index;
    NTSTATUS status = STATUS_SUCCESS;

    *ReturnOutputBufferLength = 0;
    if (control->Command == DREAMAV_CONTROL_GET_STATUS) {
        if (OutputBuffer == NULL || OutputBufferLength < sizeof(snapshot)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        DreamAVLock();
        snapshot = g_Status;
        DreamAVUnlock();
        __try {
            RtlCopyMemory(OutputBuffer, &snapshot, sizeof(snapshot));
        } __except (DreamAVMessageExceptionFilter(GetExceptionCode())) {
            return GetExceptionCode();
        }
        *ReturnOutputBufferLength = sizeof(snapshot);
        return STATUS_SUCCESS;
    }
    if (control->PathChars >= DREAMAV_MAX_FILE_CHARS || control->Path[control->PathChars] != L'\0') {
        return STATUS_INVALID_PARAMETER;
    }
    for (index = 0; index < control->PathChars; ++index) {
        if (control->Path[index] == L'\0') {
            return STATUS_INVALID_PARAMETER;
        }
    }
    switch (control->Command) {
    case DREAMAV_CONTROL_SET_PROTECTED_ROOT:
        if (connection->ProtectOnly) {
            return STATUS_ACCESS_DENIED;
        }
        if (control->GateEnabled || control->FailClosed || control->TestMode || control->TimeoutMs) {
            return STATUS_INVALID_PARAMETER;
        }
        return DreamAVSetProtectedRoot(connection, control);
    case DREAMAV_CONTROL_RESET_POLICY:
        if (connection->ProtectOnly) {
            return STATUS_ACCESS_DENIED;
        }
        if (control->PathChars || control->GateEnabled || control->FailClosed ||
            control->TestMode || control->TimeoutMs) {
            return STATUS_INVALID_PARAMETER;
        }
        DreamAVLock();
        if (DreamAVOwnsBroker(connection)) {
            DreamAVResetPolicy();
        } else {
            status = STATUS_ACCESS_DENIED;
        }
        DreamAVUnlock();
        return status;
    case DREAMAV_CONTROL_SET_POLICY:
        if (connection->ProtectOnly) {
            return STATUS_ACCESS_DENIED;
        }
        if (control->GateEnabled > 1 || control->FailClosed > control->GateEnabled ||
            control->TestMode > control->GateEnabled ||
            (connection->StatusOnly && control->GateEnabled != 0) ||
            (control->TestMode != 0 && (control->FailClosed != 0 || control->PathChars == 0)) ||
            (control->TestMode == 0 && control->PathChars != 0) ||
            control->TimeoutMs < DREAMAV_GATE_TIMEOUT_MIN_MS ||
            control->TimeoutMs > DREAMAV_GATE_TIMEOUT_MAX_MS) {
            return STATUS_INVALID_PARAMETER;
        }
        DreamAVLock();
        if (DreamAVOwnsBroker(connection)) {
            g_Status.GateEnabled = control->GateEnabled;
            g_Status.FailClosed = control->FailClosed;
            g_Status.TestMode = control->TestMode;
            g_Status.TimeoutMs = control->TimeoutMs;
            RtlCopyMemory(g_TestPath, control->Path, (control->PathChars + 1) * sizeof(WCHAR));
            ++g_Status.Generation;
        } else {
            status = STATUS_ACCESS_DENIED;
        }
        DreamAVUnlock();
        return status;
    case DREAMAV_CONTROL_ACCESS_BEGIN:
        return DreamAVAccessBegin(connection, control);
    case DREAMAV_CONTROL_ACCESS_ADD_RULE:
        return DreamAVAccessAddRule(connection, control);
    case DREAMAV_CONTROL_ACCESS_ADD_PROCESS:
        return DreamAVAccessAddProcess(connection, control);
    case DREAMAV_CONTROL_ACCESS_COMMIT:
        return DreamAVAccessCommit(connection, control);
    case DREAMAV_CONTROL_ACCESS_STATUS:
        return DreamAVAccessGetStatus(connection, OutputBuffer, OutputBufferLength,
                                      ReturnOutputBufferLength);
    case DREAMAV_CONTROL_ACCESS_CLEAR:
        return DreamAVAccessClear(connection, control);
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

static NTSTATUS FLTAPI DreamAVMessage(
    _In_opt_ PVOID PortCookie, _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength, _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength, _Out_ PULONG ReturnOutputBufferLength)
{
    PDREAMAV_CONNECTION connection = PortCookie;
    PDREAMAV_CONTROL control = NULL;
    NTSTATUS status;

    *ReturnOutputBufferLength = 0;
    if (connection != NULL && connection->BackupOnly) {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    if (connection == NULL || InputBuffer == NULL || InputBufferLength != sizeof(*control)) {
        return STATUS_INVALID_PARAMETER;
    }
    control = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*control), DREAMAV_FILTER_TAG);
    if (control == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // Filter Manager 探测用户地址，但没有复制缓冲区，也不保证对齐。
    __try {
        RtlCopyMemory(control, InputBuffer, sizeof(*control));
    } __except (DreamAVMessageExceptionFilter(GetExceptionCode())) {
        status = GetExceptionCode();
        ExFreePoolWithTag(control, DREAMAV_FILTER_TAG);
        return status;
    }
    if (control->Size != sizeof(*control) || control->Version != DREAMAV_FILTER_PROTOCOL_VERSION) {
        ExFreePoolWithTag(control, DREAMAV_FILTER_TAG);
        return STATUS_REVISION_MISMATCH;
    }
    status = DreamAVDispatchControl(connection, control, OutputBuffer, OutputBufferLength,
                                    ReturnOutputBufferLength);
    ExFreePoolWithTag(control, DREAMAV_FILTER_TAG);
    return status;
}

static NTSTATUS FLTAPI DreamAVFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    DreamAVLock();
    g_Unloading = TRUE;
    DreamAVResetPolicy();
    DreamAVFreeAccessSetLocked(&g_AccessActive);
    DreamAVFreeAccessSetLocked(&g_AccessStaging);
    WriteULongRelease(&g_AccessEnabled, 0);
    ++g_AccessGeneration;
    DreamAVUnlock();
    if (g_BackupPort != NULL) {
        FltCloseCommunicationPort(g_BackupPort);
        g_BackupPort = NULL;
    }
    if (g_ProtectPort != NULL) {
        FltCloseCommunicationPort(g_ProtectPort);
        g_ProtectPort = NULL;
    }
    if (g_StatusPort != NULL) {
        FltCloseCommunicationPort(g_StatusPort);
        g_StatusPort = NULL;
    }
    if (g_ServerPort != NULL) {
        FltCloseCommunicationPort(g_ServerPort);
        g_ServerPort = NULL;
    }
    FltUnregisterFilter(g_Filter);
    g_Filter = NULL;
    return STATUS_SUCCESS;
}

static const FLT_CONTEXT_REGISTRATION g_Contexts[] = {
    { FLT_INSTANCE_CONTEXT, 0, NULL, sizeof(DREAMAV_INSTANCE), DREAMAV_FILTER_TAG,
      NULL, NULL, NULL },
    { FLT_STREAMHANDLE_CONTEXT, 0, NULL, sizeof(DREAMAV_HANDLE_CONTEXT), DREAMAV_FILTER_TAG,
      NULL, NULL, NULL },
    { FLT_CONTEXT_END }
};

static const FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    { IRP_MJ_CREATE, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO,
      DreamAVPreCreate, DreamAVPostCreate },
    { IRP_MJ_WRITE, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, DreamAVPreWrite, NULL },
    { IRP_MJ_SET_INFORMATION, 0, DreamAVPreSetInformation, NULL },
    { IRP_MJ_SET_SECURITY, 0, DreamAVPreSetSecurity, NULL },
    { IRP_MJ_SET_EA, 0, DreamAVPreSetEa, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION g_Registration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    g_Contexts,
    g_Callbacks,
    DreamAVFilterUnload,
    DreamAVInstanceSetup,
    NULL,
    DreamAVInstanceTeardownStart,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

static NTSTATUS DreamAVCreatePort(_In_ PCWSTR Name, _Out_ PFLT_PORT *Port,
                                   _In_ PSECURITY_DESCRIPTOR Security,
                                   _In_opt_ PVOID Cookie, _In_ LONG MaxConnections)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING portName;
    PFLT_PORT created = NULL;
    NTSTATUS status;
    RtlInitUnicodeString(&portName, Name);
    InitializeObjectAttributes(&attributes, &portName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, Security);
    status = FltCreateCommunicationPort(g_Filter, &created, &attributes, Cookie,
                                        DreamAVConnect, DreamAVDisconnect, DreamAVMessage,
                                        MaxConnections);
    /* Startup rollback closes only ports whose creation succeeded. */
    *Port = NT_SUCCESS(status) ? created : NULL;
    return status;
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR security = NULL;
    UNREFERENCED_PARAMETER(RegistryPath);

    ExInitializePushLock(&g_StateLock);
    KeInitializeSpinLock(&g_BackupLock);
    g_Status.Size = sizeof(g_Status);
    g_Status.Version = DREAMAV_FILTER_PROTOCOL_VERSION;
    g_Status.TimeoutMs = DREAMAV_GATE_TIMEOUT_MS;
    g_AccessStats.Size = sizeof(g_AccessStats);
    g_AccessStats.Version = DREAMAV_FILTER_PROTOCOL_VERSION;
    status = FltRegisterFilter(DriverObject, &g_Registration, &g_Filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FltBuildDefaultSecurityDescriptor(&security, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        status = DreamAVCreatePort(DREAMAV_FILTER_PORT, &g_ServerPort, security, NULL, 1);
        if (NT_SUCCESS(status)) {
            status = DreamAVCreatePort(DREAMAV_FILTER_STATUS_PORT, &g_StatusPort, security,
                                       &g_StatusPort, 16);
        }
        if (NT_SUCCESS(status)) {
            status = DreamAVCreatePort(DREAMAV_FILTER_PROTECT_PORT, &g_ProtectPort, security,
                                       &g_ProtectPort, 1);
        }
        if (NT_SUCCESS(status)) {
            status = DreamAVCreatePort(DREAMAV_FILTER_BACKUP_PORT, &g_BackupPort, security,
                                       &g_BackupPort, 1);
        }
        FltFreeSecurityDescriptor(security);
    }
    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(g_Filter);
    }
    if (!NT_SUCCESS(status)) {
        /* A client may already have connected to one of the earlier ports. */
        (VOID)DreamAVFilterUnload(0);
    }
    return status;
}
