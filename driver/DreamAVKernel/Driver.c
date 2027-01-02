/* DreamAV R0 control device, registry policy list and IOCTL entry points. */
#include "Driver.h"
/* ExAllocatePoolWithTag 仍在用：ExAllocatePool2 只在 Windows 10 2004+ 导出，
 * 会让驱动在更早的 Win10（1507~1909）上因缺导入而无法加载。 */
#pragma warning(disable: 4996)

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD DreamAVUnload;
_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CREATE_NAMED_PIPE)
_Dispatch_type_(IRP_MJ_CLOSE)
_Dispatch_type_(IRP_MJ_READ)
_Dispatch_type_(IRP_MJ_WRITE)
_Dispatch_type_(IRP_MJ_QUERY_INFORMATION)
_Dispatch_type_(IRP_MJ_SET_INFORMATION)
_Dispatch_type_(IRP_MJ_QUERY_EA)
_Dispatch_type_(IRP_MJ_SET_EA)
_Dispatch_type_(IRP_MJ_FLUSH_BUFFERS)
_Dispatch_type_(IRP_MJ_QUERY_VOLUME_INFORMATION)
_Dispatch_type_(IRP_MJ_SET_VOLUME_INFORMATION)
_Dispatch_type_(IRP_MJ_DIRECTORY_CONTROL)
_Dispatch_type_(IRP_MJ_FILE_SYSTEM_CONTROL)
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
_Dispatch_type_(IRP_MJ_INTERNAL_DEVICE_CONTROL)
_Dispatch_type_(IRP_MJ_SHUTDOWN)
_Dispatch_type_(IRP_MJ_LOCK_CONTROL)
_Dispatch_type_(IRP_MJ_CLEANUP)
_Dispatch_type_(IRP_MJ_CREATE_MAILSLOT)
_Dispatch_type_(IRP_MJ_QUERY_SECURITY)
_Dispatch_type_(IRP_MJ_SET_SECURITY)
_Dispatch_type_(IRP_MJ_POWER)
_Dispatch_type_(IRP_MJ_SYSTEM_CONTROL)
_Dispatch_type_(IRP_MJ_DEVICE_CHANGE)
_Dispatch_type_(IRP_MJ_QUERY_QUOTA)
_Dispatch_type_(IRP_MJ_SET_QUOTA)
_Dispatch_type_(IRP_MJ_PNP)
static DRIVER_DISPATCH DreamAVDispatch;
static NTSTATUS DreamAVDeviceControl(_Inout_ PIRP Irp);

/* Status-only telemetry for the interactive user: read access is enough for
 * GET_VERSION/GET_STATUS/GET_PROTECTION_STATUS/audit-status queries. Every
 * state-changing IOCTL, including the event queue "pop" operations, requires
 * FILE_WRITE_DATA, which this DACL grants to SYSTEM/Administrators only. */
DECLARE_CONST_UNICODE_STRING(DreamAVDeviceSddl,
    L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;IU)");

/* Keep the fixed wire layout in lockstep with dreamav/r0/client.py. */
C_ASSERT(sizeof(DREAMAV_VERSION) == 20);
C_ASSERT(sizeof(DREAMAV_STATUS) == 40);
C_ASSERT(sizeof(DREAMAV_PROTECTION_STATUS) == 24);
C_ASSERT(sizeof(DREAMAV_PROCESS_ID_INPUT) == 4);
C_ASSERT(sizeof(DREAMAV_IMAGE_AUDIT_STATUS) == 20);
C_ASSERT(sizeof(DREAMAV_IMAGE_EVENT) == 2064);
C_ASSERT(FIELD_OFFSET(DREAMAV_IMAGE_EVENT, ImagePath) == 16);
C_ASSERT(sizeof(DREAMAV_PROCESS_AUDIT_STATUS) == 32);
C_ASSERT(sizeof(DREAMAV_PROCESS_EVENT) == 4136);
C_ASSERT(FIELD_OFFSET(DREAMAV_PROCESS_EVENT, ProcessPath) == 40);
C_ASSERT(FIELD_OFFSET(DREAMAV_PROCESS_EVENT, CommandLine) == 2088);
C_ASSERT(sizeof(DREAMAV_THREAD_AUDIT_STATUS) == 20);
C_ASSERT(sizeof(DREAMAV_THREAD_EVENT) == 24);
C_ASSERT(sizeof(DREAMAV_THREAD_EVENT_V2) == 40);
C_ASSERT(sizeof(DREAMAV_HANDLE_AUDIT_STATUS) == 32);
C_ASSERT(sizeof(DREAMAV_HANDLE_EVENT) == 40);
C_ASSERT(sizeof(DREAMAV_THREAD_GUARD_INPUT) == 8);
C_ASSERT(sizeof(DREAMAV_THREAD_GUARD_STATUS) == 32);
C_ASSERT(sizeof(DREAMAV_BOOT_GUARD_INPUT) == 48);
C_ASSERT(sizeof(DREAMAV_BOOT_GUARD_STATUS) == 84);
C_ASSERT(sizeof(DREAMAV_BOOT_EVENT) == 56);
C_ASSERT(sizeof(DREAMAV_PATH_INPUT) == 2056);
C_ASSERT(sizeof(DREAMAV_KEY_INPUT) == 2572);
C_ASSERT(sizeof(DREAMAV_EVENT) == 4640);
C_ASSERT(sizeof(DREAMAV_MEMORY_STATUS) == 48);
C_ASSERT(sizeof(DREAMAV_MEMORY_SCAN_INPUT) == 16);
C_ASSERT(sizeof(DREAMAV_MEMORY_FINDING) == 40);
C_ASSERT(sizeof(DREAMAV_MEMORY_SCAN_OUTPUT) == 712);
C_ASSERT(sizeof(DREAMAV_MEMORY_TERMINATE_INPUT) == 16);
C_ASSERT(sizeof(DREAMAV_MEMORY_TERMINATE_OUTPUT) == 16);
C_ASSERT(sizeof(DREAMAV_MEMORY_GUARD_INPUT) == 8);
C_ASSERT(sizeof(DREAMAV_MEMORY_GUARD_STATUS) == 32);
C_ASSERT(sizeof(DREAMAV_THREAD_TERMINATE_INPUT) == 32);
C_ASSERT(sizeof(DREAMAV_THREAD_TERMINATE_OUTPUT) == 16);
C_ASSERT(sizeof(DREAMAV_SELF_PROTECTION_INPUT) == 16);
C_ASSERT(sizeof(DREAMAV_SELF_PROTECTION_OUTPUT) == 32);
C_ASSERT(sizeof(DREAMAV_KERNEL_SELF_PROTECTION_INPUT) == 8);
C_ASSERT(sizeof(DREAMAV_KERNEL_SELF_PROTECTION_OUTPUT) == 48);
C_ASSERT(sizeof(DREAMAV_DRIVER_POLICY_INPUT) == 16400);
C_ASSERT(sizeof(DREAMAV_DRIVER_HASH_INPUT) == 32776);
C_ASSERT(sizeof(DREAMAV_DRIVER_HASH_BEGIN_INPUT) == 8);
C_ASSERT(sizeof(DREAMAV_DRIVER_HASH_BATCH_INPUT) == 32520);
C_ASSERT(sizeof(DREAMAV_DRIVER_POLICY_STATUS) == 32);

/* One paged-pool block holds up to 1016 SHA-256 entries. The active and
 * staging lists have no fixed number of blocks: capacity is bounded only by
 * available paged pool and the ULONG HashCount. */
typedef struct _DREAMAV_DRIVER_HASH_BLOCK {
    LIST_ENTRY List;
    ULONG Count;
    UCHAR Hashes[DREAMAV_DRIVER_HASH_BATCH][32];
} DREAMAV_DRIVER_HASH_BLOCK, *PDREAMAV_DRIVER_HASH_BLOCK;

PDEVICE_OBJECT g_DeviceObject = NULL;
LARGE_INTEGER g_CmCookie;
BOOLEAN g_CmRegistered = FALSE;
BOOLEAN g_ProcessRegistered = FALSE;
BOOLEAN g_ObjectCallbacksRegistered = FALSE;
PVOID g_ObjectCallbackHandle = NULL;
NTSTATUS g_ObjectCallbackStatus = STATUS_DEVICE_NOT_READY;
ULONG g_ProtectionMode = DREAMAV_PROTECTION_DISABLED;
ULONG g_Mode = DREAMAV_MODE_MONITOR;
ULONG g_KeyCount = 0;
ULONG g_ProcessRuleCount = 0;
ULONG g_AllowProcessCount = 0;
ULONG g_ProtectedProcessCount = 0;
ULONG g_EventCount = 0;
LONG g_DroppedEvents = 0;
LONG g_RegistryBlocked = 0;
LONG g_ProcessBlocked = 0;
LONG g_HandleAccessReduced = 0;
LONG g_DriverBlockedLoads = 0;
LONG g_DriverHashBlocked = 0;
ULONG g_DriverPolicyEnabled = 0;
ULONG g_DriverBlockCount = 0;
ULONG g_DriverAllowCount = 0;
ULONG g_DriverHashCount = 0;
EX_PUSH_LOCK g_DriverPolicyLock;
WCHAR g_DriverBlockNames[DREAMAV_MAX_DRIVER_RULES][DREAMAV_DRIVER_NAME_CHARS];
WCHAR g_DriverAllowNames[DREAMAV_MAX_DRIVER_RULES][DREAMAV_DRIVER_NAME_CHARS];
static LIST_ENTRY g_DriverHashListHeadA;
static LIST_ENTRY g_DriverHashListHeadB;
static PLIST_ENTRY g_DriverHashList = &g_DriverHashListHeadA;
static PLIST_ENTRY g_DriverStagingList = &g_DriverHashListHeadB;
static ULONG g_DriverStagingCount = 0;
static BOOLEAN g_DriverHashStagingActive = FALSE;
EX_PUSH_LOCK g_KeyLock;
EX_PUSH_LOCK g_ProcessLock;
EX_PUSH_LOCK g_AllowLock;
EX_PUSH_LOCK g_ProtectedProcessLock;
LIST_ENTRY g_KeyList;
LIST_ENTRY g_ProcessList;
LIST_ENTRY g_AllowList;
LIST_ENTRY g_ProtectedProcessList;
KSPIN_LOCK g_EventLock;
LIST_ENTRY g_EventList;

static UNICODE_STRING g_DeviceName;
static UNICODE_STRING g_SymbolicLinkName;
static BOOLEAN g_SymbolicLinkCreated;
static const GUID g_DeviceClassGuid =
    {0x9b2f0e11, 0x4c5a, 0x4c2e, {0x9a, 0x36, 0x6d, 0x0f, 0x5a, 0x2e, 0x71, 0x01}};

/* The caller holds the captured METHOD_BUFFERED input until the entry has
 * been copied. A counted string need not have a readable trailing NUL. */
static ULONG DreamAVTrimmedPathChars(_In_opt_ PCUNICODE_STRING Path, _In_ ULONG Capacity)
{
    ULONG chars;
    if (Path == NULL || Path->Buffer == NULL || Path->Length % sizeof(WCHAR) != 0) {
        return 0;
    }
    chars = Path->Length / sizeof(WCHAR);
    if (chars >= Capacity || chars >= DREAMAV_MAX_PATH_CHARS) {
        return 0;
    }
    while (chars != 0 && Path->Buffer[chars - 1] == L'\\') {
        --chars;
    }
    return chars;
}

static PDREAMAV_PATH_ENTRY DreamAVAllocatePathEntry(_In_ PCUNICODE_STRING Path,
                                                    _In_ ULONG Chars)
{
    PDREAMAV_PATH_ENTRY entry;
    if (Chars == 0 || Chars >= DREAMAV_MAX_PATH_CHARS || Chars > Path->Length / sizeof(WCHAR)) {
        return NULL;
    }
    entry = (PDREAMAV_PATH_ENTRY)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*entry), DREAMAV_TAG);
    if (entry != NULL) {
        RtlZeroMemory(entry, sizeof(*entry));
        RtlCopyMemory(entry->Buffer, Path->Buffer, Chars * sizeof(WCHAR));
        entry->Name.Buffer = entry->Buffer;
        entry->Name.Length = (USHORT)(Chars * sizeof(WCHAR));
        entry->Name.MaximumLength = (USHORT)sizeof(entry->Buffer);
    }
    return entry;
}

static BOOLEAN DreamAVPathHasPrefix(_In_ PCUNICODE_STRING Path, _In_ PCWSTR Prefix, _In_ ULONG PrefixChars)
{
    UNICODE_STRING prefix;
    prefix.Buffer = (PWCH)Prefix;
    prefix.Length = (USHORT)(PrefixChars * sizeof(WCHAR));
    prefix.MaximumLength = prefix.Length;
    return Path->Length >= prefix.Length && RtlPrefixUnicodeString(&prefix, Path, TRUE);
}

NTSTATUS DreamAVAddKey(_In_ PCUNICODE_STRING Path, _In_ ULONG Flags,
                       _In_opt_ PCUNICODE_STRING ValuePattern)
{
    PDREAMAV_PATH_ENTRY entry;
    ULONG length = DreamAVTrimmedPathChars(Path, DREAMAV_MAX_PATH_CHARS);

    if ((Flags & ~DREAMAV_PROTECT_SUBTREE) != 0 || length == 0 ||
        length + 1 >= DREAMAV_MAX_PATH_CHARS) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!DreamAVPathHasPrefix(Path, L"\\Registry\\", 10)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (ValuePattern != NULL && ValuePattern->Length != 0 &&
        (ValuePattern->Buffer == NULL || ValuePattern->Length % sizeof(WCHAR) != 0 ||
         ValuePattern->Length >= sizeof(entry->ValueBuffer))) {
        return STATUS_INVALID_PARAMETER;
    }

    entry = DreamAVAllocatePathEntry(Path, length);
    if (entry == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    entry->Flags = Flags & DREAMAV_PROTECT_SUBTREE;
    if (ValuePattern != NULL && ValuePattern->Length != 0) {
        RtlCopyMemory(entry->ValueBuffer, ValuePattern->Buffer, ValuePattern->Length);
        entry->ValuePattern.Buffer = entry->ValueBuffer;
        entry->ValuePattern.Length = ValuePattern->Length;
        entry->ValuePattern.MaximumLength = (USHORT)sizeof(entry->ValueBuffer);
    }

    DreamAVAcquireExclusiveLock(&g_KeyLock);
    if (g_KeyCount >= DREAMAV_MAX_KEYS) {
        DreamAVReleaseExclusiveLock(&g_KeyLock);
        ExFreePoolWithTag(entry, DREAMAV_TAG);
        return STATUS_QUOTA_EXCEEDED;
    }
    {
        PLIST_ENTRY cursor;
        for (cursor = g_KeyList.Flink; cursor != &g_KeyList; cursor = cursor->Flink) {
            PDREAMAV_PATH_ENTRY current = CONTAINING_RECORD(cursor, DREAMAV_PATH_ENTRY, List);
            if (current->Flags == entry->Flags &&
                current->ValuePattern.Length == entry->ValuePattern.Length &&
                RtlEqualUnicodeString(&current->Name, &entry->Name, TRUE) &&
                (entry->ValuePattern.Length == 0 ||
                 RtlEqualUnicodeString(&current->ValuePattern, &entry->ValuePattern, TRUE))) {
                DreamAVReleaseExclusiveLock(&g_KeyLock);
                ExFreePoolWithTag(entry, DREAMAV_TAG);
                return STATUS_SUCCESS; /* idempotent add */
            }
        }
    }
    InsertTailList(&g_KeyList, &entry->List);
    g_KeyCount++;
    DreamAVReleaseExclusiveLock(&g_KeyLock);
    return STATUS_SUCCESS;
}

VOID DreamAVClearKeys(VOID)
{
    LIST_ENTRY removed;
    InitializeListHead(&removed);
    DreamAVAcquireExclusiveLock(&g_KeyLock);
    while (!IsListEmpty(&g_KeyList)) {
        PLIST_ENTRY item = RemoveHeadList(&g_KeyList);
        InsertTailList(&removed, item);
    }
    g_KeyCount = 0;
    DreamAVReleaseExclusiveLock(&g_KeyLock);

    while (!IsListEmpty(&removed)) {
        PLIST_ENTRY item = RemoveHeadList(&removed);
        PDREAMAV_PATH_ENTRY entry = CONTAINING_RECORD(item, DREAMAV_PATH_ENTRY, List);
        ExFreePoolWithTag(entry, DREAMAV_TAG);
    }
}

NTSTATUS DreamAVAddProcessRule(_In_ PCUNICODE_STRING Path)
{
    PDREAMAV_PATH_ENTRY entry;
    ULONG length = DreamAVTrimmedPathChars(Path, DREAMAV_MAX_PROCESS_CHARS);

    if (length == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!((Path->Buffer[0] >= L'A' && Path->Buffer[0] <= L'Z') ||
          (Path->Buffer[0] >= L'a' && Path->Buffer[0] <= L'z') ||
          (Path->Length >= 2 * sizeof(WCHAR) && Path->Buffer[0] == L'\\'))) {
        return STATUS_INVALID_PARAMETER;
    }

    entry = DreamAVAllocatePathEntry(Path, length);
    if (entry == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    DreamAVAcquireExclusiveLock(&g_ProcessLock);
    if (g_ProcessRuleCount >= DREAMAV_MAX_PROCESS_RULES) {
        DreamAVReleaseExclusiveLock(&g_ProcessLock);
        ExFreePoolWithTag(entry, DREAMAV_TAG);
        return STATUS_QUOTA_EXCEEDED;
    }
    {
        PLIST_ENTRY cursor;
        for (cursor = g_ProcessList.Flink; cursor != &g_ProcessList; cursor = cursor->Flink) {
            PDREAMAV_PATH_ENTRY current = CONTAINING_RECORD(cursor, DREAMAV_PATH_ENTRY, List);
            if (RtlEqualUnicodeString(&current->Name, &entry->Name, TRUE)) {
                DreamAVReleaseExclusiveLock(&g_ProcessLock);
                ExFreePoolWithTag(entry, DREAMAV_TAG);
                return STATUS_SUCCESS; /* idempotent add */
            }
        }
    }
    InsertTailList(&g_ProcessList, &entry->List);
    g_ProcessRuleCount++;
    DreamAVReleaseExclusiveLock(&g_ProcessLock);
    return STATUS_SUCCESS;
}

VOID DreamAVClearProcessRules(VOID)
{
    LIST_ENTRY removed;
    InitializeListHead(&removed);
    DreamAVAcquireExclusiveLock(&g_ProcessLock);
    while (!IsListEmpty(&g_ProcessList)) {
        PLIST_ENTRY item = RemoveHeadList(&g_ProcessList);
        InsertTailList(&removed, item);
    }
    g_ProcessRuleCount = 0;
    DreamAVReleaseExclusiveLock(&g_ProcessLock);

    while (!IsListEmpty(&removed)) {
        PLIST_ENTRY item = RemoveHeadList(&removed);
        PDREAMAV_PATH_ENTRY entry = CONTAINING_RECORD(item, DREAMAV_PATH_ENTRY, List);
        ExFreePoolWithTag(entry, DREAMAV_TAG);
    }
}

NTSTATUS DreamAVAddAllowProcess(_In_ PCUNICODE_STRING Path)
{
    PDREAMAV_PATH_ENTRY entry;
    ULONG length = DreamAVTrimmedPathChars(Path, DREAMAV_MAX_PATH_CHARS);

    if (length == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!DreamAVPathHasPrefix(Path, L"\\Device\\", 8)) {
        return STATUS_INVALID_PARAMETER;
    }

    entry = DreamAVAllocatePathEntry(Path, length);
    if (entry == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    DreamAVAcquireExclusiveLock(&g_AllowLock);
    if (g_AllowProcessCount >= DREAMAV_MAX_ALLOW_PROCESSES) {
        DreamAVReleaseExclusiveLock(&g_AllowLock);
        ExFreePoolWithTag(entry, DREAMAV_TAG);
        return STATUS_QUOTA_EXCEEDED;
    }
    {
        PLIST_ENTRY cursor;
        for (cursor = g_AllowList.Flink; cursor != &g_AllowList; cursor = cursor->Flink) {
            PDREAMAV_PATH_ENTRY current = CONTAINING_RECORD(cursor, DREAMAV_PATH_ENTRY, List);
            if (RtlEqualUnicodeString(&current->Name, &entry->Name, TRUE)) {
                DreamAVReleaseExclusiveLock(&g_AllowLock);
                ExFreePoolWithTag(entry, DREAMAV_TAG);
                return STATUS_SUCCESS; /* idempotent add */
            }
        }
    }
    InsertTailList(&g_AllowList, &entry->List);
    g_AllowProcessCount++;
    DreamAVReleaseExclusiveLock(&g_AllowLock);
    return STATUS_SUCCESS;
}

VOID DreamAVClearAllowProcesses(VOID)
{
    LIST_ENTRY removed;
    InitializeListHead(&removed);
    DreamAVAcquireExclusiveLock(&g_AllowLock);
    while (!IsListEmpty(&g_AllowList)) {
        PLIST_ENTRY item = RemoveHeadList(&g_AllowList);
        InsertTailList(&removed, item);
    }
    g_AllowProcessCount = 0;
    DreamAVReleaseExclusiveLock(&g_AllowLock);

    while (!IsListEmpty(&removed)) {
        PLIST_ENTRY item = RemoveHeadList(&removed);
        PDREAMAV_PATH_ENTRY entry = CONTAINING_RECORD(item, DREAMAV_PATH_ENTRY, List);
        ExFreePoolWithTag(entry, DREAMAV_TAG);
    }
}

NTSTATUS DreamAVAddProtectedProcess(_In_ HANDLE ProcessId)
{
    PEPROCESS process = NULL;
    PDREAMAV_PROTECTED_PROCESS_ENTRY entry;
    PLIST_ENTRY cursor;
    NTSTATUS status;

    if (ProcessId == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!g_ObjectCallbacksRegistered) {
        return g_ObjectCallbackStatus;
    }
    status = PsLookupProcessByProcessId(ProcessId, &process);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (process == PsInitialSystemProcess) {
        ObDereferenceObject(process);
        return STATUS_INVALID_PARAMETER;
    }

    entry = (PDREAMAV_PROTECTED_PROCESS_ENTRY)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(*entry), DREAMAV_TAG);
    if (entry == NULL) {
        ObDereferenceObject(process);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(entry, sizeof(*entry));
    entry->Process = process;

    DreamAVAcquireExclusiveLock(&g_ProtectedProcessLock);
    if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
        status = STATUS_INVALID_CID;
        goto Release;
    }
    for (cursor = g_ProtectedProcessList.Flink;
         cursor != &g_ProtectedProcessList; cursor = cursor->Flink) {
        PDREAMAV_PROTECTED_PROCESS_ENTRY current =
            CONTAINING_RECORD(cursor, DREAMAV_PROTECTED_PROCESS_ENTRY, List);
        if (current->Process == process) {
            status = STATUS_SUCCESS;
            goto Release;
        }
    }
    if (g_ProtectedProcessCount >= DREAMAV_MAX_PROTECTED_PROCESSES) {
        status = STATUS_QUOTA_EXCEEDED;
        goto Release;
    }
    InsertTailList(&g_ProtectedProcessList, &entry->List);
    g_ProtectedProcessCount++;
    DreamAVReleaseExclusiveLock(&g_ProtectedProcessLock);
    return STATUS_SUCCESS;

Release:
    DreamAVReleaseExclusiveLock(&g_ProtectedProcessLock);
    ExFreePoolWithTag(entry, DREAMAV_TAG);
    ObDereferenceObject(process);
    return status;
}

VOID DreamAVClearProtectedProcesses(VOID)
{
    LIST_ENTRY removed;
    InitializeListHead(&removed);
    DreamAVAcquireExclusiveLock(&g_ProtectedProcessLock);
    while (!IsListEmpty(&g_ProtectedProcessList)) {
        PLIST_ENTRY item = RemoveHeadList(&g_ProtectedProcessList);
        InsertTailList(&removed, item);
    }
    g_ProtectedProcessCount = 0;
    DreamAVReleaseExclusiveLock(&g_ProtectedProcessLock);

    while (!IsListEmpty(&removed)) {
        PLIST_ENTRY item = RemoveHeadList(&removed);
        PDREAMAV_PROTECTED_PROCESS_ENTRY entry =
            CONTAINING_RECORD(item, DREAMAV_PROTECTED_PROCESS_ENTRY, List);
        ObDereferenceObject(entry->Process);
        ExFreePoolWithTag(entry, DREAMAV_TAG);
    }
}

VOID DreamAVRemoveProtectedProcess(_In_ PEPROCESS Process)
{
    PDREAMAV_PROTECTED_PROCESS_ENTRY removed = NULL;
    PLIST_ENTRY cursor;
    DreamAVAcquireExclusiveLock(&g_ProtectedProcessLock);
    for (cursor = g_ProtectedProcessList.Flink;
         cursor != &g_ProtectedProcessList; cursor = cursor->Flink) {
        PDREAMAV_PROTECTED_PROCESS_ENTRY entry =
            CONTAINING_RECORD(cursor, DREAMAV_PROTECTED_PROCESS_ENTRY, List);
        if (entry->Process == Process) {
            RemoveEntryList(&entry->List);
            g_ProtectedProcessCount--;
            removed = entry;
            break;
        }
    }
    DreamAVReleaseExclusiveLock(&g_ProtectedProcessLock);
    if (removed != NULL) {
        ObDereferenceObject(removed->Process);
        ExFreePoolWithTag(removed, DREAMAV_TAG);
    }
}

NTSTATUS DreamAVRemoveProtectedProcessById(_In_ HANDLE ProcessId)
{
    PDREAMAV_PROTECTED_PROCESS_ENTRY removed = NULL;
    PLIST_ENTRY cursor;

    if (ProcessId == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    DreamAVAcquireExclusiveLock(&g_ProtectedProcessLock);
    for (cursor = g_ProtectedProcessList.Flink;
         cursor != &g_ProtectedProcessList; cursor = cursor->Flink) {
        PDREAMAV_PROTECTED_PROCESS_ENTRY entry =
            CONTAINING_RECORD(cursor, DREAMAV_PROTECTED_PROCESS_ENTRY, List);
        if (entry->Process != NULL && PsGetProcessId(entry->Process) == ProcessId) {
            RemoveEntryList(&entry->List);
            g_ProtectedProcessCount--;
            removed = entry;
            break;
        }
    }
    DreamAVReleaseExclusiveLock(&g_ProtectedProcessLock);
    if (removed == NULL) {
        return STATUS_NOT_FOUND;
    }
    ObDereferenceObject(removed->Process);
    ExFreePoolWithTag(removed, DREAMAV_TAG);
    return STATUS_SUCCESS;
}

ULONG DreamAVGetProtectedProcessCount(VOID)
{
    ULONG count;
    DreamAVAcquireSharedLock(&g_ProtectedProcessLock);
    count = g_ProtectedProcessCount;
    DreamAVReleaseSharedLock(&g_ProtectedProcessLock);
    return count;
}

VOID DreamAVGetProtectionStatus(_Out_ PDREAMAV_PROTECTION_STATUS Status)
{
    RtlZeroMemory(Status, sizeof(*Status));
    Status->ObjectCallbacksRegistered = g_ObjectCallbacksRegistered ? 1u : 0u;
    Status->ProtectionMode = (ULONG)InterlockedCompareExchange(
        (volatile LONG *)&g_ProtectionMode, 0, 0);
    Status->MaxProtectedProcesses = DREAMAV_MAX_PROTECTED_PROCESSES;
    Status->HandleAccessReduced = (ULONG)InterlockedCompareExchange(
        &g_HandleAccessReduced, 0, 0);
    Status->CallbackStatus = (ULONG)g_ObjectCallbackStatus;
    DreamAVAcquireSharedLock(&g_ProtectedProcessLock);
    Status->ProtectedProcesses = g_ProtectedProcessCount;
    DreamAVReleaseSharedLock(&g_ProtectedProcessLock);
}

NTSTATUS DreamAVSetProtectionMode(_In_ ULONG Mode)
{
    if (Mode != DREAMAV_PROTECTION_DISABLED && Mode != DREAMAV_PROTECTION_ENABLED) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Mode == DREAMAV_PROTECTION_ENABLED && !g_ObjectCallbacksRegistered) {
        return g_ObjectCallbackStatus;
    }
    InterlockedExchange((volatile LONG *)&g_ProtectionMode, (LONG)Mode);
    return STATUS_SUCCESS;
}

BOOLEAN DreamAVIsProcessAllowed(_In_ PCUNICODE_STRING Path)
{
    BOOLEAN found = FALSE;
    PLIST_ENTRY cursor;
    if (Path == NULL || Path->Buffer == NULL) {
        return FALSE;
    }
    DreamAVAcquireSharedLock(&g_AllowLock);
    for (cursor = g_AllowList.Flink; cursor != &g_AllowList; cursor = cursor->Flink) {
        PDREAMAV_PATH_ENTRY entry = CONTAINING_RECORD(cursor, DREAMAV_PATH_ENTRY, List);
        if (RtlEqualUnicodeString(&entry->Name, Path, TRUE)) {
            found = TRUE;
            break;
        }
    }
    DreamAVReleaseSharedLock(&g_AllowLock);
    return found;
}

BOOLEAN DreamAVPathMatches(_In_ PCUNICODE_STRING Path, _In_ PCUNICODE_STRING Protected,
                           _In_ ULONG Flags)
{
    if (Path == NULL || Protected == NULL || Path->Length < Protected->Length) {
        return FALSE;
    }
    if (!RtlPrefixUnicodeString(Protected, Path, TRUE)) {
        return FALSE;
    }
    if (Path->Length == Protected->Length) {
        return TRUE;
    }
    if ((Flags & DREAMAV_PROTECT_SUBTREE) == 0) {
        return FALSE;
    }
    return Path->Buffer[Protected->Length / sizeof(WCHAR)] == L'\\';
}

static BOOLEAN DreamAVValueMatches(_In_ PCUNICODE_STRING ValuePattern,
                                   _In_opt_ PCUNICODE_STRING ValueName)
{
    if (ValuePattern == NULL || ValuePattern->Length == 0) {
        return TRUE;
    }
    if (ValueName == NULL) {
        return FALSE;
    }
    return RtlEqualUnicodeString(ValuePattern, ValueName, TRUE);
}

BOOLEAN DreamAVIsKeyProtected(_In_ PCUNICODE_STRING Path,
                              _In_opt_ PCUNICODE_STRING ValueName,
                              _In_ BOOLEAN CheckValue,
                              _Out_ PULONG Flags)
{
    BOOLEAN found = FALSE;
    PLIST_ENTRY cursor;
    *Flags = 0;
    DreamAVAcquireSharedLock(&g_KeyLock);
    for (cursor = g_KeyList.Flink; cursor != &g_KeyList; cursor = cursor->Flink) {
        PDREAMAV_PATH_ENTRY entry = CONTAINING_RECORD(cursor, DREAMAV_PATH_ENTRY, List);
        if (!DreamAVPathMatches(Path, &entry->Name, entry->Flags)) {
            continue;
        }
        if (CheckValue && !DreamAVValueMatches(&entry->ValuePattern, ValueName)) {
            continue;
        }
        *Flags = entry->Flags;
        found = TRUE;
        break;
    }
    DreamAVReleaseSharedLock(&g_KeyLock);
    return found;
}

BOOLEAN DreamAVIsProcessBlocked(_In_ PCUNICODE_STRING Path)
{
    BOOLEAN found = FALSE;
    PLIST_ENTRY cursor;
    if (Path == NULL || Path->Buffer == NULL) {
        return FALSE;
    }
    DreamAVAcquireSharedLock(&g_ProcessLock);
    for (cursor = g_ProcessList.Flink; cursor != &g_ProcessList; cursor = cursor->Flink) {
        PDREAMAV_PATH_ENTRY entry = CONTAINING_RECORD(cursor, DREAMAV_PATH_ENTRY, List);
        if (RtlEqualUnicodeString(&entry->Name, Path, TRUE)) {
            found = TRUE;
            break;
        }
    }
    DreamAVReleaseSharedLock(&g_ProcessLock);
    return found;
}

/* ---------------------------------------------------------------- BYOVD policy
 * The driver-load policy is independent from the global monitor/block mode:
 * enabling it must not turn on every other block rule. It rejects driver
 * service ImagePath writes (a) whose basename is in the block list, or
 * (b) whose file is outside System32\drivers / DriverStore while the policy is
 * on. Allow names bypass both checks. */
static ULONG DreamAVNameLength(_In_ PCWSTR Text)
{
    ULONG length = 0;
    while (length < DREAMAV_DRIVER_NAME_CHARS && Text[length] != L'\0') {
        length++;
    }
    return length;
}

static BOOLEAN DreamAVContainsText(_In_ PCUNICODE_STRING Text, _In_ PCWSTR Needle)
{
    ULONG needleChars = DreamAVNameLength(Needle);
    ULONG textChars;
    ULONG index;
    if (Text == NULL || Text->Buffer == NULL || needleChars == 0) {
        return FALSE;
    }
    textChars = Text->Length / sizeof(WCHAR);
    if (textChars < needleChars) {
        return FALSE;
    }
    for (index = 0; index + needleChars <= textChars; index++) {
        ULONG offset;
        for (offset = 0; offset < needleChars; offset++) {
            if (RtlUpcaseUnicodeChar(Text->Buffer[index + offset]) !=
                RtlUpcaseUnicodeChar(Needle[offset])) {
                break;
            }
        }
        if (offset == needleChars) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN DreamAVNameInTable(_In_ PCUNICODE_STRING Name,
                                  _In_reads_(Count) WCHAR Table[][DREAMAV_DRIVER_NAME_CHARS],
                                  _In_ ULONG Count)
{
    ULONG index;
    for (index = 0; index < Count; index++) {
        UNICODE_STRING entry;
        ULONG length = DreamAVNameLength(Table[index]);
        if (length == 0) {
            continue;
        }
        entry.Buffer = Table[index];
        entry.Length = (USHORT)(length * sizeof(WCHAR));
        entry.MaximumLength = entry.Length;
        if (RtlEqualUnicodeString(Name, &entry, TRUE)) {
            return TRUE;
        }
    }
    return FALSE;
}

/* ---------------------------------------------------------------- SHA-256 hash
 * BYOVD blocklist entries are file hashes, so a renamed copy still matches.
 * The hash is computed when the service ImagePath is written (passive IRQL);
 * the image is never opened by the loader if a hash matches. */
static BOOLEAN DreamAVStartsWithI(_In_reads_(Chars) PCWSTR Text, _In_ ULONG Chars,
                                  _In_ PCWSTR Prefix)
{
    ULONG index = 0;
    while (Prefix[index] != L'\0') {
        if (index >= Chars ||
            RtlUpcaseUnicodeChar(Text[index]) != RtlUpcaseUnicodeChar(Prefix[index])) {
            return FALSE;
        }
        index++;
    }
    return TRUE;
}

static BOOLEAN DreamAVCopyWithPrefix(_Out_writes_(Cch) PWCHAR Out, _In_ ULONG Cch,
                                     _In_ PCWSTR Prefix,
                                     _In_reads_(Chars) PCWSTR Text, _In_ ULONG Chars)
{
    ULONG prefixChars = 0;
    ULONG index;
    while (Prefix[prefixChars] != L'\0') {
        prefixChars++;
    }
    if (prefixChars + Chars + 1 > Cch) {
        return FALSE;
    }
    for (index = 0; index < prefixChars; index++) {
        Out[index] = Prefix[index];
    }
    for (index = 0; index < Chars; index++) {
        Out[prefixChars + index] = Text[index];
    }
    Out[prefixChars + Chars] = L'\0';
    return TRUE;
}

static BOOLEAN DreamAVBuildDriverNtPath(_In_reads_(Chars) PCWSTR Text, _In_ ULONG Chars,
                                        _Out_writes_(Cch) PWCHAR Out, _In_ ULONG Cch,
                                        _Out_ PUNICODE_STRING Path)
{
    BOOLEAN ok;
    RtlZeroMemory(Path, sizeof(*Path));
    if (Text == NULL || Chars == 0 || Chars >= Cch) {
        return FALSE;
    }
    if (DreamAVStartsWithI(Text, Chars, L"\\??\\") ||
        DreamAVStartsWithI(Text, Chars, L"\\SystemRoot\\") ||
        DreamAVStartsWithI(Text, Chars, L"\\Device\\")) {
        ok = DreamAVCopyWithPrefix(Out, Cch, L"", Text, Chars);
    } else if (Chars >= 2 && Text[1] == L':') {
        ok = DreamAVCopyWithPrefix(Out, Cch, L"\\??\\", Text, Chars);
    } else if (Text[0] == L'\\') {
        ok = DreamAVCopyWithPrefix(Out, Cch, L"\\??\\", Text, Chars);
    } else if (DreamAVStartsWithI(Text, Chars, L"System32\\")) {
        ok = DreamAVCopyWithPrefix(Out, Cch, L"\\SystemRoot\\", Text, Chars);
    } else {
        ok = DreamAVCopyWithPrefix(Out, Cch, L"\\SystemRoot\\System32\\drivers\\",
                                   Text, Chars);
    }
    if (!ok) {
        return FALSE;
    }
    {
        ULONG outChars = 0;
        while (outChars < Cch && Out[outChars] != L'\0') {
            outChars++;
        }
        Path->Buffer = Out;
        Path->Length = (USHORT)(outChars * sizeof(WCHAR));
        Path->MaximumLength = (USHORT)(Cch * sizeof(WCHAR));
    }
    return TRUE;
}

static BOOLEAN DreamAVHashInTable(_In_ const UCHAR *Digest)
{
    PLIST_ENTRY cursor;
    for (cursor = g_DriverHashList->Flink; cursor != g_DriverHashList;
         cursor = cursor->Flink) {
        PDREAMAV_DRIVER_HASH_BLOCK block =
            CONTAINING_RECORD(cursor, DREAMAV_DRIVER_HASH_BLOCK, List);
        ULONG index;
        for (index = 0; index < block->Count; index++) {
            if (RtlEqualMemory(block->Hashes[index], Digest, 32)) {
                return TRUE;
            }
        }
    }
    return FALSE;
}

static BOOLEAN DreamAVHashFile(_In_ PCUNICODE_STRING Path, _Out_writes_(32) UCHAR *Digest)
{
    HANDLE file = NULL;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    PUCHAR buffer = NULL;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK statusBlock;
    LARGE_INTEGER offset;
    NTSTATUS status;
    ULONG bytesRead;
    UCHAR localDigest[32];
    BOOLEAN ok = FALSE;

    if (Digest == NULL) {
        return FALSE;
    }
    RtlZeroMemory(Digest, 32);
    /* Synchronous file I/O requires special kernel APCs even at PASSIVE_LEVEL.
     * Skip only the optional hash lookup when the registry caller masks them. */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled() || Path == NULL) {
        return FALSE;
    }
    RtlZeroMemory(localDigest, sizeof(localDigest));
    buffer = ExAllocatePoolWithTag(PagedPool, 65536, DREAMAV_TAG);
    if (buffer == NULL) {
        return FALSE;
    }
    InitializeObjectAttributes(&attributes, (PUNICODE_STRING)Path,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwCreateFile(&file, FILE_READ_DATA | SYNCHRONIZE, &attributes, &statusBlock,
                          NULL, FILE_ATTRIBUTE_NORMAL,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
                          NULL, 0);
    if (!NT_SUCCESS(status)) {
        goto done;
    }
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM,
                                                NULL, 0))) {
        goto done;
    }
    if (!NT_SUCCESS(BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0))) {
        goto done;
    }
    offset.QuadPart = 0;
    for (;;) {
        status = ZwReadFile(file, NULL, NULL, NULL, &statusBlock, buffer, 65536,
                            &offset, NULL);
        if (status == STATUS_END_OF_FILE) {
            break;
        }
        if (!NT_SUCCESS(status)) {
            goto done;
        }
        bytesRead = (ULONG)statusBlock.Information;
        if (bytesRead == 0) {
            break;
        }
        if (!NT_SUCCESS(BCryptHashData(hash, buffer, bytesRead, 0))) {
            goto done;
        }
        offset.QuadPart += bytesRead;
    }
    if (!NT_SUCCESS(BCryptFinishHash(hash, localDigest, sizeof(localDigest), 0))) {
        goto done;
    }
    RtlCopyMemory(Digest, localDigest, sizeof(localDigest));
    ok = TRUE;

done:
    if (hash != NULL) {
        BCryptDestroyHash(hash);
    }
    if (algorithm != NULL) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    if (file != NULL) {
        ZwClose(file);
    }
    if (buffer != NULL) {
        ExFreePoolWithTag(buffer, DREAMAV_TAG);
    }
    return ok;
}

static BOOLEAN DreamAVHashBlockedImage(_In_reads_(Chars) PCWSTR Text, _In_ ULONG Chars)
{
    PWCHAR ntBuffer;
    UNICODE_STRING ntPath;
    UCHAR digest[32];
    BOOLEAN found;

    if (InterlockedCompareExchange((volatile LONG *)&g_DriverHashCount, 0, 0) == 0) {
        return FALSE;
    }
    ntBuffer = (PWCHAR)ExAllocatePoolWithTag(
        NonPagedPoolNx, DREAMAV_MAX_PATH_CHARS * sizeof(WCHAR), DREAMAV_TAG);
    if (ntBuffer == NULL) {
        return FALSE;
    }
    if (!DreamAVBuildDriverNtPath(Text, Chars, ntBuffer, DREAMAV_MAX_PATH_CHARS, &ntPath)) {
        ExFreePoolWithTag(ntBuffer, DREAMAV_TAG);
        return FALSE;
    }
    if (!DreamAVHashFile(&ntPath, digest)) {
        ExFreePoolWithTag(ntBuffer, DREAMAV_TAG);
        return FALSE;
    }
    ExFreePoolWithTag(ntBuffer, DREAMAV_TAG);
    DreamAVAcquireSharedLock(&g_DriverPolicyLock);
    found = DreamAVHashInTable(digest);
    DreamAVReleaseSharedLock(&g_DriverPolicyLock);
    if (found) {
        InterlockedIncrement((volatile LONG *)&g_DriverHashBlocked);
    }
    return found;
}

BOOLEAN DreamAVDriverPolicyActive(VOID)
{
    return InterlockedCompareExchange((volatile LONG *)&g_DriverPolicyEnabled, 0, 0) != 0;
}

BOOLEAN DreamAVIsServiceKey(_In_ PCUNICODE_STRING Key)
{
    /* The key object name is the full \REGISTRY\MACHINE\... path. Accept both
     * CurrentControlSet and the numbered ControlSetNNN alias. */
    if (DreamAVContainsText(Key, L"\\currentcontrolset\\services\\")) {
        return TRUE;
    }
    return DreamAVContainsText(Key, L"\\controlset") &&
           DreamAVContainsText(Key, L"\\services\\");
}

BOOLEAN DreamAVSelfServiceKey(_In_ PCUNICODE_STRING Key)
{
    if (Key == NULL || Key->Buffer == NULL || Key->Length == 0) {
        return FALSE;
    }
    /* While kernel self-protection is active, no non-anchor process may mutate
     * DreamAV driver services or the DreamAV software configuration tree. */
    return DreamAVContainsText(Key, L"\\services\\dreamav") ||
           DreamAVContainsText(Key, L"\\software\\dreamav");
}

BOOLEAN DreamAVShouldBlockDriverImage(_In_ PCUNICODE_STRING ImagePath)
{
    PWCHAR buffer;
    UNICODE_STRING image;
    UNICODE_STRING base;
    ULONG chars;
    ULONG start = 0;
    ULONG trimStart;
    ULONG index;
    BOOLEAN allowed;
    BOOLEAN blocked;

    base.Buffer = NULL;
    base.Length = 0;
    base.MaximumLength = 0;

    if (!DreamAVDriverPolicyActive() || ImagePath == NULL ||
        ImagePath->Buffer == NULL || ImagePath->Length == 0 ||
        ImagePath->Length >= DREAMAV_MAX_PATH_CHARS * sizeof(WCHAR)) {
        return FALSE;
    }
    /* Registry.c already captured this counted string in pool memory. Trim
     * by length only; do not keep a second 2 KiB copy on the callback stack
     * across the nested file-system and CNG calls. */
    buffer = ImagePath->Buffer;
    chars = ImagePath->Length / sizeof(WCHAR);
    while (chars > 0 && (buffer[chars - 1] == L' ' || buffer[chars - 1] == L'\t' ||
                         buffer[chars - 1] == L'\r' || buffer[chars - 1] == L'\n' ||
                         buffer[chars - 1] == L'\0' || buffer[chars - 1] == L'"')) {
        chars--;
    }
    while (start < chars && (buffer[start] == L' ' || buffer[start] == L'\t' || buffer[start] == L'"')) {
        start++;
    }
    if (start >= chars) {
        return FALSE;
    }
    trimStart = start;
    for (index = start; index < chars; index++) {
        if (buffer[index] == L'\\' || buffer[index] == L'/') {
            base.Buffer = &buffer[index + 1];
            base.Length = (USHORT)((chars - index - 1) * sizeof(WCHAR));
            base.MaximumLength = base.Length;
            start = index + 1;
        }
    }
    if (start >= chars) {
        return FALSE;
    }
    if (base.Buffer == NULL) {
        base.Buffer = &buffer[start];
        base.Length = (USHORT)((chars - start) * sizeof(WCHAR));
        base.MaximumLength = base.Length;
    }
    if (base.Length == 0) {
        return FALSE;
    }
    image.Buffer = buffer;
    image.Length = (USHORT)(chars * sizeof(WCHAR));
    image.MaximumLength = image.Length;

    DreamAVAcquireSharedLock(&g_DriverPolicyLock);
    allowed = DreamAVNameInTable(&base, g_DriverAllowNames, g_DriverAllowCount);
    blocked = DreamAVNameInTable(&base, g_DriverBlockNames, g_DriverBlockCount);
    DreamAVReleaseSharedLock(&g_DriverPolicyLock);

    if (allowed) {
        return FALSE;
    }
    if (blocked) {
        return TRUE;
    }
    if (DreamAVHashBlockedImage(&buffer[trimStart], chars - trimStart)) {
        return TRUE;
    }
    if (DreamAVContainsText(&image, L"\\system32\\drivers\\") ||
        DreamAVContainsText(&image, L"\\system32\\driverstore\\") ||
        DreamAVContainsText(&image, L"system32\\drivers\\") ||
        DreamAVContainsText(&image, L"system32\\driverstore\\")) {
        return FALSE;
    }
    /* A bare file name is resolved by the kernel inside System32\drivers. */
    if (!DreamAVContainsText(&image, L"\\")) {
        return FALSE;
    }
    return TRUE;
}

NTSTATUS DreamAVSetDriverPolicy(_In_ const DREAMAV_DRIVER_POLICY_INPUT *Input,
                                _In_ ULONG InputLength)
{
    ULONG index;
    ULONG offset;
    ULONG length;
    if (Input == NULL || InputLength < sizeof(DREAMAV_DRIVER_POLICY_INPUT)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (Input->Enabled > 1 || Input->BlockCount > DREAMAV_MAX_DRIVER_RULES ||
        Input->AllowCount > DREAMAV_MAX_DRIVER_RULES) {
        return STATUS_INVALID_PARAMETER;
    }
    for (index = 0; index < Input->BlockCount; index++) {
        length = DreamAVNameLength(Input->BlockNames[index]);
        if (length == 0 || length >= DREAMAV_DRIVER_NAME_CHARS) {
            return STATUS_INVALID_PARAMETER;
        }
        for (offset = 0; offset < length; offset++) {
            if (Input->BlockNames[index][offset] == L'\\' || Input->BlockNames[index][offset] == L'/') {
                return STATUS_INVALID_PARAMETER;
            }
        }
    }
    for (index = 0; index < Input->AllowCount; index++) {
        length = DreamAVNameLength(Input->AllowNames[index]);
        if (length == 0 || length >= DREAMAV_DRIVER_NAME_CHARS) {
            return STATUS_INVALID_PARAMETER;
        }
        for (offset = 0; offset < length; offset++) {
            if (Input->AllowNames[index][offset] == L'\\' || Input->AllowNames[index][offset] == L'/') {
                return STATUS_INVALID_PARAMETER;
            }
        }
    }

    DreamAVAcquireExclusiveLock(&g_DriverPolicyLock);
    RtlZeroMemory(g_DriverBlockNames, sizeof(g_DriverBlockNames));
    RtlZeroMemory(g_DriverAllowNames, sizeof(g_DriverAllowNames));
    for (index = 0; index < Input->BlockCount; index++) {
        length = DreamAVNameLength(Input->BlockNames[index]);
        RtlCopyMemory(g_DriverBlockNames[index], Input->BlockNames[index],
                      length * sizeof(WCHAR));
        g_DriverBlockNames[index][length] = L'\0';
    }
    for (index = 0; index < Input->AllowCount; index++) {
        length = DreamAVNameLength(Input->AllowNames[index]);
        RtlCopyMemory(g_DriverAllowNames[index], Input->AllowNames[index],
                      length * sizeof(WCHAR));
        g_DriverAllowNames[index][length] = L'\0';
    }
    g_DriverBlockCount = Input->BlockCount;
    g_DriverAllowCount = Input->AllowCount;
    InterlockedExchange((volatile LONG *)&g_DriverPolicyEnabled, (LONG)Input->Enabled);
    DreamAVReleaseExclusiveLock(&g_DriverPolicyLock);
    return STATUS_SUCCESS;
}

VOID DreamAVGetDriverPolicyStatus(_Out_ PDREAMAV_DRIVER_POLICY_STATUS Status)
{
    if (Status == NULL) {
        return;
    }
    RtlZeroMemory(Status, sizeof(*Status));
    DreamAVAcquireSharedLock(&g_DriverPolicyLock);
    Status->Enabled = g_DriverPolicyEnabled;
    Status->BlockCount = g_DriverBlockCount;
    Status->AllowCount = g_DriverAllowCount;
    Status->HashCount = g_DriverHashCount;
    DreamAVReleaseSharedLock(&g_DriverPolicyLock);
    Status->BlockedLoads = (ULONG)InterlockedCompareExchange(
        (volatile LONG *)&g_DriverBlockedLoads, 0, 0);
    Status->HashBlocked = (ULONG)InterlockedCompareExchange(
        (volatile LONG *)&g_DriverHashBlocked, 0, 0);
    Status->MaxRules = DREAMAV_MAX_DRIVER_RULES;
    /* 0 means no fixed capacity limit: the hash table is a paged-pool linked
     * list bounded only by available memory. */
    Status->MaxHashes = 0;
}

static VOID DreamAVFreeHashChain(_In_ PLIST_ENTRY First, _In_ PLIST_ENTRY Stop)
{
    PLIST_ENTRY cursor = First;
    while (cursor != Stop) {
        PLIST_ENTRY next = cursor->Flink;
        ExFreePoolWithTag(CONTAINING_RECORD(cursor, DREAMAV_DRIVER_HASH_BLOCK, List),
                          DREAMAV_TAG);
        cursor = next;
    }
}

static PDREAMAV_DRIVER_HASH_BLOCK DreamAVAllocateHashBlock(
    _In_ ULONG Count, _In_reads_(Count * 32) const UCHAR *Hashes)
{
    PDREAMAV_DRIVER_HASH_BLOCK block;
    ULONG index;
    if (Count == 0 || Count > DREAMAV_DRIVER_HASH_BATCH) {
        return NULL;
    }
    block = (PDREAMAV_DRIVER_HASH_BLOCK)ExAllocatePoolWithTag(
        PagedPool, sizeof(DREAMAV_DRIVER_HASH_BLOCK), DREAMAV_TAG);
    if (block == NULL) {
        return NULL;
    }
    RtlZeroMemory(block, sizeof(*block));
    block->Count = Count;
    for (index = 0; index < Count; index++) {
        RtlCopyMemory(block->Hashes[index], Hashes + (index * 32), 32);
    }
    return block;
}

NTSTATUS DreamAVSetDriverHashes(_In_ const DREAMAV_DRIVER_HASH_INPUT *Input,
                                _In_ ULONG InputLength)
{
    LIST_ENTRY fresh;
    ULONG remaining;
    ULONG copied = 0;
    const UCHAR *cursor;
    PLIST_ENTRY oldActiveFirst;
    PLIST_ENTRY oldActiveStop;
    PLIST_ENTRY oldStagingFirst;
    PLIST_ENTRY oldStagingStop;

    if (Input == NULL || InputLength < sizeof(DREAMAV_DRIVER_HASH_INPUT)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (Input->Count > DREAMAV_DRIVER_HASH_LEGACY_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    InitializeListHead(&fresh);
    remaining = Input->Count;
    cursor = &Input->Hashes[0][0];
    while (remaining > 0) {
        ULONG chunk = remaining > DREAMAV_DRIVER_HASH_BATCH
                          ? DREAMAV_DRIVER_HASH_BATCH : remaining;
        PDREAMAV_DRIVER_HASH_BLOCK block;
        if (copied > Input->Count || chunk > Input->Count - copied) {
            DreamAVFreeHashChain(fresh.Flink, &fresh);
            return STATUS_INVALID_PARAMETER;
        }
        block = DreamAVAllocateHashBlock(chunk, cursor);
        if (block == NULL) {
            DreamAVFreeHashChain(fresh.Flink, &fresh);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        InsertTailList(&fresh, &block->List);
        cursor += (SIZE_T)chunk * 32u;
        copied += chunk;
        remaining -= chunk;
    }
    DreamAVAcquireExclusiveLock(&g_DriverPolicyLock);
    oldActiveFirst = g_DriverHashList->Flink;
    oldActiveStop = g_DriverHashList;
    oldStagingFirst = g_DriverStagingList->Flink;
    oldStagingStop = g_DriverStagingList;
    InitializeListHead(g_DriverHashList);
    InitializeListHead(g_DriverStagingList);
    while (!IsListEmpty(&fresh)) {
        InsertTailList(g_DriverHashList, RemoveHeadList(&fresh));
    }
    g_DriverHashCount = Input->Count;
    g_DriverHashStagingActive = FALSE;
    g_DriverStagingCount = 0;
    DreamAVReleaseExclusiveLock(&g_DriverPolicyLock);
    DreamAVFreeHashChain(oldActiveFirst, oldActiveStop);
    DreamAVFreeHashChain(oldStagingFirst, oldStagingStop);
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVBeginDriverHashes(_In_ const DREAMAV_DRIVER_HASH_BEGIN_INPUT *Input,
                                  _In_ ULONG InputLength)
{
    PLIST_ENTRY oldFirst;
    PLIST_ENTRY oldStop;

    if (Input == NULL || InputLength < sizeof(DREAMAV_DRIVER_HASH_BEGIN_INPUT)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    /* Input->Total is an informational hint only. Capacity is unbounded. */
    UNREFERENCED_PARAMETER(Input);
    DreamAVAcquireExclusiveLock(&g_DriverPolicyLock);
    /* Starting a new upload discards any incomplete staging list. The active
     * table keeps blocking with the previous complete list until commit. */
    oldFirst = g_DriverStagingList->Flink;
    oldStop = g_DriverStagingList;
    InitializeListHead(g_DriverStagingList);
    g_DriverStagingCount = 0;
    g_DriverHashStagingActive = TRUE;
    DreamAVReleaseExclusiveLock(&g_DriverPolicyLock);
    DreamAVFreeHashChain(oldFirst, oldStop);
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVAddDriverHashes(_In_ const DREAMAV_DRIVER_HASH_BATCH_INPUT *Input,
                                _In_ ULONG InputLength)
{
    PDREAMAV_DRIVER_HASH_BLOCK block;

    if (Input == NULL || InputLength < sizeof(DREAMAV_DRIVER_HASH_BATCH_INPUT)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (Input->Count == 0 || Input->Count > DREAMAV_DRIVER_HASH_BATCH) {
        return STATUS_INVALID_PARAMETER;
    }
    /* Allocate outside the policy lock; paged pool is safe at PASSIVE_LEVEL. */
    block = DreamAVAllocateHashBlock(Input->Count, &Input->Hashes[0][0]);
    if (block == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    DreamAVAcquireExclusiveLock(&g_DriverPolicyLock);
    if (!g_DriverHashStagingActive) {
        DreamAVReleaseExclusiveLock(&g_DriverPolicyLock);
        ExFreePoolWithTag(block, DREAMAV_TAG);
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (g_DriverStagingCount > MAXULONG - Input->Count) {
        DreamAVReleaseExclusiveLock(&g_DriverPolicyLock);
        ExFreePoolWithTag(block, DREAMAV_TAG);
        return STATUS_INTEGER_OVERFLOW;
    }
    InsertTailList(g_DriverStagingList, &block->List);
    g_DriverStagingCount += Input->Count;
    DreamAVReleaseExclusiveLock(&g_DriverPolicyLock);
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVCommitDriverHashes(VOID)
{
    PLIST_ENTRY oldActive;
    PLIST_ENTRY oldStaging;
    PLIST_ENTRY oldFirst;

    DreamAVAcquireExclusiveLock(&g_DriverPolicyLock);
    if (!g_DriverHashStagingActive) {
        DreamAVReleaseExclusiveLock(&g_DriverPolicyLock);
        return STATUS_INVALID_DEVICE_STATE;
    }
    /* Both list heads are persistent sentinels. Swapping the pointers (not
     * copying LIST_ENTRY contents) keeps every staged block's links valid. */
    oldActive = g_DriverHashList;
    oldStaging = g_DriverStagingList;
    oldFirst = oldActive->Flink;
    g_DriverHashList = oldStaging;
    g_DriverStagingList = oldActive;
    InitializeListHead(g_DriverStagingList);
    g_DriverHashCount = g_DriverStagingCount;
    g_DriverStagingCount = 0;
    g_DriverHashStagingActive = FALSE;
    DreamAVReleaseExclusiveLock(&g_DriverPolicyLock);
    DreamAVFreeHashChain(oldFirst, oldActive);
    return STATUS_SUCCESS;
}

VOID DreamAVClearDriverHashes(VOID)
{
    PLIST_ENTRY oldActiveFirst;
    PLIST_ENTRY oldActiveStop;
    PLIST_ENTRY oldStagingFirst;
    PLIST_ENTRY oldStagingStop;

    DreamAVAcquireExclusiveLock(&g_DriverPolicyLock);
    oldActiveFirst = g_DriverHashList->Flink;
    oldActiveStop = g_DriverHashList;
    oldStagingFirst = g_DriverStagingList->Flink;
    oldStagingStop = g_DriverStagingList;
    InitializeListHead(g_DriverHashList);
    InitializeListHead(g_DriverStagingList);
    g_DriverHashCount = 0;
    g_DriverStagingCount = 0;
    g_DriverHashStagingActive = FALSE;
    DreamAVReleaseExclusiveLock(&g_DriverPolicyLock);
    DreamAVFreeHashChain(oldActiveFirst, oldActiveStop);
    DreamAVFreeHashChain(oldStagingFirst, oldStagingStop);
}

VOID DreamAVGetCurrentProcessPath(_Out_writes_(Cch) PWCHAR Buffer, _In_ ULONG Cch)
{
    PUNICODE_STRING name = NULL;
    ULONG chars;
    if (Cch == 0) {
        return;
    }
    Buffer[0] = L'\0';
    if (!NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &name)) ||
        name == NULL) {
        return;
    }
    if (name->Buffer != NULL) {
        chars = name->Length / sizeof(WCHAR);
        if (chars >= Cch) {
            chars = Cch - 1;
        }
        RtlCopyMemory(Buffer, name->Buffer, chars * sizeof(WCHAR));
        Buffer[chars] = L'\0';
    }
    ExFreePool(name);
}

static NTSTATUS DreamAVValidatePathInput(_In_ PDREAMAV_PATH_INPUT Input, _In_ ULONG InputLength,
                                         _Out_ PUNICODE_STRING Path)
{
    ULONG needed;
    ULONG index;
    if (Input == NULL || InputLength < (ULONG)FIELD_OFFSET(DREAMAV_PATH_INPUT, Path)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Input->PathChars == 0 || Input->PathChars >= DREAMAV_MAX_PATH_CHARS) {
        return STATUS_INVALID_PARAMETER;
    }
    needed = FIELD_OFFSET(DREAMAV_PATH_INPUT, Path) + Input->PathChars * sizeof(WCHAR);
    if (InputLength < needed) {
        return STATUS_INVALID_PARAMETER;
    }
    for (index = 0; index < Input->PathChars; index++) {
        if (Input->Path[index] == L'\0') {
            return STATUS_INVALID_PARAMETER;
        }
    }
    Path->Buffer = Input->Path;
    Path->Length = (USHORT)(Input->PathChars * sizeof(WCHAR));
    Path->MaximumLength = Path->Length;
    return STATUS_SUCCESS;
}

static NTSTATUS DreamAVValidateKeyInput(_In_ PDREAMAV_KEY_INPUT Input, _In_ ULONG InputLength,
                                        _Out_ PUNICODE_STRING Path,
                                        _Out_ PUNICODE_STRING ValuePattern)
{
    ULONG index;
    if (Input == NULL || InputLength < sizeof(DREAMAV_KEY_INPUT)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Input->PathChars == 0 || Input->PathChars >= DREAMAV_MAX_PATH_CHARS ||
        Input->ValueChars >= DREAMAV_MAX_VALUE_CHARS) {
        return STATUS_INVALID_PARAMETER;
    }
    for (index = 0; index < Input->PathChars; index++) {
        if (Input->Path[index] == L'\0') {
            return STATUS_INVALID_PARAMETER;
        }
    }
    for (index = 0; index < Input->ValueChars; index++) {
        if (Input->ValuePattern[index] == L'\0') {
            return STATUS_INVALID_PARAMETER;
        }
    }
    Path->Buffer = Input->Path;
    Path->Length = (USHORT)(Input->PathChars * sizeof(WCHAR));
    Path->MaximumLength = Path->Length;
    RtlZeroMemory(ValuePattern, sizeof(*ValuePattern));
    if (Input->ValueChars != 0) {
        ValuePattern->Buffer = Input->ValuePattern;
        ValuePattern->Length = (USHORT)(Input->ValueChars * sizeof(WCHAR));
        ValuePattern->MaximumLength = ValuePattern->Length;
    }
    return STATUS_SUCCESS;
}

static VOID DreamAVCompleteIrp(_Inout_ PIRP Irp, _In_ NTSTATUS Status, _In_ ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

/* All objects owned by this driver share one dispatch table. Never interpret
 * a storage request as a control IOCTL or a control handle as a disk. */
_Use_decl_annotations_
static NTSTATUS DreamAVDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    if (DeviceObject != g_DeviceObject) {
        return DreamAVBootDispatch(DeviceObject, Irp);
    }
    switch (IoGetCurrentIrpStackLocation(Irp)->MajorFunction) {
    case IRP_MJ_CREATE:
    case IRP_MJ_CLEANUP:
    case IRP_MJ_CLOSE:
        DreamAVCompleteIrp(Irp, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    case IRP_MJ_DEVICE_CONTROL:
        return DreamAVDeviceControl(Irp);
    default:
        DreamAVCompleteIrp(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

/* Destructive / control-plane IOCTLs that only the kernel self-protection
 * anchor process may issue while its protection is active. */
static BOOLEAN DreamAVKernelSelfGuardedControl(_In_ ULONG Code)
{
    switch (Code) {
    case DREAMAV_IOCTL_ADD_KEY:
    case DREAMAV_IOCTL_CLEAR_KEYS:
    case DREAMAV_IOCTL_ADD_PROCESS:
    case DREAMAV_IOCTL_CLEAR_PROCESSES:
    case DREAMAV_IOCTL_SET_MODE:
    case DREAMAV_IOCTL_CLEAR_EVENTS:
    case DREAMAV_IOCTL_CLEAR_HANDLE_EVENTS:
    case DREAMAV_IOCTL_SET_THREAD_GUARD:
    case DREAMAV_IOCTL_SET_BOOT_GUARD:
    case DREAMAV_IOCTL_CLEAR_BOOT_GUARD:
    case DREAMAV_IOCTL_CLEAR_BOOT_EVENTS:
    case DREAMAV_IOCTL_ADD_ALLOW_PROCESS:
    case DREAMAV_IOCTL_CLEAR_ALLOW_PROCESSES:
    case DREAMAV_IOCTL_ADD_PROTECTED_PROCESS:
    case DREAMAV_IOCTL_REMOVE_PROTECTED_PROCESS:
    case DREAMAV_IOCTL_SET_PROCESS_PPL:
    case DREAMAV_IOCTL_CLEAR_PROTECTED_PROCESSES:
    case DREAMAV_IOCTL_SET_PROTECTION_MODE:
    case DREAMAV_IOCTL_TERMINATE_PROCESS:
    case DREAMAV_IOCTL_TERMINATE_THREAD:
    case DREAMAV_IOCTL_SET_MEMORY_GUARD:
    case DREAMAV_IOCTL_SET_DRIVER_POLICY:
    case DREAMAV_IOCTL_SET_DRIVER_HASHES:
    case DREAMAV_IOCTL_BEGIN_DRIVER_HASHES:
    case DREAMAV_IOCTL_ADD_DRIVER_HASHES:
    case DREAMAV_IOCTL_COMMIT_DRIVER_HASHES:
        return TRUE;
    default:
        return FALSE;
    }
}

static NTSTATUS DreamAVDeviceControl(_Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inputLength = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outputLength = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID input = Irp->AssociatedIrp.SystemBuffer;
    PVOID output = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG_PTR information = 0;

    /* This is the control device, not a storage dispatch routine. Its handlers
     * use pageable data, push locks and PASSIVE_LEVEL-only DDIs. */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        DreamAVCompleteIrp(Irp, STATUS_INVALID_DEVICE_STATE, 0);
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (DreamAVKernelSelfGuardedControl(code) && DreamAVKernelSelfProtectionDenied()) {
        DreamAVCompleteIrp(Irp, STATUS_ACCESS_DENIED, 0);
        return STATUS_ACCESS_DENIED;
    }

    switch (code) {
    case DREAMAV_IOCTL_GET_VERSION:
        if (output == NULL || outputLength < sizeof(DREAMAV_VERSION)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            PDREAMAV_VERSION version = (PDREAMAV_VERSION)output;
            version->ProtocolVersion = DREAMAV_PROTOCOL_VERSION;
            version->DriverVersion = DREAMAV_DRIVER_VERSION;
            version->MaxKeys = DREAMAV_MAX_KEYS;
            version->MaxProcessRules = DREAMAV_MAX_PROCESS_RULES;
            version->MaxEvents = DREAMAV_MAX_EVENTS;
            information = sizeof(DREAMAV_VERSION);
        }
        break;

    case DREAMAV_IOCTL_GET_STATUS:
        if (output == NULL || outputLength < sizeof(DREAMAV_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            PDREAMAV_STATUS result = (PDREAMAV_STATUS)output;
            RtlZeroMemory(result, sizeof(*result));
            result->ProtocolVersion = DREAMAV_PROTOCOL_VERSION;
            result->DriverVersion = DREAMAV_DRIVER_VERSION;
            result->Mode = (ULONG)InterlockedCompareExchange(
                (volatile LONG *)&g_Mode, 0, 0);
            DreamAVAcquireSharedLock(&g_KeyLock);
            result->ProtectedKeys = g_KeyCount;
            DreamAVReleaseSharedLock(&g_KeyLock);
            DreamAVAcquireSharedLock(&g_ProcessLock);
            result->ProcessRules = g_ProcessRuleCount;
            DreamAVReleaseSharedLock(&g_ProcessLock);
            DreamAVAcquireSharedLock(&g_AllowLock);
            result->AllowedProcesses = g_AllowProcessCount;
            DreamAVReleaseSharedLock(&g_AllowLock);
            {
                KIRQL oldIrql;
                KeAcquireSpinLock(&g_EventLock, &oldIrql);
                result->QueuedEvents = g_EventCount;
                result->DroppedEvents = g_DroppedEvents;
                KeReleaseSpinLock(&g_EventLock, oldIrql);
            }
            result->RegistryBlocked = g_RegistryBlocked;
            result->ProcessBlocked = g_ProcessBlocked;
            information = sizeof(DREAMAV_STATUS);
        }
        break;

    case DREAMAV_IOCTL_GET_MEMORY_STATUS:
        if (output == NULL || outputLength < sizeof(DREAMAV_MEMORY_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            DreamAVGetMemoryStatus((PDREAMAV_MEMORY_STATUS)output);
            information = sizeof(DREAMAV_MEMORY_STATUS);
        }
        break;

    case DREAMAV_IOCTL_SET_MEMORY_GUARD: {
        DREAMAV_MEMORY_GUARD_INPUT guardInput;
        if (input == NULL || inputLength < sizeof(guardInput)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            RtlCopyMemory(&guardInput, input, sizeof(guardInput));
            status = DreamAVSetMemoryGuard(&guardInput);
        }
        break;
    }

    case DREAMAV_IOCTL_GET_MEMORY_GUARD:
        if (output == NULL || outputLength < sizeof(DREAMAV_MEMORY_GUARD_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            DreamAVGetMemoryGuardStatus((PDREAMAV_MEMORY_GUARD_STATUS)output);
            information = sizeof(DREAMAV_MEMORY_GUARD_STATUS);
        }
        break;

    case DREAMAV_IOCTL_SCAN_MEMORY: {
        DREAMAV_MEMORY_SCAN_INPUT scanInput;
        if (input == NULL || inputLength < sizeof(scanInput) ||
            output == NULL || outputLength < sizeof(DREAMAV_MEMORY_SCAN_OUTPUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(&scanInput, input, sizeof(scanInput));
            if (scanInput.ProcessId == 0) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                status = DreamAVMemoryScan(
                    &scanInput, (PDREAMAV_MEMORY_SCAN_OUTPUT)output);
                if (NT_SUCCESS(status)) {
                    information = sizeof(DREAMAV_MEMORY_SCAN_OUTPUT);
                }
            }
        }
        break;
    }

    case DREAMAV_IOCTL_TERMINATE_PROCESS: {
        DREAMAV_MEMORY_TERMINATE_INPUT terminateInput;
        if (input == NULL || inputLength < sizeof(terminateInput) ||
            output == NULL || outputLength < sizeof(DREAMAV_MEMORY_TERMINATE_OUTPUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(&terminateInput, input, sizeof(terminateInput));
            if (terminateInput.ProcessId == 0) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                status = DreamAVMemoryTerminate(
                    &terminateInput, (PDREAMAV_MEMORY_TERMINATE_OUTPUT)output);
                if (NT_SUCCESS(status)) {
                    information = sizeof(DREAMAV_MEMORY_TERMINATE_OUTPUT);
                }
            }
        }
        break;
    }

    case DREAMAV_IOCTL_TERMINATE_THREAD: {
        DREAMAV_THREAD_TERMINATE_INPUT terminateInput;
        if (input == NULL || inputLength < sizeof(terminateInput) ||
            output == NULL || outputLength < sizeof(DREAMAV_THREAD_TERMINATE_OUTPUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(&terminateInput, input, sizeof(terminateInput));
            if (terminateInput.ProcessId == 0 || terminateInput.ThreadId == 0) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                status = DreamAVTerminateThread(
                    &terminateInput, (PDREAMAV_THREAD_TERMINATE_OUTPUT)output);
                if (NT_SUCCESS(status)) {
                    information = sizeof(DREAMAV_THREAD_TERMINATE_OUTPUT);
                }
            }
        }
        break;
    }

    case DREAMAV_IOCTL_GET_SELF_PROTECTION:
        if (output == NULL || outputLength < sizeof(DREAMAV_SELF_PROTECTION_OUTPUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = DreamAVGetSelfProtection(
                (PDREAMAV_SELF_PROTECTION_OUTPUT)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_SELF_PROTECTION_OUTPUT);
            }
        }
        break;

    case DREAMAV_IOCTL_SET_SELF_PROTECTION: {
        DREAMAV_SELF_PROTECTION_INPUT protectionInput;
        if (input == NULL || inputLength < sizeof(protectionInput) ||
            output == NULL || outputLength < sizeof(DREAMAV_SELF_PROTECTION_OUTPUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(&protectionInput, input, sizeof(protectionInput));
            status = DreamAVSetSelfProtection(
                &protectionInput, (PDREAMAV_SELF_PROTECTION_OUTPUT)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_SELF_PROTECTION_OUTPUT);
            }
        }
        break;
    }

    case DREAMAV_IOCTL_GET_KERNEL_SELF_PROTECTION:
        if (output == NULL ||
            outputLength < sizeof(DREAMAV_KERNEL_SELF_PROTECTION_OUTPUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = DreamAVGetKernelSelfProtection(
                (PDREAMAV_KERNEL_SELF_PROTECTION_OUTPUT)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_KERNEL_SELF_PROTECTION_OUTPUT);
            }
        }
        break;

    case DREAMAV_IOCTL_SET_KERNEL_SELF_PROTECTION: {
        DREAMAV_KERNEL_SELF_PROTECTION_INPUT selfInput;
        if (input == NULL || inputLength < sizeof(selfInput) ||
            output == NULL ||
            outputLength < sizeof(DREAMAV_KERNEL_SELF_PROTECTION_OUTPUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(&selfInput, input, sizeof(selfInput));
            status = DreamAVSetKernelSelfProtection(
                &selfInput, (PDREAMAV_KERNEL_SELF_PROTECTION_OUTPUT)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_KERNEL_SELF_PROTECTION_OUTPUT);
            }
        }
        break;
    }

    case DREAMAV_IOCTL_GET_PROTECTION_STATUS:
        if (output == NULL || outputLength < sizeof(DREAMAV_PROTECTION_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            DreamAVGetProtectionStatus((PDREAMAV_PROTECTION_STATUS)output);
            information = sizeof(DREAMAV_PROTECTION_STATUS);
        }
        break;

    case DREAMAV_IOCTL_ADD_PROTECTED_PROCESS:
        if (input == NULL || inputLength < sizeof(DREAMAV_PROCESS_ID_INPUT) ||
            ((PDREAMAV_PROCESS_ID_INPUT)input)->ProcessId == 0) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = DreamAVAddProtectedProcess(
                (HANDLE)(ULONG_PTR)((PDREAMAV_PROCESS_ID_INPUT)input)->ProcessId);
        }
        break;

    case DREAMAV_IOCTL_REMOVE_PROTECTED_PROCESS:
        if (input == NULL || inputLength < sizeof(DREAMAV_PROCESS_ID_INPUT) ||
            ((PDREAMAV_PROCESS_ID_INPUT)input)->ProcessId == 0) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = DreamAVRemoveProtectedProcessById(
                (HANDLE)(ULONG_PTR)((PDREAMAV_PROCESS_ID_INPUT)input)->ProcessId);
        }
        break;

    case DREAMAV_IOCTL_GET_PROCESS_PPL: {
        DREAMAV_PROCESS_ID_INPUT pplIdInput;
        if (input == NULL || inputLength < sizeof(pplIdInput) ||
            output == NULL || outputLength < sizeof(DREAMAV_PROCESS_PPL_OUTPUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(&pplIdInput, input, sizeof(pplIdInput));
            status = DreamAVGetProcessPpl(
                &pplIdInput, (PDREAMAV_PROCESS_PPL_OUTPUT)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_PROCESS_PPL_OUTPUT);
            }
        }
        break;
    }

    case DREAMAV_IOCTL_SET_PROCESS_PPL: {
        DREAMAV_PROCESS_PPL_INPUT pplInput;
        if (input == NULL || inputLength < sizeof(pplInput) ||
            output == NULL || outputLength < sizeof(DREAMAV_PROCESS_PPL_OUTPUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(&pplInput, input, sizeof(pplInput));
            status = DreamAVSetProcessPpl(
                &pplInput, (PDREAMAV_PROCESS_PPL_OUTPUT)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_PROCESS_PPL_OUTPUT);
            }
        }
        break;
    }

    case DREAMAV_IOCTL_CLEAR_PROTECTED_PROCESSES:
        DreamAVClearProtectedProcesses();
        break;

    case DREAMAV_IOCTL_SET_PROTECTION_MODE:
        if (input == NULL || inputLength < sizeof(DREAMAV_MODE_INPUT)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = DreamAVSetProtectionMode(((PDREAMAV_MODE_INPUT)input)->Mode);
        }
        break;

    case DREAMAV_IOCTL_GET_IMAGE_AUDIT_STATUS:
        if (output == NULL || outputLength < sizeof(DREAMAV_IMAGE_AUDIT_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            DreamAVGetImageAuditStatus((PDREAMAV_IMAGE_AUDIT_STATUS)output);
            information = sizeof(DREAMAV_IMAGE_AUDIT_STATUS);
        }
        break;

    case DREAMAV_IOCTL_GET_IMAGE_EVENT:
        if (output == NULL || outputLength < sizeof(DREAMAV_IMAGE_EVENT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = DreamAVImageQueuePop((PDREAMAV_IMAGE_EVENT)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_IMAGE_EVENT);
            }
        }
        break;

    case DREAMAV_IOCTL_GET_PROCESS_AUDIT_STATUS:
        if (output == NULL || outputLength < sizeof(DREAMAV_PROCESS_AUDIT_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            DreamAVGetProcessAuditStatus((PDREAMAV_PROCESS_AUDIT_STATUS)output);
            information = sizeof(DREAMAV_PROCESS_AUDIT_STATUS);
        }
        break;

    case DREAMAV_IOCTL_GET_PROCESS_EVENT:
        if (output == NULL || outputLength < sizeof(DREAMAV_PROCESS_EVENT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = DreamAVProcessQueuePop((PDREAMAV_PROCESS_EVENT)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_PROCESS_EVENT);
            }
        }
        break;

    case DREAMAV_IOCTL_CLEAR_PROCESS_EVENTS:
        DreamAVProcessQueueClear();
        break;

    case DREAMAV_IOCTL_GET_THREAD_AUDIT_STATUS:
        if (output == NULL || outputLength < sizeof(DREAMAV_THREAD_AUDIT_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            DreamAVGetThreadAuditStatus((PDREAMAV_THREAD_AUDIT_STATUS)output);
            information = sizeof(DREAMAV_THREAD_AUDIT_STATUS);
        }
        break;

    case DREAMAV_IOCTL_GET_THREAD_EVENT:
        if (output == NULL || outputLength < sizeof(DREAMAV_THREAD_EVENT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = DreamAVThreadQueuePop((PDREAMAV_THREAD_EVENT)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_THREAD_EVENT);
            }
        }
        break;

    case DREAMAV_IOCTL_GET_THREAD_EVENT_V2:
        if (output == NULL || outputLength < sizeof(DREAMAV_THREAD_EVENT_V2)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = DreamAVThreadQueuePopV2((PDREAMAV_THREAD_EVENT_V2)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_THREAD_EVENT_V2);
            }
        }
        break;

    case DREAMAV_IOCTL_GET_HANDLE_AUDIT_STATUS:
        if (output == NULL || outputLength < sizeof(DREAMAV_HANDLE_AUDIT_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            DreamAVGetHandleAuditStatus((PDREAMAV_HANDLE_AUDIT_STATUS)output);
            information = sizeof(DREAMAV_HANDLE_AUDIT_STATUS);
        }
        break;

    case DREAMAV_IOCTL_GET_HANDLE_EVENT:
        if (output == NULL || outputLength < sizeof(DREAMAV_HANDLE_EVENT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = DreamAVHandleEventQueuePop((PDREAMAV_HANDLE_EVENT)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_HANDLE_EVENT);
            }
        }
        break;

    case DREAMAV_IOCTL_CLEAR_HANDLE_EVENTS:
        DreamAVHandleEventQueueClear();
        break;

    case DREAMAV_IOCTL_SET_THREAD_GUARD:
        if (input == NULL || inputLength < sizeof(DREAMAV_THREAD_GUARD_INPUT)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = DreamAVSetThreadGuard((const DREAMAV_THREAD_GUARD_INPUT *)input);
        }
        break;

    case DREAMAV_IOCTL_GET_THREAD_GUARD:
        if (output == NULL || outputLength < sizeof(DREAMAV_THREAD_GUARD_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            DreamAVGetThreadGuardStatus((PDREAMAV_THREAD_GUARD_STATUS)output);
            information = sizeof(DREAMAV_THREAD_GUARD_STATUS);
        }
        break;

    case DREAMAV_IOCTL_SET_MODE:
        if (input == NULL || inputLength < sizeof(DREAMAV_MODE_INPUT)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            PDREAMAV_MODE_INPUT mode = (PDREAMAV_MODE_INPUT)input;
            if (mode->Mode != DREAMAV_MODE_MONITOR && mode->Mode != DREAMAV_MODE_BLOCK) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                InterlockedExchange((volatile LONG *)&g_Mode, (LONG)mode->Mode);
            }
        }
        break;

    case DREAMAV_IOCTL_ADD_KEY: {
        UNICODE_STRING path;
        UNICODE_STRING valuePattern;
        status = DreamAVValidateKeyInput((PDREAMAV_KEY_INPUT)input, inputLength,
                                         &path, &valuePattern);
        if (NT_SUCCESS(status)) {
            status = DreamAVAddKey(&path, ((PDREAMAV_KEY_INPUT)input)->Flags,
                                   &valuePattern);
        }
        break;
    }

    case DREAMAV_IOCTL_CLEAR_KEYS:
        DreamAVClearKeys();
        break;

    case DREAMAV_IOCTL_ADD_PROCESS: {
        UNICODE_STRING path;
        status = DreamAVValidatePathInput((PDREAMAV_PATH_INPUT)input, inputLength, &path);
        if (NT_SUCCESS(status)) {
            status = DreamAVAddProcessRule(&path);
        }
        break;
    }

    case DREAMAV_IOCTL_CLEAR_PROCESSES:
        DreamAVClearProcessRules();
        break;

    case DREAMAV_IOCTL_ADD_ALLOW_PROCESS: {
        UNICODE_STRING path;
        status = DreamAVValidatePathInput((PDREAMAV_PATH_INPUT)input, inputLength, &path);
        if (NT_SUCCESS(status)) {
            status = DreamAVAddAllowProcess(&path);
        }
        break;
    }

    case DREAMAV_IOCTL_CLEAR_ALLOW_PROCESSES:
        DreamAVClearAllowProcesses();
        break;

    case DREAMAV_IOCTL_GET_EVENT:
        if (output == NULL || outputLength < sizeof(DREAMAV_EVENT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        /* METHOD_BUFFERED already gives us a writable system buffer. Don't
         * require a second nonpaged allocation just to drain the queue. */
        status = DreamAVQueuePop((PDREAMAV_EVENT)output);
        if (NT_SUCCESS(status)) {
            information = sizeof(DREAMAV_EVENT);
        }
        break;

    case DREAMAV_IOCTL_CLEAR_EVENTS:
        DreamAVQueueClear();
        break;

    case DREAMAV_IOCTL_SET_DRIVER_POLICY:
        status = DreamAVSetDriverPolicy(
            (const DREAMAV_DRIVER_POLICY_INPUT *)input, inputLength);
        break;

    case DREAMAV_IOCTL_SET_DRIVER_HASHES:
        status = DreamAVSetDriverHashes(
            (const DREAMAV_DRIVER_HASH_INPUT *)input, inputLength);
        break;

    case DREAMAV_IOCTL_BEGIN_DRIVER_HASHES:
        status = DreamAVBeginDriverHashes(
            (const DREAMAV_DRIVER_HASH_BEGIN_INPUT *)input, inputLength);
        break;

    case DREAMAV_IOCTL_ADD_DRIVER_HASHES:
        status = DreamAVAddDriverHashes(
            (const DREAMAV_DRIVER_HASH_BATCH_INPUT *)input, inputLength);
        break;

    case DREAMAV_IOCTL_COMMIT_DRIVER_HASHES:
        status = DreamAVCommitDriverHashes();
        break;

    case DREAMAV_IOCTL_GET_DRIVER_POLICY:
        if (output == NULL || outputLength < sizeof(DREAMAV_DRIVER_POLICY_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            DreamAVGetDriverPolicyStatus((PDREAMAV_DRIVER_POLICY_STATUS)output);
            information = sizeof(DREAMAV_DRIVER_POLICY_STATUS);
        }
        break;

    case DREAMAV_IOCTL_SET_BOOT_GUARD: {
        DREAMAV_BOOT_GUARD_INPUT bootInput;
        if (input == NULL || inputLength < sizeof(bootInput) ||
            output == NULL || outputLength < sizeof(DREAMAV_BOOT_GUARD_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlCopyMemory(&bootInput, input, sizeof(bootInput));
            status = DreamAVBootGuardSet(&bootInput,
                                         (PDREAMAV_BOOT_GUARD_STATUS)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_BOOT_GUARD_STATUS);
            }
        }
        break;
    }

    case DREAMAV_IOCTL_GET_BOOT_GUARD:
        if (output == NULL || outputLength < sizeof(DREAMAV_BOOT_GUARD_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = DreamAVBootGuardGet((PDREAMAV_BOOT_GUARD_STATUS)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_BOOT_GUARD_STATUS);
            }
        }
        break;

    case DREAMAV_IOCTL_CLEAR_BOOT_GUARD:
        status = DreamAVBootGuardClear();
        if (NT_SUCCESS(status) && output != NULL &&
            outputLength >= sizeof(DREAMAV_BOOT_GUARD_STATUS)) {
            status = DreamAVBootGuardGet((PDREAMAV_BOOT_GUARD_STATUS)output);
            if (NT_SUCCESS(status)) {
                information = sizeof(DREAMAV_BOOT_GUARD_STATUS);
            }
        }
        break;

    case DREAMAV_IOCTL_GET_BOOT_EVENT: {
        DREAMAV_BOOT_EVENT event;
        ULONG remaining = 0;
        if (output == NULL || outputLength < sizeof(event)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = DreamAVBootGuardPopEvent(&event, &remaining);
            if (NT_SUCCESS(status)) {
                RtlCopyMemory(output, &event, sizeof(event));
                information = sizeof(event);
            }
        }
        break;
    }

    case DREAMAV_IOCTL_CLEAR_BOOT_EVENTS:
        DreamAVBootGuardClearEvents();
        break;

    case DREAMAV_IOCTL_SHRED_FILE:
        /* Do not pass aliased METHOD_BUFFERED input/output to legacy code. */
        status = STATUS_NOT_SUPPORTED;
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    DreamAVCompleteIrp(Irp, status, information);
    return status;
}

static VOID DreamAVUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    /* Also used for DriverEntry rollback. A failed IoCreateSymbolicLink
     * may mean the name belongs to someone else; never delete that link. */
    if (g_SymbolicLinkCreated) {
        IoDeleteSymbolicLink(&g_SymbolicLinkName);
        g_SymbolicLinkCreated = FALSE;
    }

    /* Unregister all producers before freeing state shared by callbacks. */
    DreamAVThreadAuditShutdown();
    DreamAVImageAuditShutdown();
    DreamAVObjectShutdown();
    DreamAVProcessShutdown();
    DreamAVRegistryShutdown();

    DreamAVBootGuardShutdown();
    DreamAVProcessQueueClear();
    DreamAVKernelSelfProtectionShutdown();
    DreamAVProcessPplShutdown();
    DreamAVClearProtectedProcesses();
    DreamAVClearProcessRules();
    DreamAVClearAllowProcesses();
    DreamAVClearKeys();
    DreamAVClearDriverHashes();
    DreamAVQueueDrain();

    if (g_DeviceObject != NULL) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
    }
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNREFERENCED_PARAMETER(RegistryPath);

    ExInitializePushLock(&g_KeyLock);
    ExInitializePushLock(&g_ProcessLock);
    ExInitializePushLock(&g_AllowLock);
    ExInitializePushLock(&g_ProtectedProcessLock);
    ExInitializePushLock(&g_DriverPolicyLock);
    InitializeListHead(&g_DriverHashListHeadA);
    InitializeListHead(&g_DriverHashListHeadB);
    InitializeListHead(&g_KeyList);
    InitializeListHead(&g_ProcessList);
    InitializeListHead(&g_AllowList);
    InitializeListHead(&g_ProtectedProcessList);
    KeInitializeSpinLock(&g_EventLock);
    InitializeListHead(&g_EventList);

    RtlInitUnicodeString(&g_DeviceName, DREAMAV_DEVICE_NAME);
    RtlInitUnicodeString(&g_SymbolicLinkName, DREAMAV_SYMLINK_NAME);
    status = DreamAVQueueInitialize();
    if (!NT_SUCCESS(status)) {
        return status;
    }
    DreamAVHandleAuditInitialize();
    DreamAVBootGuardInitialize(DriverObject);

    /* Route every storage major; the control object still has an allowlist. */
    {
        ULONG major;
        for (major = 0; major <= IRP_MJ_MAXIMUM_FUNCTION; ++major) {
            DriverObject->MajorFunction[major] = DreamAVDispatch;
        }
    }
    DriverObject->DriverUnload = DreamAVUnload;
    DreamAVKernelSelfProtectionInitialize();
    DreamAVProcessPplInitialize();

    status = IoCreateDeviceSecure(DriverObject, 0, &g_DeviceName, FILE_DEVICE_UNKNOWN,
                                  FILE_DEVICE_SECURE_OPEN, FALSE,
                                  &DreamAVDeviceSddl, &g_DeviceClassGuid,
                                  &g_DeviceObject);
    if (!NT_SUCCESS(status)) {
        g_DeviceObject = NULL;
        goto Fail;
    }
    g_DeviceObject->Flags |= DO_BUFFERED_IO;

    status = DreamAVRegistryInitialize();
    if (!NT_SUCCESS(status)) {
        goto Fail;
    }
    status = DreamAVProcessInitialize();
    if (!NT_SUCCESS(status)) {
        goto Fail;
    }
    status = DreamAVObjectInitialize();
    if (!NT_SUCCESS(status)) {
        goto Fail;
    }
    DreamAVImageAuditInitialize();
    DreamAVThreadAuditInitialize();

    /* Publish only once all dispatch dependencies are initialized. */
    status = IoCreateSymbolicLink(&g_SymbolicLinkName, &g_DeviceName);
    if (!NT_SUCCESS(status)) {
        goto Fail;
    }
    g_SymbolicLinkCreated = TRUE;
    g_DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;

Fail:
    DreamAVUnload(DriverObject);
    return status;
}
