/* Bounded, non-blocking event queue used by registry and process callbacks. */
#include "Driver.h"
/* ExAllocatePoolWithTag 仍在用：ExAllocatePool2 只在 Windows 10 2004+ 导出，
 * 会让驱动在更早的 Win10（1507~1909）上因缺导入而无法加载。 */
#pragma warning(disable: 4996)


static KSPIN_LOCK g_ProcessEventLock;

typedef struct _DREAMAV_EVENT_ENTRY {
    LIST_ENTRY List;
    DREAMAV_EVENT Event;
} DREAMAV_EVENT_ENTRY, *PDREAMAV_EVENT_ENTRY;

static ULONG DreamAVCopyUnicode(_Out_writes_(Cch) PWCHAR Destination, _In_ ULONG Cch,
                                _In_opt_ PCUNICODE_STRING Source)
{
    ULONG chars = 0;
    if (Cch == 0) {
        return 0;
    }
    if (Source != NULL && Source->Buffer != NULL) {
        chars = Source->Length / sizeof(WCHAR);
        if (chars >= Cch) {
            chars = Cch - 1;
        }
        if (chars != 0) {
            RtlCopyMemory(Destination, Source->Buffer, chars * sizeof(WCHAR));
        }
    }
    Destination[chars] = L'\0';
    return chars;
}

NTSTATUS DreamAVQueueInitialize(VOID)
{
    KeInitializeSpinLock(&g_ProcessEventLock);
    return STATUS_SUCCESS;
}

VOID DreamAVQueueEvent(_In_ ULONG Type, _In_ ULONG Action, _In_ ULONG ProcessId,
                       _In_ ULONG ParentProcessId, _In_opt_ PCUNICODE_STRING ProcessPath,
                       _In_opt_ PCUNICODE_STRING KeyPath,
                       _In_opt_ PCUNICODE_STRING ValueName)
{
    PDREAMAV_EVENT_ENTRY entry;
    KIRQL oldIrql;

    entry = (PDREAMAV_EVENT_ENTRY)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*entry), DREAMAV_TAG);
    if (entry == NULL) {
        InterlockedIncrement(&g_DroppedEvents);
        return;
    }
    RtlZeroMemory(entry, sizeof(*entry));
    entry->Event.Size = sizeof(DREAMAV_EVENT);
    entry->Event.Type = Type;
    entry->Event.Action = Action;
    entry->Event.ProcessId = ProcessId;
    entry->Event.ParentProcessId = ParentProcessId;
    KeQuerySystemTimePrecise(&entry->Event.Time);
    DreamAVCopyUnicode(entry->Event.ProcessPath, RTL_NUMBER_OF(entry->Event.ProcessPath),
                       ProcessPath);
    DreamAVCopyUnicode(entry->Event.KeyPath, RTL_NUMBER_OF(entry->Event.KeyPath), KeyPath);
    entry->Event.ValueChars = DreamAVCopyUnicode(entry->Event.ValueName,
                                                 RTL_NUMBER_OF(entry->Event.ValueName),
                                                 ValueName);

    KeAcquireSpinLock(&g_EventLock, &oldIrql);
    if (g_EventCount >= DREAMAV_MAX_EVENTS) {
        KeReleaseSpinLock(&g_EventLock, oldIrql);
        ExFreePoolWithTag(entry, DREAMAV_TAG);
        InterlockedIncrement(&g_DroppedEvents);
        return;
    }
    InsertTailList(&g_EventList, &entry->List);
    g_EventCount++;
    KeReleaseSpinLock(&g_EventLock, oldIrql);
}

NTSTATUS DreamAVQueuePop(_Out_ PDREAMAV_EVENT Event)
{
    PDREAMAV_EVENT_ENTRY entry;
    KIRQL oldIrql;
    NTSTATUS status;

    RtlZeroMemory(Event, sizeof(*Event));
    KeAcquireSpinLock(&g_EventLock, &oldIrql);
    if (IsListEmpty(&g_EventList)) {
        KeReleaseSpinLock(&g_EventLock, oldIrql);
        return STATUS_NO_MORE_ENTRIES;
    }
    entry = CONTAINING_RECORD(RemoveHeadList(&g_EventList), DREAMAV_EVENT_ENTRY, List);
    g_EventCount--;
    KeReleaseSpinLock(&g_EventLock, oldIrql);

    RtlCopyMemory(Event, &entry->Event, sizeof(*Event));
    ExFreePoolWithTag(entry, DREAMAV_TAG);
    status = STATUS_SUCCESS;
    return status;
}

static VOID DreamAVQueueDrainInternal(_In_ BOOLEAN ResetCounters)
{
    LIST_ENTRY removed;
    KIRQL oldIrql;
    InitializeListHead(&removed);

    KeAcquireSpinLock(&g_EventLock, &oldIrql);
    /* Transfer ownership in constant time at DISPATCH_LEVEL. Re-anchor both
     * ends (including a single-node queue) before publishing the empty list. */
    if (!IsListEmpty(&g_EventList)) {
        removed = g_EventList;
        removed.Flink->Blink = &removed;
        removed.Blink->Flink = &removed;
        InitializeListHead(&g_EventList);
    }
    g_EventCount = 0;
    if (ResetCounters) {
        InterlockedExchange(&g_DroppedEvents, 0);
    }
    KeReleaseSpinLock(&g_EventLock, oldIrql);

    while (!IsListEmpty(&removed)) {
        PDREAMAV_EVENT_ENTRY entry =
            CONTAINING_RECORD(RemoveHeadList(&removed), DREAMAV_EVENT_ENTRY, List);
        ExFreePoolWithTag(entry, DREAMAV_TAG);
    }
}

VOID DreamAVQueueClear(VOID)
{
    DreamAVQueueDrainInternal(FALSE);
}

VOID DreamAVQueueDrain(VOID)
{
    DreamAVQueueDrainInternal(TRUE);
}

static DREAMAV_IMAGE_EVENT g_ImageEvents[DREAMAV_MAX_IMAGE_EVENTS];
static KSPIN_LOCK g_ImageLock;
static ULONG g_ImageHead;
static ULONG g_ImageCount;
static ULONG g_ImageDropped;
static NTSTATUS g_ImageCallbackStatus = STATUS_DEVICE_NOT_READY;
static BOOLEAN g_ImageCallbackRegistered;

/* -------------------------------------------------------------------------
 * 0.17.0 process command-line callback telemetry.
 *
 * Capture potentially pageable strings into a nonpaged event first. Only
 * the fixed-size copy to the static ring runs under the spin lock.
 * ------------------------------------------------------------------------- */
static DREAMAV_PROCESS_EVENT g_ProcessEvents[DREAMAV_MAX_PROCESS_EVENTS];
static ULONG g_ProcessEventHead;
static ULONG g_ProcessEventCount;
/* Publish the counters and ring occupancy together under g_ProcessEventLock. */
static ULONG g_ProcessEventDropped;
static ULONG g_ProcessAuditObserved;
static ULONG g_ProcessAuditBlocked;

static ULONG DreamAVCopyFixedUnicode(_Out_writes_(Cch) PWCHAR Destination,
                                     _In_ ULONG Cch,
                                     _In_opt_ PCUNICODE_STRING Source,
                                     _Out_ PBOOLEAN Truncated)
{
    ULONG chars = 0;
    *Truncated = FALSE;
    if (Cch == 0) {
        return 0;
    }
    Destination[0] = L'\0';
    if (Source == NULL || Source->Buffer == NULL || Source->Length == 0) {
        return 0;
    }
    chars = Source->Length / sizeof(WCHAR);
    if (chars >= Cch) {
        chars = Cch - 1;
        *Truncated = TRUE;
    }
    if (chars != 0) {
        RtlCopyMemory(Destination, Source->Buffer, chars * sizeof(WCHAR));
    }
    Destination[chars] = L'\0';
    return chars;
}

VOID DreamAVProcessQueuePush(_In_ ULONG Action, _In_ ULONG ProcessId,
                             _In_ ULONG ParentProcessId,
                             _In_opt_ PCUNICODE_STRING ProcessPath,
                             _In_opt_ PCUNICODE_STRING CommandLine,
                             _In_ ULONG ExtraFlags)
{
    KIRQL oldIrql;
    BOOLEAN truncated;
    PDREAMAV_PROCESS_EVENT event;
    ULONG tail;

    event = (PDREAMAV_PROCESS_EVENT)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(DREAMAV_PROCESS_EVENT), DREAMAV_TAG);
    /* 进程回调运行在 PASSIVE_LEVEL；先在锁外完成可能访问分页内存的字符串
     * 拷贝与时间查询，避免自旋锁抬高 IRQL 后读取可分页缓冲区导致蓝屏。
     * 大事件结构走池分配，避免在进程创建回调里占用约 4KB 内核栈。 */
    if (event != NULL) {
        RtlZeroMemory(event, sizeof(*event));
        event->Size = sizeof(*event);
        event->Action = Action;
        event->ProcessId = ProcessId;
        event->ParentProcessId = ParentProcessId;
        event->Flags = ExtraFlags;
        KeQuerySystemTimePrecise(&event->Time);
        event->ImageChars = DreamAVCopyFixedUnicode(
            event->ProcessPath, RTL_NUMBER_OF(event->ProcessPath), ProcessPath, &truncated);
        if (truncated) {
            event->Flags |= DREAMAV_PROCESS_FLAG_PATH_TRUNCATED;
        }
        event->CommandChars = DreamAVCopyFixedUnicode(
            event->CommandLine, RTL_NUMBER_OF(event->CommandLine), CommandLine, &truncated);
        if (truncated) {
            event->Flags |= DREAMAV_PROCESS_FLAG_COMMAND_TRUNCATED;
        }
    }

    KeAcquireSpinLock(&g_ProcessEventLock, &oldIrql);
    /* The callback already observed the creation even if its record was lost. */
    if ((ExtraFlags & DREAMAV_PROCESS_FLAG_EXIT) == 0) {
        g_ProcessAuditObserved++;
        if (Action == DREAMAV_ACTION_BLOCKED) {
            g_ProcessAuditBlocked++;
        }
    }
    if (event == NULL) {
        g_ProcessEventDropped++;
        KeReleaseSpinLock(&g_ProcessEventLock, oldIrql);
        return;
    }
    /* 队列满时覆盖最旧事件而不是丢弃新事件：恶意进程爆发创建时保留最新
     * 遥测，避免攻击者用空进程刷满队列把后续真实行为挤出窗口。 */
    if (g_ProcessEventCount >= DREAMAV_MAX_PROCESS_EVENTS) {
        g_ProcessEventHead = (g_ProcessEventHead + 1) % DREAMAV_MAX_PROCESS_EVENTS;
        g_ProcessEventCount--;
        g_ProcessEventDropped++;
    }
    tail = (g_ProcessEventHead + g_ProcessEventCount) % DREAMAV_MAX_PROCESS_EVENTS;
    RtlCopyMemory(&g_ProcessEvents[tail], event, sizeof(*event));
    g_ProcessEventCount++;
    KeReleaseSpinLock(&g_ProcessEventLock, oldIrql);
    ExFreePoolWithTag(event, DREAMAV_TAG);
}

VOID DreamAVGetProcessAuditStatus(_Out_ PDREAMAV_PROCESS_AUDIT_STATUS Status)
{
    KIRQL oldIrql;
    RtlZeroMemory(Status, sizeof(*Status));
    Status->CallbackRegistered = g_ProcessRegistered ? 1u : 0u;
    Status->CallbackStatus = g_ProcessRegistered ? (ULONG)STATUS_SUCCESS
                                                 : (ULONG)STATUS_DEVICE_NOT_READY;
    Status->MaxEvents = DREAMAV_MAX_PROCESS_EVENTS;
    KeAcquireSpinLock(&g_ProcessEventLock, &oldIrql);
    Status->TotalObserved = g_ProcessAuditObserved;
    Status->TotalBlocked = g_ProcessAuditBlocked;
    Status->QueuedEvents = g_ProcessEventCount;
    Status->DroppedEvents = g_ProcessEventDropped;
    KeReleaseSpinLock(&g_ProcessEventLock, oldIrql);
}

NTSTATUS DreamAVProcessQueuePop(_Out_ PDREAMAV_PROCESS_EVENT Event)
{
    KIRQL oldIrql;
    RtlZeroMemory(Event, sizeof(*Event));
    if (!g_ProcessRegistered) {
        return STATUS_DEVICE_NOT_READY;
    }
    KeAcquireSpinLock(&g_ProcessEventLock, &oldIrql);
    if (g_ProcessEventCount == 0) {
        KeReleaseSpinLock(&g_ProcessEventLock, oldIrql);
        return STATUS_NO_MORE_ENTRIES;
    }
    RtlCopyMemory(Event, &g_ProcessEvents[g_ProcessEventHead], sizeof(*Event));
    g_ProcessEventHead = (g_ProcessEventHead + 1) % DREAMAV_MAX_PROCESS_EVENTS;
    g_ProcessEventCount--;
    KeReleaseSpinLock(&g_ProcessEventLock, oldIrql);
    return STATUS_SUCCESS;
}

VOID DreamAVProcessQueueClear(VOID)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ProcessEventLock, &oldIrql);
    g_ProcessEventHead = 0;
    g_ProcessEventCount = 0;
    KeReleaseSpinLock(&g_ProcessEventLock, oldIrql);
}

static VOID DreamAVImageNotify(_In_opt_ PUNICODE_STRING FullImageName,
                               _In_ HANDLE ProcessId, _In_ PIMAGE_INFO ImageInfo)
{
    PDREAMAV_IMAGE_EVENT event;
    KIRQL oldIrql;
    UNREFERENCED_PARAMETER(ProcessId);
    if (!ImageInfo->SystemModeImage) {
        return;
    }

    event = (PDREAMAV_IMAGE_EVENT)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(DREAMAV_IMAGE_EVENT), DREAMAV_TAG);
    if (event != NULL) {
        RtlZeroMemory(event, sizeof(*event));
        event->PathChars = DreamAVCopyUnicode(event->ImagePath, RTL_NUMBER_OF(event->ImagePath),
                                              FullImageName);
        if (FullImageName != NULL && FullImageName->Buffer != NULL &&
            FullImageName->Length / sizeof(WCHAR) > event->PathChars) {
            event->Flags = DREAMAV_IMAGE_PATH_TRUNCATED;
        }
        KeQuerySystemTimePrecise(&event->Time);
    }

    KeAcquireSpinLock(&g_ImageLock, &oldIrql);
    if (event == NULL || g_ImageCount == DREAMAV_MAX_IMAGE_EVENTS) {
        g_ImageDropped++;
    } else {
        ULONG tail = (g_ImageHead + g_ImageCount) % DREAMAV_MAX_IMAGE_EVENTS;
        RtlCopyMemory(&g_ImageEvents[tail], event, sizeof(*event));
        g_ImageCount++;
    }
    KeReleaseSpinLock(&g_ImageLock, oldIrql);
    if (event != NULL) {
        ExFreePoolWithTag(event, DREAMAV_TAG);
    }
}

VOID DreamAVImageAuditInitialize(VOID)
{
    KeInitializeSpinLock(&g_ImageLock);
    g_ImageCallbackStatus = PsSetLoadImageNotifyRoutine(DreamAVImageNotify);
    g_ImageCallbackRegistered = NT_SUCCESS(g_ImageCallbackStatus);
}

VOID DreamAVImageAuditShutdown(VOID)
{
    if (g_ImageCallbackRegistered) {
        (VOID)PsRemoveLoadImageNotifyRoutine(DreamAVImageNotify);
        g_ImageCallbackRegistered = FALSE;
    }
}

VOID DreamAVGetImageAuditStatus(_Out_ PDREAMAV_IMAGE_AUDIT_STATUS Status)
{
    KIRQL oldIrql;
    Status->CallbackRegistered = g_ImageCallbackRegistered ? 1u : 0u;
    Status->CallbackStatus = (ULONG)g_ImageCallbackStatus;
    Status->MaxEvents = DREAMAV_MAX_IMAGE_EVENTS;
    KeAcquireSpinLock(&g_ImageLock, &oldIrql);
    Status->QueuedEvents = g_ImageCount;
    Status->DroppedEvents = g_ImageDropped;
    KeReleaseSpinLock(&g_ImageLock, oldIrql);
}

NTSTATUS DreamAVImageQueuePop(_Out_ PDREAMAV_IMAGE_EVENT Event)
{
    KIRQL oldIrql;
    RtlZeroMemory(Event, sizeof(*Event));
    if (!g_ImageCallbackRegistered) {
        return g_ImageCallbackStatus;
    }
    KeAcquireSpinLock(&g_ImageLock, &oldIrql);
    if (g_ImageCount == 0) {
        KeReleaseSpinLock(&g_ImageLock, oldIrql);
        return STATUS_NO_MORE_ENTRIES;
    }
    RtlCopyMemory(Event, &g_ImageEvents[g_ImageHead], sizeof(*Event));
    g_ImageHead = (g_ImageHead + 1) % DREAMAV_MAX_IMAGE_EVENTS;
    g_ImageCount--;
    KeReleaseSpinLock(&g_ImageLock, oldIrql);
    return STATUS_SUCCESS;
}

static DREAMAV_THREAD_EVENT_V2 g_ThreadEvents[DREAMAV_MAX_THREAD_EVENTS];
static KSPIN_LOCK g_ThreadLock;
static ULONG g_ThreadHead;
static ULONG g_ThreadCount;
static ULONG g_ThreadDropped;
static NTSTATUS g_ThreadCallbackStatus = STATUS_DEVICE_NOT_READY;
static BOOLEAN g_ThreadCallbackRegistered;
static volatile LONG g_ThreadGuardEnabled = DREAMAV_THREAD_GUARD_DISABLED;
static volatile LONG g_ThreadHandlesReduced;
static volatile LONG g_RemoteThreadsObserved = 0;
static volatile LONG g_CrossProcessHandleReduced = 0;

static VOID DreamAVThreadNotify(_In_ HANDLE ProcessId, _In_ HANDLE ThreadId,
                                _In_ BOOLEAN Create)
{
    DREAMAV_THREAD_EVENT_V2 event;
    KIRQL oldIrql;
    ULONG tail;
    ULONG processId = (ULONG)(ULONG_PTR)ProcessId;
    ULONG creatorProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    ULONG creatorThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();

    RtlZeroMemory(&event, sizeof(event));
    KeQuerySystemTimePrecise(&event.Time);
    event.ProcessId = processId;
    event.ThreadId = (ULONG)(ULONG_PTR)ThreadId;
    event.Created = Create ? 1u : 0u;
    if (Create) {
        event.CreatorProcessId = creatorProcessId;
        event.CreatorThreadId = creatorThreadId;
        if (processId != creatorProcessId) {
            event.Flags |= DREAMAV_THREAD_FLAG_REMOTE_CREATE;
            if (creatorProcessId == 4u) {
                event.Flags |= DREAMAV_THREAD_FLAG_SYSTEM_CREATOR;
            }
            InterlockedIncrement(&g_RemoteThreadsObserved);
        }
    }

    KeAcquireSpinLock(&g_ThreadLock, &oldIrql);
    if (g_ThreadCount == DREAMAV_MAX_THREAD_EVENTS) {
        g_ThreadDropped++;
    } else {
        tail = (g_ThreadHead + g_ThreadCount) % DREAMAV_MAX_THREAD_EVENTS;
        RtlCopyMemory(&g_ThreadEvents[tail], &event, sizeof(event));
        g_ThreadCount++;
    }
    KeReleaseSpinLock(&g_ThreadLock, oldIrql);
}

VOID DreamAVThreadAuditInitialize(VOID)
{
    KeInitializeSpinLock(&g_ThreadLock);
    g_ThreadHead = 0;
    g_ThreadCount = 0;
    g_ThreadDropped = 0;
    g_ThreadCallbackStatus = PsSetCreateThreadNotifyRoutine(DreamAVThreadNotify);
    g_ThreadCallbackRegistered = NT_SUCCESS(g_ThreadCallbackStatus);
}

VOID DreamAVThreadAuditShutdown(VOID)
{
    if (g_ThreadCallbackRegistered) {
        g_ThreadCallbackStatus = PsRemoveCreateThreadNotifyRoutine(DreamAVThreadNotify);
        if (NT_SUCCESS(g_ThreadCallbackStatus)) {
            g_ThreadCallbackRegistered = FALSE;
        }
    }
}

VOID DreamAVGetThreadAuditStatus(_Out_ PDREAMAV_THREAD_AUDIT_STATUS Status)
{
    KIRQL oldIrql;
    Status->CallbackRegistered = g_ThreadCallbackRegistered ? 1u : 0u;
    Status->CallbackStatus = (ULONG)g_ThreadCallbackStatus;
    Status->MaxEvents = DREAMAV_MAX_THREAD_EVENTS;
    KeAcquireSpinLock(&g_ThreadLock, &oldIrql);
    Status->QueuedEvents = g_ThreadCount;
    Status->DroppedEvents = g_ThreadDropped;
    KeReleaseSpinLock(&g_ThreadLock, oldIrql);
}

NTSTATUS DreamAVThreadQueuePopV2(_Out_ PDREAMAV_THREAD_EVENT_V2 Event)
{
    KIRQL oldIrql;
    RtlZeroMemory(Event, sizeof(*Event));
    if (!g_ThreadCallbackRegistered) {
        return g_ThreadCallbackStatus;
    }
    KeAcquireSpinLock(&g_ThreadLock, &oldIrql);
    if (g_ThreadCount == 0) {
        KeReleaseSpinLock(&g_ThreadLock, oldIrql);
        return STATUS_NO_MORE_ENTRIES;
    }
    RtlCopyMemory(Event, &g_ThreadEvents[g_ThreadHead], sizeof(*Event));
    g_ThreadHead = (g_ThreadHead + 1) % DREAMAV_MAX_THREAD_EVENTS;
    g_ThreadCount--;
    KeReleaseSpinLock(&g_ThreadLock, oldIrql);
    return STATUS_SUCCESS;
}

NTSTATUS DreamAVThreadQueuePop(_Out_ PDREAMAV_THREAD_EVENT Event)
{
    DREAMAV_THREAD_EVENT_V2 full;
    NTSTATUS status = DreamAVThreadQueuePopV2(&full);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    RtlZeroMemory(Event, sizeof(*Event));
    Event->Time = full.Time;
    Event->ProcessId = full.ProcessId;
    Event->ThreadId = full.ThreadId;
    Event->Created = full.Created;
    Event->Reserved = full.Flags; /* legacy callers still see the remote bit */
    return STATUS_SUCCESS;
}

BOOLEAN DreamAVThreadGuardActive(VOID)
{
    /* Single aligned volatile read on the object-callback hot path. */
    return *(volatile LONG *)&g_ThreadGuardEnabled != DREAMAV_THREAD_GUARD_DISABLED;
}

VOID DreamAVThreadGuardNoteReduced(VOID)
{
    InterlockedIncrement(&g_CrossProcessHandleReduced);
}

VOID DreamAVThreadGuardNoteThreadReduced(VOID)
{
    InterlockedIncrement(&g_ThreadHandlesReduced);
}

NTSTATUS DreamAVSetThreadGuard(_In_ const DREAMAV_THREAD_GUARD_INPUT *Input)
{
    if (Input == NULL || Input->Flags != 0 ||
        (Input->Enabled != DREAMAV_THREAD_GUARD_DISABLED &&
         Input->Enabled != DREAMAV_THREAD_GUARD_BLOCK_REMOTE)) {
        return STATUS_INVALID_PARAMETER;
    }
    InterlockedExchange(&g_ThreadGuardEnabled, (LONG)Input->Enabled);
    return STATUS_SUCCESS;
}

VOID DreamAVGetThreadGuardStatus(_Out_ PDREAMAV_THREAD_GUARD_STATUS Status)
{
    RtlZeroMemory(Status, sizeof(*Status));
    Status->Enabled = (ULONG)InterlockedCompareExchange(&g_ThreadGuardEnabled, 0, 0);
    Status->RemoteThreadsObserved = (ULONG)InterlockedCompareExchange(&g_RemoteThreadsObserved, 0, 0);
    Status->CrossProcessHandleReduced =
        (ULONG)InterlockedCompareExchange(&g_CrossProcessHandleReduced, 0, 0);
    Status->CallbackStatus = (ULONG)g_ThreadCallbackStatus;
    /* 0.15.0 reuses the first reserved slot without changing the structure
     * size: cross-process thread-handle control bits stripped by the guard. */
    Status->Reserved[0] = (ULONG)InterlockedCompareExchange(&g_ThreadHandlesReduced, 0, 0);
}
