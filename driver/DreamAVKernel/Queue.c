/* Bounded, non-blocking event queue used by registry and process callbacks. */
#include "Driver.h"
/* ExAllocatePoolWithTag 仍在用：ExAllocatePool2 只在 Windows 10 2004+ 导出，
 * 会让驱动在更早的 Win10（1507~1909）上因缺导入而无法加载。 */
#pragma warning(disable: 4996)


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
    while (!IsListEmpty(&g_EventList)) {
        InsertTailList(&removed, RemoveHeadList(&g_EventList));
    }
    g_EventCount = 0;
    if (ResetCounters) {
        g_DroppedEvents = 0;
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

static VOID DreamAVImageNotify(_In_opt_ PUNICODE_STRING FullImageName,
                               _In_ HANDLE ProcessId, _In_ PIMAGE_INFO ImageInfo)
{
    DREAMAV_IMAGE_EVENT event;
    KIRQL oldIrql;
    UNREFERENCED_PARAMETER(ProcessId);
    if (!ImageInfo->SystemModeImage) {
        return;
    }

    RtlZeroMemory(&event, sizeof(event));
    event.PathChars = DreamAVCopyUnicode(event.ImagePath, RTL_NUMBER_OF(event.ImagePath),
                                         FullImageName);
    if (FullImageName != NULL && FullImageName->Buffer != NULL &&
        FullImageName->Length / sizeof(WCHAR) > event.PathChars) {
        event.Flags = DREAMAV_IMAGE_PATH_TRUNCATED;
    }
    KeQuerySystemTimePrecise(&event.Time);

    KeAcquireSpinLock(&g_ImageLock, &oldIrql);
    if (g_ImageCount == DREAMAV_MAX_IMAGE_EVENTS) {
        g_ImageDropped++;
    } else {
        ULONG tail = (g_ImageHead + g_ImageCount) % DREAMAV_MAX_IMAGE_EVENTS;
        RtlCopyMemory(&g_ImageEvents[tail], &event, sizeof(event));
        g_ImageCount++;
    }
    KeReleaseSpinLock(&g_ImageLock, oldIrql);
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
    if (!g_ThreadCallbackRegistered) {
        return g_ThreadCallbackStatus;
    }
    RtlZeroMemory(Event, sizeof(*Event));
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

