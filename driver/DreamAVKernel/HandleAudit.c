/* Bounded handle-strip audit ring for self-protection and remote-thread guard.
 *
 * Every record is fixed-size and stored in a static non-paged array, so the
 * object pre-operation hot path never allocates memory. If the ring is full we
 * only bump DroppedEvents (and still count TotalReduced); telemetry loss can
 * never block or fail a handle open.
 */
#include "Driver.h"

static DREAMAV_HANDLE_EVENT g_HandleEvents[DREAMAV_MAX_HANDLE_EVENTS];
static KSPIN_LOCK g_HandleLock;
static ULONG g_HandleHead;
static ULONG g_HandleCount;
static ULONG g_HandleDropped;
static LONG g_HandleTotalReduced;

VOID DreamAVHandleAuditInitialize(VOID)
{
    KeInitializeSpinLock(&g_HandleLock);
    g_HandleHead = 0;
    g_HandleCount = 0;
    g_HandleDropped = 0;
    g_HandleTotalReduced = 0;
    RtlZeroMemory(g_HandleEvents, sizeof(g_HandleEvents));
}

VOID DreamAVHandleAuditPush(_In_ ULONG TargetType, _In_ ULONG Operation,
                            _In_ ULONG TargetProcessId,
                            _In_ ACCESS_MASK OriginalAccess,
                            _In_ ACCESS_MASK ResultAccess,
                            _In_ ULONG Flags)
{
    DREAMAV_HANDLE_EVENT event;
    KIRQL oldIrql;
    ULONG tail;

    RtlZeroMemory(&event, sizeof(event));
    KeQuerySystemTimePrecise(&event.Time);
    event.CallerProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    event.TargetProcessId = TargetProcessId;
    event.TargetType = TargetType;
    event.Operation = Operation;
    event.OriginalAccess = (ULONG)OriginalAccess;
    event.ResultAccess = (ULONG)ResultAccess;
    event.Flags = Flags;
    if (ResultAccess != OriginalAccess) {
        InterlockedIncrement(&g_HandleTotalReduced);
    }

    KeAcquireSpinLock(&g_HandleLock, &oldIrql);
    if (g_HandleCount == DREAMAV_MAX_HANDLE_EVENTS) {
        g_HandleDropped++;
    } else {
        tail = (g_HandleHead + g_HandleCount) % DREAMAV_MAX_HANDLE_EVENTS;
        RtlCopyMemory(&g_HandleEvents[tail], &event, sizeof(event));
        g_HandleCount++;
    }
    KeReleaseSpinLock(&g_HandleLock, oldIrql);
}

VOID DreamAVGetHandleAuditStatus(_Out_ PDREAMAV_HANDLE_AUDIT_STATUS Status)
{
    KIRQL oldIrql;

    RtlZeroMemory(Status, sizeof(*Status));
    Status->CallbackRegistered = g_ObjectCallbacksRegistered ? 1u : 0u;
    Status->CallbackStatus = (ULONG)g_ObjectCallbackStatus;
    Status->MaxEvents = DREAMAV_MAX_HANDLE_EVENTS;
    Status->TotalReduced = (ULONG)InterlockedCompareExchange(&g_HandleTotalReduced, 0, 0);
    KeAcquireSpinLock(&g_HandleLock, &oldIrql);
    Status->QueuedEvents = g_HandleCount;
    Status->DroppedEvents = g_HandleDropped;
    KeReleaseSpinLock(&g_HandleLock, oldIrql);
}

NTSTATUS DreamAVHandleEventQueuePop(_Out_ PDREAMAV_HANDLE_EVENT Event)
{
    KIRQL oldIrql;

    RtlZeroMemory(Event, sizeof(*Event));
    if (!g_ObjectCallbacksRegistered) {
        return g_ObjectCallbackStatus;
    }
    KeAcquireSpinLock(&g_HandleLock, &oldIrql);
    if (g_HandleCount == 0) {
        KeReleaseSpinLock(&g_HandleLock, oldIrql);
        return STATUS_NO_MORE_ENTRIES;
    }
    RtlCopyMemory(Event, &g_HandleEvents[g_HandleHead], sizeof(*Event));
    g_HandleHead = (g_HandleHead + 1) % DREAMAV_MAX_HANDLE_EVENTS;
    g_HandleCount--;
    KeReleaseSpinLock(&g_HandleLock, oldIrql);
    return STATUS_SUCCESS;
}

VOID DreamAVHandleEventQueueClear(VOID)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_HandleLock, &oldIrql);
    g_HandleHead = 0;
    g_HandleCount = 0;
    g_HandleDropped = 0;
    RtlZeroMemory(g_HandleEvents, sizeof(g_HandleEvents));
    KeReleaseSpinLock(&g_HandleLock, oldIrql);
}