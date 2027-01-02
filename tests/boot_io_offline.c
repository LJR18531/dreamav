/* Plain user-mode C. No OS handles or devices: the lower driver checks its
 * arguments, optionally transfers bytes in RAM and completes now or later. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr, "%d: %s\n", __LINE__, #v); exit(1); } } while (0)
#ifndef _In_
#define _In_
#define _Inout_
#define _Use_decl_annotations_
#endif
#ifndef _In_reads_bytes_opt_
#define _In_reads_bytes_opt_(n)
#define _Out_writes_(n)
#define _Out_
#endif
#ifndef _Success_
#define _Success_(condition)
#endif
#ifndef _Outptr_
#define _Outptr_
#endif
#define NT_ASSERT(v) CHECK(v)
#define UNREFERENCED_PARAMETER(v) ((void)(v))
#define TRUE 1
#define FALSE 0
#define NT_SUCCESS(s) ((s) >= 0)
#define STATUS_SUCCESS 0
#define STATUS_CONTINUE_COMPLETION 0
#define STATUS_PENDING 259
#define STATUS_ACCESS_DENIED (-1)
#define STATUS_INVALID_DEVICE_REQUEST (-2)
#define STATUS_DEVICE_NOT_CONNECTED (-3)
#define STATUS_DELETE_PENDING (-4)
#define STATUS_INSUFFICIENT_RESOURCES (-5)
#define STATUS_CANCELLED (-6)
#define STATUS_IO_DEVICE_ERROR (-7)
#define STATUS_DEVICE_NOT_READY (-8)
#define STATUS_INVALID_DEVICE_STATE (-9)
#define STATUS_DEVICE_BUSY (-10)
#define IO_NO_INCREMENT 0
#define IRP_MJ_CREATE 0
#define IRP_MJ_CLOSE 2
#define IRP_MJ_READ 3
#define IRP_MJ_WRITE 4
#define IRP_MJ_FLUSH_BUFFERS 9
#define IRP_MJ_DEVICE_CONTROL 14
#define IRP_MJ_INTERNAL_DEVICE_CONTROL 15
#define IRP_MJ_SHUTDOWN 16
#define IRP_MJ_CLEANUP 18
#define IRP_MJ_POWER 22
#define IRP_MJ_PNP 27
#define IRP_MJ_MAXIMUM_FUNCTION 27
#define IRP_PAGING_IO 2
#define IRP_SYNCHRONOUS_PAGING_IO 64
enum { IRP_MN_START_DEVICE, IRP_MN_QUERY_REMOVE_DEVICE, IRP_MN_REMOVE_DEVICE,
       IRP_MN_CANCEL_REMOVE_DEVICE, IRP_MN_STOP_DEVICE, IRP_MN_QUERY_STOP_DEVICE,
       IRP_MN_CANCEL_STOP_DEVICE, IRP_MN_QUERY_PNP_DEVICE_STATE = 20,
       IRP_MN_DEVICE_USAGE_NOTIFICATION = 22, IRP_MN_SURPRISE_REMOVAL };
enum { DeviceUsageTypePaging = 1, DeviceUsageTypeHibernation, DeviceUsageTypeDumpFile };
enum { KernelMode, UserMode, Executive, SynchronizationEvent, FILE_DEVICE_DISK };
enum { DO_BUFFERED_IO = 4, DO_DIRECT_IO = 16, DO_DEVICE_INITIALIZING = 128,
       DO_POWER_PAGABLE = 8192, DO_POWER_INRUSH = 16384, PNP_DEVICE_NOT_DISABLEABLE = 32 };
#define MAXULONG UINT32_MAX
#define MAXLONG INT32_MAX
#define PASSIVE_LEVEL 0
#define DREAMAV_BOOT_REMOVE_LOCK_TAG 5
#define RtlZeroMemory(d,n) memset(d,0,n)
#define RtlCopyMemory(d,s,n) memcpy(d,s,n)
#define DREAMAV_BOOT_MAX_ALLOW_PIDS 8
#define DREAMAV_BOOT_MODE_OFF 0
#define DREAMAV_BOOT_MODE_BLOCK 2
#define DREAMAV_BOOT_OP_RAW_WRITE 1
#define FILE_USE_FILE_POINTER_POSITION (-2)
typedef void VOID, *PVOID;
typedef int NTSTATUS, BOOLEAN;
typedef uint32_t ULONG, *PULONG;
typedef unsigned char UCHAR, *PUCHAR;
typedef int LONG, *PLONG, KEVENT, DEVICE_USAGE_NOTIFICATION_TYPE;
typedef int64_t LONGLONG;
typedef uint64_t ULONG64, *PULONG64;
typedef uintptr_t ULONG_PTR;
typedef struct Request *PIRP;
typedef struct Device *PDEVICE_OBJECT;
typedef NTSTATUS IO_COMPLETION_ROUTINE(PDEVICE_OBJECT, PIRP, PVOID);
typedef struct Driver { NTSTATUS (*MajorFunction[28])(PDEVICE_OBJECT, PIRP); } Driver;
typedef Driver *PDRIVER_OBJECT;
typedef NTSTATUS DRIVER_ADD_DEVICE(PDRIVER_OBJECT, PDEVICE_OBJECT);
typedef struct Device {
    Driver *DriverObject; void *DeviceExtension; int StackSize;
    ULONG Flags, Characteristics, AlignmentRequirement;
} Device;
typedef struct { int held, removing; } IO_REMOVE_LOCK, *PIO_REMOVE_LOCK;
typedef struct {
    int MajorFunction, flags;
    UCHAR MinorFunction;
    struct {
        struct { struct { int64_t QuadPart; } ByteOffset; ULONG Length; } Write;
        struct { int Type, InPath; } UsageNotification;
        struct { int Type, State, ShutdownType; } Power;
    } Parameters;
} Stack, *PIO_STACK_LOCATION;
typedef struct Request {
    Stack current, next, original;
    struct { NTSTATUS Status; ULONG_PTR Information; } IoStatus;
    int PendingReturned, marked, copied, forwarded, completed, locked, released;
    int timing, transfer, synced, noSend, skipped, RequestorMode;
    ULONG Flags, pid;
    NTSTATUS result;
    ULONG_PTR bytes;
    IO_COMPLETION_ROUTINE *completion;
    PVOID context, buffer, mdl;
} Request;
static Driver driver, *g_BootDriverObject = &driver;
static Device control, disk, lowerDevice, pdo, *g_DeviceObject = &control;
static volatile LONG g_BootAttachedDisks;
static int createError, attachError, deleted, detached, invalidations, irql, waits, sentRemove;
static ULONG seenFlags, seenPid;
static PIRP pendingWake, pendingRead, removeTag;
static int controlCalls, diskControls, writes, policyMode, events;
static unsigned char data[32];
/* A tiny memory window at a non-zero, 64-bit logical offset. The fake MDL
 * is an opaque pointer to the filter, interpreted only by the mock below. */
#define WINDOW_BASE INT64_C(0x100001000)
static unsigned char window[64];
static struct { unsigned char *mapped; size_t length; } mapping = { data, sizeof(data) };
enum { BUFFERED = 1, DIRECT = 2 };

#include "boot_extension.inc"
static DREAMAV_BOOT_FILTER_EXTENSION ext;
#define IoGetCurrentIrpStackLocation(p) (&(p)->current)
#define IoMarkIrpPending(p) (++(p)->marked)
#define IoGetRequestorProcessId(irp) ((irp)->pid)
#define InterlockedIncrement(a) (++*(a))
#define InterlockedDecrement(a) (--*(a))
#define InterlockedCompareExchange(a,b,c) (*(a))
#define InterlockedExchange(a,b) (*(a)=(b))
#define IoAdjustPagingPathCount(c,add) (*(c)+=(add)?1:-1)
#define IoInitializeRemoveLock(lock,tag,a,b) CHECK((lock)->held == 0 && !(lock)->removing)
#define KeGetCurrentIrql() irql
#define KeInitializeEvent(g,t,s) (*(g)=(s))
#define KeWaitForSingleObject(g,r,m,a,t) do { CHECK(!irql && *(g)); *(g)=0; ++waits; } while(0)
#define KeSetEvent(g,b,w) do { CHECK(!*(g)); *(g)=1; } while(0)
#define IoInvalidateDeviceState(obj) do { CHECK((obj)==&pdo && ext.PnpGate); ++invalidations; } while(0)
static NTSTATUS IoCreateDevice(Driver *d, size_t n, void *name, int type, int flags,
                               int exclusive, PDEVICE_OBJECT *out) {
    CHECK(d == &driver && n == sizeof(ext) && !name && type == FILE_DEVICE_DISK && !flags && !exclusive);
    if (createError) return STATUS_INSUFFICIENT_RESOURCES;
    memset(&disk, 0, sizeof(disk)); memset(&ext, 0xA5, sizeof(ext));
    disk.DriverObject = d; disk.DeviceExtension = &ext; disk.Flags = DO_DEVICE_INITIALIZING;
    *out = &disk; return STATUS_SUCCESS;
}
static NTSTATUS IoAttachDeviceToDeviceStackSafe(Device *d, Device *physical, Device **out) {
    CHECK(d == &disk && physical == &pdo && out == &ext.LowerDevice && !*out);
    CHECK(ext.PnpGate && ext.PhysicalDevice == physical && ext.Self == d && !ext.RemoveLock.held);
    CHECK(d->Flags & DO_DEVICE_INITIALIZING);
    if (attachError) return STATUS_DEVICE_NOT_CONNECTED;
    *out = &lowerDevice; d->StackSize = 1 + lowerDevice.StackSize; return STATUS_SUCCESS;
}
static void IoDeleteDevice(Device *d) {
    CHECK(d == &disk && !ext.RemoveLock.held && !g_BootAttachedDisks);
    CHECK(attachError || (sentRemove && detached && ext.RemoveLock.removing)); ++deleted;
}
static void IoDetachDevice(Device *d) {
    CHECK(d == &lowerDevice && ext.RemoveLock.removing && !ext.RemoveLock.held && sentRemove); ++detached;
}
static BOOLEAN IoForwardIrpSynchronously(Device *d, PIRP p) {
    CHECK(!irql && !ext.PnpGate && d == &lowerDevice && p->locked && !p->released);
    CHECK(!p->synced && !p->forwarded && !p->completed && p->current.MajorFunction == IRP_MJ_PNP);
    seenFlags = disk.Flags;
    if (p->noSend) return FALSE;
    ++p->synced; p->IoStatus.Status = p->result; p->IoStatus.Information = 0x55;
    return TRUE;
}
static void DreamAVBootSnapshotPolicy(ULONG *m, ULONG *limit, ULONG *n, ULONG *pids, ULONG *pid) {
    ++writes; *m = (ULONG)policyMode; *limit = 4096; *n = *pid = pids[0] = 0;
}
#define DreamAVBootRecordEvent(a,b,c,d,e,f) ((void)(a), seenPid=(c), ++events)
static BOOLEAN DreamAVBootBlockControl(ULONG index, PIRP p, PIO_STACK_LOCATION stack) {
    CHECK(index == 2 && stack == &p->current); ++diskControls; return FALSE;
}
static NTSTATUS IoAcquireRemoveLock(PIO_REMOVE_LOCK lock, PIRP p) {
    CHECK(lock == &ext.RemoveLock && !p->locked);
    if (lock->removing) return STATUS_DELETE_PENDING;
    ++lock->held; ++p->locked; return STATUS_SUCCESS;
}
static void IoReleaseRemoveLock(PIO_REMOVE_LOCK lock, PIRP p) {
    CHECK(lock == &ext.RemoveLock && lock->held && p->locked && !p->completed && !p->released);
    --lock->held; ++p->released;
}
static void IoCompleteRequest(PIRP p, int boost) {
    CHECK(!boost && !p->completed && !p->forwarded && p->locked == p->released);
    ++p->completed;
}
static void IoCopyCurrentIrpStackLocationToNext(PIRP p) {
    CHECK(p->locked && !p->released && !p->copied); ++p->copied; p->next = p->current;
}
static void IoSetCompletionRoutine(PIRP p, IO_COMPLETION_ROUTINE *fn,
                                          PVOID arg, int success, int error, int cancel) {
    CHECK(p->copied && !p->completion && success && error && cancel);
    CHECK(arg == &ext.RemoveLock && fn);
    p->completion = fn; p->context = arg;
}
static void finish(PIRP p) {
    CHECK(p->forwarded == 1 && !p->completed && !p->released);
    if (p->transfer) {
        int64_t offset = p->next.Parameters.Write.ByteOffset.QuadPart;
        size_t n = p->next.Parameters.Write.Length;
        unsigned char *payload = p->buffer;
        CHECK(offset >= WINDOW_BASE && n <= sizeof(window));
        CHECK((uint64_t)(offset - WINDOW_BASE) <= sizeof(window) - n && p->bytes <= n);
        if (p->transfer == DIRECT) {
            CHECK(!payload && p->mdl == &mapping && n <= mapping.length);
            payload = mapping.mapped;
        } else {
            CHECK(payload == data && !p->mdl && n <= sizeof(data));
        }
        if (p->next.MajorFunction == IRP_MJ_WRITE) {
            memcpy(window + (offset - WINDOW_BASE), payload, p->bytes);
        } else {
            CHECK(p->next.MajorFunction == IRP_MJ_READ);
            memcpy(payload, window + (offset - WINDOW_BASE), p->bytes);
        }
    }
    p->PendingReturned = p->timing != 0;
    p->IoStatus.Status = p->result; p->IoStatus.Information = p->bytes;
    CHECK(p->completion(&disk, p, p->context) == STATUS_CONTINUE_COMPLETION);
    CHECK(p->released == 1 && p->marked == p->PendingReturned);
    CHECK(p->IoStatus.Status == p->result && p->IoStatus.Information == p->bytes);
    ++p->completed;
}
#define IoSkipCurrentIrpStackLocation(p) (++(p)->skipped)
static void IoReleaseRemoveLockAndWait(PIO_REMOVE_LOCK lock, PVOID tag) {
    CHECK(sentRemove == 1 && tag == removeTag && lock == &ext.RemoveLock && ext.PnpGate);
    CHECK(!irql && ext.State == BootRemoving && lock->held && !lock->removing);
    --lock->held; lock->removing = TRUE;
    if (pendingRead) { finish(pendingRead); pendingRead = NULL; }
    CHECK(!lock->held);
}
static void check_late_requests(void);
static NTSTATUS IoCallDriver(PDEVICE_OBJECT d, PIRP p) {
    if (p->skipped) {
        CHECK(d == &lowerDevice && p->current.MajorFunction == IRP_MJ_PNP);
        CHECK(p->current.MinorFunction == IRP_MN_REMOVE_DEVICE && !p->completion && !p->copied);
        CHECK(!p->IoStatus.Status && ext.PnpGate && !ext.RemoveLock.removing && ext.State == BootRemoving);
        ++sentRemove; ++p->forwarded; removeTag = p;
        check_late_requests();
        if (pendingWake) { finish(pendingWake); pendingWake = NULL; }
        if (!p->timing) ++p->completed;
        return p->timing ? STATUS_PENDING : p->result;
    }
    CHECK(d == &lowerDevice && p->completion && !p->forwarded && !p->released && p->locked);
    CHECK(!memcmp(&p->next, &p->original, sizeof(Stack)));
    if (p->current.MajorFunction == IRP_MJ_PNP && p->current.MinorFunction == IRP_MN_QUERY_PNP_DEVICE_STATE) {
        CHECK(p->IoStatus.Information == (0x80u | ((ext.PagingCount || ext.HibernationCount || ext.DumpCount) ? 32u : 0u)));
        p->bytes = p->IoStatus.Information | 2;
    } else CHECK(p->IoStatus.Information == 999);
    if (!p->transfer) CHECK(p->buffer == data && p->mdl == &data[1]);
    ++p->forwarded;
    if (p->timing != 1) finish(p); /* can finish inline and still return PENDING */
    return p->timing ? STATUS_PENDING : p->result;
}
static NTSTATUS DreamAVDeviceControl(PIRP p) {
    ++controlCalls; p->IoStatus.Status = STATUS_SUCCESS; p->IoStatus.Information = 0;
    IoCompleteRequest(p, 0); return STATUS_SUCCESS;
}
#include "boot_dispatch.inc"
static void setup(Driver *DriverObject) {
#include "boot_table.inc"
}
static void init(Request *p, int op) {
    memset(p, 0, sizeof(*p)); p->current.MajorFunction = op; p->current.flags = 0x15;
    p->pid = 10; p->RequestorMode = UserMode;
    p->current.Parameters.Write.ByteOffset.QuadPart = WINDOW_BASE;
    p->current.Parameters.Write.Length = sizeof(data); p->original = p->current;
    p->buffer = data; p->mdl = &data[1]; p->IoStatus.Information = 999;
    p->bytes = sizeof(data);
}
static NTSTATUS dispatch(Device *d, PIRP p) {
    int op = p->current.MajorFunction;
    CHECK(driver.MajorFunction[op] != NULL);
    return driver.MajorFunction[op](d, p);
}
static void local(Device *d, PIRP p, NTSTATUS code, int locked) {
    CHECK(dispatch(d, p) == code && p->IoStatus.Status == code && !p->IoStatus.Information);
    CHECK(p->completed == 1 && !p->forwarded && !p->completion && !p->marked);
    CHECK(p->locked == locked && p->released == locked);
}
static void check_late_requests(void) {
    /* The lower stack has seen final REMOVE but the lock has not begun draining. */
    Request r;
    int before = ext.RemoveLock.held;
    init(&r, IRP_MJ_READ); local(&disk, &r, STATUS_DELETE_PENDING, 1);
    init(&r, IRP_MJ_PNP); r.current.MinorFunction = 0x7f; r.original = r.current;
    local(&disk, &r, STATUS_DELETE_PENDING, 1);
    init(&r, IRP_MJ_POWER); /* WAIT_WAKE cannot be queued after the final REMOVE. */
    local(&disk, &r, STATUS_DELETE_PENDING, 1);
    CHECK(before == ext.RemoveLock.held);
}
static void transfer(int op, int kind, int timing, size_t bytes) {
    Request p;
    unsigned char before[sizeof(window)], input[sizeof(data)];
    init(&p, op);
    p.transfer = kind; p.timing = timing; p.bytes = bytes;
    p.result = bytes ? STATUS_SUCCESS : STATUS_CANCELLED;
    p.current.Parameters.Write.ByteOffset.QuadPart += 7;
    p.original = p.current;
    p.buffer = kind == BUFFERED ? data : NULL;
    p.mdl = kind == DIRECT ? &mapping : NULL;
    memcpy(before, window, sizeof(before)); memcpy(input, data, sizeof(input));
    CHECK(dispatch(&disk, &p) == (timing ? STATUS_PENDING : p.result));
    if (timing == 1) {
        CHECK(!p.completed && ext.RemoveLock.held == 1);
        CHECK(!memcmp(before, window, sizeof(before)) && !memcmp(input, data, sizeof(input)));
        finish(&p);
    }
    CHECK(p.completed == 1 && p.forwarded == 1 && !ext.RemoveLock.held);
    CHECK(p.IoStatus.Status == p.result && p.IoStatus.Information == bytes);
    if (op == IRP_MJ_WRITE) CHECK(!memcmp(input, data, sizeof(input)));
    else CHECK(!memcmp(before, window, sizeof(before)));
}
static void round_trip(int kind, int timing, size_t bytes) {
    unsigned char expected[sizeof(window)];
    size_t i;
    memset(window, 0xA5, sizeof(window));
    memset(expected, 0xA5, sizeof(expected));
    for (i = 0; i < sizeof(data); ++i) data[i] = (unsigned char)(3 * i + 1);
    memcpy(expected + 7, data, bytes);
    transfer(IRP_MJ_WRITE, kind, timing, bytes);
    CHECK(!memcmp(window, expected, sizeof(expected)));
    memset(data, 0xCC, sizeof(data));
    transfer(IRP_MJ_READ, kind, timing, bytes);
    CHECK(!memcmp(data, expected + 7, bytes));
    for (i = bytes; i < sizeof(data); ++i) CHECK(data[i] == 0xCC);
    transfer(IRP_MJ_READ, kind, timing, sizeof(data));
    CHECK(!memcmp(data, expected + 7, sizeof(data)));
}
static void add_disk(ULONG flags) {
    CHECK(!g_BootAttachedDisks);
    lowerDevice.Flags = flags; lowerDevice.StackSize = 2;
    lowerDevice.Characteristics = 0x100; lowerDevice.AlignmentRequirement = 0x1ff;
    sentRemove = detached = deleted = invalidations = 0;
    CHECK(DreamAVBootAddDevice(&driver, &pdo) == STATUS_SUCCESS);
    CHECK(g_BootAttachedDisks == 1 && ext.State == BootNotStarted && ext.PnpGate);
    CHECK(ext.LowerDevice == &lowerDevice && ext.DiskIndex == MAXULONG && disk.StackSize == 3);
    CHECK(disk.Characteristics == lowerDevice.Characteristics && disk.AlignmentRequirement == 511);
    CHECK(!(disk.Flags & DO_DEVICE_INITIALIZING));
    CHECK((disk.Flags & (DO_DIRECT_IO | DO_BUFFERED_IO)) == (flags & (DO_DIRECT_IO | DO_BUFFERED_IO)));
    CHECK(!!(disk.Flags & DO_POWER_PAGABLE) == !!((flags & DO_POWER_PAGABLE) && !(flags & DO_POWER_INRUSH)));
    ext.DiskIndex = 2; /* Only the fake test fixture has this number. */
}
static NTSTATUS pnp(int minor, int type, int add, NTSTATUS result, int sent) {
    Request r;
    init(&r, IRP_MJ_PNP); r.current.MinorFunction = (UCHAR)minor;
    r.current.Parameters.UsageNotification.Type = type; r.current.Parameters.UsageNotification.InPath = add;
    r.original = r.current; r.result = result; r.noSend = sent < 0;
    if (minor == IRP_MN_QUERY_PNP_DEVICE_STATE) r.IoStatus.Information = 0x80;
    CHECK(dispatch(&disk, &r) == result && r.IoStatus.Status == result);
    CHECK(r.completed == 1 && r.released == 1 && r.locked && !r.marked && ext.PnpGate);
    CHECK(r.synced + r.forwarded == (sent > 0));
    if (r.synced) CHECK(r.IoStatus.Information == 0x55);
    if (minor == IRP_MN_QUERY_PNP_DEVICE_STATE)
        CHECK(r.IoStatus.Information == ((ext.PagingCount || ext.HibernationCount || ext.DumpCount) ? 0xA2u : 0x82u));
    return result;
}
static void remove_disk(int pending) {
    Request r;
    init(&r, IRP_MJ_PNP); r.current.MinorFunction = IRP_MN_REMOVE_DEVICE; r.timing = pending;
    r.IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
    CHECK(dispatch(&disk, &r) == (pending ? STATUS_PENDING : STATUS_SUCCESS));
    CHECK(r.completed == !pending && r.forwarded == 1 && !r.completion && !r.synced && !r.released);
    CHECK(sentRemove == 1 && deleted == 1 && detached == 1 && !g_BootAttachedDisks);
    if (pending) ++r.completed; /* Lower driver owns the final completion. */
}
static void usage(int type, int add, NTSTATUS result, int sent) {
    pnp(IRP_MN_DEVICE_USAGE_NOTIFICATION, type, add, result, sent);
}
static void test_paths(void) {
    int i;
    usage(1, 0, STATUS_INVALID_DEVICE_STATE, 0);
    usage(1, 1, STATUS_IO_DEVICE_ERROR, 1);
    CHECK(!ext.PagingCount && !invalidations && (disk.Flags & DO_POWER_PAGABLE));
    usage(1, 1, STATUS_SUCCESS, 1);
    CHECK(ext.PagingCount == 1 && invalidations == 1 && (seenFlags & DO_POWER_PAGABLE));
    CHECK(!(disk.Flags & DO_POWER_PAGABLE));
    pnp(IRP_MN_QUERY_PNP_DEVICE_STATE, 0, 0, STATUS_SUCCESS, 1);
    usage(1, 1, STATUS_SUCCESS, 1); usage(2, 1, STATUS_SUCCESS, 1); usage(3, 1, STATUS_SUCCESS, 1);
    CHECK(ext.PagingCount == 2 && ext.HibernationCount == 1 && ext.DumpCount == 1);
    usage(1, 0, STATUS_SUCCESS, 1); usage(1, 0, STATUS_SUCCESS, 1);
    CHECK(!ext.PagingCount && !(seenFlags & DO_POWER_PAGABLE));
    usage(2, 0, STATUS_SUCCESS, 1);
    pnp(IRP_MN_QUERY_PNP_DEVICE_STATE, 0, 0, STATUS_SUCCESS, 1);
    pnp(IRP_MN_QUERY_REMOVE_DEVICE, 0, 0, STATUS_DEVICE_BUSY, 0);
    pnp(IRP_MN_QUERY_STOP_DEVICE, 0, 0, STATUS_DEVICE_BUSY, 0);
    CHECK(!(disk.Flags & DO_POWER_PAGABLE) && invalidations == 1);
    usage(3, 0, STATUS_IO_DEVICE_ERROR, 1);
    CHECK((seenFlags & DO_POWER_PAGABLE) && !(disk.Flags & DO_POWER_PAGABLE) && ext.DumpCount == 1);
    usage(3, 0, STATUS_INSUFFICIENT_RESOURCES, -1);
    CHECK(!(disk.Flags & DO_POWER_PAGABLE) && ext.DumpCount == 1 && invalidations == 1);
    usage(3, 0, STATUS_SUCCESS, 1);
    CHECK((disk.Flags & DO_POWER_PAGABLE) && !ext.DumpCount && invalidations == 2);
    pnp(IRP_MN_QUERY_PNP_DEVICE_STATE, 0, 0, STATUS_SUCCESS, 1);
    for (i = 4; i < 10; ++i) usage(i, 1, STATUS_SUCCESS, 1);
    CHECK(!DreamAVBootSpecialPath(&ext) && invalidations == 2);
    ext.PagingCount = MAXLONG; usage(1, 1, STATUS_INVALID_DEVICE_STATE, 0); ext.PagingCount = 0;
    usage(1, 1, STATUS_SUCCESS, 1); lowerDevice.Flags &= ~DO_POWER_PAGABLE;
    usage(1, 0, STATUS_SUCCESS, 1); CHECK(!(disk.Flags & DO_POWER_PAGABLE));
    lowerDevice.Flags |= DO_POWER_PAGABLE; disk.Flags |= DO_POWER_INRUSH;
    usage(2, 1, STATUS_SUCCESS, 1);
    pnp(IRP_MN_QUERY_PNP_DEVICE_STATE, 0, 0, STATUS_SUCCESS, 1);
    usage(2, 0, STATUS_SUCCESS, 1);
    CHECK(!(seenFlags & DO_POWER_PAGABLE) && !(disk.Flags & DO_POWER_PAGABLE));
    disk.Flags &= ~DO_POWER_INRUSH;
}
static void test_transitions(void) {
    int i, op, before = waits, count = writes, controls = diskControls, recorded = events;
    Request r;
    /* S4 with no QUERY, then D0, query power, WAIT_WAKE and power sequence.
     * This mock checks exact stack preservation, including minor/flags. */
    irql = 2;
    for (i = 0; i < 12; ++i) {
        init(&r, IRP_MJ_POWER); r.current.MinorFunction = (UCHAR)((i + 2) % 4);
        r.current.Parameters.Power.Type = i % 2; r.current.Parameters.Power.State = i ? 1 : 5;
        r.current.Parameters.Power.ShutdownType = i ? 0 : 3; r.original = r.current;
        r.timing = i / 4; r.result = i < 4 ? STATUS_SUCCESS : STATUS_CANCELLED;
        CHECK(dispatch(&disk, &r) == (r.timing ? STATUS_PENDING : r.result));
        if (r.timing == 1) finish(&r);
        CHECK(r.completed && r.released && ext.State == BootStarted);
    }
    for (op = 0; op < 3; ++op) {
        for (i = 0; i < 3; ++i) {
            init(&r, op == 0 ? IRP_MJ_READ : op == 1 ? IRP_MJ_WRITE : IRP_MJ_DEVICE_CONTROL);
            r.current.Parameters.Write.ByteOffset.QuadPart = 0; r.original = r.current;
            if (i == 2) r.RequestorMode = KernelMode;
            else r.Flags = i ? IRP_SYNCHRONOUS_PAGING_IO : IRP_PAGING_IO;
            r.timing = 1; CHECK(dispatch(&disk, &r) == STATUS_PENDING); finish(&r);
        }
    }
    CHECK(count == writes && controls == diskControls && recorded == events && before == waits);
    irql = 0;
}
static void test_removal(void) {
    Request r, wake, read;
    int i;
    pnp(IRP_MN_CANCEL_REMOVE_DEVICE, 0, 0, STATUS_SUCCESS, 1); CHECK(ext.State == BootStarted);
    pnp(IRP_MN_QUERY_REMOVE_DEVICE, 0, 0, STATUS_IO_DEVICE_ERROR, 1); CHECK(ext.State == BootStarted);
    pnp(IRP_MN_QUERY_REMOVE_DEVICE, 0, 0, STATUS_SUCCESS, 1); CHECK(ext.State == BootRemovePending);
    init(&r, IRP_MJ_CREATE); local(&disk, &r, STATUS_DELETE_PENDING, 1);
    init(&r, IRP_MJ_READ); CHECK(dispatch(&disk, &r) == STATUS_SUCCESS && r.forwarded);
    pnp(IRP_MN_CANCEL_REMOVE_DEVICE, 0, 0, STATUS_IO_DEVICE_ERROR, 1); CHECK(ext.State == BootRemovePending);
    pnp(IRP_MN_CANCEL_REMOVE_DEVICE, 0, 0, STATUS_SUCCESS, 1); CHECK(ext.State == BootStarted);
    pnp(IRP_MN_QUERY_STOP_DEVICE, 0, 0, STATUS_DEVICE_BUSY, 0);
    pnp(IRP_MN_CANCEL_STOP_DEVICE, 0, 0, STATUS_SUCCESS, 1); CHECK(ext.State == BootStarted);
    pnp(IRP_MN_STOP_DEVICE, 0, 0, STATUS_SUCCESS, 1); CHECK(ext.State == BootStopped && !detached);
    pnp(IRP_MN_QUERY_REMOVE_DEVICE, 0, 0, STATUS_SUCCESS, 1);
    pnp(IRP_MN_CANCEL_REMOVE_DEVICE, 0, 0, STATUS_SUCCESS, 1); CHECK(ext.State == BootStopped);
    pnp(IRP_MN_START_DEVICE, 0, 0, STATUS_SUCCESS, 1); CHECK(ext.State == BootStarted);
    init(&read, IRP_MJ_READ); read.timing = 1; pendingRead = &read;
    CHECK(dispatch(&disk, &read) == STATUS_PENDING);
    pnp(IRP_MN_SURPRISE_REMOVAL, 0, 0, STATUS_SUCCESS, 1);
    CHECK(ext.State == BootSurpriseRemoved && !detached && !deleted);
    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; ++i) {
        init(&r, i);
        if (i == IRP_MJ_CREATE || i == IRP_MJ_READ || i == IRP_MJ_WRITE || i == IRP_MJ_FLUSH_BUFFERS ||
            i == IRP_MJ_DEVICE_CONTROL || i == IRP_MJ_INTERNAL_DEVICE_CONTROL) {
            local(&disk, &r, STATUS_DELETE_PENDING, 1);
        } else if (i != IRP_MJ_PNP) CHECK(dispatch(&disk, &r) == STATUS_SUCCESS && r.forwarded);
    }
    pnp(IRP_MN_START_DEVICE, 0, 0, STATUS_DELETE_PENDING, 0);
    init(&wake, IRP_MJ_POWER); wake.timing = 1; wake.result = STATUS_CANCELLED; pendingWake = &wake;
    CHECK(dispatch(&disk, &wake) == STATUS_PENDING && ext.RemoveLock.held == 2);
    remove_disk(1);
    CHECK(wake.completed && read.completed && !ext.RemoveLock.held && wake.marked && read.marked);
}
static void test_headers(void) {
    UCHAR raw[48] = {0}, out[18]; ULONG length, n; ULONG64 bytes;
    memset(out, 0xC3, sizeof(out));
    for (n = 0; n <= 32; ++n) {
        raw[0] = (UCHAR)n;
        CHECK(DreamAVBootReadScsiCdb(raw, sizeof(raw), 0, 16, 4, out+1, &length, &bytes) == (n && n <= 16));
        CHECK(DreamAVBootReadScsiCdbEx(raw, 36, 0, 16, 4, 8, out+1, &length, &bytes) == (n && n <= 20));
        CHECK(out[0] == 0xC3 && out[17] == 0xC3 && length <= 16);
    }
    CHECK(!DreamAVBootReadScsiCdb(raw, sizeof(raw), MAXULONG, 16, 4, out+1, &length, &bytes));
    memset(raw, 0xFF, 4);
    CHECK(!DreamAVBootReadScsiCdbEx(raw, sizeof(raw), 0, 16, 4, 8, out+1, &length, &bytes));
    CHECK(!length && !bytes);
}
int main(void) {
    const int ops[] = { IRP_MJ_READ, IRP_MJ_WRITE, IRP_MJ_FLUSH_BUFFERS, IRP_MJ_CREATE,
                        IRP_MJ_CLEANUP, IRP_MJ_CLOSE, IRP_MJ_DEVICE_CONTROL };
    const int outcomes[] = { STATUS_SUCCESS, STATUS_IO_DEVICE_ERROR, STATUS_CANCELLED };
    Request r, w, denied;
    int i, timing, outcome;
    setup(&driver); control.DriverObject = &driver;
    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; ++i) {
        CHECK(driver.MajorFunction[i] == DreamAVDispatch);
        if (i != IRP_MJ_CREATE && i != IRP_MJ_CLOSE && i != IRP_MJ_CLEANUP && i != IRP_MJ_DEVICE_CONTROL) {
            init(&r, i); local(&control, &r, STATUS_INVALID_DEVICE_REQUEST, 0);
        }
    }
    test_headers(); createError = 1;
    CHECK(DreamAVBootAddDevice(&driver, &pdo) == STATUS_INSUFFICIENT_RESOURCES && !deleted);
    createError = 0; attachError = 1;
    CHECK(DreamAVBootAddDevice(&driver, &pdo) == STATUS_DEVICE_NOT_CONNECTED && deleted == 1 && !detached);
    attachError = 0; add_disk(DO_BUFFERED_IO | DO_POWER_INRUSH);
    lowerDevice.StackSize = disk.StackSize; /* final REMOVE reuses the current stack slot */
    remove_disk(0);
    add_disk(DO_DIRECT_IO); usage(1, 1, STATUS_DEVICE_NOT_READY, 0);
    pnp(IRP_MN_START_DEVICE, 0, 0, STATUS_IO_DEVICE_ERROR, 1); CHECK(ext.State == BootNotStarted);
    pnp(IRP_MN_START_DEVICE, 0, 0, STATUS_INSUFFICIENT_RESOURCES, -1); CHECK(ext.State == BootNotStarted);
    remove_disk(0);
    add_disk(DO_DIRECT_IO | DO_POWER_PAGABLE);
    pnp(IRP_MN_START_DEVICE, 0, 0, STATUS_SUCCESS, 1); CHECK(ext.State == BootStarted);
    for (i = 0; i < 7; ++i) {
        init(&r, ops[i]); local(&control, &r, i < 3 ? STATUS_INVALID_DEVICE_REQUEST : STATUS_SUCCESS, 0);
        for (timing = 0; timing < 3; ++timing) {
            for (outcome = 0; outcome < 3; ++outcome) {
                init(&r, ops[i]); r.timing = timing; r.result = outcomes[outcome];
                r.bytes = i < 2 && outcome < 2 ? 13 : 0; /* partial transfers, even on failure */
                CHECK(dispatch(&disk, &r) == (timing ? STATUS_PENDING : r.result));
                if (timing == 1) {
                    CHECK(ext.RemoveLock.held == 1 && !r.completed && !r.released); finish(&r);
                }
                CHECK(r.completed == 1 && !ext.RemoveLock.held && r.forwarded == 1);
                CHECK(r.IoStatus.Status == r.result && r.IoStatus.Information == r.bytes);
            }
        }
    }
    CHECK(controlCalls == 1 && diskControls == 9 && writes == 9 && !events);
    for (i = BUFFERED; i <= DIRECT; ++i) {
        for (timing = 0; timing < 3; ++timing) {
            round_trip(i, timing, sizeof(data));
            round_trip(i, timing, 13);
            round_trip(i, timing, 0); /* cancelled transfer must leave both sides untouched */
        }
    }
    /* Two pending IRPs, then removal begins and completions run in reverse order. */
    init(&r, IRP_MJ_READ); init(&w, IRP_MJ_WRITE); r.timing = w.timing = 1;
    CHECK(dispatch(&disk, &r) == STATUS_PENDING && dispatch(&disk, &w) == STATUS_PENDING);
    ext.RemoveLock.removing = 1; init(&denied, IRP_MJ_WRITE); local(&disk, &denied, STATUS_DELETE_PENDING, 0);
    CHECK(ext.RemoveLock.held == 2); finish(&w); CHECK(ext.RemoveLock.held == 1); finish(&r);
    ext.RemoveLock.removing = 0;
    ext.LowerDevice = NULL; init(&r, IRP_MJ_READ); local(&disk, &r, STATUS_DEVICE_NOT_CONNECTED, 1);
    ext.LowerDevice = &disk; init(&r, IRP_MJ_READ); local(&disk, &r, STATUS_DEVICE_NOT_CONNECTED, 1);
    ext.LowerDevice = &lowerDevice; disk.StackSize = 2; init(&r, IRP_MJ_READ);
    local(&disk, &r, STATUS_INVALID_DEVICE_REQUEST, 1); disk.StackSize = 3;
    ext.Signature = 0; init(&w, IRP_MJ_WRITE); local(&disk, &w, STATUS_INVALID_DEVICE_REQUEST, 0);
    ext.Signature = DREAMAV_BOOT_FILTER_SIGNATURE;
    /* Synthetic policy boundary: normal writes remain transparent. No attachment. */
    policyMode = DREAMAV_BOOT_MODE_BLOCK;
    init(&w, IRP_MJ_WRITE); w.original.Parameters.Write.ByteOffset.QuadPart = 4096; w.current = w.original;
    CHECK(dispatch(&disk, &w) == STATUS_SUCCESS && w.forwarded && !events);
    init(&w, IRP_MJ_WRITE); w.original.Parameters.Write.Length = 0; w.current = w.original; w.bytes = 0;
    CHECK(dispatch(&disk, &w) == STATUS_SUCCESS && w.forwarded && !events);
    init(&w, IRP_MJ_WRITE); w.current.Parameters.Write.ByteOffset.QuadPart = 4095;
    local(&disk, &w, STATUS_ACCESS_DENIED, 1);
    CHECK(events == 1 && !ext.RemoveLock.held);
    init(&w, IRP_MJ_WRITE); w.pid = 0; w.current.Parameters.Write.ByteOffset.QuadPart = -1;
    local(&disk, &w, STATUS_ACCESS_DENIED, 1); CHECK(!seenPid && events == 2);
    policyMode = 1; init(&w, IRP_MJ_WRITE); w.pid = 123;
    w.current.Parameters.Write.ByteOffset.QuadPart = -2; w.original = w.current;
    CHECK(dispatch(&disk, &w) == STATUS_SUCCESS && w.forwarded && events == 3 && seenPid == 123);
    policyMode = DREAMAV_BOOT_MODE_BLOCK;
    test_paths(); test_transitions(); test_removal();
    return 0;
}
