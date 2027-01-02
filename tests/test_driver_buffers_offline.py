"""Execute selected production C routines against deterministic memory-only fixtures.

No WDK entry points, service control, hardware, file operations by the C code,
communication ports or kernel binaries. The compiler only sees these fragments.
"""
import re
import subprocess
from pathlib import Path

from tests._driver_c import _compile

DRIVERS = Path(__file__).resolve().parents[1] / 'driver'


def _part(source, start, end):
    pos = source.index(start)
    return source[pos:source.index(end, pos)]


def _defines(header, names):
    lines = dict(re.findall(r'^#define (\w+) (\w+)\b', header, re.MULTILINE))
    return '\n'.join(f'#define {name} {lines[name]}' for name in names.split())


def _run(tmp_path, *pieces):
    preamble = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef NDEBUG
#error Assertions required
#endif
typedef void VOID, *HANDLE;
typedef uint32_t ULONG, UINT32;
typedef int32_t LONG, NTSTATUS;
typedef uint8_t UINT8;
typedef uint16_t USHORT, WCHAR, *PWCHAR;
typedef uint64_t UINT64;
typedef int64_t LONGLONG;
typedef int BOOLEAN, *PBOOLEAN, KIRQL, KSPIN_LOCK;
typedef struct { int64_t QuadPart; } LARGE_INTEGER;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING, *PUNICODE_STRING;
typedef const UNICODE_STRING *PCUNICODE_STRING;
#ifndef _In_
#define _In_
#define _In_opt_
#define _Out_
#define _Out_writes_(n)
#endif
#define TRUE 1
#define FALSE 0
#define STATUS_SUCCESS 0
#define STATUS_DEVICE_NOT_READY (-1)
#define STATUS_NO_MORE_ENTRIES (-2)
#define STATUS_INVALID_PARAMETER (-3)
#define STATUS_BUFFER_TOO_SMALL (-4)
#define NT_SUCCESS(s) ((s) >= 0)
#define UNREFERENCED_PARAMETER(p) ((void)(p))
#define RTL_NUMBER_OF(a) (sizeof(a) / sizeof((a)[0]))
#define RtlZeroMemory(p,n) memset(p,0,n)
#define RtlCopyMemory memcpy
#define KeAcquireSpinLock(p,k) do { assert(!*(p)); *(k) = 0; *(p) = 1; } while (0)
#define KeReleaseSpinLock(p,k) do { assert(*(p) && !(k)); *(p) = 0; } while (0)
#define KeQuerySystemTime(t) ((t)->QuadPart = 123)
#define KeQuerySystemTimePrecise KeQuerySystemTime
'''
    (tmp_path / 'test.c').write_text('\n'.join((preamble, *pieces)), encoding='utf-8')
    subprocess.run([str(_compile(tmp_path))], cwd=tmp_path, check=True, timeout=30)


def test_apiguard_each_owner_reports_its_own_decision(tmp_path):
    """Run only the two event-emission loops, no kernel callback entry points."""
    src = (DRIVERS / 'DreamAVApiGuard' / 'Intercept.c').read_text(encoding='utf-8')
    def loop(name):
        body = src[src.index(name + '('):]
        return _part(body, 'for (owner = 0; owner < matchCount; owner++)', 'Cleanup:')

    _run(tmp_path, r'''
#define DREAMAV_APIG_ACTION_BLOCK 2
#define DREAMAV_APIG_EVENT_FLAG_WOULD_BLOCK 1
#define STATUS_ACCESS_DENIED (-5)
#define DREAMAV_APIG_RULE_REGISTRY 1
#define DREAMAV_APIG_RULE_PROCESS_CREATE 2
#define InterlockedIncrement(p) (++*(p))
#define PsGetCurrentProcessId() 13
typedef uintptr_t ULONG_PTR;
static int g_ApigRegistryChecks, g_ApigProcessCreateChecks;
static ULONG matchOwners[] = {1, 0}, ruleIndices[] = {5, 9}, ruleActions[2];
static BOOLEAN matchBlocked[2];
static unsigned seen[3];
static void check(ULONG owner, ULONG type, ULONG action, ULONG index, NTSTATUS result, ULONG flags) {
    ULONG slot = 1 - owner;
    assert(action == ruleActions[slot] && index == ruleIndices[slot]);
    assert(result == (matchBlocked[slot] ? STATUS_ACCESS_DENIED : STATUS_SUCCESS));
    assert(flags == (ULONG)(action == 2 && !matchBlocked[slot]));
    seen[type] |= 1u << owner;
}
#define ApigPushEvent(o,t,a,op,i,c,p,orig,applied,r,f,x,y,z) check(o,t,a,i,r,f)
int main(void) {
    ULONG owner, matchCount = 2;
    for (unsigned code = 0; code < 9; ++code) {
        unsigned modes[] = {code / 3, code % 3};
        for (owner = 0; owner < 2; ++owner) {
            ruleActions[owner] = modes[owner] ? 2 : 1;
            matchBlocked[owner] = modes[owner] == 2;
        }
        memset(seen, 0, sizeof seen);
''', loop('ApigRegistryCallback'), loop('ApigProcessNotify'), r'''
        assert(seen[1] == 3 && seen[2] == 3);
    }
    assert(g_ApigRegistryChecks == 18 && g_ApigProcessCreateChecks == 18);
    return 0;
}
''')


def test_kernel_event_queue_accounting_and_ownership(tmp_path):
    folder = DRIVERS / 'DreamAVKernel'
    protocol = (folder / 'Protocol.h').read_text(encoding='utf-8')
    queue = (folder / 'Queue.c').read_text(encoding='utf-8')
    _run(tmp_path, _defines(protocol, '''DREAMAV_MAX_PATH_CHARS DREAMAV_MAX_PROCESS_CHARS
        DREAMAV_ACTION_BLOCKED DREAMAV_ACTION_OBSERVED DREAMAV_MAX_IMAGE_EVENTS
        DREAMAV_IMAGE_PATH_TRUNCATED DREAMAV_MAX_PROCESS_EVENTS DREAMAV_PROCESS_FLAG_EXIT
        DREAMAV_PROCESS_FLAG_PATH_TRUNCATED DREAMAV_PROCESS_FLAG_COMMAND_TRUNCATED'''),
         _part(protocol, 'typedef struct _DREAMAV_IMAGE_AUDIT_STATUS', 'typedef struct _DREAMAV_THREAD_AUDIT_STATUS'),
         _part(queue, 'static ULONG DreamAVCopyUnicode(', 'NTSTATUS DreamAVQueueInitialize('), r'''
typedef struct { BOOLEAN SystemModeImage; } IMAGE_INFO, *PIMAGE_INFO;
static int fail, live, g_ProcessRegistered = 1;
static KSPIN_LOCK g_ProcessEventLock;
static void *allocate(size_t size) {
    void *p;
    if (fail) return NULL;
    p = malloc(size);
    assert(p && live == 0);
    memset(p, 0x55, size);
    ++live;
    return p;
}
#define ExAllocatePoolWithTag(pool,size,tag) allocate(size)
#define ExFreePoolWithTag(p,tag) do { assert(!g_ProcessEventLock && !g_ImageLock && live == 1); --live; free(p); } while (0)
''', _part(queue, 'static DREAMAV_IMAGE_EVENT g_ImageEvents', 'VOID DreamAVImageAuditInitialize('),
         _part(queue, 'VOID DreamAVGetImageAuditStatus(', 'static DREAMAV_THREAD_EVENT_V2 g_ThreadEvents'), r'''
int main(void) {
    DREAMAV_PROCESS_EVENT row;
    DREAMAV_PROCESS_AUDIT_STATUS stats;
    DREAMAV_IMAGE_AUDIT_STATUS images;
    DREAMAV_IMAGE_EVENT image;
    IMAGE_INFO info = {1};
    WCHAR text[DREAMAV_MAX_PROCESS_CHARS + 1] = { 'x', 'y' };
    UNICODE_STRING name = {sizeof(text), sizeof(text), text};
    ULONG i;
    fail = 1;
    DreamAVProcessQueuePush(DREAMAV_ACTION_BLOCKED, 1, 0, NULL, NULL, 0);
    DreamAVProcessQueuePush(DREAMAV_ACTION_OBSERVED, 2, 0, NULL, NULL, DREAMAV_PROCESS_FLAG_EXIT);
    DreamAVGetProcessAuditStatus(&stats);
    assert(stats.TotalObserved == 1 && stats.TotalBlocked == 1 && stats.DroppedEvents == 2 && !stats.QueuedEvents);
    DreamAVImageNotify(&name, NULL, &info);
    info.SystemModeImage = 0;
    DreamAVImageNotify(&name, NULL, &info);
    fail = 0;
    for (i = 0; i <= DREAMAV_MAX_PROCESS_EVENTS; ++i)
        DreamAVProcessQueuePush(DREAMAV_ACTION_OBSERVED, i, 3, &name, NULL, 0);
    DreamAVGetProcessAuditStatus(&stats);
    assert(stats.QueuedEvents == DREAMAV_MAX_PROCESS_EVENTS && stats.DroppedEvents == 3);
    assert(stats.TotalObserved == DREAMAV_MAX_PROCESS_EVENTS + 2 && stats.TotalBlocked == 1);
    for (i = 1; i <= DREAMAV_MAX_PROCESS_EVENTS; ++i) {
        assert(DreamAVProcessQueuePop(&row) == STATUS_SUCCESS && row.ProcessId == i);
        assert(row.Flags == DREAMAV_PROCESS_FLAG_PATH_TRUNCATED && !row.Reserved);
        assert(row.ImageChars == DREAMAV_MAX_PROCESS_CHARS-1 && row.ProcessPath[row.ImageChars] == 0);
        assert(!row.CommandChars && !row.CommandLine[0]);
    }
    assert(DreamAVProcessQueuePop(&row) == STATUS_NO_MORE_ENTRIES);
    info.SystemModeImage = 1;
    g_ImageCallbackRegistered = TRUE;
    g_ImageCallbackStatus = STATUS_SUCCESS;
    for (i = 0; i <= DREAMAV_MAX_IMAGE_EVENTS; ++i) {
        text[0] = (WCHAR)i;
        DreamAVImageNotify(&name, NULL, &info);
    }
    DreamAVGetImageAuditStatus(&images);
    assert(images.QueuedEvents == DREAMAV_MAX_IMAGE_EVENTS && images.DroppedEvents == 2);
    for (i = 0; i < DREAMAV_MAX_IMAGE_EVENTS; ++i) {
        assert(DreamAVImageQueuePop(&image) == STATUS_SUCCESS && image.ImagePath[0] == i);
        assert(image.Flags == DREAMAV_IMAGE_PATH_TRUNCATED && image.ImagePath[image.PathChars] == 0);
    }
    assert(DreamAVImageQueuePop(&image) == STATUS_NO_MORE_ENTRIES);
    assert(!live && !g_ImageLock && !g_ProcessEventLock);
    return 0;
}
''')


def test_api_batch_wraparound_empty_slots_and_owner_isolation(tmp_path):
    folder = DRIVERS / 'DreamAVApiGuard'
    protocol = (folder / 'Protocol.h').read_text(encoding='utf-8')
    source = (folder / 'Driver.c').read_text(encoding='utf-8')
    _run(tmp_path, _defines(protocol, '''DREAMAV_APIG_MAX_EVENTS DREAMAV_APIG_MAX_OWNERS
        DREAMAV_APIG_EVENTS_PER_OWNER DREAMAV_APIG_EVENT_BATCH DREAMAV_APIG_MAX_PATTERN'''),
         protocol[protocol.index('typedef struct _DREAMAV_APIG_EVENT {'):], r'''
static KSPIN_LOCK g_ApigEventLock;
static DREAMAV_APIG_EVENT ring[DREAMAV_APIG_MAX_EVENTS];
static PDREAMAV_APIG_EVENT g_ApigEvents = ring;
static ULONG g_ApigEventHead[DREAMAV_APIG_MAX_OWNERS];
static LONG g_ApigEventCount[DREAMAV_APIG_MAX_OWNERS], g_ApigEventDropped[DREAMAV_APIG_MAX_OWNERS];
#define ApigRead32(p) ((ULONG)*(p))
''', _part(source, 'static ULONG ApigPopEvents(', 'static VOID ApigClearEvents('), r'''
int main(void) {
    static DREAMAV_APIG_EVENTS_OUTPUT out, expected;
    ULONG last = DREAMAV_APIG_EVENTS_PER_OWNER-1, i;
    ring[last].Type = 10;
    ring[last+1].Type = 20;
    ring[0].Type = 30;
    g_ApigEventHead[0] = last;
    g_ApigEventCount[0] = 2;
    g_ApigEventCount[1] = 1;
    g_ApigEventDropped[0] = 7;
    memset(&out, 0x55, sizeof(out));
    expected.Count = 2;
    expected.Dropped = 7;
    expected.Events[0].Type = 10;
    expected.Events[1].Type = 30;
    assert(ApigPopEvents(0, 999, &out) == 2 && !memcmp(&out, &expected, sizeof(out)));
    assert(g_ApigEventHead[0] == 1 && !g_ApigEventCount[0] && g_ApigEventCount[1] == 1);
    memset(&expected, 0, sizeof(expected));
    expected.Count = 1;
    expected.Events[0].Type = 20;
    assert(ApigPopEvents(1, 1, &out) == 1 && !memcmp(&out, &expected, sizeof(out)));
    memset(&expected, 0, sizeof(expected));
    assert(!ApigPopEvents(1, 1, &out) && !memcmp(&out, &expected, sizeof(out)));
    g_ApigEventCount[1] = DREAMAV_APIG_EVENTS_PER_OWNER;
    for (i = 0; i < DREAMAV_APIG_EVENTS_PER_OWNER / DREAMAV_APIG_EVENT_BATCH; ++i)
        assert(ApigPopEvents(1, 999, &out) == DREAMAV_APIG_EVENT_BATCH);
    assert(!g_ApigEventCount[1] && !g_ApigEventLock);
    return 0;
}
''')


def test_wfp_buffered_request_survives_until_last_reader(tmp_path):
    folder = DRIVERS / 'DreamAVWfp'
    protocol = (folder / 'dreamav_wfp_abi.h').read_text(encoding='utf-8')
    source = (folder / 'Driver.c').read_text(encoding='utf-8')
    branch = _part(source, '    } else if (code == DREAMAV_WFP_CONTAIN_LEASE) {',
                   '    } else if (code == DREAMAV_WFP_RELEASE_LEASE) {').split('{', 1)[1]
    _run(tmp_path, _defines(protocol, 'DREAMAV_WFP_MAX_APP_ID_BYTES'),
         _part(protocol, 'typedef struct _DREAMAV_WFP_LEASE_CREATE', 'typedef struct _DREAMAV_WFP_LEASE_HEADER'), r'''
static DREAMAV_WFP_LEASE_CREATE original, shared;
static int calls, fail;
static NTSTATUS CreateLease(const DREAMAV_WFP_LEASE_CREATE *input, DREAMAV_WFP_LEASE_RESPONSE *reply) {
    ++calls;
    assert(!memcmp(input, &original, sizeof(original)));
    memset(reply, 0, sizeof(*reply));
    reply->Size = sizeof(*reply);
    reply->LeaseId = 12;
    /* The production callee still reads input after producing the reply. */
    assert(!memcmp(input, &original, sizeof(original)));
    return fail ? STATUS_DEVICE_NOT_READY : STATUS_SUCCESS;
}
static NTSTATUS dispatch(ULONG in, ULONG out, ULONG *written) {
    struct { struct { void *SystemBuffer; } AssociatedIrp; } entry = {{ &shared }}, *irp = &entry;
    const void *request = &shared;
    ULONG bytes = 0;
    NTSTATUS status;
''', branch, r'''
    *written = bytes;
    return status;
}
int main(void) {
    DREAMAV_WFP_LEASE_RESPONSE out;
    ULONG bytes;
    assert(sizeof(original) == 1200 && sizeof(out) == 32);
    original.Size = sizeof(original);
    original.ProcessId = 4321;
    original.TtlSeconds = 27;
    shared = original;
    assert(dispatch(sizeof(shared)-1, sizeof(out), &bytes) == STATUS_INVALID_PARAMETER && !bytes);
    assert(dispatch(sizeof(shared), sizeof(out)-1, &bytes) == STATUS_BUFFER_TOO_SMALL && !bytes && !calls);
    fail = 1;
    assert(dispatch(sizeof(shared), sizeof(out), &bytes) == STATUS_DEVICE_NOT_READY && !bytes);
    assert(!memcmp(&shared, &original, sizeof(shared)) && calls == 1);
    fail = 0;
    assert(dispatch(sizeof(shared), sizeof(out), &bytes) == STATUS_SUCCESS && bytes == sizeof(out));
    memcpy(&out, &shared, sizeof(out));
    assert(out.Size == sizeof(out) && out.LeaseId == 12 && calls == 2);
    return 0;
}
''')


def test_filter_backup_discards_stale_timeout_and_partial_replies(tmp_path):
    folder = DRIVERS / 'DreamAVFilter'
    protocol = (folder / 'FilterProtocol.h').read_text(encoding='utf-8')
    source = (folder / 'Filter.c').read_text(encoding='utf-8')
    _run(tmp_path, _defines(protocol, '''DREAMAV_MAX_FILE_CHARS DREAMAV_MAX_PROCESS_CHARS
        DREAMAV_BACKUP_TIMEOUT_MS DREAMAV_FILTER_PROTOCOL_VERSION DREAMAV_MESSAGE_BACKUP_REQUEST
        DREAMAV_DECISION_BLOCK DREAMAV_DECISION_ALLOW DREAMAV_FILE_OP_WRITE'''),
         _part(protocol, 'typedef struct _DREAMAV_FILE_MESSAGE', 'typedef struct _DREAMAV_REPLY_PACKET'), r'''
typedef struct { ULONG MajorFunction; struct { struct { ULONG Length; } Write; } Parameters; } IO;
typedef struct { IO *Iopb; ULONG RequestorMode; } CALLBACK, *PFLT_CALLBACK_DATA;
typedef void *PCFLT_RELATED_OBJECTS;
typedef struct { int Port, Rundown; } CONNECTION, *PDREAMAV_CONNECTION;
static CONNECTION client, replacement;
static PDREAMAV_CONNECTION g_BackupClient;
static ULONG g_AccessEnabled, g_AccessGeneration, g_RequestId;
static int g_Unloading, locked, sends, live, scenario;
enum { Valid, TimedOut, Short, WrongId, OldPolicy, Reconnect, Disabled, Stopping, Allow, Failed, NoMemory };
#define FLT_IS_FASTIO_OPERATION(p) FALSE
#define PASSIVE_LEVEL 0
#define KeGetCurrentIrql() 0
#define UserMode 1
#define IRP_MJ_WRITE 2
#define ReadULongAcquire(p) (*(p))
#define InterlockedIncrement(p) (++*(p))
#define DreamAVLock() do { assert(!locked); ++locked; } while (0)
#define DreamAVUnlock() do { assert(locked); --locked; } while (0)
#define ExReleaseRundownProtection(p) do { assert(*(p) == 1 && !locked); --*(p); } while (0)
#define ExFreePoolWithTag(p,t) do { assert(live && !locked); --live; free(p); } while (0)
static PDREAMAV_CONNECTION DreamAVReferenceBackup(CALLBACK *data) {
    assert(data && !client.Rundown);
    ++client.Rundown;
    return &client;
}
static PDREAMAV_FILE_MESSAGE DreamAVBuildMessage(CALLBACK *data, ULONG type, ULONG op, ULONG id, NTSTATUS *s) {
    PDREAMAV_FILE_MESSAGE p;
    assert(data && type == DREAMAV_MESSAGE_BACKUP_REQUEST && op == DREAMAV_FILE_OP_WRITE);
    if (scenario == NoMemory) { *s = STATUS_DEVICE_NOT_READY; return NULL; }
    p = calloc(1, sizeof(*p));
    assert(p && !live);
    ++live;
    p->RequestId = id;
    p->PathChars = 1;
    p->Path[0] = 'x';
    return p;
}
static BOOLEAN DreamAVBackupPathIsProtected(UNICODE_STRING *name, ULONG *gen) {
    assert(name->Length == sizeof(WCHAR));
    *gen = g_AccessGeneration;
    return TRUE;
}
#define DreamAVBackupThrottled(p,n) FALSE
#define g_Filter 1
static NTSTATUS FltSendMessage(int filter, int *port, PDREAMAV_FILE_MESSAGE msg, ULONG size,
                              DREAMAV_SCAN_REPLY *reply, ULONG *len, LARGE_INTEGER *timeout) {
    assert(filter && port == &client.Port && size == sizeof(*msg) && timeout->QuadPart > 123);
    assert(!locked && client.Rundown == 1 && live && *len == sizeof(*reply));
    ++sends;
    reply->Size = sizeof(*reply);
    reply->Version = DREAMAV_FILTER_PROTOCOL_VERSION;
    reply->RequestId = msg->RequestId + (scenario == WrongId);
    reply->Decision = scenario == Allow ? DREAMAV_DECISION_ALLOW : DREAMAV_DECISION_BLOCK;
    if (scenario == Short) --*len;
    if (scenario == OldPolicy) ++g_AccessGeneration;
    if (scenario == Reconnect) g_BackupClient = &replacement;
    if (scenario == Disabled) g_AccessEnabled = 0;
    if (scenario == Stopping) g_Unloading = 1;
    if (scenario == TimedOut) return 0x102; /* STATUS_TIMEOUT is non-negative. */
    return scenario == Failed ? STATUS_DEVICE_NOT_READY : STATUS_SUCCESS;
}
''', _part(source, 'static BOOLEAN DreamAVSendBackupRequest(_In_ PFLT_CALLBACK_DATA Data,',
           'static FLT_PREOP_CALLBACK_STATUS FLTAPI DreamAVPreWrite('), r'''
int main(void) {
    IO io = {IRP_MJ_WRITE, {{16}}};
    CALLBACK data = {&io, UserMode};
    for (scenario = Valid; scenario <= NoMemory; ++scenario) {
        sends = g_Unloading = 0;
        g_AccessEnabled = 1;
        g_BackupClient = &client;
        assert(DreamAVSendBackupRequest(&data, NULL, DREAMAV_FILE_OP_WRITE) == (scenario == Valid));
        assert(sends == (scenario != NoMemory));
        assert(!client.Rundown && !live && !locked);
    }
    return 0;
}
''')
