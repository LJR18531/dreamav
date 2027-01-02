/* User-mode only. arp_callbacks.inc is extracted from the real C source by
 * test_arp_stability.py. No WDK, device handles, network, or driver binaries. */
#ifdef NDEBUG
#error This test requires assertions
#endif
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned char UCHAR;
typedef uint16_t USHORT;
typedef uint32_t ULONG, NET_IFINDEX, NDIS_PORT_NUMBER;
typedef int32_t LONG, NDIS_STATUS, NTSTATUS;
typedef uint64_t ULONGLONG, LARGE_INTEGER;
typedef int KIRQL, KSPIN_LOCK, BOOLEAN;
typedef void *NDIS_HANDLE, *PNDIS_FILTER_PAUSE_PARAMETERS, *PNDIS_FILTER_RESTART_PARAMETERS;
typedef void VOID;
#define TRUE 1
#define FALSE 0
#ifndef _In_
#define _In_
#define _Inout_
#define _Out_
#define _In_reads_(n)
#define _In_reads_bytes_(n)
#endif
#define UNREFERENCED_PARAMETER(p) ((void)(p))
#define STATUS_SUCCESS 0
#define STATUS_INVALID_PARAMETER (-1)
#define STATUS_NO_MORE_ENTRIES (-2)
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_FAILURE (-1)
#define NDIS_STATUS_PAUSED (-2)
#define NDIS_STATUS_INVALID_PARAMETER (-3)
#define NDIS_STATUS_RESOURCES (-4)
#define NdisZeroMemory RtlZeroMemory
#define ExAllocatePoolZero(type, size, tag) calloc(1, (size))
#define ExFreePoolWithTag(p, tag) free(p)
#ifndef _Use_decl_annotations_
#define _Use_decl_annotations_
#endif
#define RtlCopyMemory memcpy
#define RtlZeroMemory(p, n) memset(p, 0, n)
#define RtlCompareMemory(a, b, n) (memcmp(a, b, n) == 0 ? (n) : 0)
#define KeAcquireSpinLock(p, old) do { assert(!*(p)); *(old) = 0; *(p) = 1; } while (0)
#define KeReleaseSpinLock(p, old) do { assert(*(p) && !(old)); *(p) = 0; } while (0)
#define KeQuerySystemTime(t) (*(t) = 1)
#define KeQueryInterruptTime() 10000ULL
#define InterlockedIncrement(p) (++*(p))
#define InterlockedDecrement(p) (--*(p))
static LONG InterlockedExchange(volatile LONG *p, LONG v) { LONG old = *p; *p = v; return old; }
static LONG InterlockedCompareExchange(volatile LONG *p, LONG v, LONG c) {
    LONG old = *p; if (old == c) *p = v; return old;
}

/* WDK 26100 nblreceive.h / nblsend.h. Same property, different bit fields. */
#define NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL 1u
#define NDIS_RECEIVE_FLAGS_RESOURCES 2u
#define NDIS_RECEIVE_FLAGS_SINGLE_QUEUE 0x800u
#define NDIS_RECEIVE_FLAGS_SWITCH_SINGLE_SOURCE 0x8000u
#define NDIS_RETURN_FLAGS_DISPATCH_LEVEL 1u
#define NDIS_RETURN_FLAGS_SINGLE_QUEUE 2u
#define NDIS_RETURN_FLAGS_SWITCH_SINGLE_SOURCE 4u
#define NDIS_SEND_FLAGS_DISPATCH_LEVEL 1u
#define NDIS_SEND_FLAGS_SINGLE_QUEUE 4u
#define NDIS_SEND_FLAGS_SWITCH_SINGLE_SOURCE 0x20u
#define NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL 1u
#define NDIS_SEND_COMPLETE_FLAGS_SINGLE_QUEUE 2u
#define NDIS_SEND_COMPLETE_FLAGS_SWITCH_SINGLE_SOURCE 4u

typedef struct NB { struct NB *next; UCHAR data[96]; ULONG size, mapping; } NB, *PNET_BUFFER;
typedef struct NBL { struct NBL *next; NB *first; int status; ULONG bit; } NBL, *PNET_BUFFER_LIST;
#define NET_BUFFER_LIST_NEXT_NBL(p) ((p)->next)
#define NET_BUFFER_LIST_FIRST_NB(p) ((p)->first)
#define NET_BUFFER_LIST_STATUS(p) ((p)->status)
#define NET_BUFFER_NEXT_NB(p) ((p)->next)
#define NET_BUFFER_DATA_LENGTH(p) ((p)->size)
static UCHAR *NdisGetDataBuffer(NB *p, ULONG n, UCHAR *tmp, ULONG align, ULONG offset) {
    assert(n <= p->size && n <= 64 && align == 1 && offset == 0);
    if (p->mapping == 2) return NULL;
    if (!p->mapping) return p->data;
    memcpy(tmp, p->data, n);
    return tmp;
}

/* Each mock filter handle points at its NDIS-registered module context. */
typedef struct {
    ULONG MiniportMediaType;
    NET_IFINDEX IfIndex, BaseMiniportIfIndex;
} NDIS_FILTER_ATTACH_PARAMETERS, *PNDIS_FILTER_ATTACH_PARAMETERS;
typedef struct {
    struct { ULONG Type, Revision, Size; } Header;
    ULONG Flags;
} NDIS_FILTER_ATTRIBUTES;
#define NdisMedium802_3 0
#define NDIS_OBJECT_TYPE_FILTER_ATTRIBUTES 1
#define NDIS_FILTER_ATTRIBUTES_REVISION_1 1
#define NDIS_SIZEOF_FILTER_ATTRIBUTES_REVISION_1 sizeof(NDIS_FILTER_ATTRIBUTES)
static NDIS_HANDLE handle;
static NDIS_STATUS NdisFSetAttributes(NDIS_HANDLE h, NDIS_HANDLE ctx, NDIS_FILTER_ATTRIBUTES *a) {
    assert(a->Header.Type == NDIS_OBJECT_TYPE_FILTER_ATTRIBUTES && a->Header.Revision == 1);
    assert(a->Header.Size == sizeof(*a) && a->Flags == 0);
    *(NDIS_HANDLE *)h = ctx;
    return NDIS_STATUS_SUCCESS;
}
static ULONG indicated, returned, sent, completed, lastIndicated;
static ULONG rxFlags, txFlags, expectedReturnFlags, completeFlags;
static int expectedStatus;
static ULONG record(NDIS_HANDLE h, NBL *head, ULONG *seen, int checkStatus) {
    ULONG count = 0;
    assert(h == &handle && head != NULL);
    while (head != NULL) {
        assert((*seen & head->bit) == 0 && head->bit > *seen); /* once, in order */
        if (checkStatus) assert(head->status == expectedStatus);
        *seen |= head->bit;
        ++count;
        head = head->next;
    }
    return count;
}
static void NdisFIndicateReceiveNetBufferLists(NDIS_HANDLE h, NBL *p, ULONG port, ULONG n, ULONG flags) {
    assert(port == 7 && flags == rxFlags && p->bit > lastIndicated);
    lastIndicated = p->bit;
    assert(record(h, p, &indicated, 0) == n);
}
static void NdisFReturnNetBufferLists(NDIS_HANDLE h, NBL *p, ULONG flags) {
    assert(!(rxFlags & NDIS_RECEIVE_FLAGS_RESOURCES) && flags == expectedReturnFlags);
    record(h, p, &returned, 0);
}
static void NdisFSendNetBufferLists(NDIS_HANDLE h, NBL *p, ULONG port, ULONG flags) {
    assert(port == 7 && flags == txFlags);
    record(h, p, &sent, 0);
}
static void NdisFSendNetBufferListsComplete(NDIS_HANDLE h, NBL *p, ULONG flags) {
    assert(flags == completeFlags);
    record(h, p, &completed, 1);
}

#include "dreamav_arp_abi.h"
#include "arp_callbacks.inc"

enum { COUNT = 4, ALL = (1 << COUNT) - 1 };
static NBL chain[COUNT];
static NB packets[COUNT][2];

/* Each NBL starts with a short NB. Only a second NB can be rejected. */
static void reset(ULONG mask) {
    ULONG i;
    indicated = returned = sent = completed = lastIndicated = 0;
    expectedStatus = NDIS_STATUS_SUCCESS;
    memset(packets, 0, sizeof(packets));
    for (i = 0; i < COUNT; ++i) {
        NB *nb = &packets[i][1];
        ULONG pos = 12, tag;
        chain[i].bit = 1u << i;
        chain[i].status = 77;
        chain[i].next = i + 1 < COUNT ? &chain[i + 1] : NULL;
        chain[i].first = &packets[i][0];
        chain[i].first->size = 41;
        chain[i].first->next = nb;
        nb->mapping = i & 1;
        for (tag = 0; tag < (i == 3 ? 4 : i); ++tag) {
            nb->data[pos] = 0x81;
            pos += 4;
        }
        nb->data[pos] = 8; nb->data[pos + 1] = 6;
        pos += 2;
        nb->size = i == 3 ? 96 : pos + 28;
        nb->data[pos + 1] = 1; nb->data[pos + 2] = 8;
        nb->data[pos + 4] = 6; nb->data[pos + 5] = 4; nb->data[pos + 7] = 1;
        nb->data[pos + 8] = (mask & chain[i].bit) ? 0 : 2;
    }
}

static void check_links(void) {
    ULONG i;
    for (i = 0; i < COUNT; ++i) {
        assert(chain[i].next == (i + 1 < COUNT ? &chain[i + 1] : NULL));
        assert(chain[i].status == 77);
    }
}

static void check_rebind(NET_IFINDEX index, NET_IFINDEX base) {
    NDIS_FILTER_ATTACH_PARAMETERS params = { NdisMedium802_3, index, base };
    NDIS_FILTER_ATTACH_PARAMETERS otherParams = { NdisMedium802_3, 43, 45 };
    NDIS_HANDLE other = NULL;
    NB *frame = &packets[0][1];
    assert(DreamAVArpAttach(&handle, NULL, &params) == 0);
    assert(DreamAVArpAttach(&other, NULL, &otherParams) == 0);
    assert(g_ArpAttachedInterfaces == 2 && g_ArpRunningInterfaces == 0);
    assert(DreamAVArpRestart(handle, NULL) == 0 && DreamAVArpRestart(other, NULL) == 0);
    reset(0);
    frame->data[28] = 10; /* Non-zero sender IP, initially the same on both links. */
    rxFlags = NDIS_RECEIVE_FLAGS_RESOURCES;
    DreamAVArpReceiveNetBufferLists(handle, chain, 7, COUNT, rxFlags);
    assert(indicated == ALL && !returned);
    assert(!DreamAVArpInspectFrame(43, DREAMAV_ARP_DIR_INBOUND, frame->data, frame->size));
    assert(DreamAVArpPause(handle, NULL) == 0);
    DreamAVArpDetach(handle);
    assert(g_ArpAttachedInterfaces == 1 && g_ArpRunningInterfaces == 1);
    assert(DreamAVArpAttach(&handle, NULL, &params) == 0 && DreamAVArpRestart(handle, NULL) == 0);
    reset(0);
    frame->data[28] = 10;
    frame->data[22] = 4; /* Same IP, different unicast MAC on the new link. */
    DreamAVArpReceiveNetBufferLists(handle, chain, 7, COUNT, rxFlags);
    assert(indicated == ALL && !returned);
    assert(DreamAVArpInspectFrame(43, DREAMAV_ARP_DIR_INBOUND, frame->data, frame->size));
    assert(DreamAVArpPause(handle, NULL) == 0 && DreamAVArpPause(other, NULL) == 0);
    DreamAVArpDetach(handle);
    DreamAVArpDetach(other);
    assert(!g_ArpAttachedInterfaces && !g_ArpRunningInterfaces && !g_ArpLock);
}

int main(void) {
    ULONG mask, flags, borrowed;
    NDIS_FILTER_ATTACH_PARAMETERS params = { NdisMedium802_3, 0, 42 };
    DREAMAV_ARP_CONFIG config = {0};
    DREAMAV_ARP_STATUS status;
    DREAMAV_ARP_EVENT event;
    assert(DreamAVArpAttach(&handle, NULL, &params) == 0 && g_ArpAttachedInterfaces == 1);
    assert(DreamAVArpRestart(handle, NULL) == 0 && DreamAVArpRestart(handle, NULL) == 0);
    assert(g_ArpRunningInterfaces == 1);
    config.Version = DREAMAV_ARP_ABI_VERSION;
    config.Mode = DREAMAV_ARP_MODE_BLOCK;
    config.Flags = DREAMAV_ARP_FLAG_ALLOW_UNICAST_ONLY;
    config.BlockReasons = DREAMAV_ARP_REASON_INVALID_SENDER;
    assert(DreamAVArpSetConfig(&config, &status) == STATUS_SUCCESS);
    assert(status.Active && status.DriverVersion == 0x10100u && status.Version == 1);
    for (flags = 0; flags < 8; ++flags) {
        expectedReturnFlags = completeFlags = flags;
        txFlags = (flags & 1) | ((flags & 2) << 1) | ((flags & 4) << 3) | 0x80u;
        for (mask = 0; mask <= ALL; ++mask) {
            for (borrowed = 0; borrowed <= 1; ++borrowed) {
                rxFlags = (flags & 1) | (borrowed << 1) | ((flags & 2) << 10) | ((flags & 4) << 13) | 0x10u;
                reset(mask);
                DreamAVArpReceiveNetBufferLists(handle, chain, 7, COUNT, rxFlags);
                assert(indicated == (ALL ^ mask));
                assert(returned == (borrowed ? 0 : mask));
                if (borrowed) check_links();
                assert(!g_ArpLock);
            }
            reset(mask);
            DreamAVArpSendNetBufferLists(handle, chain, 7, txFlags);
            assert(sent == (ALL ^ mask) && completed == mask && !g_ArpLock);
        }
    }
    assert(g_ArpEventCount == DREAMAV_ARP_MAX_EVENTS && g_ArpDropped > 0);
    assert(DreamAVArpPopEvent(&event) == STATUS_SUCCESS && event.InterfaceIndex == 42);
    DreamAVArpClearEvents();
    assert(DreamAVArpPopEvent(&event) == STATUS_NO_MORE_ENTRIES);
    reset(ALL);
    packets[0][1].mapping = 2; /* cannot map */
    packets[1][1].size--;    /* truncated tagged frame */
    rxFlags = 2;
    DreamAVArpReceiveNetBufferLists(handle, chain, 7, COUNT, rxFlags);
    assert(indicated == 3 && returned == 0);
    check_links();
    assert(DreamAVArpPause(handle, NULL) == 0 && DreamAVArpPause(handle, NULL) == 0);
    assert(g_ArpRunningInterfaces == 0);
    assert(DreamAVArpSetConfig(&config, &status) == 0 && !status.Active);
    reset(ALL);
    DreamAVArpReceiveNetBufferLists(handle, chain, 7, COUNT, rxFlags);
    assert(indicated == ALL && !returned);
    check_links();
    expectedStatus = NDIS_STATUS_PAUSED;
    DreamAVArpSendNetBufferLists(handle, chain, 7, txFlags);
    assert(!sent && completed == ALL);
    /* Already outstanding sends and receives still finish while paused. */
    reset(0);
    rxFlags = 0;
    expectedStatus = 77;
    DreamAVArpSendNetBufferListsComplete(handle, chain, completeFlags);
    DreamAVArpReturnNetBufferLists(handle, chain, expectedReturnFlags);
    assert(completed == ALL && returned == ALL);
    assert(DreamAVArpRestart(handle, NULL) == 0 && g_ArpRunningInterfaces == 1);
    assert(DreamAVArpClear() == 0);
    reset(ALL);
    DreamAVArpSendNetBufferLists(handle, chain, 7, txFlags);
    DreamAVArpReceiveNetBufferLists(handle, chain, 7, COUNT, rxFlags);
    assert(sent == ALL && indicated == ALL && !returned && !completed);
    check_links();
    assert(DreamAVArpPause(handle, NULL) == 0);
    DreamAVArpDetach(handle);
    config.BlockReasons = DREAMAV_ARP_REASON_DUPLICATE_CLAIM;
    assert(DreamAVArpSetConfig(&config, &status) == 0 && !status.Active);
    check_rebind(42, 45); /* Use module index, not the shared base index. */
    check_rebind(0, 42);  /* Fall back to the miniport index. */
    return 0;
}
