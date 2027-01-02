/* DreamAV ARP guard - NDIS 6.30 lightweight filter driver.
 *
 * Clean-room implementation.  The filter inspects Ethernet frames carrying
 * ARP (EtherType 0x0806) in both directions and compares sender IP/MAC pairs
 * with operator-supplied gateway/static bindings plus a bounded duplicate
 * claim table.  Matching packets are recorded in monitor mode and selectively
 * dropped in block mode according to BlockReasons.
 *
 * Design notes:
 *   - Only lightweight per-packet work: an off fast path returns immediately;
 *     ARP inspection linearises at most 64 bytes per NET_BUFFER with no
 *     pool allocation and walks every NET_BUFFER in an NBL.
 *   - Config/event state is a small fixed set of globals protected by one
 *     spin lock; no pool allocation in the data path.
 *   - Default BlockReasons covers high-confidence gateway/static mismatches
 *     only.  Duplicate-claim blocking must be opted into, keeping false
 *     positives low on networks where DHCP reassigns addresses.
 *   - Gateway MAC learning (when GatewayMac is zero and LEARN_GATEWAY is set)
 *     accepts only inbound ARP messages claiming the configured gateway IP,
 *     never local outbound claims.  Static GatewayMac is recommended on
 *     untrusted LANs because any first-seen learning is inherently racy.
 *   - Requires installation as an NDIS lightweight filter (netcfg + INF).
 */
#include <ndis.h>
#include "dreamav_arp_abi.h"

C_ASSERT(sizeof(DREAMAV_ARP_CONFIG) == 288);
C_ASSERT(sizeof(DREAMAV_ARP_STATUS) == 72);
C_ASSERT(FIELD_OFFSET(DREAMAV_ARP_STATUS, DriverVersion) == 52);
C_ASSERT(sizeof(DREAMAV_ARP_EVENT) == 56);

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD DreamAVArpDriverUnload;
static DRIVER_DISPATCH DreamAVArpDispatch;
static FILTER_ATTACH DreamAVArpAttach;
static FILTER_DETACH DreamAVArpDetach;
static FILTER_PAUSE DreamAVArpPause;
static FILTER_RESTART DreamAVArpRestart;
static FILTER_SEND_NET_BUFFER_LISTS DreamAVArpSendNetBufferLists;
static FILTER_SEND_NET_BUFFER_LISTS_COMPLETE DreamAVArpSendNetBufferListsComplete;
static FILTER_CANCEL_SEND_NET_BUFFER_LISTS DreamAVArpCancelSend;
static FILTER_RECEIVE_NET_BUFFER_LISTS DreamAVArpReceiveNetBufferLists;
static FILTER_RETURN_NET_BUFFER_LISTS DreamAVArpReturnNetBufferLists;
static FILTER_NET_PNP_EVENT DreamAVArpNetPnPEvent;
static FILTER_DEVICE_PNP_EVENT_NOTIFY DreamAVArpDevicePnPEventNotify;
static FILTER_STATUS DreamAVArpStatus;
static FILTER_SET_OPTIONS DreamAVArpSetOptions;

#define DREAMAV_ARP_POOL_TAG 'pvrA'
#define DREAMAV_ARP_MAX_LEARN 128u
#define DREAMAV_ARP_DIR_INBOUND 1u
#define DREAMAV_ARP_DIR_OUTBOUND 2u

typedef struct _DREAMAV_ARP_FILTER_CONTEXT {
    NDIS_HANDLE NdisFilterHandle;
    NET_IFINDEX IfIndex;
    NET_IFINDEX BaseMiniportIfIndex;
    volatile LONG Paused;
} DREAMAV_ARP_FILTER_CONTEXT, *PDREAMAV_ARP_FILTER_CONTEXT;

typedef struct _DREAMAV_ARP_LEARN_ENTRY {
    UCHAR Ip[4];
    UCHAR Mac[6];
    UCHAR Valid;
    UCHAR Reserved;
    ULONG IfIndex;
    ULONGLONG LastSeenMs;
} DREAMAV_ARP_LEARN_ENTRY, *PDREAMAV_ARP_LEARN_ENTRY;

static NDIS_HANDLE g_FilterDriverHandle;
static NDIS_HANDLE g_ControlDeviceHandle;
static PDEVICE_OBJECT g_ControlDevice;
static DRIVER_DISPATCH *g_MajorFunctions[IRP_MJ_MAXIMUM_FUNCTION + 1];

static KSPIN_LOCK g_ArpLock;
static volatile ULONG g_ArpMode;
static DREAMAV_ARP_CONFIG g_ArpConfig;
static UCHAR g_ArpEffectiveGatewayMac[6];
static volatile LONG g_ArpAttachedInterfaces;
static volatile LONG g_ArpRunningInterfaces;
static ULONG g_ArpLastError;
static ULONG g_ArpObserved;
static ULONG g_ArpBlocked;
static ULONG g_ArpDropped;
static ULONG g_ArpEventHead;
static ULONG g_ArpEventCount;
static DREAMAV_ARP_EVENT g_ArpEvents[DREAMAV_ARP_MAX_EVENTS];
static DREAMAV_ARP_LEARN_ENTRY g_ArpLearn[DREAMAV_ARP_MAX_LEARN];

static NDIS_STRING g_FriendlyName = RTL_CONSTANT_STRING(L"DreamAV ARP Guard");
static NDIS_STRING g_UniqueName =
    RTL_CONSTANT_STRING(L"{6D2F7A41-3B8E-4C65-A9F1-0D7B5C2E8A14}");
static NDIS_STRING g_ServiceName = RTL_CONSTANT_STRING(L"DreamAVArp");
static NDIS_STRING g_DeviceName = RTL_CONSTANT_STRING(DREAMAV_ARP_DEVICE_NAME);
static NDIS_STRING g_SymbolicName = RTL_CONSTANT_STRING(DREAMAV_ARP_SYMBOLIC_NAME);
static UNICODE_STRING g_DeviceSddl =
    RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

static BOOLEAN DreamAVArpEqual(_In_reads_bytes_(Length) const UCHAR *A,
                                _In_reads_bytes_(Length) const UCHAR *B, _In_ ULONG Length)
{
    return RtlCompareMemory(A, B, Length) == Length;
}

static BOOLEAN DreamAVArpIpIsZero(_In_reads_(4) const UCHAR *Ip)
{
    return (Ip[0] | Ip[1] | Ip[2] | Ip[3]) == 0;
}

static BOOLEAN DreamAVArpMacIsZero(_In_reads_(6) const UCHAR *Mac)
{
    return (Mac[0] | Mac[1] | Mac[2] | Mac[3] | Mac[4] | Mac[5]) == 0;
}

static BOOLEAN DreamAVArpMacIsBroadcastOrMulticast(_In_reads_(6) const UCHAR *Mac)
{
    return (Mac[0] & 0x01u) != 0;
}

static ULONGLONG DreamAVArpNowMs(VOID)
{
    return (ULONGLONG)(KeQueryInterruptTime() / 10000ULL);
}

static VOID DreamAVArpRecordEventLocked(_In_ ULONG InterfaceIndex,
                                        _In_ ULONG Direction,
                                        _In_ ULONG Operation,
                                        _In_ ULONG Reasons,
                                        _In_ BOOLEAN Blocked,
                                        _In_reads_(6) const UCHAR *SenderMac,
                                        _In_reads_(4) const UCHAR *SenderIp,
                                        _In_reads_(6) const UCHAR *TargetMac,
                                        _In_reads_(4) const UCHAR *TargetIp)
{
    PDREAMAV_ARP_EVENT slot;
    LARGE_INTEGER now;
    g_ArpObserved++;
    if (Blocked) {
        g_ArpBlocked++;
    }
    if (g_ArpEventCount >= DREAMAV_ARP_MAX_EVENTS) {
        g_ArpDropped++;
        return;
    }
    slot = &g_ArpEvents[g_ArpEventHead];
    RtlZeroMemory(slot, sizeof(*slot));
    KeQuerySystemTime(&now);
    slot->Time = now;
    slot->InterfaceIndex = InterfaceIndex;
    slot->Direction = Direction;
    slot->Operation = Operation;
    slot->Reasons = Reasons;
    slot->Blocked = Blocked ? 1u : 0u;
    RtlCopyMemory(slot->SenderMac, SenderMac, 6);
    RtlCopyMemory(slot->SenderIp, SenderIp, 4);
    RtlCopyMemory(slot->TargetMac, TargetMac, 6);
    RtlCopyMemory(slot->TargetIp, TargetIp, 4);
    g_ArpEventHead = (g_ArpEventHead + 1u) % DREAMAV_ARP_MAX_EVENTS;
    g_ArpEventCount++;
}

static ULONG DreamAVArpEvaluateDuplicateLocked(_In_ ULONG IfIndex,
                                               _In_reads_(4) const UCHAR *Ip,
                                               _In_reads_(6) const UCHAR *Mac,
                                               _In_ ULONGLONG NowMs,
                                               _In_ ULONGLONG WindowMs)
{
    ULONG i;
    ULONG freeIndex = DREAMAV_ARP_MAX_LEARN;
    ULONG oldestIndex = 0;
    ULONGLONG oldestSeen = ~0ULL;
    for (i = 0; i < DREAMAV_ARP_MAX_LEARN; i++) {
        PDREAMAV_ARP_LEARN_ENTRY entry = &g_ArpLearn[i];
        if (!entry->Valid) {
            if (freeIndex == DREAMAV_ARP_MAX_LEARN) {
                freeIndex = i;
            }
            continue;
        }
        if (entry->LastSeenMs < oldestSeen) {
            oldestSeen = entry->LastSeenMs;
            oldestIndex = i;
        }
        if (entry->IfIndex == IfIndex &&
            DreamAVArpEqual(entry->Ip, Ip, 4)) {
            if (DreamAVArpEqual(entry->Mac, Mac, 6)) {
                entry->LastSeenMs = NowMs;
                return 0;
            }
            if (NowMs >= entry->LastSeenMs &&
                (NowMs - entry->LastSeenMs) <= WindowMs) {
                return DREAMAV_ARP_REASON_DUPLICATE_CLAIM;
            }
            RtlCopyMemory(entry->Mac, Mac, 6);
            entry->LastSeenMs = NowMs;
            return 0;
        }
    }
    i = (freeIndex != DREAMAV_ARP_MAX_LEARN) ? freeIndex : oldestIndex;
    g_ArpLearn[i].Valid = 1;
    g_ArpLearn[i].IfIndex = IfIndex;
    RtlCopyMemory(g_ArpLearn[i].Ip, Ip, 4);
    RtlCopyMemory(g_ArpLearn[i].Mac, Mac, 6);
    g_ArpLearn[i].LastSeenMs = NowMs;
    return 0;
}

/* Inspect one Ethernet frame.  Returns TRUE when the frame should be dropped.
 * Frame data has already been linearised by the caller into at least 42 bytes
 * when available. */
#define DREAMAV_ARP_VLAN_MAX_DEPTH 4u

static BOOLEAN DreamAVArpIsVlanTpid(_In_ USHORT EtherType)
{
    return EtherType == 0x8100u || EtherType == 0x88A8u ||
           EtherType == 0x9100u || EtherType == 0x9200u;
}

/* Inspect one Ethernet frame.  Returns TRUE when the frame should be dropped.
 * Frame data has already been linearised by the caller into at least 42 bytes
 * when available (up to 64 bytes, enough for four stacked VLAN tags plus ARP). */
static BOOLEAN DreamAVArpInspectFrame(_In_ ULONG IfIndex,
                                      _In_ ULONG Direction,
                                      _In_reads_bytes_(Length) const UCHAR *Frame,
                                      _In_ ULONG Length)
{
    ULONG offset = 14;
    ULONG vlanDepth = 0;
    USHORT etherType;
    const UCHAR *arp;
    USHORT opcode;
    ULONG reasons = 0;
    ULONG mode;
    KIRQL oldIrql;
    ULONG i;
    ULONGLONG nowMs;
    ULONGLONG windowMs;
    BOOLEAN blocked = FALSE;
    BOOLEAN senderInvalid;

    if (g_ArpMode == DREAMAV_ARP_MODE_OFF || Frame == NULL || Length < 14) {
        return FALSE;
    }
    etherType = (USHORT)(((USHORT)Frame[12] << 8) | Frame[13]);
    while (DreamAVArpIsVlanTpid(etherType) && vlanDepth < DREAMAV_ARP_VLAN_MAX_DEPTH) {
        if (Length < offset + 4u) {
            return FALSE;
        }
        etherType = (USHORT)(((USHORT)Frame[offset + 2u] << 8) |
                             Frame[offset + 3u]);
        offset += 4u;
        vlanDepth++;
    }
    if (etherType != 0x0806u || Length < offset + 28u) {
        return FALSE;
    }
    arp = Frame + offset;
    if ((((USHORT)arp[0] << 8) | arp[1]) != 1u || /* Ethernet */
        (((USHORT)arp[2] << 8) | arp[3]) != 0x0800u || /* IPv4 */
        arp[4] != 6u || arp[5] != 4u) {
        return FALSE;
    }
    opcode = (USHORT)(((USHORT)arp[6] << 8) | arp[7]);
    if (opcode != 1u && opcode != 2u) {
        return FALSE;
    }

    KeAcquireSpinLock(&g_ArpLock, &oldIrql);
    mode = g_ArpMode;
    if (mode == DREAMAV_ARP_MODE_OFF) {
        KeReleaseSpinLock(&g_ArpLock, oldIrql);
        return FALSE;
    }
    /* Sample in lock order so concurrent packets cannot move LastSeenMs back. */
    nowMs = DreamAVArpNowMs();
    windowMs = (ULONGLONG)g_ArpConfig.WindowSeconds * 1000ULL;
    senderInvalid = DreamAVArpMacIsZero(arp + 8) ||
                    DreamAVArpMacIsBroadcastOrMulticast(arp + 8);
    if ((g_ArpConfig.Flags & DREAMAV_ARP_FLAG_ALLOW_UNICAST_ONLY) != 0 &&
        senderInvalid) {
        reasons |= DREAMAV_ARP_REASON_INVALID_SENDER;
    }
    if (!DreamAVArpIpIsZero(g_ArpConfig.GatewayIp) &&
        DreamAVArpEqual(arp + 14, g_ArpConfig.GatewayIp, 4)) {
        if (!DreamAVArpMacIsZero(g_ArpConfig.GatewayMac)) {
            if (!DreamAVArpEqual(arp + 8, g_ArpConfig.GatewayMac, 6)) {
                reasons |= DREAMAV_ARP_REASON_GATEWAY_MISMATCH;
            }
        } else if ((g_ArpConfig.Flags & DREAMAV_ARP_FLAG_LEARN_GATEWAY) != 0) {
            if (DreamAVArpMacIsZero(g_ArpEffectiveGatewayMac)) {
                /* Learn only from inbound gateway claims (requests or
                 * replies) with a valid unicast sender MAC.  Local outbound
                 * claims are never trusted as the learning source because a
                 * local attacker could poison the cache before the real
                 * gateway speaks. */
                if (!senderInvalid &&
                    Direction == DREAMAV_ARP_DIR_INBOUND &&
                    (opcode == 1u || opcode == 2u)) {
                    RtlCopyMemory(g_ArpEffectiveGatewayMac, arp + 8, 6);
                }
            } else if (!DreamAVArpEqual(arp + 8, g_ArpEffectiveGatewayMac, 6)) {
                reasons |= DREAMAV_ARP_REASON_GATEWAY_MISMATCH;
            }
        }
    }
    for (i = 0; i < g_ArpConfig.BindingCount && i < DREAMAV_ARP_MAX_BINDINGS; i++) {
        PDREAMAV_ARP_BINDING binding = &g_ArpConfig.Bindings[i];
        if (DreamAVArpEqual(arp + 14, binding->Ip, 4) &&
            !DreamAVArpEqual(arp + 8, binding->Mac, 6)) {
            reasons |= DREAMAV_ARP_REASON_STATIC_MISMATCH;
            break;
        }
    }
    if (!DreamAVArpIpIsZero(arp + 14) && !senderInvalid) {
        reasons |= DreamAVArpEvaluateDuplicateLocked(IfIndex, arp + 14, arp + 8,
                                                     nowMs, windowMs);
    }
    if (reasons != 0) {
        blocked = (mode == DREAMAV_ARP_MODE_BLOCK &&
                   (reasons & g_ArpConfig.BlockReasons) != 0);
        DreamAVArpRecordEventLocked(IfIndex, Direction, opcode, reasons, blocked,
                                    arp + 8, arp + 14, arp + 18, arp + 24);
    }
    KeReleaseSpinLock(&g_ArpLock, oldIrql);
    return blocked;
}

static BOOLEAN DreamAVArpInspectNetBuffer(_In_ ULONG IfIndex, _In_ ULONG Direction,
                                          _In_ PNET_BUFFER NetBuffer)
{
    UCHAR storage[64];
    UCHAR *data;
    ULONG length;
    if (g_ArpMode == DREAMAV_ARP_MODE_OFF || NetBuffer == NULL) {
        return FALSE;
    }
    length = NET_BUFFER_DATA_LENGTH(NetBuffer);
    if (length < 42u) {
        return FALSE;
    }
    data = NdisGetDataBuffer(NetBuffer, (length < sizeof(storage)) ? length : sizeof(storage),
                             storage, 1, 0);
    if (data == NULL) {
        return FALSE;
    }
    return DreamAVArpInspectFrame(IfIndex, Direction, data,
                                  (length < sizeof(storage)) ? length : sizeof(storage));
}

/* An NBL may chain several NET_BUFFERs.  Check all of them and drop the whole
 * NBL when any segment matches, otherwise a crafted second NB could bypass. */
static BOOLEAN DreamAVArpInspectNetBufferList(_In_ ULONG IfIndex,
                                              _In_ ULONG Direction,
                                              _In_ PNET_BUFFER_LIST Nbl)
{
    PNET_BUFFER nb;
    if (Nbl == NULL) {
        return FALSE;
    }
    for (nb = NET_BUFFER_LIST_FIRST_NB(Nbl); nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
        if (DreamAVArpInspectNetBuffer(IfIndex, Direction, nb)) {
            return TRUE;
        }
    }
    return FALSE;
}

static VOID DreamAVArpAppendNbl(_Inout_ PNET_BUFFER_LIST *Head,
                                _Inout_ PNET_BUFFER_LIST *Tail,
                                _In_ PNET_BUFFER_LIST Nbl)
{
    NET_BUFFER_LIST_NEXT_NBL(Nbl) = NULL;
    if (*Tail == NULL) {
        *Head = Nbl;
        *Tail = Nbl;
    } else {
        NET_BUFFER_LIST_NEXT_NBL(*Tail) = Nbl;
        *Tail = Nbl;
    }
}

static ULONG DreamAVArpInterfaceIndex(_In_ const DREAMAV_ARP_FILTER_CONTEXT *Context)
{
    return Context->IfIndex != 0 ? Context->IfIndex : Context->BaseMiniportIfIndex;
}

/* Completion flags are not the same bitfield as send flags.  Subsets of a
 * single-queue/single-source chain retain those properties. */
static VOID DreamAVArpCompleteSend(_In_ NDIS_HANDLE Handle, _In_ PNET_BUFFER_LIST Head,
                                  _In_ ULONG SendFlags, _In_ NDIS_STATUS Status)
{
    PNET_BUFFER_LIST nbl;
    ULONG flags = 0;
    if (SendFlags & NDIS_SEND_FLAGS_DISPATCH_LEVEL) {
        flags |= NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL;
    }
    if (SendFlags & NDIS_SEND_FLAGS_SINGLE_QUEUE) {
        flags |= NDIS_SEND_COMPLETE_FLAGS_SINGLE_QUEUE;
    }
    if (SendFlags & NDIS_SEND_FLAGS_SWITCH_SINGLE_SOURCE) {
        flags |= NDIS_SEND_COMPLETE_FLAGS_SWITCH_SINGLE_SOURCE;
    }
    for (nbl = Head; nbl != NULL; nbl = NET_BUFFER_LIST_NEXT_NBL(nbl)) {
        NET_BUFFER_LIST_STATUS(nbl) = Status;
    }
    NdisFSendNetBufferListsComplete(Handle, Head, flags);
}

static VOID DreamAVArpSendNetBufferLists(_In_ NDIS_HANDLE FilterModuleContext,
                                         _In_ PNET_BUFFER_LIST NetBufferList,
                                         _In_ NDIS_PORT_NUMBER PortNumber,
                                         _In_ ULONG SendFlags)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx = (PDREAMAV_ARP_FILTER_CONTEXT)FilterModuleContext;
    PNET_BUFFER_LIST current = NetBufferList;
    PNET_BUFFER_LIST allowedHead = NULL, allowedTail = NULL;
    PNET_BUFFER_LIST dropHead = NULL, dropTail = NULL;
    ULONG ifIndex;

    if (ctx == NULL || NetBufferList == NULL) {
        return;
    }
    if (InterlockedCompareExchange(&ctx->Paused, 0, 0)) {
        DreamAVArpCompleteSend(ctx->NdisFilterHandle, NetBufferList, SendFlags,
                               NDIS_STATUS_PAUSED);
        return;
    }
    if (g_ArpMode == DREAMAV_ARP_MODE_OFF) {
        NdisFSendNetBufferLists(ctx->NdisFilterHandle, NetBufferList, PortNumber, SendFlags);
        return;
    }
    ifIndex = DreamAVArpInterfaceIndex(ctx);
    while (current != NULL) {
        PNET_BUFFER_LIST next = NET_BUFFER_LIST_NEXT_NBL(current);
        if (DreamAVArpInspectNetBufferList(ifIndex, DREAMAV_ARP_DIR_OUTBOUND,
                                           current)) {
            DreamAVArpAppendNbl(&dropHead, &dropTail, current);
        } else {
            DreamAVArpAppendNbl(&allowedHead, &allowedTail, current);
        }
        current = next;
    }
    if (allowedHead != NULL) {
        NdisFSendNetBufferLists(ctx->NdisFilterHandle, allowedHead, PortNumber, SendFlags);
    }
    if (dropHead != NULL) {
        DreamAVArpCompleteSend(ctx->NdisFilterHandle, dropHead, SendFlags, NDIS_STATUS_SUCCESS);
    }
}

static VOID DreamAVArpSendNetBufferListsComplete(_In_ NDIS_HANDLE FilterModuleContext,
                                                 _In_ PNET_BUFFER_LIST NetBufferList,
                                                 _In_ ULONG SendCompleteFlags)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx = (PDREAMAV_ARP_FILTER_CONTEXT)FilterModuleContext;
    if (ctx != NULL) {
        NdisFSendNetBufferListsComplete(ctx->NdisFilterHandle, NetBufferList, SendCompleteFlags);
    }
}

static VOID DreamAVArpReceiveNetBufferLists(_In_ NDIS_HANDLE FilterModuleContext,
                                            _In_ PNET_BUFFER_LIST NetBufferLists,
                                            _In_ NDIS_PORT_NUMBER PortNumber,
                                            _In_ ULONG NumberOfNetBufferLists,
                                            _In_ ULONG ReceiveFlags)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx = (PDREAMAV_ARP_FILTER_CONTEXT)FilterModuleContext;
    PNET_BUFFER_LIST current = NetBufferLists;
    PNET_BUFFER_LIST allowedHead = NULL, allowedTail = NULL;
    PNET_BUFFER_LIST dropHead = NULL, dropTail = NULL;
    ULONG allowedCount = 0;
    ULONG returnFlags = 0;
    ULONG ifIndex;

    if (ctx == NULL || NetBufferLists == NULL) {
        return;
    }
    if (g_ArpMode == DREAMAV_ARP_MODE_OFF || InterlockedCompareExchange(&ctx->Paused, 0, 0)) {
        NdisFIndicateReceiveNetBufferLists(ctx->NdisFilterHandle, NetBufferLists,
                                           PortNumber, NumberOfNetBufferLists, ReceiveFlags);
        return;
    }
    ifIndex = DreamAVArpInterfaceIndex(ctx);
    if (ReceiveFlags & NDIS_RECEIVE_FLAGS_RESOURCES) {
        /* Borrowed chain: NDIS reclaims ALL original NBLs on callback return.
         * Indicate allowed NBLs synchronously, restoring each link. Never
         * explicitly return a dropped NBL or relink this chain into subsets. */
        while (current != NULL) {
            PNET_BUFFER_LIST next = NET_BUFFER_LIST_NEXT_NBL(current);
            if (!DreamAVArpInspectNetBufferList(ifIndex, DREAMAV_ARP_DIR_INBOUND, current)) {
                NET_BUFFER_LIST_NEXT_NBL(current) = NULL;
                NdisFIndicateReceiveNetBufferLists(ctx->NdisFilterHandle, current,
                                                   PortNumber, 1, ReceiveFlags);
                NET_BUFFER_LIST_NEXT_NBL(current) = next;
            }
            current = next;
        }
        return;
    }
    if ((ReceiveFlags & NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL) != 0) {
        returnFlags |= NDIS_RETURN_FLAGS_DISPATCH_LEVEL;
    }
    if (ReceiveFlags & NDIS_RECEIVE_FLAGS_SINGLE_QUEUE) {
        returnFlags |= NDIS_RETURN_FLAGS_SINGLE_QUEUE;
    }
    if (ReceiveFlags & NDIS_RECEIVE_FLAGS_SWITCH_SINGLE_SOURCE) {
        returnFlags |= NDIS_RETURN_FLAGS_SWITCH_SINGLE_SOURCE;
    }
    while (current != NULL) {
        PNET_BUFFER_LIST next = NET_BUFFER_LIST_NEXT_NBL(current);
        if (DreamAVArpInspectNetBufferList(ifIndex, DREAMAV_ARP_DIR_INBOUND,
                                           current)) {
            DreamAVArpAppendNbl(&dropHead, &dropTail, current);
        } else {
            DreamAVArpAppendNbl(&allowedHead, &allowedTail, current);
            allowedCount++;
        }
        current = next;
    }
    if (dropHead != NULL) {
        /* Map receive flags to return flags explicitly: their bit layouts
         * differ (for example bit 0x2 is RESOURCES on receive but
         * SINGLE_QUEUE on return). */
        NdisFReturnNetBufferLists(ctx->NdisFilterHandle, dropHead, returnFlags);
    }
    if (allowedHead != NULL) {
        NdisFIndicateReceiveNetBufferLists(ctx->NdisFilterHandle, allowedHead,
                                           PortNumber, allowedCount, ReceiveFlags);
    }
}

static VOID DreamAVArpReturnNetBufferLists(_In_ NDIS_HANDLE FilterModuleContext,
                                           _In_ PNET_BUFFER_LIST NetBufferLists,
                                           _In_ ULONG ReturnFlags)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx = (PDREAMAV_ARP_FILTER_CONTEXT)FilterModuleContext;
    if (ctx != NULL) {
        NdisFReturnNetBufferLists(ctx->NdisFilterHandle, NetBufferLists, ReturnFlags);
    }
}

static VOID DreamAVArpCancelSend(_In_ NDIS_HANDLE FilterModuleContext, _In_ PVOID CancelId)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx = (PDREAMAV_ARP_FILTER_CONTEXT)FilterModuleContext;
    if (ctx != NULL) {
        NdisFCancelSendNetBufferLists(ctx->NdisFilterHandle, CancelId);
    }
}

/* OID and direct-OID request handlers are intentionally not registered.
 * This filter never inspects or modifies OID requests, so NDIS's built-in
 * pass-through handles them.  Forwarding the original NDIS_OID_REQUEST
 * directly from FilterOidRequest and returning a synchronous status breaks
 * NDIS's clone/original completion bookkeeping (and crashed inside
 * ndis!ndisOidRequestComplete for a synchronous OID_GEN_STATISTICS request
 * during filter attach when an upper filter was pending). */

static NDIS_STATUS DreamAVArpNetPnPEvent(_In_ NDIS_HANDLE FilterModuleContext,
                                         _In_ PNET_PNP_EVENT_NOTIFICATION NetPnPEventNotification)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx = (PDREAMAV_ARP_FILTER_CONTEXT)FilterModuleContext;
    if (ctx == NULL) {
        return NDIS_STATUS_FAILURE;
    }
    return NdisFNetPnPEvent(ctx->NdisFilterHandle, NetPnPEventNotification);
}

static VOID DreamAVArpDevicePnPEventNotify(_In_ NDIS_HANDLE FilterModuleContext,
                                           _In_ PNET_DEVICE_PNP_EVENT NetDevicePnPEvent)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx = (PDREAMAV_ARP_FILTER_CONTEXT)FilterModuleContext;
    if (ctx != NULL) {
        NdisFDevicePnPEventNotify(ctx->NdisFilterHandle, NetDevicePnPEvent);
    }
}

static VOID DreamAVArpStatus(_In_ NDIS_HANDLE FilterModuleContext,
                             _In_ PNDIS_STATUS_INDICATION StatusIndication)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx = (PDREAMAV_ARP_FILTER_CONTEXT)FilterModuleContext;
    if (ctx != NULL) {
        NdisFIndicateStatus(ctx->NdisFilterHandle, StatusIndication);
    }
}

static NDIS_STATUS DreamAVArpAttach(_In_ NDIS_HANDLE NdisFilterHandle,
                                    _In_ NDIS_HANDLE FilterDriverContext,
                                    _In_ PNDIS_FILTER_ATTACH_PARAMETERS AttachParameters)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx;
    NDIS_FILTER_ATTRIBUTES attributes;
    NDIS_STATUS status;

    UNREFERENCED_PARAMETER(FilterDriverContext);
    if (AttachParameters == NULL || NdisFilterHandle == NULL) {
        return NDIS_STATUS_FAILURE;
    }
    if (AttachParameters->MiniportMediaType != NdisMedium802_3) {
        return NDIS_STATUS_INVALID_PARAMETER;
    }
    ctx = (PDREAMAV_ARP_FILTER_CONTEXT)ExAllocatePoolZero(
        NonPagedPoolNx, sizeof(DREAMAV_ARP_FILTER_CONTEXT), DREAMAV_ARP_POOL_TAG);
    if (ctx == NULL) {
        return NDIS_STATUS_RESOURCES;
    }
    ctx->NdisFilterHandle = NdisFilterHandle;
    ctx->IfIndex = AttachParameters->IfIndex;
    ctx->BaseMiniportIfIndex = AttachParameters->BaseMiniportIfIndex;
    ctx->Paused = TRUE;
    NdisZeroMemory(&attributes, sizeof(attributes));
    attributes.Header.Type = NDIS_OBJECT_TYPE_FILTER_ATTRIBUTES;
    attributes.Header.Revision = NDIS_FILTER_ATTRIBUTES_REVISION_1;
    attributes.Header.Size = NDIS_SIZEOF_FILTER_ATTRIBUTES_REVISION_1;
    attributes.Flags = 0;
    status = NdisFSetAttributes(NdisFilterHandle, ctx, &attributes);
    if (status != NDIS_STATUS_SUCCESS) {
        ExFreePoolWithTag(ctx, DREAMAV_ARP_POOL_TAG);
        return status;
    }
    InterlockedIncrement(&g_ArpAttachedInterfaces);
    return NDIS_STATUS_SUCCESS;
}

_Use_decl_annotations_
static VOID DreamAVArpDetach(NDIS_HANDLE FilterModuleContext)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx = (PDREAMAV_ARP_FILTER_CONTEXT)FilterModuleContext;
    KIRQL oldIrql;
    ULONG ifIndex, i;
    if (ctx == NULL) {
        return;
    }
    /* NDIS detaches a paused module. Its interface index can be reused by a
     * different link before the duplicate-claim window expires. */
    ifIndex = DreamAVArpInterfaceIndex(ctx);
    KeAcquireSpinLock(&g_ArpLock, &oldIrql);
    for (i = 0; i < DREAMAV_ARP_MAX_LEARN; i++) {
        if (g_ArpLearn[i].Valid && g_ArpLearn[i].IfIndex == ifIndex) {
            g_ArpLearn[i].Valid = 0;
        }
    }
    InterlockedDecrement(&g_ArpAttachedInterfaces);
    KeReleaseSpinLock(&g_ArpLock, oldIrql);
    ExFreePoolWithTag(ctx, DREAMAV_ARP_POOL_TAG);
}

static NDIS_STATUS DreamAVArpPause(_In_ NDIS_HANDLE FilterModuleContext,
                                   _In_ PNDIS_FILTER_PAUSE_PARAMETERS PauseParameters)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx = (PDREAMAV_ARP_FILTER_CONTEXT)FilterModuleContext;
    UNREFERENCED_PARAMETER(PauseParameters);
    /* No local NBL queues, clones or originated requests to drain. Forwarded
     * sends/receives still pass through the completion/return callbacks. */
    if (ctx != NULL && !InterlockedExchange(&ctx->Paused, TRUE)) {
        InterlockedDecrement(&g_ArpRunningInterfaces);
    }
    return NDIS_STATUS_SUCCESS;
}

static NDIS_STATUS DreamAVArpRestart(_In_ NDIS_HANDLE FilterModuleContext,
                                     _In_ PNDIS_FILTER_RESTART_PARAMETERS RestartParameters)
{
    PDREAMAV_ARP_FILTER_CONTEXT ctx = (PDREAMAV_ARP_FILTER_CONTEXT)FilterModuleContext;
    UNREFERENCED_PARAMETER(RestartParameters);
    if (ctx == NULL) {
        return NDIS_STATUS_FAILURE;
    }
    if (InterlockedExchange(&ctx->Paused, FALSE)) {
        InterlockedIncrement(&g_ArpRunningInterfaces);
    }
    return NDIS_STATUS_SUCCESS;
}

static NDIS_STATUS DreamAVArpSetOptions(_In_ NDIS_HANDLE NdisDriverHandle,
                                        _In_ NDIS_HANDLE DriverContext)
{
    UNREFERENCED_PARAMETER(NdisDriverHandle);
    UNREFERENCED_PARAMETER(DriverContext);
    return NDIS_STATUS_SUCCESS;
}

static VOID DreamAVArpFillStatusLocked(_Out_ PDREAMAV_ARP_STATUS Status)
{
    RtlZeroMemory(Status, sizeof(*Status));
    Status->Version = DREAMAV_ARP_ABI_VERSION;
    Status->DriverVersion = DREAMAV_ARP_DRIVER_VERSION;
    Status->Mode = g_ArpMode;
    Status->AttachedInterfaces = (ULONG)InterlockedCompareExchange(&g_ArpAttachedInterfaces, 0, 0);
    Status->Active = (g_ArpMode != DREAMAV_ARP_MODE_OFF &&
                      Status->AttachedInterfaces != 0 &&
                      InterlockedCompareExchange(&g_ArpRunningInterfaces, 0, 0) > 0) ? 1u : 0u;
    Status->Flags = g_ArpConfig.Flags;
    Status->BlockReasons = g_ArpConfig.BlockReasons;
    Status->WindowSeconds = g_ArpConfig.WindowSeconds;
    Status->BindingCount = g_ArpConfig.BindingCount;
    Status->QueuedEvents = g_ArpEventCount;
    Status->DroppedEvents = g_ArpDropped;
    Status->Observed = g_ArpObserved;
    Status->Blocked = g_ArpBlocked;
    Status->LastError = g_ArpLastError;
    RtlCopyMemory(Status->GatewayIp, g_ArpConfig.GatewayIp, 4);
    RtlCopyMemory(Status->GatewayMac, g_ArpConfig.GatewayMac, 6);
    RtlCopyMemory(Status->EffectiveGatewayMac, g_ArpEffectiveGatewayMac, 6);
}

static NTSTATUS DreamAVArpSetConfig(_In_ const DREAMAV_ARP_CONFIG *Input,
                                    _Out_ PDREAMAV_ARP_STATUS Status)
{
    DREAMAV_ARP_CONFIG config;
    KIRQL oldIrql;
    ULONG i, j;
    ULONG windowSeconds;
    ULONG bindingCount;

    if (Input == NULL || Status == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlCopyMemory(&config, Input, sizeof(config));
    if (config.Version != DREAMAV_ARP_ABI_VERSION ||
        config.Mode > DREAMAV_ARP_MODE_BLOCK ||
        (config.Flags & ~(DREAMAV_ARP_FLAG_LEARN_GATEWAY |
                          DREAMAV_ARP_FLAG_ALLOW_UNICAST_ONLY)) != 0 ||
        (config.BlockReasons & ~(DREAMAV_ARP_REASON_GATEWAY_MISMATCH |
                                 DREAMAV_ARP_REASON_STATIC_MISMATCH |
                                 DREAMAV_ARP_REASON_DUPLICATE_CLAIM |
                                 DREAMAV_ARP_REASON_INVALID_SENDER)) != 0 ||
        config.BindingCount > DREAMAV_ARP_MAX_BINDINGS) {
        return STATUS_INVALID_PARAMETER;
    }
    windowSeconds = config.WindowSeconds;
    if (windowSeconds == 0) {
        windowSeconds = DREAMAV_ARP_DEFAULT_WINDOW_SECONDS;
    }
    if (windowSeconds < DREAMAV_ARP_MIN_WINDOW_SECONDS ||
        windowSeconds > DREAMAV_ARP_MAX_WINDOW_SECONDS) {
        return STATUS_INVALID_PARAMETER;
    }
    config.WindowSeconds = windowSeconds;
    if (DreamAVArpMacIsZero(config.GatewayMac)) {
        RtlZeroMemory(config.GatewayMac, 6);
        if (DreamAVArpIpIsZero(config.GatewayIp) &&
            (config.Flags & DREAMAV_ARP_FLAG_LEARN_GATEWAY) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
    } else if (DreamAVArpMacIsBroadcastOrMulticast(config.GatewayMac)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!DreamAVArpIpIsZero(config.GatewayIp) &&
        DreamAVArpMacIsZero(config.GatewayMac) &&
        (config.Flags & DREAMAV_ARP_FLAG_LEARN_GATEWAY) == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (DreamAVArpIpIsZero(config.GatewayIp) &&
        !DreamAVArpMacIsZero(config.GatewayMac)) {
        return STATUS_INVALID_PARAMETER;
    }
    bindingCount = config.BindingCount;
    for (i = 0; i < bindingCount; i++) {
        PDREAMAV_ARP_BINDING binding = &config.Bindings[i];
        if (DreamAVArpIpIsZero(binding->Ip) ||
            DreamAVArpMacIsZero(binding->Mac) ||
            DreamAVArpMacIsBroadcastOrMulticast(binding->Mac) ||
            binding->Flags != 0 || binding->Reserved != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        if (!DreamAVArpIpIsZero(config.GatewayIp) &&
            DreamAVArpEqual(binding->Ip, config.GatewayIp, 4)) {
            return STATUS_INVALID_PARAMETER;
        }
        for (j = 0; j < i; j++) {
            if (DreamAVArpEqual(binding->Ip, config.Bindings[j].Ip, 4)) {
                return STATUS_INVALID_PARAMETER;
            }
        }
    }
    for (i = bindingCount; i < DREAMAV_ARP_MAX_BINDINGS; i++) {
        RtlZeroMemory(&config.Bindings[i], sizeof(config.Bindings[i]));
    }

    KeAcquireSpinLock(&g_ArpLock, &oldIrql);
    g_ArpConfig = config;
    RtlCopyMemory(g_ArpEffectiveGatewayMac, config.GatewayMac, 6);
    RtlZeroMemory(g_ArpLearn, sizeof(g_ArpLearn));
    g_ArpLastError = 0;
    g_ArpMode = config.Mode;
    DreamAVArpFillStatusLocked(Status);
    KeReleaseSpinLock(&g_ArpLock, oldIrql);
    return STATUS_SUCCESS;
}

static NTSTATUS DreamAVArpClear(VOID)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ArpLock, &oldIrql);
    g_ArpMode = DREAMAV_ARP_MODE_OFF;
    RtlZeroMemory(&g_ArpConfig, sizeof(g_ArpConfig));
    g_ArpConfig.Version = DREAMAV_ARP_ABI_VERSION;
    g_ArpConfig.BlockReasons = DREAMAV_ARP_DEFAULT_BLOCK_REASONS;
    g_ArpConfig.WindowSeconds = DREAMAV_ARP_DEFAULT_WINDOW_SECONDS;
    RtlZeroMemory(g_ArpEffectiveGatewayMac, sizeof(g_ArpEffectiveGatewayMac));
    RtlZeroMemory(g_ArpLearn, sizeof(g_ArpLearn));
    g_ArpLastError = 0;
    g_ArpObserved = 0;
    g_ArpBlocked = 0;
    g_ArpDropped = 0;
    g_ArpEventHead = 0;
    g_ArpEventCount = 0;
    KeReleaseSpinLock(&g_ArpLock, oldIrql);
    return STATUS_SUCCESS;
}

static NTSTATUS DreamAVArpPopEvent(_Out_ PDREAMAV_ARP_EVENT Event)
{
    KIRQL oldIrql;
    ULONG index;
    if (Event == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    KeAcquireSpinLock(&g_ArpLock, &oldIrql);
    if (g_ArpEventCount == 0) {
        KeReleaseSpinLock(&g_ArpLock, oldIrql);
        return STATUS_NO_MORE_ENTRIES;
    }
    index = (g_ArpEventHead + DREAMAV_ARP_MAX_EVENTS - g_ArpEventCount) %
            DREAMAV_ARP_MAX_EVENTS;
    *Event = g_ArpEvents[index];
    g_ArpEventCount--;
    KeReleaseSpinLock(&g_ArpLock, oldIrql);
    return STATUS_SUCCESS;
}

static VOID DreamAVArpClearEvents(VOID)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ArpLock, &oldIrql);
    g_ArpEventHead = 0;
    g_ArpEventCount = 0;
    g_ArpDropped = 0;
    KeReleaseSpinLock(&g_ArpLock, oldIrql);
}

static NTSTATUS DreamAVArpDispatch(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;
    ULONG inputLength = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outputLength = stack->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG information = 0;
    KIRQL oldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);
    switch (stack->MajorFunction) {
    case IRP_MJ_CREATE:
    case IRP_MJ_CLOSE:
    case IRP_MJ_CLEANUP:
        break;
    case IRP_MJ_DEVICE_CONTROL:
        if (buffer == NULL) {
            inputLength = 0;
            outputLength = 0;
        }
        switch (code) {
        case DREAMAV_ARP_IOCTL_GET_STATUS:
            if (buffer == NULL || outputLength < sizeof(DREAMAV_ARP_STATUS)) {
                status = STATUS_BUFFER_TOO_SMALL;
            } else {
                KeAcquireSpinLock(&g_ArpLock, &oldIrql);
                DreamAVArpFillStatusLocked((PDREAMAV_ARP_STATUS)buffer);
                KeReleaseSpinLock(&g_ArpLock, oldIrql);
                information = sizeof(DREAMAV_ARP_STATUS);
            }
            break;
        case DREAMAV_ARP_IOCTL_SET_CONFIG:
            if (buffer == NULL || inputLength < sizeof(DREAMAV_ARP_CONFIG) ||
                outputLength < sizeof(DREAMAV_ARP_STATUS)) {
                status = STATUS_BUFFER_TOO_SMALL;
            } else {
                /* SetConfig snapshots all input before writing this shared METHOD_BUFFERED buffer. */
                status = DreamAVArpSetConfig((const DREAMAV_ARP_CONFIG *)buffer,
                                             (PDREAMAV_ARP_STATUS)buffer);
                if (NT_SUCCESS(status)) {
                    information = sizeof(DREAMAV_ARP_STATUS);
                }
            }
            break;
        case DREAMAV_ARP_IOCTL_CLEAR:
            status = DreamAVArpClear();
            if (NT_SUCCESS(status) && buffer != NULL &&
                outputLength >= sizeof(DREAMAV_ARP_STATUS)) {
                KeAcquireSpinLock(&g_ArpLock, &oldIrql);
                DreamAVArpFillStatusLocked((PDREAMAV_ARP_STATUS)buffer);
                KeReleaseSpinLock(&g_ArpLock, oldIrql);
                information = sizeof(DREAMAV_ARP_STATUS);
            }
            break;
        case DREAMAV_ARP_IOCTL_GET_EVENT:
            if (buffer == NULL || outputLength < sizeof(DREAMAV_ARP_EVENT)) {
                status = STATUS_BUFFER_TOO_SMALL;
            } else {
                status = DreamAVArpPopEvent((PDREAMAV_ARP_EVENT)buffer);
                if (NT_SUCCESS(status)) {
                    information = sizeof(DREAMAV_ARP_EVENT);
                }
            }
            break;
        case DREAMAV_ARP_IOCTL_CLEAR_EVENTS:
            DreamAVArpClearEvents();
            break;
        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID DreamAVArpDriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    if (g_ControlDeviceHandle != NULL) {
        NdisDeregisterDeviceEx(g_ControlDeviceHandle);
        g_ControlDeviceHandle = NULL;
        g_ControlDevice = NULL;
    }
    if (g_FilterDriverHandle != NULL) {
        NdisFDeregisterFilterDriver(g_FilterDriverHandle);
        g_FilterDriverHandle = NULL;
    }
}

static NTSTATUS DreamAVArpRegisterControlDevice(VOID)
{
    NDIS_DEVICE_OBJECT_ATTRIBUTES attributes;
    NDIS_STATUS status;

    /* NDIS owns PnP and power. Only populate the control IRPs we implement. */
    NdisZeroMemory(g_MajorFunctions, sizeof(g_MajorFunctions));
    g_MajorFunctions[IRP_MJ_CREATE] = DreamAVArpDispatch;
    g_MajorFunctions[IRP_MJ_CLOSE] = DreamAVArpDispatch;
    g_MajorFunctions[IRP_MJ_CLEANUP] = DreamAVArpDispatch;
    g_MajorFunctions[IRP_MJ_DEVICE_CONTROL] = DreamAVArpDispatch;

    NdisZeroMemory(&attributes, sizeof(attributes));
    attributes.Header.Type = NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES;
    attributes.Header.Revision = NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    attributes.Header.Size = NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    attributes.DeviceName = &g_DeviceName;
    attributes.SymbolicName = &g_SymbolicName;
    attributes.MajorFunctions = g_MajorFunctions;
    attributes.ExtensionSize = 0;
    attributes.DefaultSDDLString = &g_DeviceSddl;
    attributes.DeviceClassGuid = NULL; /* reserved by NDIS */
    status = NdisRegisterDeviceEx(g_FilterDriverHandle, &attributes,
                                  &g_ControlDevice, &g_ControlDeviceHandle);
    if (status != NDIS_STATUS_SUCCESS) {
        g_ControlDevice = NULL;
        g_ControlDeviceHandle = NULL;
        return STATUS_DEVICE_NOT_CONNECTED;
    }
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NDIS_FILTER_DRIVER_CHARACTERISTICS characteristics;
    NDIS_STATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);
    RtlZeroMemory(&g_ArpConfig, sizeof(g_ArpConfig));
    RtlZeroMemory(g_ArpEvents, sizeof(g_ArpEvents));
    RtlZeroMemory(g_ArpLearn, sizeof(g_ArpLearn));
    RtlZeroMemory(g_ArpEffectiveGatewayMac, sizeof(g_ArpEffectiveGatewayMac));
    KeInitializeSpinLock(&g_ArpLock);
    g_FilterDriverHandle = NULL;
    g_ControlDeviceHandle = NULL;
    g_ControlDevice = NULL;
    g_ArpConfig.Version = DREAMAV_ARP_ABI_VERSION;
    g_ArpConfig.BlockReasons = DREAMAV_ARP_DEFAULT_BLOCK_REASONS;
    g_ArpConfig.WindowSeconds = DREAMAV_ARP_DEFAULT_WINDOW_SECONDS;
    g_ArpMode = DREAMAV_ARP_MODE_OFF;
    g_ArpAttachedInterfaces = 0;
    g_ArpRunningInterfaces = 0;
    g_ArpLastError = 0;
    g_ArpObserved = 0;
    g_ArpBlocked = 0;
    g_ArpDropped = 0;
    g_ArpEventHead = 0;
    g_ArpEventCount = 0;

    NdisZeroMemory(&characteristics, sizeof(characteristics));
    characteristics.Header.Type = NDIS_OBJECT_TYPE_FILTER_DRIVER_CHARACTERISTICS;
    characteristics.Header.Revision = NDIS_FILTER_CHARACTERISTICS_REVISION_2;
    characteristics.Header.Size = NDIS_SIZEOF_FILTER_DRIVER_CHARACTERISTICS_REVISION_2;
    characteristics.MajorNdisVersion = 6;
    characteristics.MinorNdisVersion = 30;
    characteristics.MajorDriverVersion = 1;
    characteristics.MinorDriverVersion = 1;
    characteristics.Flags = 0;
    characteristics.FriendlyName = g_FriendlyName;
    characteristics.UniqueName = g_UniqueName;
    characteristics.ServiceName = g_ServiceName;
    characteristics.SetOptionsHandler = DreamAVArpSetOptions;
    characteristics.AttachHandler = DreamAVArpAttach;
    characteristics.DetachHandler = DreamAVArpDetach;
    characteristics.RestartHandler = DreamAVArpRestart;
    characteristics.PauseHandler = DreamAVArpPause;
    characteristics.SendNetBufferListsHandler = DreamAVArpSendNetBufferLists;
    characteristics.SendNetBufferListsCompleteHandler = DreamAVArpSendNetBufferListsComplete;
    characteristics.CancelSendNetBufferListsHandler = DreamAVArpCancelSend;
    characteristics.ReceiveNetBufferListsHandler = DreamAVArpReceiveNetBufferLists;
    characteristics.ReturnNetBufferListsHandler = DreamAVArpReturnNetBufferLists;
    /* OID and direct-OID handlers stay NULL (zero-initialized) so NDIS
     * performs the default pass-through.  See the note above
     * DreamAVArpNetPnPEvent for the crash root cause. */
    characteristics.DevicePnPEventNotifyHandler = DreamAVArpDevicePnPEventNotify;
    characteristics.NetPnPEventHandler = DreamAVArpNetPnPEvent;
    characteristics.StatusHandler = DreamAVArpStatus;

    DriverObject->DriverUnload = DreamAVArpDriverUnload;
    status = NdisFRegisterFilterDriver(DriverObject, NULL, &characteristics,
                                       &g_FilterDriverHandle);
    if (status != NDIS_STATUS_SUCCESS) {
        return STATUS_UNSUCCESSFUL;
    }
    if (!NT_SUCCESS(DreamAVArpRegisterControlDevice())) {
        NdisFDeregisterFilterDriver(g_FilterDriverHandle);
        g_FilterDriverHandle = NULL;
        return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}
