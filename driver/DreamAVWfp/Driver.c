#include <ntddk.h>
#include <wdmsec.h>
#include <ndis.h>
#include <fwpsk.h>
#include <initguid.h>
#include <fwpmk.h>
#include "dreamav_wfp_abi.h"
#include "http_exploit_rules.h"
/* ExAllocatePoolWithTag 仍在用：ExAllocatePool2 只在 Windows 10 2004+ 导出，
 * 会让驱动在更早的 Win10（1507~1909）上因缺导入而无法加载。 */
#pragma warning(disable: 4996)


#define WFP_TAG 'pfWD'
#define URL_INSPECT_BYTES 2048u
#define HTTP_EXPLOIT_INSPECT_BYTES 8192u
#define HTTP_EXPLOIT_URL_BYTES 4096u
#define URL_HOST_BYTES (DREAMAV_WFP_URL_MAX_LENGTH + 1u)
#define TABLE_BYTES(Count, Type) (sizeof(DREAMAV_WFP_TABLE_HEADER) + (Count) * sizeof(Type))
#define RULE_FLAGS (DREAMAV_WFP_ENABLED | DREAMAV_WFP_LOCAL_ADDRESS | DREAMAV_WFP_REMOTE_ADDRESS | \
                    DREAMAV_WFP_MATCH_ALL | DREAMAV_WFP_PREFIXED | DREAMAV_WFP_NETWORK_POLICY | \
                    DREAMAV_WFP_PACKET_DEFAULT)

C_ASSERT(sizeof(DREAMAV_WFP_RULE) == 1240);
C_ASSERT(FIELD_OFFSET(DREAMAV_WFP_RULE, AppId) == 72);
C_ASSERT(FIELD_OFFSET(DREAMAV_WFP_RULE, Name) == 1112);
C_ASSERT(sizeof(DREAMAV_WFP_TABLE_HEADER) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_STATS) == 64);
C_ASSERT(sizeof(DREAMAV_WFP_RULE_STATS) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_VERSION) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_EVENT_QUERY) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_EVENT_HEADER) == 48);
C_ASSERT(sizeof(DREAMAV_WFP_EVENT) == 216);
C_ASSERT(sizeof(DREAMAV_WFP_LEASE_CREATE) == 1200);
C_ASSERT(FIELD_OFFSET(DREAMAV_WFP_LEASE_CREATE, AppId) == 32);
C_ASSERT(FIELD_OFFSET(DREAMAV_WFP_LEASE_CREATE, Name) == 1072);
C_ASSERT(sizeof(DREAMAV_WFP_LEASE_CONTROL) == 16);
C_ASSERT(sizeof(DREAMAV_WFP_LEASE_RESPONSE) == 32);
C_ASSERT(sizeof(DREAMAV_WFP_LEASE_HEADER) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_LEASE_INFO) == 320);
C_ASSERT(sizeof(DREAMAV_WFP_FLOW_STATS) == 56);
C_ASSERT(sizeof(DREAMAV_WFP_LOCKDOWN_CREATE) == 208);
C_ASSERT(sizeof(DREAMAV_WFP_LOCKDOWN_STATUS) == 256);
C_ASSERT(sizeof(DREAMAV_WFP_EGRESS_GUARD_CONFIG) == 424);
C_ASSERT(sizeof(DREAMAV_WFP_EGRESS_GUARD_STATUS) == 512);
C_ASSERT(sizeof(DREAMAV_WFP_PORT_SCAN_GUARD_CONFIG) == 296);
C_ASSERT(sizeof(DREAMAV_WFP_PORT_SCAN_GUARD_STATUS) == 384);
C_ASSERT(sizeof(DREAMAV_WFP_URL_FILTER_HEADER) == 24);
C_ASSERT(sizeof(DREAMAV_WFP_URL_ENTRY) == 16);
C_ASSERT(sizeof(DREAMAV_WFP_URL_FILTER_STATUS) == 64);
C_ASSERT((DREAMAV_WFP_MAX_EVENTS & (DREAMAV_WFP_MAX_EVENTS - 1)) == 0);
C_ASSERT((DREAMAV_WFP_MAX_TRACKED_FLOWS & (DREAMAV_WFP_MAX_TRACKED_FLOWS - 1)) == 0);

typedef struct _RULE_ENTRY {
    DREAMAV_WFP_RULE Rule;
    volatile LONG64 Matches;
    volatile LONG64 LastMatch;
} RULE_ENTRY;

typedef struct _LEASE_ENTRY {
    BOOLEAN Active;
    UINT32 LeaseId;
    UINT32 Flags;
    UINT32 AppIdBytes;
    UINT64 ProcessId;
    UINT64 CreatedAt;
    UINT64 ExpiresAt;
    UINT64 Matches;
    UINT64 LastMatch;
    UINT8 AppId[DREAMAV_WFP_MAX_APP_ID_BYTES];
    WCHAR Name[64];
} LEASE_ENTRY;

typedef struct _RULE_TABLE {
    EX_RUNDOWN_REF References;
    UINT64 Generation;
    UINT32 Count;
    UINT32 Order[DREAMAV_WFP_MAX_RULES];
    RULE_ENTRY Entries[ANYSIZE_ARRAY];
} RULE_TABLE;

typedef struct _URL_TABLE {
    EX_RUNDOWN_REF References;
    UINT64 Generation;
    UINT32 Count;
    UINT32 Reserved;
    DREAMAV_WFP_URL_ENTRY Entries[ANYSIZE_ARRAY];
} URL_TABLE;

typedef struct _URL_PACKET_BUFFER {
    UINT8 Payload[URL_INSPECT_BYTES];
    UINT8 Host[URL_HOST_BYTES];
} URL_PACKET_BUFFER;

typedef struct _HTTP_STREAM_BUFFER {
    char Data[HTTP_EXPLOIT_INSPECT_BYTES + 1];
    char Url1[HTTP_EXPLOIT_URL_BYTES];
    char Url2[HTTP_EXPLOIT_URL_BYTES];
} HTTP_STREAM_BUFFER;

typedef struct _STREAM_LAYER {
    const GUID *Key;
    GUID CalloutKey;
    UINT16 Id;
    UINT8 Family;
    UINT16 LocalAddress, RemoteAddress, LocalPort, RemotePort;
} STREAM_LAYER;

#define STREAM_LAYER_DEF(Name, GuidByte, Family) { \
    &FWPM_LAYER_##Name, \
    {0x4957d2d1, 0x78e2, 0x4ee6, {0xb6,0xb5,0xc8,0x53,0x1e,0x11,0xb3,GuidByte}}, \
    FWPS_LAYER_##Name, Family, \
    FWPS_FIELD_##Name##_IP_LOCAL_ADDRESS, FWPS_FIELD_##Name##_IP_REMOTE_ADDRESS, \
    FWPS_FIELD_##Name##_IP_LOCAL_PORT, FWPS_FIELD_##Name##_IP_REMOTE_PORT }

typedef struct _ALE_LAYER {
    const GUID *Key;
    GUID CalloutKey;
    UINT16 Id;
    UINT8 Family;
    UINT8 Direction;
    UINT16 Protocol, LocalAddress, RemoteAddress, LocalPort, RemotePort, AppId, Flags;
} ALE_LAYER;

#define ALE(Name, GuidByte, Family, Direction) { \
    &FWPM_LAYER_##Name, {0x4957d2d1, 0x78e2, 0x4ee6, {0xb6,0xb5,0xc8,0x53,0x1e,0x11,0xb3,GuidByte}}, \
    FWPS_LAYER_##Name, Family, Direction, FWPS_FIELD_##Name##_IP_PROTOCOL, \
    FWPS_FIELD_##Name##_IP_LOCAL_ADDRESS, FWPS_FIELD_##Name##_IP_REMOTE_ADDRESS, \
    FWPS_FIELD_##Name##_IP_LOCAL_PORT, FWPS_FIELD_##Name##_IP_REMOTE_PORT, \
    FWPS_FIELD_##Name##_ALE_APP_ID, FWPS_FIELD_##Name##_FLAGS }

typedef struct _FLOW_LAYER {
    const GUID *Key;
    GUID CalloutKey;
    UINT16 Id;
    UINT8 Family;
    UINT16 Protocol, LocalAddress, RemoteAddress, LocalPort, RemotePort, AppId, Direction, Flags;
} FLOW_LAYER;

/* 1.9.0 every-packet transport-layer callouts. They expose protocol, address
 * and port per packet but no AppId/PID, so only panel rules without AppId/PID
 * selectors are eligible here (ALE keeps the app-aware decision). */
typedef struct _PACKET_LAYER {
    const GUID *Key;
    GUID CalloutKey;
    UINT16 Id;
    UINT8 Family;
    UINT8 Direction;
    UINT16 Protocol, LocalAddress, RemoteAddress, LocalPort, RemotePort, Flags;
} PACKET_LAYER;

typedef struct _FLOW_CONTEXT {
    LIST_ENTRY List;
    UINT64 FlowId;
    UINT64 ProcessId;
    UINT64 CreatedAt;
    UINT16 LayerId;
    UINT8 Family;
    UINT8 Direction;
    UINT8 Protocol;
    UINT8 Mapped;
    UINT8 Loopback;
    UINT8 Reserved;
    UINT16 LocalPort;
    UINT16 RemotePort;
    UINT32 AppIdBytes;
    UINT8 LocalAddress[16];
    UINT8 RemoteAddress[16];
    volatile LONG Refs;
    volatile LONG Deleted;
    UINT8 AppId[ANYSIZE_ARRAY];
} FLOW_CONTEXT;

typedef struct _LEASE_MATCH_SPEC {
    UINT32 Flags;
    UINT32 AppIdBytes;
    UINT64 ProcessId;
    const UINT8 *AppId;
} LEASE_MATCH_SPEC;

typedef struct _LOCKDOWN_STATE {
    UINT32 TtlSeconds;
    UINT32 AllowCount;
    UINT64 CreatedAt;
    UINT64 ExpiresAt;
    UINT64 AllowProcessIds[DREAMAV_WFP_MAX_LOCKDOWN_ALLOW_PIDS];
    WCHAR Name[64];
} LOCKDOWN_STATE;

typedef struct _EGRESS_BUCKET {
    UINT64 Pid;
    UINT64 LastSeen;
    UINT64 WindowStart;
    UINT64 BrakeUntil;
    UINT64 LastBrakeEvent;
    UINT64 TargetHash[DREAMAV_WFP_MAX_EGRESS_TARGETS];
    UINT32 Attempts;
    UINT32 Targets;
    UINT32 TripEmitted;
    UINT32 Reserved;
} EGRESS_BUCKET;

typedef struct _EGRESS_GUARD_STATE {
    UINT32 Mode;
    UINT32 Flags;
    UINT32 WindowSeconds;
    UINT32 ConnectionThreshold;
    UINT32 TargetThreshold;
    UINT32 CooldownSeconds;
    UINT32 AllowCount;
    UINT64 CreatedAt;
    UINT64 UpdatedAt;
    UINT64 AllowProcessIds[DREAMAV_WFP_MAX_EGRESS_ALLOW_PIDS];
    WCHAR Name[64];
} EGRESS_GUARD_STATE;

typedef struct _EGRESS_DECISION {
    BOOLEAN Evaluated;
    BOOLEAN Block;
    BOOLEAN Emit;
    BOOLEAN Evict;
    UINT32 Epoch;
    UINT32 Attempts;
    UINT32 Targets;
} EGRESS_DECISION;

typedef struct _SWEEP_BUCKET {
    UINT32 Family;
    UINT32 Attempts;
    UINT32 Ports;
    UINT32 TripEmitted;
    UINT8 Address[16];
    UINT64 LastSeen;
    UINT64 WindowStart;
    UINT64 BrakeUntil;
    UINT64 LastBrakeEvent;
    UINT32 LocalPorts[DREAMAV_WFP_MAX_SWEEP_PORTS];
} SWEEP_BUCKET;

typedef struct _SWEEP_GUARD_STATE {
    UINT32 Mode;
    UINT32 Flags;
    UINT32 WindowSeconds;
    UINT32 ConnectionThreshold;
    UINT32 PortThreshold;
    UINT32 CooldownSeconds;
    UINT32 AllowCount;
    UINT64 CreatedAt;
    UINT64 UpdatedAt;
    DREAMAV_WFP_SWEEP_SOURCE AllowSources[DREAMAV_WFP_MAX_SWEEP_ALLOW_SOURCES];
    WCHAR Name[64];
} SWEEP_GUARD_STATE;

typedef struct _SWEEP_DECISION {
    BOOLEAN Evaluated;
    BOOLEAN Block;
    BOOLEAN Emit;
    BOOLEAN Evict;
    UINT32 Epoch;
    UINT32 Attempts;
    UINT32 Ports;
} SWEEP_DECISION;

typedef struct _PORT_SCAN_BUCKET {
    UINT64 Pid;
    UINT64 LastSeen;
    UINT64 WindowStart;
    UINT64 BrakeUntil;
    UINT64 LastBrakeEvent;
    UINT8 HostFamily[DREAMAV_WFP_MAX_PORT_SCAN_HOSTS];
    UINT8 HostAddress[DREAMAV_WFP_MAX_PORT_SCAN_HOSTS][16];
    UINT16 RemotePorts[DREAMAV_WFP_MAX_PORT_SCAN_PORTS];
    UINT32 Attempts;
    UINT32 Hosts;
    UINT32 Ports;
    UINT32 TripEmitted;
} PORT_SCAN_BUCKET;

typedef struct _PORT_SCAN_GUARD_STATE {
    UINT32 Mode;
    UINT32 Flags;
    UINT32 WindowSeconds;
    UINT32 HostThreshold;
    UINT32 PortThreshold;
    UINT32 CooldownSeconds;
    UINT32 AllowCount;
    UINT64 CreatedAt;
    UINT64 UpdatedAt;
    UINT64 AllowProcessIds[DREAMAV_WFP_MAX_PORT_SCAN_ALLOW_PIDS];
    WCHAR Name[64];
} PORT_SCAN_GUARD_STATE;

typedef struct _PORT_SCAN_DECISION {
    BOOLEAN Evaluated;
    BOOLEAN Block;
    BOOLEAN Emit;
    BOOLEAN Evict;
    UINT32 Epoch;
    UINT32 Attempts;
    UINT32 Hosts;
    UINT32 Ports;
} PORT_SCAN_DECISION;

static const ALE_LAYER g_Layers[] = {
    ALE(ALE_AUTH_CONNECT_V4, 1, 4, DREAMAV_WFP_OUTBOUND),
    ALE(ALE_AUTH_CONNECT_V6, 2, 6, DREAMAV_WFP_OUTBOUND),
    ALE(ALE_AUTH_RECV_ACCEPT_V4, 3, 4, DREAMAV_WFP_INBOUND),
    ALE(ALE_AUTH_RECV_ACCEPT_V6, 4, 6, DREAMAV_WFP_INBOUND)
};

#define FLOW_LAYER_DEF(Name, GuidByte, Family) { \
    &FWPM_LAYER_##Name, \
    {0x4957d2d1, 0x78e2, 0x4ee6, {0xb6,0xb5,0xc8,0x53,0x1e,0x11,0xb3,GuidByte}}, \
    FWPS_LAYER_##Name, Family, \
    FWPS_FIELD_##Name##_IP_PROTOCOL, FWPS_FIELD_##Name##_IP_LOCAL_ADDRESS, \
    FWPS_FIELD_##Name##_IP_REMOTE_ADDRESS, FWPS_FIELD_##Name##_IP_LOCAL_PORT, \
    FWPS_FIELD_##Name##_IP_REMOTE_PORT, FWPS_FIELD_##Name##_ALE_APP_ID, \
    FWPS_FIELD_##Name##_DIRECTION, FWPS_FIELD_##Name##_FLAGS }

static const FLOW_LAYER g_FlowLayers[] = {
    FLOW_LAYER_DEF(ALE_FLOW_ESTABLISHED_V4, 7, 4),
    FLOW_LAYER_DEF(ALE_FLOW_ESTABLISHED_V6, 8, 6)
};

#define PACKET_LAYER_DEF(Name, GuidByte, Family, Direction) { \
    &FWPM_LAYER_##Name, \
    {0x4957d2d1, 0x78e2, 0x4ee6, {0xb6,0xb5,0xc8,0x53,0x1e,0x11,0xb3,GuidByte}}, \
    FWPS_LAYER_##Name, Family, Direction, FWPS_FIELD_##Name##_IP_PROTOCOL, \
    FWPS_FIELD_##Name##_IP_LOCAL_ADDRESS, FWPS_FIELD_##Name##_IP_REMOTE_ADDRESS, \
    FWPS_FIELD_##Name##_IP_LOCAL_PORT, FWPS_FIELD_##Name##_IP_REMOTE_PORT, \
    FWPS_FIELD_##Name##_FLAGS }

static const PACKET_LAYER g_PacketLayers[] = {
    PACKET_LAYER_DEF(OUTBOUND_TRANSPORT_V4, 9, 4, DREAMAV_WFP_OUTBOUND),
    PACKET_LAYER_DEF(OUTBOUND_TRANSPORT_V6, 10, 6, DREAMAV_WFP_OUTBOUND),
    PACKET_LAYER_DEF(INBOUND_TRANSPORT_V4, 11, 4, DREAMAV_WFP_INBOUND),
    PACKET_LAYER_DEF(INBOUND_TRANSPORT_V6, 12, 6, DREAMAV_WFP_INBOUND)
};
static const STREAM_LAYER g_StreamLayers[] = {
    STREAM_LAYER_DEF(STREAM_V4, 13, 4),
    STREAM_LAYER_DEF(STREAM_V6, 14, 6)
};
static GUID g_Provider = {0x4957d2d1, 0x78e2, 0x4ee6, {0xb6,0xb5,0xc8,0x53,0x1e,0x11,0xb3,5}};
static GUID g_Sublayer = {0x4957d2d1, 0x78e2, 0x4ee6, {0xb6,0xb5,0xc8,0x53,0x1e,0x11,0xb3,6}};
static GUID g_DeviceClass = {0xa9b46976, 0xa4a0, 0x4d28, {0x98,0xfa,0xb2,0x69,0x45,0x3d,0x26,0x8a}};
static UNICODE_STRING g_DeviceName = RTL_CONSTANT_STRING(L"\\Device\\DreamAVWfp");
static UNICODE_STRING g_DosName = RTL_CONSTANT_STRING(L"\\DosDevices\\Global\\DreamAVWfp");
static PDEVICE_OBJECT g_Device;
static HANDLE g_Engine;
static UINT32 g_CalloutIds[RTL_NUMBER_OF(g_Layers)];
static UINT64 g_FilterIds[RTL_NUMBER_OF(g_Layers)];
static UINT32 g_FlowCalloutIds[RTL_NUMBER_OF(g_FlowLayers)];
static UINT64 g_FlowFilterIds[RTL_NUMBER_OF(g_FlowLayers)];
static UINT32 g_PacketCalloutIds[RTL_NUMBER_OF(g_PacketLayers)];
static UINT64 g_PacketFilterIds[RTL_NUMBER_OF(g_PacketLayers)];
static UINT32 g_StreamCalloutIds[RTL_NUMBER_OF(g_StreamLayers)];
static UINT64 g_StreamFilterIds[RTL_NUMBER_OF(g_StreamLayers)];
static BOOLEAN g_LinkCreated;
static KSPIN_LOCK g_TableLock;
static KMUTEX g_UpdateLock;
static EX_RUNDOWN_REF g_ClassifyRundown, g_IoRundown;
static RULE_TABLE *g_Table;
static KSPIN_LOCK g_UrlLock;
static URL_TABLE *g_UrlTable;
static volatile LONG g_UrlActive;
static volatile LONG64 g_UrlInspected, g_UrlDnsBlocked, g_UrlTlsBlocked, g_UrlHttpBlocked;
static volatile LONG g_UrlLastSetStatus;
static NPAGED_LOOKASIDE_LIST g_UrlLookaside;
static BOOLEAN g_UrlLookasideReady;
static NPAGED_LOOKASIDE_LIST g_StreamLookaside;
static BOOLEAN g_StreamLookasideReady;
static volatile LONG64 g_HttpStreamInspected, g_HttpStreamBlocked;
static volatile LONG64 g_Classified, g_Continued, g_Blocked, g_NoActionRight, g_Matched;
static volatile LONG g_LastSetStatus;
static KSPIN_LOCK g_EventLock;
static DREAMAV_WFP_EVENT g_Events[DREAMAV_WFP_MAX_EVENTS];
static UINT32 g_EventHead;
static UINT32 g_EventCount;
static UINT64 g_EventNextSequence;
static UINT64 g_EventDropped;
static KSPIN_LOCK g_LeaseLock;
static LEASE_ENTRY *g_Leases;
static UINT32 g_LeaseNextId;
static LONG g_LeaseActive;
static BOOLEAN g_ProcessNotifyRegistered;
static EX_RUNDOWN_REF g_LeaseRundown;
static KSPIN_LOCK g_FlowLock;
static LIST_ENTRY g_FlowList;
static LONG g_FlowCount;
static EX_RUNDOWN_REF g_FlowRundown;
static volatile LONG64 g_FlowsObserved, g_FlowsTracked, g_FlowsEvicted, g_FlowsFailed;
static volatile LONG64 g_FlowsDropped;
static LOCKDOWN_STATE g_Lockdown;
static KSPIN_LOCK g_LockdownLock;
static volatile LONG g_LockdownActive;
static volatile LONG64 g_LockdownBlocked, g_LockdownEvicted, g_LockdownFailed;
static KSPIN_LOCK g_EgressLock;
static EGRESS_GUARD_STATE g_Egress;
static EGRESS_BUCKET g_EgressBuckets[DREAMAV_WFP_MAX_EGRESS_PROCESSES];
static volatile LONG g_EgressActive;
static volatile LONG g_EgressEpoch;
static volatile LONG64 g_EgressObserved, g_EgressTrips, g_EgressBrakes, g_EgressBlocked;
static volatile LONG64 g_EgressEvicted, g_EgressFailed, g_EgressDropped, g_EgressTripEvents;
static KSPIN_LOCK g_SweepLock;
static SWEEP_GUARD_STATE g_Sweep;
static SWEEP_BUCKET g_SweepBuckets[DREAMAV_WFP_MAX_SWEEP_SOURCES];
static volatile LONG g_SweepActive;
static volatile LONG g_SweepEpoch;
static volatile LONG64 g_SweepObserved, g_SweepTrips, g_SweepBrakes, g_SweepBlocked;
static volatile LONG64 g_SweepEvicted, g_SweepFailed, g_SweepDropped, g_SweepTripEvents;
static KSPIN_LOCK g_PortScanLock;
static PORT_SCAN_GUARD_STATE g_PortScan;
static PORT_SCAN_BUCKET g_PortScanBuckets[DREAMAV_WFP_MAX_PORT_SCAN_PROCESSES];
static volatile LONG g_PortScanActive;
static volatile LONG g_PortScanEpoch;
static volatile LONG64 g_PortScanObserved, g_PortScanTrips, g_PortScanBrakes, g_PortScanBlocked;
static volatile LONG64 g_PortScanEvicted, g_PortScanFailed, g_PortScanDropped, g_PortScanTripEvents;

static BOOLEAN LockdownIsActive(VOID)
{
    return InterlockedCompareExchange(&g_LockdownActive, 0, 0) != 0;
}

static BOOLEAN EgressGuardIsActive(VOID)
{
    return InterlockedCompareExchange(&g_EgressActive, 0, 0) != 0;
}

static BOOLEAN SweepGuardIsActive(VOID)
{
    return InterlockedCompareExchange(&g_SweepActive, 0, 0) != 0;
}

static UINT32 EgressGuardEpoch(VOID)
{
    return (UINT32)InterlockedCompareExchange(&g_EgressEpoch, 0, 0);
}

static UINT32 SweepGuardEpoch(VOID)
{
    return (UINT32)InterlockedCompareExchange(&g_SweepEpoch, 0, 0);
}

static BOOLEAN PortScanGuardIsActive(VOID)
{
    return InterlockedCompareExchange(&g_PortScanActive, 0, 0) != 0;
}

static UINT32 PortScanGuardEpoch(VOID)
{
    return (UINT32)InterlockedCompareExchange(&g_PortScanEpoch, 0, 0);
}

static RULE_TABLE *ReferenceTable(VOID)
{
    RULE_TABLE *table;
    KIRQL irql;
    KeAcquireSpinLock(&g_TableLock, &irql);
    table = g_Table;
    if (table != NULL && !ExAcquireRundownProtection(&table->References)) {
        table = NULL;
    }
    KeReleaseSpinLock(&g_TableLock, irql);
    return table;
}

static VOID FreeTable(_In_opt_ RULE_TABLE *table)
{
    if (table != NULL) {
        ExWaitForRundownProtectionRelease(&table->References);
        ExFreePoolWithTag(table, WFP_TAG);
    }
}

static BOOLEAN AllZero(_In_reads_bytes_(length) const UCHAR *data, SIZE_T length)
{
    SIZE_T i;
    for (i = 0; i < length; ++i) {
        if (data[i] != 0) return FALSE;
    }
    return TRUE;
}

static BOOLEAN ValidNameText(_In_reads_(64) const WCHAR *name)
{
    UINT32 i;
    for (i = 0; i < 64; ++i) {
        WCHAR unit = name[i];
        if (unit == 0) return AllZero((const UCHAR *)&name[i], 64 * sizeof(unit) - i * sizeof(unit));
        if (unit < 0x20 || unit == 0x7f) return FALSE;
        if (unit >= 0xd800 && unit <= 0xdbff) {
            if (++i == 64 || name[i] < 0xdc00 || name[i] > 0xdfff) return FALSE;
        } else if (unit >= 0xdc00 && unit <= 0xdfff) return FALSE;
    }
    return FALSE;
}

static BOOLEAN ValidName(_In_ const DREAMAV_WFP_RULE *rule)
{
    return ValidNameText(rule->Name);
}

static BOOLEAN ValidRule(_In_ const DREAMAV_WFP_RULE *rule)
{
    const ULONG addresses = rule->Flags & (DREAMAV_WFP_LOCAL_ADDRESS | DREAMAV_WFP_REMOTE_ADDRESS);
    const BOOLEAN panel = (rule->Flags & DREAMAV_WFP_NETWORK_POLICY) != 0;
    const BOOLEAN ports = rule->LocalPort != 0 || rule->RemotePort != 0;
    const BOOLEAN selected = addresses != 0 || ports || rule->ProcessId != 0 || rule->AppIdBytes != 0;
    const SIZE_T addressBytes = rule->Family == 4 ? 4 : 16;
    const UINT8 maxPrefix = rule->Family == 4 ? 32 : (rule->Family == 6 ? 128 : 0);
    const UINT8 localPrefix = (UINT8)(rule->Reserved & 0xffu);
    const UINT8 remotePrefix = (UINT8)((rule->Reserved >> 8) & 0xffu);
    if (rule->Size != sizeof(*rule) || rule->RuleId == 0 ||
        (rule->Flags & ~RULE_FLAGS) != 0 || rule->Direction > DREAMAV_WFP_INBOUND ||
        (rule->Action != DREAMAV_WFP_PERMIT && rule->Action != DREAMAV_WFP_BLOCK) ||
        (rule->Family != 0 && rule->Family != 4 && rule->Family != 6) ||
        (rule->Family == 0 && addresses != 0) ||
        (panel ? FALSE : (rule->Protocol != 0 && rule->Protocol != 6 && rule->Protocol != 17)) ||
        (ports && rule->Protocol != 6 && rule->Protocol != 17) ||
        rule->AppIdBytes > sizeof(rule->AppId) ||
        (panel && (rule->RuleId < DREAMAV_WFP_NETWORK_ID_START ||
                   rule->RuleId >= DREAMAV_WFP_NETWORK_ID_LIMIT ||
                   ((rule->Flags & DREAMAV_WFP_PACKET_DEFAULT) &&
                    (rule->Flags & DREAMAV_WFP_MATCH_ALL) == 0))) ||
        ((rule->Flags & DREAMAV_WFP_PACKET_DEFAULT) &&
         (!panel || rule->Action != DREAMAV_WFP_BLOCK || !(rule->Flags & DREAMAV_WFP_MATCH_ALL)))) {
        return FALSE;
    }
    if (!AllZero(rule->LocalAddress + addressBytes, sizeof(rule->LocalAddress) - addressBytes) ||
        !AllZero(rule->RemoteAddress + addressBytes, sizeof(rule->RemoteAddress) - addressBytes) ||
        (!(addresses & DREAMAV_WFP_LOCAL_ADDRESS) && !AllZero(rule->LocalAddress, addressBytes)) ||
        (!(addresses & DREAMAV_WFP_REMOTE_ADDRESS) && !AllZero(rule->RemoteAddress, addressBytes))) {
        return FALSE;
    }
    if (rule->Flags & DREAMAV_WFP_MATCH_ALL) {
        if (!panel || rule->Action != DREAMAV_WFP_BLOCK || selected || rule->Reserved != 0) {
            return FALSE;
        }
    } else if ((panel || rule->Action == DREAMAV_WFP_BLOCK) && !selected) {
        return FALSE;
    }
    if (rule->Flags & DREAMAV_WFP_PREFIXED) {
        if (rule->Flags & DREAMAV_WFP_MATCH_ALL) return FALSE;
        if ((rule->Reserved & ~0xffffu) != 0 || maxPrefix == 0 || !addresses) return FALSE;
        if ((rule->Flags & DREAMAV_WFP_LOCAL_ADDRESS) && localPrefix > maxPrefix) return FALSE;
        if ((rule->Flags & DREAMAV_WFP_REMOTE_ADDRESS) && remotePrefix > maxPrefix) return FALSE;
        if (!(rule->Flags & DREAMAV_WFP_LOCAL_ADDRESS) && localPrefix != 0) return FALSE;
        if (!(rule->Flags & DREAMAV_WFP_REMOTE_ADDRESS) && remotePrefix != 0) return FALSE;
    } else if (rule->Reserved != 0) {
        return FALSE;
    }
    return ValidName(rule) &&
        AllZero(rule->AppId + rule->AppIdBytes, sizeof(rule->AppId) - rule->AppIdBytes);
}

static UINT32 RuleGroup(_In_ const DREAMAV_WFP_RULE *rule)
{
    if (rule->Action == DREAMAV_WFP_BLOCK) {
        return (rule->Flags & DREAMAV_WFP_MATCH_ALL) ? 2u : 0u;
    }
    return (rule->Flags & DREAMAV_WFP_NETWORK_POLICY) ? 1u : 3u;
}

static BOOLEAN Precedes(_In_ const RULE_TABLE *table, UINT32 i, UINT32 j)
{
    const DREAMAV_WFP_RULE *a = &table->Entries[i].Rule;
    const DREAMAV_WFP_RULE *b = &table->Entries[j].Rule;
    const UINT32 groupA = RuleGroup(a);
    const UINT32 groupB = RuleGroup(b);
    if (groupA != groupB) return groupA < groupB;
    if (a->Priority != b->Priority) return a->Priority > b->Priority;
    return i < j;
}

static VOID EvictFlowsForTable(_In_ const RULE_TABLE *table);

static NTSTATUS ReplaceRules(_In_ const DREAMAV_WFP_TABLE_HEADER *header,
                             _In_reads_(header->Count) const DREAMAV_WFP_RULE *rules)
{
    RULE_TABLE *table, *old;
    KIRQL irql;
    UINT32 i, j;
    SIZE_T tableSize;
    NTSTATUS status = STATUS_SUCCESS;
    KeWaitForSingleObject(&g_UpdateLock, Executive, KernelMode, FALSE, NULL);
    if (header->Generation != DREAMAV_WFP_ANY_GENERATION && header->Generation != g_Table->Generation) {
        status = STATUS_REVISION_MISMATCH;
        goto exit;
    }
    tableSize = FIELD_OFFSET(RULE_TABLE, Entries) + (SIZE_T)header->Count * sizeof(RULE_ENTRY);
    table = ExAllocatePoolWithTag(NonPagedPoolNx, tableSize, WFP_TAG);
    if (table == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto exit;
    }
    RtlZeroMemory(table, tableSize);
    ExInitializeRundownProtection(&table->References);
    table->Generation = g_Table->Generation + 1;
    table->Count = header->Count;
    for (i = 0; i < header->Count; ++i) {
        if (!ValidRule(&rules[i])) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        for (j = 0; j < i; ++j) {
            if (rules[j].RuleId == rules[i].RuleId) break;
        }
        if (j != i) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        table->Entries[i].Rule = rules[i];
        j = i;
        while (j > 0 && Precedes(table, i, table->Order[j - 1])) {
            table->Order[j] = table->Order[j - 1];
            --j;
        }
        table->Order[j] = i;
    }
    if (NT_SUCCESS(status)) {
        KeAcquireSpinLock(&g_TableLock, &irql);
        old = g_Table;
        g_Table = table;
        KeReleaseSpinLock(&g_TableLock, irql);
        FreeTable(old);
        /* New policy is live; abort every established tracked flow that the
         * new ordered rule table now classifies as BLOCK. */
        EvictFlowsForTable(table);
    } else {
        ExFreePoolWithTag(table, WFP_TAG);
    }
exit:
    InterlockedExchange(&g_LastSetStatus, status);
    KeReleaseMutex(&g_UpdateLock, FALSE);
    return status;
}

static BOOLEAN IsV4Mapped(_In_ const FWP_VALUE0 *value)
{
    const UCHAR *bytes;
    if (value->type != FWP_BYTE_ARRAY16_TYPE || value->byteArray16 == NULL) return FALSE;
    bytes = value->byteArray16->byteArray16;
    return AllZero(bytes, 10) && bytes[10] == 0xff && bytes[11] == 0xff;
}

static UINT32 V4HostOrder(_In_reads_(4) const UCHAR *address)
{
    return ((UINT32)address[0] << 24) | ((UINT32)address[1] << 16) |
           ((UINT32)address[2] << 8) | address[3];
}

static BOOLEAN AddressMatches(UINT8 family, _In_reads_(16) const UCHAR *address,
                              UINT8 prefix, BOOLEAN prefixed, BOOLEAN mapped,
                              _In_ const FWP_VALUE0 *value)
{
    if (family == 4) {
        UINT32 actual;
        const UINT32 wanted = V4HostOrder(address);
        if (!mapped && value->type == FWP_UINT32) actual = value->uint32;
        else if (mapped && IsV4Mapped(value)) actual = V4HostOrder(value->byteArray16->byteArray16 + 12);
        else return FALSE;
        if (!prefixed) return wanted == actual;
        return prefix == 0 || ((wanted ^ actual) & (0xffffffffu << (32 - prefix))) == 0;
    }
    if (family == 6 && value->type == FWP_BYTE_ARRAY16_TYPE && value->byteArray16 != NULL) {
        const UCHAR *actual = value->byteArray16->byteArray16;
        if (!prefixed) return RtlCompareMemory(address, actual, 16) == 16;
        if (prefix != 0) {
            const UINT8 fullBytes = (UINT8)(prefix / 8);
            const UINT8 remainingBits = (UINT8)(prefix % 8);
            if (fullBytes && RtlCompareMemory(address, actual, fullBytes) != fullBytes) return FALSE;
            if (remainingBits) {
                const UCHAR mask = (UCHAR)(0xffu << (8 - remainingBits));
                if ((address[fullBytes] & mask) != (actual[fullBytes] & mask)) return FALSE;
            }
        }
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN MatchesRule(const DREAMAV_WFP_RULE *rule, const ALE_LAYER *layer,
                           const FWPS_INCOMING_VALUE0 *values, const FWPS_INCOMING_METADATA_VALUES0 *meta,
                           UINT8 protocol, BOOLEAN loopback, BOOLEAN mapped)
{
    const FWP_VALUE0 *localPort = &values[layer->LocalPort].value;
    const FWP_VALUE0 *remotePort = &values[layer->RemotePort].value;
    const FWP_VALUE0 *app = &values[layer->AppId].value;
    const BOOLEAN panel = (rule->Flags & DREAMAV_WFP_NETWORK_POLICY) != 0;
    const BOOLEAN useMapped = panel && rule->Family == 4 && mapped;
    const BOOLEAN prefixed = (rule->Flags & DREAMAV_WFP_PREFIXED) != 0;
    const UINT8 localPrefix = prefixed ? (UINT8)(rule->Reserved & 0xffu) : 0;
    const UINT8 remotePrefix = prefixed ? (UINT8)((rule->Reserved >> 8) & 0xffu) : 0;
    if (!(rule->Flags & DREAMAV_WFP_ENABLED) || rule->Direction != layer->Direction ||
        /* Default deny keeps loopback for Windows local IPC (RPC/LSP), but
         * explicit panel BLOCK/MATCH_ALL-less policies now apply to loopback
         * too so a blocked program cannot relay through a local proxy. */
        (panel && loopback && (rule->Flags & DREAMAV_WFP_MATCH_ALL)) ||
        (!panel && protocol != 6 && protocol != 17) ||
        (rule->Family != 0 && rule->Family != layer->Family && !useMapped) ||
        (rule->Protocol && rule->Protocol != protocol) ||
        (rule->ProcessId && (!(meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) ||
                             meta->processId != rule->ProcessId)) ||
        (rule->LocalPort && (localPort->type != FWP_UINT16 || localPort->uint16 != rule->LocalPort)) ||
        (rule->RemotePort && (remotePort->type != FWP_UINT16 || remotePort->uint16 != rule->RemotePort))) {
        return FALSE;
    }
    if ((rule->Flags & DREAMAV_WFP_LOCAL_ADDRESS) &&
        !AddressMatches(rule->Family, rule->LocalAddress, localPrefix, prefixed, useMapped,
                        &values[layer->LocalAddress].value)) return FALSE;
    if ((rule->Flags & DREAMAV_WFP_REMOTE_ADDRESS) &&
        !AddressMatches(rule->Family, rule->RemoteAddress, remotePrefix, prefixed, useMapped,
                        &values[layer->RemoteAddress].value)) return FALSE;
    return rule->AppIdBytes == 0 || (app->type == FWP_BYTE_BLOB_TYPE && app->byteBlob != NULL &&
        app->byteBlob->data != NULL && app->byteBlob->size == rule->AppIdBytes &&
        RtlCompareMemory(app->byteBlob->data, rule->AppId, rule->AppIdBytes) == rule->AppIdBytes);
}

static VOID CaptureAddress(UINT8 family, BOOLEAN mapped, _In_opt_ const FWP_VALUE0 *value,
                           _Out_writes_bytes_(16) UINT8 *output)
{
    RtlZeroMemory(output, 16);
    if (value == NULL) return;
    if (family == 4) {
        if (!mapped && value->type == FWP_UINT32) {
            const UINT32 actual = value->uint32;
            output[0] = (UINT8)(actual >> 24);
            output[1] = (UINT8)(actual >> 16);
            output[2] = (UINT8)(actual >> 8);
            output[3] = (UINT8)actual;
        } else if (mapped && IsV4Mapped(value)) {
            RtlCopyMemory(output, value->byteArray16->byteArray16 + 12, 4);
        }
    } else if (family == 6 && value->type == FWP_BYTE_ARRAY16_TYPE && value->byteArray16 != NULL) {
        RtlCopyMemory(output, value->byteArray16->byteArray16, 16);
    }
}

static VOID PushEvent(_Inout_ DREAMAV_WFP_EVENT *event)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_EventLock, &irql);
    event->Sequence = g_EventNextSequence;
    g_EventNextSequence += 1;
    g_Events[g_EventHead & (DREAMAV_WFP_MAX_EVENTS - 1)] = *event;
    g_EventHead = (g_EventHead + 1) & (DREAMAV_WFP_MAX_EVENTS - 1);
    if (g_EventCount < DREAMAV_WFP_MAX_EVENTS) {
        g_EventCount += 1;
    } else {
        g_EventDropped += 1;
    }
    KeReleaseSpinLock(&g_EventLock, irql);
}

static VOID RecordFlowTupleEvent(UINT32 ruleId, UINT32 ruleFlags, UINT64 processId, UINT8 direction,
                                 UINT8 family, UINT8 protocol,
                                 _In_reads_(16) const UINT8 *localAddress,
                                 _In_reads_(16) const UINT8 *remoteAddress,
                                 UINT16 localPort, UINT16 remotePort,
                                 _In_reads_bytes_opt_(appIdBytes) const UINT8 *appId,
                                 UINT32 appIdBytes, BOOLEAN loopback, BOOLEAN mapped,
                                 UINT32 extraFlags, UINT64 now)
{
    DREAMAV_WFP_EVENT event;
    UINT32 copied = appIdBytes;
    RtlZeroMemory(&event, sizeof(event));
    event.Size = sizeof(event);
    event.RuleId = ruleId;
    event.RuleFlags = ruleFlags;
    event.Flags = extraFlags |
                  (loopback ? DREAMAV_WFP_EVENT_FLAG_LOOPBACK : 0u) |
                  (mapped ? DREAMAV_WFP_EVENT_FLAG_V4_MAPPED : 0u) |
                  ((ruleFlags & DREAMAV_WFP_RULE_FLAG_LOCKDOWN) ?
                       DREAMAV_WFP_EVENT_FLAG_LOCKDOWN : 0u);
    event.Direction = direction;
    event.Action = DREAMAV_WFP_BLOCK;
    event.Family = family;
    event.Protocol = protocol;
    event.Time = now;
    event.ProcessId = processId;
    RtlCopyMemory(event.LocalAddress, localAddress, 16);
    RtlCopyMemory(event.RemoteAddress, remoteAddress, 16);
    event.LocalPort = localPort;
    event.RemotePort = remotePort;
    if (appId != NULL && appIdBytes != 0) {
        event.AppIdTotal = appIdBytes;
        if (copied > DREAMAV_WFP_EVENT_APP_ID_BYTES) copied = DREAMAV_WFP_EVENT_APP_ID_BYTES;
        if (copied != 0) RtlCopyMemory(event.AppId, appId, copied);
        event.AppIdBytes = copied;
    }
    PushEvent(&event);
}

static VOID RecordBlockEvent(UINT32 ruleId, UINT32 ruleFlags, UINT8 action,
                             _In_ const ALE_LAYER *layer,
                             _In_ const FWPS_INCOMING_VALUE0 *values,
                             _In_ const FWPS_INCOMING_METADATA_VALUES0 *meta,
                             UINT8 protocol, BOOLEAN loopback, BOOLEAN mapped, UINT64 now)
{
    DREAMAV_WFP_EVENT event;
    const FWP_VALUE0 *app = &values[layer->AppId].value;

    RtlZeroMemory(&event, sizeof(event));
    event.Size = sizeof(event);
    event.RuleId = ruleId;
    event.RuleFlags = ruleFlags;
    event.Flags = (loopback ? DREAMAV_WFP_EVENT_FLAG_LOOPBACK : 0u) |
                  (mapped ? DREAMAV_WFP_EVENT_FLAG_V4_MAPPED : 0u) |
                  ((ruleFlags & DREAMAV_WFP_RULE_FLAG_LOCKDOWN) ?
                       DREAMAV_WFP_EVENT_FLAG_LOCKDOWN : 0u);
    event.Direction = layer->Direction;
    event.Action = action;
    event.Family = layer->Family;
    event.Protocol = protocol;
    event.Time = now;
    event.ProcessId = (meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) ?
                      meta->processId : 0;
    CaptureAddress(layer->Family, mapped, &values[layer->LocalAddress].value, event.LocalAddress);
    CaptureAddress(layer->Family, mapped, &values[layer->RemoteAddress].value, event.RemoteAddress);
    if (values[layer->LocalPort].value.type == FWP_UINT16) {
        event.LocalPort = values[layer->LocalPort].value.uint16;
    }
    if (values[layer->RemotePort].value.type == FWP_UINT16) {
        event.RemotePort = values[layer->RemotePort].value.uint16;
    }
    if (app->type == FWP_BYTE_BLOB_TYPE && app->byteBlob != NULL && app->byteBlob->data != NULL) {
        UINT32 copied = app->byteBlob->size;
        event.AppIdTotal = copied;
        if (copied > DREAMAV_WFP_EVENT_APP_ID_BYTES) copied = DREAMAV_WFP_EVENT_APP_ID_BYTES;
        if (copied != 0) RtlCopyMemory(event.AppId, app->byteBlob->data, copied);
        event.AppIdBytes = copied;
    }
    PushEvent(&event);
}

static BOOLEAN LeaseExpired(_In_ const LEASE_ENTRY *entry, UINT64 now)
{
    return entry->Active && entry->ExpiresAt != 0 && now >= entry->ExpiresAt;
}

static VOID DeactivateLeaseLocked(_Inout_ LEASE_ENTRY *entry)
{
    if (!entry->Active) return;
    entry->Active = FALSE;
    entry->LeaseId = 0;
    entry->Flags = 0;
    entry->AppIdBytes = 0;
    entry->ProcessId = 0;
    entry->CreatedAt = 0;
    entry->ExpiresAt = 0;
    entry->Matches = 0;
    entry->LastMatch = 0;
    RtlZeroMemory(entry->AppId, sizeof(entry->AppId));
    RtlZeroMemory(entry->Name, sizeof(entry->Name));
    if (g_LeaseActive > 0) g_LeaseActive -= 1;
}

static VOID PurgeExpiredLeasesLocked(UINT64 now)
{
    UINT32 i;
    if (g_Leases == NULL) return;
    for (i = 0; i < DREAMAV_WFP_MAX_LEASES; ++i) {
        if (LeaseExpired(&g_Leases[i], now)) DeactivateLeaseLocked(&g_Leases[i]);
    }
}

static LEASE_ENTRY *FindLeaseLocked(UINT32 leaseId)
{
    UINT32 i;
    if (g_Leases == NULL) return NULL;
    for (i = 0; i < DREAMAV_WFP_MAX_LEASES; ++i) {
        if (g_Leases[i].Active && g_Leases[i].LeaseId == leaseId) return &g_Leases[i];
    }
    return NULL;
}

static BOOLEAN MatchLeaseData(UINT64 pid, _In_reads_bytes_opt_(appBytes) const UINT8 *appData,
                              UINT32 appBytes, UINT8 direction, UINT64 now,
                              _Out_ UINT32 *leaseId)
{
    const UINT32 directionBit = direction == DREAMAV_WFP_OUTBOUND ?
                                DREAMAV_WFP_LEASE_OUTBOUND : DREAMAV_WFP_LEASE_INBOUND;
    KIRQL irql;
    UINT32 i;
    BOOLEAN matched = FALSE;

    *leaseId = 0;
    if (g_Leases == NULL) return FALSE;
    KeAcquireSpinLock(&g_LeaseLock, &irql);
    for (i = 0; i < DREAMAV_WFP_MAX_LEASES; ++i) {
        LEASE_ENTRY *entry = &g_Leases[i];
        if (!entry->Active) continue;
        if (LeaseExpired(entry, now)) {
            DeactivateLeaseLocked(entry);
            continue;
        }
        if (!(entry->Flags & directionBit)) continue;
        if (entry->ProcessId != 0 && entry->ProcessId != pid) continue;
        if (entry->AppIdBytes != 0) {
            if (appData == NULL || appBytes != entry->AppIdBytes ||
                RtlCompareMemory(appData, entry->AppId, entry->AppIdBytes) != entry->AppIdBytes) {
                continue;
            }
        }
        *leaseId = entry->LeaseId;
        entry->Matches += 1;
        entry->LastMatch = now;
        matched = TRUE;
        break;
    }
    KeReleaseSpinLock(&g_LeaseLock, irql);
    return matched;
}

static BOOLEAN MatchLease(_In_ const ALE_LAYER *layer, _In_ const FWPS_INCOMING_VALUE0 *values,
                          _In_ const FWPS_INCOMING_METADATA_VALUES0 *meta, UINT64 now,
                          _Out_ UINT32 *leaseId)
{
    const FWP_VALUE0 *app = &values[layer->AppId].value;
    const UINT64 pid = (meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) ?
                       meta->processId : 0;
    const UINT8 *appData = NULL;
    UINT32 appBytes = 0;

    if (app->type == FWP_BYTE_BLOB_TYPE && app->byteBlob != NULL &&
        app->byteBlob->data != NULL) {
        appData = app->byteBlob->data;
        appBytes = app->byteBlob->size;
    }
    return MatchLeaseData(pid, appData, appBytes, layer->Direction, now, leaseId);
}

static UINT32 FlowCalloutIdForLayer(UINT16 layerId)
{
    UINT32 i;
    for (i = 0; i < RTL_NUMBER_OF(g_FlowLayers); ++i) {
        if (g_FlowLayers[i].Id == layerId) return g_FlowCalloutIds[i];
    }
    return 0;
}

static VOID ReleaseFlow(_In_ FLOW_CONTEXT *flow)
{
    if (flow != NULL && InterlockedDecrement(&flow->Refs) == 0) {
        ExFreePoolWithTag(flow, WFP_TAG);
    }
}

static BOOLEAN LeaseSpecMatches(const LEASE_MATCH_SPEC *spec, const FLOW_CONTEXT *flow)
{
    const UINT32 directionBit = flow->Direction == DREAMAV_WFP_OUTBOUND ?
                                DREAMAV_WFP_LEASE_OUTBOUND : DREAMAV_WFP_LEASE_INBOUND;
    if (!(spec->Flags & directionBit)) return FALSE;
    if (spec->ProcessId != 0 && spec->ProcessId != flow->ProcessId) return FALSE;
    if (spec->AppIdBytes != 0) {
        if (spec->AppId == NULL || flow->AppIdBytes != spec->AppIdBytes ||
            RtlCompareMemory(flow->AppId, spec->AppId, spec->AppIdBytes) != spec->AppIdBytes) {
            return FALSE;
        }
    }
    return TRUE;
}

static VOID NTAPI FlowDelete(UINT16 layerId, UINT32 calloutId, UINT64 flowContext)
{
    FLOW_CONTEXT *flow;
    KIRQL irql;
    UNREFERENCED_PARAMETER(layerId);
    UNREFERENCED_PARAMETER(calloutId);
    if (flowContext == 0) return;
    if (!ExAcquireRundownProtection(&g_FlowRundown)) return;
    flow = (FLOW_CONTEXT *)(ULONG_PTR)flowContext;
    KeAcquireSpinLock(&g_FlowLock, &irql);
    if (!flow->Deleted) {
        flow->Deleted = 1;
        RemoveEntryList(&flow->List);
        if (g_FlowCount > 0) g_FlowCount -= 1;
        KeReleaseSpinLock(&g_FlowLock, irql);
        ReleaseFlow(flow);
    } else {
        KeReleaseSpinLock(&g_FlowLock, irql);
    }
    ExReleaseRundownProtection(&g_FlowRundown);
}

static VOID EvictFlowsForLease(_In_ const DREAMAV_WFP_LEASE_CREATE *request, UINT32 leaseId)
{
    LEASE_MATCH_SPEC spec;
    FLOW_CONTEXT **batch;
    UINT32 count = 0, i;
    LARGE_INTEGER now;
    KIRQL irql;
    LIST_ENTRY *cursor;

    if (InterlockedCompareExchange(&g_FlowCount, 0, 0) == 0) return;
    batch = ExAllocatePoolWithTag(NonPagedPoolNx,
                                  DREAMAV_WFP_MAX_TRACKED_FLOWS * sizeof(*batch), WFP_TAG);
    if (batch == NULL) return;
    spec.Flags = request->Flags;
    spec.AppIdBytes = request->AppIdBytes;
    spec.ProcessId = request->ProcessId;
    spec.AppId = request->AppId;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_FlowLock, &irql);
    for (cursor = g_FlowList.Flink; cursor != &g_FlowList; cursor = cursor->Flink) {
        FLOW_CONTEXT *flow = CONTAINING_RECORD(cursor, FLOW_CONTEXT, List);
        if (flow->Deleted || !LeaseSpecMatches(&spec, flow)) continue;
        if (count >= DREAMAV_WFP_MAX_TRACKED_FLOWS) break;
        InterlockedIncrement(&flow->Refs);
        batch[count++] = flow;
    }
    KeReleaseSpinLock(&g_FlowLock, irql);

    for (i = 0; i < count; ++i) {
        FLOW_CONTEXT *flow = batch[i];
        if (InterlockedCompareExchange(&flow->Deleted, 0, 0) == 0) {
            NTSTATUS status = FwpsFlowAbort0(flow->FlowId);
            if (NT_SUCCESS(status)) {
                InterlockedIncrement64(&g_FlowsEvicted);
                RecordFlowTupleEvent(leaseId,
                                     DREAMAV_WFP_ENABLED | DREAMAV_WFP_RULE_FLAG_LEASE,
                                     flow->ProcessId, flow->Direction,
                                     flow->Family, flow->Protocol,
                                     flow->LocalAddress, flow->RemoteAddress,
                                     flow->LocalPort, flow->RemotePort,
                                     flow->AppId, flow->AppIdBytes,
                                     flow->Loopback != 0, flow->Mapped != 0,
                                     DREAMAV_WFP_EVENT_FLAG_FLOW_EVICTED,
                                     (UINT64)now.QuadPart);
            } else {
                InterlockedIncrement64(&g_FlowsFailed);
            }
        }
        ReleaseFlow(flow);
    }
    ExFreePoolWithTag(batch, WFP_TAG);
}

static BOOLEAN FlowAddressMatches(const DREAMAV_WFP_RULE *rule,
                                  _In_reads_(16) const UINT8 *wanted,
                                  UINT8 prefix, BOOLEAN prefixed,
                                  const FLOW_CONTEXT *flow,
                                  _In_reads_(16) const UINT8 *actual)
{
    if (rule->Family == 4) {
        const UINT8 *bytes;
        UINT32 a, b;
        if (flow->Family == 4) {
            bytes = actual;
        } else if (flow->Family == 6 && flow->Mapped) {
            bytes = actual + 12;
        } else {
            return FALSE;
        }
        a = V4HostOrder(wanted);
        b = V4HostOrder(bytes);
        if (!prefixed) return a == b;
        return prefix == 0 || ((a ^ b) & (0xffffffffu << (32 - prefix))) == 0;
    }
    if (rule->Family == 6 && flow->Family == 6) {
        if (!prefixed) return RtlCompareMemory(wanted, actual, 16) == 16;
        if (prefix != 0) {
            const UINT8 fullBytes = (UINT8)(prefix / 8);
            const UINT8 remainingBits = (UINT8)(prefix % 8);
            if (fullBytes && RtlCompareMemory(wanted, actual, fullBytes) != fullBytes) return FALSE;
            if (remainingBits) {
                const UCHAR mask = (UCHAR)(0xffu << (8 - remainingBits));
                if ((wanted[fullBytes] & mask) != (actual[fullBytes] & mask)) return FALSE;
            }
        }
        return TRUE;
    }
    return FALSE;
}

/* Evaluate an already-established tracked flow against the live ordered table.
 * This mirrors MatchesRule using the tuple/PID/AppId captured at flow setup. */
static BOOLEAN FlowMatchesRule(const DREAMAV_WFP_RULE *rule, const FLOW_CONTEXT *flow)
{
    const BOOLEAN panel = (rule->Flags & DREAMAV_WFP_NETWORK_POLICY) != 0;
    const BOOLEAN prefixed = (rule->Flags & DREAMAV_WFP_PREFIXED) != 0;
    const UINT8 localPrefix = prefixed ? (UINT8)(rule->Reserved & 0xffu) : 0;
    const UINT8 remotePrefix = prefixed ? (UINT8)((rule->Reserved >> 8) & 0xffu) : 0;
    const BOOLEAN useMapped = panel && rule->Family == 4 && flow->Family == 6 && flow->Mapped;
    if (!(rule->Flags & DREAMAV_WFP_ENABLED) || rule->Direction != flow->Direction ||
        (panel && flow->Loopback && (rule->Flags & DREAMAV_WFP_MATCH_ALL)) ||
        (!panel && flow->Protocol != 6 && flow->Protocol != 17) ||
        (rule->Family != 0 && rule->Family != flow->Family && !useMapped) ||
        (rule->Protocol && rule->Protocol != flow->Protocol) ||
        (rule->ProcessId && rule->ProcessId != flow->ProcessId) ||
        (rule->LocalPort && rule->LocalPort != flow->LocalPort) ||
        (rule->RemotePort && rule->RemotePort != flow->RemotePort) ||
        (rule->AppIdBytes && (flow->AppIdBytes != rule->AppIdBytes ||
            RtlCompareMemory(flow->AppId, rule->AppId, rule->AppIdBytes) != rule->AppIdBytes))) {
        return FALSE;
    }
    if ((rule->Flags & DREAMAV_WFP_LOCAL_ADDRESS) &&
        !FlowAddressMatches(rule, rule->LocalAddress, localPrefix, prefixed, flow,
                            flow->LocalAddress)) return FALSE;
    if ((rule->Flags & DREAMAV_WFP_REMOTE_ADDRESS) &&
        !FlowAddressMatches(rule, rule->RemoteAddress, remotePrefix, prefixed, flow,
                            flow->RemoteAddress)) return FALSE;
    return TRUE;
}

/* 1.9.0: called after ReplaceRules swapped in a new table. Every established
 * tracked TCP flow is re-classified by first-match order; BLOCK verdicts are
 * aborted immediately so changing the policy also cuts live connections. */
static VOID EvictFlowsForTable(_In_ const RULE_TABLE *table)
{
    FLOW_CONTEXT **batch;
    UINT32 count = 0, i, j;
    LARGE_INTEGER now;
    KIRQL irql;
    LIST_ENTRY *cursor;

    if (table == NULL || InterlockedCompareExchange(&g_FlowCount, 0, 0) == 0) return;
    batch = ExAllocatePoolWithTag(NonPagedPoolNx,
                                  DREAMAV_WFP_MAX_TRACKED_FLOWS * sizeof(*batch), WFP_TAG);
    if (batch == NULL) return;
    KeAcquireSpinLock(&g_FlowLock, &irql);
    for (cursor = g_FlowList.Flink; cursor != &g_FlowList; cursor = cursor->Flink) {
        FLOW_CONTEXT *flow = CONTAINING_RECORD(cursor, FLOW_CONTEXT, List);
        if (flow->Deleted) continue;
        if (count >= DREAMAV_WFP_MAX_TRACKED_FLOWS) break;
        InterlockedIncrement(&flow->Refs);
        batch[count++] = flow;
    }
    KeReleaseSpinLock(&g_FlowLock, irql);
    KeQuerySystemTime(&now);

    for (i = 0; i < count; ++i) {
        FLOW_CONTEXT *flow = batch[i];
        const DREAMAV_WFP_RULE *blockedRule = NULL;
        if (InterlockedCompareExchange(&flow->Deleted, 0, 0) == 0) {
            for (j = 0; j < table->Count; ++j) {
                const DREAMAV_WFP_RULE *rule = &table->Entries[table->Order[j]].Rule;
                if (!FlowMatchesRule(rule, flow)) continue;
                if (rule->Action == DREAMAV_WFP_BLOCK) blockedRule = rule;
                break;
            }
        }
        if (blockedRule != NULL) {
            NTSTATUS status = FwpsFlowAbort0(flow->FlowId);
            if (NT_SUCCESS(status)) {
                InterlockedIncrement64(&g_FlowsEvicted);
                RecordFlowTupleEvent(blockedRule->RuleId, blockedRule->Flags,
                                     flow->ProcessId, flow->Direction,
                                     flow->Family, flow->Protocol,
                                     flow->LocalAddress, flow->RemoteAddress,
                                     flow->LocalPort, flow->RemotePort,
                                     flow->AppId, flow->AppIdBytes,
                                     flow->Loopback != 0, flow->Mapped != 0,
                                     DREAMAV_WFP_EVENT_FLAG_FLOW_EVICTED,
                                     (UINT64)now.QuadPart);
            } else {
                InterlockedIncrement64(&g_FlowsFailed);
            }
        }
        ReleaseFlow(flow);
    }
    ExFreePoolWithTag(batch, WFP_TAG);
}

static VOID LockdownDeactivateLocked(VOID)
{
    InterlockedExchange(&g_LockdownActive, 0);
    RtlZeroMemory(&g_Lockdown, sizeof(g_Lockdown));
}

static VOID LockdownQueryDecision(UINT64 pid, UINT64 now,
                                  _Out_ BOOLEAN *active, _Out_ BOOLEAN *allowed)
{
    KIRQL irql;
    UINT32 i;

    *active = FALSE;
    *allowed = TRUE;
    if (!LockdownIsActive()) return;
    KeAcquireSpinLock(&g_LockdownLock, &irql);
    if (LockdownIsActive() && g_Lockdown.ExpiresAt != 0 && now >= g_Lockdown.ExpiresAt) {
        LockdownDeactivateLocked();
    }
    if (LockdownIsActive()) {
        *active = TRUE;
        *allowed = FALSE;
        for (i = 0; i < g_Lockdown.AllowCount; ++i) {
            if (g_Lockdown.AllowProcessIds[i] == pid) {
                *allowed = TRUE;
                break;
            }
        }
    }
    KeReleaseSpinLock(&g_LockdownLock, irql);
}

static VOID EvictFlowsForLockdown(VOID)
{
    UINT64 allow[DREAMAV_WFP_MAX_LOCKDOWN_ALLOW_PIDS];
    UINT32 allowCount = 0, i, j, count = 0;
    FLOW_CONTEXT **batch;
    KIRQL irql;
    LIST_ENTRY *cursor;
    LARGE_INTEGER now;

    if (!LockdownIsActive()) return;
    if (InterlockedCompareExchange(&g_FlowCount, 0, 0) == 0) return;
    KeAcquireSpinLock(&g_LockdownLock, &irql);
    if (!LockdownIsActive()) {
        KeReleaseSpinLock(&g_LockdownLock, irql);
        return;
    }
    allowCount = g_Lockdown.AllowCount;
    for (i = 0; i < allowCount; ++i) allow[i] = g_Lockdown.AllowProcessIds[i];
    KeReleaseSpinLock(&g_LockdownLock, irql);
    batch = ExAllocatePoolWithTag(NonPagedPoolNx,
                                  DREAMAV_WFP_MAX_TRACKED_FLOWS * sizeof(*batch), WFP_TAG);
    if (batch == NULL) return;
    KeAcquireSpinLock(&g_FlowLock, &irql);
    for (cursor = g_FlowList.Flink; cursor != &g_FlowList; cursor = cursor->Flink) {
        FLOW_CONTEXT *flow = CONTAINING_RECORD(cursor, FLOW_CONTEXT, List);
        BOOLEAN allowed = FALSE;
        if (flow->Deleted || flow->Loopback) continue;
        for (j = 0; j < allowCount; ++j) {
            if (flow->ProcessId == allow[j]) {
                allowed = TRUE;
                break;
            }
        }
        if (allowed) continue;
        if (count >= DREAMAV_WFP_MAX_TRACKED_FLOWS) break;
        InterlockedIncrement(&flow->Refs);
        batch[count++] = flow;
    }
    KeReleaseSpinLock(&g_FlowLock, irql);
    KeQuerySystemTime(&now);
    for (i = 0; i < count; ++i) {
        FLOW_CONTEXT *flow = batch[i];
        if (!LockdownIsActive()) {
            ReleaseFlow(flow);
            continue;
        }
        if (InterlockedCompareExchange(&flow->Deleted, 0, 0) == 0) {
            NTSTATUS status = FwpsFlowAbort0(flow->FlowId);
            if (NT_SUCCESS(status)) {
                InterlockedIncrement64(&g_FlowsEvicted);
                InterlockedIncrement64(&g_LockdownEvicted);
                RecordFlowTupleEvent(DREAMAV_WFP_LOCKDOWN_ID,
                                     DREAMAV_WFP_ENABLED | DREAMAV_WFP_RULE_FLAG_LOCKDOWN,
                                     flow->ProcessId, flow->Direction, flow->Family,
                                     flow->Protocol, flow->LocalAddress, flow->RemoteAddress,
                                     flow->LocalPort, flow->RemotePort, flow->AppId,
                                     flow->AppIdBytes, flow->Loopback != 0, flow->Mapped != 0,
                                     DREAMAV_WFP_EVENT_FLAG_FLOW_EVICTED,
                                     (UINT64)now.QuadPart);
            } else {
                InterlockedIncrement64(&g_FlowsFailed);
                InterlockedIncrement64(&g_LockdownFailed);
            }
        }
        ReleaseFlow(flow);
    }
    ExFreePoolWithTag(batch, WFP_TAG);
}

static VOID LockdownRemovePid(UINT64 pid)
{
    KIRQL irql;
    UINT32 i, j;

    KeAcquireSpinLock(&g_LockdownLock, &irql);
    if (LockdownIsActive()) {
        for (i = 0; i < g_Lockdown.AllowCount; ++i) {
            if (g_Lockdown.AllowProcessIds[i] == pid) {
                for (j = i + 1; j < g_Lockdown.AllowCount; ++j) {
                    g_Lockdown.AllowProcessIds[j - 1] = g_Lockdown.AllowProcessIds[j];
                }
                g_Lockdown.AllowCount -= 1;
                g_Lockdown.AllowProcessIds[g_Lockdown.AllowCount] = 0;
                break;
            }
        }
    }
    KeReleaseSpinLock(&g_LockdownLock, irql);
}

static NTSTATUS CreateLockdown(_In_ const DREAMAV_WFP_LOCKDOWN_CREATE *request)
{
    KIRQL irql;
    LARGE_INTEGER now;
    UINT32 i, j;

    if (request->Size != sizeof(*request) ||
        request->TtlSeconds > DREAMAV_WFP_LEASE_TTL_MAX ||
        request->AllowCount > DREAMAV_WFP_MAX_LOCKDOWN_ALLOW_PIDS ||
        !ValidNameText(request->Name) ||
        !AllZero((const UCHAR *)(request->AllowProcessIds + request->AllowCount),
                 (DREAMAV_WFP_MAX_LOCKDOWN_ALLOW_PIDS - request->AllowCount) * sizeof(UINT64))) {
        return STATUS_INVALID_PARAMETER;
    }
    for (i = 0; i < request->AllowCount; ++i) {
        if (request->AllowProcessIds[i] == 0 ||
            request->AllowProcessIds[i] > 0xffffffffULL) {
            return STATUS_INVALID_PARAMETER;
        }
        for (j = 0; j < i; ++j) {
            if (request->AllowProcessIds[j] == request->AllowProcessIds[i]) {
                return STATUS_INVALID_PARAMETER;
            }
        }
    }
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_LockdownLock, &irql);
    RtlZeroMemory(&g_Lockdown, sizeof(g_Lockdown));
    g_Lockdown.TtlSeconds = request->TtlSeconds;
    g_Lockdown.AllowCount = request->AllowCount;
    g_Lockdown.CreatedAt = (UINT64)now.QuadPart;
    g_Lockdown.ExpiresAt = request->TtlSeconds ?
        (UINT64)now.QuadPart + (UINT64)request->TtlSeconds * 10000000ULL : 0;
    for (i = 0; i < request->AllowCount; ++i) {
        g_Lockdown.AllowProcessIds[i] = request->AllowProcessIds[i];
    }
    RtlCopyMemory(g_Lockdown.Name, request->Name, sizeof(g_Lockdown.Name));
    InterlockedExchange64(&g_LockdownBlocked, 0);
    InterlockedExchange64(&g_LockdownEvicted, 0);
    InterlockedExchange64(&g_LockdownFailed, 0);
    InterlockedExchange(&g_LockdownActive, 1);
    KeReleaseSpinLock(&g_LockdownLock, irql);
    EvictFlowsForLockdown();
    return STATUS_SUCCESS;
}

static VOID ClearLockdown(VOID)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_LockdownLock, &irql);
    LockdownDeactivateLocked();
    KeReleaseSpinLock(&g_LockdownLock, irql);
}

static UINT64 EgressAddressHash(UINT8 family, _In_reads_(16) const UINT8 *address)
{
    UINT64 hash = 1469598103934665603ULL;
    const UINT32 length = family == 4 ? 4u : 16u;
    UINT32 i;
    hash ^= (UINT64)family;
    hash *= 1099511628211ULL;
    for (i = 0; i < length; ++i) {
        hash ^= (UINT64)address[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

static VOID EgressGuardResetCounters(VOID)
{
    InterlockedExchange64(&g_EgressObserved, 0);
    InterlockedExchange64(&g_EgressTrips, 0);
    InterlockedExchange64(&g_EgressBrakes, 0);
    InterlockedExchange64(&g_EgressBlocked, 0);
    InterlockedExchange64(&g_EgressEvicted, 0);
    InterlockedExchange64(&g_EgressFailed, 0);
    InterlockedExchange64(&g_EgressDropped, 0);
    InterlockedExchange64(&g_EgressTripEvents, 0);
}

static VOID EgressGuardClearLocked(VOID)
{
    InterlockedIncrement(&g_EgressEpoch);
    InterlockedExchange(&g_EgressActive, 0);
    RtlZeroMemory(&g_Egress, sizeof(g_Egress));
    RtlZeroMemory(g_EgressBuckets, sizeof(g_EgressBuckets));
}

static VOID EgressGuardNoteEvictResult(UINT32 epoch, BOOLEAN success)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_EgressLock, &irql);
    if (EgressGuardIsActive() && EgressGuardEpoch() == epoch) {
        if (success) InterlockedIncrement64(&g_EgressEvicted);
        else InterlockedIncrement64(&g_EgressFailed);
    }
    KeReleaseSpinLock(&g_EgressLock, irql);
}

static VOID SweepGuardNoteEvictResult(UINT32 epoch, BOOLEAN success)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_SweepLock, &irql);
    if (SweepGuardIsActive() && SweepGuardEpoch() == epoch) {
        if (success) InterlockedIncrement64(&g_SweepEvicted);
        else InterlockedIncrement64(&g_SweepFailed);
    }
    KeReleaseSpinLock(&g_SweepLock, irql);
}

static VOID PortScanGuardResetCounters(VOID)
{
    InterlockedExchange64(&g_PortScanObserved, 0);
    InterlockedExchange64(&g_PortScanTrips, 0);
    InterlockedExchange64(&g_PortScanBrakes, 0);
    InterlockedExchange64(&g_PortScanBlocked, 0);
    InterlockedExchange64(&g_PortScanEvicted, 0);
    InterlockedExchange64(&g_PortScanFailed, 0);
    InterlockedExchange64(&g_PortScanDropped, 0);
    InterlockedExchange64(&g_PortScanTripEvents, 0);
}

static VOID PortScanGuardClearLocked(VOID)
{
    InterlockedIncrement(&g_PortScanEpoch);
    InterlockedExchange(&g_PortScanActive, 0);
    RtlZeroMemory(&g_PortScan, sizeof(g_PortScan));
    RtlZeroMemory(g_PortScanBuckets, sizeof(g_PortScanBuckets));
}

static VOID PortScanGuardNoteEvictResult(UINT32 epoch, BOOLEAN success)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_PortScanLock, &irql);
    if (PortScanGuardIsActive() && PortScanGuardEpoch() == epoch) {
        if (success) InterlockedIncrement64(&g_PortScanEvicted);
        else InterlockedIncrement64(&g_PortScanFailed);
    }
    KeReleaseSpinLock(&g_PortScanLock, irql);
}

static VOID ClearEgressGuard(VOID)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_EgressLock, &irql);
    EgressGuardClearLocked();
    EgressGuardResetCounters();
    KeReleaseSpinLock(&g_EgressLock, irql);
}

static VOID EgressRemovePid(UINT64 pid)
{
    KIRQL irql;
    UINT32 i, j;
    LARGE_INTEGER now;

    if (pid == 0) return;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_EgressLock, &irql);
    if (EgressGuardIsActive()) {
        for (i = 0; i < g_Egress.AllowCount; ++i) {
            if (g_Egress.AllowProcessIds[i] == pid) {
                for (j = i + 1; j < g_Egress.AllowCount; ++j) {
                    g_Egress.AllowProcessIds[j - 1] = g_Egress.AllowProcessIds[j];
                }
                g_Egress.AllowCount -= 1;
                g_Egress.AllowProcessIds[g_Egress.AllowCount] = 0;
                break;
            }
        }
        for (i = 0; i < DREAMAV_WFP_MAX_EGRESS_PROCESSES; ++i) {
            if (g_EgressBuckets[i].Pid == pid) {
                RtlZeroMemory(&g_EgressBuckets[i], sizeof(g_EgressBuckets[i]));
                break;
            }
        }
        g_Egress.UpdatedAt = (UINT64)now.QuadPart;
    }
    KeReleaseSpinLock(&g_EgressLock, irql);
}

static VOID RecordGuardEvent(_In_ const ALE_LAYER *layer,
                             _In_ const FWPS_INCOMING_VALUE0 *values,
                             _In_ const FWPS_INCOMING_METADATA_VALUES0 *meta,
                             UINT8 protocol, BOOLEAN loopback, BOOLEAN mapped,
                             UINT32 ruleId, UINT32 ruleFlag, UINT32 eventFlag,
                             BOOLEAN blocked, UINT64 now)
{
    DREAMAV_WFP_EVENT event;
    const FWP_VALUE0 *app = &values[layer->AppId].value;

    RtlZeroMemory(&event, sizeof(event));
    event.Size = sizeof(event);
    event.RuleId = ruleId;
    event.RuleFlags = DREAMAV_WFP_ENABLED | ruleFlag;
    event.Flags = eventFlag |
                  (loopback ? DREAMAV_WFP_EVENT_FLAG_LOOPBACK : 0u) |
                  (mapped ? DREAMAV_WFP_EVENT_FLAG_V4_MAPPED : 0u);
    event.Direction = layer->Direction;
    event.Action = blocked ? DREAMAV_WFP_BLOCK : DREAMAV_WFP_PERMIT;
    event.Family = layer->Family;
    event.Protocol = protocol;
    event.Time = now;
    event.ProcessId = (meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) ?
                      meta->processId : 0;
    CaptureAddress(layer->Family, mapped, &values[layer->LocalAddress].value, event.LocalAddress);
    CaptureAddress(layer->Family, mapped, &values[layer->RemoteAddress].value, event.RemoteAddress);
    if (values[layer->LocalPort].value.type == FWP_UINT16) {
        event.LocalPort = values[layer->LocalPort].value.uint16;
    }
    if (values[layer->RemotePort].value.type == FWP_UINT16) {
        event.RemotePort = values[layer->RemotePort].value.uint16;
    }
    if (app->type == FWP_BYTE_BLOB_TYPE && app->byteBlob != NULL && app->byteBlob->data != NULL) {
        UINT32 copied = app->byteBlob->size;
        event.AppIdTotal = copied;
        if (copied > DREAMAV_WFP_EVENT_APP_ID_BYTES) copied = DREAMAV_WFP_EVENT_APP_ID_BYTES;
        if (copied != 0) RtlCopyMemory(event.AppId, app->byteBlob->data, copied);
        event.AppIdBytes = copied;
    }
    PushEvent(&event);
}

static VOID RecordEgressEvent(_In_ const ALE_LAYER *layer,
                              _In_ const FWPS_INCOMING_VALUE0 *values,
                              _In_ const FWPS_INCOMING_METADATA_VALUES0 *meta,
                              UINT8 protocol, BOOLEAN loopback, BOOLEAN mapped,
                              BOOLEAN blocked, UINT64 now)
{
    RecordGuardEvent(layer, values, meta, protocol, loopback, mapped,
                     DREAMAV_WFP_VELOCITY_ID, DREAMAV_WFP_RULE_FLAG_VELOCITY,
                     DREAMAV_WFP_EVENT_FLAG_VELOCITY, blocked, now);
}

static VOID RecordSweepEvent(_In_ const ALE_LAYER *layer,
                             _In_ const FWPS_INCOMING_VALUE0 *values,
                             _In_ const FWPS_INCOMING_METADATA_VALUES0 *meta,
                             UINT8 protocol, BOOLEAN loopback, BOOLEAN mapped,
                             BOOLEAN blocked, UINT64 now)
{
    RecordGuardEvent(layer, values, meta, protocol, loopback, mapped,
                     DREAMAV_WFP_SWEEP_ID, DREAMAV_WFP_RULE_FLAG_SWEEP,
                     DREAMAV_WFP_EVENT_FLAG_SWEEP, blocked, now);
}

static VOID RecordPortScanEvent(_In_ const ALE_LAYER *layer,
                                _In_ const FWPS_INCOMING_VALUE0 *values,
                                _In_ const FWPS_INCOMING_METADATA_VALUES0 *meta,
                                UINT8 protocol, BOOLEAN loopback, BOOLEAN mapped,
                                BOOLEAN blocked, UINT64 now)
{
    RecordGuardEvent(layer, values, meta, protocol, loopback, mapped,
                     DREAMAV_WFP_PORT_SCAN_ID, DREAMAV_WFP_RULE_FLAG_PORT_SCAN,
                     DREAMAV_WFP_EVENT_FLAG_PORT_SCAN, blocked, now);
}

static BOOLEAN EvictGuardCurrent(BOOLEAN portScan, UINT32 epoch)
{
    if (portScan) return PortScanGuardIsActive() && PortScanGuardEpoch() == epoch;
    return EgressGuardIsActive() && EgressGuardEpoch() == epoch;
}

static VOID EvictGuardNote(BOOLEAN portScan, UINT32 epoch, BOOLEAN success)
{
    if (portScan) PortScanGuardNoteEvictResult(epoch, success);
    else EgressGuardNoteEvictResult(epoch, success);
}

static VOID EvictFlowsForPid(UINT64 pid, UINT32 epoch, BOOLEAN portScan)
{
    FLOW_CONTEXT **batch;
    UINT32 count = 0, i;
    KIRQL irql;
    LIST_ENTRY *cursor;
    LARGE_INTEGER now;

    if (pid == 0 || InterlockedCompareExchange(&g_FlowCount, 0, 0) == 0) return;
    if (!EvictGuardCurrent(portScan, epoch)) return;
    batch = ExAllocatePoolWithTag(NonPagedPoolNx,
                                  DREAMAV_WFP_MAX_TRACKED_FLOWS * sizeof(*batch), WFP_TAG);
    if (batch == NULL) {
        EvictGuardNote(portScan, epoch, FALSE);
        return;
    }
    KeAcquireSpinLock(&g_FlowLock, &irql);
    for (cursor = g_FlowList.Flink; cursor != &g_FlowList; cursor = cursor->Flink) {
        FLOW_CONTEXT *flow = CONTAINING_RECORD(cursor, FLOW_CONTEXT, List);
        if (flow->Deleted || flow->ProcessId != pid ||
            flow->Direction != DREAMAV_WFP_OUTBOUND) {
            continue;
        }
        if (portScan && flow->Loopback) continue;
        if (count >= DREAMAV_WFP_MAX_TRACKED_FLOWS) break;
        InterlockedIncrement(&flow->Refs);
        batch[count++] = flow;
    }
    KeReleaseSpinLock(&g_FlowLock, irql);
    KeQuerySystemTime(&now);
    for (i = 0; i < count; ++i) {
        FLOW_CONTEXT *flow = batch[i];
        if (InterlockedCompareExchange(&flow->Deleted, 0, 0) == 0 &&
            EvictGuardCurrent(portScan, epoch)) {
            NTSTATUS status = FwpsFlowAbort0(flow->FlowId);
            if (NT_SUCCESS(status)) {
                InterlockedIncrement64(&g_FlowsEvicted);
                EvictGuardNote(portScan, epoch, TRUE);
                RecordFlowTupleEvent(portScan ? DREAMAV_WFP_PORT_SCAN_ID :
                                                DREAMAV_WFP_VELOCITY_ID,
                                     DREAMAV_WFP_ENABLED |
                                     (portScan ? DREAMAV_WFP_RULE_FLAG_PORT_SCAN :
                                                 DREAMAV_WFP_RULE_FLAG_VELOCITY),
                                     flow->ProcessId, flow->Direction,
                                     flow->Family, flow->Protocol,
                                     flow->LocalAddress, flow->RemoteAddress,
                                     flow->LocalPort, flow->RemotePort,
                                     flow->AppId, flow->AppIdBytes,
                                     flow->Loopback != 0, flow->Mapped != 0,
                                     DREAMAV_WFP_EVENT_FLAG_FLOW_EVICTED |
                                     (portScan ? DREAMAV_WFP_EVENT_FLAG_PORT_SCAN :
                                                 DREAMAV_WFP_EVENT_FLAG_VELOCITY),
                                     (UINT64)now.QuadPart);
            } else {
                InterlockedIncrement64(&g_FlowsFailed);
                EvictGuardNote(portScan, epoch, FALSE);
            }
        }
        ReleaseFlow(flow);
    }
    ExFreePoolWithTag(batch, WFP_TAG);
}

static BOOLEAN SweepSourceMatches(UINT32 familyA, _In_reads_(16) const UINT8 *addressA,
                                  UINT32 familyB, _In_reads_(16) const UINT8 *addressB)
{
    if (familyA != familyB) return FALSE;
    if (familyA == 4) return RtlCompareMemory(addressA, addressB, 4) == 4;
    if (familyA == 6) return RtlCompareMemory(addressA, addressB, 16) == 16;
    return FALSE;
}

static BOOLEAN SweepAddressIgnorable(UINT32 family, _In_reads_(16) const UINT8 *address)
{
    if (family == 4) {
        if (AllZero(address, 4)) return TRUE;
        if (address[0] == 0xff && address[1] == 0xff &&
            address[2] == 0xff && address[3] == 0xff) return TRUE;
        if ((address[0] & 0xf0u) == 0xe0u) return TRUE;
        return FALSE;
    }
    if (family == 6) {
        if (AllZero(address, 16)) return TRUE;
        if (address[0] == 0xff) return TRUE;
        return FALSE;
    }
    return TRUE;
}

static BOOLEAN CaptureSweepAddress(UINT8 layerFamily, BOOLEAN mapped,
                                   _In_ const FWP_VALUE0 *value,
                                   _Out_ UINT32 *family,
                                   _Out_writes_(16) UINT8 *address)
{
    RtlZeroMemory(address, 16);
    *family = 0;
    if (layerFamily == 4) {
        if (value == NULL || value->type != FWP_UINT32) return FALSE;
        CaptureAddress(4, FALSE, value, address);
        *family = 4;
        return TRUE;
    }
    if (layerFamily == 6) {
        if (value == NULL || value->type != FWP_BYTE_ARRAY16_TYPE ||
            value->byteArray16 == NULL) return FALSE;
        if (mapped && IsV4Mapped(value)) {
            RtlCopyMemory(address, value->byteArray16->byteArray16 + 12, 4);
            *family = 4;
        } else {
            RtlCopyMemory(address, value->byteArray16->byteArray16, 16);
            *family = 6;
        }
        return TRUE;
    }
    return FALSE;
}

static VOID EvictFlowsForRemote(UINT32 sourceFamily,
                                _In_reads_(16) const UINT8 *sourceAddress,
                                UINT32 epoch)
{
    FLOW_CONTEXT **batch;
    UINT32 count = 0, i;
    KIRQL irql;
    LIST_ENTRY *cursor;
    LARGE_INTEGER now;

    if (sourceAddress == NULL ||
        InterlockedCompareExchange(&g_FlowCount, 0, 0) == 0) return;
    if (!SweepGuardIsActive() || SweepGuardEpoch() != epoch) return;
    batch = ExAllocatePoolWithTag(NonPagedPoolNx,
                                  DREAMAV_WFP_MAX_TRACKED_FLOWS * sizeof(*batch), WFP_TAG);
    if (batch == NULL) {
        SweepGuardNoteEvictResult(epoch, FALSE);
        return;
    }
    KeAcquireSpinLock(&g_FlowLock, &irql);
    for (cursor = g_FlowList.Flink; cursor != &g_FlowList; cursor = cursor->Flink) {
        FLOW_CONTEXT *flow = CONTAINING_RECORD(cursor, FLOW_CONTEXT, List);
        UINT32 flowFamily;
        const UINT8 *flowAddress;
        if (flow->Deleted || flow->Direction != DREAMAV_WFP_INBOUND) continue;
        if (flow->Loopback) continue;
        if (flow->Mapped) {
            flowFamily = 4;
            flowAddress = flow->RemoteAddress + 12;
        } else {
            flowFamily = flow->Family;
            flowAddress = flow->RemoteAddress;
        }
        if (!SweepSourceMatches(flowFamily, flowAddress, sourceFamily, sourceAddress)) continue;
        if (count >= DREAMAV_WFP_MAX_TRACKED_FLOWS) break;
        InterlockedIncrement(&flow->Refs);
        batch[count++] = flow;
    }
    KeReleaseSpinLock(&g_FlowLock, irql);
    KeQuerySystemTime(&now);
    for (i = 0; i < count; ++i) {
        FLOW_CONTEXT *flow = batch[i];
        if (InterlockedCompareExchange(&flow->Deleted, 0, 0) == 0 &&
            SweepGuardIsActive() && SweepGuardEpoch() == epoch) {
            NTSTATUS status = FwpsFlowAbort0(flow->FlowId);
            if (NT_SUCCESS(status)) {
                InterlockedIncrement64(&g_FlowsEvicted);
                SweepGuardNoteEvictResult(epoch, TRUE);
                RecordFlowTupleEvent(DREAMAV_WFP_SWEEP_ID,
                                     DREAMAV_WFP_ENABLED | DREAMAV_WFP_RULE_FLAG_SWEEP,
                                     flow->ProcessId, flow->Direction,
                                     flow->Family, flow->Protocol,
                                     flow->LocalAddress, flow->RemoteAddress,
                                     flow->LocalPort, flow->RemotePort,
                                     flow->AppId, flow->AppIdBytes,
                                     flow->Loopback != 0, flow->Mapped != 0,
                                     DREAMAV_WFP_EVENT_FLAG_FLOW_EVICTED |
                                     DREAMAV_WFP_EVENT_FLAG_SWEEP,
                                     (UINT64)now.QuadPart);
            } else {
                InterlockedIncrement64(&g_FlowsFailed);
                SweepGuardNoteEvictResult(epoch, FALSE);
            }
        }
        ReleaseFlow(flow);
    }
    ExFreePoolWithTag(batch, WFP_TAG);
}

static VOID SweepGuardEvaluate(UINT32 sourceFamily,
                               _In_reads_(16) const UINT8 *sourceAddress,
                               UINT16 localPort, UINT64 now,
                               _Out_ SWEEP_DECISION *decision)
{
    KIRQL irql;
    UINT32 i, mode, ports;
    SWEEP_BUCKET *slot = NULL, *oldest = NULL;
    UINT64 windowTicks, cooldownTicks;

    RtlZeroMemory(decision, sizeof(*decision));
    if (sourceAddress == NULL || (sourceFamily != 4 && sourceFamily != 6) ||
        !SweepGuardIsActive()) return;
    if (SweepAddressIgnorable(sourceFamily, sourceAddress)) return;
    KeAcquireSpinLock(&g_SweepLock, &irql);
    if (!SweepGuardIsActive()) {
        KeReleaseSpinLock(&g_SweepLock, irql);
        return;
    }
    mode = g_Sweep.Mode;
    if (mode != DREAMAV_WFP_SWEEP_MODE_MONITOR && mode != DREAMAV_WFP_SWEEP_MODE_BRAKE) {
        KeReleaseSpinLock(&g_SweepLock, irql);
        return;
    }
    for (i = 0; i < g_Sweep.AllowCount; ++i) {
        if (SweepSourceMatches(g_Sweep.AllowSources[i].Family,
                               g_Sweep.AllowSources[i].Address,
                               sourceFamily, sourceAddress)) {
            KeReleaseSpinLock(&g_SweepLock, irql);
            return;
        }
    }
    windowTicks = (UINT64)g_Sweep.WindowSeconds * 10000000ULL;
    cooldownTicks = (UINT64)g_Sweep.CooldownSeconds * 10000000ULL;
    for (i = 0; i < DREAMAV_WFP_MAX_SWEEP_SOURCES; ++i) {
        SWEEP_BUCKET *candidate = &g_SweepBuckets[i];
        if (candidate->Family == sourceFamily &&
            SweepSourceMatches(candidate->Family, candidate->Address,
                               sourceFamily, sourceAddress)) {
            slot = candidate;
            break;
        }
        if (candidate->Family == 0) {
            if (oldest == NULL || oldest->Family != 0) oldest = candidate;
            continue;
        }
        if ((candidate->BrakeUntil == 0 || now >= candidate->BrakeUntil) &&
            (oldest == NULL || oldest->Family != 0 ||
             candidate->LastSeen < oldest->LastSeen)) {
            oldest = candidate;
        }
    }
    if (slot == NULL) {
        if (oldest == NULL) {
            InterlockedIncrement64(&g_SweepDropped);
            KeReleaseSpinLock(&g_SweepLock, irql);
            return;
        }
        slot = oldest;
        RtlZeroMemory(slot, sizeof(*slot));
        slot->Family = sourceFamily;
        RtlCopyMemory(slot->Address, sourceAddress, 16);
        slot->WindowStart = now;
    }
    slot->LastSeen = now;
    if (slot->BrakeUntil != 0 && now >= slot->BrakeUntil) {
        slot->BrakeUntil = 0;
        slot->LastBrakeEvent = 0;
        slot->WindowStart = now;
        slot->Attempts = 0;
        slot->Ports = 0;
        slot->TripEmitted = 0;
        RtlZeroMemory(slot->LocalPorts, sizeof(slot->LocalPorts));
    }
    if (slot->WindowStart == 0 || now < slot->WindowStart ||
        now - slot->WindowStart >= windowTicks) {
        slot->WindowStart = now;
        slot->Attempts = 0;
        slot->Ports = 0;
        slot->TripEmitted = 0;
        RtlZeroMemory(slot->LocalPorts, sizeof(slot->LocalPorts));
    }
    if (slot->Attempts != 0xffffffffu) slot->Attempts += 1;
    if (localPort != 0) {
        BOOLEAN seen = FALSE;
        for (i = 0; i < slot->Ports; ++i) {
            if (slot->LocalPorts[i] == localPort) {
                seen = TRUE;
                break;
            }
        }
        if (!seen && slot->Ports < DREAMAV_WFP_MAX_SWEEP_PORTS) {
            slot->LocalPorts[slot->Ports++] = localPort;
        }
    }
    ports = slot->Ports;
    decision->Evaluated = TRUE;
    decision->Epoch = SweepGuardEpoch();
    decision->Attempts = slot->Attempts;
    decision->Ports = ports;
    InterlockedIncrement64(&g_SweepObserved);
    if (slot->BrakeUntil != 0 && now < slot->BrakeUntil) {
        if (mode == DREAMAV_WFP_SWEEP_MODE_BRAKE) {
            decision->Block = TRUE;
            InterlockedIncrement64(&g_SweepBlocked);
            if (slot->LastBrakeEvent == 0 || now - slot->LastBrakeEvent >= 10000000ULL) {
                slot->LastBrakeEvent = now;
                decision->Emit = TRUE;
                InterlockedIncrement64(&g_SweepTripEvents);
            }
        }
        KeReleaseSpinLock(&g_SweepLock, irql);
        return;
    }
    if (!slot->TripEmitted &&
        (slot->Attempts >= g_Sweep.ConnectionThreshold ||
         ports >= g_Sweep.PortThreshold)) {
        slot->TripEmitted = 1;
        decision->Emit = TRUE;
        InterlockedIncrement64(&g_SweepTrips);
        InterlockedIncrement64(&g_SweepTripEvents);
        if (mode == DREAMAV_WFP_SWEEP_MODE_BRAKE) {
            slot->BrakeUntil = now + cooldownTicks;
            slot->LastBrakeEvent = now;
            decision->Block = TRUE;
            decision->Evict = (g_Sweep.Flags & DREAMAV_WFP_SWEEP_FLAG_EVICT) != 0;
            InterlockedIncrement64(&g_SweepBrakes);
            InterlockedIncrement64(&g_SweepBlocked);
        }
    }
    KeReleaseSpinLock(&g_SweepLock, irql);
}

static VOID PortScanGuardEvaluate(UINT64 pid, UINT32 hostFamily,
                                  _In_reads_(16) const UINT8 *hostAddress,
                                  UINT16 remotePort, UINT64 now,
                                  _Out_ PORT_SCAN_DECISION *decision)
{
    KIRQL irql;
    UINT32 i, mode;
    PORT_SCAN_BUCKET *slot = NULL, *oldest = NULL;
    UINT64 windowTicks, cooldownTicks;
    BOOLEAN hostSeen;

    RtlZeroMemory(decision, sizeof(*decision));
    if (pid <= 4 || hostAddress == NULL ||
        (hostFamily != 4 && hostFamily != 6) || !PortScanGuardIsActive()) return;
    if (SweepAddressIgnorable(hostFamily, hostAddress)) return;
    KeAcquireSpinLock(&g_PortScanLock, &irql);
    if (!PortScanGuardIsActive()) {
        KeReleaseSpinLock(&g_PortScanLock, irql);
        return;
    }
    mode = g_PortScan.Mode;
    if (mode != DREAMAV_WFP_PORT_SCAN_MODE_MONITOR &&
        mode != DREAMAV_WFP_PORT_SCAN_MODE_BRAKE) {
        KeReleaseSpinLock(&g_PortScanLock, irql);
        return;
    }
    for (i = 0; i < g_PortScan.AllowCount; ++i) {
        if (g_PortScan.AllowProcessIds[i] == pid) {
            KeReleaseSpinLock(&g_PortScanLock, irql);
            return;
        }
    }
    windowTicks = (UINT64)g_PortScan.WindowSeconds * 10000000ULL;
    cooldownTicks = (UINT64)g_PortScan.CooldownSeconds * 10000000ULL;
    for (i = 0; i < DREAMAV_WFP_MAX_PORT_SCAN_PROCESSES; ++i) {
        PORT_SCAN_BUCKET *candidate = &g_PortScanBuckets[i];
        if (candidate->Pid == pid) {
            slot = candidate;
            break;
        }
        if (candidate->Pid == 0) {
            if (oldest == NULL || oldest->Pid != 0) oldest = candidate;
            continue;
        }
        if ((candidate->BrakeUntil == 0 || now >= candidate->BrakeUntil) &&
            (oldest == NULL || oldest->Pid == 0 ||
             candidate->LastSeen < oldest->LastSeen)) {
            oldest = candidate;
        }
    }
    if (slot == NULL) {
        if (oldest == NULL) {
            InterlockedIncrement64(&g_PortScanDropped);
            KeReleaseSpinLock(&g_PortScanLock, irql);
            return;
        }
        slot = oldest;
        RtlZeroMemory(slot, sizeof(*slot));
        slot->Pid = pid;
        slot->WindowStart = now;
    }
    slot->LastSeen = now;
    if (slot->BrakeUntil != 0 && now >= slot->BrakeUntil) {
        slot->BrakeUntil = 0;
        slot->LastBrakeEvent = 0;
        slot->WindowStart = now;
        slot->Attempts = 0;
        slot->Hosts = 0;
        slot->Ports = 0;
        slot->TripEmitted = 0;
        RtlZeroMemory(slot->HostFamily, sizeof(slot->HostFamily));
        RtlZeroMemory(slot->HostAddress, sizeof(slot->HostAddress));
        RtlZeroMemory(slot->RemotePorts, sizeof(slot->RemotePorts));
    }
    if (slot->WindowStart == 0 || now < slot->WindowStart ||
        now - slot->WindowStart >= windowTicks) {
        slot->WindowStart = now;
        slot->Attempts = 0;
        slot->Hosts = 0;
        slot->Ports = 0;
        slot->TripEmitted = 0;
        RtlZeroMemory(slot->HostFamily, sizeof(slot->HostFamily));
        RtlZeroMemory(slot->HostAddress, sizeof(slot->HostAddress));
        RtlZeroMemory(slot->RemotePorts, sizeof(slot->RemotePorts));
    }
    if (slot->Attempts != 0xffffffffu) slot->Attempts += 1;
    hostSeen = FALSE;
    for (i = 0; i < slot->Hosts; ++i) {
        UINT32 bytes = hostFamily == 4 ? 4u : 16u;
        if (slot->HostFamily[i] == hostFamily &&
            RtlCompareMemory(slot->HostAddress[i], hostAddress, bytes) == bytes) {
            hostSeen = TRUE;
            break;
        }
    }
    if (!hostSeen && slot->Hosts < DREAMAV_WFP_MAX_PORT_SCAN_HOSTS) {
        slot->HostFamily[slot->Hosts] = (UINT8)hostFamily;
        RtlCopyMemory(slot->HostAddress[slot->Hosts], hostAddress, 16);
        slot->Hosts += 1;
    }
    if (remotePort != 0) {
        BOOLEAN portSeen = FALSE;
        for (i = 0; i < slot->Ports; ++i) {
            if (slot->RemotePorts[i] == remotePort) {
                portSeen = TRUE;
                break;
            }
        }
        if (!portSeen && slot->Ports < DREAMAV_WFP_MAX_PORT_SCAN_PORTS) {
            slot->RemotePorts[slot->Ports++] = remotePort;
        }
    }
    decision->Evaluated = TRUE;
    decision->Epoch = PortScanGuardEpoch();
    decision->Attempts = slot->Attempts;
    decision->Hosts = slot->Hosts;
    decision->Ports = slot->Ports;
    InterlockedIncrement64(&g_PortScanObserved);
    if (slot->BrakeUntil != 0 && now < slot->BrakeUntil) {
        if (mode == DREAMAV_WFP_PORT_SCAN_MODE_BRAKE) {
            decision->Block = TRUE;
            InterlockedIncrement64(&g_PortScanBlocked);
            if (slot->LastBrakeEvent == 0 || now - slot->LastBrakeEvent >= 10000000ULL) {
                slot->LastBrakeEvent = now;
                decision->Emit = TRUE;
                InterlockedIncrement64(&g_PortScanTripEvents);
            }
        }
        KeReleaseSpinLock(&g_PortScanLock, irql);
        return;
    }
    if (!slot->TripEmitted &&
        (slot->Hosts >= g_PortScan.HostThreshold ||
         slot->Ports >= g_PortScan.PortThreshold)) {
        slot->TripEmitted = 1;
        decision->Emit = TRUE;
        InterlockedIncrement64(&g_PortScanTrips);
        InterlockedIncrement64(&g_PortScanTripEvents);
        if (mode == DREAMAV_WFP_PORT_SCAN_MODE_BRAKE) {
            slot->BrakeUntil = now + cooldownTicks;
            slot->LastBrakeEvent = now;
            decision->Block = TRUE;
            decision->Evict = (g_PortScan.Flags & DREAMAV_WFP_PORT_SCAN_FLAG_EVICT) != 0;
            InterlockedIncrement64(&g_PortScanBrakes);
            InterlockedIncrement64(&g_PortScanBlocked);
        }
    }
    KeReleaseSpinLock(&g_PortScanLock, irql);
}

static VOID EgressGuardEvaluate(UINT64 pid, UINT8 family,
                                _In_reads_(16) const UINT8 *remoteAddress,
                                UINT64 now, _Out_ EGRESS_DECISION *decision)
{
    KIRQL irql;
    UINT32 i, j, mode;
    EGRESS_BUCKET *slot = NULL;
    UINT64 windowTicks, cooldownTicks, hash;

    RtlZeroMemory(decision, sizeof(*decision));
    if (pid <= 4 || remoteAddress == NULL || !EgressGuardIsActive()) return;
    KeAcquireSpinLock(&g_EgressLock, &irql);
    if (!EgressGuardIsActive()) {
        KeReleaseSpinLock(&g_EgressLock, irql);
        return;
    }
    mode = g_Egress.Mode;
    if (mode != DREAMAV_WFP_EGRESS_MODE_MONITOR && mode != DREAMAV_WFP_EGRESS_MODE_BRAKE) {
        KeReleaseSpinLock(&g_EgressLock, irql);
        return;
    }
    for (i = 0; i < g_Egress.AllowCount; ++i) {
        if (g_Egress.AllowProcessIds[i] == pid) {
            KeReleaseSpinLock(&g_EgressLock, irql);
            return;
        }
    }
    for (i = 0; i < DREAMAV_WFP_MAX_EGRESS_PROCESSES; ++i) {
        if (g_EgressBuckets[i].Pid == pid) {
            slot = &g_EgressBuckets[i];
            break;
        }
    }
    if (slot == NULL) {
        /* Prefer an empty slot, then the least-recently-seen non-braked slot.
         * Active brakes are never evicted to make room for another PID. */
        EGRESS_BUCKET *candidate = NULL;
        for (i = 0; i < DREAMAV_WFP_MAX_EGRESS_PROCESSES; ++i) {
            EGRESS_BUCKET *entry = &g_EgressBuckets[i];
            if (entry->Pid == 0) {
                candidate = entry;
                break;
            }
            /* Never evict a bucket whose brake is still active. */
            if (entry->BrakeUntil != 0 && now < entry->BrakeUntil) continue;
            if (candidate == NULL || entry->LastSeen < candidate->LastSeen) {
                candidate = entry;
            }
        }
        if (candidate == NULL) {
            InterlockedIncrement64(&g_EgressDropped);
            KeReleaseSpinLock(&g_EgressLock, irql);
            return;
        }
        RtlZeroMemory(candidate, sizeof(*candidate));
        candidate->Pid = pid;
        candidate->WindowStart = now;
        candidate->LastSeen = now;
        slot = candidate;
    }
    slot->LastSeen = now;
    if (slot->BrakeUntil != 0 && now >= slot->BrakeUntil) {
        slot->BrakeUntil = 0;
        slot->LastBrakeEvent = 0;
        slot->WindowStart = now;
        slot->Attempts = 0;
        slot->Targets = 0;
        slot->TripEmitted = 0;
        RtlZeroMemory(slot->TargetHash, sizeof(slot->TargetHash));
    }
    windowTicks = (UINT64)g_Egress.WindowSeconds * 10000000ULL;
    if (slot->WindowStart == 0 || now < slot->WindowStart ||
        now - slot->WindowStart >= windowTicks) {
        slot->WindowStart = now;
        slot->Attempts = 0;
        slot->Targets = 0;
        slot->TripEmitted = 0;
        RtlZeroMemory(slot->TargetHash, sizeof(slot->TargetHash));
    }
    if (slot->Attempts != 0xffffffffu) slot->Attempts += 1;
    hash = EgressAddressHash(family, remoteAddress);
    for (j = 0; j < slot->Targets; ++j) {
        if (slot->TargetHash[j] == hash) break;
    }
    if (j == slot->Targets && slot->Targets < DREAMAV_WFP_MAX_EGRESS_TARGETS) {
        slot->TargetHash[slot->Targets++] = hash;
    }
    InterlockedIncrement64(&g_EgressObserved);
    decision->Evaluated = TRUE;
    decision->Epoch = EgressGuardEpoch();
    decision->Attempts = slot->Attempts;
    decision->Targets = slot->Targets;
    cooldownTicks = (UINT64)g_Egress.CooldownSeconds * 10000000ULL;
    if (slot->BrakeUntil != 0 && now < slot->BrakeUntil) {
        if (mode == DREAMAV_WFP_EGRESS_MODE_BRAKE) {
            decision->Block = TRUE;
            InterlockedIncrement64(&g_EgressBlocked);
            if (slot->LastBrakeEvent == 0 || now - slot->LastBrakeEvent >= 10000000ULL) {
                slot->LastBrakeEvent = now;
                decision->Emit = TRUE;
                InterlockedIncrement64(&g_EgressTripEvents);
            }
        }
    } else if (!slot->TripEmitted &&
               (slot->Attempts >= g_Egress.ConnectionThreshold ||
                slot->Targets >= g_Egress.TargetThreshold)) {
        slot->TripEmitted = 1;
        decision->Emit = TRUE;
        InterlockedIncrement64(&g_EgressTrips);
        InterlockedIncrement64(&g_EgressTripEvents);
        if (mode == DREAMAV_WFP_EGRESS_MODE_BRAKE) {
            slot->BrakeUntil = now + cooldownTicks;
            slot->LastBrakeEvent = now;
            decision->Block = TRUE;
            decision->Evict = (g_Egress.Flags & DREAMAV_WFP_EGRESS_FLAG_EVICT) != 0;
            InterlockedIncrement64(&g_EgressBrakes);
            InterlockedIncrement64(&g_EgressBlocked);
        }
    }
    KeReleaseSpinLock(&g_EgressLock, irql);
}

static NTSTATUS CreateEgressGuard(_In_ const DREAMAV_WFP_EGRESS_GUARD_CONFIG *request)
{
    KIRQL irql;
    LARGE_INTEGER now;
    UINT32 i, j;

    if (request->Size != sizeof(*request) ||
        (request->Flags & ~DREAMAV_WFP_EGRESS_FLAG_EVICT) != 0 ||
        request->Reserved != 0 || !ValidNameText(request->Name) ||
        request->AllowCount > DREAMAV_WFP_MAX_EGRESS_ALLOW_PIDS ||
        request->Mode > DREAMAV_WFP_EGRESS_MODE_BRAKE ||
        !AllZero((const UCHAR *)(request->AllowProcessIds + request->AllowCount),
                 (DREAMAV_WFP_MAX_EGRESS_ALLOW_PIDS - request->AllowCount) * sizeof(UINT64))) {
        return STATUS_INVALID_PARAMETER;
    }
    for (i = 0; i < request->AllowCount; ++i) {
        if (request->AllowProcessIds[i] == 0 ||
            request->AllowProcessIds[i] > 0xffffffffULL) {
            return STATUS_INVALID_PARAMETER;
        }
        for (j = 0; j < i; ++j) {
            if (request->AllowProcessIds[j] == request->AllowProcessIds[i]) {
                return STATUS_INVALID_PARAMETER;
            }
        }
    }
    if (request->Mode == DREAMAV_WFP_EGRESS_MODE_OFF) {
        if (request->Flags != 0 || request->WindowSeconds != 0 ||
            request->ConnectionThreshold != 0 || request->TargetThreshold != 0 ||
            request->CooldownSeconds != 0 || request->AllowCount != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        ClearEgressGuard();
        return STATUS_SUCCESS;
    }
    if (request->WindowSeconds < 1 ||
        request->WindowSeconds > DREAMAV_WFP_EGRESS_WINDOW_MAX ||
        request->ConnectionThreshold < 1 ||
        request->ConnectionThreshold > DREAMAV_WFP_EGRESS_CONNECTIONS_MAX ||
        request->TargetThreshold < 1 ||
        request->TargetThreshold > DREAMAV_WFP_MAX_EGRESS_TARGETS ||
        request->CooldownSeconds > DREAMAV_WFP_EGRESS_COOLDOWN_MAX ||
        (request->Mode == DREAMAV_WFP_EGRESS_MODE_BRAKE && request->CooldownSeconds < 1)) {
        return STATUS_INVALID_PARAMETER;
    }
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_EgressLock, &irql);
    RtlZeroMemory(&g_Egress, sizeof(g_Egress));
    g_Egress.Mode = request->Mode;
    g_Egress.Flags = request->Flags;
    g_Egress.WindowSeconds = request->WindowSeconds;
    g_Egress.ConnectionThreshold = request->ConnectionThreshold;
    g_Egress.TargetThreshold = request->TargetThreshold;
    g_Egress.CooldownSeconds = request->CooldownSeconds;
    g_Egress.AllowCount = request->AllowCount;
    g_Egress.CreatedAt = (UINT64)now.QuadPart;
    g_Egress.UpdatedAt = (UINT64)now.QuadPart;
    for (i = 0; i < request->AllowCount; ++i) {
        g_Egress.AllowProcessIds[i] = request->AllowProcessIds[i];
    }
    RtlCopyMemory(g_Egress.Name, request->Name, sizeof(g_Egress.Name));
    RtlZeroMemory(g_EgressBuckets, sizeof(g_EgressBuckets));
    EgressGuardResetCounters();
    InterlockedIncrement(&g_EgressEpoch);
    InterlockedExchange(&g_EgressActive, 1);
    KeReleaseSpinLock(&g_EgressLock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS QueryEgressGuardToBuffer(_Out_writes_bytes_(capacity) VOID *buffer,
                                         UINT32 capacity, ULONG_PTR *written)
{
    DREAMAV_WFP_EGRESS_GUARD_STATUS *status = buffer;
    KIRQL irql;
    UINT32 i, tracked = 0, brakes = 0;
    UINT64 tripEvents;

    *written = 0;
    if (capacity < sizeof(*status)) return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(status, sizeof(*status));
    status->Size = sizeof(*status);
    status->Version = DREAMAV_WFP_ABI_VERSION;
    KeAcquireSpinLock(&g_EgressLock, &irql);
    status->Mode = g_Egress.Mode;
    status->Flags = g_Egress.Flags;
    status->WindowSeconds = g_Egress.WindowSeconds;
    status->ConnectionThreshold = g_Egress.ConnectionThreshold;
    status->TargetThreshold = g_Egress.TargetThreshold;
    status->CooldownSeconds = g_Egress.CooldownSeconds;
    status->AllowCount = g_Egress.AllowCount;
    status->CreatedAt = g_Egress.CreatedAt;
    status->UpdatedAt = g_Egress.UpdatedAt;
    for (i = 0; i < g_Egress.AllowCount; ++i) {
        status->AllowProcessIds[i] = g_Egress.AllowProcessIds[i];
    }
    RtlCopyMemory(status->Name, g_Egress.Name, sizeof(status->Name));
    if (EgressGuardIsActive()) {
        LARGE_INTEGER now;
        KeQuerySystemTime(&now);
        for (i = 0; i < DREAMAV_WFP_MAX_EGRESS_PROCESSES; ++i) {
            if (g_EgressBuckets[i].Pid != 0) tracked += 1;
            if (g_EgressBuckets[i].BrakeUntil != 0 &&
                (UINT64)now.QuadPart < g_EgressBuckets[i].BrakeUntil) {
                brakes += 1;
            }
        }
    }
    status->TrackedProcesses = tracked;
    status->ActiveBrakes = brakes;
    tripEvents = ReadNoFence64(&g_EgressTripEvents);
    status->TripEvents = tripEvents > 0xffffffffULL ? 0xffffffffu : (UINT32)tripEvents;
    status->ObservedOutbound = ReadNoFence64(&g_EgressObserved);
    status->Trips = ReadNoFence64(&g_EgressTrips);
    status->Brakes = ReadNoFence64(&g_EgressBrakes);
    status->Blocked = ReadNoFence64(&g_EgressBlocked);
    status->Evicted = ReadNoFence64(&g_EgressEvicted);
    status->Failed = ReadNoFence64(&g_EgressFailed);
    status->Dropped = ReadNoFence64(&g_EgressDropped);
    KeReleaseSpinLock(&g_EgressLock, irql);
    *written = sizeof(*status);
    return STATUS_SUCCESS;
}

static VOID SweepGuardResetCounters(VOID)
{
    InterlockedExchange64(&g_SweepObserved, 0);
    InterlockedExchange64(&g_SweepTrips, 0);
    InterlockedExchange64(&g_SweepBrakes, 0);
    InterlockedExchange64(&g_SweepBlocked, 0);
    InterlockedExchange64(&g_SweepEvicted, 0);
    InterlockedExchange64(&g_SweepFailed, 0);
    InterlockedExchange64(&g_SweepDropped, 0);
    InterlockedExchange64(&g_SweepTripEvents, 0);
}

static VOID SweepGuardClearLocked(VOID)
{
    InterlockedIncrement(&g_SweepEpoch);
    InterlockedExchange(&g_SweepActive, 0);
    RtlZeroMemory(&g_Sweep, sizeof(g_Sweep));
    RtlZeroMemory(g_SweepBuckets, sizeof(g_SweepBuckets));
}

static VOID ClearSweepGuard(VOID)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_SweepLock, &irql);
    SweepGuardClearLocked();
    SweepGuardResetCounters();
    KeReleaseSpinLock(&g_SweepLock, irql);
}

static BOOLEAN ValidSweepSource(_In_ const DREAMAV_WFP_SWEEP_SOURCE *source)
{
    if (source->Reserved != 0 || (source->Family != 4 && source->Family != 6)) return FALSE;
    if (source->Family == 4) {
        if (!AllZero(source->Address + 4, 12) || AllZero(source->Address, 4)) return FALSE;
    } else {
        if (AllZero(source->Address, 16)) return FALSE;
        /* IPv4-mapped IPv6 must be supplied in canonical IPv4 form. */
        if (AllZero(source->Address, 10) && source->Address[10] == 0xff &&
            source->Address[11] == 0xff) return FALSE;
    }
    return !SweepAddressIgnorable(source->Family, source->Address);
}

static NTSTATUS CreateSweepGuard(_In_ const DREAMAV_WFP_SWEEP_GUARD_CONFIG *request)
{
    KIRQL irql;
    LARGE_INTEGER now;
    UINT32 i, j;

    if (request->Size != sizeof(*request) ||
        (request->Flags & ~DREAMAV_WFP_SWEEP_FLAG_EVICT) != 0 ||
        request->Reserved != 0 || !ValidNameText(request->Name) ||
        request->AllowCount > DREAMAV_WFP_MAX_SWEEP_ALLOW_SOURCES ||
        request->Mode > DREAMAV_WFP_SWEEP_MODE_BRAKE ||
        !AllZero((const UCHAR *)(request->AllowSources + request->AllowCount),
                 (DREAMAV_WFP_MAX_SWEEP_ALLOW_SOURCES - request->AllowCount) *
                 sizeof(DREAMAV_WFP_SWEEP_SOURCE))) {
        return STATUS_INVALID_PARAMETER;
    }
    for (i = 0; i < request->AllowCount; ++i) {
        if (!ValidSweepSource(&request->AllowSources[i])) return STATUS_INVALID_PARAMETER;
        for (j = 0; j < i; ++j) {
            if (SweepSourceMatches(request->AllowSources[j].Family,
                                   request->AllowSources[j].Address,
                                   request->AllowSources[i].Family,
                                   request->AllowSources[i].Address)) {
                return STATUS_INVALID_PARAMETER;
            }
        }
    }
    if (request->Mode == DREAMAV_WFP_SWEEP_MODE_OFF) {
        if (request->Flags != 0 || request->WindowSeconds != 0 ||
            request->ConnectionThreshold != 0 || request->PortThreshold != 0 ||
            request->CooldownSeconds != 0 || request->AllowCount != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        ClearSweepGuard();
        return STATUS_SUCCESS;
    }
    if (request->WindowSeconds < 1 ||
        request->WindowSeconds > DREAMAV_WFP_SWEEP_WINDOW_MAX ||
        request->ConnectionThreshold < 1 ||
        request->ConnectionThreshold > DREAMAV_WFP_SWEEP_CONNECTIONS_MAX ||
        request->PortThreshold < 1 ||
        request->PortThreshold > DREAMAV_WFP_MAX_SWEEP_PORTS ||
        request->CooldownSeconds > DREAMAV_WFP_SWEEP_COOLDOWN_MAX ||
        (request->Mode == DREAMAV_WFP_SWEEP_MODE_BRAKE && request->CooldownSeconds < 1)) {
        return STATUS_INVALID_PARAMETER;
    }
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_SweepLock, &irql);
    RtlZeroMemory(&g_Sweep, sizeof(g_Sweep));
    g_Sweep.Mode = request->Mode;
    g_Sweep.Flags = request->Flags;
    g_Sweep.WindowSeconds = request->WindowSeconds;
    g_Sweep.ConnectionThreshold = request->ConnectionThreshold;
    g_Sweep.PortThreshold = request->PortThreshold;
    g_Sweep.CooldownSeconds = request->CooldownSeconds;
    g_Sweep.AllowCount = request->AllowCount;
    g_Sweep.CreatedAt = (UINT64)now.QuadPart;
    g_Sweep.UpdatedAt = (UINT64)now.QuadPart;
    for (i = 0; i < request->AllowCount; ++i) {
        g_Sweep.AllowSources[i] = request->AllowSources[i];
    }
    RtlCopyMemory(g_Sweep.Name, request->Name, sizeof(g_Sweep.Name));
    RtlZeroMemory(g_SweepBuckets, sizeof(g_SweepBuckets));
    SweepGuardResetCounters();
    InterlockedIncrement(&g_SweepEpoch);
    InterlockedExchange(&g_SweepActive, 1);
    KeReleaseSpinLock(&g_SweepLock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS QuerySweepGuardToBuffer(_Out_writes_bytes_(capacity) VOID *buffer,
                                        UINT32 capacity, ULONG_PTR *written)
{
    DREAMAV_WFP_SWEEP_GUARD_STATUS *status = buffer;
    KIRQL irql;
    UINT32 i, tracked = 0, brakes = 0;
    UINT64 tripEvents, nowTicks = 0;

    *written = 0;
    if (capacity < sizeof(*status)) return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(status, sizeof(*status));
    status->Size = sizeof(*status);
    status->Version = DREAMAV_WFP_ABI_VERSION;
    KeAcquireSpinLock(&g_SweepLock, &irql);
    if (SweepGuardIsActive()) {
        LARGE_INTEGER now;
        KeQuerySystemTime(&now);
        nowTicks = (UINT64)now.QuadPart;
        status->Mode = g_Sweep.Mode;
        status->Flags = g_Sweep.Flags;
        status->WindowSeconds = g_Sweep.WindowSeconds;
        status->ConnectionThreshold = g_Sweep.ConnectionThreshold;
        status->PortThreshold = g_Sweep.PortThreshold;
        status->CooldownSeconds = g_Sweep.CooldownSeconds;
        status->AllowCount = g_Sweep.AllowCount;
        status->CreatedAt = g_Sweep.CreatedAt;
        status->UpdatedAt = g_Sweep.UpdatedAt;
        for (i = 0; i < g_Sweep.AllowCount; ++i) {
            status->AllowSources[i] = g_Sweep.AllowSources[i];
        }
        RtlCopyMemory(status->Name, g_Sweep.Name, sizeof(status->Name));
        for (i = 0; i < DREAMAV_WFP_MAX_SWEEP_SOURCES; ++i) {
            if (g_SweepBuckets[i].Family != 0) tracked += 1;
            if (g_SweepBuckets[i].Family != 0 && g_SweepBuckets[i].BrakeUntil != 0 &&
                nowTicks < g_SweepBuckets[i].BrakeUntil) {
                brakes += 1;
            }
        }
    }
    status->TrackedSources = tracked;
    status->ActiveBrakes = brakes;
    tripEvents = ReadNoFence64(&g_SweepTripEvents);
    status->TripEvents = tripEvents > 0xffffffffULL ? 0xffffffffu : (UINT32)tripEvents;
    status->ObservedInbound = ReadNoFence64(&g_SweepObserved);
    status->Trips = ReadNoFence64(&g_SweepTrips);
    status->Brakes = ReadNoFence64(&g_SweepBrakes);
    status->Blocked = ReadNoFence64(&g_SweepBlocked);
    status->Evicted = ReadNoFence64(&g_SweepEvicted);
    status->Failed = ReadNoFence64(&g_SweepFailed);
    status->Dropped = ReadNoFence64(&g_SweepDropped);
    KeReleaseSpinLock(&g_SweepLock, irql);
    *written = sizeof(*status);
    return STATUS_SUCCESS;
}

static VOID ClearPortScanGuard(VOID)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_PortScanLock, &irql);
    PortScanGuardClearLocked();
    PortScanGuardResetCounters();
    KeReleaseSpinLock(&g_PortScanLock, irql);
}

static VOID PortScanRemovePid(UINT64 pid)
{
    KIRQL irql;
    UINT32 i, j;
    LARGE_INTEGER now;

    if (pid == 0) return;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_PortScanLock, &irql);
    if (PortScanGuardIsActive()) {
        for (i = 0; i < g_PortScan.AllowCount; ++i) {
            if (g_PortScan.AllowProcessIds[i] == pid) {
                for (j = i + 1; j < g_PortScan.AllowCount; ++j) {
                    g_PortScan.AllowProcessIds[j - 1] = g_PortScan.AllowProcessIds[j];
                }
                g_PortScan.AllowCount -= 1;
                g_PortScan.AllowProcessIds[g_PortScan.AllowCount] = 0;
                break;
            }
        }
        for (i = 0; i < DREAMAV_WFP_MAX_PORT_SCAN_PROCESSES; ++i) {
            if (g_PortScanBuckets[i].Pid == pid) {
                RtlZeroMemory(&g_PortScanBuckets[i], sizeof(g_PortScanBuckets[i]));
                break;
            }
        }
        g_PortScan.UpdatedAt = (UINT64)now.QuadPart;
    }
    KeReleaseSpinLock(&g_PortScanLock, irql);
}

static NTSTATUS CreatePortScanGuard(_In_ const DREAMAV_WFP_PORT_SCAN_GUARD_CONFIG *request)
{
    KIRQL irql;
    LARGE_INTEGER now;
    UINT32 i, j;

    if (request->Size != sizeof(*request) ||
        (request->Flags & ~DREAMAV_WFP_PORT_SCAN_FLAG_EVICT) != 0 ||
        request->Reserved != 0 || !ValidNameText(request->Name) ||
        request->AllowCount > DREAMAV_WFP_MAX_PORT_SCAN_ALLOW_PIDS ||
        request->Mode > DREAMAV_WFP_PORT_SCAN_MODE_BRAKE ||
        !AllZero((const UCHAR *)(request->AllowProcessIds + request->AllowCount),
                 (DREAMAV_WFP_MAX_PORT_SCAN_ALLOW_PIDS - request->AllowCount) *
                 sizeof(UINT64))) {
        return STATUS_INVALID_PARAMETER;
    }
    for (i = 0; i < request->AllowCount; ++i) {
        UINT64 pid = request->AllowProcessIds[i];
        if (pid == 0 || pid > 0xffffffffULL) return STATUS_INVALID_PARAMETER;
        for (j = 0; j < i; ++j) {
            if (request->AllowProcessIds[j] == pid) return STATUS_INVALID_PARAMETER;
        }
    }
    if (request->Mode == DREAMAV_WFP_PORT_SCAN_MODE_OFF) {
        if (request->Flags != 0 || request->WindowSeconds != 0 ||
            request->HostThreshold != 0 || request->PortThreshold != 0 ||
            request->CooldownSeconds != 0 || request->AllowCount != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        ClearPortScanGuard();
        return STATUS_SUCCESS;
    }
    if (request->WindowSeconds < 1 ||
        request->WindowSeconds > DREAMAV_WFP_PORT_SCAN_WINDOW_MAX ||
        request->HostThreshold < 1 ||
        request->HostThreshold > DREAMAV_WFP_MAX_PORT_SCAN_HOSTS ||
        request->PortThreshold < 1 ||
        request->PortThreshold > DREAMAV_WFP_MAX_PORT_SCAN_PORTS ||
        request->CooldownSeconds > DREAMAV_WFP_PORT_SCAN_COOLDOWN_MAX ||
        (request->Mode == DREAMAV_WFP_PORT_SCAN_MODE_BRAKE &&
         request->CooldownSeconds < 1)) {
        return STATUS_INVALID_PARAMETER;
    }
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_PortScanLock, &irql);
    RtlZeroMemory(&g_PortScan, sizeof(g_PortScan));
    g_PortScan.Mode = request->Mode;
    g_PortScan.Flags = request->Flags;
    g_PortScan.WindowSeconds = request->WindowSeconds;
    g_PortScan.HostThreshold = request->HostThreshold;
    g_PortScan.PortThreshold = request->PortThreshold;
    g_PortScan.CooldownSeconds = request->CooldownSeconds;
    g_PortScan.AllowCount = request->AllowCount;
    g_PortScan.CreatedAt = (UINT64)now.QuadPart;
    g_PortScan.UpdatedAt = (UINT64)now.QuadPart;
    for (i = 0; i < request->AllowCount; ++i) {
        g_PortScan.AllowProcessIds[i] = request->AllowProcessIds[i];
    }
    RtlCopyMemory(g_PortScan.Name, request->Name, sizeof(g_PortScan.Name));
    RtlZeroMemory(g_PortScanBuckets, sizeof(g_PortScanBuckets));
    PortScanGuardResetCounters();
    InterlockedIncrement(&g_PortScanEpoch);
    InterlockedExchange(&g_PortScanActive, 1);
    KeReleaseSpinLock(&g_PortScanLock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS QueryPortScanGuardToBuffer(_Out_writes_bytes_(capacity) VOID *buffer,
                                           UINT32 capacity, ULONG_PTR *written)
{
    DREAMAV_WFP_PORT_SCAN_GUARD_STATUS *status = buffer;
    KIRQL irql;
    UINT32 i, tracked = 0, brakes = 0;
    UINT64 tripEvents, nowTicks = 0;

    *written = 0;
    if (capacity < sizeof(*status)) return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(status, sizeof(*status));
    status->Size = sizeof(*status);
    status->Version = DREAMAV_WFP_ABI_VERSION;
    KeAcquireSpinLock(&g_PortScanLock, &irql);
    if (PortScanGuardIsActive()) {
        LARGE_INTEGER now;
        KeQuerySystemTime(&now);
        nowTicks = (UINT64)now.QuadPart;
        status->Mode = g_PortScan.Mode;
        status->Flags = g_PortScan.Flags;
        status->WindowSeconds = g_PortScan.WindowSeconds;
        status->HostThreshold = g_PortScan.HostThreshold;
        status->PortThreshold = g_PortScan.PortThreshold;
        status->CooldownSeconds = g_PortScan.CooldownSeconds;
        status->AllowCount = g_PortScan.AllowCount;
        status->CreatedAt = g_PortScan.CreatedAt;
        status->UpdatedAt = g_PortScan.UpdatedAt;
        for (i = 0; i < g_PortScan.AllowCount; ++i) {
            status->AllowProcessIds[i] = g_PortScan.AllowProcessIds[i];
        }
        RtlCopyMemory(status->Name, g_PortScan.Name, sizeof(status->Name));
        for (i = 0; i < DREAMAV_WFP_MAX_PORT_SCAN_PROCESSES; ++i) {
            if (g_PortScanBuckets[i].Pid != 0) tracked += 1;
            if (g_PortScanBuckets[i].Pid != 0 &&
                g_PortScanBuckets[i].BrakeUntil != 0 &&
                nowTicks < g_PortScanBuckets[i].BrakeUntil) {
                brakes += 1;
            }
        }
    }
    status->TrackedProcesses = tracked;
    status->ActiveBrakes = brakes;
    tripEvents = ReadNoFence64(&g_PortScanTripEvents);
    status->TripEvents = tripEvents > 0xffffffffULL ? 0xffffffffu : (UINT32)tripEvents;
    status->ObservedOutbound = ReadNoFence64(&g_PortScanObserved);
    status->Trips = ReadNoFence64(&g_PortScanTrips);
    status->Brakes = ReadNoFence64(&g_PortScanBrakes);
    status->Blocked = ReadNoFence64(&g_PortScanBlocked);
    status->Evicted = ReadNoFence64(&g_PortScanEvicted);
    status->Failed = ReadNoFence64(&g_PortScanFailed);
    status->Dropped = ReadNoFence64(&g_PortScanDropped);
    KeReleaseSpinLock(&g_PortScanLock, irql);
    *written = sizeof(*status);
    return STATUS_SUCCESS;
}

static NTSTATUS QueryLockdownToBuffer(_Out_writes_bytes_(capacity) VOID *buffer,
                                      UINT32 capacity, ULONG_PTR *written)
{
    DREAMAV_WFP_LOCKDOWN_STATUS *status = buffer;
    KIRQL irql;
    LARGE_INTEGER now;

    *written = 0;
    if (capacity < sizeof(*status)) return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(status, sizeof(*status));
    status->Size = sizeof(*status);
    status->Version = DREAMAV_WFP_ABI_VERSION;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_LockdownLock, &irql);
    if (LockdownIsActive() && g_Lockdown.ExpiresAt != 0 &&
        (UINT64)now.QuadPart >= g_Lockdown.ExpiresAt) {
        LockdownDeactivateLocked();
    }
    if (LockdownIsActive()) {
        status->Active = 1;
        status->AllowCount = g_Lockdown.AllowCount;
        status->CreatedAt = g_Lockdown.CreatedAt;
        status->ExpiresAt = g_Lockdown.ExpiresAt;
        RtlCopyMemory(status->AllowProcessIds, g_Lockdown.AllowProcessIds,
                      sizeof(status->AllowProcessIds));
        RtlCopyMemory(status->Name, g_Lockdown.Name, sizeof(status->Name));
    }
    status->Blocked = ReadNoFence64(&g_LockdownBlocked);
    status->Evicted = ReadNoFence64(&g_LockdownEvicted);
    status->Failed = ReadNoFence64(&g_LockdownFailed);
    KeReleaseSpinLock(&g_LockdownLock, irql);
    *written = sizeof(*status);
    return STATUS_SUCCESS;
}

static VOID TrackFlow(UINT16 layerId, UINT8 family, UINT8 direction, UINT8 protocol,
                      UINT64 flowId, UINT64 pid,
                      _In_reads_(16) const UINT8 *localAddress,
                      _In_reads_(16) const UINT8 *remoteAddress,
                      UINT16 localPort, UINT16 remotePort,
                      _In_reads_bytes_opt_(appBytes) const UINT8 *appId, UINT32 appBytes,
                      BOOLEAN loopback, BOOLEAN mapped)
{
    FLOW_CONTEXT *flow;
    SIZE_T size;
    UINT32 calloutId;
    KIRQL irql;
    LIST_ENTRY *cursor;
    BOOLEAN duplicate = FALSE;
    BOOLEAN dropped = FALSE;
    LARGE_INTEGER now;
    NTSTATUS status;

    calloutId = FlowCalloutIdForLayer(layerId);
    if (calloutId == 0) return;
    if (appId == NULL || appBytes > DREAMAV_WFP_MAX_APP_ID_BYTES) appBytes = 0;
    size = FIELD_OFFSET(FLOW_CONTEXT, AppId) + appBytes;
    flow = ExAllocatePoolWithTag(NonPagedPoolNx, size, WFP_TAG);
    if (flow == NULL) {
        InterlockedIncrement64(&g_FlowsDropped);
        return;
    }
    RtlZeroMemory(flow, size);
    KeQuerySystemTime(&now);
    flow->FlowId = flowId;
    flow->ProcessId = pid;
    flow->CreatedAt = (UINT64)now.QuadPart;
    flow->LayerId = layerId;
    flow->Family = family;
    flow->Direction = direction;
    flow->Protocol = protocol;
    flow->Mapped = mapped ? 1u : 0u;
    flow->Loopback = loopback ? 1u : 0u;
    flow->LocalPort = localPort;
    flow->RemotePort = remotePort;
    flow->AppIdBytes = appBytes;
    RtlCopyMemory(flow->LocalAddress, localAddress, 16);
    RtlCopyMemory(flow->RemoteAddress, remoteAddress, 16);
    if (appBytes != 0) RtlCopyMemory(flow->AppId, appId, appBytes);
    flow->Refs = 1;
    flow->Deleted = 0;

    KeAcquireSpinLock(&g_FlowLock, &irql);
    for (cursor = g_FlowList.Flink; cursor != &g_FlowList; cursor = cursor->Flink) {
        const FLOW_CONTEXT *existing = CONTAINING_RECORD(cursor, FLOW_CONTEXT, List);
        if (existing->FlowId == flowId) {
            duplicate = TRUE;
            break;
        }
    }
    if (!duplicate && g_FlowCount < (LONG)DREAMAV_WFP_MAX_TRACKED_FLOWS) {
        InsertTailList(&g_FlowList, &flow->List);
        g_FlowCount += 1;
    } else {
        dropped = TRUE;
    }
    KeReleaseSpinLock(&g_FlowLock, irql);
    if (dropped) {
        ExFreePoolWithTag(flow, WFP_TAG);
        if (!duplicate) InterlockedIncrement64(&g_FlowsDropped);
        return;
    }

    status = FwpsFlowAssociateContext0(flowId, layerId, calloutId,
                                       (UINT64)(ULONG_PTR)flow);
    if (!NT_SUCCESS(status)) {
        KeAcquireSpinLock(&g_FlowLock, &irql);
        if (!flow->Deleted) {
            flow->Deleted = 1;
            RemoveEntryList(&flow->List);
            if (g_FlowCount > 0) g_FlowCount -= 1;
        }
        KeReleaseSpinLock(&g_FlowLock, irql);
        ExFreePoolWithTag(flow, WFP_TAG);
        InterlockedIncrement64(&g_FlowsDropped);
        return;
    }
    InterlockedIncrement64(&g_FlowsTracked);
}

static NTSTATUS CreateLease(_In_ const DREAMAV_WFP_LEASE_CREATE *request,
                            _Out_ DREAMAV_WFP_LEASE_RESPONSE *response)
{
    KIRQL irql;
    LARGE_INTEGER now;
    LEASE_ENTRY *entry = NULL;
    UINT32 i, j, slot, candidate, attempt;

    if (request->Size != sizeof(*request) || request->Reserved != 0 ||
        (request->Flags != DREAMAV_WFP_LEASE_OUTBOUND &&
         request->Flags != DREAMAV_WFP_LEASE_INBOUND &&
         request->Flags != DREAMAV_WFP_LEASE_BOTH) ||
        request->TtlSeconds > DREAMAV_WFP_LEASE_TTL_MAX ||
        request->AppIdBytes > sizeof(request->AppId) ||
        (request->ProcessId == 0 && request->AppIdBytes == 0) ||
        !ValidNameText(request->Name) ||
        !AllZero(request->AppId + request->AppIdBytes, sizeof(request->AppId) - request->AppIdBytes)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (g_Leases == NULL) return STATUS_DEVICE_NOT_READY;

    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_LeaseLock, &irql);
    PurgeExpiredLeasesLocked((UINT64)now.QuadPart);
    slot = DREAMAV_WFP_MAX_LEASES;
    for (i = 0; i < DREAMAV_WFP_MAX_LEASES; ++i) {
        if (!g_Leases[i].Active) {
            slot = i;
            break;
        }
    }
    if (slot == DREAMAV_WFP_MAX_LEASES) {
        KeReleaseSpinLock(&g_LeaseLock, irql);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    candidate = g_LeaseNextId;
    if (candidate < DREAMAV_WFP_LEASE_ID_START || candidate >= DREAMAV_WFP_LEASE_ID_LIMIT) {
        candidate = DREAMAV_WFP_LEASE_ID_START;
    }
    for (attempt = 0; attempt < (DREAMAV_WFP_LEASE_ID_LIMIT - DREAMAV_WFP_LEASE_ID_START); ++attempt) {
        BOOLEAN used = FALSE;
        for (j = 0; j < DREAMAV_WFP_MAX_LEASES; ++j) {
            if (g_Leases[j].Active && g_Leases[j].LeaseId == candidate) {
                used = TRUE;
                break;
            }
        }
        if (!used) break;
        candidate += 1;
        if (candidate >= DREAMAV_WFP_LEASE_ID_LIMIT || candidate < DREAMAV_WFP_LEASE_ID_START) {
            candidate = DREAMAV_WFP_LEASE_ID_START;
        }
    }
    if (attempt == (DREAMAV_WFP_LEASE_ID_LIMIT - DREAMAV_WFP_LEASE_ID_START)) {
        KeReleaseSpinLock(&g_LeaseLock, irql);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    entry = &g_Leases[slot];
    RtlZeroMemory(entry, sizeof(*entry));
    entry->Active = TRUE;
    entry->LeaseId = candidate;
    entry->Flags = request->Flags;
    entry->AppIdBytes = request->AppIdBytes;
    entry->ProcessId = request->ProcessId;
    entry->CreatedAt = (UINT64)now.QuadPart;
    entry->ExpiresAt = request->TtlSeconds ?
        (UINT64)now.QuadPart + (UINT64)request->TtlSeconds * 10000000ULL : 0;
    if (request->AppIdBytes != 0) {
        RtlCopyMemory(entry->AppId, request->AppId, request->AppIdBytes);
    }
    RtlCopyMemory(entry->Name, request->Name, sizeof(entry->Name));
    g_LeaseNextId = candidate + 1;
    if (g_LeaseNextId >= DREAMAV_WFP_LEASE_ID_LIMIT || g_LeaseNextId < DREAMAV_WFP_LEASE_ID_START) {
        g_LeaseNextId = DREAMAV_WFP_LEASE_ID_START;
    }
    g_LeaseActive += 1;

    response->Size = sizeof(*response);
    response->Version = DREAMAV_WFP_ABI_VERSION;
    response->LeaseId = entry->LeaseId;
    response->Flags = entry->Flags;
    response->CreatedAt = entry->CreatedAt;
    response->ExpiresAt = entry->ExpiresAt;
    KeReleaseSpinLock(&g_LeaseLock, irql);
    EvictFlowsForLease(request, candidate);
    return STATUS_SUCCESS;
}

static NTSTATUS QueryLeases(_Out_writes_bytes_(capacity) VOID *buffer, UINT32 capacity,
                            ULONG_PTR *written)
{
    DREAMAV_WFP_LEASE_HEADER *header = buffer;
    DREAMAV_WFP_LEASE_INFO *infos = (DREAMAV_WFP_LEASE_INFO *)(header + 1);
    KIRQL irql;
    LARGE_INTEGER now;
    UINT32 i, fit, count = 0;

    *written = 0;
    if (capacity < sizeof(*header)) return STATUS_BUFFER_TOO_SMALL;
    if (g_Leases == NULL) return STATUS_DEVICE_NOT_READY;
    RtlZeroMemory(header, sizeof(*header));
    fit = (capacity - (UINT32)sizeof(*header)) / (UINT32)sizeof(*infos);
    if (fit > DREAMAV_WFP_MAX_LEASES) fit = DREAMAV_WFP_MAX_LEASES;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_LeaseLock, &irql);
    PurgeExpiredLeasesLocked((UINT64)now.QuadPart);
    header->Size = sizeof(*header);
    header->Version = DREAMAV_WFP_ABI_VERSION;
    header->Capacity = DREAMAV_WFP_MAX_LEASES;
    header->NextLeaseId = g_LeaseNextId;
    for (i = 0; i < DREAMAV_WFP_MAX_LEASES && count < fit; ++i) {
        const LEASE_ENTRY *entry = &g_Leases[i];
        DREAMAV_WFP_LEASE_INFO *row = &infos[count];
        UINT32 copied;
        if (!entry->Active) continue;
        RtlZeroMemory(row, sizeof(*row));
        copied = entry->AppIdBytes > DREAMAV_WFP_LEASE_APP_ID_BYTES ?
                 DREAMAV_WFP_LEASE_APP_ID_BYTES : entry->AppIdBytes;
        row->Size = sizeof(*row);
        row->LeaseId = entry->LeaseId;
        row->Flags = entry->Flags;
        row->AppIdBytes = copied;
        row->ProcessId = entry->ProcessId;
        row->CreatedAt = entry->CreatedAt;
        row->ExpiresAt = entry->ExpiresAt;
        row->Matches = entry->Matches;
        row->LastMatch = entry->LastMatch;
        row->AppIdTotal = entry->AppIdBytes;
        if (copied != 0) RtlCopyMemory(row->AppId, entry->AppId, copied);
        RtlCopyMemory(row->Name, entry->Name, sizeof(row->Name));
        count += 1;
    }
    header->Count = count;
    *written = sizeof(*header) + (ULONG_PTR)count * sizeof(*infos);
    KeReleaseSpinLock(&g_LeaseLock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS ReleaseLease(_In_ const DREAMAV_WFP_LEASE_CONTROL *control)
{
    KIRQL irql;
    LARGE_INTEGER now;
    LEASE_ENTRY *entry;
    NTSTATUS status;

    if (control->Size != sizeof(*control) || control->TtlSeconds != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (g_Leases == NULL) return STATUS_DEVICE_NOT_READY;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_LeaseLock, &irql);
    PurgeExpiredLeasesLocked((UINT64)now.QuadPart);
    entry = FindLeaseLocked(control->LeaseId);
    if (entry == NULL) {
        status = STATUS_NOT_FOUND;
    } else {
        DeactivateLeaseLocked(entry);
        status = STATUS_SUCCESS;
    }
    KeReleaseSpinLock(&g_LeaseLock, irql);
    return status;
}

static NTSTATUS RenewLease(_In_ const DREAMAV_WFP_LEASE_CONTROL *control,
                           _Out_ DREAMAV_WFP_LEASE_RESPONSE *response)
{
    KIRQL irql;
    LARGE_INTEGER now;
    LEASE_ENTRY *entry;

    if (control->Size != sizeof(*control) || control->TtlSeconds == 0 ||
        control->TtlSeconds > DREAMAV_WFP_LEASE_TTL_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    if (g_Leases == NULL) return STATUS_DEVICE_NOT_READY;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_LeaseLock, &irql);
    PurgeExpiredLeasesLocked((UINT64)now.QuadPart);
    entry = FindLeaseLocked(control->LeaseId);
    if (entry == NULL) {
        KeReleaseSpinLock(&g_LeaseLock, irql);
        return STATUS_NOT_FOUND;
    }
    entry->ExpiresAt = (UINT64)now.QuadPart + (UINT64)control->TtlSeconds * 10000000ULL;
    response->Size = sizeof(*response);
    response->Version = DREAMAV_WFP_ABI_VERSION;
    response->LeaseId = entry->LeaseId;
    response->Flags = entry->Flags;
    response->CreatedAt = entry->CreatedAt;
    response->ExpiresAt = entry->ExpiresAt;
    KeReleaseSpinLock(&g_LeaseLock, irql);
    return STATUS_SUCCESS;
}

static VOID LeaseProcessNotify(_In_ HANDLE ParentId, _In_ HANDLE ProcessId, _In_ BOOLEAN Create)
{
    KIRQL irql;
    UINT32 i;
    UINT64 pid;

    UNREFERENCED_PARAMETER(ParentId);
    if (Create || ProcessId == NULL) return;
    if (!ExAcquireRundownProtection(&g_LeaseRundown)) return;
    pid = (UINT64)(ULONG_PTR)ProcessId;
    if (g_Leases != NULL) {
        KeAcquireSpinLock(&g_LeaseLock, &irql);
        for (i = 0; i < DREAMAV_WFP_MAX_LEASES; ++i) {
            if (g_Leases[i].Active && g_Leases[i].ProcessId == pid) {
                DeactivateLeaseLocked(&g_Leases[i]);
            }
        }
        KeReleaseSpinLock(&g_LeaseLock, irql);
    }
    LockdownRemovePid(pid);
    EgressRemovePid(pid);
    PortScanRemovePid(pid);
    ExReleaseRundownProtection(&g_LeaseRundown);
}

static VOID NTAPI Classify(const FWPS_INCOMING_VALUES0 *fixed,
                           const FWPS_INCOMING_METADATA_VALUES0 *meta, VOID *layerData,
                           const FWPS_FILTER0 *filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0 *out)
{
    const ALE_LAYER *layer = NULL;
    RULE_TABLE *table;
    UINT32 i;
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    if (!ExAcquireRundownProtection(&g_ClassifyRundown)) {
        if (out->rights & FWPS_RIGHT_ACTION_WRITE) out->actionType = FWP_ACTION_CONTINUE;
        return;
    }
    InterlockedIncrement64(&g_Classified);
    if (!(out->rights & FWPS_RIGHT_ACTION_WRITE)) {
        InterlockedIncrement64(&g_NoActionRight);
        goto done;
    }
    out->actionType = FWP_ACTION_CONTINUE;
    for (i = 0; i < RTL_NUMBER_OF(g_Layers); ++i) {
        if (g_Layers[i].Id == fixed->layerId) {
            layer = &g_Layers[i];
            break;
        }
    }
    if (layer != NULL && fixed->valueCount > layer->Flags && fixed->valueCount > layer->AppId) {
        const FWPS_INCOMING_VALUE0 *values = fixed->incomingValue;
        const FWP_VALUE0 *protocol = &values[layer->Protocol].value;
        const FWP_VALUE0 *flags = &values[layer->Flags].value;
        const BOOLEAN loopback = flags->type == FWP_UINT32 &&
                                 (flags->uint32 & FWP_CONDITION_FLAG_IS_LOOPBACK) != 0;
        const BOOLEAN mapped = layer->Family == 6 && IsV4Mapped(&values[layer->RemoteAddress].value);
        /* ALE layer identifies original authorization direction; a reauth
         * packet's direction need not be the same as the connection's. */
        if (protocol->type == FWP_UINT8) {
            LARGE_INTEGER now;
            UINT32 leaseId = 0;
            UINT64 nowPart;
            BOOLEAN lockdownActive = FALSE;
            BOOLEAN lockdownAllowed = TRUE;
            const UINT64 pid = (meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) ?
                               meta->processId : 0;
            KeQuerySystemTime(&now);
            nowPart = (UINT64)now.QuadPart;
            if (!loopback) {
                LockdownQueryDecision(pid, nowPart, &lockdownActive, &lockdownAllowed);
            }
            /* Emergency network lockdown outranks leases and the static table. */
            if (lockdownActive && !lockdownAllowed) {
                InterlockedIncrement64(&g_Matched);
                InterlockedIncrement64(&g_LockdownBlocked);
                out->actionType = FWP_ACTION_BLOCK;
                out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                RecordBlockEvent(DREAMAV_WFP_LOCKDOWN_ID,
                                 DREAMAV_WFP_ENABLED | DREAMAV_WFP_RULE_FLAG_LOCKDOWN,
                                 DREAMAV_WFP_BLOCK, layer, values, meta,
                                 protocol->uint8, loopback, mapped, nowPart);
            } else if (MatchLease(layer, values, meta, nowPart, &leaseId)) {
                InterlockedIncrement64(&g_Matched);
                out->actionType = FWP_ACTION_BLOCK;
                out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                RecordBlockEvent(leaseId, DREAMAV_WFP_ENABLED | DREAMAV_WFP_RULE_FLAG_LEASE,
                                 DREAMAV_WFP_BLOCK, layer, values, meta,
                                 protocol->uint8, loopback, mapped, nowPart);
            } else {
                BOOLEAN guardBlocked = FALSE;
                if (layer->Direction == DREAMAV_WFP_OUTBOUND && !loopback) {
                    EGRESS_DECISION decision;
                    UINT8 remoteAddress[16];
                    CaptureAddress(layer->Family, mapped, &values[layer->RemoteAddress].value,
                                   remoteAddress);
                    EgressGuardEvaluate(pid, layer->Family, remoteAddress, nowPart, &decision);
                    if (decision.Evaluated) {
                        if (decision.Evict) EvictFlowsForPid(pid, decision.Epoch, FALSE);
                        if (decision.Emit) {
                            RecordEgressEvent(layer, values, meta, protocol->uint8,
                                              loopback, mapped, decision.Block, nowPart);
                        }
                        if (decision.Block) {
                            InterlockedIncrement64(&g_Matched);
                            out->actionType = FWP_ACTION_BLOCK;
                            out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                            guardBlocked = TRUE;
                        }
                    }
                    if (!guardBlocked && PortScanGuardIsActive()) {
                        PORT_SCAN_DECISION scan;
                        UINT32 hostFamily = 0;
                        UINT8 hostAddress[16];
                        if (CaptureSweepAddress(layer->Family, mapped,
                                                &values[layer->RemoteAddress].value,
                                                &hostFamily, hostAddress)) {
                            UINT16 remotePort = values[layer->RemotePort].value.type == FWP_UINT16 ?
                                                values[layer->RemotePort].value.uint16 : 0;
                            PortScanGuardEvaluate(pid, hostFamily, hostAddress, remotePort,
                                                  nowPart, &scan);
                            if (scan.Evaluated) {
                                if (scan.Evict) EvictFlowsForPid(pid, scan.Epoch, TRUE);
                                if (scan.Emit) {
                                    RecordPortScanEvent(layer, values, meta, protocol->uint8,
                                                        loopback, mapped, scan.Block, nowPart);
                                }
                                if (scan.Block) {
                                    InterlockedIncrement64(&g_Matched);
                                    out->actionType = FWP_ACTION_BLOCK;
                                    out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                                    guardBlocked = TRUE;
                                }
                            }
                        }
                    }
                }
                if (!guardBlocked && layer->Direction == DREAMAV_WFP_INBOUND && !loopback &&
                    SweepGuardIsActive()) {
                    SWEEP_DECISION sweep;
                    UINT32 sourceFamily = 0;
                    UINT8 sourceAddress[16];
                    if (CaptureSweepAddress(layer->Family, mapped,
                                            &values[layer->RemoteAddress].value,
                                            &sourceFamily, sourceAddress)) {
                        UINT16 localPort = values[layer->LocalPort].value.type == FWP_UINT16 ?
                                           values[layer->LocalPort].value.uint16 : 0;
                        SweepGuardEvaluate(sourceFamily, sourceAddress, localPort,
                                           nowPart, &sweep);
                        if (sweep.Evaluated) {
                            if (sweep.Evict) EvictFlowsForRemote(sourceFamily, sourceAddress, sweep.Epoch);
                            if (sweep.Emit) {
                                RecordSweepEvent(layer, values, meta, protocol->uint8,
                                                 loopback, mapped, sweep.Block, nowPart);
                            }
                            if (sweep.Block) {
                                InterlockedIncrement64(&g_Matched);
                                out->actionType = FWP_ACTION_BLOCK;
                                out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                                guardBlocked = TRUE;
                            }
                        }
                    }
                }
                if (!guardBlocked) {
                    table = ReferenceTable();
                    if (table != NULL) {
                        for (i = 0; i < table->Count; ++i) {
                            RULE_ENTRY *entry = &table->Entries[table->Order[i]];
                            if (MatchesRule(&entry->Rule, layer, values, meta, protocol->uint8, loopback, mapped)) {
                                InterlockedIncrement64(&g_Matched);
                                InterlockedIncrement64(&entry->Matches);
                                InterlockedExchange64(&entry->LastMatch, now.QuadPart);
                                if (entry->Rule.Action == DREAMAV_WFP_BLOCK) {
                                    out->actionType = FWP_ACTION_BLOCK;
                                    out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                                    RecordBlockEvent(entry->Rule.RuleId, entry->Rule.Flags, entry->Rule.Action,
                                                     layer, values, meta, protocol->uint8, loopback, mapped,
                                                     (UINT64)now.QuadPart);
                                }
                                break;
                            }
                        }
                        ExReleaseRundownProtection(&table->References);
                    }
                }
            }
        }
    }
    if (out->actionType == FWP_ACTION_BLOCK) InterlockedIncrement64(&g_Blocked);
    else InterlockedIncrement64(&g_Continued);
done:
    ExReleaseRundownProtection(&g_ClassifyRundown);
}

static BOOLEAN ReadFlowDirection(_In_ const FWP_VALUE0 *value, _Out_ UINT8 *direction)
{
    UINT32 raw;
    *direction = DREAMAV_WFP_OUTBOUND;
    if (value->type == FWP_UINT32) {
        raw = value->uint32;
    } else if (value->type == FWP_UINT8) {
        raw = value->uint8;
    } else {
        return FALSE;
    }
    if (raw != (UINT32)FWP_DIRECTION_OUTBOUND && raw != (UINT32)FWP_DIRECTION_INBOUND) {
        return FALSE;
    }
    *direction = raw == (UINT32)FWP_DIRECTION_INBOUND ?
                 DREAMAV_WFP_INBOUND : DREAMAV_WFP_OUTBOUND;
    return TRUE;
}

static VOID NTAPI FlowClassify(const FWPS_INCOMING_VALUES0 *fixed,
                               const FWPS_INCOMING_METADATA_VALUES0 *meta, VOID *layerData,
                               const FWPS_FILTER0 *filter, UINT64 flowContext,
                               FWPS_CLASSIFY_OUT0 *out)
{
    const FLOW_LAYER *layer = NULL;
    UINT32 i;
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    if (out->rights & FWPS_RIGHT_ACTION_WRITE) out->actionType = FWP_ACTION_CONTINUE;
    if (!ExAcquireRundownProtection(&g_ClassifyRundown)) return;
    InterlockedIncrement64(&g_FlowsObserved);
    for (i = 0; i < RTL_NUMBER_OF(g_FlowLayers); ++i) {
        if (g_FlowLayers[i].Id == fixed->layerId) {
            layer = &g_FlowLayers[i];
            break;
        }
    }
    if (layer != NULL && fixed->valueCount > layer->Flags &&
        fixed->valueCount > layer->AppId && fixed->valueCount > layer->Direction &&
        fixed->valueCount > layer->RemotePort) {
        const FWPS_INCOMING_VALUE0 *values = fixed->incomingValue;
        const FWP_VALUE0 *protocol = &values[layer->Protocol].value;
        const FWP_VALUE0 *flags = &values[layer->Flags].value;
        const FWP_VALUE0 *app = &values[layer->AppId].value;
        const BOOLEAN loopback = flags->type == FWP_UINT32 &&
                                 (flags->uint32 & FWP_CONDITION_FLAG_IS_LOOPBACK) != 0;
        const BOOLEAN mapped = layer->Family == 6 &&
                               IsV4Mapped(&values[layer->RemoteAddress].value);
        UINT8 direction;
        /* Flow-established tracking is TCP-only: leases are connection
         * containment, so stateless UDP/ICMP packets are enforced at the ALE
         * authorization layers without flow context overhead. */
        if (protocol->type == FWP_UINT8 && protocol->uint8 == 6 &&
            ReadFlowDirection(&values[layer->Direction].value, &direction) &&
            (meta->currentMetadataValues & FWPS_METADATA_FIELD_FLOW_HANDLE) != 0 &&
            meta->flowHandle != 0) {
            const UINT64 flowId = meta->flowHandle;
            const UINT64 pid = (meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) ?
                               meta->processId : 0;
            const UINT8 *appData = NULL;
            UINT32 appBytes = 0;
            UINT8 localAddress[16];
            UINT8 remoteAddress[16];
            UINT16 localPort = 0;
            UINT16 remotePort = 0;
            LARGE_INTEGER now;
            UINT32 leaseId = 0;
            UINT64 nowPart;
            BOOLEAN lockdownActive = FALSE;
            BOOLEAN lockdownAllowed = TRUE;
            if (app->type == FWP_BYTE_BLOB_TYPE && app->byteBlob != NULL &&
                app->byteBlob->data != NULL) {
                appData = app->byteBlob->data;
                appBytes = app->byteBlob->size;
            }
            CaptureAddress(layer->Family, mapped, &values[layer->LocalAddress].value,
                           localAddress);
            CaptureAddress(layer->Family, mapped, &values[layer->RemoteAddress].value,
                           remoteAddress);
            if (values[layer->LocalPort].value.type == FWP_UINT16) {
                localPort = values[layer->LocalPort].value.uint16;
            }
            if (values[layer->RemotePort].value.type == FWP_UINT16) {
                remotePort = values[layer->RemotePort].value.uint16;
            }
            KeQuerySystemTime(&now);
            nowPart = (UINT64)now.QuadPart;
            if (!loopback) {
                LockdownQueryDecision(pid, nowPart, &lockdownActive, &lockdownAllowed);
            }
            if (lockdownActive && !lockdownAllowed) {
                NTSTATUS abortStatus = FwpsFlowAbort0(flowId);
                InterlockedIncrement64(&g_Matched);
                if (NT_SUCCESS(abortStatus)) {
                    InterlockedIncrement64(&g_FlowsEvicted);
                    InterlockedIncrement64(&g_LockdownEvicted);
                    RecordFlowTupleEvent(DREAMAV_WFP_LOCKDOWN_ID,
                                         DREAMAV_WFP_ENABLED | DREAMAV_WFP_RULE_FLAG_LOCKDOWN,
                                         pid, direction, layer->Family, protocol->uint8,
                                         localAddress, remoteAddress, localPort, remotePort,
                                         appData, appBytes, loopback, mapped,
                                         DREAMAV_WFP_EVENT_FLAG_FLOW_EVICTED, nowPart);
                } else {
                    InterlockedIncrement64(&g_FlowsFailed);
                    InterlockedIncrement64(&g_LockdownFailed);
                }
            } else if (MatchLeaseData(pid, appData, appBytes, direction, nowPart, &leaseId)) {
                NTSTATUS abortStatus = FwpsFlowAbort0(flowId);
                InterlockedIncrement64(&g_Matched);
                if (NT_SUCCESS(abortStatus)) {
                    InterlockedIncrement64(&g_FlowsEvicted);
                    RecordFlowTupleEvent(leaseId,
                                         DREAMAV_WFP_ENABLED | DREAMAV_WFP_RULE_FLAG_LEASE,
                                         pid, direction, layer->Family,
                                         protocol->uint8, localAddress, remoteAddress,
                                         localPort, remotePort, appData, appBytes,
                                         loopback, mapped,
                                         DREAMAV_WFP_EVENT_FLAG_FLOW_EVICTED, nowPart);
                } else {
                    InterlockedIncrement64(&g_FlowsFailed);
                }
            } else {
                TrackFlow(layer->Id, layer->Family, direction, protocol->uint8,
                          flowId, pid, localAddress, remoteAddress, localPort,
                          remotePort, appData, appBytes, loopback, mapped);
            }
        }
    }
    ExReleaseRundownProtection(&g_ClassifyRundown);
}

static VOID RecordPacketBlockEvent(const DREAMAV_WFP_RULE *rule, const PACKET_LAYER *layer,
                                   const FWPS_INCOMING_VALUES0 *fixed, UINT8 protocol,
                                   BOOLEAN loopback, BOOLEAN mapped, UINT64 now)
{
    DREAMAV_WFP_EVENT event;
    const FWPS_INCOMING_VALUE0 *values = fixed->incomingValue;
    RtlZeroMemory(&event, sizeof(event));
    event.Size = sizeof(event);
    event.RuleId = rule->RuleId;
    event.RuleFlags = rule->Flags;
    event.Flags = (loopback ? DREAMAV_WFP_EVENT_FLAG_LOOPBACK : 0u) |
                  (mapped ? DREAMAV_WFP_EVENT_FLAG_V4_MAPPED : 0u);
    event.Direction = layer->Direction;
    event.Action = DREAMAV_WFP_BLOCK;
    event.Family = layer->Family;
    event.Protocol = protocol;
    event.Time = now;
    event.ProcessId = 0; /* transport layers carry no process identity */
    CaptureAddress(layer->Family, mapped, &values[layer->LocalAddress].value, event.LocalAddress);
    CaptureAddress(layer->Family, mapped, &values[layer->RemoteAddress].value, event.RemoteAddress);
    if (values[layer->LocalPort].value.type == FWP_UINT16) {
        event.LocalPort = values[layer->LocalPort].value.uint16;
    }
    if (values[layer->RemotePort].value.type == FWP_UINT16) {
        event.RemotePort = values[layer->RemotePort].value.uint16;
    }
    PushEvent(&event);
}

/* Packet-layer eligibility: panel rule without AppId/PID selectors. ALE owns
 * the app-aware decision, so such rules are skipped here. Default-deny is
 * enforced per packet only when the user-mode planner marked it safe
 * (DREAMAV_WFP_PACKET_DEFAULT: no program-scoped PERMIT in that direction). */
static BOOLEAN PacketMatchesRule(const DREAMAV_WFP_RULE *rule, const PACKET_LAYER *layer,
                                 const FWPS_INCOMING_VALUES0 *fixed, UINT8 protocol,
                                 BOOLEAN loopback, BOOLEAN mapped)
{
    const FWPS_INCOMING_VALUE0 *values = fixed->incomingValue;
    const BOOLEAN prefixed = (rule->Flags & DREAMAV_WFP_PREFIXED) != 0;
    const UINT8 localPrefix = prefixed ? (UINT8)(rule->Reserved & 0xffu) : 0;
    const UINT8 remotePrefix = prefixed ? (UINT8)((rule->Reserved >> 8) & 0xffu) : 0;
    const BOOLEAN useMapped = rule->Family == 4 && mapped;
    if (!(rule->Flags & DREAMAV_WFP_NETWORK_POLICY) ||
        !(rule->Flags & DREAMAV_WFP_ENABLED) || rule->Direction != layer->Direction) {
        return FALSE;
    }
    if (rule->Flags & DREAMAV_WFP_MATCH_ALL) {
        return (rule->Flags & DREAMAV_WFP_PACKET_DEFAULT) != 0 && !loopback;
    }
    if (rule->ProcessId != 0 || rule->AppIdBytes != 0) return FALSE;
    if (rule->Family != 0 && rule->Family != layer->Family && !useMapped) return FALSE;
    if (rule->Protocol != 0 && rule->Protocol != protocol) return FALSE;
    if (rule->LocalPort != 0 || rule->RemotePort != 0) {
        if (protocol != 6 && protocol != 17) return FALSE;
        if (rule->LocalPort != 0 &&
            (values[layer->LocalPort].value.type != FWP_UINT16 ||
             values[layer->LocalPort].value.uint16 != rule->LocalPort)) return FALSE;
        if (rule->RemotePort != 0 &&
            (values[layer->RemotePort].value.type != FWP_UINT16 ||
             values[layer->RemotePort].value.uint16 != rule->RemotePort)) return FALSE;
    }
    if ((rule->Flags & DREAMAV_WFP_LOCAL_ADDRESS) &&
        !AddressMatches(rule->Family, rule->LocalAddress, localPrefix, prefixed, useMapped,
                        &values[layer->LocalAddress].value)) return FALSE;
    if ((rule->Flags & DREAMAV_WFP_REMOTE_ADDRESS) &&
        !AddressMatches(rule->Family, rule->RemoteAddress, remotePrefix, prefixed, useMapped,
                        &values[layer->RemoteAddress].value)) return FALSE;
    return TRUE;
}

static URL_TABLE *ReferenceUrlTable(VOID)
{
    URL_TABLE *table;
    KIRQL irql;
    KeAcquireSpinLock(&g_UrlLock, &irql);
    table = g_UrlTable;
    if (table != NULL && !ExAcquireRundownProtection(&table->References)) {
        table = NULL;
    }
    KeReleaseSpinLock(&g_UrlLock, irql);
    return table;
}

static VOID FreeUrlTable(_In_opt_ URL_TABLE *table)
{
    if (table != NULL) {
        ExWaitForRundownProtectionRelease(&table->References);
        ExFreePoolWithTag(table, WFP_TAG);
    }
}

static NTSTATUS ReplaceUrlFilter(_In_ const DREAMAV_WFP_URL_FILTER_HEADER *header,
                                 _In_reads_opt_(header->Count) const DREAMAV_WFP_URL_ENTRY *entries)
{
    URL_TABLE *table, *old;
    SIZE_T size;
    KIRQL irql;
    UINT32 i;
    NTSTATUS status = STATUS_SUCCESS;
    KeWaitForSingleObject(&g_UpdateLock, Executive, KernelMode, FALSE, NULL);
    if (header == NULL || header->Size != sizeof(*header) ||
        header->Version != DREAMAV_WFP_ABI_VERSION || header->Reserved != 0 ||
        header->Count > DREAMAV_WFP_MAX_URL_DOMAINS) {
        status = STATUS_INVALID_PARAMETER;
        goto exit;
    }
    if (g_UrlTable == NULL) {
        status = STATUS_DEVICE_NOT_READY;
        goto exit;
    }
    if (header->Generation != DREAMAV_WFP_ANY_GENERATION &&
        header->Generation != g_UrlTable->Generation) {
        status = STATUS_REVISION_MISMATCH;
        goto exit;
    }
    if (header->Count != 0 && entries == NULL) {
        status = STATUS_INVALID_PARAMETER;
        goto exit;
    }
    for (i = 0; i < header->Count; ++i) {
        if (entries[i].Hash == 0 || entries[i].RuleId == 0 || entries[i].Reserved != 0 ||
            (i > 0 && entries[i].Hash <= entries[i - 1].Hash)) {
            status = STATUS_INVALID_PARAMETER;
            goto exit;
        }
    }
    size = FIELD_OFFSET(URL_TABLE, Entries) +
           (SIZE_T)header->Count * sizeof(DREAMAV_WFP_URL_ENTRY);
    table = ExAllocatePoolWithTag(NonPagedPoolNx, size, WFP_TAG);
    if (table == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto exit;
    }
    RtlZeroMemory(table, size);
    ExInitializeRundownProtection(&table->References);
    table->Generation = g_UrlTable->Generation + 1;
    table->Count = header->Count;
    if (header->Count != 0) {
        RtlCopyMemory(table->Entries, entries,
                      (SIZE_T)header->Count * sizeof(DREAMAV_WFP_URL_ENTRY));
    }
    KeAcquireSpinLock(&g_UrlLock, &irql);
    old = g_UrlTable;
    g_UrlTable = table;
    InterlockedExchange64(&g_UrlInspected, 0);
    InterlockedExchange64(&g_UrlDnsBlocked, 0);
    InterlockedExchange64(&g_UrlTlsBlocked, 0);
    InterlockedExchange64(&g_UrlHttpBlocked, 0);
    InterlockedExchange(&g_UrlActive, table->Count != 0);
    KeReleaseSpinLock(&g_UrlLock, irql);
    FreeUrlTable(old);
exit:
    InterlockedExchange(&g_UrlLastSetStatus, status);
    KeReleaseMutex(&g_UpdateLock, FALSE);
    return status;
}

static NTSTATUS ClearUrlFilter(VOID)
{
    DREAMAV_WFP_URL_FILTER_HEADER header;
    RtlZeroMemory(&header, sizeof(header));
    header.Size = sizeof(header);
    header.Version = DREAMAV_WFP_ABI_VERSION;
    header.Generation = DREAMAV_WFP_ANY_GENERATION;
    return ReplaceUrlFilter(&header, NULL);
}

static NTSTATUS QueryUrlFilterToBuffer(_Out_writes_bytes_(out) PVOID buffer, ULONG out,
                                       _Out_ ULONG_PTR *written)
{
    DREAMAV_WFP_URL_FILTER_STATUS *status = buffer;
    URL_TABLE *table;
    if (out < sizeof(*status)) return STATUS_BUFFER_TOO_SMALL;
    table = ReferenceUrlTable();
    if (table == NULL) return STATUS_DEVICE_NOT_READY;
    RtlZeroMemory(status, sizeof(*status));
    status->Size = sizeof(*status);
    status->Version = DREAMAV_WFP_ABI_VERSION;
    status->Count = table->Count;
    status->Capacity = DREAMAV_WFP_MAX_URL_DOMAINS;
    status->Generation = table->Generation;
    status->Inspected = (UINT64)InterlockedCompareExchange64(&g_UrlInspected, 0, 0);
    status->DnsBlocked = (UINT64)InterlockedCompareExchange64(&g_UrlDnsBlocked, 0, 0);
    status->TlsBlocked = (UINT64)InterlockedCompareExchange64(&g_UrlTlsBlocked, 0, 0);
    status->HttpBlocked = (UINT64)InterlockedCompareExchange64(&g_UrlHttpBlocked, 0, 0);
    status->LastSetStatus = g_UrlLastSetStatus;
    ExReleaseRundownProtection(&table->References);
    *written = sizeof(*status);
    return STATUS_SUCCESS;
}

static UINT8 UrlLower(UINT8 c)
{
    return (c >= 'A' && c <= 'Z') ? (UINT8)(c + ('a' - 'A')) : c;
}

static BOOLEAN UrlHostChar(UINT8 c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
}

static UINT64 UrlHashHost(_In_reads_(length) const UINT8 *host, UINT32 length)
{
    UINT64 hash = 14695981039346656037ULL;
    UINT32 i;
    for (i = 0; i < length; ++i) {
        hash ^= UrlLower(host[i]);
        hash *= 1099511628211ULL;
    }
    return hash != 0 ? hash : 1;
}

static BOOLEAN UrlLookupHash(const URL_TABLE *table, UINT64 hash, _Out_ UINT32 *ruleId)
{
    UINT32 low = 0, high = table->Count;
    *ruleId = 0;
    while (low < high) {
        UINT32 mid = low + (high - low) / 2;
        const UINT64 candidate = table->Entries[mid].Hash;
        if (candidate == hash) {
            *ruleId = table->Entries[mid].RuleId;
            return TRUE;
        }
        if (candidate < hash) low = mid + 1;
        else high = mid;
    }
    return FALSE;
}

static BOOLEAN UrlHostBlocked(const URL_TABLE *table, _In_reads_(length) const UINT8 *host,
                              UINT32 length, _Out_ UINT32 *ruleId)
{
    UINT32 start = 0;
    *ruleId = 0;
    if (table == NULL || table->Count == 0 || length == 0 ||
        length > DREAMAV_WFP_URL_MAX_LENGTH) return FALSE;
    if (host[length - 1] == '.') --length;
    if (length == 0) return FALSE;
    for (;;) {
        UINT32 scan;
        BOOLEAN hasDot = FALSE;
        /* Never match a bare TLD/single-label suffix such as "com": a listing
         * mistake or poisoned feed must not turn into a whole-TLD outage. */
        for (scan = start; scan < length; ++scan) {
            if (host[scan] == '.') { hasDot = TRUE; break; }
        }
        if (!hasDot) break;
        if (UrlLookupHash(table, UrlHashHost(host + start, length - start), ruleId)) return TRUE;
        while (start < length && host[start] != '.') ++start;
        if (start >= length) break;
        ++start;
        if (start >= length) break;
    }
    return FALSE;
}

static UINT32 CopyPacketData(_In_opt_ VOID *layerData, _Out_writes_bytes_(capacity) UINT8 *output,
                             UINT32 capacity)
{
    PNET_BUFFER_LIST list = (PNET_BUFFER_LIST)layerData;
    PNET_BUFFER buffer;
    PMDL mdl;
    UINT32 total, copied = 0;
    RtlZeroMemory(output, capacity);
    if (list == NULL) return 0;
    buffer = NET_BUFFER_LIST_FIRST_NB(list);
    if (buffer == NULL) return 0;
    total = NET_BUFFER_DATA_LENGTH(buffer);
    if (total > capacity) total = capacity;
    for (mdl = NET_BUFFER_FIRST_MDL(buffer); mdl != NULL && copied < total; mdl = mdl->Next) {
        UINT32 bytes = MmGetMdlByteCount(mdl);
        PUCHAR base;
        if (bytes == 0) continue;
        base = MmGetSystemAddressForMdlSafe(mdl, LowPagePriority | MdlMappingNoExecute);
        if (base == NULL) break;
        base += MmGetMdlByteOffset(mdl);
        if (bytes > total - copied) bytes = total - copied;
        RtlCopyMemory(output + copied, base, bytes);
        copied += bytes;
    }
    return copied;
}

static UINT8 PacketByteAt(_In_reads_(length) const UINT8 *packet, UINT32 length, UINT32 index)
{
    if (index >= length) return 0;
    return packet[index];
}

static BOOLEAN ParseDnsQname(_In_reads_(length) const UINT8 *packet, UINT32 length,
                             _Out_writes_(URL_HOST_BYTES) UINT8 *host, _Out_ UINT32 *hostLength)
{
    UINT32 offset = 12, out = 0, labels = 0;
    RtlZeroMemory(host, URL_HOST_BYTES);
    *hostLength = 0;
    if (length < 19 || (packet[2] & 0x80u) != 0) return FALSE;
    if (packet[4] == 0 && packet[5] == 0) return FALSE;
    while (offset < length && labels < 128) {
        UINT8 size;
        UINT32 i;
        if (offset >= length) return FALSE;
        size = PacketByteAt(packet, length, offset);
        ++offset;
        if (size == 0) {
            if (out == 0) return FALSE;
            host[out] = 0;
            *hostLength = out;
            return TRUE;
        }
        if ((size & 0xc0u) != 0 || size > 63 || size > length - offset ||
            out + size + 2 > DREAMAV_WFP_URL_MAX_LENGTH) return FALSE;
        if (out != 0) host[out++] = '.';
        for (i = 0; i < size; ++i) {
            const UINT8 c = UrlLower(PacketByteAt(packet, length, offset + i));
            if (!UrlHostChar(c)) return FALSE;
            host[out++] = c;
        }
        offset += size;
        ++labels;
    }
    return FALSE;
}

static BOOLEAN ParseTlsSni(_In_reads_(length) const UINT8 *packet, UINT32 length,
                           _Out_writes_(URL_HOST_BYTES) UINT8 *host, _Out_ UINT32 *hostLength)
{
    UINT32 recordLength, recordEnd, handshakeLength, end, position, extensionsLength, extensionsEnd, i;
    RtlZeroMemory(host, URL_HOST_BYTES);
    *hostLength = 0;
    if (length < 9 || packet[0] != 0x16 || packet[1] != 0x03 || packet[2] > 0x04) return FALSE;
    recordLength = ((UINT32)packet[3] << 8) | packet[4];
    if (recordLength < 4 || packet[5] != 0x01) return FALSE;
    handshakeLength = ((UINT32)packet[6] << 16) | ((UINT32)packet[7] << 8) | packet[8];
    /* Parse what this TCP segment carries. A ClientHello split over several
       TCP segments still exposes SNI near the front; do not discard the whole
       prefix just because the declared record/handshake extends past it. */
    recordEnd = 5 + (recordLength < length - 5 ? recordLength : length - 5);
    end = 9 + handshakeLength;
    if (end > recordEnd) end = recordEnd;
    if (end <= 9) return FALSE;
    position = 9 + 2 + 32;
    if (position >= length || position + 1 > end) return FALSE;
    i = packet[position++];
    if (i > end - position) return FALSE;
    position += i;
    if (position >= length || position + 2 > end) return FALSE;
    i = ((UINT32)packet[position] << 8) | packet[position + 1];
    position += 2;
    if (i > end - position) return FALSE;
    position += i;
    if (position >= length || position + 1 > end) return FALSE;
    i = packet[position++];
    if (i > end - position) return FALSE;
    position += i;
    if (position >= length || position + 2 > end) return FALSE;
    extensionsLength = ((UINT32)packet[position] << 8) | packet[position + 1];
    position += 2;
    if (extensionsLength > end - position) extensionsLength = end - position;
    extensionsEnd = position + extensionsLength;
    while (position + 4 <= extensionsEnd) {
        const UINT32 type = ((UINT32)packet[position] << 8) | packet[position + 1];
        UINT32 size = ((UINT32)packet[position + 2] << 8) | packet[position + 3];
        position += 4;
        if (size > extensionsEnd - position) return FALSE;
        if (type == 0) {
            UINT32 listLength, nameEnd, namePos;
            if (size < 2) return FALSE;
            listLength = ((UINT32)packet[position] << 8) | packet[position + 1];
            if (listLength + 2 > size) return FALSE;
            namePos = position + 2;
            nameEnd = namePos + listLength;
            while (namePos + 3 <= nameEnd) {
                const UINT8 nameType = packet[namePos];
                UINT32 nameLength = ((UINT32)packet[namePos + 1] << 8) | packet[namePos + 2];
                namePos += 3;
                if (nameLength > nameEnd - namePos) return FALSE;
                if (nameType == 0) {
                    if (nameLength == 0 || nameLength > DREAMAV_WFP_URL_MAX_LENGTH) return FALSE;
                    for (i = 0; i < nameLength; ++i) {
                        const UINT8 c = UrlLower(packet[namePos + i]);
                        if (!UrlHostChar(c)) return FALSE;
                        host[i] = c;
                    }
                    host[nameLength] = 0;
                    *hostLength = nameLength;
                    return TRUE;
                }
                namePos += nameLength;
            }
            return FALSE;
        }
        position += size;
    }
    return FALSE;
}

static BOOLEAN HttpPrefix(_In_reads_(length) const UINT8 *data, UINT32 length)
{
    static const char *const methods[] = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
                                          "OPTIONS ", "PATCH ", "TRACE ", "CONNECT "};
    UINT32 i, j;
    for (i = 0; i < RTL_NUMBER_OF(methods); ++i) {
        const char *method = methods[i];
        UINT32 methodLength = 0;
        while (method[methodLength] != 0) ++methodLength;
        if (length < methodLength) continue;
        for (j = 0; j < methodLength; ++j) {
            if (data[j] != (UINT8)method[j]) break;
        }
        if (j == methodLength) return TRUE;
    }
    return FALSE;
}

static BOOLEAN ParseHttpHost(_In_reads_(length) const UINT8 *data, UINT32 length,
                             _Out_writes_(URL_HOST_BYTES) UINT8 *host, _Out_ UINT32 *hostLength)
{
    UINT32 position = 0, lineStart, lineEnd;
    RtlZeroMemory(host, URL_HOST_BYTES);
    *hostLength = 0;
    if (!HttpPrefix(data, length)) return FALSE;
    while (position < length && data[position] != '\n') ++position;
    if (position >= length) return FALSE;
    ++position;
    while (position < length) {
        lineStart = position;
        while (position < length && data[position] != '\n') ++position;
        if (position >= length) return FALSE;
        lineEnd = position++;
        if (lineEnd > lineStart && data[lineEnd - 1] == '\r') --lineEnd;
        if (lineEnd == lineStart) return FALSE;
        if (lineEnd - lineStart >= 5 && UrlLower(data[lineStart]) == 'h' &&
            UrlLower(data[lineStart + 1]) == 'o' && UrlLower(data[lineStart + 2]) == 's' &&
            UrlLower(data[lineStart + 3]) == 't' && data[lineStart + 4] == ':') {
            UINT32 start = lineStart + 5, end, i;
            while (start < lineEnd && (data[start] == ' ' || data[start] == '\t')) ++start;
            if (start >= lineEnd || data[start] == '[') return FALSE;
            end = start;
            while (end < lineEnd && data[end] != ':' && data[end] != ' ' && data[end] != '\t') ++end;
            if (end == start || end - start > DREAMAV_WFP_URL_MAX_LENGTH) return FALSE;
            for (i = 0; i < end - start; ++i) {
                const UINT8 c = UrlLower(data[start + i]);
                if (!UrlHostChar(c)) return FALSE;
                host[i] = c;
            }
            host[end - start] = 0;
            *hostLength = end - start;
            return TRUE;
        }
    }
    return FALSE;
}

static VOID RecordUrlBlockEvent(const PACKET_LAYER *layer, const FWPS_INCOMING_VALUES0 *fixed,
                                UINT8 protocol, BOOLEAN loopback, BOOLEAN mapped, UINT64 now,
                                UINT8 kind, UINT32 ruleId,
                                _In_reads_(hostLength) const UINT8 *host, UINT32 hostLength)
{
    DREAMAV_WFP_EVENT event;
    const FWPS_INCOMING_VALUE0 *values = fixed->incomingValue;
    UINT32 appBytes = hostLength > DREAMAV_WFP_EVENT_APP_ID_BYTES ?
                      DREAMAV_WFP_EVENT_APP_ID_BYTES : hostLength;
    UINT32 kindFlag = kind == 1 ? DREAMAV_WFP_EVENT_FLAG_URL_DNS :
                      (kind == 2 ? DREAMAV_WFP_EVENT_FLAG_URL_TLS :
                       DREAMAV_WFP_EVENT_FLAG_URL_HTTP);
    RtlZeroMemory(&event, sizeof(event));
    event.Size = sizeof(event);
    event.RuleId = ruleId;
    event.Flags = DREAMAV_WFP_EVENT_FLAG_URL_FILTER | kindFlag |
                  (loopback ? DREAMAV_WFP_EVENT_FLAG_LOOPBACK : 0u) |
                  (mapped ? DREAMAV_WFP_EVENT_FLAG_V4_MAPPED : 0u);
    event.Direction = layer->Direction;
    event.Action = DREAMAV_WFP_BLOCK;
    event.Family = layer->Family;
    event.Protocol = protocol;
    event.Time = now;
    event.ProcessId = 0;
    CaptureAddress(layer->Family, mapped, &values[layer->LocalAddress].value, event.LocalAddress);
    CaptureAddress(layer->Family, mapped, &values[layer->RemoteAddress].value, event.RemoteAddress);
    if (values[layer->LocalPort].value.type == FWP_UINT16) {
        event.LocalPort = values[layer->LocalPort].value.uint16;
    }
    if (values[layer->RemotePort].value.type == FWP_UINT16) {
        event.RemotePort = values[layer->RemotePort].value.uint16;
    }
    event.AppIdBytes = appBytes;
    event.AppIdTotal = hostLength;
    RtlCopyMemory(event.AppId, host, appBytes);
    PushEvent(&event);
}

static BOOLEAN UrlInspectPacket(const URL_TABLE *table, const PACKET_LAYER *layer,
                                _In_opt_ VOID *layerData, const FWPS_INCOMING_VALUES0 *fixed,
                                UINT8 protocol, UINT16 remotePort, BOOLEAN loopback, BOOLEAN mapped)
{
    URL_PACKET_BUFFER *buffer;
    UINT8 prefix[8];
    UINT8 kind;
    UINT32 prefixLength, length, hostLength = 0, ruleId = 0;
    BOOLEAN parsed = FALSE, blocked = FALSE;
    if (layer == NULL || layer->Direction != DREAMAV_WFP_OUTBOUND) return FALSE;
    if (remotePort == 53 && (protocol == 6 || protocol == 17)) {
        kind = 1; /* DNS */
    } else {
        if (protocol != 6) return FALSE;
        prefixLength = CopyPacketData(layerData, prefix, sizeof(prefix));
        if (prefixLength >= 3 && prefix[0] == 0x16 && prefix[1] == 0x03 && prefix[2] <= 0x04) {
            kind = 2; /* TLS ClientHello */
        } else if (HttpPrefix(prefix, prefixLength)) {
            kind = 3; /* HTTP request Host */
        } else {
            return FALSE;
        }
    }
    buffer = ExAllocateFromNPagedLookasideList(&g_UrlLookaside);
    if (buffer == NULL) return FALSE;
    length = CopyPacketData(layerData, buffer->Payload, URL_INSPECT_BYTES);
    if (kind == 1) {
        if (protocol == 17) {
            parsed = ParseDnsQname(buffer->Payload, length, buffer->Host, &hostLength);
        } else if (length >= 14 &&
                   ((((UINT32)buffer->Payload[0] << 8) | buffer->Payload[1]) >= 12)) {
            parsed = ParseDnsQname(buffer->Payload + 2, length - 2, buffer->Host, &hostLength);
        }
    } else if (kind == 2) {
        parsed = ParseTlsSni(buffer->Payload, length, buffer->Host, &hostLength);
    } else {
        parsed = ParseHttpHost(buffer->Payload, length, buffer->Host, &hostLength);
    }
    if (parsed && hostLength != 0) {
        InterlockedIncrement64(&g_UrlInspected);
        if (UrlHostBlocked(table, buffer->Host, hostLength, &ruleId)) {
            LARGE_INTEGER now;
            KeQuerySystemTime(&now);
            if (kind == 1) InterlockedIncrement64(&g_UrlDnsBlocked);
            else if (kind == 2) InterlockedIncrement64(&g_UrlTlsBlocked);
            else InterlockedIncrement64(&g_UrlHttpBlocked);
            RecordUrlBlockEvent(layer, fixed, protocol, loopback, mapped, (UINT64)now.QuadPart,
                                kind, ruleId, buffer->Host, hostLength);
            blocked = TRUE;
        }
    }
    ExFreeToNPagedLookasideList(&g_UrlLookaside, buffer);
    return blocked;
}

typedef struct _HTTP_REQUEST_VIEW {
    const char *Method;
    UINT32 MethodLength;
    const char *RawUrl;
    UINT32 RawUrlLength;
    const char *Headers;
    UINT32 HeadersLength;
    const char *Body;
    UINT32 BodyLength;
    const char *Url1;
    UINT32 Url1Length;
    const char *Url2;
    UINT32 Url2Length;
} HTTP_REQUEST_VIEW;

static char HttpExploitLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static BOOLEAN HttpExploitEqualsCI(const char *text, UINT32 textLength, const char *token)
{
    UINT32 i, tokenLength = 0;
    if (text == NULL || token == NULL) return FALSE;
    while (token[tokenLength] != 0) ++tokenLength;
    if (textLength != tokenLength) return FALSE;
    for (i = 0; i < textLength; ++i) {
        if (HttpExploitLower(text[i]) != HttpExploitLower(token[i])) return FALSE;
    }
    return TRUE;
}

static BOOLEAN HttpExploitContainsCI(const char *text, UINT32 textLength, const char *token)
{
    UINT32 i, j, tokenLength = 0;
    if (text == NULL || token == NULL) return FALSE;
    while (token[tokenLength] != 0) ++tokenLength;
    if (tokenLength == 0) return TRUE;
    if (textLength < tokenLength) return FALSE;
    for (i = 0; i + tokenLength <= textLength; ++i) {
        for (j = 0; j < tokenLength; ++j) {
            if (HttpExploitLower(text[i + j]) != HttpExploitLower(token[j])) break;
        }
        if (j == tokenLength) return TRUE;
    }
    return FALSE;
}

static int HttpExploitHex(char c)
{
    c = HttpExploitLower(c);
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static UINT32 HttpExploitPercentDecode(const char *input, UINT32 inputLength,
                                       char *output, UINT32 outputCapacity)
{
    UINT32 i = 0, out = 0;
    if (output == NULL || outputCapacity == 0) return 0;
    while (i < inputLength && out + 1 < outputCapacity) {
        if (input[i] == '%' && i + 2 < inputLength) {
            const int hi = HttpExploitHex(input[i + 1]);
            const int lo = HttpExploitHex(input[i + 2]);
            if (hi >= 0 && lo >= 0) {
                output[out++] = (char)((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        output[out++] = input[i++];
    }
    output[out] = 0;
    return out;
}

static BOOLEAN HttpExploitFindHeaderEnd(const char *data, UINT32 start, UINT32 length,
                                        UINT32 *headerEnd, UINT32 *bodyStart)
{
    UINT32 i;
    for (i = start; i < length; ++i) {
        if (data[i] != '\n') continue;
        if (i + 1 < length && data[i + 1] == '\n') {
            *headerEnd = i;
            *bodyStart = i + 2;
            return TRUE;
        }
        if (i + 2 < length && data[i + 1] == '\r' && data[i + 2] == '\n') {
            *headerEnd = i;
            *bodyStart = i + 3;
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN HttpExploitParse(const char *data, UINT32 length, HTTP_STREAM_BUFFER *buf,
                                HTTP_REQUEST_VIEW *view)
{
    UINT32 i = 0, start, headerEnd = 0, bodyStart = 0;
    RtlZeroMemory(view, sizeof(*view));
    if (length < 8 || !HttpPrefix((const UINT8 *)data, length)) return FALSE;
    while (i < length && data[i] != ' ' && data[i] != '\t' &&
           data[i] != '\r' && data[i] != '\n') ++i;
    if (i == 0 || i >= length) return FALSE;
    view->Method = data;
    view->MethodLength = i;
    while (i < length && (data[i] == ' ' || data[i] == '\t')) ++i;
    start = i;
    while (i < length && data[i] != ' ' && data[i] != '\t' &&
           data[i] != '\r' && data[i] != '\n') ++i;
    if (i == start) return FALSE;
    view->RawUrl = data + start;
    view->RawUrlLength = i - start;
    if (view->RawUrlLength > HTTP_EXPLOIT_URL_BYTES - 1) {
        view->RawUrlLength = HTTP_EXPLOIT_URL_BYTES - 1;
    }
    view->Url1Length = HttpExploitPercentDecode(view->RawUrl, view->RawUrlLength,
                                                 buf->Url1, HTTP_EXPLOIT_URL_BYTES);
    view->Url1 = buf->Url1;
    view->Url2Length = HttpExploitPercentDecode(buf->Url1, view->Url1Length,
                                                 buf->Url2, HTTP_EXPLOIT_URL_BYTES);
    view->Url2 = buf->Url2;
    while (i < length && data[i] != '\n') ++i;
    if (i < length) ++i;
    start = i;
    if (HttpExploitFindHeaderEnd(data, start, length, &headerEnd, &bodyStart)) {
        view->Headers = data + start;
        view->HeadersLength = headerEnd >= start ? headerEnd - start : 0;
        view->Body = data + bodyStart;
        view->BodyLength = length > bodyStart ? length - bodyStart : 0;
    } else {
        view->Headers = data + start;
        view->HeadersLength = length > start ? length - start : 0;
        view->Body = data + length;
        view->BodyLength = 0;
    }
    return TRUE;
}

static BOOLEAN HttpExploitUrlHas(const HTTP_REQUEST_VIEW *view, const char *token)
{
    return HttpExploitContainsCI(view->RawUrl, view->RawUrlLength, token) ||
           HttpExploitContainsCI(view->Url1, view->Url1Length, token) ||
           HttpExploitContainsCI(view->Url2, view->Url2Length, token);
}

static BOOLEAN HttpExploitAllHas(const HTTP_REQUEST_VIEW *view, const char *token)
{
    return HttpExploitUrlHas(view, token) ||
           HttpExploitContainsCI(view->Headers, view->HeadersLength, token) ||
           HttpExploitContainsCI(view->Body, view->BodyLength, token);
}

static BOOLEAN HttpExploitHeaderNamePresent(const HTTP_REQUEST_VIEW *view, const char *token)
{
    UINT32 i = 0;
    while (i < view->HeadersLength) {
        UINT32 lineStart = i, lineEnd, colon;
        while (i < view->HeadersLength && view->Headers[i] != '\n') ++i;
        lineEnd = i;
        if (lineEnd > lineStart && view->Headers[lineEnd - 1] == '\r') --lineEnd;
        for (colon = lineStart; colon < lineEnd && view->Headers[colon] != ':'; ++colon) {}
        if (colon < lineEnd) {
            UINT32 nameStart = lineStart;
            while (nameStart < colon && (view->Headers[nameStart] == ' ' ||
                                         view->Headers[nameStart] == '\t')) ++nameStart;
            if (HttpExploitEqualsCI(view->Headers + nameStart, colon - nameStart, token)) {
                return TRUE;
            }
        }
        if (i < view->HeadersLength) ++i;
    }
    return FALSE;
}

static BOOLEAN HttpExploitRuleMatches(const HTTP_REQUEST_VIEW *view,
                                      const HTTP_EXPLOIT_RULE *rule)
{
    UINT16 i;
    if (rule->Method != NULL && rule->Method[0] != 0 &&
        !HttpExploitEqualsCI(view->Method, view->MethodLength, rule->Method)) {
        return FALSE;
    }
    if (rule->RawUrlAnyCount != 0) {
        BOOLEAN hit = FALSE;
        for (i = 0; i < rule->RawUrlAnyCount; ++i) {
            if (HttpExploitContainsCI(view->RawUrl, view->RawUrlLength,
                                      rule->RawUrlAny[i])) {
                hit = TRUE;
                break;
            }
        }
        if (!hit) return FALSE;
    }
    for (i = 0; i < rule->UrlAllCount; ++i) {
        if (!HttpExploitUrlHas(view, rule->UrlAll[i])) return FALSE;
    }
    if (rule->UrlAnyCount != 0) {
        BOOLEAN hit = FALSE;
        for (i = 0; i < rule->UrlAnyCount; ++i) {
            if (HttpExploitUrlHas(view, rule->UrlAny[i])) {
                hit = TRUE;
                break;
            }
        }
        if (!hit) return FALSE;
    }
    for (i = 0; i < rule->AllAnyCount; ++i) {
        if (!HttpExploitAllHas(view, rule->AllAny[i])) return FALSE;
    }
    if (rule->AnyOfCount != 0) {
        BOOLEAN hit = FALSE;
        for (i = 0; i < rule->AnyOfCount; ++i) {
            if (HttpExploitAllHas(view, rule->AnyOf[i])) {
                hit = TRUE;
                break;
            }
        }
        if (!hit) return FALSE;
    }
    if (rule->HeaderAnyCount != 0) {
        BOOLEAN hit = FALSE;
        for (i = 0; i < rule->HeaderAnyCount; ++i) {
            if (HttpExploitHeaderNamePresent(view, rule->HeaderAny[i])) {
                hit = TRUE;
                break;
            }
        }
        if (!hit) return FALSE;
    }
    if (rule->HeaderValueAnyCount != 0) {
        BOOLEAN hit = FALSE;
        for (i = 0; i < rule->HeaderValueAnyCount; ++i) {
            if (HttpExploitContainsCI(view->Headers, view->HeadersLength,
                                      rule->HeaderValueAny[i])) {
                hit = TRUE;
                break;
            }
        }
        if (!hit) return FALSE;
    }
    return TRUE;
}

static BOOLEAN HttpExploitFindRule(const HTTP_STREAM_BUFFER *buf,
                                   const HTTP_REQUEST_VIEW *view,
                                   UINT32 *ruleIndex,
                                   const HTTP_EXPLOIT_RULE **matchedRule)
{
    UINT32 i;
    UNREFERENCED_PARAMETER(buf);
    for (i = 0; i < HTTP_EXPLOIT_RULE_COUNT; ++i) {
        if (HttpExploitRuleMatches(view, &g_HttpExploitRules[i])) {
            *ruleIndex = i + 1;
            *matchedRule = &g_HttpExploitRules[i];
            return TRUE;
        }
    }
    return FALSE;
}

static VOID RecordStreamExploitEvent(const STREAM_LAYER *layer,
                                     const FWPS_INCOMING_VALUES0 *fixed,
                                     UINT32 ruleIndex,
                                     const HTTP_EXPLOIT_RULE *rule)
{
    DREAMAV_WFP_EVENT event;
    const FWPS_INCOMING_VALUE0 *values = fixed->incomingValue;
    LARGE_INTEGER now;
    UINT32 idLength = 0, appBytes;
    while (rule->Id[idLength] != 0) ++idLength;
    appBytes = idLength > DREAMAV_WFP_EVENT_APP_ID_BYTES ?
               DREAMAV_WFP_EVENT_APP_ID_BYTES : idLength;
    KeQuerySystemTime(&now);
    RtlZeroMemory(&event, sizeof(event));
    event.Size = sizeof(event);
    event.RuleId = ruleIndex;
    event.Flags = DREAMAV_WFP_EVENT_FLAG_URL_FILTER | DREAMAV_WFP_EVENT_FLAG_URL_HTTP |
                  DREAMAV_WFP_EVENT_FLAG_HTTP_EXPLOIT;
    event.Direction = DREAMAV_WFP_OUTBOUND;
    event.Action = DREAMAV_WFP_BLOCK;
    event.Family = layer->Family;
    event.Protocol = 6;
    event.Time = (UINT64)now.QuadPart;
    event.ProcessId = 0;
    CaptureAddress(layer->Family, FALSE, &values[layer->LocalAddress].value,
                   event.LocalAddress);
    CaptureAddress(layer->Family, FALSE, &values[layer->RemoteAddress].value,
                   event.RemoteAddress);
    if (values[layer->LocalPort].value.type == FWP_UINT16) {
        event.LocalPort = values[layer->LocalPort].value.uint16;
    }
    if (values[layer->RemotePort].value.type == FWP_UINT16) {
        event.RemotePort = values[layer->RemotePort].value.uint16;
    }
    event.AppIdBytes = appBytes;
    event.AppIdTotal = idLength;
    RtlCopyMemory(event.AppId, rule->Id, appBytes);
    PushEvent(&event);
}

static VOID NTAPI StreamClassify(const FWPS_INCOMING_VALUES0 *fixed,
                                 const FWPS_INCOMING_METADATA_VALUES0 *meta, VOID *layerData,
                                 const FWPS_FILTER0 *filter, UINT64 flowContext,
                                 FWPS_CLASSIFY_OUT0 *out)
{
    FWPS_STREAM_CALLOUT_IO_PACKET0 *ioPacket = (FWPS_STREAM_CALLOUT_IO_PACKET0 *)layerData;
    FWPS_STREAM_DATA0 *stream;
    const STREAM_LAYER *layer = NULL;
    HTTP_STREAM_BUFFER *buffer;
    HTTP_REQUEST_VIEW view;
    SIZE_T copied = 0, toCopy;
    UINT32 i, ruleIndex = 0;
    const HTTP_EXPLOIT_RULE *rule = NULL;
    UNREFERENCED_PARAMETER(meta);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    if (out == NULL) return;
    if (fixed == NULL) return;
    /* 没有修改判定结果的权限时不得改写 actionType/streamAction，直接让上层裁决。 */
    if ((out->rights & FWPS_RIGHT_ACTION_WRITE) == 0) return;
    out->actionType = FWP_ACTION_PERMIT;
    if (ioPacket == NULL) return;
    ioPacket->streamAction = FWPS_STREAM_ACTION_NONE;
    ioPacket->countBytesRequired = 0;
    ioPacket->countBytesEnforced = 0;
    if (ioPacket->streamData == NULL) return;
    stream = ioPacket->streamData;
    if ((stream->flags & FWPS_STREAM_FLAG_SEND) == 0 ||
        (stream->flags & (FWPS_STREAM_FLAG_SEND_ABORT |
                          FWPS_STREAM_FLAG_SEND_DISCONNECT)) != 0 ||
        stream->dataLength == 0) {
        return;
    }
    for (i = 0; i < RTL_NUMBER_OF(g_StreamLayers); ++i) {
        if (g_StreamLayers[i].Id == fixed->layerId) {
            layer = &g_StreamLayers[i];
            break;
        }
    }
    if (layer == NULL || fixed->valueCount <= layer->RemotePort) {
        return;
    }
    if (!ExAcquireRundownProtection(&g_ClassifyRundown)) return;
    if (!g_StreamLookasideReady) {
        ExReleaseRundownProtection(&g_ClassifyRundown);
        return;
    }
    buffer = ExAllocateFromNPagedLookasideList(&g_StreamLookaside);
    if (buffer != NULL) {
        toCopy = stream->dataLength > HTTP_EXPLOIT_INSPECT_BYTES ?
                 HTTP_EXPLOIT_INSPECT_BYTES : stream->dataLength;
        FwpsCopyStreamDataToBuffer0(stream, buffer->Data, toCopy, &copied);
        if (copied != 0) {
            if (copied > HTTP_EXPLOIT_INSPECT_BYTES) copied = HTTP_EXPLOIT_INSPECT_BYTES;
            buffer->Data[copied] = 0;
            if (HttpExploitParse(buffer->Data, (UINT32)copied, buffer, &view)) {
                InterlockedIncrement64(&g_HttpStreamInspected);
                if (HttpExploitFindRule(buffer, &view, &ruleIndex, &rule)) {
                    InterlockedIncrement64(&g_HttpStreamBlocked);
                    InterlockedIncrement64(&g_UrlHttpBlocked);
                    RecordStreamExploitEvent(layer, fixed, ruleIndex, rule);
                    out->actionType = FWP_ACTION_BLOCK;
                    out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                    ioPacket->streamAction = FWPS_STREAM_ACTION_DROP_CONNECTION;
                    ioPacket->countBytesEnforced = stream->dataLength;
                }
            }
        }
        ExFreeToNPagedLookasideList(&g_StreamLookaside, buffer);
    }
    ExReleaseRundownProtection(&g_ClassifyRundown);
}

static VOID NTAPI PacketClassify(const FWPS_INCOMING_VALUES0 *fixed,
                                 const FWPS_INCOMING_METADATA_VALUES0 *meta, VOID *layerData,
                                 const FWPS_FILTER0 *filter, UINT64 flowContext,
                                 FWPS_CLASSIFY_OUT0 *out)
{
    const PACKET_LAYER *layer = NULL;
    RULE_TABLE *table;
    UINT32 i;
    UNREFERENCED_PARAMETER(meta);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    if (!ExAcquireRundownProtection(&g_ClassifyRundown)) {
        if (out->rights & FWPS_RIGHT_ACTION_WRITE) out->actionType = FWP_ACTION_CONTINUE;
        return;
    }
    InterlockedIncrement64(&g_Classified);
    if (!(out->rights & FWPS_RIGHT_ACTION_WRITE)) {
        InterlockedIncrement64(&g_NoActionRight);
        goto done;
    }
    out->actionType = FWP_ACTION_CONTINUE;
    for (i = 0; i < RTL_NUMBER_OF(g_PacketLayers); ++i) {
        if (g_PacketLayers[i].Id == fixed->layerId) {
            layer = &g_PacketLayers[i];
            break;
        }
    }
    if (layer != NULL && fixed->valueCount > layer->Flags) {
        const FWPS_INCOMING_VALUE0 *values = fixed->incomingValue;
        const FWP_VALUE0 *protocolValue = &values[layer->Protocol].value;
        if (protocolValue->type == FWP_UINT8) {
            const UINT8 protocol = protocolValue->uint8;
            const FWP_VALUE0 *flags = &values[layer->Flags].value;
            const BOOLEAN loopback = flags->type == FWP_UINT32 &&
                                     (flags->uint32 & FWP_CONDITION_FLAG_IS_LOOPBACK) != 0;
            const BOOLEAN mapped = layer->Family == 6 &&
                                   IsV4Mapped(&values[layer->RemoteAddress].value);
            if (layer->Direction == DREAMAV_WFP_OUTBOUND && (protocol == 6 || protocol == 17) &&
                InterlockedCompareExchange(&g_UrlActive, 0, 0) != 0) {
                URL_TABLE *urlTable = ReferenceUrlTable();
                if (urlTable != NULL) {
                    UINT16 remotePort = 0;
                    if (values[layer->RemotePort].value.type == FWP_UINT16) {
                        remotePort = values[layer->RemotePort].value.uint16;
                    }
                    if (UrlInspectPacket(urlTable, layer, layerData, fixed, protocol, remotePort,
                                         loopback, mapped)) {
                        out->actionType = FWP_ACTION_BLOCK;
                        out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                    }
                    ExReleaseRundownProtection(&urlTable->References);
                }
            }
            if (out->actionType != FWP_ACTION_BLOCK) {
                LARGE_INTEGER now;
                table = ReferenceTable();
                if (table != NULL) {
                    KeQuerySystemTime(&now);
                    for (i = 0; i < table->Count; ++i) {
                        const DREAMAV_WFP_RULE *rule = &table->Entries[table->Order[i]].Rule;
                        if (!PacketMatchesRule(rule, layer, fixed, protocol, loopback, mapped)) continue;
                        InterlockedIncrement64(&g_Matched);
                        InterlockedIncrement64(&table->Entries[table->Order[i]].Matches);
                        if (rule->Action == DREAMAV_WFP_BLOCK) {
                            out->actionType = FWP_ACTION_BLOCK;
                            out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                            RecordPacketBlockEvent(rule, layer, fixed, protocol, loopback, mapped,
                                                   (UINT64)now.QuadPart);
                        }
                        break;
                    }
                    ExReleaseRundownProtection(&table->References);
                }
            }
        }
    }
    if (out->actionType == FWP_ACTION_BLOCK) InterlockedIncrement64(&g_Blocked);
    else InterlockedIncrement64(&g_Continued);
done:
    ExReleaseRundownProtection(&g_ClassifyRundown);
}

static NTSTATUS NTAPI Notify(FWPS_CALLOUT_NOTIFY_TYPE type, const GUID *key, FWPS_FILTER0 *filter)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static NTSTATUS RegisterLayerCallout(_In_ const GUID *layerKey, _In_ const GUID *calloutKey,
                                     _In_ FWPS_CALLOUT_CLASSIFY_FN0 classifyFn,
                                     _In_opt_ FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0 flowDeleteFn,
                                     _In_ PCWSTR calloutName, _In_ PCWSTR filterName,
                                     _Out_ UINT32 *calloutId, _Out_ UINT64 *filterId)
{
    FWPS_CALLOUT0 runtime = {0};
    FWPM_CALLOUT0 callout = {0};
    FWPM_FILTER0 filter = {0};
    NTSTATUS status;
    runtime.calloutKey = *calloutKey;
    runtime.classifyFn = classifyFn;
    runtime.notifyFn = Notify;
    runtime.flowDeleteFn = flowDeleteFn;
    status = FwpsCalloutRegister0(g_Device, &runtime, calloutId);
    if (!NT_SUCCESS(status)) return status;
    callout.calloutKey = runtime.calloutKey;
    callout.applicableLayer = *layerKey;
    callout.providerKey = &g_Provider;
    callout.displayData.name = (PWSTR)calloutName;
    status = FwpmCalloutAdd0(g_Engine, &callout, NULL, NULL);
    if (!NT_SUCCESS(status)) return status;
    filter.providerKey = &g_Provider;
    filter.layerKey = callout.applicableLayer;
    filter.subLayerKey = g_Sublayer;
    filter.displayData.name = (PWSTR)filterName;
    filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
    filter.action.calloutKey = runtime.calloutKey;
    filter.flags = FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED;
    filter.weight.type = FWP_EMPTY;
    return FwpmFilterAdd0(g_Engine, &filter, NULL, filterId);
}

static NTSTATUS StartEngine(VOID)
{
    FWPM_SESSION0 session = {0};
    FWPM_PROVIDER0 provider = {0};
    FWPM_SUBLAYER0 sublayer = {0};
    NTSTATUS status;
    UINT32 i;
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = L"DreamAV WFP";
    session.txnWaitTimeoutInMSec = 5000;
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_Engine);
    if (!NT_SUCCESS(status)) return status;
    status = FwpmTransactionBegin0(g_Engine, 0);
    if (!NT_SUCCESS(status)) return status;
    provider.providerKey = g_Provider;
    provider.displayData.name = L"DreamAV";
    status = FwpmProviderAdd0(g_Engine, &provider, NULL);
    if (!NT_SUCCESS(status)) goto abort;
    sublayer.subLayerKey = g_Sublayer;
    sublayer.providerKey = &g_Provider;
    sublayer.displayData.name = L"DreamAV rules";
    /* Respect the universal sublayer. A DreamAV allow is just CONTINUE. */
    sublayer.weight = 0x8000;
    status = FwpmSubLayerAdd0(g_Engine, &sublayer, NULL);
    if (!NT_SUCCESS(status)) goto abort;
    for (i = 0; i < RTL_NUMBER_OF(g_Layers); ++i) {
        status = RegisterLayerCallout(g_Layers[i].Key, &g_Layers[i].CalloutKey, Classify, NULL,
                                      L"DreamAV ALE callout", L"DreamAV ALE authorization",
                                      &g_CalloutIds[i], &g_FilterIds[i]);
        if (!NT_SUCCESS(status)) goto abort;
    }
    for (i = 0; i < RTL_NUMBER_OF(g_FlowLayers); ++i) {
        status = RegisterLayerCallout(g_FlowLayers[i].Key, &g_FlowLayers[i].CalloutKey,
                                      FlowClassify, FlowDelete,
                                      L"DreamAV flow containment callout",
                                      L"DreamAV flow-established tracker",
                                      &g_FlowCalloutIds[i], &g_FlowFilterIds[i]);
        if (!NT_SUCCESS(status)) goto abort;
    }
    for (i = 0; i < RTL_NUMBER_OF(g_PacketLayers); ++i) {
        status = RegisterLayerCallout(g_PacketLayers[i].Key, &g_PacketLayers[i].CalloutKey,
                                      PacketClassify, NULL,
                                      L"DreamAV per-packet filter callout",
                                      L"DreamAV per-packet policy",
                                      &g_PacketCalloutIds[i], &g_PacketFilterIds[i]);
        if (!NT_SUCCESS(status)) goto abort;
    }
    /* STREAM 层用于 HTTP 请求载荷级漏洞盾；失败不阻断基础驱动加载，卸载时仍清理已注册 callout。 */
    for (i = 0; i < RTL_NUMBER_OF(g_StreamLayers); ++i) {
        status = RegisterLayerCallout(g_StreamLayers[i].Key, &g_StreamLayers[i].CalloutKey,
                                      StreamClassify, NULL,
                                      L"DreamAV HTTP exploit stream callout",
                                      L"DreamAV HTTP exploit stream shield",
                                      &g_StreamCalloutIds[i], &g_StreamFilterIds[i]);
        if (!NT_SUCCESS(status)) {
            status = STATUS_SUCCESS;
            break;
        }
    }
    status = FwpmTransactionCommit0(g_Engine);
    if (NT_SUCCESS(status)) return status;
abort:
    (VOID)FwpmTransactionAbort0(g_Engine);
    return status;
}

static NTSTATUS EngineStatus(VOID)
{
    UINT32 i;
    for (i = 0; i < RTL_NUMBER_OF(g_Layers); ++i) {
        FWPM_FILTER0 *filter = NULL;
        NTSTATUS status = FwpmFilterGetById0(g_Engine, g_FilterIds[i], &filter);
        if (!NT_SUCCESS(status)) return status;
        status = (filter->flags & FWPM_FILTER_FLAG_DISABLED) ? STATUS_DEVICE_NOT_READY : STATUS_SUCCESS;
        FwpmFreeMemory0((VOID **)&filter);
        if (!NT_SUCCESS(status)) return status;
    }
    for (i = 0; i < RTL_NUMBER_OF(g_FlowLayers); ++i) {
        FWPM_FILTER0 *filter = NULL;
        NTSTATUS status = FwpmFilterGetById0(g_Engine, g_FlowFilterIds[i], &filter);
        if (!NT_SUCCESS(status)) return status;
        status = (filter->flags & FWPM_FILTER_FLAG_DISABLED) ? STATUS_DEVICE_NOT_READY : STATUS_SUCCESS;
        FwpmFreeMemory0((VOID **)&filter);
        if (!NT_SUCCESS(status)) return status;
    }
    for (i = 0; i < RTL_NUMBER_OF(g_PacketLayers); ++i) {
        FWPM_FILTER0 *filter = NULL;
        NTSTATUS status = FwpmFilterGetById0(g_Engine, g_PacketFilterIds[i], &filter);
        if (!NT_SUCCESS(status)) return status;
        status = (filter->flags & FWPM_FILTER_FLAG_DISABLED) ? STATUS_DEVICE_NOT_READY : STATUS_SUCCESS;
        FwpmFreeMemory0((VOID **)&filter);
        if (!NT_SUCCESS(status)) return status;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS QueryFlowStats(_Out_writes_bytes_(capacity) VOID *buffer, UINT32 capacity,
                               ULONG_PTR *written)
{
    DREAMAV_WFP_FLOW_STATS *stats = buffer;
    *written = 0;
    if (capacity < sizeof(*stats)) return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(stats, sizeof(*stats));
    stats->Size = sizeof(*stats);
    stats->Version = DREAMAV_WFP_ABI_VERSION;
    stats->Capacity = DREAMAV_WFP_MAX_TRACKED_FLOWS;
    stats->Tracked = (UINT32)InterlockedCompareExchange(&g_FlowCount, 0, 0);
    stats->Observed = ReadNoFence64(&g_FlowsObserved);
    stats->TrackedTotal = ReadNoFence64(&g_FlowsTracked);
    stats->Evicted = ReadNoFence64(&g_FlowsEvicted);
    stats->Failed = ReadNoFence64(&g_FlowsFailed);
    stats->Dropped = (UINT64)ReadNoFence64(&g_FlowsDropped);
    *written = sizeof(*stats);
    return STATUS_SUCCESS;
}

static NTSTATUS QueryTable(UINT32 code, VOID *buffer, UINT32 capacity, ULONG_PTR *written)
{
    RULE_TABLE *table = ReferenceTable();
    NTSTATUS status = STATUS_BUFFER_TOO_SMALL;
    const UINT32 count = table->Count;
    if (code == DREAMAV_WFP_GET_STATS && capacity >= sizeof(DREAMAV_WFP_STATS) + count * sizeof(DREAMAV_WFP_RULE_STATS)) {
        UINT32 i;
        DREAMAV_WFP_STATS *stats = buffer;
        DREAMAV_WFP_RULE_STATS *rows = (DREAMAV_WFP_RULE_STATS *)(stats + 1);
        stats->Size = sizeof(*stats);
        stats->Version = DREAMAV_WFP_ABI_VERSION;
        stats->Generation = table->Generation;
        stats->Classified = ReadNoFence64(&g_Classified);
        stats->Continued = ReadNoFence64(&g_Continued);
        stats->Blocked = ReadNoFence64(&g_Blocked);
        stats->NoActionRight = ReadNoFence64(&g_NoActionRight);
        stats->Matched = ReadNoFence64(&g_Matched);
        stats->Count = count;
        stats->LastSetStatus = ReadNoFence(&g_LastSetStatus);
        for (i = 0; i < count; ++i) {
            rows[i].RuleId = table->Entries[i].Rule.RuleId;
            rows[i].Reserved = 0;
            rows[i].Matches = ReadNoFence64(&table->Entries[i].Matches);
            rows[i].LastMatchFileTime = ReadNoFence64(&table->Entries[i].LastMatch);
        }
        *written = sizeof(*stats) + count * sizeof(*rows);
        status = STATUS_SUCCESS;
    } else if (code == DREAMAV_WFP_GET_RULES && capacity >= TABLE_BYTES(count, DREAMAV_WFP_RULE)) {
        UINT32 i;
        DREAMAV_WFP_TABLE_HEADER *header = buffer;
        DREAMAV_WFP_RULE *rules = (DREAMAV_WFP_RULE *)(header + 1);
        header->Size = sizeof(*header);
        header->Version = DREAMAV_WFP_ABI_VERSION;
        header->Generation = table->Generation;
        header->Count = count;
        header->Reserved = 0;
        for (i = 0; i < count; ++i) rules[i] = table->Entries[i].Rule;
        *written = TABLE_BYTES(count, DREAMAV_WFP_RULE);
        status = STATUS_SUCCESS;
    }
    ExReleaseRundownProtection(&table->References);
    return status;
}

static NTSTATUS QueryEvents(_In_ const DREAMAV_WFP_EVENT_QUERY *query,
                            _Out_writes_bytes_(capacity) VOID *buffer, UINT32 capacity,
                            ULONG_PTR *written)
{
    const DREAMAV_WFP_EVENT_QUERY local = *query;
    DREAMAV_WFP_EVENT_HEADER *header = buffer;
    DREAMAV_WFP_EVENT *events = (DREAMAV_WFP_EVENT *)(header + 1);
    UINT32 i, start, fit, limit;
    KIRQL irql;

    *written = 0;
    if (local.Size != sizeof(local) || local.Version != DREAMAV_WFP_ABI_VERSION ||
        local.Reserved != 0 || local.MaxCount > DREAMAV_WFP_MAX_EVENTS) {
        return STATUS_INVALID_PARAMETER;
    }
    if (capacity < sizeof(*header)) return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(header, sizeof(*header));
    header->Size = sizeof(*header);
    header->Version = DREAMAV_WFP_ABI_VERSION;
    header->Capacity = DREAMAV_WFP_MAX_EVENTS;
    fit = (capacity - (UINT32)sizeof(*header)) / (UINT32)sizeof(*events);
    limit = local.MaxCount == 0 ? fit : (local.MaxCount < fit ? local.MaxCount : fit);

    KeAcquireSpinLock(&g_EventLock, &irql);
    header->NextSequence = g_EventNextSequence;
    if (g_EventCount == 0) {
        header->OldestSequence = g_EventNextSequence;
    } else {
        start = (g_EventHead + DREAMAV_WFP_MAX_EVENTS - g_EventCount) &
                (DREAMAV_WFP_MAX_EVENTS - 1);
        header->OldestSequence = g_Events[start].Sequence;
        for (i = 0; i < g_EventCount && header->Count < limit; ++i) {
            const UINT32 index = (start + i) & (DREAMAV_WFP_MAX_EVENTS - 1);
            if (g_Events[index].Sequence <= local.AfterSequence) continue;
            events[header->Count] = g_Events[index];
            if (header->Count == 0) header->FirstSequence = events[0].Sequence;
            header->Count += 1;
        }
    }
    header->Dropped = g_EventDropped;
    *written = sizeof(*header) + (ULONG_PTR)header->Count * sizeof(DREAMAV_WFP_EVENT);
    KeReleaseSpinLock(&g_EventLock, irql);
    return STATUS_SUCCESS;
}

static VOID ClearEvents(VOID)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_EventLock, &irql);
    g_EventHead = 0;
    g_EventCount = 0;
    g_EventDropped = 0;
    KeReleaseSpinLock(&g_EventLock, irql);
}

static NTSTATUS Complete(_Inout_ PIRP irp, NTSTATUS status, ULONG_PTR bytes)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = bytes;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
_Dispatch_type_(IRP_MJ_CLEANUP)
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
static DRIVER_DISPATCH Dispatch;
static DRIVER_UNLOAD Unload;

_Use_decl_annotations_
static NTSTATUS Dispatch(PDEVICE_OBJECT device, PIRP irp)
{
    const IO_STACK_LOCATION *stack = IoGetCurrentIrpStackLocation(irp);
    const DREAMAV_WFP_REQUEST *request = irp->AssociatedIrp.SystemBuffer;
    const ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    const ULONG in = stack->Parameters.DeviceIoControl.InputBufferLength;
    const ULONG out = stack->Parameters.DeviceIoControl.OutputBufferLength;
    const BOOLEAN write = code == DREAMAV_WFP_SET_RULES || code == DREAMAV_WFP_CLEAR_RULES;
    ULONG_PTR bytes = 0;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(device);
    if (stack->MajorFunction == IRP_MJ_CREATE) {
        return Complete(irp, stack->FileObject->FileName.Length == 0 ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND, 0);
    }
    if (stack->MajorFunction == IRP_MJ_CLOSE || stack->MajorFunction == IRP_MJ_CLEANUP) {
        return Complete(irp, STATUS_SUCCESS, 0);
    }
    if (stack->MajorFunction != IRP_MJ_DEVICE_CONTROL) return Complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !ExAcquireRundownProtection(&g_IoRundown)) {
        return Complete(irp, STATUS_DEVICE_NOT_READY, 0);
    }
    if (in < sizeof(*request) || request == NULL) {
        status = STATUS_INVALID_PARAMETER;
    } else if (request->Version != DREAMAV_WFP_ABI_VERSION) {
        status = STATUS_REVISION_MISMATCH;
    } else if (code == DREAMAV_WFP_CLEAR_EVENTS) {
        if (in != sizeof(*request) || request->Size != sizeof(*request) || out != 0) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            ClearEvents();
            status = STATUS_SUCCESS;
        }
    } else if (code == DREAMAV_WFP_GET_EVENTS) {
        if (in != sizeof(DREAMAV_WFP_EVENT_QUERY)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = QueryEvents((const DREAMAV_WFP_EVENT_QUERY *)request,
                                 irp->AssociatedIrp.SystemBuffer, out, &bytes);
        }
    } else if (code == DREAMAV_WFP_CONTAIN_LEASE) {
        const DREAMAV_WFP_LEASE_CREATE *create = (const DREAMAV_WFP_LEASE_CREATE *)request;
        if (in != sizeof(*create) || create->Size != sizeof(*create)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (out < sizeof(DREAMAV_WFP_LEASE_RESPONSE)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = CreateLease(create, irp->AssociatedIrp.SystemBuffer);
            if (NT_SUCCESS(status)) bytes = sizeof(DREAMAV_WFP_LEASE_RESPONSE);
        }
    } else if (code == DREAMAV_WFP_RELEASE_LEASE) {
        const DREAMAV_WFP_LEASE_CONTROL *control = (const DREAMAV_WFP_LEASE_CONTROL *)request;
        if (in != sizeof(*control) || control->Size != sizeof(*control) || out != 0) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = ReleaseLease(control);
        }
    } else if (code == DREAMAV_WFP_RENEW_LEASE) {
        const DREAMAV_WFP_LEASE_CONTROL *control = (const DREAMAV_WFP_LEASE_CONTROL *)request;
        if (in != sizeof(*control) || control->Size != sizeof(*control)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (out < sizeof(DREAMAV_WFP_LEASE_RESPONSE)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = RenewLease(control, irp->AssociatedIrp.SystemBuffer);
            if (NT_SUCCESS(status)) bytes = sizeof(DREAMAV_WFP_LEASE_RESPONSE);
        }
    } else if (code == DREAMAV_WFP_GET_LEASES) {
        if (in != sizeof(*request) || request->Size != sizeof(*request)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = QueryLeases(irp->AssociatedIrp.SystemBuffer, out, &bytes);
        }
    } else if (code == DREAMAV_WFP_GET_FLOW_STATS) {
        if (in != sizeof(*request) || request->Size != sizeof(*request)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = QueryFlowStats(irp->AssociatedIrp.SystemBuffer, out, &bytes);
        }
    } else if (code == DREAMAV_WFP_GET_LOCKDOWN) {
        if (in != sizeof(*request) || request->Size != sizeof(*request)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = QueryLockdownToBuffer(irp->AssociatedIrp.SystemBuffer, out, &bytes);
        }
    } else if (code == DREAMAV_WFP_SET_LOCKDOWN) {
        const DREAMAV_WFP_LOCKDOWN_CREATE *create = (const DREAMAV_WFP_LOCKDOWN_CREATE *)request;
        if (in != sizeof(*create) || create->Size != sizeof(*create)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (out < sizeof(DREAMAV_WFP_LOCKDOWN_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = CreateLockdown(create);
            if (NT_SUCCESS(status)) {
                status = QueryLockdownToBuffer(irp->AssociatedIrp.SystemBuffer, out, &bytes);
            }
        }
    } else if (code == DREAMAV_WFP_CLEAR_LOCKDOWN) {
        if (in != sizeof(*request) || request->Size != sizeof(*request) || out != 0) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            ClearLockdown();
            status = STATUS_SUCCESS;
        }
    } else if (code == DREAMAV_WFP_GET_EGRESS_GUARD) {
        if (in != sizeof(*request) || request->Size != sizeof(*request)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = QueryEgressGuardToBuffer(irp->AssociatedIrp.SystemBuffer, out, &bytes);
        }
    } else if (code == DREAMAV_WFP_SET_EGRESS_GUARD) {
        const DREAMAV_WFP_EGRESS_GUARD_CONFIG *create =
            (const DREAMAV_WFP_EGRESS_GUARD_CONFIG *)request;
        if (in != sizeof(*create) || create->Size != sizeof(*create)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (out < sizeof(DREAMAV_WFP_EGRESS_GUARD_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            const DREAMAV_WFP_EGRESS_GUARD_CONFIG config = *create;
            status = CreateEgressGuard(&config);
            if (NT_SUCCESS(status)) {
                status = QueryEgressGuardToBuffer(irp->AssociatedIrp.SystemBuffer, out, &bytes);
            }
        }
    } else if (code == DREAMAV_WFP_CLEAR_EGRESS_GUARD) {
        if (in != sizeof(*request) || request->Size != sizeof(*request) || out != 0) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            ClearEgressGuard();
            status = STATUS_SUCCESS;
        }
    } else if (code == DREAMAV_WFP_GET_SWEEP_GUARD) {
        if (in != sizeof(*request) || request->Size != sizeof(*request)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = QuerySweepGuardToBuffer(irp->AssociatedIrp.SystemBuffer, out, &bytes);
        }
    } else if (code == DREAMAV_WFP_SET_SWEEP_GUARD) {
        const DREAMAV_WFP_SWEEP_GUARD_CONFIG *create =
            (const DREAMAV_WFP_SWEEP_GUARD_CONFIG *)request;
        if (in != sizeof(*create) || create->Size != sizeof(*create)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (out < sizeof(DREAMAV_WFP_SWEEP_GUARD_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            const DREAMAV_WFP_SWEEP_GUARD_CONFIG config = *create;
            status = CreateSweepGuard(&config);
            if (NT_SUCCESS(status)) {
                status = QuerySweepGuardToBuffer(irp->AssociatedIrp.SystemBuffer, out, &bytes);
            }
        }
    } else if (code == DREAMAV_WFP_CLEAR_SWEEP_GUARD) {
        if (in != sizeof(*request) || request->Size != sizeof(*request) || out != 0) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            ClearSweepGuard();
            status = STATUS_SUCCESS;
        }
    } else if (code == DREAMAV_WFP_GET_PORT_SCAN_GUARD) {
        if (in != sizeof(*request) || request->Size != sizeof(*request)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = QueryPortScanGuardToBuffer(irp->AssociatedIrp.SystemBuffer, out, &bytes);
        }
    } else if (code == DREAMAV_WFP_SET_PORT_SCAN_GUARD) {
        const DREAMAV_WFP_PORT_SCAN_GUARD_CONFIG *create =
            (const DREAMAV_WFP_PORT_SCAN_GUARD_CONFIG *)request;
        if (in != sizeof(*create) || create->Size != sizeof(*create)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (out < sizeof(DREAMAV_WFP_PORT_SCAN_GUARD_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = CreatePortScanGuard(create);
            if (NT_SUCCESS(status)) {
                status = QueryPortScanGuardToBuffer(irp->AssociatedIrp.SystemBuffer, out, &bytes);
            }
        }
    } else if (code == DREAMAV_WFP_CLEAR_PORT_SCAN_GUARD) {
        if (in != sizeof(*request) || request->Size != sizeof(*request) || out != 0) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            ClearPortScanGuard();
            status = STATUS_SUCCESS;
        }
    } else if (code == DREAMAV_WFP_GET_URL_FILTER) {
        if (in != sizeof(*request) || request->Size != sizeof(*request)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = QueryUrlFilterToBuffer(irp->AssociatedIrp.SystemBuffer, out, &bytes);
        }
    } else if (code == DREAMAV_WFP_SET_URL_FILTER) {
        const DREAMAV_WFP_URL_FILTER_HEADER *header =
            (const DREAMAV_WFP_URL_FILTER_HEADER *)request;
        if (in < sizeof(*header) || header->Size != sizeof(*header) ||
            header->Version != DREAMAV_WFP_ABI_VERSION ||
            header->Reserved != 0 || header->Count > DREAMAV_WFP_MAX_URL_DOMAINS ||
            out < sizeof(DREAMAV_WFP_URL_FILTER_STATUS) ||
            in != sizeof(*header) + (SIZE_T)header->Count * sizeof(DREAMAV_WFP_URL_ENTRY)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = ReplaceUrlFilter(header,
                                      (const DREAMAV_WFP_URL_ENTRY *)(header + 1));
            if (NT_SUCCESS(status)) {
                status = QueryUrlFilterToBuffer(irp->AssociatedIrp.SystemBuffer, out, &bytes);
            }
        }
    } else if (code == DREAMAV_WFP_CLEAR_URL_FILTER) {
        if (in != sizeof(*request) || request->Size != sizeof(*request)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (out < sizeof(DREAMAV_WFP_URL_FILTER_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = ClearUrlFilter();
            if (NT_SUCCESS(status)) {
                status = QueryUrlFilterToBuffer(irp->AssociatedIrp.SystemBuffer, out, &bytes);
            }
        }
    } else if (write) {
        const DREAMAV_WFP_TABLE_HEADER *header = (const DREAMAV_WFP_TABLE_HEADER *)request;
        if (in < sizeof(*header) || header->Size != sizeof(*header) || header->Reserved != 0 ||
            header->Count > DREAMAV_WFP_MAX_RULES || out != 0 ||
            (code == DREAMAV_WFP_CLEAR_RULES && header->Count != 0) ||
            in != TABLE_BYTES(header->Count, DREAMAV_WFP_RULE)) {
            status = STATUS_INVALID_PARAMETER;
        } else if (header->Count != 0 && !NT_SUCCESS(EngineStatus())) {
            status = STATUS_DEVICE_NOT_READY;
        } else {
            status = ReplaceRules(header, (const DREAMAV_WFP_RULE *)(header + 1));
        }
    } else if (in != sizeof(*request) || request->Size != sizeof(*request)) {
        status = STATUS_INVALID_PARAMETER;
    } else if (code == DREAMAV_WFP_GET_VERSION && out >= sizeof(DREAMAV_WFP_VERSION)) {
        DREAMAV_WFP_VERSION *version = irp->AssociatedIrp.SystemBuffer;
        version->Size = sizeof(*version);
        version->Version = DREAMAV_WFP_ABI_VERSION;
        version->DriverVersion = DREAMAV_WFP_DRIVER_VERSION;
        version->MaxRules = DREAMAV_WFP_MAX_RULES;
        version->EngineStatus = EngineStatus();
        version->Flags = DREAMAV_WFP_CAP_POLICY | DREAMAV_WFP_CAP_EVENTS | DREAMAV_WFP_CAP_LEASES |
                         DREAMAV_WFP_CAP_FLOW_EVICT | DREAMAV_WFP_CAP_LOCKDOWN |
                         DREAMAV_WFP_CAP_EGRESS_GUARD | DREAMAV_WFP_CAP_SWEEP_GUARD |
                         DREAMAV_WFP_CAP_PORT_SCAN_GUARD |
                         DREAMAV_WFP_CAP_PACKET_FILTER | DREAMAV_WFP_CAP_POLICY_EVICT |
                         DREAMAV_WFP_CAP_URL_FILTER |
                         (NT_SUCCESS(version->EngineStatus) ? DREAMAV_WFP_READY : 0);
        bytes = sizeof(*version);
        status = STATUS_SUCCESS;
    } else if (code == DREAMAV_WFP_GET_VERSION) {
        status = STATUS_BUFFER_TOO_SMALL;
    } else if (code == DREAMAV_WFP_GET_STATS || code == DREAMAV_WFP_GET_RULES) {
        status = QueryTable(code, irp->AssociatedIrp.SystemBuffer, out, &bytes);
    } else {
        status = STATUS_INVALID_DEVICE_REQUEST;
    }
    if (write && !NT_SUCCESS(status)) InterlockedExchange(&g_LastSetStatus, status);
    ExReleaseRundownProtection(&g_IoRundown);
    return Complete(irp, status, bytes);
}

static VOID RemoveAllFlowContexts(VOID)
{
    FLOW_CONTEXT **batch;
    UINT32 count = 0, i;
    KIRQL irql;
    LIST_ENTRY *cursor;

    batch = ExAllocatePoolWithTag(NonPagedPoolNx,
                                  DREAMAV_WFP_MAX_TRACKED_FLOWS * sizeof(*batch), WFP_TAG);
    if (batch == NULL) return;
    KeAcquireSpinLock(&g_FlowLock, &irql);
    for (cursor = g_FlowList.Flink; cursor != &g_FlowList; cursor = cursor->Flink) {
        FLOW_CONTEXT *flow = CONTAINING_RECORD(cursor, FLOW_CONTEXT, List);
        if (flow->Deleted) continue;
        if (count >= DREAMAV_WFP_MAX_TRACKED_FLOWS) break;
        InterlockedIncrement(&flow->Refs);
        batch[count++] = flow;
    }
    KeReleaseSpinLock(&g_FlowLock, irql);
    for (i = 0; i < count; ++i) {
        FLOW_CONTEXT *flow = batch[i];
        UINT32 calloutId = FlowCalloutIdForLayer(flow->LayerId);
        if (calloutId != 0) {
            (VOID)FwpsFlowRemoveContext0(flow->FlowId, flow->LayerId, calloutId);
        }
    }
    for (i = 0; i < count; ++i) ReleaseFlow(batch[i]);
    ExFreePoolWithTag(batch, WFP_TAG);
}

static VOID FlushRemainingFlows(VOID)
{
    for (;;) {
        FLOW_CONTEXT *flow = NULL;
        KIRQL irql;
        KeAcquireSpinLock(&g_FlowLock, &irql);
        if (!IsListEmpty(&g_FlowList)) {
            flow = CONTAINING_RECORD(RemoveHeadList(&g_FlowList), FLOW_CONTEXT, List);
            flow->Deleted = 1;
            if (g_FlowCount > 0) g_FlowCount -= 1;
        }
        KeReleaseSpinLock(&g_FlowLock, irql);
        if (flow == NULL) break;
        ReleaseFlow(flow);
    }
}

_Use_decl_annotations_
static VOID Unload(PDRIVER_OBJECT driver)
{
    UINT32 i;
    UNREFERENCED_PARAMETER(driver);
    if (g_ProcessNotifyRegistered) {
        (VOID)PsSetCreateProcessNotifyRoutine(LeaseProcessNotify, TRUE);
        g_ProcessNotifyRegistered = FALSE;
    }
    ExWaitForRundownProtectionRelease(&g_LeaseRundown);
    if (g_LinkCreated) IoDeleteSymbolicLink(&g_DosName);
    ExWaitForRundownProtectionRelease(&g_IoRundown);
    if (g_Engine != NULL) {
        (VOID)FwpmEngineClose0(g_Engine);
        g_Engine = NULL;
    }
    /* Closing the dynamic engine removed every filter. Block new classify
     * entries and drain in-flight ones before touching flow contexts. */
    ExWaitForRundownProtectionRelease(&g_ClassifyRundown);
    FreeUrlTable(g_UrlTable);
    g_UrlTable = NULL;
    InterlockedExchange(&g_UrlActive, 0);
    if (g_UrlLookasideReady) {
        ExDeleteNPagedLookasideList(&g_UrlLookaside);
        g_UrlLookasideReady = FALSE;
    }
    if (g_StreamLookasideReady) {
        ExDeleteNPagedLookasideList(&g_StreamLookaside);
        g_StreamLookasideReady = FALSE;
    }
    RemoveAllFlowContexts();
    /* FlowDelete callbacks take g_FlowRundown; drain them (later callbacks
     * fail the acquisition and leave cleanup to FlushRemainingFlows). */
    ExWaitForRundownProtectionRelease(&g_FlowRundown);
    FlushRemainingFlows();
    for (i = 0; i < RTL_NUMBER_OF(g_CalloutIds); ++i) {
        if (g_CalloutIds[i] != 0) {
            NTSTATUS status;
            do {
                LARGE_INTEGER retry;
                status = FwpsCalloutUnregisterById0(g_CalloutIds[i]);
                if (NT_SUCCESS(status) || status == STATUS_FWP_CALLOUT_NOT_FOUND) break;
                // Returning with a registered callback would leave a dangling code pointer.
                retry.QuadPart = -1000000;
                KeDelayExecutionThread(KernelMode, FALSE, &retry);
            } while (TRUE);
        }
    }
    for (i = 0; i < RTL_NUMBER_OF(g_FlowCalloutIds); ++i) {
        if (g_FlowCalloutIds[i] != 0) {
            NTSTATUS status;
            do {
                LARGE_INTEGER retry;
                status = FwpsCalloutUnregisterById0(g_FlowCalloutIds[i]);
                if (NT_SUCCESS(status) || status == STATUS_FWP_CALLOUT_NOT_FOUND) break;
                retry.QuadPart = -1000000;
                KeDelayExecutionThread(KernelMode, FALSE, &retry);
            } while (TRUE);
        }
    }
    for (i = 0; i < RTL_NUMBER_OF(g_PacketCalloutIds); ++i) {
        if (g_PacketCalloutIds[i] != 0) {
            NTSTATUS status;
            do {
                LARGE_INTEGER retry;
                status = FwpsCalloutUnregisterById0(g_PacketCalloutIds[i]);
                if (NT_SUCCESS(status) || status == STATUS_FWP_CALLOUT_NOT_FOUND) break;
                retry.QuadPart = -1000000;
                KeDelayExecutionThread(KernelMode, FALSE, &retry);
            } while (TRUE);
        }
    }
    for (i = 0; i < RTL_NUMBER_OF(g_StreamCalloutIds); ++i) {
        if (g_StreamCalloutIds[i] != 0) {
            NTSTATUS status;
            do {
                LARGE_INTEGER retry;
                status = FwpsCalloutUnregisterById0(g_StreamCalloutIds[i]);
                if (NT_SUCCESS(status) || status == STATUS_FWP_CALLOUT_NOT_FOUND) break;
                retry.QuadPart = -1000000;
                KeDelayExecutionThread(KernelMode, FALSE, &retry);
            } while (TRUE);
        }
    }
    FreeTable(g_Table);
    g_Table = NULL;
    if (g_Leases != NULL) {
        ExFreePoolWithTag(g_Leases, WFP_TAG);
        g_Leases = NULL;
    }
    if (g_Device != NULL) IoDeleteDevice(g_Device);
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT driver, _In_ PUNICODE_STRING registryPath)
{
    NTSTATUS status;
    UNREFERENCED_PARAMETER(registryPath);
    KeInitializeSpinLock(&g_TableLock);
    KeInitializeSpinLock(&g_UrlLock);
    KeInitializeSpinLock(&g_EventLock);
    KeInitializeSpinLock(&g_LeaseLock);
    KeInitializeSpinLock(&g_FlowLock);
    KeInitializeSpinLock(&g_LockdownLock);
    KeInitializeSpinLock(&g_EgressLock);
    KeInitializeSpinLock(&g_SweepLock);
    KeInitializeSpinLock(&g_PortScanLock);
    RtlZeroMemory(&g_Lockdown, sizeof(g_Lockdown));
    InterlockedExchange(&g_LockdownActive, 0);
    RtlZeroMemory(&g_Egress, sizeof(g_Egress));
    RtlZeroMemory(g_EgressBuckets, sizeof(g_EgressBuckets));
    InterlockedExchange(&g_EgressActive, 0);
    InterlockedExchange(&g_EgressEpoch, 0);
    EgressGuardResetCounters();
    RtlZeroMemory(&g_Sweep, sizeof(g_Sweep));
    RtlZeroMemory(g_SweepBuckets, sizeof(g_SweepBuckets));
    InterlockedExchange(&g_SweepActive, 0);
    InterlockedExchange(&g_SweepEpoch, 0);
    SweepGuardResetCounters();
    RtlZeroMemory(&g_PortScan, sizeof(g_PortScan));
    RtlZeroMemory(g_PortScanBuckets, sizeof(g_PortScanBuckets));
    InterlockedExchange(&g_PortScanActive, 0);
    InterlockedExchange(&g_PortScanEpoch, 0);
    PortScanGuardResetCounters();
    InitializeListHead(&g_FlowList);
    ExInitializeRundownProtection(&g_LeaseRundown);
    ExInitializeRundownProtection(&g_FlowRundown);
    KeInitializeMutex(&g_UpdateLock, 0);
    g_EventNextSequence = 1;
    g_LeaseNextId = DREAMAV_WFP_LEASE_ID_START;
    ExInitializeRundownProtection(&g_ClassifyRundown);
    ExInitializeRundownProtection(&g_IoRundown);
    g_Table = ExAllocatePoolWithTag(NonPagedPoolNx, FIELD_OFFSET(RULE_TABLE, Entries), WFP_TAG);
    if (g_Table == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(g_Table, FIELD_OFFSET(RULE_TABLE, Entries));
    ExInitializeRundownProtection(&g_Table->References);
    g_Leases = ExAllocatePoolWithTag(NonPagedPoolNx,
                                     DREAMAV_WFP_MAX_LEASES * sizeof(LEASE_ENTRY), WFP_TAG);
    if (g_Leases == NULL) {
        FreeTable(g_Table);
        g_Table = NULL;
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_Leases, DREAMAV_WFP_MAX_LEASES * sizeof(LEASE_ENTRY));
    g_UrlTable = ExAllocatePoolWithTag(NonPagedPoolNx, FIELD_OFFSET(URL_TABLE, Entries), WFP_TAG);
    if (g_UrlTable == NULL) {
        ExFreePoolWithTag(g_Leases, WFP_TAG);
        g_Leases = NULL;
        FreeTable(g_Table);
        g_Table = NULL;
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_UrlTable, FIELD_OFFSET(URL_TABLE, Entries));
    ExInitializeRundownProtection(&g_UrlTable->References);
    InterlockedExchange(&g_UrlActive, 0);
    ExInitializeNPagedLookasideList(&g_UrlLookaside, NULL, NULL, POOL_NX_ALLOCATION,
                                    sizeof(URL_PACKET_BUFFER), WFP_TAG, 16);
    g_UrlLookasideReady = TRUE;
    ExInitializeNPagedLookasideList(&g_StreamLookaside, NULL, NULL, POOL_NX_ALLOCATION,
                                    sizeof(HTTP_STREAM_BUFFER), WFP_TAG, 8);
    g_StreamLookasideReady = TRUE;
    driver->MajorFunction[IRP_MJ_CREATE] = Dispatch;
    driver->MajorFunction[IRP_MJ_CLOSE] = Dispatch;
    driver->MajorFunction[IRP_MJ_CLEANUP] = Dispatch;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Dispatch;
    driver->DriverUnload = Unload;
    status = IoCreateDeviceSecure(driver, 0, &g_DeviceName, FILE_DEVICE_NETWORK, FILE_DEVICE_SECURE_OPEN,
                                  FALSE, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, &g_DeviceClass, &g_Device);
    if (NT_SUCCESS(status)) status = StartEngine();
    if (NT_SUCCESS(status)) {
        status = IoCreateSymbolicLink(&g_DosName, &g_DeviceName);
        g_LinkCreated = NT_SUCCESS(status);
    }
    if (NT_SUCCESS(status)) {
        status = PsSetCreateProcessNotifyRoutine(LeaseProcessNotify, FALSE);
        if (NT_SUCCESS(status)) g_ProcessNotifyRegistered = TRUE;
    }
    if (!NT_SUCCESS(status)) {
        Unload(driver);
        return status;
    }
    g_Device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
