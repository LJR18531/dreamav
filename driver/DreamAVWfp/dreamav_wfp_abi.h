#pragma once

#define DREAMAV_WFP_ABI_VERSION 2u
#define DREAMAV_WFP_DRIVER_VERSION 0x00020000u
#define DREAMAV_WFP_MAX_RULES 4096u
#define DREAMAV_WFP_MAX_APP_ID_BYTES 1040u
#define DREAMAV_WFP_MAX_EVENTS 256u
#define DREAMAV_WFP_EVENT_APP_ID_BYTES 128u
#define DREAMAV_WFP_MAX_LEASES 32u
#define DREAMAV_WFP_LEASE_APP_ID_BYTES 128u
#define DREAMAV_WFP_LEASE_TTL_MAX 86400u
#define DREAMAV_WFP_MAX_TRACKED_FLOWS 256u
#define DREAMAV_WFP_ANY_GENERATION ((UINT64)-1)
#define DREAMAV_WFP_DEVICE L"\\\\.\\Global\\DreamAVWfp"
#define DREAMAV_WFP_READY 1u
/* GET_VERSION.Flags capability bits. Older clients reject unknown bits, so an
 * old user-mode tool will ask the administrator to upgrade instead of
 * silently misreading default-deny rules. */
#define DREAMAV_WFP_CAP_POLICY 2u
#define DREAMAV_WFP_CAP_EVENTS 4u
#define DREAMAV_WFP_CAP_LEASES 8u
#define DREAMAV_WFP_CAP_FLOW_EVICT 16u
#define DREAMAV_WFP_CAP_LOCKDOWN 32u
#define DREAMAV_WFP_CAP_EGRESS_GUARD 64u
#define DREAMAV_WFP_CAP_SWEEP_GUARD 128u
#define DREAMAV_WFP_CAP_PORT_SCAN_GUARD 256u
/* 1.9.0: every-packet transport-layer enforcement for panel rules that have no
 * app/PID selector, including all-IP-protocol default deny when no program
 * allow rule exists in that direction. */
#define DREAMAV_WFP_CAP_PACKET_FILTER 512u
/* 1.9.0: replacing the rule table re-evaluates already-established tracked TCP
 * flows and aborts every flow whose first matching rule is BLOCK. */
#define DREAMAV_WFP_CAP_POLICY_EVICT 1024u
/* 2.0.0: kernel-deep malicious URL/domain filter. The driver checks a sorted
 * 64-bit domain-hash table from outbound packets for DNS queries, TLS
 * ClientHello SNI and HTTP Host and blocks the packet before it leaves. */
#define DREAMAV_WFP_CAP_URL_FILTER 2048u
#define DREAMAV_WFP_MAX_URL_DOMAINS 524288u
#define DREAMAV_WFP_URL_MAX_LENGTH 253u
#define DREAMAV_WFP_EVENT_FLAG_LOOPBACK 1u
#define DREAMAV_WFP_EVENT_FLAG_V4_MAPPED 2u
/* An already-established TCP flow was aborted by FwpsFlowAbort0 when a
 * containment lease started matching it. RuleId is the lease ID. */
#define DREAMAV_WFP_EVENT_FLAG_FLOW_EVICTED 4u
/* A network lockdown record; RuleId is DREAMAV_WFP_LOCKDOWN_ID. */
#define DREAMAV_WFP_EVENT_FLAG_LOCKDOWN 8u
/* An egress velocity guard trip/brake record; RuleId is DREAMAV_WFP_VELOCITY_ID. */
#define DREAMAV_WFP_EVENT_FLAG_VELOCITY 16u
/* An inbound sweep guard trip/brake record; RuleId is DREAMAV_WFP_SWEEP_ID. */
#define DREAMAV_WFP_EVENT_FLAG_SWEEP 32u
/* 1.8.0: event/rule provenance for the outbound port-scan guard. */
#define DREAMAV_WFP_EVENT_FLAG_PORT_SCAN 64u
/* 2.0.0: a malicious URL/domain packet blocked by the kernel URL filter.
 * RuleId is the matched database entry, AppId carries the lower-case ASCII
 * hostname (not a WFP AppId) and exactly one of the URL_DNS/TLS/HTTP bits
 * describes how the hostname was observed. */
#define DREAMAV_WFP_EVENT_FLAG_URL_FILTER 128u
#define DREAMAV_WFP_EVENT_FLAG_URL_DNS 256u
#define DREAMAV_WFP_EVENT_FLAG_URL_TLS 512u
#define DREAMAV_WFP_EVENT_FLAG_URL_HTTP 1024u
/* 2048u: WFP STREAM 层命中 HTTP 漏洞利用规则；AppId 字段承载规则/规则编号。 */
#define DREAMAV_WFP_EVENT_FLAG_HTTP_EXPLOIT 2048u

#define DREAMAV_WFP_ENABLED 0x01u
#define DREAMAV_WFP_LOCAL_ADDRESS 0x02u
#define DREAMAV_WFP_REMOTE_ADDRESS 0x04u
/*
 * MATCH_ALL marks a rule with no address, port, PID or AppId selector. It is
 * only valid for network-policy BLOCK rules and provides their default deny.
 * Family (0/4/6) and Protocol (0/TCP/UDP) may narrow the catch-all scope.
 *
 * PREFIXED interprets Reserved as two address prefix lengths (bits 0..7:
 * LocalAddress, bits 8..15: RemoteAddress). For a present address 0 denotes
 * /0 and an exact match uses 32 (IPv4) or 128 (IPv6). An unused field is zero.
 *
 * Specific BLOCK rules (including Guard) precede network-policy PERMIT,
 * network-policy MATCH_ALL BLOCK, then legacy PERMIT. PERMIT only ends this
 * driver's scan and returns CONTINUE; it never bypasses another provider.
 */
#define DREAMAV_WFP_MATCH_ALL 0x08u
#define DREAMAV_WFP_PREFIXED 0x10u
#define DREAMAV_WFP_NETWORK_POLICY 0x20u
/* 1.9.0: rule bit on a network-policy MATCH_ALL BLOCK rule that may also be
 * enforced per packet at the transport layers. It is only set by user mode
 * when the direction has no program-scoped PERMIT rule (packet layers have no
 * AppId/PID context). Explicit panel BLOCK rules with address/protocol/port
 * selectors are enforced per packet regardless of this bit. */
#define DREAMAV_WFP_PACKET_DEFAULT 0x800u
#define DREAMAV_WFP_NETWORK_ID_START 0x4e430000u
#define DREAMAV_WFP_NETWORK_ID_LIMIT 0x4e431000u
/* Kernel-managed ephemeral containment leases. Lease IDs live in a dedicated
 * range and events mark them with RULE_FLAG_LEASE so user-mode can tell them
 * apart from persistent rule-table entries. */
#define DREAMAV_WFP_LEASE_ID_START 0x4e450000u
#define DREAMAV_WFP_LEASE_ID_LIMIT 0x4e451000u
#define DREAMAV_WFP_RULE_FLAG_LEASE 0x40u
#define DREAMAV_WFP_RULE_FLAG_LOCKDOWN 0x80u
#define DREAMAV_WFP_RULE_FLAG_VELOCITY 0x100u
#define DREAMAV_WFP_RULE_FLAG_SWEEP 0x200u
#define DREAMAV_WFP_RULE_FLAG_PORT_SCAN 0x400u
#define DREAMAV_WFP_LOCKDOWN_ID 0x4e470000u
#define DREAMAV_WFP_VELOCITY_ID 0x4e480000u
#define DREAMAV_WFP_SWEEP_ID 0x4e490000u
#define DREAMAV_WFP_PORT_SCAN_ID 0x4e4a0000u
#define DREAMAV_WFP_MAX_EGRESS_PROCESSES 64u
#define DREAMAV_WFP_MAX_EGRESS_ALLOW_PIDS 32u
#define DREAMAV_WFP_MAX_EGRESS_TARGETS 16u
#define DREAMAV_WFP_EGRESS_WINDOW_MAX 60u
#define DREAMAV_WFP_EGRESS_CONNECTIONS_MAX 4096u
#define DREAMAV_WFP_EGRESS_COOLDOWN_MAX 3600u
#define DREAMAV_WFP_EGRESS_MODE_OFF 0u
#define DREAMAV_WFP_EGRESS_MODE_MONITOR 1u
#define DREAMAV_WFP_EGRESS_MODE_BRAKE 2u
#define DREAMAV_WFP_EGRESS_FLAG_EVICT 1u
#define DREAMAV_WFP_MAX_SWEEP_SOURCES 64u
#define DREAMAV_WFP_MAX_SWEEP_ALLOW_SOURCES 8u
#define DREAMAV_WFP_MAX_SWEEP_PORTS 16u
#define DREAMAV_WFP_SWEEP_WINDOW_MAX 60u
#define DREAMAV_WFP_SWEEP_CONNECTIONS_MAX 4096u
#define DREAMAV_WFP_SWEEP_COOLDOWN_MAX 3600u
#define DREAMAV_WFP_SWEEP_MODE_OFF 0u
#define DREAMAV_WFP_SWEEP_MODE_MONITOR 1u
#define DREAMAV_WFP_SWEEP_MODE_BRAKE 2u
#define DREAMAV_WFP_SWEEP_FLAG_EVICT 1u
/* Outbound port-scan guard (1.8.0): keyed by PID, counts distinct remote hosts
 * and distinct remote ports in a window. It complements the egress velocity
 * guard (connection rate + host fan-out) by catching a single compromised
 * process sweeping many ports on one host or the same service port across a
 * subnet, the classic lateral-movement precursor. Fixed 64 buckets, zero
 * classify-path allocations and epoch-invalidated flow eviction, same safety
 * model as the inbound sweep guard. */
#define DREAMAV_WFP_MAX_PORT_SCAN_PROCESSES 64u
#define DREAMAV_WFP_MAX_PORT_SCAN_ALLOW_PIDS 16u
#define DREAMAV_WFP_MAX_PORT_SCAN_HOSTS 16u
#define DREAMAV_WFP_MAX_PORT_SCAN_PORTS 32u
#define DREAMAV_WFP_PORT_SCAN_WINDOW_MAX 60u
#define DREAMAV_WFP_PORT_SCAN_COOLDOWN_MAX 3600u
#define DREAMAV_WFP_PORT_SCAN_MODE_OFF 0u
#define DREAMAV_WFP_PORT_SCAN_MODE_MONITOR 1u
#define DREAMAV_WFP_PORT_SCAN_MODE_BRAKE 2u
#define DREAMAV_WFP_PORT_SCAN_FLAG_EVICT 1u
#define DREAMAV_WFP_MAX_LOCKDOWN_ALLOW_PIDS 8u
#define DREAMAV_WFP_LEASE_OUTBOUND 1u
#define DREAMAV_WFP_LEASE_INBOUND 2u
#define DREAMAV_WFP_LEASE_BOTH 3u
#define DREAMAV_WFP_OUTBOUND 0u
#define DREAMAV_WFP_INBOUND 1u
#define DREAMAV_WFP_PERMIT 1u
#define DREAMAV_WFP_BLOCK 2u

#define DREAMAV_WFP_SET_RULES CTL_CODE(FILE_DEVICE_NETWORK, 0x800, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_CLEAR_RULES CTL_CODE(FILE_DEVICE_NETWORK, 0x801, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_GET_STATS CTL_CODE(FILE_DEVICE_NETWORK, 0x802, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_GET_VERSION CTL_CODE(FILE_DEVICE_NETWORK, 0x803, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_GET_RULES CTL_CODE(FILE_DEVICE_NETWORK, 0x804, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_GET_EVENTS CTL_CODE(FILE_DEVICE_NETWORK, 0x805, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_CLEAR_EVENTS CTL_CODE(FILE_DEVICE_NETWORK, 0x806, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_CONTAIN_LEASE CTL_CODE(FILE_DEVICE_NETWORK, 0x807, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_GET_LEASES CTL_CODE(FILE_DEVICE_NETWORK, 0x808, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_RELEASE_LEASE CTL_CODE(FILE_DEVICE_NETWORK, 0x809, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_RENEW_LEASE CTL_CODE(FILE_DEVICE_NETWORK, 0x80A, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_GET_FLOW_STATS CTL_CODE(FILE_DEVICE_NETWORK, 0x80B, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_SET_LOCKDOWN CTL_CODE(FILE_DEVICE_NETWORK, 0x80C, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_GET_LOCKDOWN CTL_CODE(FILE_DEVICE_NETWORK, 0x80D, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_CLEAR_LOCKDOWN CTL_CODE(FILE_DEVICE_NETWORK, 0x80E, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_SET_EGRESS_GUARD CTL_CODE(FILE_DEVICE_NETWORK, 0x80F, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_GET_EGRESS_GUARD CTL_CODE(FILE_DEVICE_NETWORK, 0x810, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_CLEAR_EGRESS_GUARD CTL_CODE(FILE_DEVICE_NETWORK, 0x811, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_SET_SWEEP_GUARD CTL_CODE(FILE_DEVICE_NETWORK, 0x812, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_GET_SWEEP_GUARD CTL_CODE(FILE_DEVICE_NETWORK, 0x813, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_CLEAR_SWEEP_GUARD CTL_CODE(FILE_DEVICE_NETWORK, 0x814, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_SET_PORT_SCAN_GUARD CTL_CODE(FILE_DEVICE_NETWORK, 0x815, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_GET_PORT_SCAN_GUARD CTL_CODE(FILE_DEVICE_NETWORK, 0x816, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_CLEAR_PORT_SCAN_GUARD CTL_CODE(FILE_DEVICE_NETWORK, 0x817, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_SET_URL_FILTER CTL_CODE(FILE_DEVICE_NETWORK, 0x818, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_GET_URL_FILTER CTL_CODE(FILE_DEVICE_NETWORK, 0x819, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_CLEAR_URL_FILTER CTL_CODE(FILE_DEVICE_NETWORK, 0x81A, METHOD_BUFFERED, FILE_WRITE_DATA)

#pragma pack(push, 8)
typedef struct _DREAMAV_WFP_REQUEST {
    UINT32 Size;
    UINT32 Version;
} DREAMAV_WFP_REQUEST;

typedef struct _DREAMAV_WFP_TABLE_HEADER {
    UINT32 Size;
    UINT32 Version;
    UINT32 Count;
    UINT32 Reserved;
    UINT64 Generation;
} DREAMAV_WFP_TABLE_HEADER;

/* Addresses are network-order bytes; ports are host order. AppId is the inline WFP blob. */
typedef struct _DREAMAV_WFP_RULE {
    UINT32 Size;
    UINT32 RuleId;
    UINT32 Priority;
    UINT32 Flags;
    UINT64 ProcessId;
    UINT8 LocalAddress[16];
    UINT8 RemoteAddress[16];
    UINT16 LocalPort;
    UINT16 RemotePort;
    UINT8 Family;
    UINT8 Protocol;
    UINT8 Direction;
    UINT8 Action;
    UINT32 AppIdBytes;
    UINT32 Reserved;
    UINT8 AppId[DREAMAV_WFP_MAX_APP_ID_BYTES];
    WCHAR Name[64];
} DREAMAV_WFP_RULE;

typedef struct _DREAMAV_WFP_VERSION {
    UINT32 Size;
    UINT32 Version;
    UINT32 DriverVersion;
    UINT32 MaxRules;
    UINT32 Flags;
    INT32 EngineStatus;
} DREAMAV_WFP_VERSION;

typedef struct _DREAMAV_WFP_STATS {
    UINT32 Size;
    UINT32 Version;
    UINT64 Generation;
    UINT64 Classified;
    UINT64 Continued;
    UINT64 Blocked;
    UINT64 NoActionRight;
    UINT64 Matched;
    UINT32 Count;
    INT32 LastSetStatus;
} DREAMAV_WFP_STATS;

typedef struct _DREAMAV_WFP_RULE_STATS {
    UINT32 RuleId;
    UINT32 Reserved;
    UINT64 Matches;
    UINT64 LastMatchFileTime;
} DREAMAV_WFP_RULE_STATS;

/* Block-only telemetry ring. Events are returned in sequence order; clients pass
 * AfterSequence (exclusive, 0 = oldest available) and advance to the last event
 * sequence they processed. Sequence numbers start at 1 and are never reused
 * within one driver load. */
typedef struct _DREAMAV_WFP_EVENT_QUERY {
    UINT32 Size;
    UINT32 Version;
    UINT64 AfterSequence;
    UINT32 MaxCount;
    UINT32 Reserved;
} DREAMAV_WFP_EVENT_QUERY;

typedef struct _DREAMAV_WFP_EVENT_HEADER {
    UINT32 Size;
    UINT32 Version;
    UINT32 Count;
    UINT32 Capacity;
    UINT64 FirstSequence;
    UINT64 NextSequence;
    UINT64 OldestSequence;
    UINT64 Dropped;
} DREAMAV_WFP_EVENT_HEADER;

typedef struct _DREAMAV_WFP_EVENT {
    UINT32 Size;
    UINT32 RuleId;
    UINT32 Flags;
    UINT8 Direction;
    UINT8 Action;
    UINT8 Family;
    UINT8 Protocol;
    UINT64 Sequence;
    UINT64 Time;
    UINT64 ProcessId;
    UINT8 LocalAddress[16];
    UINT8 RemoteAddress[16];
    UINT16 LocalPort;
    UINT16 RemotePort;
    UINT32 AppIdBytes;
    UINT32 AppIdTotal;
    UINT8 AppId[DREAMAV_WFP_EVENT_APP_ID_BYTES];
    UINT32 RuleFlags;
} DREAMAV_WFP_EVENT;

/* Ephemeral containment lease. A lease is enforced in kernel before the static
 * rule table, automatically released when a PID-bound target exits, and
 * expires at ExpiresAt (0 means explicit release only). Flags use the
 * DREAMAV_WFP_LEASE_* direction mask. */
typedef struct _DREAMAV_WFP_LEASE_CREATE {
    UINT32 Size;
    UINT32 Version;
    UINT64 ProcessId;
    UINT32 Flags;
    UINT32 TtlSeconds;
    UINT32 AppIdBytes;
    UINT32 Reserved;
    UINT8 AppId[DREAMAV_WFP_MAX_APP_ID_BYTES];
    WCHAR Name[64];
} DREAMAV_WFP_LEASE_CREATE;

typedef struct _DREAMAV_WFP_LEASE_CONTROL {
    UINT32 Size;
    UINT32 Version;
    UINT32 LeaseId;
    UINT32 TtlSeconds;
} DREAMAV_WFP_LEASE_CONTROL;

typedef struct _DREAMAV_WFP_LEASE_RESPONSE {
    UINT32 Size;
    UINT32 Version;
    UINT32 LeaseId;
    UINT32 Flags;
    UINT64 CreatedAt;
    UINT64 ExpiresAt;
} DREAMAV_WFP_LEASE_RESPONSE;

typedef struct _DREAMAV_WFP_LEASE_HEADER {
    UINT32 Size;
    UINT32 Version;
    UINT32 Count;
    UINT32 Capacity;
    UINT64 NextLeaseId;
} DREAMAV_WFP_LEASE_HEADER;

/* Flow-aware containment telemetry (1.4.0). The driver tracks passive TCP
 * flows on the ALE_FLOW_ESTABLISHED layers up to Capacity entries. Creating
 * a lease aborts already-established matching flows and emits a BLOCK event
 * carrying DREAMAV_WFP_EVENT_FLAG_FLOW_EVICTED. */
typedef struct _DREAMAV_WFP_FLOW_STATS {
    UINT32 Size;
    UINT32 Version;
    UINT32 Capacity;
    UINT32 Tracked;
    UINT64 Observed;
    UINT64 TrackedTotal;
    UINT64 Evicted;
    UINT64 Failed;
    UINT64 Dropped;
} DREAMAV_WFP_FLOW_STATS;

typedef struct _DREAMAV_WFP_LEASE_INFO {
    UINT32 Size;
    UINT32 LeaseId;
    UINT32 Flags;
    UINT32 AppIdBytes;
    UINT64 ProcessId;
    UINT64 CreatedAt;
    UINT64 ExpiresAt;
    UINT64 Matches;
    UINT64 LastMatch;
    UINT32 AppIdTotal;
    UINT32 Reserved;
    UINT8 AppId[DREAMAV_WFP_LEASE_APP_ID_BYTES];
    WCHAR Name[64];
} DREAMAV_WFP_LEASE_INFO;

/* Emergency network lockdown (1.5.0). While active, every non-loopback flow
 * whose PID is not in AllowProcessIds is blocked before leases/rules. Creating
 * a lockdown aborts already-established non-allowed TCP flows. TtlSeconds=0
 * means explicit release only; PID-bound allow entries are removed on exit. */
typedef struct _DREAMAV_WFP_LOCKDOWN_CREATE {
    UINT32 Size;
    UINT32 Version;
    UINT32 TtlSeconds;
    UINT32 AllowCount;
    UINT64 AllowProcessIds[DREAMAV_WFP_MAX_LOCKDOWN_ALLOW_PIDS];
    WCHAR Name[64];
} DREAMAV_WFP_LOCKDOWN_CREATE;

typedef struct _DREAMAV_WFP_LOCKDOWN_STATUS {
    UINT32 Size;
    UINT32 Version;
    UINT32 Active;
    UINT32 AllowCount;
    UINT32 Reserved;
    UINT64 CreatedAt;
    UINT64 ExpiresAt;
    UINT64 Blocked;
    UINT64 Evicted;
    UINT64 Failed;
    UINT64 AllowProcessIds[DREAMAV_WFP_MAX_LOCKDOWN_ALLOW_PIDS];
    WCHAR Name[64];
} DREAMAV_WFP_LOCKDOWN_STATUS;

/* Kernel egress velocity guard (1.6.0). The driver keeps a fixed 64-bucket
 * table (zero allocations on the classify path) keyed by PID. Each bucket
 * counts outbound non-loopback ALE connect attempts and distinct remote-address
 * hashes in a WindowSeconds window. Active brakes are never evicted to admit a
 * new PID; a full table fails open for the new PID and increments Dropped.
 * Monitor mode only emits a VELOCITY event once per tripped window; Brake mode
 * blocks that PID's outbound connects for CooldownSeconds and, when
 * EGRESS_FLAG_EVICT is set, aborts its already-established outbound TCP flows.
 * PID 0..4, allowlisted PIDs and loopback traffic are never evaluated. A
 * tripped connection is blocked in Brake mode; static PERMIT rules do not
 * override an active brake, while lockdown/lease still take precedence.
 * Counters reset when the guard is reconfigured or cleared. */
typedef struct _DREAMAV_WFP_EGRESS_GUARD_CONFIG {
    UINT32 Size;
    UINT32 Version;
    UINT32 Mode;              /* 0=off, 1=monitor, 2=brake */
    UINT32 Flags;             /* bit0: DREAMAV_WFP_EGRESS_FLAG_EVICT */
    UINT32 WindowSeconds;     /* 1..60 */
    UINT32 ConnectionThreshold; /* 1..4096 attempts per window per PID */
    UINT32 TargetThreshold;   /* 1..16 distinct remote addresses per window per PID */
    UINT32 CooldownSeconds;   /* 0..3600; Brake mode requires >= 1 */
    UINT32 AllowCount;        /* 0..32 */
    UINT32 Reserved;          /* must be 0 */
    UINT64 AllowProcessIds[DREAMAV_WFP_MAX_EGRESS_ALLOW_PIDS];
    WCHAR Name[64];
} DREAMAV_WFP_EGRESS_GUARD_CONFIG;

typedef struct _DREAMAV_WFP_EGRESS_GUARD_STATUS {
    UINT32 Size;
    UINT32 Version;
    UINT32 Mode;
    UINT32 Flags;
    UINT32 WindowSeconds;
    UINT32 ConnectionThreshold;
    UINT32 TargetThreshold;
    UINT32 CooldownSeconds;
    UINT32 AllowCount;
    UINT32 TrackedProcesses;
    UINT32 ActiveBrakes;
    UINT32 TripEvents;
    UINT64 CreatedAt;
    UINT64 UpdatedAt;
    UINT64 ObservedOutbound;
    UINT64 Trips;
    UINT64 Brakes;
    UINT64 Blocked;
    UINT64 Evicted;
    UINT64 Failed;
    UINT64 Dropped;
    UINT64 AllowProcessIds[DREAMAV_WFP_MAX_EGRESS_ALLOW_PIDS];
    WCHAR Name[64];
    UINT32 Reserved;
    UINT32 Reserved2;
} DREAMAV_WFP_EGRESS_GUARD_STATUS;

/* Kernel inbound sweep guard (1.7.0). Detects a remote source address making
 * many inbound non-loopback ALE accept attempts or hitting many distinct local
 * ports in a WindowSeconds window. The driver keeps a fixed 64-bucket table
 * keyed by normalized source address (IPv4-mapped IPv6 is folded to IPv4) with
 * zero allocations on the classify path. Monitor mode emits one SWEEP event per
 * tripped window and never blocks. Brake mode blocks further inbound attempts
 * from that remote source for CooldownSeconds and, when SWEEP_FLAG_EVICT is
 * set, aborts existing inbound TCP flows from that source. Active brakes are
 * never evicted; a full table fails open for a new source and increments
 * Dropped. Loopback, unspecified/multicast sources, and at most 8 explicitly
 * allowlisted source addresses are never evaluated. Priority: loopback ->
 * lockdown -> lease -> sweep guard -> static rules -> default action. */
typedef struct _DREAMAV_WFP_SWEEP_SOURCE {
    UINT32 Family; /* 4 or 6 */
    UINT8 Address[16]; /* network-order; IPv4 uses first 4 bytes, rest zero */
    UINT32 Reserved; /* must be 0 */
} DREAMAV_WFP_SWEEP_SOURCE;

typedef struct _DREAMAV_WFP_SWEEP_GUARD_CONFIG {
    UINT32 Size;
    UINT32 Version;
    UINT32 Mode;                /* 0=off, 1=monitor, 2=brake */
    UINT32 Flags;               /* bit0: DREAMAV_WFP_SWEEP_FLAG_EVICT */
    UINT32 WindowSeconds;       /* 1..60 */
    UINT32 ConnectionThreshold; /* 1..4096 inbound attempts per window per source */
    UINT32 PortThreshold;       /* 1..16 distinct local ports per window per source */
    UINT32 CooldownSeconds;     /* 0..3600; Brake mode requires >= 1 */
    UINT32 AllowCount;          /* 0..8 */
    UINT32 Reserved;            /* must be 0 */
    DREAMAV_WFP_SWEEP_SOURCE AllowSources[DREAMAV_WFP_MAX_SWEEP_ALLOW_SOURCES];
    WCHAR Name[64];
} DREAMAV_WFP_SWEEP_GUARD_CONFIG;

typedef struct _DREAMAV_WFP_SWEEP_GUARD_STATUS {
    UINT32 Size;
    UINT32 Version;
    UINT32 Mode;
    UINT32 Flags;
    UINT32 WindowSeconds;
    UINT32 ConnectionThreshold;
    UINT32 PortThreshold;
    UINT32 CooldownSeconds;
    UINT32 AllowCount;
    UINT32 TrackedSources;
    UINT32 ActiveBrakes;
    UINT32 TripEvents;
    UINT64 CreatedAt;
    UINT64 UpdatedAt;
    UINT64 ObservedInbound;
    UINT64 Trips;
    UINT64 Brakes;
    UINT64 Blocked;
    UINT64 Evicted;
    UINT64 Failed;
    UINT64 Dropped;
    DREAMAV_WFP_SWEEP_SOURCE AllowSources[DREAMAV_WFP_MAX_SWEEP_ALLOW_SOURCES];
    WCHAR Name[64];
    UINT32 Reserved;
    UINT32 Reserved2;
} DREAMAV_WFP_SWEEP_GUARD_STATUS;

typedef struct _DREAMAV_WFP_PORT_SCAN_GUARD_CONFIG {
    UINT32 Size;
    UINT32 Version;
    UINT32 Mode;                /* 0=off, 1=monitor, 2=brake */
    UINT32 Flags;               /* bit0: DREAMAV_WFP_PORT_SCAN_FLAG_EVICT */
    UINT32 WindowSeconds;       /* 1..60 */
    UINT32 HostThreshold;       /* 1..16 distinct remote hosts per window per PID */
    UINT32 PortThreshold;       /* 1..32 distinct remote ports per window per PID */
    UINT32 CooldownSeconds;     /* 0..3600; Brake mode requires >= 1 */
    UINT32 AllowCount;          /* 0..16 */
    UINT32 Reserved;            /* must be 0 */
    UINT64 AllowProcessIds[DREAMAV_WFP_MAX_PORT_SCAN_ALLOW_PIDS];
    WCHAR Name[64];
} DREAMAV_WFP_PORT_SCAN_GUARD_CONFIG;

typedef struct _DREAMAV_WFP_PORT_SCAN_GUARD_STATUS {
    UINT32 Size;
    UINT32 Version;
    UINT32 Mode;
    UINT32 Flags;
    UINT32 WindowSeconds;
    UINT32 HostThreshold;
    UINT32 PortThreshold;
    UINT32 CooldownSeconds;
    UINT32 AllowCount;
    UINT32 TrackedProcesses;
    UINT32 ActiveBrakes;
    UINT32 TripEvents;
    UINT64 CreatedAt;
    UINT64 UpdatedAt;
    UINT64 ObservedOutbound;
    UINT64 Trips;
    UINT64 Brakes;
    UINT64 Blocked;
    UINT64 Evicted;
    UINT64 Failed;
    UINT64 Dropped;
    UINT64 AllowProcessIds[DREAMAV_WFP_MAX_PORT_SCAN_ALLOW_PIDS];
    WCHAR Name[64];
    UINT32 Reserved;
    UINT32 Reserved2;
} DREAMAV_WFP_PORT_SCAN_GUARD_STATUS;

/* Kernel malicious URL/domain filter (2.0.0). SET input is this 24-byte header
 * followed by Count 16-byte entries sorted strictly ascending by Hash. Hash is
 * FNV-1a 64-bit over the lower-case ASCII domain without a trailing dot (0 is
 * remapped to 1); RuleId must be non-zero and Reserved zero. The driver blocks
 * matching domains and all subdomains seen in outbound DNS QNAME, TLS SNI or
 * HTTP Host. Count=0 (or CLEAR) empties the filter; all entries and counters
 * are volatile driver memory and must be re-sent after a reboot/reload. */
typedef struct _DREAMAV_WFP_URL_FILTER_HEADER {
    UINT32 Size;
    UINT32 Version;
    UINT32 Count;
    UINT32 Reserved;
    UINT64 Generation;
} DREAMAV_WFP_URL_FILTER_HEADER;

typedef struct _DREAMAV_WFP_URL_ENTRY {
    UINT64 Hash;
    UINT32 RuleId;
    UINT32 Reserved;
} DREAMAV_WFP_URL_ENTRY;

typedef struct _DREAMAV_WFP_URL_FILTER_STATUS {
    UINT32 Size;
    UINT32 Version;
    UINT32 Count;
    UINT32 Capacity;
    UINT64 Generation;
    UINT64 Inspected;
    UINT64 DnsBlocked;
    UINT64 TlsBlocked;
    UINT64 HttpBlocked;
    INT32 LastSetStatus;
    UINT32 Reserved;
} DREAMAV_WFP_URL_FILTER_STATUS;
#pragma pack(pop)
