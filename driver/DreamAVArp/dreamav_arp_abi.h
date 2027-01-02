/* DreamAV ARP guard shared ABI (DreamAVArp.sys <-> user mode). */
#ifndef DREAMAV_ARP_ABI_H
#define DREAMAV_ARP_ABI_H

#define DREAMAV_ARP_ABI_VERSION 1u
#define DREAMAV_ARP_DRIVER_VERSION 0x00010100u /* 1.1.0 */

#define DREAMAV_ARP_DEVICE_NAME L"\\Device\\DreamAVArp"
#define DREAMAV_ARP_SYMBOLIC_NAME L"\\DosDevices\\DreamAVArp"

#define DREAMAV_ARP_MODE_OFF 0u
#define DREAMAV_ARP_MODE_MONITOR 1u
#define DREAMAV_ARP_MODE_BLOCK 2u

#define DREAMAV_ARP_FLAG_LEARN_GATEWAY 0x1u /* learn gateway MAC from first claim if GatewayMac is zero */
#define DREAMAV_ARP_FLAG_ALLOW_UNICAST_ONLY 0x2u /* reject multicast/broadcast sender MAC as malformed */

#define DREAMAV_ARP_REASON_GATEWAY_MISMATCH 0x1u
#define DREAMAV_ARP_REASON_STATIC_MISMATCH 0x2u
#define DREAMAV_ARP_REASON_DUPLICATE_CLAIM 0x4u
#define DREAMAV_ARP_REASON_INVALID_SENDER 0x8u

#define DREAMAV_ARP_DEFAULT_BLOCK_REASONS \
    (DREAMAV_ARP_REASON_GATEWAY_MISMATCH | DREAMAV_ARP_REASON_STATIC_MISMATCH)
#define DREAMAV_ARP_MAX_BINDINGS 16u
#define DREAMAV_ARP_MAX_EVENTS 128u
#define DREAMAV_ARP_DEFAULT_WINDOW_SECONDS 300u
#define DREAMAV_ARP_MIN_WINDOW_SECONDS 5u
#define DREAMAV_ARP_MAX_WINDOW_SECONDS 3600u

#define DREAMAV_ARP_IOCTL_GET_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_ARP_IOCTL_SET_CONFIG \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_ARP_IOCTL_CLEAR \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x903, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_ARP_IOCTL_GET_EVENT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x904, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_ARP_IOCTL_CLEAR_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x905, METHOD_BUFFERED, FILE_WRITE_DATA)

typedef struct _DREAMAV_ARP_BINDING {
    UCHAR Ip[4];
    UCHAR Mac[6];
    USHORT Flags;
    ULONG Reserved;
} DREAMAV_ARP_BINDING, *PDREAMAV_ARP_BINDING;

typedef struct _DREAMAV_ARP_CONFIG {
    ULONG Version;       /* must be DREAMAV_ARP_ABI_VERSION */
    ULONG Mode;          /* OFF / MONITOR / BLOCK */
    ULONG Flags;         /* DREAMAV_ARP_FLAG_* */
    ULONG BlockReasons;  /* reason bitmask that is denied in BLOCK mode */
    ULONG WindowSeconds; /* duplicate-claim window; 0 selects default 300 */
    UCHAR GatewayIp[4];  /* network byte order; 0 disables gateway binding */
    UCHAR GatewayMac[6]; /* zero with LEARN_GATEWAY learns first claim */
    USHORT BindingCount;
    DREAMAV_ARP_BINDING Bindings[DREAMAV_ARP_MAX_BINDINGS];
} DREAMAV_ARP_CONFIG, *PDREAMAV_ARP_CONFIG;

typedef struct _DREAMAV_ARP_STATUS {
    ULONG Version;
    ULONG Mode;
    ULONG Active;
    ULONG Flags;
    ULONG BlockReasons;
    ULONG WindowSeconds;
    ULONG AttachedInterfaces;
    ULONG BindingCount;
    ULONG QueuedEvents;
    ULONG DroppedEvents;
    ULONG Observed;
    ULONG Blocked;
    ULONG LastError;
    ULONG DriverVersion; /* ABI 1 reserved slot; 0 for unversioned 1.0 builds */
    UCHAR GatewayIp[4];
    UCHAR GatewayMac[6];
    UCHAR EffectiveGatewayMac[6];
} DREAMAV_ARP_STATUS, *PDREAMAV_ARP_STATUS;

typedef struct _DREAMAV_ARP_EVENT {
    LARGE_INTEGER Time;
    ULONG InterfaceIndex;
    ULONG Direction;   /* 1 = inbound, 2 = outbound */
    ULONG Operation;   /* 1 = ARP request, 2 = ARP reply */
    ULONG Reasons;     /* DREAMAV_ARP_REASON_* */
    ULONG Blocked;
    UCHAR SenderMac[6];
    UCHAR SenderIp[4];
    UCHAR TargetMac[6];
    UCHAR TargetIp[4];
    ULONG Reserved2;
} DREAMAV_ARP_EVENT, *PDREAMAV_ARP_EVENT;

#endif /* DREAMAV_ARP_ABI_H */
