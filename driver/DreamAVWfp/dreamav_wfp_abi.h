#pragma once

#define DREAMAV_WFP_ABI_VERSION 2u
#define DREAMAV_WFP_DRIVER_VERSION 0x00010100u
#define DREAMAV_WFP_MAX_RULES 4096u
#define DREAMAV_WFP_MAX_APP_ID_BYTES 1040u
#define DREAMAV_WFP_ANY_GENERATION ((UINT64)-1)
#define DREAMAV_WFP_DEVICE L"\\\\.\\Global\\DreamAVWfp"
#define DREAMAV_WFP_READY 1u

#define DREAMAV_WFP_ENABLED 0x01u
#define DREAMAV_WFP_LOCAL_ADDRESS 0x02u
#define DREAMAV_WFP_REMOTE_ADDRESS 0x04u
#define DREAMAV_WFP_OUTBOUND 0u
#define DREAMAV_WFP_INBOUND 1u
#define DREAMAV_WFP_PERMIT 1u
#define DREAMAV_WFP_BLOCK 2u

#define DREAMAV_WFP_SET_RULES CTL_CODE(FILE_DEVICE_NETWORK, 0x800, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_CLEAR_RULES CTL_CODE(FILE_DEVICE_NETWORK, 0x801, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_WFP_GET_STATS CTL_CODE(FILE_DEVICE_NETWORK, 0x802, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_GET_VERSION CTL_CODE(FILE_DEVICE_NETWORK, 0x803, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_WFP_GET_RULES CTL_CODE(FILE_DEVICE_NETWORK, 0x804, METHOD_BUFFERED, FILE_READ_DATA)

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
#pragma pack(pop)
