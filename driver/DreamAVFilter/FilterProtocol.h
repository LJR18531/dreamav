/* 消息布局与 dreamav/r0/filter_client.py 同步。 */
#pragma once

#define DREAMAV_FILTER_PROTOCOL_VERSION 11u
#define DREAMAV_FILTER_PORT L"\\DreamAVFilterPort"
#define DREAMAV_FILTER_STATUS_PORT L"\\DreamAVFilterStatusPort"
#define DREAMAV_FILTER_PROTECT_PORT L"\\DreamAVFilterProtectPort"
#define DREAMAV_FILTER_BACKUP_PORT L"\\DreamAVFilterBackupPort"
#define DREAMAV_FILTER_ALTITUDE L"328800"
#define DREAMAV_GATE_TIMEOUT_MS 5000u
#define DREAMAV_GATE_TIMEOUT_MIN_MS 250u
#define DREAMAV_GATE_TIMEOUT_MAX_MS 10000u
#define DREAMAV_BACKUP_TIMEOUT_MS 3000u

#define DREAMAV_FILE_OP_OPEN 1u
#define DREAMAV_FILE_OP_CLOSE 2u
#define DREAMAV_FILE_OP_WRITE 3u
#define DREAMAV_FILE_OP_DELETE 4u
#define DREAMAV_FILE_OP_RENAME 5u
#define DREAMAV_FILE_OP_TRUNCATE 6u
#define DREAMAV_MESSAGE_EVENT 1u
#define DREAMAV_MESSAGE_SCAN_REQUEST 2u
#define DREAMAV_MESSAGE_BACKUP_REQUEST 3u
#define DREAMAV_DECISION_ALLOW 0u
#define DREAMAV_DECISION_BLOCK 1u
#define DREAMAV_DECISION_ERROR 2u
#define DREAMAV_CONTROL_SET_POLICY 1u
#define DREAMAV_CONTROL_GET_STATUS 2u
#define DREAMAV_CONTROL_SET_PROTECTED_ROOT 3u
#define DREAMAV_CONTROL_RESET_POLICY 4u
/* 高级文件保护：仅允许 Protect 控制端口调用；同一 DREAMAV_CONTROL 布局，
 * 新命令复用 GateEnabled / FailClosed / Path 字段承载事务参数。
 * 协议版本 11：权限细分为读取/修改/删除/重命名，规则数与每条授权程序数不设固定上限，
 * 由驱动动态扩容，仅受系统内存限制。 */
#define DREAMAV_CONTROL_ACCESS_BEGIN 5u
#define DREAMAV_CONTROL_ACCESS_ADD_RULE 6u
#define DREAMAV_CONTROL_ACCESS_ADD_PROCESS 7u
#define DREAMAV_CONTROL_ACCESS_COMMIT 8u
#define DREAMAV_CONTROL_ACCESS_STATUS 9u
#define DREAMAV_CONTROL_ACCESS_CLEAR 10u

#define DREAMAV_ACCESS_RULE_PATH_CHARS 400u
#define DREAMAV_ACCESS_PROC_PATH_CHARS 300u
#define DREAMAV_ACCESS_FLAG_DIRECTORY 1u
/* 授权权限位（可任意组合）：读取内容/目录、修改内容与属性、删除、重命名/移动。 */
#define DREAMAV_ACCESS_PERM_READ 1u
#define DREAMAV_ACCESS_PERM_WRITE 2u
#define DREAMAV_ACCESS_PERM_DELETE 4u
#define DREAMAV_ACCESS_PERM_RENAME 8u
#define DREAMAV_ACCESS_PERM_ALL (DREAMAV_ACCESS_PERM_READ | DREAMAV_ACCESS_PERM_WRITE | \
                                 DREAMAV_ACCESS_PERM_DELETE | DREAMAV_ACCESS_PERM_RENAME)

#define DREAMAV_MAX_FILE_CHARS 1024u
#define DREAMAV_MAX_PROCESS_CHARS 1024u

typedef struct _DREAMAV_FILE_MESSAGE {
    ULONG Size;
    ULONG Version;
    ULONG MessageType;
    ULONG RequestId;
    ULONG Operation;
    ULONG ProcessId;
    ULONG DesiredAccess;
    ULONG CreateOptions;
    ULONG PathChars;
    ULONG ProcessChars;
    WCHAR Path[DREAMAV_MAX_FILE_CHARS];
    WCHAR ProcessPath[DREAMAV_MAX_PROCESS_CHARS];
} DREAMAV_FILE_MESSAGE, *PDREAMAV_FILE_MESSAGE;

typedef struct _DREAMAV_SCAN_REPLY {
    ULONG Size;
    ULONG Version;
    ULONG RequestId;
    ULONG Decision;
} DREAMAV_SCAN_REPLY, *PDREAMAV_SCAN_REPLY;

typedef struct _DREAMAV_REPLY_PACKET {
    FILTER_REPLY_HEADER Header;
    DREAMAV_SCAN_REPLY Reply;
} DREAMAV_REPLY_PACKET, *PDREAMAV_REPLY_PACKET;

typedef struct _DREAMAV_CONTROL {
    ULONG Size;
    ULONG Version;
    ULONG Command;
    ULONG GateEnabled;
    ULONG FailClosed;
    ULONG TimeoutMs;
    ULONG TestMode;
    ULONG PathChars;
    WCHAR Path[DREAMAV_MAX_FILE_CHARS];
} DREAMAV_CONTROL, *PDREAMAV_CONTROL;

typedef struct _DREAMAV_FILTER_STATUS {
    ULONG Size;
    ULONG Version;
    ULONG Connected;
    ULONG GateEnabled;
    ULONG FailClosed;
    ULONG TimeoutMs;
    ULONG TestMode;
    ULONG Generation;
    ULONG ProtectedRootEnabled;
    ULONG ProtectedWritesBlocked;
    ULONG ProtectedNameErrors;
    ULONG Allowed;
    ULONG Blocked;
    ULONG Timeouts;
    ULONG InvalidReplies;
    ULONG SendErrors;
    ULONG NameErrors;
    ULONG DroppedEvents;
    ULONG Disconnects;
    ULONG FallbackAllowed;
    ULONG FallbackBlocked;
    ULONG BrokerErrors;
    ULONG Busy;
    LONG LastStatus;
    ULONG LastRequestId;
    ULONG EventBuildErrors;
    ULONG EventSendErrors;
    LONG LastEventStatus;
    ULONG OpenSent;
    ULONG CloseSent;
    ULONG OpenBuildErrors;
    ULONG CloseBuildErrors;
    ULONG OpenSendErrors;
    ULONG CloseSendErrors;
    LONG LastOpenStatus;
    LONG LastCloseStatus;
    ULONG EventCallsOpen;
    ULONG EventCallsClose;
    ULONG OpenSkippedIrql;
    ULONG OpenSkippedSecurity;
    ULONG OpenSkippedBroker;
    ULONG BrokerPid;
    ULONG OpenSkippedNoBroker;
    ULONG OpenSkippedSelf;
    ULONG OpenBuilt;
    ULONG OpenInteresting;
    ULONG OpenNotInteresting;
    USHORT LastOpenExtChars;
    WCHAR LastOpenExt[16];
    ULONG LastReplyLength;
    ULONG LastReplySize;
    ULONG LastReplyVersion;
    ULONG LastReplyRequestId;
    ULONG LastReplyDecision;
    ULONG LastReplyMessageStatus;
    LONG LastReplyStatus;
} DREAMAV_FILTER_STATUS, *PDREAMAV_FILTER_STATUS;

/* 高级文件保护状态；通过 DREAMAV_CONTROL_ACCESS_STATUS 输出，不进入旧状态结构。 */
typedef struct _DREAMAV_ACCESS_STATUS {
    ULONG Size;
    ULONG Version;
    ULONG ControllerConnected;
    ULONG ControllerPid;
    ULONG Enabled;
    ULONG Generation;
    ULONG RuleCount;
    ULONG ProcessCount;
    ULONG BlockedOpen;
    ULONG BlockedRead;
    ULONG BlockedWrite;
    ULONG BlockedSetInfo;
    ULONG BlockedQuery;
    ULONG BlockedDirectory;
    ULONG AllowedOpen;
    ULONG AllowedRead;
    ULONG AllowedWrite;
    ULONG NameErrors;
    ULONG ProcessPathErrors;
    LONG Reserved;
} DREAMAV_ACCESS_STATUS, *PDREAMAV_ACCESS_STATUS;
