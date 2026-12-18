#pragma once

#define GUARD_POLICY_VERSION 1u
#define GUARD_ALLOW 0u
#define GUARD_AUDIT 1u
#define GUARD_BLOCK 2u
#define GUARD_MANAGED 3u
#define GUARD_CONTROL_SET_POLICY 5u
#define GUARD_CONTROL_GET_POLICY 6u
#define GUARD_CONTROL_BEGIN_FILE_TX 7u
#define GUARD_CONTROL_END_FILE_TX 8u
#define GUARD_ROOT_SUFFIX L"\\ProgramData\\DreamAVGuard\\Protected"

typedef struct _GUARD_STATUS {
    ULONG Size;
    ULONG Version;
    ULONG FileMode;
    ULONG RegistryMode;
    ULONG ProcessMode;
    ULONG SafeMode;
    ULONG FileAudited;
    ULONG RegistryAudited;
    ULONG RegistryBlocked;
    ULONG ProcessAudited;
    ULONG ProcessBlocked;
} GUARD_STATUS;

NTSTATUS GuardPolicyStart(PDRIVER_OBJECT DriverObject);
VOID GuardPolicyStop(VOID);
VOID GuardPolicyReset(VOID);
NTSTATUS GuardPolicySet(ULONG FileMode, ULONG RegistryMode, ULONG ProcessMode,
                        PCUNICODE_STRING ProcessPath);
VOID GuardPolicyStatus(GUARD_STATUS *Status);
ULONG GuardFileMode(VOID);
VOID GuardAuditFile(VOID);

