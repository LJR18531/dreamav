/* DreamAV R0 control protocol. Keep in sync with dreamav/r0/client.py. */
#pragma once

#define DREAMAV_PROTOCOL_VERSION 1u
#define DREAMAV_DRIVER_VERSION 0x00001400u /* 0.20.0: adds R0 secure overwrite+delete IOCTL 0x835 */

#define DREAMAV_DEVICE_NAME L"\\Device\\DreamAVKernel"
#define DREAMAV_SYMLINK_NAME L"\\DosDevices\\DreamAVKernel"
#define DREAMAV_USER_PATH L"\\\\.\\DreamAVKernel"

#define DREAMAV_MAX_PATH_CHARS 1024u
#define DREAMAV_MAX_VALUE_CHARS 256u
#define DREAMAV_MAX_PROCESS_CHARS 1024u
#define DREAMAV_MAX_KEYS 128u
#define DREAMAV_MAX_PROCESS_RULES 64u
#define DREAMAV_MAX_ALLOW_PROCESSES 16u
#define DREAMAV_MAX_PROTECTED_PROCESSES 64u
#define DREAMAV_MAX_EVENTS 512u
#define DREAMAV_MAX_DRIVER_RULES 64u
#define DREAMAV_DRIVER_NAME_CHARS 64u
/* There is NO fixed capacity for the SHA-256 table. 0x81C is METHOD_BUFFERED
 * and must stay below the 64 KiB I/O limit, so it carries at most 1024 hashes
 * for backwards compatibility. Larger (or unbounded) lists are staged as a
 * paged-pool linked list in 1016-entry batches via 0x81D (begin) + 0x81E
 * (add) + 0x81F (commit); commit atomically swaps the active list. */
#define DREAMAV_DRIVER_HASH_LEGACY_MAX 1024u
#define DREAMAV_DRIVER_HASH_BATCH 1016u

#define DREAMAV_MODE_MONITOR 0u
#define DREAMAV_MODE_BLOCK 1u
#define DREAMAV_PROTECTION_DISABLED 0u
#define DREAMAV_PROTECTION_ENABLED 1u

#define DREAMAV_PROTECT_SUBTREE 0x00000001u
#define DREAMAV_PROTECT_EXACT 0x00000000u

#define DREAMAV_EVENT_REGISTRY 1u
#define DREAMAV_EVENT_PROCESS 2u
#define DREAMAV_EVENT_THREAD 3u
#define DREAMAV_EVENT_PROCESS_EXIT 4u

#define DREAMAV_ACTION_OBSERVED 1u
#define DREAMAV_ACTION_BLOCKED 2u

#define DREAMAV_IOCTL_GET_VERSION \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_GET_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_ADD_KEY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_CLEAR_KEYS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_ADD_PROCESS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_CLEAR_PROCESSES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_SET_MODE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_EVENT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_CLEAR_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_ADD_ALLOW_PROCESS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_CLEAR_ALLOW_PROCESSES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80A, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_PROTECTION_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80B, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_ADD_PROTECTED_PROCESS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80C, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_CLEAR_PROTECTED_PROCESSES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80D, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_SET_PROTECTION_MODE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80E, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_IMAGE_AUDIT_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80F, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_GET_IMAGE_EVENT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_THREAD_AUDIT_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_GET_THREAD_EVENT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_MEMORY_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_SCAN_MEMORY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x814, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_TERMINATE_PROCESS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x815, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_TERMINATE_THREAD \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x816, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_SELF_PROTECTION \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x817, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_SET_SELF_PROTECTION \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x818, METHOD_BUFFERED, FILE_WRITE_DATA)

/* BYOVD: driver-service ImagePath policy. Independent from the global
 * monitor/block mode so enabling driver blocking does not enable every other
 * block rule. Names are matched against the basename; paths outside
 * System32\drivers are rejected while the policy is enabled. */
#define DREAMAV_IOCTL_SET_DRIVER_POLICY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81A, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_DRIVER_POLICY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81B, METHOD_BUFFERED, FILE_READ_DATA)
/* SHA-256 blocklist for BYOVD. The kernel hashes the .sys file when the
 * service ImagePath is written; the image never reaches NtLoadDriver. */
#define DREAMAV_IOCTL_SET_DRIVER_HASHES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81C, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_BEGIN_DRIVER_HASHES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81D, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_ADD_DRIVER_HASHES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81E, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_COMMIT_DRIVER_HASHES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81F, METHOD_BUFFERED, FILE_WRITE_DATA)

/* 0.13.16 kernel-level self-protection (no EPROCESS patch). The caller becomes
 * the sticky self-protected anchor: object callbacks strip termination/write
 * access and destructive control IOCTLs
 * are refused for every other process until the anchor exits or disables it. */
#define DREAMAV_IOCTL_GET_KERNEL_SELF_PROTECTION \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_SET_KERNEL_SELF_PROTECTION \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_REMOVE_PROTECTED_PROCESS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x822, METHOD_BUFFERED, FILE_WRITE_DATA)
/* Legacy PPL experiment: reserved for compatibility, unsupported since 0.19.1. */
#define DREAMAV_IOCTL_SET_PROCESS_PPL \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x823, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_PROCESS_PPL \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x824, METHOD_BUFFERED, FILE_READ_DATA)

/* 0.14.0: bounded handle-strip audit ring + remote-thread create guard.
 * 0x825 status, 0x826 pop event, 0x827 clear events, 0x828 set guard,
 * 0x829 get guard, 0x82A pop v2 thread event (creator/remote flags). */
#define DREAMAV_IOCTL_GET_HANDLE_AUDIT_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x825, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_GET_HANDLE_EVENT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x826, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_CLEAR_HANDLE_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x827, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_SET_THREAD_GUARD \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x828, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_THREAD_GUARD \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x829, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_GET_THREAD_EVENT_V2 \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x82A, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)

/* 0.16.0 BootGuard ABI retained for compatibility. Disk attachment is disabled:
 * SET in MONITOR/BLOCK returns STATUS_NOT_SUPPORTED. GET, SET OFF and CLEAR
 * report OFF, Active=0, AttachedDisks=0 and LastError=STATUS_NOT_SUPPORTED. */
#define DREAMAV_IOCTL_SET_BOOT_GUARD \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x82B, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_BOOT_GUARD \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x82C, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_CLEAR_BOOT_GUARD \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x82D, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_BOOT_EVENT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x82E, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_CLEAR_BOOT_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x82F, METHOD_BUFFERED, FILE_WRITE_DATA)

/* 0.17.0: process creation/exit callback telemetry including the real command
 * line from PS_CREATE_NOTIFY_INFO. Bounded ring; polled by the R3 bridge. */
#define DREAMAV_IOCTL_GET_PROCESS_AUDIT_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x830, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_IOCTL_GET_PROCESS_EVENT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x831, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_IOCTL_CLEAR_PROCESS_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x832, METHOD_BUFFERED, FILE_WRITE_DATA)

/* 0.18.0: kernel memory write guard (cross-process VM_OPERATION/VM_WRITE
 * handle stripping) and scanner v2 status/control. 0.19.0 keeps the same ABI
 * and adds scanner v3 clue bits/flags. 0x833 set, 0x834 get. */
#define DREAMAV_IOCTL_SET_MEMORY_GUARD \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x833, METHOD_BUFFERED, FILE_WRITE_DATA)
#define DREAMAV_IOCTL_GET_MEMORY_GUARD \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x834, METHOD_BUFFERED, FILE_READ_DATA)

/* 0.20.0: R0 secure overwrite+delete for one regular file. Admin-only write
 * IOCTL; runs synchronously at PASSIVE_LEVEL and reports the detailed result
 * in DREAMAV_SHRED_OUTPUT (IOCTL status is SUCCESS once buffers are valid). */
#define DREAMAV_IOCTL_SHRED_FILE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x835, METHOD_BUFFERED, FILE_WRITE_DATA)

#define DREAMAV_SHRED_MAX_PASSES 7u
#define DREAMAV_SHRED_MAX_FILE_BYTES (16ull * 1024ull * 1024ull * 1024ull)
#define DREAMAV_SHRED_FLAG_OVERWRITTEN 0x00000001u
#define DREAMAV_SHRED_FLAG_TRUNCATED 0x00000002u
#define DREAMAV_SHRED_FLAG_DELETED 0x00000004u
#define DREAMAV_SHRED_FLAG_DELETE_PENDING 0x00000008u
#define DREAMAV_SHRED_FLAG_FALLBACK_DISPOSITION 0x00000010u

typedef struct _DREAMAV_SHRED_INPUT {
    ULONG Size;       /* sizeof(DREAMAV_SHRED_INPUT) */
    ULONG Flags;      /* must be zero */
    ULONG Passes;     /* 1..DREAMAV_SHRED_MAX_PASSES */
    ULONG PathChars;  /* Path length in WCHARs, excluding NUL */
    ULONG64 MaxBytes; /* 0 = driver hard cap, else caller cap (clamped by cap) */
    ULONG Reserved;
    ULONG Reserved2;
    WCHAR Path[DREAMAV_MAX_PATH_CHARS];
} DREAMAV_SHRED_INPUT, *PDREAMAV_SHRED_INPUT;

typedef struct _DREAMAV_SHRED_OUTPUT {
    ULONG NtStatus;
    ULONG PassesCompleted;
    ULONG Flags;
    ULONG Reserved;
    ULONG64 FileSize;
    ULONG64 BytesWritten;
} DREAMAV_SHRED_OUTPUT, *PDREAMAV_SHRED_OUTPUT;

#define DREAMAV_BOOT_MODE_OFF 0u
#define DREAMAV_BOOT_MODE_MONITOR 1u
#define DREAMAV_BOOT_MODE_BLOCK 2u
#define DREAMAV_BOOT_MAX_DISKS 16u
#define DREAMAV_BOOT_MAX_ALLOW_PIDS 8u
#define DREAMAV_BOOT_MAX_EVENTS 128u
#define DREAMAV_BOOT_DEFAULT_PROTECTED_BYTES (1024u * 1024u)
#define DREAMAV_BOOT_MIN_PROTECTED_BYTES 512u
#define DREAMAV_BOOT_MAX_PROTECTED_BYTES (16u * 1024u * 1024u)
#define DREAMAV_BOOT_OP_RAW_WRITE 1u
#define DREAMAV_BOOT_OP_PARTITION_TABLE 2u
#define DREAMAV_BOOT_OP_SCSI_PASSTHROUGH 3u

#define DREAMAV_MAX_HANDLE_EVENTS 256u
#define DREAMAV_HANDLE_TARGET_PROCESS 1u
#define DREAMAV_HANDLE_TARGET_THREAD 2u
#define DREAMAV_HANDLE_OP_CREATE 1u
#define DREAMAV_HANDLE_OP_DUPLICATE 2u
#define DREAMAV_HANDLE_FLAG_SELF_PROTECTED 0x00000001u
#define DREAMAV_HANDLE_FLAG_PROTECTED_LIST 0x00000002u
#define DREAMAV_HANDLE_FLAG_REMOTE_THREAD_GUARD 0x00000004u
#define DREAMAV_HANDLE_FLAG_THREAD_HANDLE_GUARD 0x00000008u
#define DREAMAV_HANDLE_FLAG_MEMORY_GUARD 0x00000010u
#define DREAMAV_HANDLE_FLAG_MEMORY_GUARD_BLOCKED 0x00000020u
#define DREAMAV_MEMORY_GUARD_DISABLED 0u
#define DREAMAV_MEMORY_GUARD_MONITOR 1u
#define DREAMAV_MEMORY_GUARD_BLOCK 2u
#define DREAMAV_MEMORY_GUARD_ACCESS_MASK ((ACCESS_MASK)(0x0008u | 0x0020u))
#define DREAMAV_THREAD_FLAG_REMOTE_CREATE 0x00000001u
#define DREAMAV_THREAD_FLAG_SYSTEM_CREATOR 0x00000002u
#define DREAMAV_THREAD_GUARD_DISABLED 0u
#define DREAMAV_THREAD_GUARD_BLOCK_REMOTE 1u

#define DREAMAV_MAX_IMAGE_EVENTS 512u
#define DREAMAV_MAX_THREAD_EVENTS 512u
#define DREAMAV_IMAGE_PATH_TRUNCATED 0x00000001u
#define DREAMAV_MAX_PROCESS_EVENTS 128u
#define DREAMAV_PROCESS_FLAG_EXIT 0x00000001u
#define DREAMAV_PROCESS_FLAG_COMMAND_TRUNCATED 0x00000002u
#define DREAMAV_PROCESS_FLAG_PATH_TRUNCATED 0x00000004u

/* Kernel memory scanner. All process memory enumeration and reads happen in
 * the driver; user mode only supplies the PID/policy and renders the result. */
#define DREAMAV_MAX_MEMORY_FINDINGS 16u
#define DREAMAV_MEMORY_MAX_REGIONS 8192u
#define DREAMAV_MEMORY_MAX_READ 65536u
#define DREAMAV_MEMORY_MAX_TOTAL_READ (16u * 1024u * 1024u)

#define DREAMAV_MEMORY_SCAN_DEEP 0x00000001u
#define DREAMAV_MEMORY_SCAN_INCLUDE_MAPPED 0x00000002u

#define DREAMAV_MEMORY_FLAG_TRUNCATED 0x00000001u
#define DREAMAV_MEMORY_FLAG_DENIED 0x00000002u
#define DREAMAV_MEMORY_FLAG_PARTIAL 0x00000004u

#define DREAMAV_MEMORY_SIG_MZ 0x00000001u
#define DREAMAV_MEMORY_SIG_PE 0x00000002u
#define DREAMAV_MEMORY_SIG_SHELLCODE 0x00000004u
#define DREAMAV_MEMORY_SIG_SLED 0x00000008u
#define DREAMAV_MEMORY_SIG_HIGH_DIVERSITY 0x00000010u
#define DREAMAV_MEMORY_SIG_PEB_WALK 0x00000020u
#define DREAMAV_MEMORY_SIG_EMBEDDED_PE 0x00000040u
#define DREAMAV_MEMORY_FINDING_FLAG_DEEP_CHUNK 0x00000001u
#define DREAMAV_MEMORY_FINDING_FLAG_EMBEDDED_PE 0x00000002u

/* Custom process exit code used when the kernel scanner terminates a process.
 * Kept outside the public STATUS_* range; it is evidence of our own action. */
#define DREAMAV_EXIT_MEMORY_BLOCKED ((NTSTATUS)0xE0000D01u)
#define DREAMAV_EXIT_THREAD_BLOCKED ((NTSTATUS)0xE0000D02u)

typedef struct _DREAMAV_MEMORY_STATUS {
    ULONG Available;
    ULONG ScannerVersion;
    ULONG MaxRegions;
    ULONG MaxReadBytes;
    ULONG ScannedProcesses;
    ULONG TotalFindings;
    ULONG DeniedProcesses;
    ULONG LastScanStatus;
    ULONG LastScanProcessId;
    ULONG LastScanRegions;
    ULONG LastScanFindings;
    ULONG LastScanElapsedMs;
} DREAMAV_MEMORY_STATUS, *PDREAMAV_MEMORY_STATUS;

typedef struct _DREAMAV_MEMORY_SCAN_INPUT {
    ULONG ProcessId;
    ULONG Flags;
    ULONG MaxRegions;
    ULONG MaxFindings;
} DREAMAV_MEMORY_SCAN_INPUT, *PDREAMAV_MEMORY_SCAN_INPUT;

typedef struct _DREAMAV_MEMORY_FINDING {
    ULONG64 BaseAddress;
    ULONG64 RegionSize;
    ULONG Protect;
    ULONG Type;
    ULONG Signature;
    ULONG Confidence;
    ULONG Flags;
    ULONG Reserved;
} DREAMAV_MEMORY_FINDING, *PDREAMAV_MEMORY_FINDING;

typedef struct _DREAMAV_MEMORY_SCAN_OUTPUT {
    ULONG ProcessId;
    ULONG ScannedRegions;
    ULONG SuspiciousRegions;
    ULONG Count;
    ULONG Flags;
    ULONG NtStatus;
    ULONG PrivateExecutableRegions;
    ULONG ReadFailures;
    ULONG64 CreateTime;
    ULONG64 LastBaseAddress;
    ULONG64 LastRegionSize;
    ULONG CommitRegions;
    ULONG PrivateRegions;
    ULONG ExecutableRegions;
    ULONG Reserved;
    DREAMAV_MEMORY_FINDING Findings[DREAMAV_MAX_MEMORY_FINDINGS];
} DREAMAV_MEMORY_SCAN_OUTPUT, *PDREAMAV_MEMORY_SCAN_OUTPUT;

typedef struct _DREAMAV_MEMORY_TERMINATE_INPUT {
    ULONG ProcessId;
    ULONG Flags;
    ULONG64 CreateTime;
} DREAMAV_MEMORY_TERMINATE_INPUT, *PDREAMAV_MEMORY_TERMINATE_INPUT;

typedef struct _DREAMAV_MEMORY_TERMINATE_OUTPUT {
    ULONG ProcessId;
    ULONG NtStatus;
    ULONG Terminated;
    ULONG Reserved;
} DREAMAV_MEMORY_TERMINATE_OUTPUT, *PDREAMAV_MEMORY_TERMINATE_OUTPUT;

/* 0.18.0 memory write guard. It is opt-in and shares the existing process
 * object callback: monitor mode counts cross-process handles with
 * PROCESS_VM_OPERATION/PROCESS_VM_WRITE, block mode also strips those bits
 * before the handle is created or duplicated. */
typedef struct _DREAMAV_MEMORY_GUARD_INPUT {
    ULONG Mode;  /* DREAMAV_MEMORY_GUARD_DISABLED / MONITOR / BLOCK */
    ULONG Flags; /* must be zero */
} DREAMAV_MEMORY_GUARD_INPUT, *PDREAMAV_MEMORY_GUARD_INPUT;

typedef struct _DREAMAV_MEMORY_GUARD_STATUS {
    ULONG Mode;
    ULONG Active;
    ULONG Observed;
    ULONG Reduced;
    ULONG EnablePid;
    ULONG Reserved[3];
} DREAMAV_MEMORY_GUARD_STATUS, *PDREAMAV_MEMORY_GUARD_STATUS;

typedef struct _DREAMAV_THREAD_TERMINATE_INPUT {
    ULONG ProcessId;
    ULONG ThreadId;
    ULONG64 ProcessCreateTime;
    ULONG64 ThreadCreateTime;
    ULONG Flags;
    ULONG Reserved;
} DREAMAV_THREAD_TERMINATE_INPUT, *PDREAMAV_THREAD_TERMINATE_INPUT;

typedef struct _DREAMAV_THREAD_TERMINATE_OUTPUT {
    ULONG ProcessId;
    ULONG ThreadId;
    ULONG NtStatus;
    ULONG Terminated;
} DREAMAV_THREAD_TERMINATE_OUTPUT, *PDREAMAV_THREAD_TERMINATE_OUTPUT;

/* Legacy self-only experiment: layout retained for unsupported replies.
 * These constants do not advertise a PPL/ELAM capability. */
#define DREAMAV_SELF_PROTECTION_FLAG_CONFIRMED 0x00000001u
#define DREAMAV_SELF_PROTECTION_LEVEL 0x31u /* PPL light, Antimalware signer */
#define DREAMAV_SELF_PROTECTION_SIGNATURE 0x07u
#define DREAMAV_SELF_PROTECTION_SECTION_SIGNATURE 0x07u

typedef struct _DREAMAV_SELF_PROTECTION_INPUT {
    ULONG Enable;
    ULONG Flags;
    ULONG Reserved;
    ULONG Reserved2;
} DREAMAV_SELF_PROTECTION_INPUT, *PDREAMAV_SELF_PROTECTION_INPUT;

typedef struct _DREAMAV_SELF_PROTECTION_OUTPUT {
    ULONG ProcessId;
    ULONG Protection;
    ULONG SignatureLevel;
    ULONG SectionSignatureLevel;
    ULONG Applied;
    ULONG NtStatus;
    ULONG Reserved;
    ULONG Reserved2;
} DREAMAV_SELF_PROTECTION_OUTPUT, *PDREAMAV_SELF_PROTECTION_OUTPUT;

/* 0.13.16 kernel-level self-protection status. No PPL/signature fields are
 * faked: this protection is enforced by process/thread object callbacks,
 * and control-plane checks. UnloadLocked is always zero since 0.19.1. */
#define DREAMAV_KERNEL_SELF_FLAG_CONFIRMED 0x00000001u

typedef struct _DREAMAV_KERNEL_SELF_PROTECTION_INPUT {
    ULONG Enable;
    ULONG Flags;
} DREAMAV_KERNEL_SELF_PROTECTION_INPUT, *PDREAMAV_KERNEL_SELF_PROTECTION_INPUT;

typedef struct _DREAMAV_KERNEL_SELF_PROTECTION_OUTPUT {
    ULONG Active;
    ULONG ProcessId;
    ULONG SelfProtected;
    ULONG ProtectionMode;
    ULONG ControlLocked;
    ULONG UnloadLocked;
    ULONG ControlRejected;
    ULONG EnableRejected;
    ULONG HandleAccessReduced;
    ULONG CallbackStatus;
    ULONG ProtectedProcesses;
    ULONG RegistryBlocked;
} DREAMAV_KERNEL_SELF_PROTECTION_OUTPUT, *PDREAMAV_KERNEL_SELF_PROTECTION_OUTPUT;

/* Existing clients expect a fixed reply with NtStatus and Reason. */
#define DREAMAV_MAX_PPL_PROCESSES 16u
#define DREAMAV_PPL_FLAG_CONFIRMED 0x00000001u
#define DREAMAV_PPL_LEVEL_ANTIMALWARE 1u
#define DREAMAV_PPL_PROTECTION_ANTIMALWARE 0x31u
#define DREAMAV_PPL_SIGNATURE_ANTIMALWARE 0x07u
#define DREAMAV_PPL_SECTION_ANTIMALWARE 0x07u
#define DREAMAV_PPL_REASON_NONE 0u
#define DREAMAV_PPL_REASON_UNSUPPORTED 1u
#define DREAMAV_PPL_REASON_INVALID 2u
#define DREAMAV_PPL_REASON_FORBIDDEN 3u
#define DREAMAV_PPL_REASON_ALREADY_PROTECTED 4u
#define DREAMAV_PPL_REASON_QUOTA 5u
#define DREAMAV_PPL_REASON_BUSY 6u

typedef struct _DREAMAV_PROCESS_PPL_INPUT {
    ULONG ProcessId;
    ULONG Enable;
    ULONG Level;
    ULONG Flags;
} DREAMAV_PROCESS_PPL_INPUT, *PDREAMAV_PROCESS_PPL_INPUT;

typedef struct _DREAMAV_PROCESS_PPL_OUTPUT {
    ULONG ProcessId;
    ULONG Supported;
    ULONG Applied;
    ULONG Tracked;
    ULONG Protection;
    ULONG SignatureLevel;
    ULONG SectionSignatureLevel;
    ULONG OriginalProtection;
    ULONG OriginalSignatureLevel;
    ULONG OriginalSectionSignatureLevel;
    ULONG NtStatus;
    ULONG Reason;
    ULONG Reserved;
} DREAMAV_PROCESS_PPL_OUTPUT, *PDREAMAV_PROCESS_PPL_OUTPUT;

typedef struct _DREAMAV_IMAGE_AUDIT_STATUS {
    ULONG CallbackRegistered;
    ULONG CallbackStatus;
    ULONG QueuedEvents;
    ULONG DroppedEvents;
    ULONG MaxEvents;
} DREAMAV_IMAGE_AUDIT_STATUS, *PDREAMAV_IMAGE_AUDIT_STATUS;

typedef struct _DREAMAV_IMAGE_EVENT {
    LARGE_INTEGER Time;
    ULONG PathChars;
    ULONG Flags;
    WCHAR ImagePath[DREAMAV_MAX_PATH_CHARS];
} DREAMAV_IMAGE_EVENT, *PDREAMAV_IMAGE_EVENT;

typedef struct _DREAMAV_PROCESS_AUDIT_STATUS {
    ULONG CallbackRegistered;
    ULONG CallbackStatus;
    ULONG QueuedEvents;
    ULONG DroppedEvents;
    ULONG MaxEvents;
    ULONG TotalObserved;
    ULONG TotalBlocked;
    ULONG Reserved;
} DREAMAV_PROCESS_AUDIT_STATUS, *PDREAMAV_PROCESS_AUDIT_STATUS;

/* Real process creation/exit callback record, including the command line
 * pointer supplied by the kernel's PS_CREATE_NOTIFY_INFO. Fixed-size, copied
 * under a spin lock without touching user memory. */
typedef struct _DREAMAV_PROCESS_EVENT {
    LARGE_INTEGER Time;
    ULONG Size;
    ULONG Action;
    ULONG ProcessId;
    ULONG ParentProcessId;
    ULONG Flags;
    ULONG ImageChars;
    ULONG CommandChars;
    ULONG Reserved;
    WCHAR ProcessPath[DREAMAV_MAX_PROCESS_CHARS];
    WCHAR CommandLine[DREAMAV_MAX_PROCESS_CHARS];
} DREAMAV_PROCESS_EVENT, *PDREAMAV_PROCESS_EVENT;

typedef struct _DREAMAV_THREAD_AUDIT_STATUS {
    ULONG CallbackRegistered;
    ULONG CallbackStatus;
    ULONG QueuedEvents;
    ULONG DroppedEvents;
    ULONG MaxEvents;
} DREAMAV_THREAD_AUDIT_STATUS, *PDREAMAV_THREAD_AUDIT_STATUS;

typedef struct _DREAMAV_THREAD_EVENT {
    LARGE_INTEGER Time;
    ULONG ProcessId;
    ULONG ThreadId;
    ULONG Created;
    ULONG Reserved;
} DREAMAV_THREAD_EVENT, *PDREAMAV_THREAD_EVENT;

/* 0.14.0: richer thread event, keeping the legacy 24-byte event for old
 * consumers. Creator PIDs are captured in the thread-create callback; a
 * cross-process create sets DREAMAV_THREAD_FLAG_REMOTE_CREATE. */
typedef struct _DREAMAV_THREAD_EVENT_V2 {
    LARGE_INTEGER Time;
    ULONG ProcessId;
    ULONG ThreadId;
    ULONG CreatorProcessId;
    ULONG CreatorThreadId;
    ULONG Created;
    ULONG Flags;
    ULONG Reserved[2];
} DREAMAV_THREAD_EVENT_V2, *PDREAMAV_THREAD_EVENT_V2;

typedef struct _DREAMAV_HANDLE_AUDIT_STATUS {
    ULONG CallbackRegistered;
    ULONG CallbackStatus;
    ULONG QueuedEvents;
    ULONG DroppedEvents;
    ULONG MaxEvents;
    ULONG TotalReduced;
    ULONG Reserved[2];
} DREAMAV_HANDLE_AUDIT_STATUS, *PDREAMAV_HANDLE_AUDIT_STATUS;

/* One record for each handle open/duplicate whose access mask was reduced by
 * the self-protection or remote-thread guard policy. Ring is fixed-size in
 * non-paged pool; overflow increments DroppedEvents and never blocks the
 * object callback hot path. */
typedef struct _DREAMAV_HANDLE_EVENT {
    LARGE_INTEGER Time;
    ULONG CallerProcessId;
    ULONG TargetProcessId;
    ULONG TargetType;
    ULONG Operation;
    ULONG OriginalAccess;
    ULONG ResultAccess;
    ULONG Flags;
    ULONG Reserved;
} DREAMAV_HANDLE_EVENT, *PDREAMAV_HANDLE_EVENT;

typedef struct _DREAMAV_THREAD_GUARD_INPUT {
    ULONG Enabled; /* DREAMAV_THREAD_GUARD_DISABLED / BLOCK_REMOTE */
    ULONG Flags;   /* must be zero */
} DREAMAV_THREAD_GUARD_INPUT, *PDREAMAV_THREAD_GUARD_INPUT;

typedef struct _DREAMAV_THREAD_GUARD_STATUS {
    ULONG Enabled;
    ULONG RemoteThreadsObserved;
    ULONG CrossProcessHandleReduced;
    ULONG CallbackStatus;
    ULONG Reserved[4];
} DREAMAV_THREAD_GUARD_STATUS, *PDREAMAV_THREAD_GUARD_STATUS;

typedef struct _DREAMAV_VERSION {
    ULONG ProtocolVersion;
    ULONG DriverVersion;
    ULONG MaxKeys;
    ULONG MaxProcessRules;
    ULONG MaxEvents;
} DREAMAV_VERSION, *PDREAMAV_VERSION;

typedef struct _DREAMAV_STATUS {
    ULONG ProtocolVersion;
    ULONG DriverVersion;
    ULONG Mode;
    ULONG ProtectedKeys;
    ULONG ProcessRules;
    ULONG QueuedEvents;
    ULONG DroppedEvents;
    ULONG RegistryBlocked;
    ULONG ProcessBlocked;
    ULONG AllowedProcesses;
} DREAMAV_STATUS, *PDREAMAV_STATUS;

/* Kept separate so existing fixed-size status consumers remain compatible. */
typedef struct _DREAMAV_PROTECTION_STATUS {
    ULONG ObjectCallbacksRegistered;
    ULONG ProtectionMode;
    ULONG ProtectedProcesses;
    ULONG MaxProtectedProcesses;
    ULONG HandleAccessReduced;
    ULONG CallbackStatus;
} DREAMAV_PROTECTION_STATUS, *PDREAMAV_PROTECTION_STATUS;

typedef struct _DREAMAV_PROCESS_ID_INPUT {
    ULONG ProcessId;
} DREAMAV_PROCESS_ID_INPUT, *PDREAMAV_PROCESS_ID_INPUT;

typedef struct _DREAMAV_MODE_INPUT {
    ULONG Mode;
} DREAMAV_MODE_INPUT, *PDREAMAV_MODE_INPUT;

typedef struct _DREAMAV_DRIVER_POLICY_INPUT {
    ULONG Enabled;
    ULONG BlockCount;
    ULONG AllowCount;
    ULONG Reserved;
    WCHAR BlockNames[DREAMAV_MAX_DRIVER_RULES][DREAMAV_DRIVER_NAME_CHARS];
    WCHAR AllowNames[DREAMAV_MAX_DRIVER_RULES][DREAMAV_DRIVER_NAME_CHARS];
} DREAMAV_DRIVER_POLICY_INPUT, *PDREAMAV_DRIVER_POLICY_INPUT;

typedef struct _DREAMAV_DRIVER_HASH_INPUT {
    ULONG Count;
    ULONG Reserved;
    UCHAR Hashes[DREAMAV_DRIVER_HASH_LEGACY_MAX][32];
} DREAMAV_DRIVER_HASH_INPUT, *PDREAMAV_DRIVER_HASH_INPUT;

typedef struct _DREAMAV_DRIVER_HASH_BEGIN_INPUT {
    ULONG Total;       /* compatibility hint; kernel no longer enforces a cap */
    ULONG Reserved;
} DREAMAV_DRIVER_HASH_BEGIN_INPUT, *PDREAMAV_DRIVER_HASH_BEGIN_INPUT;

typedef struct _DREAMAV_DRIVER_HASH_BATCH_INPUT {
    ULONG Count;
    ULONG Reserved;
    UCHAR Hashes[DREAMAV_DRIVER_HASH_BATCH][32];
} DREAMAV_DRIVER_HASH_BATCH_INPUT, *PDREAMAV_DRIVER_HASH_BATCH_INPUT;

typedef struct _DREAMAV_DRIVER_POLICY_STATUS {
    ULONG Enabled;
    ULONG BlockCount;
    ULONG AllowCount;
    ULONG BlockedLoads;
    ULONG MaxRules;
    ULONG HashCount;
    ULONG HashBlocked;
    ULONG MaxHashes;   /* 0 = no fixed limit (bounded only by paged pool) */
} DREAMAV_DRIVER_POLICY_STATUS, *PDREAMAV_DRIVER_POLICY_STATUS;

typedef struct _DREAMAV_PATH_INPUT {
    ULONG Flags;
    ULONG PathChars;
    WCHAR Path[DREAMAV_MAX_PATH_CHARS];
} DREAMAV_PATH_INPUT, *PDREAMAV_PATH_INPUT;

/* Key rules may optionally be scoped to one exact value name (ValueChars>0). */
typedef struct _DREAMAV_KEY_INPUT {
    ULONG Flags;
    ULONG PathChars;
    ULONG ValueChars;
    WCHAR Path[DREAMAV_MAX_PATH_CHARS];
    WCHAR ValuePattern[DREAMAV_MAX_VALUE_CHARS];
} DREAMAV_KEY_INPUT, *PDREAMAV_KEY_INPUT;

typedef struct _DREAMAV_BOOT_GUARD_INPUT {
    ULONG Mode;        /* DREAMAV_BOOT_MODE_OFF / MONITOR / BLOCK */
    ULONG Flags;       /* must be zero */
    ULONG ProtectedBytes; /* 0 = default 1 MiB, else 512..16 MiB */
    ULONG AllowCount;
    ULONG AllowPids[DREAMAV_BOOT_MAX_ALLOW_PIDS];
} DREAMAV_BOOT_GUARD_INPUT, *PDREAMAV_BOOT_GUARD_INPUT;

typedef struct _DREAMAV_BOOT_GUARD_STATUS {
    ULONG Version;
    ULONG Mode;
    ULONG Active;
    ULONG ProtectedBytes;
    ULONG AttachedDisks;
    ULONG MaxDisks;
    ULONG AllowCount;
    ULONG QueuedEvents;
    ULONG DroppedEvents;
    ULONG Observed;
    ULONG Blocked;
    ULONG LastError;
    ULONG EnablePid;
    ULONG AllowPids[DREAMAV_BOOT_MAX_ALLOW_PIDS];
} DREAMAV_BOOT_GUARD_STATUS, *PDREAMAV_BOOT_GUARD_STATUS;

typedef struct _DREAMAV_BOOT_EVENT {
    LARGE_INTEGER Time;
    ULONG DiskIndex;
    ULONG Operation;
    ULONG ProcessId;
    ULONG Blocked;
    ULONG DataLength;
    ULONG Reserved;
    ULONG64 Offset;
    ULONG64 Length;
    ULONG Reserved2[2];
} DREAMAV_BOOT_EVENT, *PDREAMAV_BOOT_EVENT;

typedef struct _DREAMAV_EVENT {
    ULONG Size;
    ULONG Type;
    ULONG Action;
    ULONG ProcessId;
    ULONG ParentProcessId;
    ULONG ValueChars;
    LARGE_INTEGER Time;
    WCHAR ProcessPath[DREAMAV_MAX_PROCESS_CHARS];
    WCHAR KeyPath[DREAMAV_MAX_PATH_CHARS];
    WCHAR ValueName[DREAMAV_MAX_VALUE_CHARS];
} DREAMAV_EVENT, *PDREAMAV_EVENT;
