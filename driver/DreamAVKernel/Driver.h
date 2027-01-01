/* DreamAV R0 kernel driver internals. */
#pragma once

#include <ntifs.h>
#include <ntddk.h>
#include <wdmsec.h>
#include <ntstrsafe.h>
#include <bcrypt.h>
#include "Protocol.h"

#define DREAMAV_TAG 'vADm'

typedef struct _DREAMAV_PATH_ENTRY {
    LIST_ENTRY List;
    ULONG Flags;
    UNICODE_STRING Name;
    WCHAR Buffer[DREAMAV_MAX_PATH_CHARS];
    UNICODE_STRING ValuePattern;
    WCHAR ValueBuffer[DREAMAV_MAX_VALUE_CHARS];
} DREAMAV_PATH_ENTRY, *PDREAMAV_PATH_ENTRY;

typedef struct _DREAMAV_PROTECTED_PROCESS_ENTRY {
    LIST_ENTRY List;
    PEPROCESS Process;
} DREAMAV_PROTECTED_PROCESS_ENTRY, *PDREAMAV_PROTECTED_PROCESS_ENTRY;

extern PDEVICE_OBJECT g_DeviceObject;
extern LARGE_INTEGER g_CmCookie;
extern BOOLEAN g_CmRegistered;
extern BOOLEAN g_ProcessRegistered;
extern BOOLEAN g_ObjectCallbacksRegistered;
extern PVOID g_ObjectCallbackHandle;
extern NTSTATUS g_ObjectCallbackStatus;
extern ULONG g_ProtectionMode;
extern ULONG g_Mode;
extern ULONG g_KeyCount;
extern ULONG g_ProcessRuleCount;
extern ULONG g_AllowProcessCount;
extern ULONG g_ProtectedProcessCount;
extern ULONG g_EventCount;
extern LONG g_DroppedEvents;
extern LONG g_RegistryBlocked;
extern LONG g_ProcessBlocked;
extern LONG g_HandleAccessReduced;
extern LONG g_DriverBlockedLoads;
extern LONG g_DriverHashBlocked;
extern ULONG g_DriverPolicyEnabled;
extern ULONG g_DriverBlockCount;
extern ULONG g_DriverAllowCount;
extern ULONG g_DriverHashCount;
extern EX_PUSH_LOCK g_DriverPolicyLock;
extern WCHAR g_DriverBlockNames[DREAMAV_MAX_DRIVER_RULES][DREAMAV_DRIVER_NAME_CHARS];
extern WCHAR g_DriverAllowNames[DREAMAV_MAX_DRIVER_RULES][DREAMAV_DRIVER_NAME_CHARS];
extern EX_PUSH_LOCK g_KeyLock;
extern EX_PUSH_LOCK g_ProcessLock;
extern EX_PUSH_LOCK g_AllowLock;
extern EX_PUSH_LOCK g_ProtectedProcessLock;
extern LIST_ENTRY g_KeyList;
extern LIST_ENTRY g_ProcessList;
extern LIST_ENTRY g_AllowList;
extern LIST_ENTRY g_ProtectedProcessList;
extern KSPIN_LOCK g_EventLock;
extern LIST_ENTRY g_EventList;

static __forceinline VOID DreamAVAcquireSharedLock(_Inout_ PEX_PUSH_LOCK Lock)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(Lock);
}

static __forceinline VOID DreamAVReleaseSharedLock(_Inout_ PEX_PUSH_LOCK Lock)
{
    ExReleasePushLockShared(Lock);
    KeLeaveCriticalRegion();
}

static __forceinline VOID DreamAVAcquireExclusiveLock(_Inout_ PEX_PUSH_LOCK Lock)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(Lock);
}

static __forceinline VOID DreamAVReleaseExclusiveLock(_Inout_ PEX_PUSH_LOCK Lock)
{
    ExReleasePushLockExclusive(Lock);
    KeLeaveCriticalRegion();
}

/* Driver.c */
NTSTATUS DreamAVAddKey(_In_ PCUNICODE_STRING Path, _In_ ULONG Flags,
                       _In_opt_ PCUNICODE_STRING ValuePattern);
VOID DreamAVClearKeys(VOID);
NTSTATUS DreamAVAddProcessRule(_In_ PCUNICODE_STRING Path);
VOID DreamAVClearProcessRules(VOID);
NTSTATUS DreamAVAddAllowProcess(_In_ PCUNICODE_STRING Path);
VOID DreamAVClearAllowProcesses(VOID);
NTSTATUS DreamAVAddProtectedProcess(_In_ HANDLE ProcessId);
NTSTATUS DreamAVRemoveProtectedProcessById(_In_ HANDLE ProcessId);
VOID DreamAVClearProtectedProcesses(VOID);
VOID DreamAVRemoveProtectedProcess(_In_ PEPROCESS Process);
ULONG DreamAVGetProtectedProcessCount(VOID);
VOID DreamAVGetProtectionStatus(_Out_ PDREAMAV_PROTECTION_STATUS Status);
NTSTATUS DreamAVSetProtectionMode(_In_ ULONG Mode);
BOOLEAN DreamAVIsKeyProtected(_In_ PCUNICODE_STRING Path,
                              _In_opt_ PCUNICODE_STRING ValueName,
                              _In_ BOOLEAN CheckValue,
                              _Out_ PULONG Flags);
BOOLEAN DreamAVIsProcessBlocked(_In_ PCUNICODE_STRING Path);
BOOLEAN DreamAVIsProcessAllowed(_In_ PCUNICODE_STRING Path);
BOOLEAN DreamAVDriverPolicyActive(VOID);
BOOLEAN DreamAVIsServiceKey(_In_ PCUNICODE_STRING Key);
BOOLEAN DreamAVShouldBlockDriverImage(_In_ PCUNICODE_STRING ImagePath);
NTSTATUS DreamAVSetDriverPolicy(_In_ const DREAMAV_DRIVER_POLICY_INPUT *Input,
                                _In_ ULONG InputLength);
NTSTATUS DreamAVSetDriverHashes(_In_ const DREAMAV_DRIVER_HASH_INPUT *Input,
                                _In_ ULONG InputLength);
NTSTATUS DreamAVBeginDriverHashes(_In_ const DREAMAV_DRIVER_HASH_BEGIN_INPUT *Input,
                                  _In_ ULONG InputLength);
NTSTATUS DreamAVAddDriverHashes(_In_ const DREAMAV_DRIVER_HASH_BATCH_INPUT *Input,
                                _In_ ULONG InputLength);
NTSTATUS DreamAVCommitDriverHashes(VOID);
VOID DreamAVClearDriverHashes(VOID);
VOID DreamAVGetDriverPolicyStatus(_Out_ PDREAMAV_DRIVER_POLICY_STATUS Status);
BOOLEAN DreamAVPathMatches(_In_ PCUNICODE_STRING Path, _In_ PCUNICODE_STRING Protected,
                           _In_ ULONG Flags);
VOID DreamAVGetCurrentProcessPath(_Out_writes_(Cch) PWCHAR Buffer, _In_ ULONG Cch);

/* Queue.c */
NTSTATUS DreamAVQueueInitialize(VOID);
VOID DreamAVQueueDrain(VOID);
VOID DreamAVQueueClear(VOID);
VOID DreamAVQueueEvent(_In_ ULONG Type, _In_ ULONG Action, _In_ ULONG ProcessId,
                       _In_ ULONG ParentProcessId, _In_opt_ PCUNICODE_STRING ProcessPath,
                       _In_opt_ PCUNICODE_STRING KeyPath,
                       _In_opt_ PCUNICODE_STRING ValueName);
NTSTATUS DreamAVQueuePop(_Out_ PDREAMAV_EVENT Event);
VOID DreamAVProcessQueuePush(_In_ ULONG Action, _In_ ULONG ProcessId,
                             _In_ ULONG ParentProcessId,
                             _In_opt_ PCUNICODE_STRING ProcessPath,
                             _In_opt_ PCUNICODE_STRING CommandLine,
                             _In_ ULONG ExtraFlags);
VOID DreamAVGetProcessAuditStatus(_Out_ PDREAMAV_PROCESS_AUDIT_STATUS Status);
NTSTATUS DreamAVProcessQueuePop(_Out_ PDREAMAV_PROCESS_EVENT Event);
VOID DreamAVProcessQueueClear(VOID);
VOID DreamAVImageAuditInitialize(VOID);
VOID DreamAVImageAuditShutdown(VOID);
VOID DreamAVGetImageAuditStatus(_Out_ PDREAMAV_IMAGE_AUDIT_STATUS Status);
NTSTATUS DreamAVImageQueuePop(_Out_ PDREAMAV_IMAGE_EVENT Event);
VOID DreamAVThreadAuditInitialize(VOID);
VOID DreamAVThreadAuditShutdown(VOID);
VOID DreamAVGetThreadAuditStatus(_Out_ PDREAMAV_THREAD_AUDIT_STATUS Status);
NTSTATUS DreamAVThreadQueuePop(_Out_ PDREAMAV_THREAD_EVENT Event);
NTSTATUS DreamAVThreadQueuePopV2(_Out_ PDREAMAV_THREAD_EVENT_V2 Event);
BOOLEAN DreamAVThreadGuardActive(VOID);
VOID DreamAVThreadGuardNoteReduced(VOID);
VOID DreamAVThreadGuardNoteThreadReduced(VOID);
NTSTATUS DreamAVSetThreadGuard(_In_ const DREAMAV_THREAD_GUARD_INPUT *Input);
VOID DreamAVGetThreadGuardStatus(_Out_ PDREAMAV_THREAD_GUARD_STATUS Status);

/* HandleAudit.c */
VOID DreamAVHandleAuditInitialize(VOID);
VOID DreamAVHandleAuditPush(_In_ ULONG TargetType, _In_ ULONG Operation,
                            _In_ ULONG TargetProcessId,
                            _In_ ACCESS_MASK OriginalAccess,
                            _In_ ACCESS_MASK ResultAccess,
                            _In_ ULONG Flags);
VOID DreamAVGetHandleAuditStatus(_Out_ PDREAMAV_HANDLE_AUDIT_STATUS Status);
NTSTATUS DreamAVHandleEventQueuePop(_Out_ PDREAMAV_HANDLE_EVENT Event);
VOID DreamAVHandleEventQueueClear(VOID);

/* Registry.c */
NTSTATUS DreamAVRegistryInitialize(VOID);
VOID DreamAVRegistryShutdown(VOID);

/* Process.c */
NTSTATUS DreamAVProcessInitialize(VOID);
VOID DreamAVProcessShutdown(VOID);
NTSTATUS DreamAVObjectInitialize(VOID);
VOID DreamAVObjectShutdown(VOID);

/* Memory.c */
VOID DreamAVGetMemoryStatus(_Out_ PDREAMAV_MEMORY_STATUS Status);
NTSTATUS DreamAVMemoryScan(_In_ const DREAMAV_MEMORY_SCAN_INPUT *Input,
                           _Out_ PDREAMAV_MEMORY_SCAN_OUTPUT Output);
NTSTATUS DreamAVMemoryTerminate(_In_ const DREAMAV_MEMORY_TERMINATE_INPUT *Input,
                                _Out_ PDREAMAV_MEMORY_TERMINATE_OUTPUT Output);
BOOLEAN DreamAVMemoryGuardActive(VOID);
ULONG DreamAVMemoryGuardMode(VOID);
VOID DreamAVMemoryGuardNoteObserved(VOID);
VOID DreamAVMemoryGuardNoteReduced(VOID);
NTSTATUS DreamAVSetMemoryGuard(_In_ const DREAMAV_MEMORY_GUARD_INPUT *Input);
VOID DreamAVGetMemoryGuardStatus(_Out_ PDREAMAV_MEMORY_GUARD_STATUS Status);

/* Thread.c */
NTSTATUS DreamAVTerminateThread(_In_ const DREAMAV_THREAD_TERMINATE_INPUT *Input,
                                _Out_ PDREAMAV_THREAD_TERMINATE_OUTPUT Output);

/* BootGuard.c */
NTSTATUS DreamAVBootDispatch(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp);
VOID DreamAVBootGuardInitialize(_In_ PDRIVER_OBJECT DriverObject);
VOID DreamAVBootGuardShutdown(VOID);
NTSTATUS DreamAVBootGuardSet(_In_ const DREAMAV_BOOT_GUARD_INPUT *Input,
                             _Out_ PDREAMAV_BOOT_GUARD_STATUS Status);
NTSTATUS DreamAVBootGuardGet(_Out_ PDREAMAV_BOOT_GUARD_STATUS Status);
NTSTATUS DreamAVBootGuardClear(VOID);
NTSTATUS DreamAVBootGuardPopEvent(_Out_ PDREAMAV_BOOT_EVENT Event,
                                  _Out_ PULONG Remaining);
VOID DreamAVBootGuardClearEvents(VOID);

/* SelfProtection.c */
NTSTATUS DreamAVGetSelfProtection(_Out_ PDREAMAV_SELF_PROTECTION_OUTPUT Output);
NTSTATUS DreamAVSetSelfProtection(_In_ const DREAMAV_SELF_PROTECTION_INPUT *Input,
                                  _Out_ PDREAMAV_SELF_PROTECTION_OUTPUT Output);
VOID DreamAVKernelSelfProtectionInitialize(VOID);
VOID DreamAVKernelSelfProtectionShutdown(VOID);
BOOLEAN DreamAVIsKernelSelfProtectedProcess(_In_opt_ PEPROCESS Process);
VOID DreamAVKernelSelfProtectionProcessExit(_In_ PEPROCESS Process);
BOOLEAN DreamAVKernelSelfProtectionDenied(VOID);
BOOLEAN DreamAVKernelSelfProtectionActive(VOID);
BOOLEAN DreamAVKernelSelfProtectionCurrentAnchor(VOID);
VOID DreamAVKernelSelfProtectionNoteRegistryBlock(VOID);
BOOLEAN DreamAVSelfServiceKey(_In_ PCUNICODE_STRING Key);
NTSTATUS DreamAVGetKernelSelfProtection(_Out_ PDREAMAV_KERNEL_SELF_PROTECTION_OUTPUT Output);
NTSTATUS DreamAVSetKernelSelfProtection(
    _In_ const DREAMAV_KERNEL_SELF_PROTECTION_INPUT *Input,
    _Out_ PDREAMAV_KERNEL_SELF_PROTECTION_OUTPUT Output);

/* PplUnavailable.c: legacy status replies only. */
NTSTATUS DreamAVProcessPplInitialize(VOID);
VOID DreamAVProcessPplShutdown(VOID);
VOID DreamAVProcessPplProcessExit(_In_ PEPROCESS Process);
NTSTATUS DreamAVGetProcessPpl(_In_ const DREAMAV_PROCESS_ID_INPUT *Input,
                              _Out_ PDREAMAV_PROCESS_PPL_OUTPUT Output);
NTSTATUS DreamAVSetProcessPpl(_In_ const DREAMAV_PROCESS_PPL_INPUT *Input,
                              _Out_ PDREAMAV_PROCESS_PPL_OUTPUT Output);

/* Shred.c: R0 random overwrite + truncate + delete for one validated file. */
NTSTATUS DreamAVShredFile(_In_ const DREAMAV_SHRED_INPUT *Input,
                          _Out_ PDREAMAV_SHRED_OUTPUT Output);
