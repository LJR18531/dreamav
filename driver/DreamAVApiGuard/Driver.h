/* DreamAVApiGuard kernel API interception driver internals. */
#pragma once

#include <ntifs.h>
#include <ntddk.h>
#include <wdmsec.h>
#include <ntstrsafe.h>
#include "Protocol.h"

#define DREAMAV_APIG_TAG 'gApD'

extern PDEVICE_OBJECT g_ApiGuardDevice;
extern EX_PUSH_LOCK g_ApigRuleLock;
extern DREAMAV_APIG_RULE g_ApigRules[DREAMAV_APIG_MAX_RULES];
extern volatile LONG g_ApigRuleCount;
extern volatile LONG g_ApigProcessRuleCount;
extern volatile LONG g_ApigRegistryRuleCount;
extern volatile LONG g_ApigRegistryQueryRuleCount;
extern volatile LONG g_ApigProcessCreateRuleCount;
extern volatile LONG g_ApigKernelImageRuleCount;
extern volatile LONG g_ApigThreadCreateRuleCount;
extern volatile LONG g_ApigRuleGeneration;
extern volatile LONG g_ApigOwnerModes[DREAMAV_APIG_MAX_OWNERS];
extern volatile LONG g_ApigAnchorPid[DREAMAV_APIG_MAX_OWNERS];
extern volatile LONG g_ApigProcessAccessChecks;
extern volatile LONG g_ApigProcessAccessBlocked;
extern volatile LONG g_ApigRegistryChecks;
extern volatile LONG g_ApigRegistryBlocked;
extern volatile LONG g_ApigProcessCreateChecks;
extern volatile LONG g_ApigProcessCreateBlocked;
extern volatile LONG g_ApigCallbackMask;
extern volatile LONG g_ApigLastError;

/* Driver.c helpers shared with Intercept.c */
ULONG ApigRead32(_In_ volatile LONG *Value);
VOID ApigCopyChars(_Out_writes_(Cch) PWCHAR Destination, _In_ ULONG Cch,
                   _In_opt_ PCWSTR Source, _In_ ULONG SourceChars);
VOID ApigCopyUnicode(_Out_writes_(Cch) PWCHAR Destination, _In_ ULONG Cch,
                     _In_opt_ PCUNICODE_STRING Source);
ULONG ApigWideLength(_In_opt_ PCWSTR Text, _In_ ULONG MaxChars);
BOOLEAN ApigWildcardMatch(_In_ PCWSTR Pattern, _In_ ULONG PatternChars,
                          _In_ PCWSTR Text, _In_ ULONG TextChars);
VOID ApigGetProcessImagePath(_In_opt_ PEPROCESS Process,
                             _Out_writes_(Cch) PWCHAR Buffer, _In_ ULONG Cch);
VOID ApigGetFileHandlePath(_In_ HANDLE FileHandle,
                           _Out_writes_(Cch) PWCHAR Buffer, _In_ ULONG Cch);
BOOLEAN ApigDosPathToNative(_In_ PCWSTR DosPath, _Out_writes_(Cch) PWCHAR Out, _In_ ULONG Cch);
VOID ApigNormalizeImagePath(_Inout_updates_(Cch) PWCHAR Buffer, _In_ ULONG Cch);
BOOLEAN ApigMatchProcessPattern(_In_ PCWSTR Pattern, _In_ PCWSTR FullPath);
BOOLEAN ApigMatchTextPattern(_In_ PCWSTR Pattern, _In_opt_ PCWSTR Text);
BOOLEAN ApigFindProcessRule(_In_ ULONG Owner, _In_ ULONG OperationBit,
                            _In_ PCWSTR CallerPath, _In_ PCWSTR TargetPath,
                            _In_ BOOLEAN ThreadTarget, _In_ ACCESS_MASK DesiredAccess,
                            _Out_ PULONG RuleIndex, _Out_ PULONG RuleAction,
                            _Out_ PULONG RuleAccessMask);
BOOLEAN ApigFindRegistryRule(_In_ ULONG Owner, _In_ ULONG OperationBit,
                             _In_ PCWSTR CallerPath, _In_ PCWSTR KeyPath,
                             _In_ PCWSTR ValueName,
                             _Out_ PULONG RuleIndex, _Out_ PULONG RuleAction);
BOOLEAN ApigFindProcessCreateRule(_In_ ULONG Owner, _In_ PCWSTR CallerPath,
                                  _In_ PCWSTR ImagePath,
                                  _In_opt_ PCUNICODE_STRING CommandLine,
                                  _Out_ PULONG RuleIndex, _Out_ PULONG RuleAction);
BOOLEAN ApigFindKernelImageRule(_In_ ULONG Owner, _In_ PCWSTR CallerPath,
                                _In_ PCWSTR ImagePath, _In_ PCWSTR Kind,
                                _Out_ PULONG RuleIndex, _Out_ PULONG RuleAction);
BOOLEAN ApigFindThreadCreateRule(_In_ ULONG Owner, _In_ PCWSTR CallerPath,
                                 _In_ PCWSTR TargetImagePath,
                                 _Out_ PULONG RuleIndex, _Out_ PULONG RuleAction);
VOID ApigPushEvent(_In_ ULONG Owner, _In_ ULONG Type, _In_ ULONG Action,
                   _In_ ULONG Operation, _In_ ULONG RuleIndex,
                   _In_ ULONG CallerPid, _In_ ULONG TargetPid,
                   _In_ ULONG OriginalAccess, _In_ ULONG AppliedAccess,
                   _In_ NTSTATUS ResultStatus, _In_ ULONG Flags,
                   _In_opt_ PCWSTR Caller, _In_opt_ PCWSTR Target, _In_opt_ PCWSTR Extra);

/* Intercept.c */
VOID ApigRegisterInterceptors(_In_ PDRIVER_OBJECT DriverObject);
VOID ApigUnregisterInterceptors(VOID);