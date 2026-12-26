#include <ntifs.h>
#include <fltkernel.h>
#include "FilterProtocol.h"
/* ExAllocatePoolWithTag 仍在用：ExAllocatePool2 只在 Windows 10 2004+ 导出，
 * 会让驱动在更早的 Win10（1507~1909）上因缺导入而无法加载。 */
#pragma warning(disable: 4996)


#define DREAMAV_FILTER_TAG 'lADm'
#define DREAMAV_MAX_PENDING 8

typedef struct _DREAMAV_CONNECTION {
    PFLT_PORT Port;
    PEPROCESS Process;
    EX_RUNDOWN_REF Rundown;
    BOOLEAN StatusOnly;
} DREAMAV_CONNECTION, *PDREAMAV_CONNECTION;

typedef struct _DREAMAV_INSTANCE {
    BOOLEAN Detaching;
} DREAMAV_INSTANCE, *PDREAMAV_INSTANCE;

static PFLT_FILTER g_Filter;
static PFLT_PORT g_ServerPort;
static PFLT_PORT g_StatusPort;
static PDREAMAV_CONNECTION g_Broker;
static EX_PUSH_LOCK g_StateLock;
static BOOLEAN g_Unloading;
static volatile LONG g_RequestId;
static volatile LONG g_Pending;
static DREAMAV_FILTER_STATUS g_Status;
static WCHAR g_TestPath[DREAMAV_MAX_FILE_CHARS];
static WCHAR g_ProtectedRoot[DREAMAV_MAX_FILE_CHARS];
static USHORT g_ProtectedRootBytes;
static ULONG g_ProtectedGeneration;
static PFLT_INSTANCE g_ProtectedInstance;

C_ASSERT(sizeof(DREAMAV_FILE_MESSAGE) == 4136);
C_ASSERT(sizeof(DREAMAV_SCAN_REPLY) == 16);
C_ASSERT(sizeof(DREAMAV_REPLY_PACKET) == 32);
C_ASSERT(sizeof(DREAMAV_CONTROL) == 2080);
C_ASSERT(FIELD_OFFSET(DREAMAV_CONTROL, Path) == 32);
C_ASSERT(sizeof(DREAMAV_FILTER_STATUS) == 252);
C_ASSERT(FIELD_OFFSET(DREAMAV_FILTER_STATUS, EventBuildErrors) == 100);
C_ASSERT(FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) ==
         FIELD_OFFSET(FILE_LINK_INFORMATION, FileName));
C_ASSERT(FIELD_OFFSET(FILE_RENAME_INFORMATION, FileNameLength) ==
         FIELD_OFFSET(FILE_LINK_INFORMATION, FileNameLength));
C_ASSERT(FIELD_OFFSET(FILE_RENAME_INFORMATION, RootDirectory) ==
         FIELD_OFFSET(FILE_LINK_INFORMATION, RootDirectory));

static VOID DreamAVLock(VOID)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_StateLock);
}

static VOID DreamAVUnlock(VOID)
{
    ExReleasePushLockExclusive(&g_StateLock);
    KeLeaveCriticalRegion();
}

static PFLT_INSTANCE DreamAVClearProtectedRoot(VOID)
{
    PFLT_INSTANCE instance = g_ProtectedInstance;
    WriteULongRelease(&g_Status.ProtectedRootEnabled, 0);
    g_ProtectedInstance = NULL;
    g_ProtectedRootBytes = 0;
    ++g_ProtectedGeneration;
    /* The returned reference must be released after the state lock is dropped.
     * Some Filter Manager teardown paths can synchronously wait on callbacks,
     * so dereferencing an instance while holding g_StateLock risks a lock
     * inversion. */
    return instance;
}

static PFLT_INSTANCE DreamAVResetPolicy(VOID)
{
    PFLT_INSTANCE instance = DreamAVClearProtectedRoot();
    g_Status.GateEnabled = 0;
    g_Status.FailClosed = 0;
    g_Status.TestMode = 0;
    g_Status.TimeoutMs = DREAMAV_GATE_TIMEOUT_MS;
    g_TestPath[0] = L'\0';
    ++g_Status.Generation;
    return instance;
}

static BOOLEAN DreamAVCaptureProtection(
    _In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_ PULONG Generation)
{
    BOOLEAN active;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || Data->RequestorMode != UserMode ||
        FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) ||
        !ReadULongAcquire(&g_Status.ProtectedRootEnabled)) {
        return FALSE;
    }
    DreamAVLock();
    active = g_Status.ProtectedRootEnabled != 0 && g_ProtectedInstance == FltObjects->Instance;
    *Generation = g_ProtectedGeneration;
    DreamAVUnlock();
    return active;
}

static BOOLEAN DreamAVContainsPath(_In_ PCUNICODE_STRING Root, _In_ PCUNICODE_STRING Name)
{
    UNICODE_STRING prefix;
    WCHAR boundary;
    if (Name->Length < Root->Length) {
        return FALSE;
    }
    if (Name->Length > Root->Length) {
        boundary = Name->Buffer[Root->Length / sizeof(WCHAR)];
        if (boundary != L'\\' && boundary != L':') {
            return FALSE;
        }
    }
    prefix = *Name;
    prefix.Length = Root->Length;
    return RtlEqualUnicodeString(Root, &prefix, TRUE);
}

static BOOLEAN DreamAVMatchesProtectedPath(_In_ PCUNICODE_STRING Name, _In_ BOOLEAN Ancestors)
{
    UNICODE_STRING root;
    root.Buffer = g_ProtectedRoot;
    root.Length = g_ProtectedRootBytes;
    root.MaximumLength = g_ProtectedRootBytes;
    return DreamAVContainsPath(&root, Name) ||
        (Ancestors && Name->Length != 0 && DreamAVContainsPath(Name, &root));
}

static BOOLEAN DreamAVBlockProtectedMutation(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ ULONG Generation, _In_ BOOLEAN Ancestors, _In_opt_ PFILE_RENAME_INFORMATION Target)
{
    const FLT_FILE_NAME_OPTIONS options = FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT;
    PFLT_FILE_NAME_INFORMATION source = NULL;
    PFLT_FILE_NAME_INFORMATION destination = NULL;
    NTSTATUS sourceStatus;
    NTSTATUS destinationStatus = STATUS_SUCCESS;
    BOOLEAN block = FALSE;

    // 查名可能进入文件系统，不能持有策略锁。
    sourceStatus = FltGetFileNameInformation(Data, options, &source);
    if (Target != NULL) {
        destinationStatus = FltGetDestinationFileNameInformation(
            FltObjects->Instance, FltObjects->FileObject, Target->RootDirectory,
            Target->FileName, Target->FileNameLength, options, &destination);
    }
    DreamAVLock();
    if (g_Status.ProtectedRootEnabled != 0 && g_ProtectedGeneration == Generation) {
        if (!NT_SUCCESS(sourceStatus) || !NT_SUCCESS(destinationStatus)) {
            ++g_Status.ProtectedNameErrors;
        }
        block = (NT_SUCCESS(sourceStatus) && DreamAVMatchesProtectedPath(&source->Name, Ancestors)) ||
            (Target != NULL && NT_SUCCESS(destinationStatus) &&
             DreamAVMatchesProtectedPath(&destination->Name, Ancestors));
        if (block && !FLT_IS_FASTIO_OPERATION(Data)) {
            ++g_Status.ProtectedWritesBlocked;
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
        }
    }
    DreamAVUnlock();
    if (NT_SUCCESS(sourceStatus)) {
        FltReleaseFileNameInformation(source);
    }
    if (Target != NULL && NT_SUCCESS(destinationStatus)) {
        FltReleaseFileNameInformation(destination);
    }
    return block;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI DreamAVPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext)
{
    ULONG generation;
    *CompletionContext = NULL;
    if (DreamAVCaptureProtection(Data, FltObjects, &generation) &&
        DreamAVBlockProtectedMutation(Data, FltObjects, generation, FALSE, NULL)) {
        return FLT_IS_FASTIO_OPERATION(Data) ? FLT_PREOP_DISALLOW_FASTIO : FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI DreamAVPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext)
{
    const FLT_PARAMETERS *parameters = &Data->Iopb->Parameters;
    const ULONG nameOffset = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
    ULONG length = parameters->SetFileInformation.Length;
    PVOID buffer = parameters->SetFileInformation.InfoBuffer;
    PFILE_RENAME_INFORMATION target = NULL;
    BOOLEAN ancestors = FALSE;
    ULONG generation;

    *CompletionContext = NULL;
    if (!FLT_IS_IRP_OPERATION(Data) || buffer == NULL ||
        !DreamAVCaptureProtection(Data, FltObjects, &generation)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    switch (parameters->SetFileInformation.FileInformationClass) {
    case FileDispositionInformation:
        if (length < sizeof(FILE_DISPOSITION_INFORMATION) ||
            !((PFILE_DISPOSITION_INFORMATION)buffer)->DeleteFile) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        ancestors = TRUE;
        break;
    case FileDispositionInformationEx:
        if (length < sizeof(FILE_DISPOSITION_INFORMATION_EX) ||
            !FlagOn(((PFILE_DISPOSITION_INFORMATION_EX)buffer)->Flags, FILE_DISPOSITION_DELETE)) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        ancestors = TRUE;
        break;
    case FileRenameInformation:
    case FileRenameInformationEx:
    case FileLinkInformation:
    case FileLinkInformationEx:
        ancestors = parameters->SetFileInformation.FileInformationClass == FileRenameInformation ||
            parameters->SetFileInformation.FileInformationClass == FileRenameInformationEx;
        target = buffer;
        if (length < nameOffset || target->FileNameLength == 0 ||
            target->FileNameLength % sizeof(WCHAR) != 0 ||
            target->FileNameLength > length - nameOffset) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        break;
    case FileAllocationInformation:
    case FileEndOfFileInformation:
    case FileValidDataLengthInformation:
    case FileBasicInformation:
        break;
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    return DreamAVBlockProtectedMutation(Data, FltObjects, generation, ancestors, target) ?
        FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static PDREAMAV_CONNECTION DreamAVReferenceBroker(
    _In_ PFLT_CALLBACK_DATA Data, _In_ BOOLEAN ForGate, _Out_ PDREAMAV_FILTER_STATUS Snapshot,
    _Out_writes_(DREAMAV_MAX_FILE_CHARS) PWCHAR TestPath)
{
    PDREAMAV_CONNECTION connection = NULL;
    DreamAVLock();
    if (g_Broker != NULL && !g_Unloading &&
        (!ForGate || g_Status.GateEnabled != 0) &&
        FltGetRequestorProcess(Data) != g_Broker->Process &&
        PsGetCurrentProcess() != g_Broker->Process &&
        ExAcquireRundownProtection(&g_Broker->Rundown)) {
        connection = g_Broker;
        *Snapshot = g_Status;
        if (ForGate && g_Status.TestMode != 0) {
            RtlCopyMemory(TestPath, g_TestPath, sizeof(g_TestPath));
        }
    }
    DreamAVUnlock();
    return connection;
}

static BOOLEAN DreamAVExtensionMatches(_In_ PUNICODE_STRING Extension,
                                       _In_ PCWSTR Dotted)
{
    UNICODE_STRING dotted;
    UNICODE_STRING bare;
    RtlInitUnicodeString(&dotted, Dotted);
    RtlInitUnicodeString(&bare, Dotted + 1);
    /* Windows versions differ on whether FLT_FILE_NAME_INFORMATION.Extension
     * keeps the leading period; accept both forms. */
    return RtlEqualUnicodeString(Extension, &dotted, TRUE) ||
           RtlEqualUnicodeString(Extension, &bare, TRUE);
}

static BOOLEAN DreamAVIsInteresting(_In_ PFLT_FILE_NAME_INFORMATION Info)
{
    static const PCWSTR extensions[] = {
        L".exe", L".dll", L".sys", L".scr", L".com", L".ps1", L".bat", L".cmd",
        L".js", L".jse", L".vbs", L".vbe", L".wsf", L".hta", L".lnk", L".msi"
    };
    ULONG index;
    for (index = 0; index < RTL_NUMBER_OF(extensions); ++index) {
        if (DreamAVExtensionMatches(&Info->Extension, extensions[index])) {
            return TRUE;
        }
    }
    return FALSE;
}

static PDREAMAV_FILE_MESSAGE DreamAVBuildMessage(
    _In_ PFLT_CALLBACK_DATA Data, _In_ ULONG Type, _In_ ULONG Operation,
    _In_ ULONG RequestId, _Out_ PNTSTATUS Status)
{
    PFLT_FILE_NAME_INFORMATION info = NULL;
    PDREAMAV_FILE_MESSAGE message = NULL;
    ULONG chars;

    *Status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED |
                                       FLT_FILE_NAME_QUERY_DEFAULT, &info);
    if (!NT_SUCCESS(*Status)) {
        return NULL;
    }
    *Status = FltParseFileNameInformation(info);
    if (!NT_SUCCESS(*Status)) {
        goto cleanup;
    }
    if (Type == DREAMAV_MESSAGE_EVENT) {
        BOOLEAN interesting = DreamAVIsInteresting(info);
        if (Operation == DREAMAV_FILE_OP_OPEN) {
            USHORT extensionChars = info->Extension.Length / sizeof(WCHAR);
            DreamAVLock();
            if (interesting) {
                ++g_Status.OpenInteresting;
            } else {
                ++g_Status.OpenNotInteresting;
            }
            if (extensionChars > RTL_NUMBER_OF(g_Status.LastOpenExt) - 1) {
                extensionChars = RTL_NUMBER_OF(g_Status.LastOpenExt) - 1;
            }
            RtlZeroMemory(g_Status.LastOpenExt, sizeof(g_Status.LastOpenExt));
            if (extensionChars != 0) {
                RtlCopyMemory(g_Status.LastOpenExt, info->Extension.Buffer,
                              extensionChars * sizeof(WCHAR));
            }
            g_Status.LastOpenExtChars = extensionChars;
            DreamAVUnlock();
        }
        if (!interesting) {
            goto cleanup;
        }
    }
    chars = info->Name.Length / sizeof(WCHAR);
    if (chars == 0 || chars >= DREAMAV_MAX_FILE_CHARS) {
        *Status = STATUS_NAME_TOO_LONG;
        goto cleanup;
    }
    message = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*message), DREAMAV_FILTER_TAG);
    if (message == NULL) {
        *Status = STATUS_INSUFFICIENT_RESOURCES;
        goto cleanup;
    }
    RtlZeroMemory(message, sizeof(*message));
    message->Size = sizeof(*message);
    message->Version = DREAMAV_FILTER_PROTOCOL_VERSION;
    message->MessageType = Type;
    message->RequestId = RequestId;
    message->Operation = Operation;
    message->ProcessId = FltGetRequestorProcessId(Data);
    if (Operation == DREAMAV_FILE_OP_OPEN) {
        message->DesiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
        message->CreateOptions = Data->Iopb->Parameters.Create.Options;
    }
    message->PathChars = chars;
    RtlCopyMemory(message->Path, info->Name.Buffer, info->Name.Length);
    if (Type == DREAMAV_MESSAGE_EVENT && Operation == DREAMAV_FILE_OP_OPEN) {
        DreamAVLock();
        ++g_Status.OpenBuilt;
        DreamAVUnlock();
    }

cleanup:
    FltReleaseFileNameInformation(info);
    return message;
}

static VOID DreamAVSendFileEvent(_In_ PFLT_CALLBACK_DATA Data, _In_ ULONG Operation)
{
    DREAMAV_FILTER_STATUS snapshot;
    WCHAR ignoredTestPath[DREAMAV_MAX_FILE_CHARS];
    PDREAMAV_CONNECTION connection;
    PDREAMAV_FILE_MESSAGE message;
    LARGE_INTEGER timeout;
    NTSTATUS status;

    /* -20 ms: relative wait; without it a client that is momentarily scanning
     * makes every event fail with STATUS_TIMEOUT. */
    timeout.QuadPart = -200000;
    DreamAVLock();
    if (Operation == DREAMAV_FILE_OP_OPEN) {
        ++g_Status.EventCallsOpen;
    } else {
        ++g_Status.EventCallsClose;
    }
    DreamAVUnlock();
    if (KeGetCurrentIrql() > APC_LEVEL) {
        if (Operation == DREAMAV_FILE_OP_OPEN) {
            DreamAVLock();
            ++g_Status.OpenSkippedIrql;
            DreamAVUnlock();
        }
        return;
    }
    if (Operation == DREAMAV_FILE_OP_OPEN &&
        Data->Iopb->Parameters.Create.SecurityContext == NULL) {
        DreamAVLock();
        ++g_Status.OpenSkippedSecurity;
        DreamAVUnlock();
        return;
    }
    connection = DreamAVReferenceBroker(Data, FALSE, &snapshot, ignoredTestPath);
    if (connection == NULL) {
        if (Operation == DREAMAV_FILE_OP_OPEN) {
            DreamAVLock();
            ++g_Status.OpenSkippedBroker;
            if (g_Broker == NULL) {
                ++g_Status.OpenSkippedNoBroker;
            } else {
                ++g_Status.OpenSkippedSelf;
            }
            DreamAVUnlock();
        }
        return;
    }
    message = DreamAVBuildMessage(Data, DREAMAV_MESSAGE_EVENT, Operation, 0, &status);
    if (message != NULL) {
        status = FltSendMessage(g_Filter, &connection->Port, message, sizeof(*message),
                                NULL, NULL, &timeout);
        ExFreePoolWithTag(message, DREAMAV_FILTER_TAG);
    }
    if (status != STATUS_SUCCESS) {
        DreamAVLock();
        ++g_Status.DroppedEvents;
        if (message != NULL) {
            ++g_Status.EventSendErrors;
        } else {
            ++g_Status.EventBuildErrors;
        }
        g_Status.LastEventStatus = status;
        if (Operation == DREAMAV_FILE_OP_OPEN) {
            if (message != NULL) {
                ++g_Status.OpenSendErrors;
            } else {
                ++g_Status.OpenBuildErrors;
            }
            g_Status.LastOpenStatus = status;
        } else {
            if (message != NULL) {
                ++g_Status.CloseSendErrors;
            } else {
                ++g_Status.CloseBuildErrors;
            }
            g_Status.LastCloseStatus = status;
        }
        DreamAVUnlock();
    } else if (message != NULL) {
        DreamAVLock();
        if (Operation == DREAMAV_FILE_OP_OPEN) {
            ++g_Status.OpenSent;
        } else {
            ++g_Status.CloseSent;
        }
        DreamAVUnlock();
    }
    ExReleaseRundownProtection(&connection->Rundown);
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI DreamAVPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext)
{
    DREAMAV_FILTER_STATUS snapshot;
    WCHAR testPath[DREAMAV_MAX_FILE_CHARS] = { 0 };
    UNICODE_STRING testName;
    PFLT_FILE_NAME_INFORMATION info;
    PDREAMAV_CONNECTION connection;
    PDREAMAV_FILE_MESSAGE request;
    DREAMAV_SCAN_REPLY replyPacket = { 0 };
    LARGE_INTEGER timeout;
    ULONG replyLength = sizeof(replyPacket);
    ULONG requestId;
    ULONG options = Data->Iopb->Parameters.Create.Options;
    PIO_SECURITY_CONTEXT security = Data->Iopb->Parameters.Create.SecurityContext;
    ACCESS_MASK access = security != NULL ? security->DesiredAccess : 0;
    const ACCESS_MASK mutationAccess = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
        FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE |
        GENERIC_ALL | MAXIMUM_ALLOWED;
    BOOLEAN deleteOnClose = FlagOn(options, FILE_DELETE_ON_CLOSE) != 0;
    ULONG generation;
    NTSTATUS status;
    PFLT_INSTANCE releaseInstance = NULL;
    BOOLEAN block = FALSE;
    BOOLEAN fallback = TRUE;
    enum { GateReply, GateName, GateBusy } stage;

    *CompletionContext = NULL;
    if (((options >> 24) != FILE_OPEN || deleteOnClose || FlagOn(access, mutationAccess)) &&
        DreamAVCaptureProtection(Data, FltObjects, &generation) &&
        DreamAVBlockProtectedMutation(Data, FltObjects, generation, deleteOnClose, NULL)) {
        return FLT_PREOP_COMPLETE;
    }
    if (KeGetCurrentIrql() > APC_LEVEL || Data->RequestorMode != UserMode ||
        (options >> 24) != FILE_OPEN || (options & FILE_DIRECTORY_FILE) != 0 ||
        (access & FILE_EXECUTE) == 0) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }
    connection = DreamAVReferenceBroker(Data, TRUE, &snapshot, testPath);
    if (connection == NULL) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    if (snapshot.TestMode != 0) {
        status = FltGetFileNameInformation(Data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info);
        if (!NT_SUCCESS(status)) {
            ExReleaseRundownProtection(&connection->Rundown);
            DreamAVLock();
            ++g_Status.NameErrors;
            g_Status.LastStatus = status;
            DreamAVUnlock();
            return FLT_PREOP_SUCCESS_WITH_CALLBACK;
        }
        RtlInitUnicodeString(&testName, testPath);
        if (!RtlEqualUnicodeString(&info->Name, &testName, TRUE)) {
            FltReleaseFileNameInformation(info);
            ExReleaseRundownProtection(&connection->Rundown);
            return FLT_PREOP_SUCCESS_WITH_CALLBACK;
        }
        FltReleaseFileNameInformation(info);
    }

    requestId = (ULONG)InterlockedIncrement(&g_RequestId);
    if (InterlockedIncrement(&g_Pending) > DREAMAV_MAX_PENDING) {
        stage = GateBusy;
        status = STATUS_DEVICE_BUSY;
    } else {
        request = DreamAVBuildMessage(Data, DREAMAV_MESSAGE_SCAN_REQUEST,
                                      DREAMAV_FILE_OP_OPEN, requestId, &status);
        stage = GateName;
        if (request != NULL) {
            stage = GateReply;
            // 绝对截止时间给投递和等待应答共用；关闭端口使用同一个 Port 字段。
            KeQuerySystemTime(&timeout);
            timeout.QuadPart += (LONGLONG)snapshot.TimeoutMs * 10000;
            status = FltSendMessage(g_Filter, &connection->Port, request, sizeof(*request),
                                    &replyPacket, &replyLength, &timeout);
            ExFreePoolWithTag(request, DREAMAV_FILTER_TAG);
        }
    }
    InterlockedDecrement(&g_Pending);

    DreamAVLock();
    if (g_Broker == connection && !g_Unloading && g_Status.GateEnabled != 0 &&
        g_Status.Generation == snapshot.Generation && status != STATUS_PORT_DISCONNECTED) {
        if (stage == GateBusy) {
            ++g_Status.Busy;
        } else if (stage == GateName) {
            ++g_Status.NameErrors;
        } else if (status == STATUS_TIMEOUT) {
            ++g_Status.Timeouts;
        } else if (status != STATUS_SUCCESS) {
            ++g_Status.SendErrors;
        } else if (replyLength != sizeof(replyPacket) ||
                   replyPacket.Size != sizeof(replyPacket) ||
                   replyPacket.Version != DREAMAV_FILTER_PROTOCOL_VERSION ||
                   replyPacket.RequestId != requestId ||
                   replyPacket.Decision > DREAMAV_DECISION_ERROR) {
            /* Filter Manager strips the FILTER_REPLY_HEADER from the user
             * reply before copying it into the minifilter's ReplyBuffer, so
             * the kernel buffer starts with the custom reply payload. */
            g_Status.LastReplyLength = replyLength;
            g_Status.LastReplySize = replyPacket.Size;
            g_Status.LastReplyVersion = replyPacket.Version;
            g_Status.LastReplyRequestId = replyPacket.RequestId;
            g_Status.LastReplyDecision = replyPacket.Decision;
            g_Status.LastReplyMessageStatus = (ULONG)status;
            g_Status.LastReplyStatus = (LONG)status;
            status = STATUS_DATA_ERROR;
            ++g_Status.InvalidReplies;
        } else if (replyPacket.Decision == DREAMAV_DECISION_ERROR) {
            status = STATUS_UNSUCCESSFUL;
            ++g_Status.BrokerErrors;
        } else {
            fallback = FALSE;
            block = replyPacket.Decision == DREAMAV_DECISION_BLOCK;
        }
        if (fallback) {
            g_Status.LastStatus = status;
            g_Status.LastRequestId = requestId;
            block = snapshot.FailClosed != 0;
            if (block) {
                ++g_Status.FallbackBlocked;
            } else {
                ++g_Status.FallbackAllowed;
            }
        }
        if (block) {
            ++g_Status.Blocked;
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
        } else {
            ++g_Status.Allowed;
        }
    } else if (status == STATUS_PORT_DISCONNECTED && g_Broker == connection &&
               g_Status.GateEnabled != 0) {
        ++g_Status.SendErrors;
        g_Status.LastStatus = status;
        g_Status.LastRequestId = requestId;
        releaseInstance = DreamAVResetPolicy();
    }
    DreamAVUnlock();
    if (releaseInstance != NULL) {
        FltObjectDereference(releaseInstance);
    }
    ExReleaseRundownProtection(&connection->Rundown);
    return block ? FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

static FLT_POSTOP_CALLBACK_STATUS FLTAPI DreamAVPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    if (!(Flags & FLTFL_POST_OPERATION_DRAINING) && NT_SUCCESS(Data->IoStatus.Status) &&
        Data->IoStatus.Status != STATUS_REPARSE) {
        DreamAVSendFileEvent(Data, DREAMAV_FILE_OP_OPEN);
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static NTSTATUS FLTAPI DreamAVConnect(
    _In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext, _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    PDREAMAV_CONNECTION connection;
    PFLT_INSTANCE releaseInstance = NULL;
    NTSTATUS status = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionCookie = NULL;

    connection = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*connection), DREAMAV_FILTER_TAG);
    if (connection == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(connection, sizeof(*connection));
    connection->Port = ClientPort;
    ExInitializeRundownProtection(&connection->Rundown);
    connection->StatusOnly = ServerPortCookie == &g_StatusPort;
    connection->Process = PsGetCurrentProcess();
    ObReferenceObject(connection->Process);
    if (!connection->StatusOnly) {
        DreamAVLock();
        if (g_Unloading || g_Broker != NULL) {
            status = STATUS_DEVICE_BUSY;
        } else {
            releaseInstance = DreamAVResetPolicy();
            g_Broker = connection;
            g_Status.Connected = 1;
            g_Status.BrokerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        }
        DreamAVUnlock();
    }
    if (releaseInstance != NULL) {
        FltObjectDereference(releaseInstance);
    }
    if (NT_SUCCESS(status)) {
        *ConnectionCookie = connection;
    } else {
        ObDereferenceObject(connection->Process);
        ExFreePoolWithTag(connection, DREAMAV_FILTER_TAG);
    }
    return status;
}

static VOID FLTAPI DreamAVDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    PDREAMAV_CONNECTION connection = ConnectionCookie;
    PFLT_INSTANCE releaseInstance = NULL;
    if (connection == NULL) {
        return;
    }
    if (!connection->StatusOnly) {
        DreamAVLock();
        if (g_Broker == connection) {
            g_Broker = NULL;
            g_Status.Connected = 0;
            ++g_Status.Disconnects;
            releaseInstance = DreamAVResetPolicy();
        }
        DreamAVUnlock();
    }
    if (releaseInstance != NULL) {
        FltObjectDereference(releaseInstance);
    }
    FltCloseClientPort(g_Filter, &connection->Port);
    ExWaitForRundownProtectionRelease(&connection->Rundown);
    ObDereferenceObject(connection->Process);
    ExFreePoolWithTag(connection, DREAMAV_FILTER_TAG);
}

static NTSTATUS FLTAPI DreamAVInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType, _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    PFLT_CONTEXT context;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(Flags);
    if (VolumeDeviceType == FILE_DEVICE_DISK_FILE_SYSTEM && VolumeFilesystemType == FLT_FSTYPE_NTFS) {
        status = FltAllocateContext(FltObjects->Filter, FLT_INSTANCE_CONTEXT,
                                    sizeof(DREAMAV_INSTANCE), NonPagedPoolNx, &context);
        if (NT_SUCCESS(status)) {
            ((PDREAMAV_INSTANCE)context)->Detaching = FALSE;
            (VOID)FltSetInstanceContext(FltObjects->Instance, FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                        context, NULL);
            FltReleaseContext(context);
        }
    }
    return STATUS_SUCCESS;
}

static VOID FLTAPI DreamAVInstanceTeardownStart(
    _In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_TEARDOWN_FLAGS Reason)
{
    PFLT_CONTEXT context = NULL;
    PFLT_INSTANCE releaseInstance = NULL;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(Reason);
    status = FltGetInstanceContext(FltObjects->Instance, &context);
    DreamAVLock();
    if (NT_SUCCESS(status)) {
        ((PDREAMAV_INSTANCE)context)->Detaching = TRUE;
    }
    if (g_ProtectedInstance == FltObjects->Instance) {
        releaseInstance = DreamAVClearProtectedRoot();
    }
    DreamAVUnlock();
    if (releaseInstance != NULL) {
        FltObjectDereference(releaseInstance);
    }
    if (NT_SUCCESS(status)) {
        FltReleaseContext(context);
    }
}

static BOOLEAN DreamAVOwnsBroker(_In_ PDREAMAV_CONNECTION Connection)
{
    return !g_Unloading && g_Broker != NULL &&
        PsGetCurrentProcess() == g_Broker->Process &&
        (Connection->StatusOnly || g_Broker == Connection);
}

static NTSTATUS DreamAVSetProtectedRoot(
    _In_ PDREAMAV_CONNECTION Connection, _In_ const DREAMAV_CONTROL *Control)
{
    static const UNICODE_STRING devicePrefix = RTL_CONSTANT_STRING(L"\\Device\\HarddiskVolume");
    const ULONG prefixChars = devicePrefix.Length / sizeof(WCHAR);
    UNICODE_STRING volumeName;
    PFLT_VOLUME volume;
    PFLT_INSTANCE instance;
    PFLT_CONTEXT context;
    PFLT_INSTANCE previousInstance = NULL;
    ULONG index;
    NTSTATUS status;

    if (Connection->StatusOnly) {
        return STATUS_ACCESS_DENIED;
    }
    if (Control->PathChars == 0) {
        PFLT_INSTANCE releaseInstance = NULL;
        DreamAVLock();
        status = DreamAVOwnsBroker(Connection) ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
        if (NT_SUCCESS(status)) {
            releaseInstance = DreamAVClearProtectedRoot();
        }
        DreamAVUnlock();
        if (releaseInstance != NULL) {
            FltObjectDereference(releaseInstance);
        }
        return status;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || Control->PathChars <= prefixChars + 2 ||
        Control->Path[Control->PathChars - 1] == L'\\') {
        return STATUS_INVALID_PARAMETER;
    }
    volumeName.Buffer = (PWCHAR)Control->Path;
    volumeName.Length = devicePrefix.Length;
    volumeName.MaximumLength = devicePrefix.Length;
    if (!RtlEqualUnicodeString(&volumeName, &devicePrefix, TRUE)) {
        return STATUS_INVALID_PARAMETER;
    }
    for (index = prefixChars; index < Control->PathChars &&
         Control->Path[index] >= L'0' && Control->Path[index] <= L'9'; ++index) {
    }
    if (index == prefixChars || index >= Control->PathChars - 1 || Control->Path[index] != L'\\') {
        return STATUS_INVALID_PARAMETER;
    }
    volumeName.Length = (USHORT)(index * sizeof(WCHAR));
    volumeName.MaximumLength = volumeName.Length;
    status = FltGetVolumeFromName(g_Filter, &volumeName, &volume);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FltGetVolumeInstanceFromName(g_Filter, volume, NULL, &instance);
    FltObjectDereference(volume);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FltGetInstanceContext(instance, &context);
    if (NT_SUCCESS(status)) {
        DreamAVLock();
        if (!DreamAVOwnsBroker(Connection)) {
            status = STATUS_ACCESS_DENIED;
        } else if (((PDREAMAV_INSTANCE)context)->Detaching) {
            status = STATUS_FLT_DELETING_OBJECT;
        } else {
            previousInstance = g_ProtectedInstance;
            g_ProtectedRootBytes = (USHORT)(Control->PathChars * sizeof(WCHAR));
            RtlCopyMemory(g_ProtectedRoot, Control->Path, g_ProtectedRootBytes);
            /* Transfer the reference returned by FltGetVolumeInstanceFromName
             * to the protected-root state.  The unconditional dereference at
             * the end of this function then must not consume this reference. */
            g_ProtectedInstance = instance;
            ++g_ProtectedGeneration;
            WriteULongRelease(&g_Status.ProtectedRootEnabled, 1);
            /* The replaced reference is released after dropping g_StateLock. */
            instance = NULL;
        }
        DreamAVUnlock();
        FltReleaseContext(context);
        if (NT_SUCCESS(status) && previousInstance != NULL) {
            FltObjectDereference(previousInstance);
        }
    }
    if (instance != NULL) {
        FltObjectDereference(instance);
    }
    return status;
}

static NTSTATUS FLTAPI DreamAVMessage(
    _In_opt_ PVOID PortCookie, _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength, _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength, _Out_ PULONG ReturnOutputBufferLength)
{
    PDREAMAV_CONNECTION connection = PortCookie;
    DREAMAV_CONTROL control;
    DREAMAV_FILTER_STATUS snapshot;
    ULONG index;
    NTSTATUS status = STATUS_SUCCESS;

    *ReturnOutputBufferLength = 0;
    if (connection == NULL || InputBuffer == NULL || InputBufferLength != sizeof(control)) {
        return STATUS_INVALID_PARAMETER;
    }
    // Filter Manager 探测用户地址，但没有复制缓冲区，也不保证对齐。
    __try {
        RtlCopyMemory(&control, InputBuffer, sizeof(control));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    if (control.Size != sizeof(control) || control.Version != DREAMAV_FILTER_PROTOCOL_VERSION) {
        return STATUS_REVISION_MISMATCH;
    }
    if (control.Command == DREAMAV_CONTROL_GET_STATUS) {
        if (OutputBuffer == NULL || OutputBufferLength < sizeof(snapshot)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        DreamAVLock();
        snapshot = g_Status;
        DreamAVUnlock();
        __try {
            RtlCopyMemory(OutputBuffer, &snapshot, sizeof(snapshot));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return GetExceptionCode();
        }
        *ReturnOutputBufferLength = sizeof(snapshot);
        return STATUS_SUCCESS;
    }
    if (control.PathChars >= DREAMAV_MAX_FILE_CHARS || control.Path[control.PathChars] != L'\0') {
        return STATUS_INVALID_PARAMETER;
    }
    for (index = 0; index < control.PathChars; ++index) {
        if (control.Path[index] == L'\0') {
            return STATUS_INVALID_PARAMETER;
        }
    }
    switch (control.Command) {
    case DREAMAV_CONTROL_SET_PROTECTED_ROOT:
        if (control.GateEnabled || control.FailClosed || control.TestMode || control.TimeoutMs) {
            return STATUS_INVALID_PARAMETER;
        }
        return DreamAVSetProtectedRoot(connection, &control);
    case DREAMAV_CONTROL_RESET_POLICY:
        if (control.PathChars || control.GateEnabled || control.FailClosed ||
            control.TestMode || control.TimeoutMs) {
            return STATUS_INVALID_PARAMETER;
        }
        {
        PFLT_INSTANCE releaseInstance = NULL;
        DreamAVLock();
        if (DreamAVOwnsBroker(connection)) {
            releaseInstance = DreamAVResetPolicy();
        } else {
            status = STATUS_ACCESS_DENIED;
        }
        DreamAVUnlock();
        if (releaseInstance != NULL) {
            FltObjectDereference(releaseInstance);
        }
        return status;
        }
    case DREAMAV_CONTROL_SET_POLICY:
        if (control.GateEnabled > 1 || control.FailClosed > control.GateEnabled ||
            control.TestMode > control.GateEnabled ||
            (connection->StatusOnly && control.GateEnabled != 0) ||
            (control.TestMode != 0 && (control.FailClosed != 0 || control.PathChars == 0)) ||
            (control.TestMode == 0 && control.PathChars != 0) ||
            control.TimeoutMs < DREAMAV_GATE_TIMEOUT_MIN_MS ||
            control.TimeoutMs > DREAMAV_GATE_TIMEOUT_MAX_MS) {
            return STATUS_INVALID_PARAMETER;
        }
        DreamAVLock();
        if (DreamAVOwnsBroker(connection)) {
            g_Status.GateEnabled = control.GateEnabled;
            g_Status.FailClosed = control.FailClosed;
            g_Status.TestMode = control.TestMode;
            g_Status.TimeoutMs = control.TimeoutMs;
            RtlCopyMemory(g_TestPath, control.Path, (control.PathChars + 1) * sizeof(WCHAR));
            ++g_Status.Generation;
        } else {
            status = STATUS_ACCESS_DENIED;
        }
        DreamAVUnlock();
        return status;
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

static NTSTATUS FLTAPI DreamAVFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    PFLT_INSTANCE releaseInstance;
    UNREFERENCED_PARAMETER(Flags);
    DreamAVLock();
    g_Unloading = TRUE;
    releaseInstance = DreamAVResetPolicy();
    DreamAVUnlock();
    if (releaseInstance != NULL) {
        FltObjectDereference(releaseInstance);
    }
    if (g_StatusPort != NULL) {
        FltCloseCommunicationPort(g_StatusPort);
        g_StatusPort = NULL;
    }
    if (g_ServerPort != NULL) {
        FltCloseCommunicationPort(g_ServerPort);
        g_ServerPort = NULL;
    }
    FltUnregisterFilter(g_Filter);
    g_Filter = NULL;
    return STATUS_SUCCESS;
}

static const FLT_CONTEXT_REGISTRATION g_Contexts[] = {
    { FLT_INSTANCE_CONTEXT, 0, NULL, sizeof(DREAMAV_INSTANCE), DREAMAV_FILTER_TAG,
      NULL, NULL, NULL },
    { FLT_CONTEXT_END }
};

static const FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    { IRP_MJ_CREATE, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO,
      DreamAVPreCreate, DreamAVPostCreate },
    { IRP_MJ_WRITE, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, DreamAVPreWrite, NULL },
    { IRP_MJ_SET_INFORMATION, 0, DreamAVPreSetInformation, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION g_Registration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    g_Contexts,
    g_Callbacks,
    DreamAVFilterUnload,
    DreamAVInstanceSetup,
    NULL,
    DreamAVInstanceTeardownStart,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

static NTSTATUS DreamAVCreatePort(_In_ PCWSTR Name, _Out_ PFLT_PORT *Port,
                                  _In_ PSECURITY_DESCRIPTOR Security,
                                  _In_opt_ PVOID Cookie, _In_ LONG MaxConnections)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING portName;
    RtlInitUnicodeString(&portName, Name);
    InitializeObjectAttributes(&attributes, &portName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, Security);
    return FltCreateCommunicationPort(g_Filter, Port, &attributes, Cookie,
                                      DreamAVConnect, DreamAVDisconnect, DreamAVMessage,
                                      MaxConnections);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR security = NULL;
    UNREFERENCED_PARAMETER(RegistryPath);

    ExInitializePushLock(&g_StateLock);
    g_Status.Size = sizeof(g_Status);
    g_Status.Version = DREAMAV_FILTER_PROTOCOL_VERSION;
    g_Status.TimeoutMs = DREAMAV_GATE_TIMEOUT_MS;
    status = FltRegisterFilter(DriverObject, &g_Registration, &g_Filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FltBuildDefaultSecurityDescriptor(&security, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        status = DreamAVCreatePort(DREAMAV_FILTER_PORT, &g_ServerPort, security, NULL, 1);
        if (NT_SUCCESS(status)) {
            status = DreamAVCreatePort(DREAMAV_FILTER_STATUS_PORT, &g_StatusPort, security,
                                       &g_StatusPort, 16);
        }
        FltFreeSecurityDescriptor(security);
    }
    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(g_Filter);
    }
    if (!NT_SUCCESS(status)) {
        if (g_StatusPort != NULL) {
            FltCloseCommunicationPort(g_StatusPort);
            g_StatusPort = NULL;
        }
        if (g_ServerPort != NULL) {
            FltCloseCommunicationPort(g_ServerPort);
            g_ServerPort = NULL;
        }
        if (g_Filter != NULL) {
            FltUnregisterFilter(g_Filter);
            g_Filter = NULL;
        }
    }
    return status;
}
