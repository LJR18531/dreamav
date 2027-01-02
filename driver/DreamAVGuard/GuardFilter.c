#include <ntifs.h>
#include <fltkernel.h>
#include "GuardPolicy.h"
/* ExAllocatePoolWithTag 仍在用：ExAllocatePool2 只在 Windows 10 2004+ 导出，
 * 会让驱动在更早的 Win10（1507~1909）上因缺导入而无法加载。 */
#pragma warning(disable: 4996)


#define GUARD_PATH_CHARS 1024u

typedef struct _GUARD_CONTROL {
    ULONG Size, Version, Command, FileMode, RegistryMode, ProcessMode, RootChars, ImageChars;
    WCHAR Root[GUARD_PATH_CHARS];
    WCHAR Image[GUARD_PATH_CHARS];
} GUARD_CONTROL;

typedef struct _GUARD_REPORT {
    GUARD_STATUS Policy;
    ULONG FileBlocked, FileCompleted, FileNameErrors;
} GUARD_REPORT;

C_ASSERT(sizeof(GUARD_CONTROL) == 4128);
C_ASSERT(sizeof(GUARD_REPORT) == 56);

static PFLT_FILTER g_Filter;
static PFLT_PORT g_ControlPort, g_StatusPort;
typedef struct _GUARD_CONNECTION {
    PFLT_PORT Port;
    BOOLEAN Control;
} GUARD_CONNECTION;

static PEPROCESS g_Owner;
static EX_PUSH_LOCK g_ControlLock;
static WCHAR g_TransactionBuffer[2][GUARD_PATH_CHARS];
static UNICODE_STRING g_Transaction[2];
static BOOLEAN g_Stopping;
static WCHAR g_RootBuffer[GUARD_PATH_CHARS];
static UNICODE_STRING g_Root;
static volatile LONG g_FileBlocked, g_FileCompleted, g_FileNameErrors;
static const UNICODE_STRING g_RootSuffix = RTL_CONSTANT_STRING(GUARD_ROOT_SUFFIX);
static const UNICODE_STRING g_DevicePrefix = RTL_CONSTANT_STRING(L"\\Device\\HarddiskVolume");

static VOID Lock(VOID)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_ControlLock);
}

static VOID ReleaseControlLock(VOID)
{
    ExReleasePushLockExclusive(&g_ControlLock);
    KeLeaveCriticalRegion();
}

static BOOLEAN Prefix(PCUNICODE_STRING Root, PCUNICODE_STRING Name)
{
    WCHAR next;
    if (!RtlPrefixUnicodeString(Root, Name, TRUE)) return FALSE;
    if (Root->Length == Name->Length) return TRUE;
    next = Name->Buffer[Root->Length / sizeof(WCHAR)];
    return next == L'\\' || next == L':';
}

static BOOLEAN Match(PCUNICODE_STRING Name, BOOLEAN Ancestors)
{
    return g_Root.Length != 0 && (Prefix(&g_Root, Name) || (Ancestors && Prefix(Name, &g_Root)));
}

static BOOLEAN TransactionContains(PCUNICODE_STRING Name)
{
    return Name != NULL &&
        ((g_Transaction[0].Length != 0 && RtlEqualUnicodeString(&g_Transaction[0], Name, TRUE)) ||
         (g_Transaction[1].Length != 0 && RtlEqualUnicodeString(&g_Transaction[1], Name, TRUE)));
}

static VOID ClearTransaction(VOID)
{
    g_Transaction[0].Length = 0;
    g_Transaction[1].Length = 0;
}

static BOOLEAN IsTransactionPath(PCUNICODE_STRING Name)
{
    USHORT i, end = Name->Length / sizeof(WCHAR);
    if (g_Root.Length == 0 || Name->Length <= g_Root.Length + sizeof(WCHAR) ||
        !Prefix(&g_Root, Name) || Name->Buffer[g_Root.Length / sizeof(WCHAR)] != L'\\') return FALSE;
    for (i = (USHORT)(g_Root.Length / sizeof(WCHAR) + 1); i < end; ++i) {
        WCHAR unit = Name->Buffer[i];
        if (unit == L'\\' || unit == L'/' || unit == L':' || unit < 0x20) return FALSE;
    }
    return Name->Buffer[end - 1] != L'.' && Name->Buffer[end - 1] != L' ';
}

static BOOLEAN ValidRoot(PCUNICODE_STRING Root)
{
    UNICODE_STRING suffix;
    USHORT start, pos, total;
    if (!RtlPrefixUnicodeString(&g_DevicePrefix, Root, TRUE)) return FALSE;
    start = g_DevicePrefix.Length / sizeof(WCHAR);
    total = Root->Length / sizeof(WCHAR);
    for (pos = start; pos < total && Root->Buffer[pos] >= L'0' && Root->Buffer[pos] <= L'9'; ++pos) { }
    if (pos == start) return FALSE;
    suffix.Buffer = Root->Buffer + pos;
    suffix.Length = (USHORT)((total - pos) * sizeof(WCHAR));
    suffix.MaximumLength = suffix.Length;
    return RtlEqualUnicodeString(&suffix, &g_RootSuffix, TRUE);
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI PreOperation(PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS Objects, PVOID *Completion)
{
    const FLT_FILE_NAME_OPTIONS nameOptions = FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT;
    const FLT_IO_PARAMETER_BLOCK *io = Data->Iopb;
    const ACCESS_MASK mutation = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
        FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED;
    PFLT_FILE_NAME_INFORMATION source = NULL, destination = NULL;
    PFILE_RENAME_INFORMATION target = NULL;
    BOOLEAN ancestors = FALSE, matched = FALSE, deny = FALSE;
    ULONG mode;
    BOOLEAN nameError = FALSE;

    *Completion = NULL;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || Data->RequestorMode != UserMode ||
        FlagOn(io->IrpFlags, IRP_PAGING_IO) || GuardFileMode() == GUARD_ALLOW) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    switch (io->MajorFunction) {
    case IRP_MJ_CREATE:
        ancestors = FlagOn(io->Parameters.Create.Options, FILE_DELETE_ON_CLOSE) != 0;
        if (!ancestors && (io->Parameters.Create.Options >> 24) == FILE_OPEN &&
            (FlagOn(io->OperationFlags, SL_OPEN_TARGET_DIRECTORY) ||
             (io->Parameters.Create.SecurityContext != NULL &&
              !FlagOn(io->Parameters.Create.SecurityContext->DesiredAccess, mutation)))) return FLT_PREOP_SUCCESS_NO_CALLBACK;
        break;
    case IRP_MJ_SET_INFORMATION:
        if (!FLT_IS_IRP_OPERATION(Data) || io->Parameters.SetFileInformation.InfoBuffer == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;
        switch (io->Parameters.SetFileInformation.FileInformationClass) {
        /* Handle-local I/O settings are not writes to the protected file. */
        case FilePositionInformation:
        case FileModeInformation:
        case FileCompletionInformation:
        case FileReplaceCompletionInformation:
        case FileIoCompletionNotificationInformation:
        case FileIoPriorityHintInformation:
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        case FileRenameInformation:
        case FileRenameInformationEx:
        case FileLinkInformation:
        case FileLinkInformationEx: {
            ULONG header = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
            ULONG length = io->Parameters.SetFileInformation.Length;
            target = io->Parameters.SetFileInformation.InfoBuffer;
            if (length < header || target->FileNameLength == 0 ||
                target->FileNameLength % sizeof(WCHAR) || target->FileNameLength > length - header) return FLT_PREOP_SUCCESS_NO_CALLBACK;
            ancestors = TRUE;
            break;
        }
        case FileDispositionInformation: {
            PFILE_DISPOSITION_INFORMATION disposition = io->Parameters.SetFileInformation.InfoBuffer;
            if (io->Parameters.SetFileInformation.Length < sizeof(*disposition) || !disposition->DeleteFile)
                return FLT_PREOP_SUCCESS_NO_CALLBACK;
            ancestors = TRUE;
            break;
        }
        case FileDispositionInformationEx: {
            PFILE_DISPOSITION_INFORMATION_EX disposition = io->Parameters.SetFileInformation.InfoBuffer;
            if (io->Parameters.SetFileInformation.Length < sizeof(*disposition) ||
                !FlagOn(disposition->Flags, FILE_DISPOSITION_DELETE)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
            ancestors = TRUE;
            break;
        }
        default:
            break;
        }
        break;
    default:
        break;
    }
    if (!NT_SUCCESS(FltGetFileNameInformation(Data, nameOptions, &source))) {
        source = NULL;
        nameError = TRUE;
    }
    if (target != NULL && !NT_SUCCESS(FltGetDestinationFileNameInformation(Objects->Instance,
        Objects->FileObject, target->RootDirectory, target->FileName, target->FileNameLength,
        nameOptions, &destination))) {
        destination = NULL;
        nameError = TRUE;
    }
    Lock();
    mode = GuardFileMode();
    if (!g_Stopping && mode != GUARD_ALLOW) {
        if (nameError) InterlockedIncrement(&g_FileNameErrors);
        matched = (source != NULL && Match(&source->Name, ancestors)) ||
                  (destination != NULL && Match(&destination->Name, FALSE));
        if (matched && io->MajorFunction != IRP_MJ_CLEANUP) {
            deny = mode == GUARD_BLOCK || (mode == GUARD_MANAGED &&
                (FltGetRequestorProcess(Data) != g_Owner || PsGetCurrentProcess() != g_Owner ||
                 source == NULL || nameError ||
                 (Match(&source->Name, ancestors) && !TransactionContains(&source->Name)) ||
                 (destination != NULL && Match(&destination->Name, FALSE) &&
                  !TransactionContains(&destination->Name))));
        }
    }
    ReleaseControlLock();
    if (source != NULL) FltReleaseFileNameInformation(source);
    if (destination != NULL) FltReleaseFileNameInformation(destination);
    if (!matched) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (deny && FLT_IS_FASTIO_OPERATION(Data)) return FLT_PREOP_DISALLOW_FASTIO;
    GuardAuditFile();
    if (!deny) return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    InterlockedIncrement(&g_FileBlocked);
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static FLT_POSTOP_CALLBACK_STATUS FLTAPI PostOperation(PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS Objects, PVOID Completion, FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Objects);
    UNREFERENCED_PARAMETER(Completion);
    if (!FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) && NT_SUCCESS(Data->IoStatus.Status) &&
        Data->IoStatus.Status != STATUS_REPARSE) InterlockedIncrement(&g_FileCompleted);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static NTSTATUS FLTAPI Connect(PFLT_PORT ClientPort, PVOID ServerCookie, PVOID Context,
    ULONG ContextBytes, PVOID *Cookie)
{
    NTSTATUS status = STATUS_SUCCESS;
    GUARD_CONNECTION *connection;
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(ContextBytes);
    *Cookie = NULL;
    connection = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*connection), 'uAvD');
    if (connection == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(connection, sizeof(*connection));
    connection->Port = ClientPort;
    connection->Control = ServerCookie == &g_ControlPort;
    Lock();
    if (g_Stopping || (connection->Control && g_Owner != NULL)) status = STATUS_DEVICE_BUSY;
    else if (connection->Control) {
        g_Owner = PsGetCurrentProcess();
        ObReferenceObject(g_Owner);
    }
    ReleaseControlLock();
    if (NT_SUCCESS(status)) *Cookie = connection;
    else ExFreePoolWithTag(connection, 'uAvD');
    return status;
}

static VOID FLTAPI Disconnect(PVOID Cookie)
{
    GUARD_CONNECTION *connection = Cookie;
    PEPROCESS owner = NULL;
    if (connection->Control) {
        Lock();
        owner = g_Owner;
        g_Owner = NULL;
        g_Root.Length = 0;
        ClearTransaction();
        GuardPolicyReset();
        ReleaseControlLock();
    }
    FltCloseClientPort(g_Filter, &connection->Port);
    if (owner != NULL) ObDereferenceObject(owner);
    ExFreePoolWithTag(connection, 'uAvD');
}

static BOOLEAN ParsePath(PWCHAR Buffer, ULONG Chars, PUNICODE_STRING Path)
{
    ULONG i;
    if (Chars >= GUARD_PATH_CHARS || Buffer[Chars] != L'\0') return FALSE;
    for (i = 0; i < Chars; ++i) if (Buffer[i] == L'\0') return FALSE;
    Path->Buffer = Buffer;
    Path->Length = (USHORT)(Chars * sizeof(WCHAR));
    Path->MaximumLength = Path->Length;
    return TRUE;
}

static LONG MessageExceptionFilter(NTSTATUS Code)
{
    return (Code == STATUS_ACCESS_VIOLATION || Code == STATUS_IN_PAGE_ERROR ||
            Code == STATUS_GUARD_PAGE_VIOLATION || Code == STATUS_DATATYPE_MISALIGNMENT)
        ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

static NTSTATUS FLTAPI Message(PVOID Cookie, PVOID Input, ULONG InputBytes,
    PVOID Output, ULONG OutputBytes, PULONG Written)
{
    GUARD_CONNECTION *connection = Cookie;
    GUARD_CONTROL *control;
    GUARD_REPORT report;
    UNICODE_STRING root, image;
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    *Written = 0;
    if (Input == NULL || InputBytes != sizeof(*control)) return STATUS_INVALID_PARAMETER;
    control = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*control), 'uAvD');
    if (control == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(control, sizeof(*control));
    __try { RtlCopyMemory(control, Input, sizeof(*control)); }
    __except (MessageExceptionFilter(GetExceptionCode())) { status = GetExceptionCode(); goto done; }
    if (control->Size != sizeof(*control) || control->Version != GUARD_POLICY_VERSION) {
        status = STATUS_REVISION_MISMATCH;
        goto done;
    }
    if (control->Command == GUARD_CONTROL_GET_POLICY) {
        if (Output == NULL || OutputBytes < sizeof(report)) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        Lock();
        GuardPolicyStatus(&report.Policy);
        report.FileBlocked = ReadNoFence(&g_FileBlocked);
        report.FileCompleted = ReadNoFence(&g_FileCompleted);
        report.FileNameErrors = ReadNoFence(&g_FileNameErrors);
        ReleaseControlLock();
        __try { RtlCopyMemory(Output, &report, sizeof(report)); }
        __except (MessageExceptionFilter(GetExceptionCode())) { status = GetExceptionCode(); goto done; }
        *Written = sizeof(report);
        status = STATUS_SUCCESS;
    } else if (OutputBytes == 0 && ParsePath(control->Root, control->RootChars, &root) &&
               ParsePath(control->Image, control->ImageChars, &image)) {
        Lock();
        if (g_Stopping || connection == NULL || !connection->Control || g_Owner != PsGetCurrentProcess()) {
            status = STATUS_ACCESS_DENIED;
        } else if (control->Command == GUARD_CONTROL_SET_POLICY &&
                   (control->FileMode == GUARD_ALLOW && control->ProcessMode == GUARD_ALLOW ?
                    root.Length == 0 : ValidRoot(&root)) &&
                   (image.Length == 0 || (root.Length != 0 && Prefix(&root, &image)))) {
            status = GuardPolicySet(control->FileMode, control->RegistryMode, control->ProcessMode, &image);
            if (NT_SUCCESS(status)) {
                RtlCopyUnicodeString(&g_Root, &root);
                ClearTransaction();
            }
        } else if (control->FileMode == 0 && control->RegistryMode == 0 && control->ProcessMode == 0 &&
                   GuardFileMode() == GUARD_MANAGED) {
            if (control->Command == GUARD_CONTROL_BEGIN_FILE_TX && g_Transaction[0].Length == 0 &&
                IsTransactionPath(&root) && (image.Length == 0 || IsTransactionPath(&image))) {
                RtlCopyUnicodeString(&g_Transaction[0], &root);
                RtlCopyUnicodeString(&g_Transaction[1], &image);
                status = STATUS_SUCCESS;
            } else if (control->Command == GUARD_CONTROL_END_FILE_TX && root.Length == 0 && image.Length == 0) {
                ClearTransaction();
                status = STATUS_SUCCESS;
            }
        }
        ReleaseControlLock();
    }
done:
    ExFreePoolWithTag(control, 'uAvD');
    return status;
}

static NTSTATUS FLTAPI InstanceSetup(PCFLT_RELATED_OBJECTS Objects, FLT_INSTANCE_SETUP_FLAGS Flags,
    DEVICE_TYPE DeviceType, FLT_FILESYSTEM_TYPE FileSystem)
{
    UNREFERENCED_PARAMETER(Objects);
    UNREFERENCED_PARAMETER(Flags);
    return DeviceType == FILE_DEVICE_DISK_FILE_SYSTEM && FileSystem == FLT_FSTYPE_NTFS ?
        STATUS_SUCCESS : STATUS_FLT_DO_NOT_ATTACH;
}

static NTSTATUS FLTAPI Unload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    Lock();
    g_Stopping = TRUE;
    ClearTransaction();
    GuardPolicyReset();
    ReleaseControlLock();
    if (g_ControlPort != NULL) FltCloseCommunicationPort(g_ControlPort);
    if (g_StatusPort != NULL) FltCloseCommunicationPort(g_StatusPort);
    GuardPolicyStop();
    FltUnregisterFilter(g_Filter);
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION g_Operations[] = {
    { IRP_MJ_CREATE, 0, PreOperation, PostOperation },
    { IRP_MJ_WRITE, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, PreOperation, PostOperation },
    { IRP_MJ_SET_INFORMATION, 0, PreOperation, PostOperation },
    { IRP_MJ_CLEANUP, 0, PreOperation, PostOperation },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION g_Registration = {
    sizeof(FLT_REGISTRATION), FLT_REGISTRATION_VERSION, 0, NULL, g_Operations, Unload, InstanceSetup
};

static NTSTATUS OpenPort(PCWSTR Name, PFLT_PORT *Port, PSECURITY_DESCRIPTOR Security, LONG Limit)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    RtlInitUnicodeString(&name, Name);
    InitializeObjectAttributes(&attributes, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, Security);
    return FltCreateCommunicationPort(g_Filter, Port, &attributes, Port, Connect, Disconnect, Message, Limit);
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    PSECURITY_DESCRIPTOR security = NULL;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(RegistryPath);
    ExInitializePushLock(&g_ControlLock);
    g_Root.Buffer = g_RootBuffer;
    g_Root.MaximumLength = sizeof(g_RootBuffer);
    RtlInitEmptyUnicodeString(&g_Transaction[0], g_TransactionBuffer[0], sizeof(g_TransactionBuffer[0]));
    RtlInitEmptyUnicodeString(&g_Transaction[1], g_TransactionBuffer[1], sizeof(g_TransactionBuffer[1]));
    status = GuardPolicyStart(DriverObject);
    if (!NT_SUCCESS(status)) return status;
    status = FltRegisterFilter(DriverObject, &g_Registration, &g_Filter);
    if (!NT_SUCCESS(status)) { GuardPolicyStop(); return status; }
    status = FltBuildDefaultSecurityDescriptor(&security, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        status = OpenPort(L"\\DreamAVGuardControl", &g_ControlPort, security, 1);
        if (NT_SUCCESS(status)) status = OpenPort(L"\\DreamAVGuardStatus", &g_StatusPort, security, 16);
        FltFreeSecurityDescriptor(security);
    }
    if (NT_SUCCESS(status)) status = FltStartFiltering(g_Filter);
    if (!NT_SUCCESS(status)) (VOID)Unload(0);
    return status;
}
