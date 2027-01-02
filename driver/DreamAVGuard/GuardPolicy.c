#include <ntifs.h>
#include "GuardPolicy.h"

extern PULONG InitSafeBootMode;

C_ASSERT(sizeof(GUARD_STATUS) == 44);

static const UNICODE_STRING g_RegistryRoot = RTL_CONSTANT_STRING(L"\\Registry\\Machine\\Software\\DreamAVGuard");
static const UNICODE_STRING g_RegistryRoot32 = RTL_CONSTANT_STRING(L"\\Registry\\Machine\\Software\\Wow6432Node\\DreamAVGuard");
static const UNICODE_STRING g_ProtectedFolder = RTL_CONSTANT_STRING(GUARD_ROOT_SUFFIX);
static LARGE_INTEGER g_RegistryCookie;
static EX_PUSH_LOCK g_PolicyLock;
static BOOLEAN g_RegistryRegistered, g_ProcessRegistered, g_SafeMode;
static volatile LONG g_FileMode, g_RegistryMode, g_ProcessMode;
static volatile LONG g_FileAudited, g_RegistryAudited, g_RegistryBlocked, g_ProcessAudited, g_ProcessBlocked;
static WCHAR g_ProcessPathBuffer[1024];
static UNICODE_STRING g_ProcessPath;

static BOOLEAN UnderPath(PCUNICODE_STRING Root, PCUNICODE_STRING Name)
{
    return Name != NULL && RtlPrefixUnicodeString(Root, Name, TRUE) &&
        (Root->Length == Name->Length || Name->Buffer[Root->Length / sizeof(WCHAR)] == L'\\');
}

static BOOLEAN IsRegistryPath(PCUNICODE_STRING Name)
{
    return UnderPath(&g_RegistryRoot, Name) || UnderPath(&g_RegistryRoot32, Name);
}

static BOOLEAN IsCombinedRegistryPath(PCUNICODE_STRING Parent, PCUNICODE_STRING Leaf)
{
    WCHAR buffer[128];
    UNICODE_STRING full;
    if (Leaf == NULL || Leaf->Length == 0) return FALSE;
    if (Leaf->Buffer[0] == L'\\') return IsRegistryPath(Leaf);
    if (Parent == NULL) return FALSE;
    if (IsRegistryPath(Parent)) return TRUE;
    if (Parent->Length + sizeof(WCHAR) + Leaf->Length > sizeof(buffer)) return FALSE;
    RtlCopyMemory(buffer, Parent->Buffer, Parent->Length);
    buffer[Parent->Length / sizeof(WCHAR)] = L'\\';
    RtlCopyMemory((PUCHAR)buffer + Parent->Length + sizeof(WCHAR), Leaf->Buffer, Leaf->Length);
    full.Buffer = buffer;
    full.Length = (USHORT)(Parent->Length + sizeof(WCHAR) + Leaf->Length);
    full.MaximumLength = sizeof(buffer);
    return IsRegistryPath(&full);
}

static EX_CALLBACK_FUNCTION RegistryNotify;

_Use_decl_annotations_
static NTSTATUS RegistryNotify(PVOID Context, PVOID Type, PVOID Data)
{
    const LONG mode = ReadAcquire(&g_RegistryMode);
    PCUNICODE_STRING name = NULL, child = NULL;
    PVOID object;
    BOOLEAN protectedPath;
    UNICODE_STRING parent;
    USHORT chars;
    UNREFERENCED_PARAMETER(Context);
    if (mode == GUARD_ALLOW || Data == NULL || ExGetPreviousMode() == KernelMode) return STATUS_SUCCESS;
    switch ((REG_NOTIFY_CLASS)(ULONG_PTR)Type) {
    case RegNtPreCreateKeyEx:
        object = ((PREG_CREATE_KEY_INFORMATION)Data)->RootObject;
        child = ((PREG_CREATE_KEY_INFORMATION)Data)->CompleteName;
        break;
    case RegNtPreSetValueKey: object = ((PREG_SET_VALUE_KEY_INFORMATION)Data)->Object; break;
    case RegNtPreDeleteValueKey: object = ((PREG_DELETE_VALUE_KEY_INFORMATION)Data)->Object; break;
    case RegNtPreDeleteKey: object = ((PREG_DELETE_KEY_INFORMATION)Data)->Object; break;
    case RegNtPreRenameKey: object = ((PREG_RENAME_KEY_INFORMATION)Data)->Object; break;
    case RegNtPreSetKeySecurity: object = ((PREG_SET_KEY_SECURITY_INFORMATION)Data)->Object; break;
    case RegNtPreRestoreKey: object = ((PREG_RESTORE_KEY_INFORMATION)Data)->Object; break;
    default: return STATUS_SUCCESS;
    }
    if (object != NULL &&
        !NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&g_RegistryCookie, object, NULL, &name, 0))) {
        /* Only a successful lookup returns a name we can use and release. */
        name = NULL;
    }
    if ((REG_NOTIFY_CLASS)(ULONG_PTR)Type == RegNtPreCreateKeyEx) {
        protectedPath = IsCombinedRegistryPath(name, child);
    } else {
        protectedPath = IsRegistryPath(name);
        if (!protectedPath && name != NULL && (REG_NOTIFY_CLASS)(ULONG_PTR)Type == RegNtPreRenameKey) {
            parent = *name;
            chars = parent.Length / sizeof(WCHAR);
            while (chars != 0 && parent.Buffer[chars - 1] != L'\\') --chars;
            if (chars != 0) {
                parent.Length = (USHORT)((chars - 1) * sizeof(WCHAR));
                protectedPath = IsCombinedRegistryPath(&parent, ((PREG_RENAME_KEY_INFORMATION)Data)->NewName);
            }
        }
    }
    if (name != NULL) CmCallbackReleaseKeyObjectIDEx(name);
    if (!protectedPath) return STATUS_SUCCESS;
    InterlockedIncrement(&g_RegistryAudited);
    if (mode != GUARD_BLOCK) return STATUS_SUCCESS;
    InterlockedIncrement(&g_RegistryBlocked);
    return STATUS_ACCESS_DENIED;
}

static BOOLEAN IsManagedImage(PCUNICODE_STRING Path)
{
    static const UNICODE_STRING critical[] = {
        RTL_CONSTANT_STRING(L"lsass.exe"), RTL_CONSTANT_STRING(L"csrss.exe"),
        RTL_CONSTANT_STRING(L"winlogon.exe"), RTL_CONSTANT_STRING(L"services.exe"),
        RTL_CONSTANT_STRING(L"svchost.exe"), RTL_CONSTANT_STRING(L"smss.exe"),
        RTL_CONSTANT_STRING(L"wininit.exe"), RTL_CONSTANT_STRING(L"lsm.exe")
    };
    static const UNICODE_STRING prefix = RTL_CONSTANT_STRING(L"\\Device\\HarddiskVolume");
    UNICODE_STRING folder, basename;
    ULONG cur, start, last, i;
    if (Path == NULL || !RtlPrefixUnicodeString(&prefix, Path, TRUE)) return FALSE;
    start = prefix.Length / sizeof(WCHAR);
    last = Path->Length / sizeof(WCHAR);
    cur = start;
    while (cur < last && Path->Buffer[cur] >= L'0' && Path->Buffer[cur] <= L'9') ++cur;
    if (cur == start || (last - cur) * sizeof(WCHAR) <= g_ProtectedFolder.Length + sizeof(WCHAR)) return FALSE;
    folder.Buffer = Path->Buffer + cur;
    folder.Length = g_ProtectedFolder.Length;
    folder.MaximumLength = folder.Length;
    if (!RtlEqualUnicodeString(&g_ProtectedFolder, &folder, TRUE)) return FALSE;
    cur += folder.Length / sizeof(WCHAR);
    if (Path->Buffer[cur++] != L'\\') return FALSE;
    basename.Buffer = Path->Buffer + cur;
    basename.Length = (USHORT)((last - cur) * sizeof(WCHAR));
    basename.MaximumLength = basename.Length;
    for (; cur < last; ++cur) {
        if (Path->Buffer[cur] == L'\\' || Path->Buffer[cur] == L'/' || Path->Buffer[cur] == L':') return FALSE;
    }
    for (i = 0; i < RTL_NUMBER_OF(critical); ++i) {
        if (RtlEqualUnicodeString(&critical[i], &basename, TRUE)) return FALSE;
    }
    return TRUE;
}

static VOID ProcessNotify(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO Info)
{
    LONG mode;
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(ProcessId);
    if (Info == NULL || !Info->FileOpenNameAvailable || !NT_SUCCESS(Info->CreationStatus) ||
        ReadAcquire(&g_ProcessMode) == GUARD_ALLOW || Info->ImageFileName == NULL) return;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&g_PolicyLock);
    mode = ReadAcquire(&g_ProcessMode);
    if (mode != GUARD_ALLOW && RtlEqualUnicodeString(&g_ProcessPath, Info->ImageFileName, TRUE)) {
        InterlockedIncrement(&g_ProcessAudited);
        if (mode == GUARD_BLOCK) {
            Info->CreationStatus = STATUS_ACCESS_DENIED;
            InterlockedIncrement(&g_ProcessBlocked);
        }
    }
    ExReleasePushLockShared(&g_PolicyLock);
    KeLeaveCriticalRegion();
}

NTSTATUS GuardPolicyStart(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"385200.137");
    NTSTATUS status;
    ExInitializePushLock(&g_PolicyLock);
    g_ProcessPath.Buffer = g_ProcessPathBuffer;
    g_ProcessPath.MaximumLength = sizeof(g_ProcessPathBuffer);
    g_SafeMode = *InitSafeBootMode != 0;
    if (g_SafeMode) return STATUS_SUCCESS;
    status = CmRegisterCallbackEx(RegistryNotify, &altitude, DriverObject, NULL, &g_RegistryCookie, NULL);
    if (!NT_SUCCESS(status)) return status;
    g_RegistryRegistered = TRUE;
    status = PsSetCreateProcessNotifyRoutineEx(ProcessNotify, FALSE);
    if (NT_SUCCESS(status)) g_ProcessRegistered = TRUE;
    else GuardPolicyStop();
    return status;
}

VOID GuardPolicyStop(VOID)
{
    if (g_ProcessRegistered) {
        (VOID)PsSetCreateProcessNotifyRoutineEx(ProcessNotify, TRUE);
        g_ProcessRegistered = FALSE;
    }
    if (g_RegistryRegistered) {
        (VOID)CmUnRegisterCallback(g_RegistryCookie);
        g_RegistryRegistered = FALSE;
    }
}

NTSTATUS GuardPolicySet(ULONG FileMode, ULONG RegistryMode, ULONG ProcessMode, PCUNICODE_STRING ProcessPath)
{
    if (FileMode > GUARD_MANAGED || RegistryMode > GUARD_BLOCK || ProcessMode > GUARD_BLOCK ||
        ((ProcessMode != GUARD_ALLOW) != (ProcessPath != NULL && ProcessPath->Length != 0)) ||
        (ProcessMode != GUARD_ALLOW && (!IsManagedImage(ProcessPath) ||
                                      ProcessPath->Length > sizeof(g_ProcessPathBuffer)))) {
        return STATUS_INVALID_PARAMETER;
    }
    if (g_SafeMode && (FileMode || RegistryMode || ProcessMode)) return STATUS_ACCESS_DENIED;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_PolicyLock);
    if (ProcessMode != GUARD_ALLOW) RtlCopyUnicodeString(&g_ProcessPath, ProcessPath);
    else g_ProcessPath.Length = 0;
    InterlockedExchange(&g_FileMode, (LONG)FileMode);
    InterlockedExchange(&g_RegistryMode, (LONG)RegistryMode);
    InterlockedExchange(&g_ProcessMode, (LONG)ProcessMode);
    ExReleasePushLockExclusive(&g_PolicyLock);
    KeLeaveCriticalRegion();
    return STATUS_SUCCESS;
}

VOID GuardPolicyReset(VOID)
{
    (VOID)GuardPolicySet(GUARD_ALLOW, GUARD_ALLOW, GUARD_ALLOW, NULL);
}

VOID GuardPolicyStatus(GUARD_STATUS *Status)
{
    Status->Size = sizeof(*Status);
    Status->Version = GUARD_POLICY_VERSION;
    Status->FileMode = ReadAcquire(&g_FileMode);
    Status->RegistryMode = ReadAcquire(&g_RegistryMode);
    Status->ProcessMode = ReadAcquire(&g_ProcessMode);
    Status->SafeMode = g_SafeMode;
    Status->FileAudited = ReadNoFence(&g_FileAudited);
    Status->RegistryAudited = ReadNoFence(&g_RegistryAudited);
    Status->RegistryBlocked = ReadNoFence(&g_RegistryBlocked);
    Status->ProcessAudited = ReadNoFence(&g_ProcessAudited);
    Status->ProcessBlocked = ReadNoFence(&g_ProcessBlocked);
}

ULONG GuardFileMode(VOID)
{
    return ReadAcquire(&g_FileMode);
}

VOID GuardAuditFile(VOID)
{
    InterlockedIncrement(&g_FileAudited);
}
