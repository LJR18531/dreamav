"""Guard callback checks using synthetic requests only. No WDK, driver or filter port."""

import re
import subprocess
from pathlib import Path

from tests._driver_c import _compile

GUARD = Path(__file__).resolve().parents[1] / "driver" / "DreamAVGuard"
FILTER = (GUARD / "GuardFilter.c").read_text(encoding="utf-8")
POLICY = (GUARD / "GuardPolicy.c").read_text(encoding="utf-8")


def test_set_information_dispatch(tmp_path):
    # Exercise the actual pre-op branch, stopping before any kernel name lookup.
    branch = re.search(r"^    case IRP_MJ_SET_INFORMATION:.*?(?=^    default:)", FILTER, re.MULTILINE | re.DOTALL)
    assert branch
    program = r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
typedef uint32_t ULONG;
typedef uint16_t WCHAR;
typedef struct { uint8_t DeleteFile; } FILE_DISPOSITION_INFORMATION, *PFILE_DISPOSITION_INFORMATION;
typedef struct { ULONG Flags; } FILE_DISPOSITION_INFORMATION_EX, *PFILE_DISPOSITION_INFORMATION_EX;
typedef struct { void *RootDirectory; ULONG FileNameLength; WCHAR FileName[2]; }
    FILE_RENAME_INFORMATION, *PFILE_RENAME_INFORMATION;
enum { IRP_MJ_SET_INFORMATION, FilePositionInformation, FileModeInformation,
       FileCompletionInformation, FileReplaceCompletionInformation,
       FileIoCompletionNotificationInformation, FileIoPriorityHintInformation,
       FileRenameInformation, FileRenameInformationEx, FileLinkInformation,
       FileLinkInformationEx, FileDispositionInformation, FileDispositionInformationEx,
       FileEndOfFileInformation, FileBasicInformation, FileAllocationInformation };
enum { FLT_PREOP_SUCCESS_NO_CALLBACK, CheckPath, CheckAncestors, CheckRename };
#define TRUE 1
#define FILE_DISPOSITION_DELETE 1u
#define FlagOn(value, mask) ((value) & (mask))
#define FIELD_OFFSET(type, field) ((ULONG)offsetof(type, field))
#define FLT_IS_IRP_OPERATION(data) 1
static int check(int kind, void *buffer, ULONG size) {
    struct { struct { struct { int FileInformationClass; void *InfoBuffer; ULONG Length; }
        SetFileInformation; } Parameters; } block = {{{kind, buffer, size}}}, *io = &block;
    PFILE_RENAME_INFORMATION target = NULL;
    int ancestors = 0;
    switch (IRP_MJ_SET_INFORMATION) {
""" + branch[0] + r"""
    }
    return target ? CheckRename : ancestors ? CheckAncestors : CheckPath;
}
int main(void) {
    int i;
    FILE_DISPOSITION_INFORMATION cancel = {0}, remove = {1};
    FILE_DISPOSITION_INFORMATION_EX flags = {0};
    FILE_RENAME_INFORMATION rename = { NULL, sizeof(WCHAR), { 'x', 0 } };
    for (i = FilePositionInformation; i <= FileIoPriorityHintInformation; ++i)
        assert(check(i, &flags, sizeof(flags)) == FLT_PREOP_SUCCESS_NO_CALLBACK);
    assert(check(FileDispositionInformation, &cancel, 1) == FLT_PREOP_SUCCESS_NO_CALLBACK);
    assert(check(FileDispositionInformation, &remove, 0) == FLT_PREOP_SUCCESS_NO_CALLBACK);
    assert(check(FileDispositionInformation, &remove, 1) == CheckAncestors);
    assert(check(FileDispositionInformationEx, &flags, 4) == FLT_PREOP_SUCCESS_NO_CALLBACK);
    flags.Flags = 8; /* cancel delete-on-close */
    assert(check(FileDispositionInformationEx, &flags, 4) == FLT_PREOP_SUCCESS_NO_CALLBACK);
    flags.Flags |= FILE_DISPOSITION_DELETE;
    assert(check(FileDispositionInformationEx, &flags, 3) == FLT_PREOP_SUCCESS_NO_CALLBACK);
    assert(check(FileDispositionInformationEx, &flags, 4) == CheckAncestors);
    for (i = FileRenameInformation; i <= FileLinkInformationEx; ++i)
        assert(check(i, &rename, sizeof(rename)) == CheckRename);
    for (i = FileEndOfFileInformation; i <= FileAllocationInformation; ++i)
        assert(check(i, &flags, sizeof(flags)) == CheckPath);
    return 0;
}
"""
    (tmp_path / "test.c").write_text(program, encoding="ascii")
    subprocess.run([str(_compile(tmp_path))], cwd=tmp_path, check=True, timeout=30)


def test_cleanup_and_name_ownership():
    pre = FILTER.split("FLTAPI PreOperation(", 1)[1].split("FLTAPI PostOperation(", 1)[0]
    assert "if (matched && io->MajorFunction != IRP_MJ_CLEANUP)" in pre
    for output, query in (("source", "FltGetFileNameInformation"),
                          ("destination", "FltGetDestinationFileNameInformation")):
        failed = pre.index(f"!NT_SUCCESS({query}(")
        clear = pre.index(f"{output} = NULL;", failed)
        release = f"if ({output} != NULL) FltReleaseFileNameInformation({output});"
        assert clear < pre.index("Lock();") < pre.index("ReleaseControlLock();") < pre.index(release)
        assert pre.count(release) == 1


def test_teardown_releases_control_lock_before_draining_callbacks():
    unload = FILTER.split("FLTAPI Unload(", 1)[1].split("\n}", 1)[0]
    unlocked = unload.index("ReleaseControlLock();")
    drain = unload.index("GuardPolicyStop();")
    assert unload.index("g_Stopping = TRUE;") < unload.index("GuardPolicyReset();") < unlocked
    for port in ("g_ControlPort", "g_StatusPort"):
        assert unlocked < unload.index(f"FltCloseCommunicationPort({port})") < drain
    assert drain < unload.index("FltUnregisterFilter(")
    stop = POLICY.split("VOID GuardPolicyStop(VOID)", 1)[1].split("\n}", 1)[0]
    assert "PsSetCreateProcessNotifyRoutineEx(ProcessNotify, TRUE)" in stop
    assert "CmUnRegisterCallback(g_RegistryCookie)" in stop
