"""Offline checks only. Compile the filters, not any code that touches user buffers."""

import re
import subprocess
from pathlib import Path

from tests._driver_c import _compile

DRIVER = Path(__file__).resolve().parents[1] / "driver"
FILTER = (DRIVER / "DreamAVFilter/Filter.c").read_text(encoding="utf-8")
GUARD = (DRIVER / "DreamAVGuard/GuardFilter.c").read_text(encoding="utf-8")
MEMORY = (DRIVER / "DreamAVKernel/Memory.c").read_text(encoding="utf-8")


def test_only_user_buffer_faults_are_handled(tmp_path):
    # Use the actual predicates with synthetic NTSTATUS values, never real faults.
    filters = []
    for source, name in ((FILTER, "DreamAVMessageExceptionFilter"),
                         (GUARD, "MessageExceptionFilter"),
                         (MEMORY, "DreamAVMemoryExceptionFilter")):
        match = re.search(rf"^static LONG {name}\([^;{{]*\)\s*\{{.*?^}}", source, re.MULTILINE | re.DOTALL)
        assert match, name
        filters.append(match[0])
    program = r"""
#include <stdint.h>
#include <assert.h>
typedef int32_t NTSTATUS, LONG;
#ifndef _In_
#define _In_
#endif
#define EXCEPTION_CONTINUE_SEARCH 0
#define EXCEPTION_EXECUTE_HANDLER 1
#define STATUS_GUARD_PAGE_VIOLATION ((NTSTATUS)0x80000001u)
#define STATUS_DATATYPE_MISALIGNMENT ((NTSTATUS)0x80000002u)
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005u)
#define STATUS_IN_PAGE_ERROR ((NTSTATUS)0xC0000006u)
""" + "\n".join(filters) + r"""
int main(void) {
    LONG (*check[])(NTSTATUS) = {
        DreamAVMessageExceptionFilter, MessageExceptionFilter, DreamAVMemoryExceptionFilter
    };
    unsigned i;
    for (i = 0; i < sizeof(check)/sizeof(check[0]); ++i) {
        assert(check[i](STATUS_ACCESS_VIOLATION) == EXCEPTION_EXECUTE_HANDLER);
        assert(check[i](STATUS_IN_PAGE_ERROR) == EXCEPTION_EXECUTE_HANDLER);
        assert(check[i](STATUS_DATATYPE_MISALIGNMENT) == EXCEPTION_EXECUTE_HANDLER);
        assert(check[i](STATUS_GUARD_PAGE_VIOLATION) == EXCEPTION_EXECUTE_HANDLER);
        /* Breakpoint, single step, illegal instruction and integer divide by zero. */
        assert(check[i]((NTSTATUS)0x80000003u) == EXCEPTION_CONTINUE_SEARCH);
        assert(check[i]((NTSTATUS)0x80000004u) == EXCEPTION_CONTINUE_SEARCH);
        assert(check[i]((NTSTATUS)0xC000001Du) == EXCEPTION_CONTINUE_SEARCH);
        assert(check[i]((NTSTATUS)0xC0000094u) == EXCEPTION_CONTINUE_SEARCH);
    }
    return 0;
}
"""
    (tmp_path / "test.c").write_text(program, encoding="ascii")
    subprocess.run([str(_compile(tmp_path))], cwd=tmp_path, check=True, timeout=30)


def test_probe_and_user_copies_keep_guards_cleanup_and_failed_lengths():
    def blocks(source, name):
        predicate = f"__except ({name}(GetExceptionCode()))"
        return re.findall(r"__try \{ ([^{}]+) \} " + re.escape(predicate) + r" \{ ([^{}]+) \}",
                          " ".join(source.split()))

    reply = ("RtlCopyMemory(OutputBuffer, &snapshot, sizeof(snapshot));", "return GetExceptionCode();")
    assert blocks(FILTER, "DreamAVMessageExceptionFilter") == [
        reply, reply, ("RtlCopyMemory(control, InputBuffer, sizeof(*control));",
                       "status = GetExceptionCode(); ExFreePoolWithTag(control, DREAMAV_FILTER_TAG); return status;")]
    assert blocks(MEMORY, "DreamAVMemoryExceptionFilter") == [
        ("ProbeForRead(Address, Size, 1); RtlCopyMemory(Buffer, Address, Size); *Read = Size;",
         "status = GetExceptionCode(); *Read = 0;")]
    assert blocks(GUARD, "MessageExceptionFilter") == [
        ("RtlCopyMemory(control, Input, sizeof(*control));", "status = GetExceptionCode(); goto done;"),
        ("RtlCopyMemory(Output, &report, sizeof(report));", "status = GetExceptionCode(); goto done;")]
    # A failed copy must not publish a nonzero length. DreamAVAccessGetStatus
    # inherits the zero written by DreamAVDispatchControl before dispatch.
    control = " ".join(FILTER.split())
    for name in ("DreamAVMessage", "DreamAVDispatchControl"):
        body = control.split(name + "(", 1)[1]
        assert body.index("*ReturnOutputBufferLength = 0;") < body.index("__try")
    assert control.count("return GetExceptionCode(); } *ReturnOutputBufferLength = sizeof(snapshot);") == 2
    guard = " ".join(GUARD.split())
    assert guard.index("*Written = 0;") < guard.index("__try")
    assert "goto done; } *Written = sizeof(report);" in guard
    assert "done: ExFreePoolWithTag(control, 'uAvD'); return status;" in guard
