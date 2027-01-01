from __future__ import annotations

import os
import subprocess
import sys
import time
from typing import Any

import pytest

from dreamav.guard import unbacked_threads as ut


def test_classify_private_executable_thread_start_is_high_confidence() -> None:
    finding = ut.classify_thread_region(
        region_base=0x67701000, region_size=3 * 1024 * 1024,
        protect=0x20, mem_type=ut.MEM_PRIVATE, state=ut.MEM_COMMIT,
        thread_start=0x67701234,
    )
    assert finding is not None
    assert finding["signature"] == ut.UNBACKED_THREAD_SIGNATURE
    assert finding["confidence"] == "high"
    assert finding["confidence_score"] >= 90
    assert "PE 头" in finding["note"]


def test_classify_small_private_stays_medium() -> None:
    finding = ut.classify_thread_region(
        region_base=0x100000, region_size=16 * 1024,
        protect=0x20, mem_type=ut.MEM_PRIVATE,
    )
    assert finding is not None
    assert finding["confidence"] == "medium"
    assert finding["confidence_score"] < 90


def test_classify_mapped_rwx_is_medium_and_images_are_skipped() -> None:
    mapped = ut.classify_thread_region(
        region_base=0x200000, region_size=4096,
        protect=0x40, mem_type=ut.MEM_MAPPED,
    )
    assert mapped is not None
    assert mapped["signature"] == ut.UNBACKED_MAPPED_SIGNATURE
    assert mapped["confidence"] == "medium"
    assert ut.classify_thread_region(
        region_base=0x300000, region_size=4096,
        protect=0x40, mem_type=ut.MEM_IMAGE,
    ) is None
    assert ut.classify_thread_region(
        region_base=0x300000, region_size=4096,
        protect=0x04, mem_type=ut.MEM_PRIVATE,
    ) is None
    assert ut.classify_thread_region(
        region_base=0x300000, region_size=4096,
        protect=0x120, mem_type=ut.MEM_PRIVATE,  # PAGE_GUARD
    ) is None


def test_collect_groups_threads_and_skips_unqueryable(
        monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeK32:
        @staticmethod
        def OpenProcess(*_args: Any) -> int:
            return 123

        @staticmethod
        def CloseHandle(_handle: Any) -> None:
            return None

    class FakeApi:
        k32 = FakeK32()

    class Row:
        info = {"pid": 4242, "name": "agent.exe"}

    starts = {11: 0x67701200, 12: 0x67701400, 13: 0}
    regions = {
        0x67701200: {"base": 0x67701000, "size": 0x300000,
                     "state": ut.MEM_COMMIT, "protect": 0x20,
                     "mem_type": ut.MEM_PRIVATE},
        0x67701400: {"base": 0x67701000, "size": 0x300000,
                     "state": ut.MEM_COMMIT, "protect": 0x20,
                     "mem_type": ut.MEM_PRIVATE},
    }
    monkeypatch.setattr(ut, "_get_api", lambda: FakeApi())
    monkeypatch.setattr(ut, "_enumerate_threads", lambda _api: {4242: [11, 12, 13]})
    monkeypatch.setattr(ut, "_query_thread_start", lambda _api, tid: starts[tid])
    monkeypatch.setattr(ut, "_query_region", lambda _api, _h, addr: regions.get(addr))
    result = ut.collect_unbacked_thread_findings([Row()], use_cache=False)
    assert result["supported"] is True
    assert result["checked_processes"] == 1
    assert result["checked_threads"] == 3
    assert result["unqueried_threads"] == 1
    assert len(result["findings"]) == 1
    item = result["findings"][0]
    assert item["pid"] == 4242
    assert item["address"] == 0x67701000
    assert item["confidence"] == "high"
    assert item["thread_ids"] == [11, 12]
    assert item["thread_count"] == 2
    assert item["origin"] == "r3_thread_correlation"


def test_collect_cache_invalidates_when_thread_count_changes(
        monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeK32:
        @staticmethod
        def OpenProcess(*_args: Any) -> int:
            return 123

        @staticmethod
        def CloseHandle(_handle: Any) -> None:
            return None

    class FakeApi:
        k32 = FakeK32()

    class Row:
        info = {"pid": 4242, "name": "agent.exe"}

    thread_map = {4242: [11]}
    monkeypatch.setattr(ut, "_THREAD_CACHE", {})
    monkeypatch.setattr(ut, "_CANDIDATE_CACHE", {})
    monkeypatch.setattr(ut, "_get_api", lambda: FakeApi())
    monkeypatch.setattr(ut, "_enumerate_threads", lambda _api: {
        pid: list(tids) for pid, tids in thread_map.items()})
    monkeypatch.setattr(ut, "_query_thread_start", lambda _api, _tid: 0x67701200)
    monkeypatch.setattr(ut, "_query_region", lambda _api, _h, _addr: {
        "base": 0x67701000, "size": 0x300000, "state": ut.MEM_COMMIT,
        "protect": 0x20, "mem_type": ut.MEM_PRIVATE,
    })
    first = ut.collect_unbacked_thread_findings([Row()])
    assert first["checked_processes"] == 1
    assert first["cached_processes"] == 0
    second = ut.collect_unbacked_thread_findings([Row()])
    assert second["checked_processes"] == 0
    assert second["cached_processes"] == 1
    assert second["findings"] == []
    thread_map[4242] = [11, 12]  # new thread -> cache key changes -> re-check
    third = ut.collect_unbacked_thread_findings([Row()])
    assert third["checked_processes"] == 1
    assert third["findings"] and third["findings"][0]["thread_ids"] == [11, 12]


_FIXTURE = r"""
import ctypes, time
from ctypes import wintypes
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
k.VirtualAlloc.restype = ctypes.c_void_p
k.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k.VirtualProtect.restype = wintypes.BOOL
k.CreateThread.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                           ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k.CreateThread.restype = wintypes.HANDLE
size = 0x20000
base = k.VirtualAlloc(None, size, 0x3000, 0x04)
if not base:
    raise SystemExit(2)
# Put an infinite loop at base+0x1000, erase the "header" page, then make the
# whole region RX and start a thread inside it.  This is a harmless fixture
# that reproduces the metadata shape of a header-erased manual mapping.
ctypes.memmove(base + 0x1000, b"\xeb\xfe", 2)
ctypes.memset(ctypes.c_void_p(base), 0, 0x1000)
old = wintypes.DWORD()
if not k.VirtualProtect(ctypes.c_void_p(base), size, 0x20, ctypes.byref(old)):
    raise SystemExit(3)
tid = wintypes.DWORD()
handle = k.CreateThread(None, 0, ctypes.c_void_p(base + 0x1000), None, 0, ctypes.byref(tid))
if not handle:
    raise SystemExit(4)
print(f"READY {int(base):#x} {int(tid.value)}", flush=True)
time.sleep(30)
"""


@pytest.mark.skipif(os.name != "nt", reason="Windows-only thread/region fixture")
def test_live_header_erased_private_rx_thread_is_detected() -> None:
    """End-to-end: a real thread in a zeroed-header private RX region is found."""
    # venv python.exe may be a launcher that spawns the real interpreter as a
    # child process; scan the interpreter PID itself via the base executable.
    executable = getattr(sys, "_base_executable", "") or sys.executable
    process = subprocess.Popen(
        [executable, "-I", "-c", _FIXTURE],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        assert process.stdout is not None
        line = ""
        deadline = time.time() + 10.0
        while time.time() < deadline:
            line = process.stdout.readline().strip()
            if line.startswith("READY"):
                break
        assert line.startswith("READY"), f"fixture failed: {process.stderr.read() if process.stderr else ''}"
        result = ut.collect_unbacked_thread_findings(
            [{"info": {"pid": process.pid, "name": "python.exe"}}],
            use_cache=False)
        assert result["supported"] is True
        assert result["checked_processes"] == 1
        matching = [item for item in result["findings"]
                    if item["pid"] == process.pid
                    and item["signature"] == ut.UNBACKED_THREAD_SIGNATURE]
        assert matching, result
        assert matching[0]["confidence"] == "high"
        assert matching[0]["size"] >= ut.HIGH_MIN_REGION_BYTES
        assert matching[0]["thread_count"] >= 1
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
