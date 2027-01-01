from __future__ import annotations

import hashlib
import os
import struct

import pytest

from dreamav import forensics


class _SparseReader:
    """Random-access reader over a dict of {address: bytes} where every field
    was written as an independent chunk."""

    def __init__(self, sparse: dict[int, bytes]):
        self.sparse = sparse
        self._custom = True

    def read(self, addr: int, size: int) -> bytes:
        if addr not in self.sparse:
            raise OSError(f"unmapped 0x{addr:x}")
        data = self.sparse[addr]
        if len(data) < size:
            raise OSError("short")
        return data[:size]


def test_iter_peb_modules_x64_layout():
    sparse: dict[int, bytes] = {}

    def put(addr: int, data: bytes) -> None:
        sparse[addr] = data

    def ptr(addr: int, value: int) -> None:
        put(addr, struct.pack("<Q", value))

    peb, ldr = 0x10000, 0x20000
    head = ldr + 0x10
    e1, e2 = 0x30000, 0x31000
    ptr(peb + 0x18, ldr)
    ptr(head, e1)
    ptr(e1, e2)
    ptr(e2, head)

    def fill(entry: int, dll: str, name: str, base: int, size: int) -> None:
        ptr(entry + 0x30, base)
        ptr(entry + 0x38, base + 0x100)
        put(entry + 0x40, struct.pack("<I", size))
        full = ("C:\\Windows\\System32\\" + dll).encode("utf-16-le")
        short = dll.encode("utf-16-le")
        buf1, buf2 = entry + 0x500, entry + 0x600
        ptr(entry + 0x48 + 8, buf1)
        put(entry + 0x48, struct.pack("<H", len(full)))
        put(buf1, full)
        ptr(entry + 0x58 + 8, buf2)
        put(entry + 0x58, struct.pack("<H", len(short)))
        put(buf2, short)

    fill(e1, "ntdll.dll", "ntdll.dll", 0x7FF00000, 0x200000)
    fill(e2, "kernel32.dll", "kernel32.dll", 0x7FF10000, 0x100000)
    mods = forensics.iter_peb_modules(_SparseReader(sparse), peb_address=peb)
    assert [m["name"] for m in mods] == ["ntdll.dll", "kernel32.dll"]
    assert mods[0]["base"] == 0x7FF00000
    assert mods[1]["size"] == 0x100000
    assert mods[0]["full_name"].endswith("System32\\ntdll.dll")


def test_analyze_peb_modules_normal_and_anomalies():
    normal = [
        {"base": 0x7FF00000, "size": 0x200000,
         "full_name": r"C:\Windows\System32\ntdll.dll", "name": "ntdll.dll"},
        {"base": 0x7FF10000, "size": 0x100000,
         "full_name": r"C:\Windows\System32\kernel32.dll", "name": "kernel32.dll"},
        {"base": 0x200000000, "size": 0x100000,
         "full_name": r"C:\Program Files\App\app.exe", "name": "app.exe"},
    ]
    assert forensics.analyze_peb_modules(normal) == []
    assert forensics.analyze_peb_modules([])[0]["type"] == "peb.empty_module_list"

    missing = [normal[0]]
    types = [f["type"] for f in forensics.analyze_peb_modules(missing)]
    assert "peb.missing_core_module" in types

    outside = [
        {"base": 0x1000, "size": 0x1000,
         "full_name": r"C:\Users\Public\ntdll.dll", "name": "ntdll.dll"},
        normal[1],
    ]
    types = [f["type"] for f in forensics.analyze_peb_modules(outside)]
    assert "peb.system_dll_outside_system" in types
    assert "peb.module_user_writable" in types

    magic = [
        {"base": 0x1000, "size": 0x1000,
         "full_name": r"C:\Windows.\System32\ntdll.dll", "name": "ntdll.dll"},
        normal[1],
    ]
    assert "peb.module_magicdot" in [f["type"] for f in forensics.analyze_peb_modules(magic)]

    dup = [normal[0], dict(normal[0], base=0x7FE00000), normal[1]]
    assert "peb.duplicate_module_name" in [
        f["type"] for f in forensics.analyze_peb_modules(dup)]

    user_mod = normal + [
        {"base": 0x500000, "size": 0x1000,
         "full_name": r"C:\Users\x\AppData\Local\Temp\hid.dll", "name": "hid.dll"},
    ]
    assert "peb.module_user_writable" in [
        f["type"] for f in forensics.analyze_peb_modules(user_mod)]


@pytest.mark.skipif(os.name != "nt", reason="WinAPI only")
def test_live_peb_snapshot_current_process():
    snap = forensics.snapshot_peb(os.getpid())
    assert snap["ok"] is True
    assert snap["module_count"] == len(snap["modules"])
    names = {m["name"].lower() for m in snap["modules"]}
    assert "ntdll.dll" in names
    assert "kernel32.dll" in names
    # Current process executable should appear in its own PEB list.
    exe = os.path.basename(os.path.realpath(os.sys.executable)).lower()
    assert exe in names
    for mod in snap["modules"]:
        assert isinstance(mod["base"], int)
        assert isinstance(mod["full_name"], str)


def test_memory_region_classification_and_map():
    pm = forensics.ProcessMemory(reader=lambda a, n: b"")
    pm.regions = [
        {"base": 0x1000, "size": 0x1000, "state": forensics.MEM_COMMIT,
         "protect": 0x40, "type": forensics.MEM_PRIVATE},
        {"base": 0x2000, "size": 0x1000, "state": forensics.MEM_COMMIT,
         "protect": 0x04, "type": forensics.MEM_PRIVATE},
        {"base": 0x3000, "size": 0x1000, "state": forensics.MEM_COMMIT,
         "protect": 0x02, "type": forensics.MEM_IMAGE},
        {"base": 0x4000, "size": 0x1000, "state": 0x10000,
         "protect": 0x40, "type": forensics.MEM_PRIVATE},
    ]
    regions = forensics.iter_memory_regions(pm)
    assert len(regions) == 4
    assert forensics.memory_protect_name(0x40) == "RWX"
    assert forensics.memory_protect_name(0x20 | forensics.PAGE_GUARD) == "RX+GUARD"
    mmap = forensics.collect_memory_map(pm)
    assert mmap["total_regions"] == 4
    assert mmap["committed_regions"] == 3
    assert mmap["suspicious_regions"] == 2
    assert {r["base"] for r in mmap["regions"]} == {0x1000, 0x2000}


def test_dump_process_memory_writes_hashed_regions(tmp_path, monkeypatch):
    payload = b"MZ" + b"\x90" * (4096 - 2)
    pm = forensics.ProcessMemory(reader=lambda a, n: payload[:n])
    pm.regions = [
        {"base": 0x500000, "size": 4096, "state": forensics.MEM_COMMIT,
         "protect": 0x40, "type": forensics.MEM_PRIVATE},
        {"base": 0x600000, "size": 4096, "state": forensics.MEM_COMMIT,
         "protect": 0x02, "type": forensics.MEM_IMAGE},
    ]
    # Avoid real PEB query against this pid when using a synthetic reader.
    monkeypatch.setattr(forensics, "_query_peb_address",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("synthetic")))
    manifest = forensics.dump_process_memory(
        1234, tmp_path, max_total_bytes=4096, max_region_bytes=4096,
        reader=pm)
    assert manifest["ok"] is True
    assert manifest["total_bytes"] == 4096
    assert len(manifest["regions"]) == 1
    item = manifest["regions"][0]
    saved = (tmp_path / item["file"]).read_bytes()
    assert saved == payload
    assert item["sha256"] == hashlib.sha256(payload).hexdigest()
    assert item["protect_name"] == "RWX"
    assert item["suspicious"] is True
    assert (tmp_path / "manifest.json").exists()
    assert manifest["truncated"] is False
    # non-suspicious image skipped; only_suspicious default in pre capture
    manifest2 = forensics.dump_process_memory(
        1234, tmp_path / "only", include_images=True, max_total_bytes=10000,
        max_region_bytes=10000, only_suspicious=False, reader=pm)
    assert len(manifest2["regions"]) == 2


def test_pre_termination_capture_bounds_and_error(tmp_path):
    result = forensics.pre_termination_capture(
        999999, out_dir=tmp_path / "x", reason="unit",
        max_total_bytes=1024)
    assert "ok" in result and result["directory"] == str(tmp_path / "x")
    # Nonexistent PID should fail gracefully, never raise.
    assert result["ok"] is False
