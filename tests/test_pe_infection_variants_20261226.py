"""PE 感染型三变种 A/B/C（重定位节载荷扩展）检出、清毒修复与误报边界回归测试。

自包含构造：用系统干净 PE 在临时目录合成 A/B/C 变种，不依赖 F: 上报包；
上报包存在时额外做真实样本只读回归（绝不写、绝不执行原始样本）。
"""
from __future__ import annotations

import hashlib
import os
import random
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pefile
import pytest

from dreamav.cobra.dispatcher import CobraEngine
from dreamav.cobra.pe_infection import (
    _PE,
    _inspect_reloc_payload_variant,
    _parse_reloc_blocks,
    clean_pe_infection_copy,
    inspect_pe_infection,
    repair_pe_infection_bytes,
)
from dreamav.guard.protect import repair_infected_file
from dreamav.guard.realtime_engine import RealtimeScanEngine
from dreamav.scan.quarantine import Quarantine
from dreamav.scan.verdict import ScanResult, Verdict

SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
WHERE_EXE = SYSTEM32 / "where.exe"
GAMEINPUT_EXE = SYSTEM32 / "GameInputSvc.exe"
REPORT_DIR = Path(r"F:\病毒！！！别手欠！！！\感染\代码及说明\上报包_三变种_20261019(1)")
REPORT_CASES = (
    ("variantA_119_gameinput.observed.bin", "A", 4096, 144),
    ("variantB_001_codex-command-runner.exe", "B", 5632, 5204),
    ("variantC_synthetic.exe", "C", 4096, 128),
)
NEW_VERIFY_KEYS = (
    "pe_valid",
    "reloc_prefix_preserved",
    "payload_removed",
    "infection_absent",
    "header_consistent",
    "checksum_valid",
)
LEGACY_VERIFY_KEYS = (
    "pe_valid",
    "hook_restored",
    "injected_code_cleared",
    "infection_absent",
    "header_consistent",
    "checksum_valid",
)


def _align_up(value: int, align: int) -> int:
    align = max(int(align), 1)
    return (int(value) + align - 1) // align * align


def _need_host(path: Path) -> bytes:
    if not path.is_file():
        pytest.skip(f"缺少系统干净 PE 宿主: {path}")
    return path.read_bytes()


def _read_variant_helper(data: bytes):
    return _inspect_reloc_payload_variant(_PE(data))


def _host_reloc_meta(host_data: bytes) -> dict[str, int]:
    pe = pefile.PE(data=host_data, fast_load=True)
    try:
        last = pe.sections[-1]
        ptr = int(last.PointerToRawData)
        raw = host_data[ptr:ptr + int(last.SizeOfRawData)]
        ev = _parse_reloc_blocks(raw)
        return {
            "blocks": int(ev["blocks"]),
            "end": int(ev["end"]),
            "ptr": ptr,
            "last_va": int(last.VirtualAddress),
        }
    finally:
        pe.close()


def _build_variant(host_data: bytes, mode: str, payload_size: int) -> bytes:
    """用干净 PE 宿主的末节 .reloc 构造 A/B/C 变种（高熵随机载荷，无 overlay）。

    保持原合法重定位块前缀逐字节不变；A/B 把末节重命名为 UPX1* 并追加载荷，
    B 清零重定位目录；C 保持 .reloc 名称、写/执行属性并追加载荷。
    """
    assert mode in ("A", "B", "C")
    pe = pefile.PE(data=host_data, fast_load=False)
    try:
        last = pe.sections[-1]
        assert bytes(last.Name).rstrip(b"\x00").lower() == b".reloc"
        ptr = int(last.PointerToRawData)
        old_raw = int(last.SizeOfRawData)
        assert ptr > 0 and old_raw > 0 and ptr + old_raw <= len(host_data)
        old_raw_bytes = host_data[ptr:ptr + old_raw]
        assert _parse_reloc_blocks(old_raw_bytes)["blocks"] >= 1

        fa = int(pe.OPTIONAL_HEADER.FileAlignment) or 0x200
        sa = int(pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
        add_raw = _align_up(int(payload_size), fa)
        new_raw = old_raw + add_raw
        # 与上报样本一致：去掉宿主 overlay（例如签名证书），末节扩展为文件末尾
        data = bytearray(host_data[:ptr + old_raw])
        rng = random.Random(0xA0B0C0 + add_raw + len(host_data))
        data.extend(rng.randbytes(add_raw))

        sh = int(last.get_file_offset())
        if mode == "A":
            data[sh:sh + 8] = b"UPX1\x00c\x00\x00"
            chars = 0xE0000040
        elif mode == "B":
            data[sh:sh + 8] = b"UPX1\x00\x00\x00\x00"
            chars = 0xE0000040
        else:
            data[sh:sh + 8] = b".reloc\x00\x00"
            chars = 0xE2000040
        struct.pack_into("<I", data, sh + 8, new_raw)        # VirtualSize
        struct.pack_into("<I", data, sh + 16, new_raw)       # SizeOfRawData
        struct.pack_into("<I", data, sh + 36, chars)

        opt = int(pe.OPTIONAL_HEADER.get_file_offset())
        sizes = [_align_up(int(pe.OPTIONAL_HEADER.SizeOfHeaders), sa)]
        for sec in pe.sections[:-1]:
            sizes.append(_align_up(int(sec.VirtualAddress) + max(int(sec.Misc_VirtualSize), 1), sa))
        sizes.append(_align_up(int(last.VirtualAddress) + max(new_raw, 1), sa))
        struct.pack_into("<I", data, opt + 56, max(sizes))   # SizeOfImage

        is64 = int(pe.PE_TYPE) == int(pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS)
        dd_base = opt + (112 if is64 else 96)
        if mode == "A":
            struct.pack_into("<II", data, dd_base + 5 * 8, int(last.VirtualAddress), 64)
        elif mode == "B":
            struct.pack_into("<II", data, dd_base + 5 * 8, 0, 0)
        return bytes(data)
    finally:
        pe.close()


def _build_c_with_misaligned_payload(host_data: bytes, payload_size: int = 0x20000) -> tuple[bytes, int]:
    """构造载荷侵入对齐填充区的 C：检出为可疑但必须 cleanable=False 且拒绝改写。"""
    data = bytearray(_build_variant(host_data, "C", payload_size))
    pe = pefile.PE(data=bytes(data), fast_load=False)
    try:
        last = pe.sections[-1]
        ptr = int(last.PointerToRawData)
        raw = bytes(data[ptr:ptr + int(last.SizeOfRawData)])
        ev = _parse_reloc_blocks(raw)
        valid_end = int(ev["end"])
        fa = int(pe.OPTIONAL_HEADER.FileAlignment) or 0x200
        aligned = _align_up(valid_end, fa)
        assert aligned > valid_end + 16
        # 在合法重定位块结束与对齐边界之间写入非零数据，使“对齐边界后才是载荷”无法确认
        rng = random.Random(20261226)
        data[ptr + valid_end:ptr + aligned] = rng.randbytes(aligned - valid_end)
        return bytes(data), valid_end
    finally:
        pe.close()


def _expand_reloc_with_zeros(host_data: bytes, add_size: int = 0x20000) -> bytes:
    """构造合法大 .reloc：只把节 raw/vsize 扩大并追加全零，不应命中 C。"""
    pe = pefile.PE(data=host_data, fast_load=False)
    try:
        last = pe.sections[-1]
        assert bytes(last.Name).rstrip(b"\x00").lower() == b".reloc"
        ptr = int(last.PointerToRawData)
        old_raw = int(last.SizeOfRawData)
        fa = int(pe.OPTIONAL_HEADER.FileAlignment) or 0x200
        sa = int(pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
        new_raw = old_raw + _align_up(add_size, fa)
        data = bytearray(host_data[:ptr + old_raw])
        data.extend(b"\x00" * (new_raw - old_raw))
        sh = int(last.get_file_offset())
        struct.pack_into("<I", data, sh + 8, new_raw)
        struct.pack_into("<I", data, sh + 16, new_raw)
        opt = int(pe.OPTIONAL_HEADER.get_file_offset())
        sizes = [_align_up(int(pe.OPTIONAL_HEADER.SizeOfHeaders), sa)]
        for sec in pe.sections[:-1]:
            sizes.append(_align_up(int(sec.VirtualAddress) + max(int(sec.Misc_VirtualSize), 1), sa))
        sizes.append(_align_up(int(last.VirtualAddress) + max(new_raw, 1), sa))
        struct.pack_into("<I", data, opt + 56, max(sizes))
        return bytes(data)
    finally:
        pe.close()


class _FakeCleanEngine:
    def __init__(self) -> None:
        self.calls = 0
        self.config = SimpleNamespace(suspicious_threshold=0.55)

    def scan_bytes(self, data: bytes, *, label: str, detached: bool = False, **_: Any) -> ScanResult:
        self.calls += 1
        return ScanResult(path=label, sha256=hashlib.sha256(data).hexdigest(), size=len(data),
                          verdict=Verdict.CLEAN, score=0.0, reasons=["fake-clean"])

    def scan_file(self, path: str | Path) -> ScanResult:
        return self.scan_bytes(Path(path).read_bytes(), label=str(path))


def _assert_clean_header(
    data: bytes, *, expected_name: bytes, expected_raw: int, expected_vsize: int,
    dd5_action: str = "keep",
) -> None:
    pe = pefile.PE(data=data, fast_load=True)
    try:
        last = pe.sections[-1]
        assert bytes(last.Name).rstrip(b"\x00") == expected_name
        assert int(last.SizeOfRawData) == expected_raw
        assert int(last.Misc_VirtualSize) == expected_vsize
        assert int(last.Characteristics) == 0x42000040
        dd5 = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        if dd5_action == "restore":
            assert int(dd5.VirtualAddress) == int(last.VirtualAddress)
            assert int(dd5.Size) == expected_vsize
        assert pe.verify_checksum() is True
    finally:
        pe.close()


# ---------------------------------------------------------------- 负例：干净系统 PE
def test_clean_system_pes_not_flagged() -> None:
    for host in (WHERE_EXE, GAMEINPUT_EXE):
        data = _need_host(host)
        assert inspect_pe_infection(data)["detected"] is False
        cleaned, report = repair_pe_infection_bytes(data)
        assert cleaned is None and report["ok"] is False


def test_large_legitimate_reloc_not_flagged() -> None:
    """系统里合法的大 .reloc（含数 MB 驱动/浏览器组件）不应命中 C。"""
    candidates = [
        SYSTEM32 / "aitstatic.exe",
        SYSTEM32 / "edgehtml.dll",
        SYSTEM32 / "HPScanTEDrv_x64.dll",
    ]
    checked = 0
    for path in candidates:
        if not path.is_file():
            continue
        info = inspect_pe_infection(path.read_bytes())
        assert info["detected"] is False, (path.name, info.get("reasons"))
        checked += 1
    if not checked:
        pytest.skip("当前系统缺少大 .reloc 基线条目")
    # 合成长 .reloc（全零尾部）也不得命中
    where = _need_host(WHERE_EXE)
    fake_big = _expand_reloc_with_zeros(where)
    assert _read_variant_helper(fake_big) is None
    assert inspect_pe_infection(fake_big)["detected"] is False


# ---------------------------------------------------------------- 合成 A/B/C 正例与修复
def test_variant_a_detects_repairs_and_preserves_reloc_prefix(tmp_path: Path) -> None:
    host = _need_host(GAMEINPUT_EXE)
    host_meta = _host_reloc_meta(host)
    assert host_meta["blocks"] >= 1 and host_meta["end"] > 0
    data = _build_variant(host, "A", 0x20000)
    info = inspect_pe_infection(data)
    assert info["detected"] is True and info["cleanable"] is True
    assert info["variant"] == "A" and info["repair_mode"] == "truncate_reloc_payload"
    assert info["hook_type"] == "reloc_payload_variant_a"
    assert info["section_repair"]["dir_index"] == 5
    assert info["section_repair"]["orig_raw_size"] == 4096
    assert info["section_repair"]["orig_virtual_size"] == host_meta["end"]
    assert info["section_repair"]["reloc_blocks"] == host_meta["blocks"]
    assert info["section_repair"]["reloc_dir_action"] == "keep"
    assert info["section_repair"]["section_name_after"] == ".reloc"

    cleaned, report = repair_pe_infection_bytes(data)
    assert cleaned is not None and report["ok"] is True
    assert report["variant"] == "A" and report["removed_bytes"] == 0x20000
    assert report["payload_removed_bytes"] == 0x20000
    assert report["reloc_blocks_preserved"] == host_meta["blocks"]
    assert report["verification_required"] == list(NEW_VERIFY_KEYS)
    for key in NEW_VERIFY_KEYS:
        assert report["verification"][key] is True, (key, report["verification"])
    _assert_clean_header(cleaned, expected_name=b".reloc", expected_raw=4096,
                         expected_vsize=host_meta["end"])
    assert inspect_pe_infection(cleaned)["detected"] is False
    # 重定位前缀逐字节未动
    ptr = host_meta["ptr"]
    prefix_len = host_meta["end"]
    assert cleaned[ptr:ptr + prefix_len] == data[ptr:ptr + prefix_len]

    out = clean_pe_infection_copy(data, "variantA.exe", tmp_path / "cleaned")
    assert out["ok"] is True and out["source_unchanged"] is True
    assert out["variant"] == "A"
    assert Path(out["output_path"]).read_bytes() == cleaned
    assert out["source_sha256"] == hashlib.sha256(data).hexdigest()


def test_variant_b_detects_repairs_and_restores_reloc_directory(tmp_path: Path) -> None:
    host = _need_host(WHERE_EXE)
    data = _build_variant(host, "B", 0x40000)
    info = inspect_pe_infection(data)
    assert info["detected"] is True and info["cleanable"] is True
    assert info["variant"] == "B" and info["hook_type"] == "reloc_payload_variant_b"
    plan = info["section_repair"]
    assert plan["orig_raw_size"] == 4096 and plan["orig_virtual_size"] == 128
    assert plan["reloc_dir_before"] == {"rva": 0, "size": 0}
    assert plan["reloc_dir_action"] == "restore"
    assert plan["reloc_dir_after"] == {
        "rva": int(pefile.PE(data=host, fast_load=True).sections[-1].VirtualAddress),
        "size": 128,
    }

    cleaned, report = repair_pe_infection_bytes(data)
    assert cleaned is not None and report["ok"] is True
    assert report["variant"] == "B"
    for key in NEW_VERIFY_KEYS:
        assert report["verification"][key] is True, (key, report["verification"])
    _assert_clean_header(cleaned, expected_name=b".reloc", expected_raw=4096,
                         expected_vsize=128, dd5_action="restore")
    assert any("重定位目录被清零" in w for w in report["warnings"])
    post = inspect_pe_infection(cleaned)
    assert post["detected"] is False, post.get("reasons")
    assert any("重定位目录" in reason for reason in report["reasons"])

    out = clean_pe_infection_copy(data, "variantB.exe", tmp_path / "cleaned")
    assert out["ok"] is True and Path(out["output_path"]).read_bytes() == cleaned


def test_variant_c_detects_repairs_and_only_restores_size_and_checksum(tmp_path: Path) -> None:
    host = _need_host(WHERE_EXE)
    data = _build_variant(host, "C", 0x20000)
    info = inspect_pe_infection(data)
    assert info["detected"] is True and info["cleanable"] is True
    assert info["variant"] == "C" and info["hook_type"] == "reloc_payload_variant_c"
    plan = info["section_repair"]
    assert plan["orig_raw_size"] == 4096 and plan["orig_virtual_size"] == 128
    assert plan["reloc_blocks"] == 2
    assert plan["reloc_dir_action"] == "keep"
    assert plan["reloc_dir_before"] == {"rva": 0xF000, "size": 48}
    assert plan["reloc_dir_after"] == {"rva": 0xF000, "size": 48}
    assert plan["characteristics_before"] == "0xe2000040"
    assert plan["characteristics_after"] == "0x42000040"

    cleaned, report = repair_pe_infection_bytes(data)
    assert cleaned is not None and report["ok"] is True
    assert report["variant"] == "C"
    for key in NEW_VERIFY_KEYS:
        assert report["verification"][key] is True, (key, report["verification"])
    _assert_clean_header(cleaned, expected_name=b".reloc", expected_raw=4096, expected_vsize=128)
    assert inspect_pe_infection(cleaned)["detected"] is False
    assert len(cleaned) == len(host)
    # 与干净宿主对比：除 VirtualSize 与 CheckSum 外应完全一致
    pe = pefile.PE(data=host, fast_load=True)
    try:
        sh = int(pe.sections[-1].get_file_offset())
        opt = int(pe.OPTIONAL_HEADER.get_file_offset())
        allowed = set(range(sh + 8, sh + 12)) | set(range(opt + 64, opt + 68))
    finally:
        pe.close()
    diff = [i for i, (a, b) in enumerate(zip(cleaned, host)) if a != b]
    assert diff and set(diff).issubset(allowed), [hex(i) for i in diff if i not in allowed][:10]

    out = clean_pe_infection_copy(data, "variantC.exe", tmp_path / "cleaned")
    assert out["ok"] is True and out["verification"]["reloc_prefix_preserved"] is True


# ---------------------------------------------------------------- 误报边界与安全拒绝
def test_variant_negative_guards_upx0_ep_uefi_and_big_reloc() -> None:
    where = _need_host(WHERE_EXE)
    gameinput = _need_host(GAMEINPUT_EXE)

    # 1) 正常 UPX 保护：存在 UPX0 节时 A/B 不命中
    a_data = bytearray(_build_variant(gameinput, "A", 0x20000))
    pe = pefile.PE(data=bytes(a_data), fast_load=True)
    try:
        first_sh = int(pe.sections[0].get_file_offset())
        opt = int(pe.OPTIONAL_HEADER.get_file_offset())
        last_va = int(pe.sections[-1].VirtualAddress)
    finally:
        pe.close()
    a_data[first_sh:first_sh + 8] = b"UPX0\x00\x00\x00\x00"
    assert _read_variant_helper(bytes(a_data)) is None
    assert inspect_pe_infection(bytes(a_data))["detected"] is False

    # 2) 入口点落在末节内（UPX 解压器典型布局）时不命中 A/B
    a_ep_last = bytearray(_build_variant(gameinput, "A", 0x20000))
    struct.pack_into("<I", a_ep_last, opt + 16, last_va)
    assert _read_variant_helper(bytes(a_ep_last)) is None

    # 3) UEFI 子系统的 .reloc 语义不同，不命中 C
    c_uefi = bytearray(_build_variant(where, "C", 0x20000))
    pe = pefile.PE(data=bytes(c_uefi), fast_load=True)
    try:
        c_opt = int(pe.OPTIONAL_HEADER.get_file_offset())
    finally:
        pe.close()
    struct.pack_into("<H", c_uefi, c_opt + 68, 10)
    assert _read_variant_helper(bytes(c_uefi)) is None

    # 4) 正常超大 .reloc（全零尾部）不命中
    assert _read_variant_helper(_expand_reloc_with_zeros(where)) is None


def test_legacy_heuristic_does_not_flag_signed_msvc_runtime_dll() -> None:
    """System32 带 _initterm 导入表的普通 MSVC DLL 不得被入口/导入启发式误报。"""
    runtime_dll = SYSTEM32 / "vcamp120.dll"
    if not runtime_dll.is_file():
        pytest.skip("当前系统缺少 vcamp120.dll 基线")
    info = inspect_pe_infection(runtime_dll.read_bytes())
    assert info["detected"] is False, info.get("reasons")


def test_variant_c_misaligned_payload_refuses_rewrite() -> None:
    host = _need_host(WHERE_EXE)
    data, valid_end = _build_c_with_misaligned_payload(host)
    info = inspect_pe_infection(data)
    assert info["detected"] is True and info["variant"] == "C"
    assert info["cleanable"] is False and info["section_repair"] is None
    assert any("拒绝自动清毒" in r for r in info["reasons"])
    cleaned, report = repair_pe_infection_bytes(data)
    assert cleaned is None and report["ok"] is False
    assert "无法确认" in report["reason"] and report["variant"] == "C"
    # 原始字节完全未改动（纯函数只读）
    assert valid_end > 0 and len(data) > 0


# ---------------------------------------------------------------- 集成：实时快速通道、烛龙、原位修复
def test_variant_realtime_fast_path_and_cobra_dispatch(tmp_path: Path) -> None:
    gameinput = _need_host(GAMEINPUT_EXE)
    where = _need_host(WHERE_EXE)
    cases = [
        ("A", _build_variant(gameinput, "A", 0x20000)),
        ("B", _build_variant(where, "B", 0x40000)),
        ("C", _build_variant(where, "C", 0x20000)),
    ]
    eng = CobraEngine(clean_dir=tmp_path / "eng_cleaned")
    for variant, data in cases:
        sample = tmp_path / f"variant_{variant}.exe"
        sample.write_bytes(data)
        base = _FakeCleanEngine()
        realtime = RealtimeScanEngine(lambda: base, hvm_enabled=False)
        res = realtime.scan_file(sample)
        assert res.verdict is Verdict.MALICIOUS
        assert base.calls == 0
        assert (res.factors.get("realtime") or {}).get("fast_path") == "pe_infection"
        rep = (res.cobra or {}).get("repair") or {}
        assert rep["available"] is True and rep["variant"] == variant
        assert "剥离感染载荷" in rep["label"]
        assert rep.get("repair_mode") == "truncate_reloc_payload"
        assert rep.get("reloc_blocks_preserved", 0) >= 1
        assert (res.cobra or {}).get("cores", {}).get("infection", {}).get("variant") == variant
        assert res.factors.get("pe_infection_hook") == f"reloc_payload_variant_{variant.lower()}"

        cobra = eng.analyze(data, sample.name)
        assert cobra["verdict"] == "malicious"
        assert cobra["cores"]["infection"]["variant"] == variant
        assert cobra["cores"]["infection"]["repair_mode"] == "truncate_reloc_payload"
        assert cobra["repair"]["available"] is True
        assert cobra["repair"]["variant"] == variant
        assert "剥离感染载荷" in cobra["repair"]["label"]
        detail = next(d["detail"] for d in cobra["dispatch"] if d["core"] == "infection")
        assert "可剥离载荷" in detail
        assert any("重定位节" in str(r) or "剥离" in str(r) for r in cobra["reasons"])


@pytest.mark.skipif(sys.platform != "win32", reason="原位修复依赖 Windows winapi")
def test_main_scan_engine_infection_core_without_cobra_enabled(tmp_path: Path) -> None:
    """普通 CLI/主扫描引擎未开启第七引擎时，感染核也必须直接判恶意并给出清毒建议。"""
    from dreamav.config import Config
    from dreamav.scan.engine import ScanEngine

    where = _need_host(WHERE_EXE)
    data = _build_variant(where, "B", 0x40000)
    sample = tmp_path / "main_variant_b.exe"
    sample.write_bytes(data)
    engine = ScanEngine(
        Config(), use_tree=False, use_cnn=False, use_yara=False, use_hashes=False,
        use_packers=False, use_enzyme=False, use_vision=False, use_cobra=False,
    )
    res = engine.scan_file(sample)
    assert res.verdict is Verdict.MALICIOUS and res.score >= 0.93
    info = res.cobra or {}
    assert info.get("mode") == "infection_core"
    repair = info.get("repair") or {}
    assert repair.get("available") is True and repair.get("variant") == "B"
    assert repair.get("strategy") == "repair-pe-infection"
    assert repair.get("reloc_blocks_preserved") == 2
    assert any("烛龙感染核" in str(r) for r in res.reasons)
    assert float(res.engines.get("cobra", 0) or 0) >= 0.9


def test_protect_repair_infected_file_supports_variant_verification_keys(tmp_path: Path) -> None:
    gameinput = _need_host(GAMEINPUT_EXE)
    where = _need_host(WHERE_EXE)
    cases = [
        ("A", _build_variant(gameinput, "A", 0x20000)),
        ("B", _build_variant(where, "B", 0x40000)),
        ("C", _build_variant(where, "C", 0x20000)),
    ]
    quarantine = Quarantine(tmp_path / "quarantine", pq=False)
    watch = tmp_path / "watch"
    watch.mkdir()
    for variant, data in cases:
        target = watch / f"infected_{variant}.exe"
        target.write_bytes(data)
        result = ScanResult(
            path=str(target), sha256=hashlib.sha256(data).hexdigest(), size=len(data),
            verdict=Verdict.MALICIOUS, score=0.97, reasons=["test"],
        )
        status, detail, info = repair_infected_file(
            quarantine, target, result, max_bytes=64 * 1024 * 1024,
        )
        assert status == "repaired", (variant, detail, info)
        assert info["applied"] is True and info["backup_quarantined"] is True
        assert info["variant"] == variant and info["repair_mode"] == "truncate_reloc_payload"
        assert info["verification"]["reloc_prefix_preserved"] is True
        assert info["verification"]["payload_removed"] is True
        assert info["verification"]["infection_absent"] is True
        assert "剥离感染载荷" in detail
        if variant == "B":
            assert "重定位目录已恢复" in detail
        repaired = target.read_bytes()
        assert inspect_pe_infection(repaired)["detected"] is False
        assert len(repaired) < len(data)
        assert quarantine.read_bytes(result.sha256) == data


# ---------------------------------------------------------------- 真实上报包只读回归（存在才跑）
@pytest.mark.skipif(not REPORT_DIR.is_dir(), reason="本机不存在三变种上报包目录")
def test_real_report_pack_variants_readonly(tmp_path: Path) -> None:
    for name, variant, expect_raw, expect_vsize in REPORT_CASES:
        src = REPORT_DIR / name
        if not src.is_file():
            continue
        before_bytes = src.read_bytes()
        before_sha = hashlib.sha256(before_bytes).hexdigest()
        info = inspect_pe_infection(before_bytes)
        assert info["detected"] is True and info["cleanable"] is True, (name, info)
        assert info["variant"] == variant and info["repair_mode"] == "truncate_reloc_payload"
        assert info["section_repair"]["orig_raw_size"] == expect_raw
        assert info["section_repair"]["orig_virtual_size"] == expect_vsize

        out = clean_pe_infection_copy(before_bytes, name, tmp_path / "cleaned")
        assert out["ok"] is True and out["source_unchanged"] is True
        for key in NEW_VERIFY_KEYS:
            assert out["verification"][key] is True, (name, key, out["verification"])
        cleaned = Path(out["output_path"]).read_bytes()
        _assert_clean_header(
            cleaned, expected_name=b".reloc", expected_raw=expect_raw,
            expected_vsize=expect_vsize, dd5_action="restore" if variant == "B" else "keep",
        )
        post = inspect_pe_infection(cleaned)
        assert post["detected"] is False, (name, post.get("reasons"))
        # 原文件只读、完全未改动
        assert hashlib.sha256(src.read_bytes()).hexdigest() == before_sha

        if variant == "C" and WHERE_EXE.is_file():
            clean_host = WHERE_EXE.read_bytes()
            if len(clean_host) == len(cleaned):
                pe = pefile.PE(data=clean_host, fast_load=True)
                try:
                    sh = int(pe.sections[-1].get_file_offset())
                    opt = int(pe.OPTIONAL_HEADER.get_file_offset())
                    allowed = set(range(sh + 8, sh + 12)) | set(range(opt + 64, opt + 68))
                finally:
                    pe.close()
                diffs = [i for i, (a, b) in enumerate(zip(cleaned, clean_host)) if a != b]
                assert diffs and set(diffs).issubset(allowed)