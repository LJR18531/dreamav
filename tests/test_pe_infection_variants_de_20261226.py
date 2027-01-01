"""PE 感染型 D/E 变种（.rsrc 载荷扩展 / 同名可写 .rsrc 追加节）回归测试。

自包含构造：用系统干净 PE（where.exe）合成 D/E 及各类误报边界，不依赖 F: 上报包；
上报包存在时额外执行真实合成样本只读回归（绝不写、绝不执行原始样本）。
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
    _inspect_duplicate_rsrc_section_variant,
    _inspect_resource_payload_variant,
    _pe_checksum,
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
REPORT_DIR = Path(r"F:\病毒！！！别手欠！！！\感染\代码及说明\上报包_补充D_E_20261021")
REPORT_D = REPORT_DIR / "variantD_synthetic.exe"
REPORT_E = REPORT_DIR / "variantE_synthetic.exe"

D_VERIFY_KEYS = (
    "pe_valid",
    "resource_tree_preserved",
    "payload_removed",
    "infection_absent",
    "header_consistent",
    "checksum_valid",
)
E_VERIFY_KEYS = (
    "pe_valid",
    "original_sections_preserved",
    "payload_removed",
    "infection_absent",
    "header_consistent",
    "checksum_valid",
)


def _align_up(value: int, align: int) -> int:
    align = max(int(align), 1)
    return (int(value) + align - 1) // align * align


def _need_host(path: Path = WHERE_EXE) -> bytes:
    if not path.is_file():
        pytest.skip(f"缺少系统干净 PE 宿主: {path}")
    return path.read_bytes()


def _sec_name(sec) -> bytes:
    return bytes(sec.Name).rstrip(b"\x00")


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    from collections import Counter
    import math

    counts = Counter(data)
    total = float(len(data))
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def _parsed(host: bytes):
    pe = pefile.PE(data=host, fast_load=True)
    try:
        return {
            "pe": pe,
            "secs": list(pe.sections),
            "rsrc": next(s for s in pe.sections if _sec_name(s).lower() == b".rsrc"),
            "opt": int(pe.OPTIONAL_HEADER.get_file_offset()),
            "coff": int(pe.FILE_HEADER.get_file_offset()),
            "is64": int(pe.PE_TYPE) == int(pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS),
        }
    finally:
        pe.close()


def _recompute_checksum(data: bytearray, opt: int) -> None:
    off = opt + 64
    data[off:off + 4] = b"\x00\x00\x00\x00"
    struct.pack_into("<I", data, off, _pe_checksum(bytes(data), off))


def _make_last_rsrc_host(host: bytes) -> bytes:
    """从 where.exe 去掉末尾 .reloc，构造 .rsrc 为末节的干净宿主（贴近真实 D 宿主布局）。"""
    info = _parsed(host)
    pe = info["pe"]
    secs = info["secs"]
    assert _sec_name(secs[-1]).lower() == b".reloc"
    assert _sec_name(secs[-2]).lower() == b".rsrc"
    try:
        rsrc = secs[-2]
        keep = secs[:-1]
        end = int(rsrc.PointerToRawData) + int(rsrc.SizeOfRawData)
        data = bytearray(host[:end])
        opt = info["opt"]
        coff = info["coff"]
        sec_table = int(secs[0].get_file_offset())
        sh_last = sec_table + (len(secs) - 1) * 40
        data[sh_last:sh_last + 40] = b"\x00" * 40
        struct.pack_into("<H", data, coff + 2, len(keep))
        dd_base = opt + (112 if info["is64"] else 96)
        struct.pack_into("<II", data, dd_base + 5 * 8, 0, 0)  # 清空重定位目录
        sa = int(pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
        sizes = [_align_up(int(pe.OPTIONAL_HEADER.SizeOfHeaders), sa)]
        for sec in keep:
            sizes.append(_align_up(int(sec.VirtualAddress) + max(int(sec.Misc_VirtualSize), 1), sa))
        struct.pack_into("<I", data, opt + 56, max(sizes))
        _recompute_checksum(data, opt)
        return bytes(data)
    finally:
        pe.close()


def _build_variant_d(
    host: bytes, *, rsrc_raw: int = 720896, payload: bytes | None = None,
    update_soi: bool = False, seed: int = 0xD0D0
) -> bytes:
    """扩展唯一 .rsrc 到 rsrc_raw，载荷从原 .rsrc raw 末尾开始随机覆盖/追加。"""
    info = _parsed(host)
    pe = info["pe"]
    try:
        rsrc = info["rsrc"]
        ptr = int(rsrc.PointerToRawData)
        old_raw = int(rsrc.SizeOfRawData)
        assert rsrc_raw > old_raw
        add = rsrc_raw - old_raw
        if payload is None:
            rng = random.Random(seed + add + len(host))
            payload = rng.randbytes(add)
        assert len(payload) == add
        data = bytearray(host[:ptr + old_raw])
        data.extend(payload)
        sh = int(rsrc.get_file_offset())
        struct.pack_into("<I", data, sh + 8, rsrc_raw)   # VirtualSize
        struct.pack_into("<I", data, sh + 16, rsrc_raw)  # SizeOfRawData
        if update_soi:
            sa = int(pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
            sizes = [_align_up(int(pe.OPTIONAL_HEADER.SizeOfHeaders), sa)]
            for sec in info["secs"]:
                vsize = rsrc_raw if _sec_name(sec).lower() == b".rsrc" else int(sec.Misc_VirtualSize)
                sizes.append(_align_up(int(sec.VirtualAddress) + max(int(vsize), 1), sa))
            struct.pack_into("<I", data, info["opt"] + 56, max(sizes))
        return bytes(data)
    finally:
        pe.close()


def _build_appended_section(
    host: bytes, *, name: bytes, raw_size: int, chars: int,
    payload: bytes | None = None, seed: int = 0xE0E0
) -> bytes:
    """在文件尾追加一个独立节（写节头/节数/SizeOfImage 并追加 raw）。"""
    info = _parsed(host)
    pe = info["pe"]
    try:
        secs = info["secs"]
        sa = int(pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
        if payload is None:
            rng = random.Random(seed + raw_size + len(host))
            payload = rng.randbytes(raw_size)
        assert len(payload) == raw_size
        # 复用 where.exe 节表后方的空白节头槽位（SizeOfHeaders 内）
        sec_table = int(secs[0].get_file_offset())
        sh = sec_table + len(secs) * 40
        size_headers = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
        assert sh + 40 <= size_headers and len(secs) < 12
        ptr = len(host)
        max_va_end = max(
            int(s.VirtualAddress) + max(int(s.Misc_VirtualSize), int(s.SizeOfRawData), 1)
            for s in secs
        )
        va = _align_up(max_va_end, sa)
        data = bytearray(host)
        if sh + 40 > len(data):
            data.extend(b"\x00" * (sh + 40 - len(data)))
        data[sh:sh + 40] = b"\x00" * 40
        data[sh:sh + 8] = name[:8].ljust(8, b"\x00")
        struct.pack_into("<I", data, sh + 8, raw_size)   # VirtualSize
        struct.pack_into("<I", data, sh + 12, va)        # VirtualAddress
        struct.pack_into("<I", data, sh + 16, raw_size)  # SizeOfRawData
        struct.pack_into("<I", data, sh + 20, ptr)       # PointerToRawData
        struct.pack_into("<I", data, sh + 36, chars)     # Characteristics
        struct.pack_into("<H", data, info["coff"] + 2, len(secs) + 1)
        sizes = [_align_up(int(pe.OPTIONAL_HEADER.SizeOfHeaders), sa)]
        for sec in secs:
            sizes.append(_align_up(int(sec.VirtualAddress) + max(int(sec.Misc_VirtualSize), 1), sa))
        sizes.append(_align_up(va + max(raw_size, 1), sa))
        struct.pack_into("<I", data, info["opt"] + 56, max(sizes))
        data.extend(payload)
        return bytes(data)
    finally:
        pe.close()


def _build_variant_e(host: bytes, *, raw_size: int = 780288, chars: int = 0xC0000040,
                     payload: bytes | None = None, seed: int = 0xE1E1) -> bytes:
    return _build_appended_section(
        host, name=b".rsrc", raw_size=raw_size, chars=chars, payload=payload, seed=seed
    )


def _assert_d_clean(data: bytes, *, expected_raw: int, expected_vsize: int) -> None:
    pe = pefile.PE(data=data, fast_load=True)
    try:
        rsrc = next(s for s in pe.sections if _sec_name(s).lower() == b".rsrc")
        assert int(rsrc.SizeOfRawData) == expected_raw
        assert int(rsrc.Misc_VirtualSize) == expected_vsize
        assert int(rsrc.Characteristics) == 0x40000040
        assert pe.verify_checksum() is True
    finally:
        pe.close()


def _assert_e_clean(data: bytes, *, expected_sections: int, expected_rsrc_size: int) -> None:
    pe = pefile.PE(data=data, fast_load=True)
    try:
        secs = list(pe.sections)
        assert len(secs) == expected_sections
        assert int(pe.FILE_HEADER.NumberOfSections) == expected_sections
        assert sum(1 for s in secs if _sec_name(s).lower() == b".rsrc") == 1
        rsrc = next(s for s in secs if _sec_name(s).lower() == b".rsrc")
        assert int(rsrc.SizeOfRawData) == expected_rsrc_size
        assert pe.verify_checksum() is True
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


# ---------------------------------------------------------------- 负例与误报边界
def test_clean_host_not_flagged() -> None:
    for host in (_need_host(), _make_last_rsrc_host(_need_host())):
        info = inspect_pe_infection(host)
        assert info["detected"] is False, info.get("reasons")
        cleaned, report = repair_pe_infection_bytes(host)
        assert cleaned is None and report["ok"] is False


def test_variant_d_false_positive_boundaries() -> None:
    host = _need_host()
    # 1) 上限：slack > 1500KB（类似 vcredist 嵌入大安装包）→ 排除
    big = _build_variant_d(host, rsrc_raw=4096 + 0x190000)
    info = inspect_pe_infection(big)
    assert info["detected"] is False and _inspect_resource_payload_variant(_PE(big)) is None

    # 2) 头部 4KB 高熵（类似 MPRESS 整节高熵）→ 排除
    head_hot = bytearray(_build_variant_d(host))
    rsrc_info = _parsed(bytes(head_hot))["rsrc"]
    ptr = int(rsrc_info.PointerToRawData)
    # 资源树有效区到对齐边界 4096 的填充区改成随机数据，头部熵升高但资源目录仍可解析
    rng = random.Random(20261226)
    head_hot[ptr + 2064:ptr + 4096] = rng.randbytes(4096 - 2064)
    assert _entropy(bytes(head_hot[ptr:ptr + 4096])) > 6.0
    assert _inspect_resource_payload_variant(_PE(bytes(head_hot))) is None
    assert inspect_pe_infection(bytes(head_hot))["detected"] is False

    # 3) 尾部 64KB 全零（对齐填充）→ 熵阈值排除
    zeros = _build_variant_d(host, payload=b"\x00" * (720896 - 4096))
    assert _inspect_resource_payload_variant(_PE(zeros)) is None
    assert inspect_pe_infection(zeros)["detected"] is False


def test_variant_e_false_positive_boundaries() -> None:
    host = _need_host()
    # 1) 单个可写大 .rsrc（无重复节）→ 不命中 E
    info = _parsed(host)
    pe = info["pe"]
    try:
        rsrc = info["rsrc"]
        sh = int(rsrc.get_file_offset())
    finally:
        pe.close()
    single = bytearray(host)
    struct.pack_into("<I", single, sh + 36, 0x40000040 | 0x80000000)
    single = bytes(single)
    assert _inspect_duplicate_rsrc_section_variant(_PE(single)) is None
    # 单个可写、尾部全零、slack 达 479KB 也不能被 D/E 命中
    single_big = _build_variant_d(
        _build_single_writable_host(host), rsrc_raw=4096 + 0x77000,
        payload=b"\x00" * 0x77000,
    )
    assert inspect_pe_infection(single_big)["detected"] is False

    # 2) 重复 INIT 节 → 节名不是 .rsrc，排除
    dup_init = _build_appended_section(host, name=b"INIT", raw_size=798720, chars=0xC0000040)
    assert _inspect_duplicate_rsrc_section_variant(_PE(dup_init)) is None
    assert inspect_pe_infection(dup_init)["detected"] is False

    # 3) 重复 UPX1 节（UPX 正常特征）→ 排除
    dup_upx = _build_appended_section(host, name=b"UPX1", raw_size=798720, chars=0xE0000040)
    assert _inspect_duplicate_rsrc_section_variant(_PE(dup_upx)) is None
    assert inspect_pe_infection(dup_upx)["detected"] is False

    # 4) 重复 .rsrc 但只读（无 IMAGE_SCN_MEM_WRITE）→ 排除
    dup_ro = _build_variant_e(host, raw_size=798720, chars=0x40000040)
    assert _inspect_duplicate_rsrc_section_variant(_PE(dup_ro)) is None
    assert inspect_pe_infection(dup_ro)["detected"] is False

    # 5) 重复 .rsrc 但 RawSize 小于 400KB → 排除
    dup_small = _build_variant_e(host, raw_size=350 * 1024, chars=0xC0000040)
    assert _inspect_duplicate_rsrc_section_variant(_PE(dup_small)) is None
    assert inspect_pe_infection(dup_small)["detected"] is False


def _build_single_writable_host(host: bytes) -> bytes:
    info = _parsed(host)
    pe = info["pe"]
    try:
        sh = int(info["rsrc"].get_file_offset())
    finally:
        pe.close()
    data = bytearray(host)
    struct.pack_into("<I", data, sh + 36, 0x40000040 | 0x80000000)
    return bytes(data)


# ---------------------------------------------------------------- D 正例与修复
def test_variant_d_last_rsrc_detects_and_restores_clean_host_exactly(tmp_path: Path) -> None:
    host = _make_last_rsrc_host(_need_host())
    assert inspect_pe_infection(host)["detected"] is False
    infected = _build_variant_d(host, rsrc_raw=720896, update_soi=True)
    info = inspect_pe_infection(infected)
    assert info["detected"] is True and info["cleanable"] is True
    assert info["variant"] == "D" and info["repair_mode"] == "truncate_rsrc_payload"
    assert info["hook_type"] == "rsrc_payload_variant_d"
    plan = info["section_repair"]
    assert plan["old_raw_size"] == 720896 and plan["orig_raw_size"] == 4096
    assert plan["orig_virtual_size"] == 2064 and plan["resource_leaves"] == 3
    assert plan["payload_removed_bytes"] == 720896 - 4096
    assert plan["preserved_after_rsrc_bytes"] == 0
    assert plan["inferred_file_end"] == len(host)

    cleaned, report = repair_pe_infection_bytes(infected)
    assert cleaned is not None and report["ok"] is True
    assert report["variant"] == "D" and report["repair_mode"] == "truncate_rsrc_payload"
    assert report["verification_required"] == list(D_VERIFY_KEYS)
    for key in D_VERIFY_KEYS:
        assert report["verification"][key] is True, (key, report["verification"])
    assert cleaned == host  # 资源树、其它节、SizeOfImage/CheckSum 全部还原到干净宿主
    _assert_d_clean(cleaned, expected_raw=4096, expected_vsize=2064)
    assert inspect_pe_infection(cleaned)["detected"] is False

    out = clean_pe_infection_copy(infected, "variantD.exe", tmp_path / "cleaned")
    assert out["ok"] is True and out["source_unchanged"] is True
    assert Path(out["output_path"]).read_bytes() == cleaned


def test_variant_d_report_shape_preserves_overlapping_reloc_raw(tmp_path: Path) -> None:
    """where.exe 的 .rsrc 后还有 .reloc：恢复 .rsrc 并保留重叠 .reloc raw 与告警。"""
    host = _need_host()
    infected = _build_variant_d(host, rsrc_raw=720896)
    assert len(infected) == 778240
    info = inspect_pe_infection(infected)
    assert info["detected"] is True and info["cleanable"] is True
    plan = info["section_repair"]
    assert plan["preserved_after_rsrc_bytes"] == 4096
    assert plan["payload_removed_bytes"] == 712704
    assert plan["inferred_file_end"] == 65536

    cleaned, report = repair_pe_infection_bytes(infected)
    assert cleaned is not None and report["ok"] is True
    assert len(cleaned) == 65536
    for key in D_VERIFY_KEYS:
        assert report["verification"][key] is True, (key, report["verification"])
    _assert_d_clean(cleaned, expected_raw=4096, expected_vsize=2064)
    # 重叠的 .reloc raw 按原字节保留（合成样本生成时已覆盖该区域，不伪造）
    assert cleaned[0xF000:0x10000] == infected[0xF000:0x10000]
    assert any("重叠" in w for w in report["warnings"])
    assert inspect_pe_infection(cleaned)["detected"] is False


def test_variant_d_refuses_rewrite_when_rsrc_not_flush_to_eof() -> None:
    host = _need_host()
    infected = _build_variant_d(host, rsrc_raw=720896) + b"\x00" * 512
    info = inspect_pe_infection(infected)
    assert info["detected"] is True and info["variant"] == "D"
    assert info["cleanable"] is False and info["section_repair"] is None
    cleaned, report = repair_pe_infection_bytes(infected)
    assert cleaned is None and report["ok"] is False
    assert report["variant"] == "D" and report["repair_mode"] == "truncate_rsrc_payload"
    assert "拒绝" in report["reason"]


# ---------------------------------------------------------------- E 正例与修复
def test_variant_e_detects_repairs_and_restores_clean_host_exactly(tmp_path: Path) -> None:
    host = _need_host()
    infected = _build_variant_e(host, raw_size=798720)
    assert len(infected) == 864256
    info = inspect_pe_infection(infected)
    assert info["detected"] is True and info["cleanable"] is True
    assert info["variant"] == "E" and info["repair_mode"] == "remove_appended_rsrc_section"
    assert info["hook_type"] == "duplicate_rsrc_section_variant_e"
    assert info["duplicate_rsrc_count"] == 2 and info["resource_leaves"] == 3
    plan = info["section_repair"]
    assert plan["section_index"] == 7 and plan["old_raw_size"] == 798720
    assert plan["remaining_sections"] == 7 and plan["duplicate_rsrc_count"] == 2
    assert plan["inferred_file_end"] == len(host)

    cleaned, report = repair_pe_infection_bytes(infected)
    assert cleaned is not None and report["ok"] is True
    assert report["variant"] == "E" and report["repair_mode"] == "remove_appended_rsrc_section"
    assert report["verification_required"] == list(E_VERIFY_KEYS)
    for key in E_VERIFY_KEYS:
        assert report["verification"][key] is True, (key, report["verification"])
    assert cleaned == host
    assert report["remaining_sections"] == 7 and report["resource_leaves_preserved"] == 3
    _assert_e_clean(cleaned, expected_sections=7, expected_rsrc_size=4096)
    assert inspect_pe_infection(cleaned)["detected"] is False

    out = clean_pe_infection_copy(infected, "variantE.exe", tmp_path / "cleaned")
    assert out["ok"] is True and out["source_unchanged"] is True
    assert Path(out["output_path"]).read_bytes() == cleaned


def test_variant_e_refuses_rewrite_when_trailing_bytes_after_payload_section() -> None:
    host = _need_host()
    infected = _build_variant_e(host, raw_size=798720) + b"\x00" * 512
    info = inspect_pe_infection(infected)
    assert info["detected"] is True and info["variant"] == "E"
    assert info["cleanable"] is False and info["section_repair"] is None
    cleaned, report = repair_pe_infection_bytes(infected)
    assert cleaned is None and report["ok"] is False
    assert report["variant"] == "E" and report["repair_mode"] == "remove_appended_rsrc_section"
    assert "拒绝" in report["reason"]


def test_variant_e_detects_but_refuses_rewrite_when_original_rsrc_tree_unparseable() -> None:
    host = _need_host()
    infected = bytearray(_build_variant_e(host, raw_size=798720))
    pe = pefile.PE(data=bytes(infected), fast_load=True)
    try:
        opt = int(pe.OPTIONAL_HEADER.get_file_offset())
        dd2 = int(pe.OPTIONAL_HEADER.DATA_DIRECTORY[2].get_file_offset())
    finally:
        pe.close()
    infected[dd2:dd2 + 8] = b"\x00" * 8  # 清空资源目录，使原始 .rsrc 资源树不可解析
    _recompute_checksum(infected, opt)
    data = bytes(infected)
    info = inspect_pe_infection(data)
    assert info["detected"] is True and info["variant"] == "E"
    assert info["cleanable"] is False and info["section_repair"] is None
    assert info["resource_leaves"] == 0
    cleaned, report = repair_pe_infection_bytes(data)
    assert cleaned is None and report["ok"] is False
    assert report["variant"] == "E" and report["repair_mode"] == "remove_appended_rsrc_section"
    assert "拒绝" in report["reason"]


# ---------------------------------------------------------------- 集成：实时/烛龙/主扫描/原位修复
def test_variant_de_realtime_fast_path_and_cobra_dispatch(tmp_path: Path) -> None:
    where = _need_host()
    cases = [
        ("D", _build_variant_d(_make_last_rsrc_host(where), rsrc_raw=720896, update_soi=True)),
        ("E", _build_variant_e(where, raw_size=798720)),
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
        assert rep.get("resource_leaves_preserved") == 3
        if variant == "D":
            assert rep["repair_mode"] == "truncate_rsrc_payload"
            assert "剥离感染载荷" in rep["label"]
        else:
            assert rep["repair_mode"] == "remove_appended_rsrc_section"
            assert "移除追加同名 .rsrc 节" in rep["label"]
            assert rep.get("removed_section_name") == ".rsrc"
            assert rep.get("remaining_sections") == 7
        assert (res.cobra or {}).get("cores", {}).get("infection", {}).get("variant") == variant
        assert res.factors.get("pe_infection_hook") == (
            "rsrc_payload_variant_d" if variant == "D" else "duplicate_rsrc_section_variant_e"
        )

        cobra = eng.analyze(data, sample.name)
        assert cobra["verdict"] == "malicious"
        assert cobra["cores"]["infection"]["variant"] == variant
        assert cobra["repair"]["available"] is True
        assert cobra["repair"]["variant"] == variant
        detail = next(d["detail"] for d in cobra["dispatch"] if d["core"] == "infection")
        if variant == "D":
            assert cobra["cores"]["infection"]["repair_mode"] == "truncate_rsrc_payload"
            assert "剥离 .rsrc 尾部载荷" in detail and "剥离" in cobra["repair"]["label"]
        else:
            assert cobra["cores"]["infection"]["repair_mode"] == "remove_appended_rsrc_section"
            assert "移除追加 .rsrc 节" in detail and "移除追加同名 .rsrc 节" in cobra["repair"]["label"]


@pytest.mark.skipif(sys.platform != "win32", reason="主扫描引擎依赖 Windows winapi")
def test_main_scan_engine_de_infection_core_without_cobra_enabled(tmp_path: Path) -> None:
    from dreamav.config import Config
    from dreamav.scan.engine import ScanEngine

    where = _need_host()
    cases = [
        ("D", _build_variant_d(_make_last_rsrc_host(where), rsrc_raw=720896, update_soi=True)),
        ("E", _build_variant_e(where, raw_size=798720)),
    ]
    for variant, data in cases:
        sample = tmp_path / f"main_variant_{variant}.exe"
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
        assert repair.get("available") is True and repair.get("variant") == variant
        assert repair.get("strategy") == "repair-pe-infection"
        assert repair.get("resource_leaves_preserved") == 3
        assert (info.get("cores", {}).get("infection", {}) or {}).get("variant") == variant
        assert repair.get("label", "").startswith(("剥离", "移除追加同名 .rsrc 节"))
        assert any("烛龙感染核" in str(r) for r in res.reasons)
        assert float(res.engines.get("cobra", 0) or 0) >= 0.9


def test_protect_repair_infected_file_supports_de_variants(tmp_path: Path) -> None:
    where = _need_host()
    cases = [
        ("D", _build_variant_d(_make_last_rsrc_host(where), rsrc_raw=720896, update_soi=True)),
        ("E", _build_variant_e(where, raw_size=798720)),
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
        assert info["variant"] == variant
        assert info["resource_leaves_preserved"] == 3
        assert info["verification"]["infection_absent"] is True
        if variant == "D":
            assert info["repair_mode"] == "truncate_rsrc_payload"
            assert "剥离感染载荷并修复宿主" in detail and ".rsrc" in detail
            assert info["verification"]["resource_tree_preserved"] is True
        else:
            assert info["repair_mode"] == "remove_appended_rsrc_section"
            assert "已移除追加载荷节并修复宿主" in detail and ".rsrc" in detail
            assert info["verification"]["original_sections_preserved"] is True
        repaired = target.read_bytes()
        assert inspect_pe_infection(repaired)["detected"] is False
        assert len(repaired) < len(data)
        assert quarantine.read_bytes(result.sha256) == data


# ---------------------------------------------------------------- 上报包只读回归
@pytest.mark.skipif(not REPORT_DIR.is_dir(), reason="本机不存在 D/E 补充上报包目录")
def test_real_report_pack_variants_d_e_readonly(tmp_path: Path) -> None:
    where = _need_host()
    cases = [
        (REPORT_D, "D", 720896, 4096, 2064, 712704, 3),
        (REPORT_E, "E", 798720, 4096, 2064, 798720, 3),
    ]
    for src, variant, old_raw, orig_raw, orig_vs, payload_bytes, leaves in cases:
        if not src.is_file():
            continue
        before = src.read_bytes()
        before_sha = hashlib.sha256(before).hexdigest()
        info = inspect_pe_infection(before)
        assert info["detected"] is True and info["cleanable"] is True, (src.name, info)
        assert info["variant"] == variant
        plan = info["section_repair"]
        assert plan["old_raw_size"] == old_raw
        assert plan["payload_removed_bytes"] == payload_bytes
        assert info["resource_leaves"] == leaves
        if variant == "D":
            assert info["repair_mode"] == "truncate_rsrc_payload"
            assert plan["orig_raw_size"] == orig_raw and plan["orig_virtual_size"] == orig_vs
            assert plan["preserved_after_rsrc_bytes"] == 4096
            assert plan["inferred_file_end"] == 65536
        else:
            assert info["repair_mode"] == "remove_appended_rsrc_section"
            assert plan["old_raw_size"] == 798720 and plan["remaining_sections"] == 7
            assert plan["duplicate_rsrc_count"] == 2 and plan["inferred_file_end"] == 65536

        out = clean_pe_infection_copy(before, src.name, tmp_path / "cleaned")
        assert out["ok"] is True and out["source_unchanged"] is True
        keys = D_VERIFY_KEYS if variant == "D" else E_VERIFY_KEYS
        assert out["verification_required"] == list(keys)
        for key in keys:
            assert out["verification"][key] is True, (src.name, key, out["verification"])
        cleaned = Path(out["output_path"]).read_bytes()
        assert len(cleaned) == 65536
        if variant == "D":
            _assert_d_clean(cleaned, expected_raw=orig_raw, expected_vsize=orig_vs)
            assert any("重叠" in w for w in out["warnings"])
            # 仅修改 PE 头与校验和；偏移 0x400 之后（含重叠区 .reloc raw）逐字节保留
            assert cleaned[0x400:65536] == before[0x400:65536]
        else:
            _assert_e_clean(cleaned, expected_sections=7, expected_rsrc_size=4096)
            assert cleaned == where  # 合成 E 还原后与干净宿主逐字节一致
        assert inspect_pe_infection(cleaned)["detected"] is False
        assert hashlib.sha256(src.read_bytes()).hexdigest() == before_sha