"""PE 感染检查 Rust 热路径回归测试（Rust 保守预检 + Python 完整回退）。"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from dreamav import rust_core
from dreamav.cobra import pe_infection

ROOT = Path(__file__).resolve().parent.parent
PE_SAMPLE = ROOT / "samples" / "attack_chain" / "bin" / "payload-host.exe"


def _build_duplicate_rsrc_pe() -> bytes:
    """构造带两个 .rsrc 的最小 64 位 PE（E 变种结构形态，不依赖外部样本）。"""
    pe_off = 0x80
    opt_size = 0xF0
    sec_table = pe_off + 24 + opt_size
    sections = [
        (b".text\0\0\0", 0x200, 0x1000, 0x6000_0020, 0x400, 0x200),
        (b".rsrc\0\0\0", 0x200, 0x2000, 0x4000_0040, 0x600, 0x200),
        (b".rsrc\0\0\0", 0x70000, 0x3000, 0x8000_0040, 0x800, 0x70000),
    ]
    data = bytearray(0x800 + 0x70000)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = pe_off.to_bytes(4, "little")
    data[pe_off:pe_off + 4] = b"PE\0\0"
    coff = pe_off + 4
    data[coff:coff + 2] = (0x8664).to_bytes(2, "little")
    data[coff + 2:coff + 4] = len(sections).to_bytes(2, "little")
    data[coff + 16:coff + 18] = opt_size.to_bytes(2, "little")
    opt = coff + 20
    data[opt:opt + 2] = (0x20B).to_bytes(2, "little")
    data[opt + 16:opt + 20] = (0x1000).to_bytes(4, "little")
    data[opt + 24:opt + 32] = (0x140000000).to_bytes(8, "little")
    data[opt + 32:opt + 36] = (0x1000).to_bytes(4, "little")
    data[opt + 36:opt + 40] = (0x200).to_bytes(4, "little")
    data[opt + 56:opt + 60] = (0x10000).to_bytes(4, "little")
    data[opt + 60:opt + 64] = (0x400).to_bytes(4, "little")
    data[opt + 68:opt + 70] = (3).to_bytes(2, "little")
    data[opt + 108:opt + 112] = (16).to_bytes(4, "little")
    for idx, (name, vsize, va, chars, ptr, size) in enumerate(sections):
        sh = sec_table + idx * 40
        data[sh:sh + 8] = name
        data[sh + 8:sh + 12] = vsize.to_bytes(4, "little")
        data[sh + 12:sh + 16] = va.to_bytes(4, "little")
        data[sh + 16:sh + 20] = size.to_bytes(4, "little")
        data[sh + 20:sh + 24] = ptr.to_bytes(4, "little")
        data[sh + 36:sh + 40] = chars.to_bytes(4, "little")
    data[0x400] = 0xC3  # entry ret
    return bytes(data)


@pytest.mark.skipif(not rust_core.available(), reason="Rust 核心不可用")
def test_rust_pe_infection_clean_fast_path_skips_pefile_and_capstone(tmp_path: Path) -> None:
    sample = PE_SAMPLE
    if not sample.is_file():
        pytest.skip("缺少干净 PE 测试夹具")
    data = sample.read_bytes()
    direct = rust_core.pe_infection_check(data)
    assert isinstance(direct, dict) and direct.get("action") == "clean", direct

    script = (
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "from dreamav.cobra.pe_infection import inspect_pe_infection\n"
        f"data = open({str(sample)!r}, 'rb').read()\n"
        "info = inspect_pe_infection(data)\n"
        "print(json.dumps({'detected': info['detected'],\n"
        "  'pefile': 'pefile' in sys.modules, 'capstone': 'capstone' in sys.modules}))\n"
    )
    env = os.environ.copy()
    env.pop("DREAMAV_PE_INFECTION_PYTHON", None)
    proc = subprocess.run(
        [sys.executable, "-X", "utf8", "-c", script],
        capture_output=True, text=True, env=env, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    assert result == {"detected": False, "pefile": False, "capstone": False}


@pytest.mark.skipif(not rust_core.available(), reason="Rust 核心不可用")
def test_rust_pe_infection_falls_back_for_duplicate_rsrc_variant() -> None:
    data = _build_duplicate_rsrc_pe()
    direct = rust_core.pe_infection_check(data)
    assert isinstance(direct, dict)
    assert direct.get("action") == "fallback" and direct.get("reason") == "variant_e", direct
    info = pe_infection.inspect_pe_infection(data)
    assert info["detected"] is True and info["variant"] == "E"


@pytest.mark.skipif(not rust_core.available(), reason="Rust 核心不可用")
def test_rust_pe_infection_clean_result_matches_python_fallback_fields() -> None:
    sample = PE_SAMPLE
    if not sample.is_file():
        pytest.skip("缺少干净 PE 测试夹具")
    data = sample.read_bytes()
    fast = pe_infection.inspect_pe_infection(data)
    full = pe_infection._inspect_pe_infection_python(data)
    assert fast == full
    assert fast["detected"] is False and fast["reasons"] == []
