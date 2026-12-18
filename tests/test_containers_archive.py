"""容器拆解扩展：tar / gzip / bzip2 / xz 与 Electron ASAR。

覆盖两个真实缺口：
1. 独立归档（.zip/.tar.gz/.xz/.asar…）在引擎里**根本不触发拆解**（enzyme 只按
   PEiD/节区高熵/安装包启动），压缩包里的载荷看不到；
2. asar 里的 main.js / *.node 是 Electron 恶意样本的真正逻辑，此前只当二进制。
"""
from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import struct
import tarfile
from pathlib import Path

import pytest

from dreamav.packers.archives import extract_archives
from dreamav.packers.asar import extract_asar, looks_like_asar
from dreamav.packers.enzyme import EnzymeEngine

PAYLOAD = b"MZ" + b"\x90" * 2048 + b"DREAMAV_CONTAINER_MARK"
HOST = b"JUNK" * 128


def test_gzip_bzip2_xz_roundtrip() -> None:
    for blob in (gzip.compress(PAYLOAD), bz2.compress(PAYLOAD), lzma.compress(PAYLOAD)):
        got = extract_archives(HOST + blob, max_entries=2)
        assert len(got) == 1
        name, data = got[0]
        assert name.endswith(":payload")
        assert data == PAYLOAD


def test_tar_entries() -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("bin/inner.exe")
        info.size = len(PAYLOAD)
        tar.addfile(info, io.BytesIO(PAYLOAD))
        text = b"hello"
        info2 = tarfile.TarInfo("readme.txt")
        info2.size = len(text)
        tar.addfile(info2, io.BytesIO(text))
    got = dict(extract_archives(HOST + buf.getvalue(), max_entries=4))
    assert got["tar:bin/inner.exe"] == PAYLOAD
    assert got["tar:readme.txt"] == text


def _build_asar(files: dict[str, bytes]) -> bytes:
    """按真实 asar 布局造一个包（field 含义与 asar.py 文档一致）。"""
    header: dict = {"files": {}}
    offsets: dict[str, int] = {}
    cursor = 0
    for name, data in files.items():
        offsets[name] = cursor
        cursor += len(data)
        header["files"][name] = {"size": len(data), "offset": str(offsets[name])}
    json_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    raw_end = 16 + len(json_bytes)
    data_start = (raw_end + 3) & ~3
    header_size = data_start - 8
    body = b"".join(files[name] for name in files)
    return (
        struct.pack("<IIII", 4, header_size, header_size - 4, len(json_bytes))
        + json_bytes
        + b"\x00" * (data_start - raw_end)
        + body
    )


def test_asar_extracts_entry_content() -> None:
    files = {
        "main.js": b'const {shell} = require("electron"); // DREAMAV_ASAR_MARK',
        "package.json": b'{"name":"demo","main":"main.js"}',
        "build/native.node": b"\x7fELF fake native module",
    }
    blob = _build_asar(files)
    assert looks_like_asar(blob)
    got = dict(extract_asar(blob, max_entries=6))
    assert got["asar:main.js"] == files["main.js"]
    assert got["asar:package.json"] == files["package.json"]
    assert got["asar:build/native.node"] == files["build/native.node"]


def test_asar_embedded_in_host_is_found_by_container_layer() -> None:
    blob = _build_asar({"main.js": b"console.log('DREAMAV_ASAR_MARK')"})
    engine = EnzymeEngine(upx_path=None, max_depth=1, max_candidates=4)
    report = engine.unpack(HOST + blob, hint=None)
    notes = [candidate.note for candidate in report.candidates]
    assert any("asar:main.js" in str(note) for note in notes), notes


def test_engine_unpacks_standalone_gzip(tmp_path: Path) -> None:
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    sample = tmp_path / "payload.exe.gz"
    sample.write_bytes(gzip.compress(PAYLOAD))
    cfg = load_config()
    cfg.set("cache.enabled", False)
    engine = ScanEngine(cfg, use_cnn=False, use_yara=False, use_hashes=False,
                        use_tree=True, use_enzyme=True, use_packers=False)
    result = engine.scan_file(sample)
    unpacked = result.unpacked or {}
    assert unpacked.get("attempted") is True
    kinds = [str(item.get("kind")) for item in (unpacked.get("candidates") or [])]
    assert "container" in kinds


def test_zstd_extracted_via_7z(tmp_path: Path) -> None:
    """zstd 没有纯 Python 解码库：走 7z 的 zstd 解码器（Windows tar 可造样本）。"""
    import shutil
    import subprocess

    tar = shutil.which("tar")
    if tar is None:
        pytest.skip("没有 tar，无法生成 zstd 样本")
    src = tmp_path / "a.txt"
    src.write_bytes(b"DREAMAV_ZSTD_MARK")
    archive = tmp_path / "a.tar.zst"
    completed = subprocess.run(
        [tar, "--zstd", "-cf", str(archive), "a.txt"],
        cwd=tmp_path, capture_output=True, timeout=60,
    )
    if completed.returncode != 0 or not archive.exists():
        pytest.skip("本机 tar 不支持 --zstd")
    engine = EnzymeEngine(upx_path=None, max_depth=2, max_candidates=4,
                          temp_dir=tmp_path / "work")
    report = engine.unpack(HOST + archive.read_bytes(), hint=None)
    notes = [str(candidate.note) for candidate in report.candidates]
    assert any(note.startswith("zstd:") for note in notes), notes


def test_fake_rar_and_iso_fail_honestly(tmp_path: Path) -> None:
    """没有真实 RAR/ISO 样本时，至少保证识别后不崩溃、失败原因写清楚。"""
    samples = {
        "rar": HOST + b"Rar!\x1a\x07\x00" + b"\x00" * 256,
        "iso": b"\x00" * 32769 + b"CD001" + b"\x00" * 256,
    }
    for label, blob in samples.items():
        engine = EnzymeEngine(upx_path=None, max_depth=1, max_candidates=4,
                              temp_dir=tmp_path / f"work_{label}")
        report = engine.unpack(blob, hint=None)
        assert report.candidates == []
        assert any(label in note for note in report.notes), (label, report.notes)


@pytest.mark.skipif(
    not Path(r"C:\Users\Lenovo\AppData\Local\Programs\baidu-translate-client\resources\app.asar").exists(),
    reason="本机没有真实 Electron asar 样本",
)
def test_real_electron_asar() -> None:
    path = Path(r"C:\Users\Lenovo\AppData\Local\Programs\baidu-translate-client\resources\app.asar")
    blob = path.read_bytes()[: 8 * 1024 * 1024]
    entries = extract_asar(blob, max_entries=8)
    assert entries, "真实 asar 应该能拆出条目"
    names = [name for name, _ in entries]
    assert any(name.endswith(".js") for name in names), names
    assert any(b"window." in data or b"function" in data for _, data in entries)
