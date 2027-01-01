from __future__ import annotations

import hashlib
from pathlib import Path

from dreamav.features import file_hash_tool
from dreamav.gui_web import server
from dreamav.gui_web.api import WebApi


def _digests(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
    }


def test_file_fingerprint_computes_all_hashes_without_modifying(tmp_path: Path) -> None:
    target = tmp_path / "样本 文件.bin"
    data = b"DreamAV file fingerprint probe 0.54\n" * 128 + bytes(range(256)) * 4
    target.write_bytes(data)
    before_stat = target.stat()

    result = file_hash_tool.compute_fingerprint(str(target))

    assert result["ok"] is True
    assert result["path"] == str(target.resolve()) or result["path"].lower() == str(target.resolve()).lower()
    assert result["name"] == target.name
    assert result["size"] == len(data)
    assert result["hashes"] == _digests(data)
    assert result["match"]["provided"] is False
    assert result["match"]["matched"] is None
    assert result["elapsed_ms"] >= 0
    assert target.read_bytes() == data
    after_stat = target.stat()
    assert after_stat.st_size == before_stat.st_size
    assert int(after_stat.st_mtime) == int(before_stat.st_mtime)


def test_file_fingerprint_expected_match_and_prefix_formats(tmp_path: Path) -> None:
    target = tmp_path / "probe.txt"
    data = b"expected digest comparison\n"
    target.write_bytes(data)
    digests = _digests(data)

    sha256_prefixed = f"  SHA256: {digests['sha256'][:32].upper()}:{digests['sha256'][32:]}  "
    out = file_hash_tool.compute_fingerprint(str(target), sha256_prefixed)
    assert out["ok"] is True
    assert out["match"]["provided"] is True
    assert out["match"]["algorithm"] == "sha256"
    assert out["match"]["label"] == "SHA-256"
    assert out["match"]["matched"] is True
    assert out["match"]["error"] == ""

    for algorithm, label in (("md5", "MD5"), ("sha1", "SHA-1"), ("sha512", "SHA-512")):
        res = file_hash_tool.compute_fingerprint(str(target), digests[algorithm].upper())
        assert res["ok"] is True
        assert res["match"]["algorithm"] == algorithm
        assert res["match"]["label"] == label
        assert res["match"]["matched"] is True

    mismatch = file_hash_tool.compute_fingerprint(str(target), "0" * 64)
    assert mismatch["ok"] is True
    assert mismatch["match"]["algorithm"] == "sha256"
    assert mismatch["match"]["matched"] is False


def test_file_fingerprint_invalid_expected_and_bad_paths(tmp_path: Path) -> None:
    target = tmp_path / "probe.bin"
    target.write_bytes(b"abc")

    bad_hex = file_hash_tool.compute_fingerprint(str(target), "zz" * 32)
    assert bad_hex["ok"] is True
    assert bad_hex["match"]["provided"] is True
    assert bad_hex["match"]["matched"] is None
    assert "十六进制" in bad_hex["match"]["error"]

    bad_len = file_hash_tool.compute_fingerprint(str(target), "ab" * 21)
    assert bad_len["ok"] is True
    assert "无法识别摘要长度" in bad_len["match"]["error"]

    missing = file_hash_tool.compute_fingerprint(str(tmp_path / "missing.bin"))
    assert missing["ok"] is False and "不存在" in missing["error"]

    directory = file_hash_tool.compute_fingerprint(str(tmp_path))
    assert directory["ok"] is False and "文件夹" in directory["error"]

    blank = file_hash_tool.compute_fingerprint("   ")
    assert blank["ok"] is False and "请填写" in blank["error"]

    quoted = file_hash_tool.compute_fingerprint(f'"{target}"')
    assert quoted["ok"] is True and quoted["name"] == "probe.bin"


def test_webapi_file_fingerprint_and_registration(tmp_path: Path) -> None:
    target = tmp_path / "api.bin"
    data = b"api fingerprint\n" * 32
    target.write_bytes(data)
    api = WebApi()
    out = api.file_fingerprint(str(target), hashlib.sha256(data).hexdigest())
    assert out["ok"] is True
    assert out["hashes"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert out["match"]["matched"] is True
    assert "file_fingerprint" in server._ALLOWED
    assert "startup_snapshot_status" in server._ALLOWED
    assert "startup_snapshot_save" in server._ALLOWED
    assert "startup_snapshot_restore" in server._ALLOWED
    assert "startup_snapshot_delete" in server._ALLOWED