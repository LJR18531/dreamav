"""内层非 PE 代码检查（PYZ / pyc / 脚本）回归。

重点：白安装包里常见的 clipboard/screenshot/ImageGrab/GetAsyncKeyState/decrypt
不得判可疑；真正的凭据/钱包/远控/加固信号必须被抓到。
"""
from __future__ import annotations

import marshal
import struct
import zlib
from pathlib import Path

from dreamav.packers.emu_worker import _run_installer_scan
from dreamav.scan.pyscan import scan_script_blob
from tests.test_pyinstaller_installer import build_archive, fake_pe

BENIGN_TEXT = (
    b"# screenshot / clipboard / ImageGrab / GetAsyncKeyState / win32clipboard\n"
    b"# decrypt appdata feature code\n"
    b"import PIL.ImageGrab\n"
)


def _build_pyz(modules: dict[str, bytes]) -> bytes:
    body = bytearray(b"PYZ\x00" + struct.pack("!I", 0x0A0D0D6F))
    body += struct.pack("!I", 0)  # toc offset 占位
    blob = bytearray(body)
    toc = []
    for name, data in modules.items():
        packed = zlib.compress(data)
        pos = len(blob)
        blob += packed
        toc.append((name, (1, pos, len(packed))))
    toc_bytes = marshal.dumps(toc)
    toc_off = len(blob)
    blob += toc_bytes
    blob[8:12] = struct.pack("!I", toc_off)
    return bytes(blob)


def test_benign_script_strings_stay_clean() -> None:
    result = scan_script_blob(BENIGN_TEXT, "helper.py")
    assert result.attempted
    assert result.verdict == "clean", result.high_strings


def test_credential_stealer_strings_are_suspicious_or_malicious() -> None:
    blob = b"open('Login Data'); zip('wallet.dat'); connect('stratum+tcp://x')"
    result = scan_script_blob(blob, "steal.py")
    assert result.verdict in ("suspicious", "malicious")
    assert "login data" in result.high_strings


def test_pyz_modules_are_parsed() -> None:
    pyz = _build_pyz({
        "pynput": b"# key hook\n",
        "browser_cookie3": b"# Login Data\n",
        "benignmod": b"# plain helper code\n",
    })
    result = scan_script_blob(pyz, "PYZ.pyz")
    assert result.attempted and result.kind == "pyz"
    assert result.modules_seen == 3
    assert result.verdict == "malicious", result.high_modules
    assert "pynput" in result.high_modules


def test_protected_launcher_marked_suspicious() -> None:
    blob = b"\xe3" + b"\x00" * 64 + b"pyarmor_runtime_000000"
    result = scan_script_blob(blob, "protected_launcher")
    assert result.protected is True
    assert result.verdict == "suspicious"


def test_worker_flags_script_entry_in_bundle(tmp_path: Path) -> None:
    evil_pyc = b"\xe3" + b"\x00" * 32 + b"Login Data wallet.dat stratum+tcp"
    data = build_archive([
        ("tools/app.exe", fake_pe(b"ok"), True, b"b"),
        ("main", evil_pyc, True, b"s"),
        ("docs/readme.txt", b"hello" * 100, False, b"b"),
    ])
    report, inner = _run_installer_scan(data, {
        "installer_max_entries": 0,
        "installer_max_bytes": 0,
        "installer_timeout_seconds": 120,
        "temp_dir": str(tmp_path / "work"),
    })
    scan = report["installer_scan"]
    assert scan["scored"] == 1
    assert scan["script_scanned"] >= 1
    assert scan["script_flagged"] >= 1
    script_items = [item for item in inner if item.get("kind") == "script"]
    assert script_items and script_items[0]["verdict"] in ("suspicious", "malicious")
