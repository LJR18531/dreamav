"""BrewTotal 压缩包/超时/启动健壮性回归测试（r6 修复）。"""

from __future__ import annotations

import gzip
import io
import json
import threading
import time
import zipfile
from pathlib import Path

import pytest

from dreamav.protocol import brewtotal as bt
from dreamav.protocol.brewtotal import BrewTotalEngine, MAX_DETAILS
from dreamav.scan.verdict import ScanResult, Verdict


class _FakeIO:
    def __init__(self) -> None:
        self.sent: list[dict] = []

    def note(self, *_a, **_k) -> None:
        pass

    def send(self, payload: dict) -> None:
        self.sent.append(payload)

    def close(self) -> None:
        pass


def _make_engine() -> BrewTotalEngine:
    return BrewTotalEngine(deep=True, stdio=_FakeIO())


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _fake_blob_result(verdict: Verdict, detection: str = "", reasons: list[str] | None = None):
    res = ScanResult(
        path="", sha256="", size=0, verdict=verdict, score=0.0,
        detection=detection, reasons=list(reasons or []),
    )
    return {"result": res, "details": [], "archive_errors": [], "kind": "file"}


def test_details_cap_does_not_stop_scanning_remaining_entries() -> None:
    engine = _make_engine()
    entries = {f"decoy{i:02d}.pdf.exe": b"harmless decoy" for i in range(MAX_DETAILS)}
    entries["zz_malware.dll"] = b"MALWARE_PAYLOAD"

    def fake_scan(blob, label, **kwargs):
        if label.endswith("zz_malware.dll"):
            return _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic", ["malware"])
        return _fake_blob_result(Verdict.CLEAN, "", ["clean"])

    engine._scan_blob = fake_scan
    result = engine._scan_archive(_zip_bytes(entries), "details_cap.zip", 10 * 1024 * 1024, 2, True)
    # 64 条 details 被双扩展名诱饵占满，但第 65 个成员必须仍被扫描并抬高顶层判定。
    assert len(result["details"]) == MAX_DETAILS
    assert result["top_rank"] == 3
    assert result["top_threat"] == "Motif:Backdoor.Generic"

    class _Path:
        name = "details_cap.zip"

    payload, code, _msg = engine._build_response(
        "t1", "C:/x/details_cap.zip", "details_cap.zip", None, result, _Path(),  # type: ignore[arg-type]
    )
    assert code == "SUCCESS"
    assert payload["scan_result"]["verdict"] == "Malware"
    assert payload["scan_result"]["threat_name"] == "Motif:Backdoor.Generic"


def test_entry_cap_prioritizes_executables_and_reports_limit(monkeypatch) -> None:
    engine = _make_engine()
    monkeypatch.setattr(bt, "MAX_ENTRIES", 8)
    entries = {f"doc{i:02d}.txt": b"benign text" for i in range(30)}
    entries["payload.dll"] = b"MALWARE_PAYLOAD"

    def fake_scan(blob, label, **kwargs):
        if blob == b"MALWARE_PAYLOAD":
            return _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic")
        return _fake_blob_result(Verdict.CLEAN, "", ["clean"])

    engine._scan_blob = fake_scan
    result = engine._scan_archive(_zip_bytes(entries), "many.zip", 10 * 1024 * 1024, 2, True)
    assert result["top_rank"] == 3
    assert any("entry cap" in n for n in result["limit_notes"])

    class _Path:
        name = "many.zip"

    payload, code, msg = engine._build_response(
        "t2", "C:/x/many.zip", "many.zip", None, result, _Path(),  # type: ignore[arg-type]
    )
    assert code == "SUCCESS"
    assert payload["scan_result"]["verdict"] == "Malware"
    assert "entry cap" in msg


def test_pe_renamed_to_zip_is_scanned_as_blob(tmp_path) -> None:
    engine = _make_engine()
    fake_zip = tmp_path / "fake.zip"
    fake_zip.write_bytes(b"MZ" + b"\x00" * 256)

    calls: list[str] = []

    def fake_scan(blob, label, **kwargs):
        calls.append(label)
        return _fake_blob_result(Verdict.MALICIOUS, "Neuron!Tree:Trojan.Generic")

    engine._scan_blob = fake_scan
    result = engine._scan_path(fake_zip, "fake.zip", None, 1024 * 1024, 2, True)
    assert result["kind"] == "file"
    assert calls == ["fake.zip"]
    assert engine._verdict_of(result["result"]) == "Malware"


def test_archive_dispatch_uses_magic_not_extension() -> None:
    engine = _make_engine()
    data = _zip_bytes({"payload.dll": b"MALWARE_PAYLOAD"})
    engine._scan_blob = lambda blob, label, **kw: (
        _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic")
        if blob == b"MALWARE_PAYLOAD" else _fake_blob_result(Verdict.CLEAN)
    )
    # ZIP 内容但文件名是 .7z：必须按实际魔数走 ZIP，而不是 7z 报错。
    result = engine._scan_archive(data, "renamed.7z", 10 * 1024 * 1024, 2, True)
    assert result["archive_errors"] == []
    assert result["top_rank"] == 3


def test_aes_zip_with_standard_password_is_scanned(tmp_path) -> None:
    pyzipper = pytest.importorskip("pyzipper")
    engine = _make_engine()
    path = tmp_path / "aes.zip"
    with pyzipper.AESZipFile(path, "w", compression=pyzipper.ZIP_DEFLATED,
                             encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        zf.writestr("payload.dll", b"MALWARE_PAYLOAD")

    engine._scan_blob = lambda blob, label, **kw: (
        _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic")
        if blob == b"MALWARE_PAYLOAD" else _fake_blob_result(Verdict.CLEAN)
    )
    result = engine._scan_path(path, "aes.zip", None, 10 * 1024 * 1024, 2, True)
    assert result["archive_errors"] == []
    assert result["top_rank"] == 3


def test_ooxml_inside_zip_supplement_scripts_are_scanned() -> None:
    engine = _make_engine()
    docx = _zip_bytes({
        "[Content_Types].xml": b"<Types/>",
        "word/document.xml": b"<w:document/>",
        "scripts/run.ps1": b"EVIL_SCRIPT_MARKER",
    })
    outer = _zip_bytes({"inner/book.docx": docx, "readme.txt": b"hello"})

    def fake_scan(blob, label, **kwargs):
        if b"EVIL_SCRIPT_MARKER" in blob:
            return _fake_blob_result(Verdict.SUSPICIOUS, "Heur:Script.Downloader")
        return _fake_blob_result(Verdict.CLEAN, "", ["clean"])

    engine._scan_blob = fake_scan
    result = engine._scan_archive(outer, "with_docx.zip", 10 * 1024 * 1024, 2, True)
    assert result["top_rank"] == 2
    paths = [d["file_path"] for d in result["details"]]
    assert any(p.endswith("scripts/run.ps1") for p in paths)


def test_container_supplement_merges_instead_of_replacing_malware_verdict() -> None:
    engine = _make_engine()
    blob = _fake_blob_result(Verdict.MALICIOUS, "Neuron!Enzyme:Trojan.Generic")
    blob["kind"] = "file"
    supplement = {
        "details": [{"file_path": "a.docx/scripts/run.ps1",
                     "threat_name": "Heur:Script.Downloader", "verdict": "Suspicious"}],
        "top_rank": 2, "top_threat": "Heur:Script.Downloader", "limited": False,
    }
    merged = engine._merge_container_supplement(blob, supplement, "a.docx")
    assert merged["kind"] == "archive"
    assert merged["top_rank"] == 3
    assert merged["top_threat"] == "Neuron!Enzyme:Trojan.Generic"
    assert merged["details"][0]["verdict"] == "Malware"

    class _Path:
        name = "a.docx"

    payload, code, _msg = engine._build_response(
        "t3", "C:/x/a.docx", "a.docx", None, merged, _Path(),  # type: ignore[arg-type]
    )
    assert code == "SUCCESS"
    assert payload["scan_result"]["verdict"] == "Malware"
    assert payload["scan_result"]["threat_name"] == "Neuron!Enzyme:Trojan.Generic"


def test_archive_threat_name_matches_top_verdict() -> None:
    details = [
        {"file_path": "a.pdf.exe", "threat_name": "HEUR:Trojan.Dropper.DoubleExtension",
         "verdict": "Suspicious"},
        {"file_path": "b.dll", "threat_name": "Motif:Backdoor.Generic", "verdict": "Malware"},
    ]
    assert BrewTotalEngine._archive_threat_name(details, "Malware") == "Motif:Backdoor.Generic"


def test_gzip_over_cap_marks_truncated_and_keeps_name(monkeypatch) -> None:
    engine = _make_engine()
    monkeypatch.setattr(bt, "_ENTRY_SCAN_CAP", 1024)
    raw = b"A" * 5000
    data = gzip.compress(raw)
    captured: list[tuple[str, bytes, int]] = []
    errors: list[str] = []

    def handler(name, blob, size_hint=None):
        captured.append((name, blob, size_hint or 0))

    engine._read_gzip(data, handler, errors, 10 * 1024 * 1024,
                      name_hint="evil.ps1", cancel=None)
    assert errors == []
    assert len(captured) == 1
    name, blob, size_hint = captured[0]
    assert name == "evil.ps1"
    assert len(blob) == 1024
    assert size_hint > len(blob)  # 让 _scan_blob 判定 truncated=True


def test_cancel_after_timeout_releases_scan_lock() -> None:
    engine = _make_engine()

    def slow(cancel: threading.Event):
        cancel.wait(5)
        return "late"

    with pytest.raises(TimeoutError):
        engine._run_with_timeout(slow, 0.05)
    assert engine._scan_lock.acquire(timeout=1.0)
    engine._scan_lock.release()


def test_open_log_falls_back_when_log_path_blocked(tmp_path) -> None:
    blocker = tmp_path / "logs"
    blocker.write_text("not a directory", encoding="utf-8")
    log = bt._ProtocolIO._open_log(blocker / "brewtotal-engine.log")
    assert log is not None
    try:
        log.write("fallback ok\n")
        log.flush()
    finally:
        log.close()


def test_malformed_frame_after_archive_error_is_single_frame(tmp_path) -> None:
    sample = tmp_path / "broken.zip"
    sample.write_bytes(b"PK\x03\x04not-a-real-zip")
    fake = _FakeIO()
    engine = BrewTotalEngine(deep=True, stdio=fake)
    engine._scan_path = lambda *_a, **_k: {
        "kind": "archive", "details": [], "archive_errors": ["zip open failed"],
        "top_rank": -1, "top_threat": None, "limit_notes": [], "elapsed_ms": 1.0,
    }
    engine._handle_request({
        "task_info": {"task_id": "t9"},
        "target": {"type": "LOCAL_PATH", "file_path": str(sample), "file_name": sample.name},
        "scan_options": {"max_archive_depth": 2},
    })
    assert len(fake.sent) == 1
    assert fake.sent[0]["engine_status"]["code"] == "ERR_EXTRACTION"
    json.dumps(fake.sent[0])


def test_msix_container_embedded_exe_member_is_scanned(tmp_path) -> None:
    engine = _make_engine()
    sample = tmp_path / "app.msix"
    sample.write_bytes(_zip_bytes({
        "AppxManifest.xml": b"<Package/>",
        "bin/payload.exe": b"MALWARE_PAYLOAD",
    }))

    def fake_scan(blob, label, **kwargs):
        if b"MALWARE_PAYLOAD" in blob:
            return _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic")
        return _fake_blob_result(Verdict.CLEAN, "", ["clean"])

    engine._scan_blob = fake_scan
    result = engine._scan_path(sample, "app.msix", None, 10 * 1024 * 1024, 2, True)
    assert result["kind"] == "archive"
    assert result["top_rank"] == 3
    assert result["details"][0]["file_path"] == "app.msix/bin/payload.exe"


def test_known_container_with_7z_magic_is_unpacked(tmp_path) -> None:
    engine = _make_engine()
    sample = tmp_path / "renamed.msix"
    sample.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64)
    seen: list[str] = []

    def fake_archive(data, label, *args, **kwargs):
        seen.append(label)
        return {"result": None, "details": [], "archive_errors": [],
                "kind": "archive", "top_rank": -1, "top_threat": None, "limit_notes": []}

    engine._scan_archive = fake_archive
    engine._scan_path(sample, "renamed.msix", None, 1024 * 1024, 2, True)
    assert seen == ["renamed.msix"]


def test_encrypted_7z_with_standard_password_is_scanned(tmp_path) -> None:
    py7zr = pytest.importorskip("py7zr")
    engine = _make_engine()
    path = tmp_path / "enc.7z"
    with py7zr.SevenZipFile(path, "w", password="infected", header_encryption=True) as zf:
        zf.writestr(b"MALWARE_PAYLOAD", "payload.dll")
    engine._scan_blob = lambda blob, label, **kw: (
        _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic")
        if b"MALWARE_PAYLOAD" in blob else _fake_blob_result(Verdict.CLEAN)
    )
    result = engine._scan_path(path, "enc.7z", None, 10 * 1024 * 1024, 2, True)
    assert result["archive_errors"] == []
    assert result["top_rank"] == 3


def test_archive_truncated_member_reports_limit_note(monkeypatch) -> None:
    engine = _make_engine()
    monkeypatch.setattr(bt, "_ENTRY_SCAN_CAP", 16)
    engine._scan_blob = lambda blob, label, **kw: _fake_blob_result(Verdict.CLEAN, "", ["clean"])
    result = engine._scan_archive(
        _zip_bytes({"big.bin": b"A" * 200}), "big.zip", 10 * 1024 * 1024, 2, True,
    )
    assert any("truncated" in n for n in result["limit_notes"])


def test_rar_extract_uses_password_and_closed_stdin(tmp_path, monkeypatch) -> None:
    import subprocess

    engine = _make_engine()
    fake_root = tmp_path / "root"
    fake_seven = fake_root / "tools" / "unpack_tools" / "7z" / "7z.exe"
    fake_seven.parent.mkdir(parents=True)
    fake_seven.write_bytes(b"stub")
    monkeypatch.setattr(bt, "PROJECT_ROOT", fake_root)
    calls: list[dict] = []

    def fake_run(args, **kwargs):
        calls.append({"args": list(args), **kwargs})
        if "l" in args:
            return subprocess.CompletedProcess(args, 0, stdout="Size = 10\n", stderr="")
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    errors: list[str] = []
    engine._read_rar(b"Rar!\x1a\x07\x00" + b"\x00" * 32, lambda *a: None, errors,
                     10 * 1024 * 1024, cancel=None)
    assert errors == []
    assert len(calls) == 2
    for call in calls:
        assert call["stdin"] is subprocess.DEVNULL
        assert "-pinfected" in call["args"]


def test_file_io_error_maps_to_err_file_access(tmp_path) -> None:
    sample = tmp_path / "locked.bin"
    sample.write_bytes(b"data")
    fake = _FakeIO()
    engine = BrewTotalEngine(deep=True, stdio=fake)

    def locked(*_a, **_k):
        raise PermissionError("file is locked")

    engine._scan_path = locked
    engine._handle_request({
        "task_info": {"task_id": "t10"},
        "target": {"type": "LOCAL_PATH", "file_path": str(sample), "file_name": sample.name},
        "scan_options": {"max_archive_depth": 2},
    })
    assert len(fake.sent) == 1
    assert fake.sent[0]["engine_status"]["code"] == "ERR_FILE_ACCESS"
def test_nested_known_container_with_nonzip_magic_is_unpacked() -> None:
    py7zr = pytest.importorskip("py7zr")
    engine = _make_engine()
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, "w", password="infected", header_encryption=True) as zf:
        zf.writestr(b"MALWARE_PAYLOAD", "payload.dll")
    inner_sevenz = buf.getvalue()
    outer = _zip_bytes({"inner.msix": inner_sevenz})

    def fake_scan(blob, label, **kwargs):
        if b"MALWARE_PAYLOAD" in blob:
            return _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic")
        return _fake_blob_result(Verdict.CLEAN, "", ["clean"])

    engine._scan_blob = fake_scan
    result = engine._scan_archive(outer, "outer.zip", 10 * 1024 * 1024, 2, True)
    assert result["top_rank"] == 3
    assert any(d["file_path"].endswith("inner.msix/payload.dll") for d in result["details"])


def test_7z_entry_cap_prioritizes_executables(monkeypatch) -> None:
    py7zr = pytest.importorskip("py7zr")
    engine = _make_engine()
    monkeypatch.setattr(bt, "MAX_ENTRIES", 4)
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, "w") as zf:
        for i in range(12):
            zf.writestr(f"benign text {i}".encode(), f"doc{i:02d}.txt")
        zf.writestr(b"MALWARE_PAYLOAD", "payload.dll")

    def fake_scan(blob, label, **kwargs):
        if b"MALWARE_PAYLOAD" in blob:
            return _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic")
        return _fake_blob_result(Verdict.CLEAN, "", ["clean"])

    engine._scan_blob = fake_scan
    result = engine._scan_archive(buf.getvalue(), "many.7z", 10 * 1024 * 1024, 2, True)
    assert result["top_rank"] == 3
    assert any("entry cap" in n for n in result["limit_notes"])


def test_container_supplement_oversized_member_scanned_by_prefix(monkeypatch) -> None:
    engine = _make_engine()
    monkeypatch.setattr(bt, "_ENTRY_SCAN_CAP", 32)
    sample_data = _zip_bytes({
        "AppxManifest.xml": b"<Package/>",
        "bin/payload.exe": b"MALWARE_PAYLOAD" + b"A" * 100,
    })
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        sample = Path(td) / "app.msix"
        sample.write_bytes(sample_data)

        def fake_scan(blob, label, **kwargs):
            if label.endswith("bin/payload.exe") and b"MALWARE" in blob:
                return _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic")
            return _fake_blob_result(Verdict.CLEAN, "", ["clean"])

        engine._scan_blob = fake_scan
        result = engine._scan_path(sample, "app.msix", None, 10 * 1024 * 1024, 2, True)
    assert result["top_rank"] == 3
    assert any(d["file_path"].endswith("bin/payload.exe") for d in result["details"])
    assert any("size cap" in n for n in result["limit_notes"])


def test_corrupted_archive_falls_back_to_blob_scan() -> None:
    engine = _make_engine()
    broken = b"PK\x03\x04" + b"not-a-real-zip" + b"MALWARE_PAYLOAD"

    def fake_scan(blob, label, **kwargs):
        if b"MALWARE_PAYLOAD" in blob:
            return _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic")
        return _fake_blob_result(Verdict.CLEAN, "", ["clean"])

    engine._scan_blob = fake_scan
    result = engine._scan_archive(broken, "broken.zip", 10 * 1024 * 1024, 2, True)
    assert result["archive_errors"]
    assert result["top_rank"] == 3

    class _Path:
        name = "broken.zip"

    payload, code, _msg = engine._build_response(
        "t11", "C:/x/broken.zip", "broken.zip", None, result, _Path(),  # type: ignore[arg-type]
    )
    assert code == "ERR_PARTIAL"
    assert payload["scan_result"]["verdict"] == "Malware"


def test_archive_depth_exhausted_reports_limit_note() -> None:
    engine = _make_engine()
    inner = _zip_bytes({"payload.dll": b"MALWARE_PAYLOAD"})
    outer = _zip_bytes({"nested.zip": inner})
    engine._scan_blob = lambda blob, label, **kw: _fake_blob_result(Verdict.CLEAN, "", ["clean"])
    result = engine._scan_archive(outer, "outer.zip", 10 * 1024 * 1024, 0, True)
    assert any("max archive depth reached" in n for n in result["limit_notes"])


def test_double_extension_ignores_trailing_windows_whitespace() -> None:
    assert BrewTotalEngine._double_extension("invoice.xlsm.exe ")
    assert BrewTotalEngine._double_extension("ORDER.pdf.vbs.")
    assert bt._name_suffix("payload.exe ") == ".exe"
    assert not BrewTotalEngine._double_extension("normal.pdf")


def test_scan_cancel_callback_interrupts_engine_and_releases_lock(tmp_path) -> None:
    from dreamav.scan.engine import ScanCancelled

    engine = _make_engine()
    sample = tmp_path / "big.bin"
    sample.write_bytes(b"data")
    cancelled = threading.Event()

    class _SlowEngine:
        def scan_bytes(self, data, *, label, size_hint=None, sha256=None,
                       truncated=False, cancel_check=None):
            for _ in range(500):
                if cancel_check is not None and cancel_check():
                    cancelled.set()
                    raise ScanCancelled()
                time.sleep(0.01)
            return _fake_blob_result(Verdict.CLEAN)["result"]

    engine.engine = _SlowEngine()  # type: ignore[assignment]
    with pytest.raises(TimeoutError):
        engine._run_with_timeout(
            lambda cancel: engine._scan_path(
                sample, "big.bin", None, 1024 * 1024, 2, True, cancel=cancel,
            ),
            0.05,
        )
    deadline = time.time() + 2.0
    while time.time() < deadline and not cancelled.is_set():
        time.sleep(0.01)
    assert cancelled.is_set()
    assert engine._scan_lock.acquire(timeout=1.0)
    engine._scan_lock.release()


def test_run_process_cancel_kills_child_promptly() -> None:
    import subprocess
    import sys

    engine = _make_engine()
    cancel = threading.Event()
    timer = threading.Timer(0.2, cancel.set)
    timer.start()
    started = time.perf_counter()
    try:
        with pytest.raises(bt._ScanCancelled):
            engine._run_process(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                10, cancel=cancel,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    finally:
        timer.cancel()
    assert time.perf_counter() - started < 4.0


def test_top_level_double_extension_is_promoted_to_suspicious(tmp_path) -> None:
    engine = _make_engine()
    sample = tmp_path / "invoice.pdf.exe"
    sample.write_bytes(b"harmless-looking payload")
    engine._scan_blob = lambda blob, label, **kw: _fake_blob_result(Verdict.CLEAN, "", ["clean"])
    result = engine._scan_path(sample, "invoice.pdf.exe", None, 1024 * 1024, 2, True)
    assert result["kind"] == "archive"
    assert result["top_rank"] == 2
    assert result["top_threat"] == "HEUR:Trojan.Dropper.DoubleExtension"

    class _Path:
        name = "invoice.pdf.exe"

    payload, code, _msg = engine._build_response(
        "t12", "C:/x/invoice.pdf.exe", "invoice.pdf.exe", None, result, _Path(),  # type: ignore[arg-type]
    )
    assert code == "SUCCESS"
    assert payload["scan_result"]["verdict"] == "Suspicious"
    assert payload["scan_result"]["threat_name"] == "HEUR:Trojan.Dropper.DoubleExtension"


def test_truncated_gzip_keeps_partial_output_and_reports_error() -> None:
    engine = _make_engine()
    raw = b"MALWARE_PAYLOAD" * 200
    data = gzip.compress(raw)[:-20]
    captured: list[tuple[str, bytes, int]] = []
    errors: list[str] = []
    engine._read_gzip(
        data, lambda name, blob, size_hint=None: captured.append((name, blob, size_hint or 0)),
        errors, 10 * 1024 * 1024, name_hint="payload.bin", cancel=None,
    )
    assert errors and "gzip decompress failed" in errors[0]
    assert captured and b"MALWARE_PAYLOAD" in captured[0][1]
    assert captured[0][2] > len(captured[0][1])


def test_plain_zip_renamed_to_docx_is_scanned_as_archive(tmp_path) -> None:
    engine = _make_engine()
    inner = _zip_bytes({"payload.dll": b"MALWARE_PAYLOAD"})
    renamed = _zip_bytes({"readme.txt": b"hello", "inner.zip": inner})
    sample = tmp_path / "renamed.docx"
    sample.write_bytes(renamed)

    engine._scan_blob = lambda blob, label, **kw: (
        _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic")
        if blob == b"MALWARE_PAYLOAD" else _fake_blob_result(Verdict.CLEAN, "", ["clean"])
    )
    result = engine._scan_path(sample, "renamed.docx", None, 10 * 1024 * 1024, 2, True)
    assert result["kind"] == "archive"
    assert result["top_rank"] == 3
    assert any(d["file_path"].endswith("inner.zip/payload.dll") for d in result["details"])


def test_real_ooxml_supplement_scans_nested_zip_and_magic_pe(tmp_path) -> None:
    engine = _make_engine()
    docx = _zip_bytes({
        "[Content_Types].xml": b"<Types/>",
        "word/document.xml": b"<w:document/>",
        "word/media/image1.png": b"MZ" + b"PE\x00\x00" + b"\x00" * 100,
        "word/embeddings/nested.zip": _zip_bytes({"payload.dll": b"MALWARE_PAYLOAD"}),
    })
    sample = tmp_path / "real.docx"
    sample.write_bytes(docx)

    def fake_scan(blob, label, **kwargs):
        if blob == b"MALWARE_PAYLOAD" or blob.startswith(b"MZ"):
            return _fake_blob_result(Verdict.MALICIOUS, "Neuron!Tree:Trojan.Generic")
        return _fake_blob_result(Verdict.CLEAN, "", ["clean"])

    engine._scan_blob = fake_scan
    result = engine._scan_path(sample, "real.docx", None, 10 * 1024 * 1024, 2, True)
    assert result["top_rank"] == 3
    paths = [d["file_path"] for d in result["details"]]
    assert any(p.endswith("word/media/image1.png") for p in paths)
    assert any(p.endswith("nested.zip/payload.dll") for p in paths)


def test_real_ooxml_corrupt_nested_archive_surfaces_extraction_error(tmp_path) -> None:
    engine = _make_engine()
    truncated_zip = _zip_bytes({"payload.dll": b"x" * 128})[:24]
    docx = _zip_bytes({
        "[Content_Types].xml": b"<Types/>",
        "word/embeddings/broken.zip": truncated_zip,
    })
    sample = tmp_path / "broken_member.docx"
    sample.write_bytes(docx)
    engine._scan_blob = lambda blob, label, **kw: _fake_blob_result(Verdict.CLEAN, "", ["clean"])
    result = engine._scan_path(sample, "broken_member.docx", None, 10 * 1024 * 1024, 2, True)
    assert result["kind"] == "archive"
    assert result["archive_errors"]
    class _Path:
        name = "broken_member.docx"
    payload, code, _msg = engine._build_response(
        "t_err", "C:/x/broken_member.docx", "broken_member.docx", None, result, _Path(),
    )
    assert code == "ERR_EXTRACTION"
    assert payload["engine_status"]["code"] == "ERR_EXTRACTION"


def test_whitelisted_benign_file_is_not_promoted_by_double_extension(tmp_path) -> None:
    engine = _make_engine()
    sample = tmp_path / "invoice.pdf.exe"
    sample.write_bytes(b"trusted content")
    engine._scan_blob = lambda blob, label, **kw: _fake_blob_result(
        Verdict.CLEAN, "", ["SHA256 命中本机白名单（受信任文件）"],
    )
    result = engine._scan_path(sample, "invoice.pdf.exe", None, 1024 * 1024, 2, True)
    assert result["kind"] == "file"
    assert engine._verdict_of(result["result"]) == "Benign"


def test_whitelisted_benign_container_not_raised_by_supplement() -> None:
    engine = _make_engine()
    blob = _fake_blob_result(Verdict.CLEAN, "", ["SHA256 命中本机白名单（受信任文件）"])
    blob["kind"] = "file"
    supplement = {
        "details": [{
            "file_path": "trusted.docx/scripts/run.ps1",
            "threat_name": "Heur:Script.Downloader", "verdict": "Suspicious",
        }],
        "top_rank": 2, "top_threat": "Heur:Script.Downloader",
        "limited": False, "size_limited": False, "errors": [], "notes": [],
    }
    merged = engine._merge_container_supplement(blob, supplement, "trusted.docx")
    assert merged is blob
    assert merged["kind"] == "file"
    assert engine._verdict_of(merged["result"]) == "Benign"


def test_undetected_file_confidence_is_zero() -> None:
    res = ScanResult(
        path="x.bin", sha256="", size=1, verdict=Verdict.CLEAN, score=0.0,
        detection="", reasons=["clean"],
    )
    assert BrewTotalEngine._confidence(res, "Undetected") == 0.0


def test_entry_cap_stops_reading_remaining_zip_members(monkeypatch) -> None:
    engine = _make_engine()
    monkeypatch.setattr(bt, "MAX_ENTRIES", 3)
    data = _zip_bytes({f"doc{i:02d}.txt": b"benign" for i in range(12)})
    engine._scan_blob = lambda blob, label, **kw: _fake_blob_result(Verdict.CLEAN, "", ["clean"])
    opened = 0
    original_open = zipfile.ZipFile.open

    def counting_open(self, *args, **kwargs):
        nonlocal opened
        opened += 1
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(zipfile.ZipFile, "open", counting_open)
    result = engine._scan_archive(data, "many.zip", 10 * 1024 * 1024, 2, True)
    assert opened <= 4  # MAX_ENTRIES + 1（发现超限后立即停止继续解压）
    assert any("entry cap" in n for n in result["limit_notes"])


def test_concatenated_gzip_members_are_both_decompressed() -> None:
    engine = _make_engine()
    data = gzip.compress(b"FIRST_PART_") + gzip.compress(b"SECOND_PART")
    captured: list[tuple[str, bytes, int]] = []
    errors: list[str] = []
    engine._read_gzip(
        data, lambda name, blob, size_hint=None: captured.append((name, blob, size_hint or 0)),
        errors, 10 * 1024 * 1024, name_hint="multi.bin", cancel=None,
    )
    assert errors == []
    assert captured and captured[0][1] == b"FIRST_PART_SECOND_PART"


def test_protocol_io_keeps_stdout_when_stderr_redirect_fails(tmp_path) -> None:
    import os
    import subprocess
    import sys

    log_path = tmp_path / "protocol.log"
    script = (
        "import os, sys\n"
        "from dreamav.protocol.brewtotal import _ProtocolIO\n"
        "os.close(2)\n"
        f"io = _ProtocolIO({str(log_path)!r})\n"
        "io.send({'engine_status': {'code': 'SUCCESS', 'message': 'ok'}})\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(bt.PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    assert lines and json.loads(lines[-1])["engine_status"]["code"] == "SUCCESS"


def test_double_extension_does_not_mask_engine_error(tmp_path) -> None:
    engine = _make_engine()
    sample = tmp_path / "invoice.pdf.exe"
    sample.write_bytes(b"payload")
    err = ScanResult(
        path="", sha256="", size=7, verdict=Verdict.ERROR, score=0.0,
        detection="", reasons=[], error="engine boom",
    )
    engine._scan_blob = lambda blob, label, **kw: {
        "result": err, "details": [], "archive_errors": [], "kind": "file",
    }
    result = engine._scan_path(sample, "invoice.pdf.exe", None, 1024 * 1024, 2, True)
    assert result["kind"] == "file"
    assert result["result"] is err

    class _Path:
        name = "invoice.pdf.exe"

    payload, code, _msg = engine._build_response(
        "t_engine_err", "C:/x/invoice.pdf.exe", "invoice.pdf.exe", None, result, _Path(),
    )
    assert code == "ERR_INTERNAL"
    assert payload["engine_status"]["code"] == "ERR_INTERNAL"


def test_container_engine_error_preserved_with_supplement_limit_note() -> None:
    engine = _make_engine()
    err = ScanResult(
        path="", sha256="", size=7, verdict=Verdict.ERROR, score=0.0,
        detection="", reasons=[], error="engine boom",
    )
    blob = {"result": err, "details": [], "archive_errors": [], "kind": "file"}
    supplement = {
        "details": [], "top_rank": -1, "top_threat": None,
        "limited": True, "size_limited": False, "errors": [], "notes": [],
    }
    merged = engine._merge_container_supplement(blob, supplement, "a.docx")
    assert merged is blob
    assert merged["kind"] == "file"


def test_aes_encrypted_docx_container_scans_payload_member(tmp_path) -> None:
    pyzipper = pytest.importorskip("pyzipper")
    engine = _make_engine()
    buf = io.BytesIO()
    with pyzipper.AESZipFile(
        buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES,
    ) as zf:
        zf.setpassword(b"infected")
        zf.writestr("[Content_Types].xml", b"<Types/>")
        zf.writestr("payload.exe", b"MALWARE_PAYLOAD")
    sample = tmp_path / "encrypted_app.docx"
    sample.write_bytes(buf.getvalue())
    engine._scan_blob = lambda blob, label, **kw: (
        _fake_blob_result(Verdict.MALICIOUS, "Motif:Backdoor.Generic")
        if blob == b"MALWARE_PAYLOAD" else _fake_blob_result(Verdict.CLEAN, "", ["clean"])
    )
    result = engine._scan_path(sample, "encrypted_app.docx", None, 10 * 1024 * 1024, 2, True)
    assert result["top_rank"] == 3
    assert any(d["file_path"].endswith("payload.exe") for d in result["details"])

