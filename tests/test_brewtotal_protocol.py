"""BrewTotal 协议回归测试（stdin/stdout NDJSON）。

用真实子进程跑 ``python -m dreamav brewtotal``，覆盖：
就绪握手、标准扫描、畸形输入恢复、缺文件错误、压缩包、EOF 退出、stderr 静默。
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="BrewTotal 引擎面向 Windows 平台")

ROOT = Path(__file__).resolve().parent.parent
TMP = ROOT / "data" / "cache" / "_brewtest"
PE = Path(r"C:\Windows\System32\notepad.exe")


class Engine:
    def __init__(self) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "dreamav", "brewtotal"],
            cwd=str(ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )

    def send(self, obj) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()

    def recv(self, timeout: float = 90.0) -> dict:
        assert self.proc.stdout is not None
        deadline = time.time() + timeout
        while time.time() < deadline:
            line = self.proc.stdout.readline()
            if line and line.strip():
                return json.loads(line)
        raise AssertionError(f"no response within {timeout}s")

    def request(self, task_id: str, file_path: str, file_name: str, timeout_ms: int = 60_000) -> dict:
        return {
            "task_info": {"task_id": task_id, "priority": "NORMAL", "timeout_ms": timeout_ms},
            "target": {
                "type": "LOCAL_PATH",
                "file_path": file_path.replace("\\", "/"),
                "file_name": file_name,
                "sha256": None,
            },
            "scan_options": {"enable_heuristics": True, "max_archive_depth": 3, "max_file_size_mb": 500},
        }

    def close(self) -> tuple[int, str]:
        if self.proc.poll() is None:
            try:
                self.send({"command": "EXIT"})
                self.recv()
            except Exception:  # noqa: BLE001
                pass
        try:
            code = self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = -1
        assert self.proc.stderr is not None
        err = self.proc.stderr.read()
        return code, err


@pytest.fixture()
def engine():
    eng = Engine()
    try:
        ready = eng.recv(60)
        assert ready["engine_status"]["code"] == "SUCCESS"
        assert ready["engine_status"]["message"]
        yield eng
    finally:
        code, err = eng.close()
        assert code == 0
        assert err.strip() == "", f"engine wrote to stderr: {err[:300]}"


def test_ready_scan_and_metadata(engine: Engine) -> None:
    if not PE.exists():
        pytest.skip("notepad.exe not available")
    engine.send(engine.request("t-scan", str(PE), "notepad.exe"))
    resp = engine.recv()
    assert resp["target_info"]["task_id"] == "t-scan"
    assert len(resp["target_info"]["sha256"]) == 64
    assert resp["engine_status"]["code"] == "SUCCESS"
    assert resp["scan_result"]["verdict"] in {"Malware", "Suspicious", "Benign", "Undetected"}
    assert 0 <= resp["scan_result"]["confidence"] <= 100
    assert resp["engine_metadata"]["engine_name"] == "DreamAV"
    assert resp["engine_metadata"]["scan_time_ms"] >= 0


def test_malformed_input_then_recover(engine: Engine) -> None:
    engine.proc.stdin.write("NOT_JSON{{{\n")
    engine.proc.stdin.flush()
    err = engine.recv()
    assert "target_info" in err
    assert err["engine_status"]["code"] != "SUCCESS"
    if PE.exists():
        engine.send(engine.request("t-recover", str(PE), "notepad.exe"))
        assert engine.recv()["engine_status"]["code"] == "SUCCESS"


def test_missing_file(engine: Engine) -> None:
    engine.send(engine.request("t-miss", r"C:\definitely\not\here.exe", "nope.exe"))
    resp = engine.recv()
    assert resp["engine_status"]["code"] == "ERR_FILE_ACCESS"
    assert resp["target_info"]["task_id"] == "t-miss"


def test_archive_scan(engine: Engine) -> None:
    TMP.mkdir(parents=True, exist_ok=True)
    zp = TMP / "unit_container.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("readme.txt", "hello world")
        if PE.exists():
            zf.write(PE, "bin/notepad.exe")
    engine.send(engine.request("t-zip", str(zp), "unit_container.zip"))
    resp = engine.recv()
    assert resp["engine_status"]["code"] in {"SUCCESS", "ERR_PARTIAL"}
    assert resp["scan_result"]["verdict"] in {"Malware", "Suspicious", "Benign", "Undetected"}
    # 规范：confidence 必须是 Float 0.0–100.0，压缩包也不能给 null。
    assert isinstance(resp["scan_result"]["confidence"], float)
    assert 0.0 <= resp["scan_result"]["confidence"] <= 100.0


def test_eof_exits_zero() -> None:
    eng = Engine()
    ready = eng.recv(60)
    assert ready["engine_status"]["code"] == "SUCCESS"
    assert eng.proc.stdin is not None
    eng.proc.stdin.close()
    code = eng.proc.wait(timeout=15)
    assert code == 0
    assert eng.proc.stderr is not None
    assert eng.proc.stderr.read().strip() == ""
