"""0.20.0 R0 安全删除（IOCTL 0x835）协议与 FileShredder 引擎回退测试。"""
from __future__ import annotations

import ctypes
from pathlib import Path

import pytest

from dreamav.guard.shredder import FileShredder
from dreamav.r0 import client as client_mod
from dreamav.r0.client import (
    IOCTL_SHRED_FILE,
    SHRED_FLAG_DELETE_PENDING,
    SHRED_FLAG_DELETED,
    SHRED_FLAG_OVERWRITTEN,
    SHRED_FLAG_TRUNCATED,
    R0Client,
    R0Error,
    _ctl_code,
    _ShredInput,
    _ShredOutput,
)


class FakeR0Shred:
    """最小 R0 客户端替身：删除真实文件并报告 R0 输出。"""

    def __init__(self, *, fail: Exception | None = None, result: dict | None = None,
                 delete: bool = True, version: dict | None = None) -> None:
        self.calls: list[tuple[str, int]] = []
        self.fail = fail
        self.result = result
        self.delete = delete
        self.version_info = version or {
            "driver_version_text": "0.20.0", "secure_delete": True,
        }

    def shred_file(self, path: str, *, passes: int = 3, max_bytes: int = 0) -> dict:
        self.calls.append((path, passes))
        if self.fail is not None:
            raise self.fail
        size = Path(path).stat().st_size
        if self.delete:
            Path(path).unlink()
        if self.result is not None:
            return dict(self.result)
        return {
            "ok": True, "deleted": True, "delete_pending": False, "ntstatus": 0,
            "flags": SHRED_FLAG_OVERWRITTEN | SHRED_FLAG_TRUNCATED | SHRED_FLAG_DELETED,
            "passes_completed": passes, "file_size": size,
            "bytes_written": size * passes, "overwritten": True, "truncated": True,
            "fallback_disposition": False, "error": "",
        }

    def version(self) -> dict:
        return dict(self.version_info)


def _output_bytes(**overrides) -> bytes:
    out = _ShredOutput()
    out.ntstatus = int(overrides.get("ntstatus", 0))
    out.passes_completed = int(overrides.get("passes_completed", 3))
    out.flags = int(overrides.get("flags", SHRED_FLAG_OVERWRITTEN | SHRED_FLAG_TRUNCATED | SHRED_FLAG_DELETED))
    out.file_size = int(overrides.get("file_size", 1000))
    out.bytes_written = int(overrides.get("bytes_written", 3000))
    return bytes(out)


def test_shred_struct_layout_and_ioctl_code() -> None:
    assert ctypes.sizeof(_ShredInput) == 2080
    assert ctypes.sizeof(_ShredOutput) == 32
    assert _ShredInput.path.offset == 32
    assert _ShredOutput.file_size.offset == 16
    assert _ShredOutput.bytes_written.offset == 24
    assert IOCTL_SHRED_FILE == _ctl_code(0x835, client_mod.FILE_WRITE_DATA)
    assert client_mod.SHRED_MAX_PASSES == 7
    assert client_mod.DRIVER_VERSION == 0x00001401  # ABI retained, the live operation is retired.


def test_client_shred_request_encoding_and_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "secret.bin"
    target.write_bytes(b"x" * 1234)
    client = R0Client()
    seen: list[tuple] = []

    def fake_ioctl(code, input_obj, output_size=0):
        seen.append((code, input_obj, output_size))
        target.unlink()
        return _output_bytes(file_size=1234, bytes_written=1234 * 3)

    monkeypatch.setattr(client, "_ioctl", fake_ioctl)
    result = client.shred_file(str(target), passes=3, max_bytes=4096)
    assert result["ok"] is True and result["deleted"] is True
    assert result["passes_completed"] == 3
    assert result["file_size"] == 1234 and result["bytes_written"] == 3702
    assert result["overwritten"] and result["truncated"] and not result["delete_pending"]
    assert result["error"] == ""
    code, request, out_size = seen[0]
    assert code == IOCTL_SHRED_FILE and out_size == ctypes.sizeof(_ShredOutput)
    assert request.size == ctypes.sizeof(_ShredInput)
    assert request.flags == 0 and request.reserved == 0 and request.reserved2 == 0
    assert request.passes == 3 and request.max_bytes == 4096
    assert request.path_chars == len(str(target))
    assert ctypes.wstring_at(ctypes.addressof(request) + _ShredInput.path.offset) == str(target)


def test_client_shred_requires_file_actually_gone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "still-there.bin"
    target.write_bytes(b"abc")
    client = R0Client()

    # 驱动声称已删除但目录项仍在：绝不能报成功
    monkeypatch.setattr(client, "_ioctl", lambda *a, **k: _output_bytes(file_size=3, bytes_written=9))
    res = client.shred_file(str(target), passes=3)
    assert res["ok"] is False and res["deleted"] is False
    assert "仍存在" in res["error"]

    # 经典删除挂起（旧系统回退）：文件仍存在时记录 delete_pending 且不报成功
    monkeypatch.setattr(client, "_ioctl", lambda *a, **k: _output_bytes(
        flags=SHRED_FLAG_OVERWRITTEN | SHRED_FLAG_TRUNCATED | SHRED_FLAG_DELETE_PENDING))
    res = client.shred_file(str(target), passes=2)
    assert res["ok"] is False and res["delete_pending"] is True

    # 目录项消失但只有 DELETE_PENDING 标记（旧系统实际已删）→ 成功
    def delete_then_pending(*a, **k):
        target.unlink()
        return _output_bytes(flags=SHRED_FLAG_OVERWRITTEN | SHRED_FLAG_TRUNCATED | SHRED_FLAG_DELETE_PENDING)
    monkeypatch.setattr(client, "_ioctl", delete_then_pending)
    res = client.shred_file(str(target), passes=2)
    assert res["ok"] is True and res["deleted"] is True
    assert res["flags"] & SHRED_FLAG_DELETE_PENDING


def test_client_shred_ntstatus_and_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = R0Client()
    target = tmp_path / "a.bin"
    target.write_bytes(b"1")
    monkeypatch.setattr(client, "_ioctl", lambda *a, **k: _output_bytes(
        ntstatus=0xC0000022, flags=0, passes_completed=0, bytes_written=0))
    res = client.shred_file(str(target), passes=1)
    assert res["ok"] is False and res["ntstatus"] == 0xC0000022
    assert "拒绝访问" in res["error"] and "0xC0000022" in res["error"]

    monkeypatch.setattr(client, "_ioctl", lambda *a, **k: _output_bytes(
        ntstatus=0xC0000904, flags=0, passes_completed=0, bytes_written=0))
    res = client.shred_file(str(target), passes=1)
    assert res["ok"] is False and "16 GiB" in res["error"]

    for bad_path in ("relative.txt", r"\\server\share\a.bin", r"\\.\PhysicalDrive0",
                     r"C:\dir\file.txt:ads", "C:\\", "x" * 1100):
        with pytest.raises(ValueError):
            client.shred_file(bad_path)
    for bad_passes in (0, 8, True, "3", None):
        with pytest.raises(ValueError):
            client.shred_file(str(target), passes=bad_passes)  # type: ignore[arg-type]
    for bad_max in (-1, True, "100"):
        with pytest.raises(ValueError):
            client.shred_file(str(target), max_bytes=bad_max)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        client.shred_file("")

    ro = R0Client(read_only=True)
    with pytest.raises(R0Error, match="只读"):
        ro.shred_file(str(target))

    # 旧驱动 / 未知 IOCTL：错误必须带 winerror，供上层判定可回退
    client2 = R0Client()
    def _reject(*a, **k):
        raise R0Error("DeviceIoControl 失败", 1)
    monkeypatch.setattr(client2, "_ioctl", _reject)
    with pytest.raises(R0Error) as ei:
        client2.shred_file(str(target))
    assert ei.value.winerror == 1


def test_shredder_prefers_r0_and_records_engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state"
    target = tmp_path / "r0file.bin"
    target.write_bytes(b"r0-secret-" * 100)
    fake = FakeR0Shred()
    shredder = FileShredder(state, r0_client=fake)

    def forbidden(*a, **k):
        raise AssertionError("R0 可用时不应调用 R3 覆写")

    monkeypatch.setattr(FileShredder, "_overwrite_file", staticmethod(forbidden))
    res = shredder.shred(str(target), confirm=True, passes=3)
    assert res["ok"] is True and res["executed"] is True
    assert res["engine"] == "r0" and res["r0_files"] == 1 and res["r3_files"] == 0
    assert res["r0_available"] is True and res["files_shredded"] == 1
    assert res["bytes_shredded"] == len(b"r0-secret-" * 100)
    assert res["file_results"][0]["engine"] == "r0"
    assert not target.exists()
    assert fake.calls == [(str(target), 3)]
    row = shredder.history()[0]
    assert row["engine"] == "r0" and row["r0_files"] == 1 and row["r3_files"] == 0
    assert "R0" in res["message"] and "内核" in res["message"]


def test_shredder_directory_via_r0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state"
    folder = tmp_path / "folder"
    (folder / "sub").mkdir(parents=True)
    (folder / "a.bin").write_bytes(b"a" * 10)
    (folder / "sub" / "b.bin").write_bytes(b"b" * 20)
    fake = FakeR0Shred()
    shredder = FileShredder(state, r0_client=fake)
    monkeypatch.setattr(FileShredder, "_overwrite_file",
                        staticmethod(lambda *a, **k: (_ for _ in ()).throw(AssertionError("不应回退 R3"))))
    res = shredder.shred(str(folder), confirm=True, recursive=True, passes=1)
    assert res["ok"] is True and res["engine"] == "r0"
    assert res["files_shredded"] == 2 and res["dirs_removed"] == 2
    assert len(fake.calls) == 2 and not folder.exists()


def test_shredder_r0_unavailable_falls_back_to_r3(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state"
    target = tmp_path / "fallback.bin"
    target.write_bytes(b"fallback" * 50)
    fake = FakeR0Shred(fail=R0Error("DeviceIoControl 0x... 失败", 1))
    shredder = FileShredder(state, r0_client=fake)
    r3_calls = []

    def fake_overwrite(path, passes, **kwargs):
        r3_calls.append((str(path), passes))
        Path(path).unlink()
        return {"ok": True, "size": 400, "passes": passes}

    monkeypatch.setattr(FileShredder, "_overwrite_file", staticmethod(fake_overwrite))
    res = shredder.shred(str(target), confirm=True, passes=2)
    assert res["ok"] is True and res["executed"] is True
    assert res["engine"] == "r3" and res["r0_files"] == 0 and res["r3_files"] == 1
    assert res["r0_available"] is True  # 调用前已连接，但 IOCTL 被旧驱动拒绝
    assert "winerror" not in res["r0_fallback_reason"] and "R0Error" in res["r0_fallback_reason"]
    assert len(r3_calls) == 1 and not target.exists()
    assert shredder.history()[0]["engine"] == "r3"


def test_shredder_r0_real_failure_does_not_double_shred(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state"
    target = tmp_path / "locked.bin"
    target.write_bytes(b"keep-me")
    fake = FakeR0Shred(delete=False, result={
        "ok": False, "deleted": False, "delete_pending": True, "ntstatus": 0xC0000043,
        "flags": SHRED_FLAG_OVERWRITTEN, "passes_completed": 1, "file_size": 7,
        "bytes_written": 7, "overwritten": True, "truncated": False,
        "fallback_disposition": False, "error": "内核已置删除标记，但文件仍存在（可能被其他句柄映射或占用）",
    })
    shredder = FileShredder(state, r0_client=fake)
    monkeypatch.setattr(FileShredder, "_overwrite_file",
                        staticmethod(lambda *a, **k: (_ for _ in ()).throw(AssertionError("R0 已失败不应再跑 R3"))))
    res = shredder.shred(str(target), confirm=True, passes=1)
    assert res["ok"] is False and res["executed"] is True and res["status"] == "failed"
    assert res["engine"] == "none" and res["r0_files"] == 0 and res["r3_files"] == 0
    assert res["failed"][0]["engine"] == "r0"
    assert res["file_results"][0]["delete_pending"] is True
    assert target.exists() and target.read_bytes() == b"keep-me"


def test_shredder_r0_status_reports_driver_and_injected(tmp_path: Path) -> None:
    fake = FakeR0Shred(version={"driver_version_text": "0.20.0", "secure_delete": True})
    st = FileShredder(tmp_path / "s", r0_client=fake).r0_status()
    assert st["available"] is True and st["connected"] is True
    assert st["driver_version"] == "0.20.0" and st["reason"] == ""

    old = FakeR0Shred(version={"driver_version_text": "0.19.1", "secure_delete": False})
    st = FileShredder(tmp_path / "s2", r0_client=old).r0_status()
    assert st["available"] is False and st["connected"] is True
    assert "已停用" in st["reason"]

    # 未注入 + 禁止 R0：明确说明不会尝试
    st = FileShredder(tmp_path / "s3", prefer_r0=False).r0_status()
    assert st["available"] is False and st["connected"] is False
    assert "R3" in st["reason"]
