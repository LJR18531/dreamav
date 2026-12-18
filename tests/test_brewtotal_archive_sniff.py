"""BrewTotal 压缩包按内容嗅探 / 错误响应单帧回归。"""

from __future__ import annotations

import io as _io
import json
import zipfile

from dreamav.protocol.brewtotal import BrewTotalEngine


class _FakeIO:
    def __init__(self) -> None:
        self.sent: list[dict] = []

    def note(self, *_a, **_k) -> None:
        pass

    def send(self, payload: dict) -> None:
        self.sent.append(payload)

    def close(self) -> None:
        pass


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = _io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_generic_zip_is_archive_but_ooxml_and_jar_are_not() -> None:
    assert BrewTotalEngine._content_is_archive(_zip_bytes({"a.exe": b"MZ"}))
    assert not BrewTotalEngine._content_is_archive(
        _zip_bytes({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<doc/>"})
    )
    assert not BrewTotalEngine._content_is_archive(
        _zip_bytes({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n"})
    )
    assert not BrewTotalEngine._content_is_archive(
        _zip_bytes({"AndroidManifest.xml": b"<manifest/>", "classes.dex": b"dex\n"})
    )


def test_double_extension_detection() -> None:
    assert BrewTotalEngine._double_extension("invoices/ORDER.pdf.exe")
    assert BrewTotalEngine._double_extension("ORDER00388737838.PDF.vbs")
    assert not BrewTotalEngine._double_extension("setup.exe")
    assert not BrewTotalEngine._double_extension("readme.pdf")


def test_archive_error_sends_exactly_one_frame(tmp_path) -> None:
    """ERR_EXTRACTION 不能在发送后再抛 KeyError（否则一请求两帧，协议串位）。"""
    sample = tmp_path / "broken.zip"
    sample.write_bytes(b"PK\x03\x04not-a-real-zip")
    fake = _FakeIO()
    engine = BrewTotalEngine(deep=False, stdio=fake)
    engine._scan_path = lambda *_a, **_k: {
        "kind": "archive", "details": [], "archive_errors": ["zip open failed"],
        "elapsed_ms": 1.0,
    }
    engine._handle_request({
        "task_info": {"task_id": "t1"},
        "target": {"type": "LOCAL_PATH", "file_path": str(sample), "file_name": sample.name},
        "scan_options": {"max_archive_depth": 2},
    })
    assert len(fake.sent) == 1
    frame = fake.sent[0]
    assert frame["engine_status"]["code"] == "ERR_EXTRACTION"
    json.dumps(frame)  # 必须是可序列化的错误帧
