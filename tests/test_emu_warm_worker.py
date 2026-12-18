from __future__ import annotations

from pathlib import Path

from dreamav.packers.emu_pool import WarmEmuWorker
from tests.test_pyinstaller_installer import build_archive, fake_pe


def test_warm_worker_reuses_one_process(tmp_path: Path) -> None:
    data = build_archive([
        ("a.exe", fake_pe(b"a"), True, b"b"),
        ("readme.txt", b"hello " * 300, False, b"b"),
    ])
    sample = tmp_path / "sample.exe"
    sample.write_bytes(data)
    worker = WarmEmuWorker()
    try:
        first = worker.request(str(sample), {
            "mode": "enzyme", "installer_inner_workers": 2,
            "installer_all_files_model": True,
        }, 120)
        assert first is not None and first.get("error") is None
        assert (first.get("report") or {}).get("installer_scan", {}).get("entry_total") == 2
        pid = worker.pid
        assert pid is not None and worker.starts == 1

        second = worker.request(str(sample), {
            "mode": "enzyme", "installer_inner_workers": 2,
            "installer_all_files_model": True,
        }, 120)
        assert second is not None and second.get("error") is None
        assert worker.pid == pid and worker.starts == 1
        assert worker.requests == 2
    finally:
        worker.close()
    assert worker.pid is None
