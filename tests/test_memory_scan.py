from __future__ import annotations

from dreamav.scan.memory import analyze_region, scan


def test_region_heuristics() -> None:
    hit = analyze_region(b"MZ" + b"\x00" * 64, 1024 * 1024, 0x40, 0x20000)
    assert hit is not None and hit[1] == "high"
    assert analyze_region(b"hello", 1024 * 1024, 0x40, 0x20000) is None
    assert analyze_region(b"MZ", 1024 * 1024, 0x40, 0x1000000) is None  # image, not private
    assert analyze_region(b"MZ", 1024 * 1024, 0x04, 0x20000) is None  # not executable


def test_memory_scan_reports_limits() -> None:
    result = scan(max_processes=30)
    assert result["ok"] is True
    assert "findings" in result
    assert result["scanned_processes"] >= 0
    assert "不是完整内存扫描" in result["note"]
    assert "skipped_reserved" in result


def test_region_sled_and_markers_are_low_confidence() -> None:
    sled = b"\x90" * 1024 + b"\xc3"
    hit = analyze_region(sled, 1024 * 1024, 0x40, 0x20000)
    assert hit is not None and hit[1] == "low" and "sled" in hit[0]

    markers = b"\xfc\xe8\x00\x00" + b"VirtualAlloc\x00" + b"GetProcAddress\x00"
    hit = analyze_region(markers, 8192, 0x20, 0x20000)
    assert hit is not None and hit[1] == "low" and "marker" in hit[0]

    # 单个 API 字符串在正常程序里太常见，不能单独算线索
    assert analyze_region(b"VirtualAlloc\x00", 8192, 0x20, 0x20000) is None


def test_reserved_process_lists_match_audit() -> None:
    from dreamav.scan.memory import SKIP_CRITICAL_PROCESSES, SKIP_DYNAMIC_PROCESSES

    assert len(SKIP_CRITICAL_PROCESSES) == 20
    assert len(SKIP_DYNAMIC_PROCESSES) == 33
    assert "lsass.exe" in SKIP_CRITICAL_PROCESSES
    assert "chrome.exe" in SKIP_DYNAMIC_PROCESSES
    assert "python.exe" in SKIP_DYNAMIC_PROCESSES
