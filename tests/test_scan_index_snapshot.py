from __future__ import annotations

from pathlib import Path

from dreamav.scan.index import (
    _SNAPSHOT_HEADER_SIZE,
    _SNAPSHOT_RECORD,
    ScanIndex,
)


def _entry(tmp_path: Path, name: str, data: bytes = b"MZ") -> tuple[Path, int, int]:
    path = tmp_path / name
    path.write_bytes(data)
    st = path.stat()
    return path, st.st_size, st.st_mtime_ns


def test_snapshot_reuses_compact_index_without_sqlite_open(
    tmp_path: Path, monkeypatch,
) -> None:
    db = tmp_path / "scan_index.sqlite"
    first, size1, mtime1 = _entry(tmp_path, "one.bin")
    second, size2, mtime2 = _entry(tmp_path, "two.bin", b"MZ" + b"\x01" * 20)

    index = ScanIndex(db, "ns-snapshot").open()
    assert index.available and index.describe()["memory_index"] is True
    index.remember(first, size1, mtime1, "clean", 0.01, "a" * 64)
    index.remember(second, size2, mtime2, "clean", 0.02, "b" * 64)
    index.close()
    assert index.snapshot_path.is_file()
    assert index.snapshot_path.stat().st_size == (
        _SNAPSHOT_HEADER_SIZE + 2 * _SNAPSHOT_RECORD.size
    )

    # 热路径：快照有效时不应打开 SQLite，也不应重新枚举数据库。
    monkeypatch.setattr(
        "dreamav.scan.index.sqlite3.connect",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("不应打开 SQLite")),
    )
    warm = ScanIndex(db, "ns-snapshot").open()
    info = warm.describe()
    assert info["memory_index"] is True and info["snapshot_valid"] is True
    hits = warm.lookup_batch([(first, size1, mtime1), (second, size2, mtime2 + 1)])
    assert hits[0] and hits[0]["sha256"] == "a" * 64
    assert hits[1] is None
    assert warm.lookup(first, size1 + 1, mtime1) is None
    warm.close()


def test_snapshot_corruption_falls_back_to_sqlite_and_heals(tmp_path: Path) -> None:
    db = tmp_path / "scan_index.sqlite"
    path, size, mtime = _entry(tmp_path, "victim.bin")
    index = ScanIndex(db, "ns-heal").open()
    index.remember(path, size, mtime, "clean", 0.03, "c" * 64)
    index.close()

    snapshot = index.snapshot_path
    raw = bytearray(snapshot.read_bytes())
    raw[-1] ^= 0xFF  # 破坏 payload，CRC 校验必须失败
    snapshot.write_bytes(bytes(raw))

    fallback = ScanIndex(db, "ns-heal").open()
    info = fallback.describe()
    assert info["memory_index"] is True and info["snapshot_valid"] is False
    hit = fallback.lookup(path, size, mtime)
    assert hit and hit["sha256"] == "c" * 64
    fallback.close()
    # 关闭时应从 SQLite 重建出完好的快照，下一次可走热路径。
    healed = ScanIndex(db, "ns-heal").open()
    assert healed.describe()["snapshot_valid"] is True
    assert healed.lookup(path, size, mtime) is not None
    healed.close()

    # 截断/魔数错误同样只能触发回退，不能让扫描失败或错命中。
    snapshot.write_bytes(b"BROKEN")
    truncated = ScanIndex(db, "ns-heal").open()
    assert truncated.available and truncated.lookup(path, size, mtime) is not None
    assert truncated.describe()["snapshot_valid"] is False
    truncated.close()


def test_snapshot_lazy_sqlite_open_on_new_clean_result(tmp_path: Path) -> None:
    db = tmp_path / "scan_index.sqlite"
    one, size1, mtime1 = _entry(tmp_path, "one.bin")
    two, size2, mtime2 = _entry(tmp_path, "two.bin")
    index = ScanIndex(db, "ns-grow").open()
    index.remember(one, size1, mtime1, "clean", 0.01, "d" * 64)
    index.close()

    warm = ScanIndex(db, "ns-grow").open()
    assert warm.describe()["snapshot_valid"] is True
    # 首次 remember 才打开 SQLite；flush 后 generation 变化，关闭时重写快照。
    warm.remember(two, size2, mtime2, "clean", 0.04, "e" * 64)
    warm._flush()
    assert warm.lookup(one, size1, mtime1) is not None
    assert warm.lookup(two, size2, mtime2) is not None
    warm.close()

    reopened = ScanIndex(db, "ns-grow").open()
    assert reopened.describe()["snapshot_valid"] is True
    assert reopened.lookup(one, size1, mtime1) is not None
    assert reopened.lookup(two, size2, mtime2) is not None
    assert reopened.lookup(two, size2 + 1, mtime2) is None
    reopened.close()


def test_snapshot_invalidated_on_namespace_change(tmp_path: Path) -> None:
    db = tmp_path / "scan_index.sqlite"
    path, size, mtime = _entry(tmp_path, "old.bin")
    index = ScanIndex(db, "ns-old").open()
    index.remember(path, size, mtime, "clean", 0.01, "f" * 64)
    index.close()
    assert index.snapshot_path.is_file()

    changed = ScanIndex(db, "ns-new").open()
    assert changed.snapshot_path.is_file() is False
    assert changed.lookup(path, size, mtime) is None
    changed.close()


def test_memory_limit_falls_back_to_sqlite(tmp_path: Path) -> None:
    db = tmp_path / "scan_index.sqlite"
    path, size, mtime = _entry(tmp_path, "one.bin")
    seed = ScanIndex(db, "ns-limit").open()
    seed.remember(path, size, mtime, "clean", 0.01, "1" * 64)
    seed.close()

    limited = ScanIndex(db, "ns-limit", memory_limit=0).open()
    info = limited.describe()
    assert info["available"] is True and info["memory_index"] is False
    hit = limited.lookup(path, size, mtime)
    assert hit and hit["sha256"] == "1" * 64
    limited.close()
