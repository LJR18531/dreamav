"""Single-pass YARA rule tree scan shared by rule discovery and cache namespace.

YARA loading used to walk the entire rule tree three separate times:
``discover()`` (os.walk), ``_refresh_pack_policies()`` (parent-path candidate
set + hundreds of is_file checks) and ``_cache_fingerprint()`` (one stat per
rule file).  On the full rule library that was ~0.9s of every engine
initialization, and multi-process scans paid it once per worker.

This module walks each rule directory exactly once with ``os.scandir`` and
returns everything callers need from the same directory entries: rule file
path/size/mtime, pack manifest directories and the legacy digest entries used
by ``namespace_for``.  Symlinks and reparse-point directories are skipped so
rule traversal cannot escape the configured rule roots or loop.
"""

from __future__ import annotations

import os
import queue
import stat as stat_mod
import threading
from pathlib import Path

PACK_MANIFEST_NAME = "dreamav_pack.json"
_REPARSE_POINT = getattr(stat_mod, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class RuleTreeScan:
    """Result of one rule-directory traversal."""

    __slots__ = ("root", "files", "manifests", "digest_entries")

    def __init__(
        self,
        root: str,
        files: dict[str, tuple[int, int]],
        manifests: set[str],
        digest_entries: list[tuple[str, str]],
    ) -> None:
        self.root = root
        self.files = files  # absolute path -> (size, mtime_ns)
        self.manifests = manifests  # directories containing dreamav_pack.json
        self.digest_entries = digest_entries  # legacy (name, str(size)) order


def _is_reparse(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _REPARSE_POINT) or stat_mod.S_ISLNK(st.st_mode)


def _collect_dir(directory: str) -> tuple[
    list[str],
    dict[str, tuple[int, int]],
    list[str],
    list[tuple[tuple[str, ...], str, str]],
    list[tuple[tuple[str, ...], str, str]],
]:
    """Collect one directory level; safe to call from multiple threads."""
    subdirs: list[str] = []
    local_files: dict[str, tuple[int, int]] = {}
    local_manifests: list[str] = []
    yar: list[tuple[tuple[str, ...], str, str]] = []
    yara: list[tuple[tuple[str, ...], str, str]] = []
    try:
        iterator = os.scandir(directory)
    except OSError:
        return subdirs, local_files, local_manifests, yar, yara
    with iterator:
        for entry in iterator:
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if _is_reparse(st):
                continue
            name = entry.name
            if stat_mod.S_ISDIR(st.st_mode):
                subdirs.append(entry.path)
                continue
            if not stat_mod.S_ISREG(st.st_mode):
                continue
            low = name.lower()
            is_yar = low.endswith(".yar")
            is_yara = not is_yar and low.endswith(".yara")
            if name == PACK_MANIFEST_NAME:
                local_manifests.append(directory)
            if not is_yar and not is_yara:
                continue
            size = int(st.st_size)
            local_files[entry.path] = (size, int(st.st_mtime_ns))
            key = tuple(part.lower() for part in Path(entry.path).parts)
            if is_yar:
                yar.append((key, name, str(size)))
            else:
                yara.append((key, name, str(size)))
    return subdirs, local_files, local_manifests, yar, yara


# Rule libraries are shallow but wide (200+ small pack directories).  A single
# scandir walk spends most of its time waiting on per-directory filesystem
# latency, so fan out across a bounded thread pool.  The queue.join() barrier
# also waits for subdirectories discovered by workers; results are sorted
# below exactly like the sequential implementation.
_MAX_SCAN_WORKERS = 16


def scan_rule_tree(root: str | os.PathLike[str]) -> RuleTreeScan:
    """Walk ``root`` once and collect rule metadata, manifests and digest entries."""
    raw = os.fspath(root)
    files: dict[str, tuple[int, int]] = {}
    manifests: set[str] = set()

    try:
        root_stat = os.stat(raw)
    except OSError:
        return RuleTreeScan(raw, files, manifests, [])
    if stat_mod.S_ISREG(root_stat.st_mode):
        low = os.path.basename(raw).lower()
        if low.endswith(".yar") or low.endswith(".yara"):
            files[raw] = (int(root_stat.st_size), int(root_stat.st_mtime_ns))
        # namespace_for's legacy directory-only digest is empty for a file root.
        return RuleTreeScan(raw, files, manifests, [])
    if not stat_mod.S_ISDIR(root_stat.st_mode):
        return RuleTreeScan(raw, files, manifests, [])

    yar: list[tuple[tuple[str, ...], str, str]] = []
    yara: list[tuple[tuple[str, ...], str, str]] = []
    root_dirs, local_files, local_manifests, local_yar, local_yara = _collect_dir(raw)
    files.update(local_files)
    manifests.update(local_manifests)
    yar.extend(local_yar)
    yara.extend(local_yara)

    if root_dirs:
        work: queue.Queue[str | None] = queue.Queue()
        for subdir in root_dirs:
            work.put(subdir)
        lock = threading.Lock()
        errors: list[BaseException] = []
        workers = min(
            _MAX_SCAN_WORKERS,
            max(4, os.cpu_count() or 4),
        )

        def worker() -> None:
            while True:
                directory = work.get()
                try:
                    if directory is None:
                        return
                    subs, found, found_manifests, rows_yar, rows_yara = _collect_dir(directory)
                    for sub in subs:
                        work.put(sub)
                    if found or found_manifests or rows_yar or rows_yara:
                        with lock:
                            files.update(found)
                            manifests.update(found_manifests)
                            yar.extend(rows_yar)
                            yara.extend(rows_yara)
                except BaseException as exc:  # noqa: BLE001 - re-raised on caller thread
                    errors.append(exc)
                finally:
                    work.task_done()

        threads = [
            threading.Thread(target=worker, name=f"rule-scan-{i}", daemon=True)
            for i in range(workers)
        ]
        for thread in threads:
            thread.start()
        work.join()
        for _ in threads:
            work.put(None)
        for thread in threads:
            thread.join()
        if errors:
            raise errors[0]

    yar.sort(key=lambda item: item[0])
    yara.sort(key=lambda item: item[0])
    digest_entries = [(name, size) for _, name, size in yar + yara]
    return RuleTreeScan(raw, dict(sorted(files.items())), manifests, digest_entries)


__all__ = ["PACK_MANIFEST_NAME", "RuleTreeScan", "scan_rule_tree"]
