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
import stat as stat_mod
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


def scan_rule_tree(root: str | os.PathLike[str]) -> RuleTreeScan:
    """Walk ``root`` once and collect rule metadata, manifests and digest entries."""
    raw = os.fspath(root)
    files: dict[str, tuple[int, int]] = {}
    manifests: set[str] = set()
    yar: list[tuple[tuple[str, ...], str, str]] = []
    yara: list[tuple[tuple[str, ...], str, str]] = []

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

    stack = [raw]
    while stack:
        directory = stack.pop()
        try:
            iterator = os.scandir(directory)
        except OSError:
            continue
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
                    stack.append(entry.path)
                    continue
                if not stat_mod.S_ISREG(st.st_mode):
                    continue
                if name == PACK_MANIFEST_NAME:
                    manifests.add(directory)
                low = name.lower()
                is_yar = low.endswith(".yar")
                if not is_yar and not low.endswith(".yara"):
                    continue
                size = int(st.st_size)
                files[entry.path] = (size, int(st.st_mtime_ns))
                key = tuple(part.lower() for part in Path(entry.path).parts)
                if is_yar:
                    yar.append((key, name, str(size)))
                else:
                    yara.append((key, name, str(size)))

    yar.sort(key=lambda item: item[0])
    yara.sort(key=lambda item: item[0])
    digest_entries = [(name, size) for _, name, size in yar + yara]
    return RuleTreeScan(raw, files, manifests, digest_entries)


__all__ = ["PACK_MANIFEST_NAME", "RuleTreeScan", "scan_rule_tree"]
