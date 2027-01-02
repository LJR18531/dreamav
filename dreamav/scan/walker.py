"""Fast directory enumeration for scan targets.

``os.walk`` + per-entry ``Path.is_file()/stat()`` does multiple Python-level
syscalls and object allocations per file; on a full disk this alone dominates
the time before the first scan result appears.  On Windows ``os.scandir`` gets
size, timestamps and reparse-point attributes from the directory enumeration
itself, so one entry yields everything the incremental index and size filter
need without a second stat.

Keep this module lightweight (no model/engine imports) so both the WebUI scan
planner and worker-side callers can use it.
"""
from __future__ import annotations

import os
import stat as stat_mod
from typing import Iterator, NamedTuple

# FILE_ATTRIBUTE_REPARSE_POINT; stat_result exposes st_file_attributes on Windows.
_REPARSE_POINT = getattr(stat_mod, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class WalkEntry(NamedTuple):
    """One regular file discovered on disk (size/mtime from the same lookup)."""

    path: str
    size: int
    mtime_ns: int


def _stat_is_link(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & _REPARSE_POINT:
        return True
    return stat_mod.S_ISLNK(st.st_mode)


def iter_files(
    root: str | os.PathLike[str],
    *,
    recursive: bool = True,
    skip_over_bytes: int | None = None,
) -> Iterator[WalkEntry]:
    """Yield regular files below ``root`` without following links/reparse points.

    Semantics match ``ScanEngine.walk`` for compatibility: an explicit file
    target is always yielded regardless of ``skip_over_bytes``; directory
    permission errors are skipped; ``recursive=False`` visits only the first
    level.  Directory entries that are symlinks or NTFS junctions/reparse
    points are never descended into.
    """
    raw_root = os.fspath(root)
    try:
        root_stat = os.stat(raw_root)
    except OSError:
        return
    if stat_mod.S_ISREG(root_stat.st_mode):
        yield WalkEntry(raw_root, int(root_stat.st_size), int(root_stat.st_mtime_ns))
        return
    if not stat_mod.S_ISDIR(root_stat.st_mode):
        return
    limit = None if skip_over_bytes is None else int(skip_over_bytes)
    stack = [raw_root]
    while stack:
        directory = stack.pop()
        subdirs: list[str] = []
        try:
            iterator = os.scandir(directory)
        except OSError:
            continue
        with iterator:
            for entry in iterator:
                try:
                    # follow_symlinks=False uses metadata returned by FindFirstFile
                    # on Windows (no second CreateFile/GetFileAttributes call).
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if _stat_is_link(st):
                    continue
                if stat_mod.S_ISDIR(st.st_mode):
                    if recursive:
                        subdirs.append(entry.path)
                    continue
                if not stat_mod.S_ISREG(st.st_mode):
                    continue
                size = int(st.st_size)
                if limit is not None and size > limit:
                    continue
                yield WalkEntry(entry.path, size, int(st.st_mtime_ns))
        if subdirs:
            stack.extend(subdirs)


def iter_file_paths(
    root: str | os.PathLike[str],
    *,
    recursive: bool = True,
    skip_over_bytes: int | None = None,
) -> Iterator[str]:
    """Convenience wrapper yielding only paths (ordering matches :func:`iter_files`)."""
    for item in iter_files(root, recursive=recursive, skip_over_bytes=skip_over_bytes):
        yield item.path
