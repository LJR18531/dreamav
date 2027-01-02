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
from collections.abc import Iterator
from typing import NamedTuple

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
    stats: dict[str, int] | None = None,
    matcher: object | None = None,
) -> Iterator[WalkEntry]:
    """Yield regular files below ``root`` without following links/reparse points.

    Semantics match ``ScanEngine.walk`` for compatibility: an explicit file
    target is always yielded regardless of ``skip_over_bytes``; directory
    permission errors are skipped; ``recursive=False`` visits only the first
    level.  Directory entries that are symlinks or NTFS junctions/reparse
    points are never descended into.

    Security note: skipping reparse points prevents junction loops and keeps a
    directory scan inside its requested root.  Malware cannot hide a payload
    from a full-volume scan this way because the real target directory is still
    enumerated at its own path; skipped entries are counted in ``stats`` so a
    scan report can surface them instead of silently ignoring them.  An
    explicitly targeted root (including an explicit junction/symlink path) is
    still followed via ``os.stat(root)``.

    ``matcher`` (optional compiled exclusion matcher) is applied during
    traversal so excluded directory subtrees are pruned before I/O.  ``stats``
    receives ``reparse_skipped`` / ``reparse_dirs`` / ``reparse_files``.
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
    if stats is not None:
        stats.setdefault("reparse_skipped", 0)
        stats.setdefault("reparse_dirs", 0)
        stats.setdefault("reparse_files", 0)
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
                if matcher is not None and matcher.matches(entry.path):
                    continue
                try:
                    # follow_symlinks=False uses metadata returned by FindFirstFile
                    # on Windows (no second CreateFile/GetFileAttributes call).
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if _stat_is_link(st):
                    if stats is not None:
                        attrs = getattr(st, "st_file_attributes", 0)
                        is_dir = bool(attrs & 0x10) or stat_mod.S_ISDIR(st.st_mode)
                        stats["reparse_skipped"] += 1
                        if is_dir:
                            stats["reparse_dirs"] += 1
                        else:
                            stats["reparse_files"] += 1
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
    stats: dict[str, int] | None = None,
    matcher: object | None = None,
) -> Iterator[str]:
    """Convenience wrapper yielding only paths (ordering matches :func:`iter_files`)."""
    for item in iter_files(
        root,
        recursive=recursive,
        skip_over_bytes=skip_over_bytes,
        stats=stats,
        matcher=matcher,
    ):
        yield item.path
