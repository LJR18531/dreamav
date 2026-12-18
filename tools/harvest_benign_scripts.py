"""Collect a benign *script* corpus from the local Windows machine.

TheDreamAV corpus has almost no benign scripts (only a handful of .scr PE
screensavers), so the false-positive rate of any script detector cannot be
measured.  This tool walks standard Windows locations and records real,
locally installed .bat/.cmd/.ps1/.vbs/.vbe/.js/.jse/.wsf/.hta files as
``kind=script, label=0`` rows in a manifest with the same columns as
``data/corpus/manifest.csv``:

    sha256,label,size,family,kind,locator

Design constraints:
* read-only with respect to the source files (never modifies them);
* deterministic: sorted walk, sorted output, stable sampling;
* deduplicated by SHA256 (Windows ships many byte-identical copies);
* skips >2MiB files and obvious installer/component *logs* saved with a
  script extension;
* skips junctions/reparse points (C:\\Users\\...\\AppData\\Local junctions
  would otherwise make us walk the same tree several times);
* prints only ASCII so it can run under any Windows console code page.

Usage (from the project root):

    .venv\\Scripts\\python.exe tools\\harvest_benign_scripts.py --dry-run
    .venv\\Scripts\\python.exe tools\\harvest_benign_scripts.py

Output:
    data/corpus/manifest_benign_scripts.csv
    data/raw/benign_scripts/_harvest_report.json

The manifest locators are *absolute source paths* (the task allows that:
"locator 用真实绝对路径即可").  ``--copy`` additionally copies every
selected file into ``data/raw/benign_scripts/`` and rewrites the locator to
the copy, so the corpus survives vendor updates / uninstalls.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = PROJECT_ROOT / "data" / "corpus" / "manifest_benign_scripts.csv"
DEFAULT_COPY_DIR = PROJECT_ROOT / "data" / "raw" / "benign_scripts"

SCRIPT_EXTENSIONS = {
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
}
MAX_FILE_BYTES = 2 * 1024 * 1024
# A file is considered "text" when at least this share of decoded characters
# is printable / whitelisted whitespace.
MIN_PRINTABLE_RATIO = 0.90
# Skip a file when at least this share of its non-empty lines look like log
# records (timestamped installer/component logs occasionally use .bat or .js).
LOG_LINE_MIN_SHARE = 0.60
LOG_LINE_MIN_COUNT = 5

# Directory names that are never worth walking: system component stores,
# junctions, package caches.  Names are matched case-insensitively.
PRUNED_DIR_NAMES = {
    "winsxs", "installer", "$recycle.bin", "system volume information",
    "driverstore", "assembly", "microsoft.net", "servicing", "logs",
    "prefetch", "catroot", "catroot2", "spool", "config", "tasks", "wer",
    "temp", "tmp", ".git", ".hg", ".svn", ".venv", "venv", "node_modules",
    "__pycache__", "site-packages", "dist-info", ".cache", "pnpm-store",
    "npm-cache", "pip", "local settings",
    # AppData is walked explicitly via LOCALAPPDATA/APPDATA roots, so don't
    # walk it again underneath USERPROFILE (saves minutes and duplicate paths).
    "appdata",
}

# Line shapes that indicate a log rather than a runnable script.
_LOG_LINE_RE = re.compile(
    r"""^\s*[\[\(]?
        (?:\d{2,4}[-/.]\d{1,2}[-/.]\d{1,2}[ T]\d{1,2}:\d{2}:\d{2}
          |\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}
          |\d{2}:\d{2}:\d{2}[.,]\d+
          |(?:INFO|WARN|WARNING|ERROR|DEBUG|TRACE|VERBOSE|FATAL)\b)
    """,
    re.IGNORECASE | re.VERBOSE,
)

_REPARSE_POINT = 0x0400


def _log(message: str) -> None:
    print(f"[harvest] {message}", flush=True)


def _env_paths() -> list[tuple[str, Path]]:
    """Return (label, path) roots in priority order."""
    roots: list[tuple[str, Path]] = []
    for env, label in (
        ("ProgramFiles", "ProgramFiles"),
        ("ProgramFiles(x86)", "ProgramFilesX86"),
        ("ProgramData", "ProgramData"),
        ("SystemRoot", "Windows"),
        ("LOCALAPPDATA", "LocalAppData"),
        ("APPDATA", "RoamingAppData"),
        ("USERPROFILE", "UserProfile"),
    ):
        value = os.environ.get(env)
        if not value:
            continue
        path = Path(value)
        if path.is_dir():
            roots.append((label, path))
    seen: set[str] = set()
    unique: list[tuple[str, Path]] = []
    for label, path in roots:
        key = str(path).lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append((label, path))
    return unique


def _decode_for_check(data: bytes) -> str | None:
    """Decode script bytes enough to decide text/binary; None means binary.

    Mirrors the production decoder in ``dreamav/scan/scripts.py``: BOM first,
    then NUL-pattern UTF-16 detection, then UTF-8, then CP936 (GBK), then
    latin-1 as a last resort.  A candidate that still looks binary is skipped.
    """
    if not data:
        return None
    if data.startswith(b"\xef\xbb\xbf"):
        text = data[3:].decode("utf-8", errors="replace")
    elif data.startswith(b"\xff\xfe"):
        text = data[2:].decode("utf-16-le", errors="replace")
    elif data.startswith(b"\xfe\xff"):
        text = data[2:].decode("utf-16-be", errors="replace")
    else:
        head = data[:8192]
        nul = head.count(0)
        if nul >= max(4, len(head) // 8):
            even_nul = head[0::2].count(0)
            odd_nul = head[1::2].count(0)
            enc = "utf-16-be" if even_nul > odd_nul else "utf-16-le"
            try:
                text = data.decode(enc, errors="replace")
            except Exception:
                return None
        else:
            text = None
            for enc in ("utf-8", "cp936", "latin-1"):
                try:
                    text = data.decode(enc)
                    break
                except UnicodeDecodeError:
                    continue
            if text is None:
                return None
    sample = text[:65536]
    if not sample.strip():
        return None
    good = 0
    for ch in sample:
        code = ord(ch)
        if code in (0x0A, 0x0D, 0x09) or 0x20 <= code <= 0x7E or code >= 0xA0:
            good += 1
    if good / len(sample) < MIN_PRINTABLE_RATIO:
        return None
    return text


def _looks_like_log(text: str) -> bool:
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < LOG_LINE_MIN_COUNT:
        return False
    hits = sum(1 for line in lines[:400] if _LOG_LINE_RE.match(line))
    return hits / min(len(lines), 400) >= LOG_LINE_MIN_SHARE


def _iter_candidates(root: Path, max_candidates: int = 0) -> list[Path]:
    """Sorted list of candidate script files under *root* (no follow links).

    ``max_candidates`` stops the walk once enough candidates are found.  It
    keeps the harvest bounded on machines where one root (AppData/Program
    Files) contains tens of thousands of files and the box is under load;
    roots are walked round-robin afterwards anyway, so root diversity is
    preserved.
    """
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # prune in place, deterministic order
        kept: list[str] = []
        for name in sorted(dirnames):
            if name.lower() in PRUNED_DIR_NAMES:
                continue
            full = os.path.join(dirpath, name)
            try:
                st = os.stat(full, follow_symlinks=False)
            except OSError:
                continue
            if st.st_file_attributes & _REPARSE_POINT:
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            if os.path.splitext(name)[1].lower() not in SCRIPT_EXTENSIONS:
                continue
            full = Path(dirpath) / name
            try:
                st = os.stat(full, follow_symlinks=False)
            except OSError:
                continue
            if st.st_file_attributes & _REPARSE_POINT:
                continue
            if not (0 < st.st_size <= MAX_FILE_BYTES):
                continue
            found.append(full)
            if max_candidates and len(found) >= max_candidates:
                return found
    return found


def _sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _safe_name(path: Path) -> str:
    base = re.sub(r"[^0-9A-Za-z._-]+", "_", path.name)[-80:]
    return base or "script.txt"


def harvest(
    *,
    roots: list[tuple[str, Path]],
    target: int,
    per_dir_cap: int,
    per_root_cap: int,
    max_per_root_scan: int,
    copy: bool,
    copy_dir: Path,
    dry_run: bool,
    out: Path,
) -> dict:
    started = time.time()
    stats: dict = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "hostname": os.environ.get("COMPUTERNAME", ""),
        "roots": [{"label": label, "path": str(path)} for label, path in roots],
        "target": target,
        "max_file_bytes": MAX_FILE_BYTES,
        "candidates": 0,
        "rejected_size": 0,
        "rejected_non_text": 0,
        "rejected_log": 0,
        "unique_by_sha256": 0,
        "selected": 0,
        "per_root_candidates": Counter(),
        "per_extension": Counter(),
        "per_root_selected": Counter(),
        "selected_extensions": Counter(),
        "directory_cap_applied": 0,
        "root_cap_applied": 0,
        "duplicate_files": 0,
        "copy_enabled": bool(copy),
        "notes": [
            "Source files are never modified.",
            "Only .bat/.cmd/.ps1/.vbs/.vbe/.js/.jse/.wsf/.hta are collected.",
            "Files >2MiB and script-extension files whose content is an installer/component log are skipped.",
            "Junctions, WinSxS/Installer/DriverStore/Tasks and package caches (node_modules, site-packages, .venv) are not walked.",
            "Selection is deterministic: roots in priority order, sorted paths, SHA256 dedupe, per-directory/per-root caps.",
        ],
    }
    # 先只列路径、不读内容：31k 个候选全量哈希在共享机器上要跑十几分钟。
    # 选择阶段 round-robin 惰性读取，读满 target 就停；SHA256 去重只作用于
    # 已选中的文件（输出内 sha 唯一，碰撞概率可忽略），速度提升一个量级。
    by_root: dict[str, list[Path]] = defaultdict(list)
    seen_paths: set[str] = set()
    for label, root in roots:
        try:
            files = _iter_candidates(root, max_candidates=max_per_root_scan)
        except Exception as exc:  # pragma: no cover - filesystem races
            stats.setdefault("errors", []).append(f"{label}: {type(exc).__name__}: {exc}")
            continue
        stats["per_root_candidates"][label] = len(files)
        _log(f"{label}: {len(files)} candidate files")
        for path in files:
            key = str(path).lower()
            if key in seen_paths:
                continue
            seen_paths.add(key)
            by_root[label].append(path)
        by_root[label].sort(key=lambda p: str(p).lower())
    stats["candidates"] = sum(len(bucket) for bucket in by_root.values())
    stats["files_read"] = 0

    available_ext: Counter = Counter(
        path.suffix.lower() for bucket in by_root.values() for path in bucket
    )
    ext_share = {
        ".js": 0.42, ".ps1": 0.25, ".bat": 0.12, ".cmd": 0.10,
        ".vbs": 0.08, ".hta": 0.03, ".vbe": 0.0, ".jse": 0.0, ".wsf": 0.0,
    }
    quotas: dict[str, int] = {}
    for ext, share in ext_share.items():
        quotas[ext] = min(available_ext.get(ext, 0), int(round(target * share)))
    # Redistribute unfilled quota to the remaining extensions, js first.
    remaining = target - sum(quotas.values())
    if remaining > 0:
        for ext in (".js", ".ps1", ".cmd", ".bat", ".vbs", ".hta"):
            room = available_ext.get(ext, 0) - quotas.get(ext, 0)
            if room > 0:
                take = min(room, remaining)
                quotas[ext] = quotas.get(ext, 0) + take
                remaining -= take
            if remaining <= 0:
                break
    stats["extension_quotas"] = dict(sorted(quotas.items()))
    stats["available_extensions"] = dict(sorted(available_ext.items()))
    rows: list[dict] = []
    per_dir: Counter = Counter()
    per_root: Counter = Counter()
    ext_selected: Counter = Counter()
    selected_digests: set[str] = set()
    attempted_paths: set[str] = set()

    def _accept(label: str, path: Path) -> dict | None:
        """读取并校验一个候选；通过则返回 row（不检查扩展名配额）。"""
        attempted_paths.add(str(path))
        directory = str(path.parent).lower()
        if per_dir[directory] >= per_dir_cap:
            stats["directory_cap_applied"] += 1
            return None
        try:
            size = path.stat().st_size
        except OSError:
            return None
        if not (0 < size <= MAX_FILE_BYTES):
            stats["rejected_size"] += 1
            return None
        try:
            data = path.read_bytes()
        except OSError:
            return None
        stats["files_read"] += 1
        text = _decode_for_check(data)
        if text is None:
            stats["rejected_non_text"] += 1
            return None
        if _looks_like_log(text):
            stats["rejected_log"] += 1
            return None
        digest = hashlib.sha256(data).hexdigest()
        if digest in selected_digests:
            stats["duplicate_files"] += 1
            return None
        ext = path.suffix.lower()
        per_dir[directory] += 1
        per_root[label] += 1
        ext_selected[ext] += 1
        selected_digests.add(digest)
        stats["per_extension"][ext] += 1
        return {
            "sha256": digest,
            "label": 0,
            "size": len(data),
            "family": "benign",
            "kind": "script",
            "locator": str(path),
            "_text": text,
        }

    cursors: dict[str, int] = {label: 0 for label, _ in roots}
    active = [label for label, _ in roots if by_root.get(label)]
    while len(rows) < target and active:
        still_active: list[str] = []
        for label in active:
            if len(rows) >= target:
                break
            if per_root[label] >= per_root_cap:
                stats["root_cap_applied"] += 1
                continue
            bucket = by_root.get(label, [])
            cursor = cursors[label]
            while cursor < len(bucket):
                path = bucket[cursor]
                cursor += 1
                ext = path.suffix.lower()
                if ext_selected[ext] >= quotas.get(ext, 0):
                    stats["extension_cap_applied"] = stats.get("extension_cap_applied", 0) + 1
                    continue
                row = _accept(label, path)
                if row is not None:
                    row["_root"] = label
                    rows.append(row)
                    break
            cursors[label] = cursor
            if cursor < len(bucket):
                still_active.append(label)
        active = still_active

    # If extension quotas were too tight (e.g. fewer real .vbs than expected),
    # fill the remainder from any root/extension that still passes the caps.
    if len(rows) < target:
        for label, _root in roots:
            if len(rows) >= target:
                break
            if per_root[label] >= per_root_cap:
                continue
            for path in by_root.get(label, []):
                if len(rows) >= target:
                    break
                if str(path) in attempted_paths:
                    continue
                row = _accept(label, path)
                if row is not None:
                    row["_root"] = label
                    rows.append(row)

    stats["unique_by_sha256"] = len(selected_digests)
    rows.sort(key=lambda row: (row["_root"], row["locator"].lower()))

    if copy and not dry_run:
        copy_dir.mkdir(parents=True, exist_ok=True)
        for row in rows:
            src = Path(row["locator"])
            dest = copy_dir / f"{row['sha256'][:12]}_{_safe_name(src)}"
            try:
                dest.write_bytes(src.read_bytes())
            except OSError:
                continue
            row["locator"] = str(dest)
        # Rewrite again after copying so the manifest only ever points at
        # files that exist in the corpus directory.
        rows.sort(key=lambda row: row["locator"].lower())

    for row in rows:
        stats["per_root_selected"][row["_root"]] += 1
        stats["selected_extensions"][Path(row["locator"]).suffix.lower()] += 1
        row.pop("_text", None)
    stats["selected"] = len(rows)
    stats["selected_total_bytes"] = sum(int(row["size"]) for row in rows)

    if dry_run:
        _log(f"dry run: would write {len(rows)} rows")
        return stats

    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(
            fh, fieldnames=["sha256", "label", "size", "family", "kind", "locator"]
        )
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row[key] for key in writer.fieldnames})
    stats["elapsed_seconds"] = round(time.time() - started, 2)
    stats["manifest"] = str(out)
    report_path = copy_dir / "_harvest_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    _log(f"wrote {out} ({len(rows)} rows, {stats['elapsed_seconds']}s)")
    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--copy", action="store_true", help="copy selected files into --copy-dir and point locators there")
    parser.add_argument("--copy-dir", type=Path, default=DEFAULT_COPY_DIR)
    parser.add_argument("--target", type=int, default=500)
    parser.add_argument("--per-dir-cap", type=int, default=40)
    parser.add_argument("--per-root-cap", type=int, default=1500)
    parser.add_argument("--max-per-root-scan", type=int, default=2500,
                        help="stop walking a root after this many candidates (0 = unlimited)")
    parser.add_argument("--skip-userprofile", action="store_true",
                        help="skip the USERPROFILE root (AppData roots are still walked)")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    roots = _env_paths()
    if args.skip_userprofile:
        roots = [(label, path) for label, path in roots if label != "UserProfile"]
    if not roots:
        print("no Windows roots found", file=sys.stderr)
        return 2
    stats = harvest(
        roots=roots,
        target=max(1, args.target),
        per_dir_cap=max(1, args.per_dir_cap),
        per_root_cap=max(1, args.per_root_cap),
        max_per_root_scan=max(0, args.max_per_root_scan),
        copy=bool(args.copy),
        copy_dir=args.copy_dir,
        dry_run=bool(args.dry_run),
        out=args.out,
    )
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    return 0 if stats.get("selected", 0) >= args.target else 1


if __name__ == "__main__":
    raise SystemExit(main())
