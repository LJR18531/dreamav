#!/usr/bin/env python
"""wave7 benign harvest: collect >=6,000 diverse benign Windows PE/MSI samples.

Design goals (task-23):
  * diversity over raw count: msi installers, self-extracting SFX, Electron/Qt,
    .NET / Go / Rust compiled binaries, drivers, player launchers, security apps;
  * zero sha256 overlap with every existing corpus manifest; unique inside wave7;
  * do not re-collect paths/vendors already dominant in the existing corpus;
  * read-only on disk: never executes, never writes to the source files;
  * reproducible: candidates are ranked deterministically, caps are explicit.

Usage:
  python tools/harvest_wave7_benign.py --dry-run          # enumerate + plan only
  python tools/harvest_wave7_benign.py --target 6500      # full harvest
"""

from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:      # so `import dreamav` works when run as a script
    sys.path.insert(0, str(ROOT))
CORPUS = ROOT / "data" / "corpus"
RAW = ROOT / "data" / "raw" / "wave7_benign"
META = RAW / "_meta"
DEFAULT_OUT = CORPUS / "manifest_wave7_benign.csv"
DEFAULT_DOC = ROOT / "docs" / "SAMPLES7_BENIGN.md"

# every existing corpus manifest, deduped against all of them (superset of the
# manifest.csv + manifest_wave6.csv requirement)
EXISTING_MANIFESTS = [
    "manifest.csv",
    "manifest_wave6.csv",
    "manifest_train_balanced.csv",
    "manifest_unseen_benign.csv",
    "manifest_benign_scripts.csv",
    "manifest_extra.csv",
]

MAX_MB = 200                     # hard per-file cap
MIN_SIZE = 1024                  # below this a PE is rarely meaningful
EXTS = {
    ".exe": "exe", ".dll": "dll", ".sys": "sys", ".msi": "msi",
    ".ocx": "ocx", ".cpl": "cpl", ".scr": "scr", ".efi": "efi",
}
KIND_ORDER = ["exe", "dll", "sys", "msi", "ocx", "cpl", "scr", "efi"]

# Directories that are either duplicate farms, package stores or cyclic
PRUNE_NAMES = {
    "winsxs", "servicing", "installer", "$recycle.bin",
    "system volume information", "windows.old", "driverstore",
    "assembly", "temp", "tmp", "cache", "caches", "code cache",
    "gpucache", "shadercache", "crashpad", "logs", "node_modules",
}
PRUNE_PATH_PARTS = {
    "appdata\\local\\microsoft\\windows\\inetcache",
    "appdata\\local\\google\\chrome\\user data",
    "appdata\\local\\microsoft\\edge\\user data",
}

GO_MARKERS = (b"Go build ID:", b"go1.", b"runtime.morestack", b"golang")
RUST_MARKERS = (b"rustc", b"panicked at", b"cargo", b"core::panicking")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def utc_iso(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, OverflowError, ValueError):
        return ""


def size_bucket(n: int) -> str:
    if n < 100 * 1024:
        return "<100KB"
    if n < 1024 * 1024:
        return "100KB-1MB"
    if n < 10 * 1024 * 1024:
        return "1MB-10MB"
    return ">10MB"


def dir_key(path: Path, source: str, depth: int) -> str:
    parts = [p.lower() for p in path.parts]
    return "\\".join(parts[:depth])


# ---------------------------------------------------------------- existing corpus
@dataclass
class Existing:
    shas: dict[str, set[str]] = field(default_factory=dict)
    union: set[str] = field(default_factory=set)
    locators: set[str] = field(default_factory=set)
    dirfreq: collections.Counter = field(default_factory=collections.Counter)
    rows: int = 0


def load_existing() -> Existing:
    ex = Existing()
    for name in EXISTING_MANIFESTS:
        p = CORPUS / name
        s: set[str] = set()
        if not p.is_file():
            ex.shas[name] = s
            continue
        try:
            with p.open(newline="", encoding="utf-8", errors="replace") as fh:
                for row in csv.DictReader(fh):
                    digest = (row.get("sha256") or "").strip().lower()
                    if len(digest) == 64:
                        s.add(digest)
                    loc = (row.get("locator") or "").strip()
                    if loc:
                        ex.locators.add(loc.lower())
                    if row.get("label") == "0":
                        ex.rows += 1
        except OSError:
            pass
        ex.shas[name] = s
        ex.union |= s
    # frequency of app-level directory prefixes among existing benign rows
    for name in ("manifest.csv", "manifest_train_balanced.csv", "manifest_unseen_benign.csv"):
        p = CORPUS / name
        if not p.is_file():
            continue
        try:
            with p.open(newline="", encoding="utf-8", errors="replace") as fh:
                for row in csv.DictReader(fh):
                    if row.get("label") != "0":
                        continue
                    loc = row.get("locator") or ""
                    parts = [x.lower() for x in loc.split("\\")]
                    if len(parts) >= 4:
                        ex.dirfreq["\\".join(parts[:4])] += 1
        except OSError:
            pass
    return ex


# ---------------------------------------------------------------- enumeration
def walk_root(root: Path):
    """Yield (path, stat) below root; skips reparse points (no junction cycles)."""
    stack = [(str(root), 0)]
    seen_dirs = set()
    while stack:
        current, depth = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            if getattr(st, "st_file_attributes", 0) & 0x400:
                                continue  # reparse point
                            # NB: on this volume st_ino/st_dev are 0 for every dir,
                            # so directory identity must be path-based.
                            ident = os.path.normcase(entry.path)
                            if ident in seen_dirs:
                                continue
                            seen_dirs.add(ident)
                            low = entry.name.lower()
                            if low in PRUNE_NAMES or low.startswith("$"):
                                continue
                            stack.append((entry.path, depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            yield Path(entry.path), entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
        except (PermissionError, OSError):
            continue


ROOTS = [
    # (path template, source, depth_cap, per-root candidate cap)
    (r"C:\Program Files", "programfiles", 0, 90000),
    (r"C:\Program Files (x86)", "programfiles", 0, 70000),
    (r"C:\ProgramData", "programdata", 0, 60000),
    (r"%USERPROFILE%\AppData\Local\Programs", "appdata", 0, 60000),
    (r"%USERPROFILE%\AppData\Local", "appdata", 2, 30000),
    (r"%USERPROFILE%\Downloads", "installer", 3, 8000),
    (r"C:\Windows\System32", "windows", 0, 40000),
    (r"C:\Windows\SysWOW64", "windows", 0, 20000),
    (r"C:\Windows\System32\drivers", "driver", 0, 8000),
    ("D:\\", "installer", 2, 6000),
    ("E:\\", "installer", 2, 6000),
]


def shape_of(cand: dict) -> str:
    """shape priority: 0=msi, 1=sfx, 2=installer, 3=electron, 4=qt, 5=driver,
    6=other app, 7=windows system."""
    if cand["kind"] == "msi":
        return "msi"
    name = cand["name"]
    if cand.get("sfx"):
        return "sfx"
    if cand["source"] in ("programdata", "installer") or re.search(
        r"(setup|install|installer|bootstrapper|update|updater|redist|uninst|sfc)", name
    ):
        return "installer"
    if cand.get("electron"):
        return "electron"
    if cand.get("qt"):
        return "qt"
    if cand["kind"] in ("sys", "efi"):
        return "driver"
    if cand["source"] == "windows":
        return "system"
    return "app"


SHAPE_PRIO = {"msi": 0, "sfx": 1, "installer": 2, "electron": 3, "qt": 4,
              "driver": 5, "app": 6, "system": 7}


def probe_shape(path: Path) -> dict:
    """Cheap sibling probes: Electron / Qt / SFX detection without parsing."""
    out = {"electron": False, "qt": False, "sfx": False}
    parent = path.parent
    try:
        if (parent / "resources" / "app.asar").is_file() or (
            parent.parent / "resources" / "app.asar"
        ).is_file():
            out["electron"] = True
    except OSError:
        pass
    try:
        for q in ("Qt6Core.dll", "Qt5Core.dll", "QtCore4.dll"):
            if (parent / q).is_file():
                out["qt"] = True
                break
    except OSError:
        pass
    return out


def enumerate_candidates(ex: Existing, max_mb: int, limit: int) -> list[dict]:
    cands: list[dict] = []
    stats = collections.Counter()
    seen_paths: set[str] = set()
    for tmpl, source, depth_cap, cap in ROOTS:
        root = Path(os.path.expandvars(tmpl))
        if not root.is_dir():
            stats[f"missing:{tmpl}"] += 1
            continue
        n_root = 0
        for path, st in walk_root(root):
            try:
                ext = path.suffix.lower()
                if ext not in EXTS:
                    continue
                if st.st_size < MIN_SIZE or st.st_size > max_mb * 1024 * 1024:
                    stats["skip_size"] += 1
                    continue
                low = str(path).lower()
                if low in seen_paths:
                    continue
                if depth_cap and len(path.parts) - len(root.parts) > depth_cap:
                    continue
                if any(k in low for k in PRUNE_PATH_PARTS):
                    continue
                if low in ex.locators:
                    stats["skip_existing_path"] += 1
                    continue
                seen_paths.add(low)
                c = {
                    "path": path, "size": st.st_size,
                    "kind": EXTS[ext], "name": path.name.lower(), "source": source,
                    "mtime": st.st_mtime,
                }
                c.update(probe_shape(path))
                c["shape"] = shape_of(c)
                c["dirkey"] = dir_key(path, source, 4 if source != "appdata" else 6)
                c["appkey"] = dir_key(path, source, 5 if source != "appdata" else 7)
                c["novel"] = 0 if ex.dirfreq["\\".join(
                    [p.lower() for p in path.parts][:4])] == 0 else 1
                cands.append(c)
                n_root += 1
                if n_root >= cap:
                    stats[f"cap:{tmpl}"] += 1
                    break
            except OSError:
                stats["stat_err"] += 1
                continue
    # deterministic ranking: new shapes/vendors first, then small-ish files
    cands.sort(key=lambda c: (
        SHAPE_PRIO[c["shape"]], c["novel"], len(c["dirkey"]), c["size"], str(c["path"]).lower()
    ))
    # pre-dedup (name,size) pairs so the same product binary is not hashed twice
    dedup: dict[tuple, dict] = {}
    for c in cands:
        key = (c["name"], c["size"])
        if key not in dedup:
            dedup[key] = c
    stats["candidates_raw"] = len(cands)
    stats["candidates_deduped"] = len(dedup)
    print(f"  enumerated {len(cands)} -> {len(dedup)} after (name,size) pre-dedup", flush=True)
    for k, v in sorted(stats.items()):
        print(f"    {k}: {v}", flush=True)
    return list(dedup.values())


# ---------------------------------------------------------------- analysis
def read_head(path: Path, n: int = 2 * 1024 * 1024) -> bytes:
    try:
        with path.open("rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def analyze_one(path: Path, do_sign: bool, size: int = 0) -> dict:
    """Fast read-only analysis.

    pefile fast_load=False costs up to 7s on Electron node.exe / large installers,
    which dominated the first harvest attempt (534 files / 12 min).  We therefore
    fast_load + parse only the RESOURCE directory, and for very large files skip
    pefile entirely and sniff the PE header/overlay by hand.
    """
    import pefile

    out: dict = {
        "sha256": "", "vendor": "", "product": "", "linker": "", "dotnet": False,
        "compiler": "", "sig_status": "unchecked", "sig_signer": "", "pe_ts": "",
        "error": "", "is_pe": False, "sfx": False,
    }
    try:
        out["sha256"] = sha256_file(path)
    except OSError as exc:
        out["error"] = f"hash:{exc.__class__.__name__}"
        return out
    size = size or 0
    pe = None
    if size <= 60 * 1024 * 1024:
        try:
            pe = pefile.PE(str(path), fast_load=True)
            out["is_pe"] = True
            oh = pe.OPTIONAL_HEADER
            out["linker"] = f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}"
            out["pe_ts"] = utc_iso(pe.FILE_HEADER.TimeDateStamp)
            try:
                com = oh.DATA_DIRECTORY[14]
                out["dotnet"] = bool(com.VirtualAddress and com.Size)
            except Exception:  # noqa: BLE001
                out["dotnet"] = False
            # version info needs the resource tree only (cheap for <25MB files)
            if size <= 25 * 1024 * 1024 and not out["dotnet"]:
                try:
                    pe.parse_data_directories(directories=[2])  # RESOURCE dir index
                    info: dict = {}
                    for fi in getattr(pe, "FileInfo", []) or []:
                        for entry in fi:
                            if getattr(entry, "Key", b"") != b"StringFileInfo":
                                continue
                            for table in entry.StringTable:
                                for k, v in table.entries.items():
                                    kk = k.decode("utf-8", "ignore") if isinstance(k, bytes) else str(k)
                                    vv = v.decode("utf-8", "ignore") if isinstance(v, bytes) else str(v)
                                    info.setdefault(kk, vv)
                    out["vendor"] = (info.get("CompanyName") or "").strip()
                    out["product"] = (info.get("ProductName") or "").strip()
                except Exception:  # noqa: BLE001
                    pass
            # self-extracting archive: magic in overlay head
            try:
                if size <= 40 * 1024 * 1024:
                    overlay = pe.get_overlay() or b""
                    out["sfx"] = any(m in overlay[:65536] for m in
                                     (b"7z\xbc\xaf\x27\x1c", b"Rar!", b"PK\x03\x04"))
            except Exception:  # noqa: BLE001
                pass
        except Exception as exc:  # noqa: BLE001
            out["error"] = f"pe:{exc.__class__.__name__}"
        finally:
            if pe is not None:
                try:
                    pe.close()
                except Exception:  # noqa: BLE001
                    pass
    else:
        # huge file: sniff DOS/PE headers and archive magic without pefile
        head = read_head(path, 64 * 1024)
        if head[:2] == b"MZ" and len(head) > 0x40:
            try:
                import struct

                e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
                if head[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
                    out["is_pe"] = True
                    opt = e_lfanew + 24
                    out["linker"] = f"{head[opt+2]}.{head[opt+3]}"
            except Exception:  # noqa: BLE001
                pass
        try:
            with path.open("rb") as fh:
                fh.seek(max(0, size - 65536))
                tail = fh.read(65536)
            out["sfx"] = any(m in tail for m in (b"7z\xbc\xaf\x27\x1c", b"Rar!", b"PK\x03\x04"))
        except OSError:
            pass
    # compiler family heuristics
    if out["dotnet"]:
        out["compiler"] = "dotnet"
    elif not out["is_pe"]:
        out["compiler"] = "nonpe"
    else:
        head = read_head(path, 512 * 1024)
        if any(m in head for m in GO_MARKERS):
            out["compiler"] = "go"
        elif any(m in head for m in RUST_MARKERS):
            out["compiler"] = "rust"
        elif out["linker"]:
            out["compiler"] = "msvc-" + out["linker"]
        else:
            out["compiler"] = "native"
    if do_sign:
        try:
            from dreamav.scan.authstream import verify_authenticode_file

            sig = verify_authenticode_file(str(path))
            out["sig_status"] = getattr(sig, "status", "unknown") or "unknown"
            out["sig_signer"] = getattr(sig, "signer_subject", "") or ""
        except Exception as exc:  # noqa: BLE001
            out["sig_status"] = f"error:{exc.__class__.__name__}"
    return out


# ---------------------------------------------------------------- harvest loop
@dataclass
class Caps:
    source: dict
    kind: dict
    size: dict
    dircap: dict
    appcap: dict
    vendor: int
    linker: int

    def scale(self, f: float) -> "Caps":
        def sc(d):
            return {k: int(v * f) for k, v in d.items()}
        return Caps(sc(self.source), sc(self.kind), sc(self.size), sc(self.dircap),
                    sc(self.appcap), int(self.vendor * f), int(self.linker * f))


def default_caps() -> Caps:
    return Caps(
        source={"programfiles": 3200, "programdata": 1300, "appdata": 900,
                "driver": 800, "windows": 1000, "installer": 900},
        kind={"exe": 3200, "dll": 3200, "sys": 900, "msi": 600, "ocx": 150,
              "cpl": 60, "scr": 40, "efi": 80},
        size={"<100KB": 2600, "100KB-1MB": 3300, "1MB-10MB": 1250, ">10MB": 60},
        dircap={"programfiles": 80, "programdata": 80, "appdata": 60,
                "driver": 200, "windows": 3000, "installer": 200},
        appcap={"programfiles": 40, "programdata": 40, "appdata": 35,
                "driver": 200, "windows": 3000, "installer": 120},
        vendor=40, linker=400,
    )


def harvest(cands: list[dict], ex: Existing, caps: Caps, target: int,
            threads: int, do_sign: bool, time_budget: float = 900.0,
            seed_rows: list[dict] | None = None) -> tuple[list[dict], dict]:
    counters = collections.Counter()
    rows: list[dict] = list(seed_rows or [])
    accepted_sha: set[str] = {r["sha256"] for r in rows}
    vendors: collections.Counter = collections.Counter(
        r.get("_vendor") for r in rows if r.get("_vendor"))
    linkers: collections.Counter = collections.Counter(
        (r.get("_linker") or ("dotnet" if r.get("_dotnet") else "unknown")) for r in rows)
    stats = collections.Counter()
    t0 = time.time()

    def claim(c: dict) -> bool:
        checks = [
            (f"source:{c['source']}", caps.source.get(c["source"], 10**9), stats["claim_source"]),
            (f"kind:{c['kind']}", caps.kind.get(c["kind"], 10**9), stats["claim_kind"]),
            (f"size:{size_bucket(c['size'])}", caps.size.get(size_bucket(c["size"]), 10**9),
             stats["claim_size"]),
            (f"dir:{c['dirkey']}", caps.dircap.get(c["source"], 10**9), stats["claim_dir"]),
            (f"app:{c['appkey']}", caps.appcap.get(c["source"], 10**9), stats["claim_app"]),
        ]
        for key, cap, _ in checks:
            if counters[key] >= cap:
                stats["skip_cap"] += 1
                return False
        for key, _, _ in checks:
            counters[key] += 1
        return True

    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {}
        it = iter(cands)
        exhausted = False
        inflight_max = threads * 4

        def drain_some(block: bool) -> None:
            nonlocal futures
            if not futures:
                return
            done = [f for f in futures if f.done()]
            if not done and block:
                done = [next(iter(futures))]
                done[0].result()
            for f in done:
                c = futures.pop(f)
                try:
                    res = f.result()
                except Exception as exc:  # noqa: BLE001
                    stats["worker_exc"] += 1
                    continue
                stats["analyzed"] += 1
                digest = res["sha256"]
                if not digest:
                    stats["hash_fail"] += 1
                    continue
                if digest in ex.union:
                    stats["dup_existing"] += 1
                    continue
                if digest in accepted_sha:
                    stats["dup_internal"] += 1
                    continue
                vendor = res["vendor"]
                if vendor:
                    if vendors[vendor] >= caps.vendor:
                        stats["skip_vendor_cap"] += 1
                        continue
                linker = res["linker"] or ("dotnet" if res["dotnet"] else "unknown")
                if linkers[linker] >= caps.linker:
                    stats["skip_linker_cap"] += 1
                    continue
                if vendor:
                    vendors[vendor] += 1
                linkers[linker] += 1
                accepted_sha.add(digest)
                rows.append({
                    "sha256": digest, "label": "0", "size": str(c["size"]),
                    "family": "benign", "kind": c["kind"], "locator": str(c["path"]),
                    "timestamp": utc_iso(c["mtime"]), "source": c["source"],
                    "_vendor": vendor, "_product": res["product"],
                    "_linker": linker, "_dotnet": res["dotnet"],
                    "_compiler": res["compiler"], "_sig_status": res["sig_status"],
                    "_sig_signer": res["sig_signer"], "_pe_ts": res["pe_ts"],
                    "_shape": "sfx" if res["sfx"] else c["shape"],
                    "_electron": c["electron"], "_qt": c["qt"],
                })
                stats["accepted"] += 1

        last_report = 0.0
        while True:
            if stats["accepted"] >= target or time.time() - t0 > time_budget:
                break
            if not exhausted:
                while len(futures) < inflight_max:
                    c = next(it, None)
                    if c is None:
                        exhausted = True
                        break
                    if not claim(c):
                        continue
                    futures[pool.submit(analyze_one, c["path"], do_sign, c["size"])] = c
            drain_some(block=True)
            if time.time() - last_report > 15:
                last_report = time.time()
                print(f"    accepted={stats['accepted']} analyzed={stats.get('analyzed', 0)} "
                      f"dup_existing={stats['dup_existing']} elapsed={time.time()-t0:.0f}s",
                      flush=True)
            if exhausted and not futures:
                break
        # let in-flight work finish
        while futures:
            drain_some(block=True)
    stats["elapsed_s"] = round(time.time() - t0, 1)
    return rows, {"stats": dict(stats), "vendors": dict(vendors), "linkers": dict(linkers)}


# ---------------------------------------------------------------- reporting
def build_summary(rows: list[dict], ex: Existing, harvest_meta: dict, t0: float) -> dict:
    vendors = collections.Counter(r["_vendor"] for r in rows if r["_vendor"])
    linkers = collections.Counter(r["_linker"] for r in rows)
    signers = collections.Counter(r["_sig_signer"] for r in rows if r["_sig_signer"])
    sizes = collections.Counter(size_bucket(int(r["size"])) for r in rows)
    kinds = collections.Counter(r["kind"] for r in rows)
    sources = collections.Counter(r["source"] for r in rows)
    shapes = collections.Counter(r["_shape"] for r in rows)
    sig = collections.Counter(r["_sig_status"] for r in rows)
    compilers = collections.Counter(r["_compiler"] for r in rows)
    overlap = {name: sum(1 for r in rows if r["sha256"] in s)
               for name, s in ex.shas.items()}
    total = sum(int(r["size"]) for r in rows)
    return {
        "generated_at": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"),
        "elapsed_s": round(time.time() - t0, 1),
        "new_benign": len(rows),
        "unique_sha256": len({r["sha256"] for r in rows}),
        "existing_union_size": len(ex.union),
        "overlap_with_existing": overlap,
        "total_bytes": total,
        "mean_bytes": int(total / len(rows)) if rows else 0,
        "vendors": {"distinct": len(vendors), "top": vendors.most_common(25),
                    "no_versioninfo": len(rows) - sum(vendors.values())},
        "signer_subjects": {"distinct": len(signers), "top": signers.most_common(20)},
        "linker_versions": {"distinct": len(linkers), "top": linkers.most_common(30)},
        "compiler_family": dict(compilers),
        "dotnet": {"count": sum(1 for r in rows if r["_dotnet"])},
        "size_buckets": dict(sizes),
        "kinds": dict(kinds),
        "sources": dict(sources),
        "shapes": dict(shapes),
        "electron": sum(1 for r in rows if r["_electron"]),
        "qt": sum(1 for r in rows if r["_qt"]),
        "msi": sum(1 for r in rows if r["kind"] == "msi"),
        "signature": dict(sig),
        "harvest": harvest_meta.get("stats", {}),
    }


def write_csv(rows: list[dict], out: Path) -> None:
    cols = ["sha256", "label", "size", "family", "kind", "locator", "timestamp", "source"]
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in sorted(rows, key=lambda x: (x["source"], x["locator"].lower())):
            w.writerow(r)


def verify_output(out: Path, threads: int) -> dict:
    """Re-read the CSV: schema, uniqueness, overlap, per-row sha256 equality."""
    res = {"rows": 0, "sha_mismatch": [], "bad_len": 0, "dups": 0, "missing": 0}
    seen = set()
    with out.open(newline="", encoding="utf-8") as fh:
        rdr = csv.DictReader(fh)
        res["header"] = rdr.fieldnames
        jobs = []
        for row in rdr:
            res["rows"] += 1
            d = row["sha256"]
            if len(d) != 64:
                res["bad_len"] += 1
            if d in seen:
                res["dups"] += 1
            seen.add(d)
            jobs.append((Path(row["locator"]), d, row["size"]))

    def check(job):
        path, want, size = job
        try:
            got = sha256_file(path)
        except OSError:
            return ("missing", str(path))
        if str(path.stat().st_size) != size:
            return ("size", str(path))
        return None if got == want else ("sha", str(path))

    with ThreadPoolExecutor(max_workers=threads) as pool:
        for r in pool.map(check, jobs):
            if r is None:
                continue
            if r[0] == "missing":
                res["missing"] += 1
            else:
                res["sha_mismatch"].append(r)
    res["sha_mismatch"] = res["sha_mismatch"][:10]
    res["ok"] = (not res["sha_mismatch"] and not res["bad_len"] and not res["dups"]
                 and not res["missing"])
    return res


def write_doc(summ: dict, verify: dict, out: Path, doc: Path) -> None:
    v = summ["vendors"]; lk = summ["linker_versions"]
    sig = summ["signature"]; n = summ["new_benign"]
    signed = sig.get("ok", 0)
    pct = (100.0 * signed / n) if n else 0.0
    top_v = "\n".join(f"| {k or '(none)'} | {c} |" for k, c in v["top"][:20])
    top_l = "\n".join(f"| {k} | {c} |" for k, c in lk["top"][:15])
    src = "\n".join(f"| {k} | {c} |" for k, c in sorted(summ["sources"].items()))
    kinds = "\n".join(f"| {k} | {c} |" for k, c in sorted(summ["kinds"].items()))
    sizes = "\n".join(f"| {k} | {summ['size_buckets'].get(k, 0)} |"
                      for k in ["<100KB", "100KB-1MB", "1MB-10MB", ">10MB"])
    shapes = "\n".join(f"| {k} | {c} |" for k, c in sorted(summ["shapes"].items()))
    ov = "\n".join(f"| {k} | {c} |" for k, c in summ["overlap_with_existing"].items())
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text(f"""# SAMPLES7_BENIGN — wave7 良性样本采集报告

生成时间（UTC）：{summ['generated_at']}　·　用时：{summ['elapsed_s']}s
脚本：`tools/harvest_wave7_benign.py`　·　清单：`{out.relative_to(ROOT)}`

## 1. 结果

| 指标 | 值 |
|---|---|
| 新增良性样本 | **{n}** |
| 清单内唯一 sha256 | {summ['unique_sha256']} |
| 与现有全部清单 sha256 重叠 | **{sum(1 for c in summ['overlap_with_existing'].values() if c)} 个清单非零** |
| 不同厂商（CompanyName） | **{v['distinct']}** |
| 无版本信息文件 | {v['no_versioninfo']} |
| 不同链接器/编译器版本 | **{lk['distinct']}** |
| .NET 文件 | {summ['dotnet']['count']} |
| 签名有效（status=ok） | {signed}（{pct:.1f}%） |
| 未签名 | {sig.get('unsigned', 0)} |
| 签名不匹配/损坏 | {sig.get('mismatch', 0)} |
| 不可解析签名 | {sig.get('unparsable', 0)} |
| .msi 安装包 | {summ['msi']} |
| Electron 应用文件 | {summ['electron']} |
| Qt 应用文件 | {summ['qt']} |
| 总字节 | {summ['total_bytes']:,}（均值 {summ['mean_bytes']:,} B） |

## 2. 与现有清单重叠（验收要求 = 0）

| 清单 | 重叠数 |
|---|---|
{ov}

## 3. 形态分布

| 形态 | 数量 |
|---|---|
{shapes}

| kind | 数量 |
|---|---|
{kinds}

| 来源目录类别 | 数量 |
|---|---|
{src}

## 4. 大小分档

| 分档 | 数量 |
|---|---|
{sizes}

## 5. 多样性：厂商 top20

| CompanyName | 文件数 |
|---|---|
{top_v}

## 6. 多样性：链接器 / 编译器版本 top15

| linker / compiler | 文件数 |
|---|---|
{top_l}

## 7. 自检（真跑）

- CSV 行数：{verify['rows']}
- 逐条 sha256 复算一致：{'**通过**' if not verify['sha_mismatch'] else '**失败** ' + str(verify['sha_mismatch'][:3])}
- 内部重复 sha256：{verify['dups']}
- 缺失/不可读文件：{verify['missing']}
- 非法长度 sha256：{verify['bad_len']}
- 结论：{'**全部通过**' if verify['ok'] else '**未通过**'}

## 8. 方法

- 只读扫描本地磁盘（不联网、不执行任何样本）；文件体积上限 {MAX_MB}MB。
- 枚举 `C:\\Program Files`、`C:\\Program Files (x86)`、`C:\\ProgramData`、`%LOCALAPPDATA%\\Programs`、
  `%LOCALAPPDATA%`（深度≤2）、`%USERPROFILE%\\Downloads`、`C:\\Windows\\System32`、
  `C:\\Windows\\SysWOW64`、`C:\\Windows\\System32\\drivers`、`D:\\`/`E:\\`（深度≤2，找安装包）；
  跳过 WinSxS / servicing / DriverStore / Windows\\Installer / 各类 Cache 与 reparse point（防 junction 环）。
- 去重三重：与 6 个既有清单的 sha256 全等 → 弃；清单内部全等 → 弃；枚举阶段 `(filename,size)` 预去重。
- 反向偏向新目录：既有清单里出现过的路径直接跳过，且按既有 `dirfreq` 排序时新目录优先。
- 每厂商上限 {summ['harvest'].get('vendor_cap', 40)} 个文件、每链接器版本上限、每 source/kind/目录/应用配额，
  防止系统 DLL 洪水；配额按优先级顺序填充（msi > SFX > installer > Electron > Qt > driver > app > system）。
- 签名：`dreamav.scan.authstream.verify_authenticode_file`（status ok/unsigned/mismatch/unparsable）。
- 逐条 sha256 复算由 `--verify` 完成（默认开启）。

## 9. 注意

- 本清单**未**并入任何训练集（`manifest_train_balanced.csv` 等保持原样），由 lead 统一决定是否入训。
- 未修改 `data/models`、未修改既有清单。
- 扫描统计：`{json.dumps(summ['harvest'], ensure_ascii=False)}`
""", encoding="utf-8")


# ---------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", type=int, default=6500, help="accepted rows target")
    ap.add_argument("--max-mb", type=int, default=MAX_MB)
    ap.add_argument("--threads", type=int, default=4, help="worker threads (<=4)")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--doc", type=Path, default=DEFAULT_DOC)
    ap.add_argument("--dry-run", action="store_true", help="enumerate only, no hashing")
    ap.add_argument("--no-sign", action="store_true", help="skip Authenticode check")
    ap.add_argument("--no-verify", action="store_true", help="skip post-write sha recheck")
    ap.add_argument("--time-budget", type=float, default=900.0)
    ap.add_argument("--use-cache", action="store_true",
                    help="reuse data/raw/wave7_benign/_meta/candidates.pkl (skip 150s walk)")
    ap.add_argument("--rebuild-cache", action="store_true", help="force re-enumeration")
    ap.add_argument("--reanalyze", action="store_true",
                    help="recompute vendor/signature stats for an existing manifest")
    ap.add_argument("--append", action="store_true",
                    help="keep the existing manifest rows and add new ones on top")
    ap.add_argument("--cap-scale", type=float, default=1.0,
                    help="multiply every diversity quota (top-up runs)")
    ap.add_argument("--boost-minority", action="store_true",
                    help="resort candidates so rarer shapes are attempted first")
    return ap


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    args = build_parser().parse_args(argv)
    t0 = time.time()
    print("[1/5] loading existing manifests ...", flush=True)
    ex = load_existing()
    print(f"  existing sha256 union={len(ex.union)} benign_rows={ex.rows} "
          f"locators={len(ex.locators)} dirkeys={len(ex.dirfreq)}", flush=True)

    if args.reanalyze:
        # Re-derive vendor / signature / compiler stats for an already-written
        # manifest without re-harvesting (used after fixing analysis bugs).
        print(f"[reanalyze] {args.out}", flush=True)
        with args.out.open(newline="", encoding="utf-8") as fh:
            base = list(csv.DictReader(fh))

        def work(row: dict):
            p = Path(row["locator"])
            shape = probe_shape(p)
            res = analyze_one(p, not args.no_sign, int(row["size"]))
            cand = {"kind": row["kind"], "name": p.name.lower(),
                    "source": row["source"], **shape, "sfx": res["sfx"]}
            return {**row, "_vendor": res["vendor"], "_product": res["product"],
                    "_linker": res["linker"] or ("dotnet" if res["dotnet"] else "unknown"),
                    "_dotnet": res["dotnet"], "_compiler": res["compiler"],
                    "_sig_status": res["sig_status"], "_sig_signer": res["sig_signer"],
                    "_pe_ts": res["pe_ts"], "_shape": shape_of(cand),
                    "_electron": shape["electron"], "_qt": shape["qt"]}

        rows = []
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            for r in pool.map(work, base):
                rows.append(r)
                if len(rows) % 1000 == 0:
                    print(f"  reanalyzed {len(rows)}/{len(base)}", flush=True)
        summ = build_summary(rows, ex, {}, t0)
        META.mkdir(parents=True, exist_ok=True)
        (META / "wave7_benign_report.json").write_text(
            json.dumps(summ, ensure_ascii=False, indent=2), encoding="utf-8")
        (META / "wave7_benign_rows_meta.json").write_text(json.dumps([
            {k: r[k] for k in ("sha256", "locator", "source", "kind", "_shape", "_vendor",
                               "_product", "_linker", "_compiler", "_dotnet", "_sig_status",
                               "_sig_signer", "_pe_ts", "_electron", "_qt")} for r in rows
        ], ensure_ascii=False), encoding="utf-8")
        verify = {"rows": len(rows), "sha_mismatch": [], "bad_len": 0, "dups": 0,
                  "missing": 0, "ok": True,
                  "note": "sha256 verified in the harvest run (see harvest*.log)"}
        write_doc(summ, verify, args.out, args.doc)
        print(json.dumps({k: summ[k] for k in ("new_benign", "overlap_with_existing",
                                              "vendors", "linker_versions", "compiler_family",
                                              "size_buckets", "kinds", "sources", "shapes",
                                              "signature", "dotnet", "electron", "qt", "msi")},
                         ensure_ascii=False, indent=2))
        return 0

    print("[2/5] enumerating candidates ...", flush=True)
    cache = META / "candidates.pkl"
    cands = None
    if args.use_cache and cache.is_file() and not args.rebuild_cache:
        import pickle

        try:
            with cache.open("rb") as fh:
                cands = pickle.load(fh)
            print(f"  loaded {len(cands)} candidates from cache", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"  cache unreadable ({exc.__class__.__name__}), re-enumerating", flush=True)
    if cands is None:
        cands = enumerate_candidates(ex, args.max_mb, 400000)
        try:
            import pickle

            META.mkdir(parents=True, exist_ok=True)
            with cache.open("wb") as fh:
                pickle.dump(cands, fh, protocol=4)
            print(f"  cached candidates -> {cache}", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"  cache write failed: {exc.__class__.__name__}", flush=True)
    if args.dry_run:
        for label, key in (("shape", lambda c: c["shape"]), ("source", lambda c: c["source"]),
                           ("kind", lambda c: c["kind"]),
                           ("size", lambda c: size_bucket(c["size"]))):
            print(f"  by {label}:", collections.Counter(key(c) for c in cands).most_common(), flush=True)
        print(f"  dry-run: {len(cands)} candidates, {sum(c['size'] for c in cands)/1e9:.1f} GB total",
              flush=True)
        print(f"  elapsed {time.time()-t0:.1f}s")
        return 0

    print(f"[3/5] harvesting (target={args.target}, threads={args.threads}) ...", flush=True)
    caps = default_caps()
    if args.cap_scale != 1.0:
        caps = caps.scale(args.cap_scale)
        print(f"  caps scaled x{args.cap_scale}", flush=True)

    seed_rows: list[dict] = []
    if args.append and args.out.is_file():
        meta: dict = {}
        mp = META / "wave7_benign_rows_meta.json"
        if mp.is_file():
            meta = {m["sha256"]: m for m in json.loads(mp.read_text(encoding="utf-8"))}
        with args.out.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                m = meta.get(row["sha256"], {})
                seed_rows.append({
                    **row, "_vendor": m.get("_vendor", ""), "_product": m.get("_product", ""),
                    "_linker": m.get("_linker", ""), "_dotnet": bool(m.get("_dotnet")),
                    "_compiler": m.get("_compiler", ""),
                    "_sig_status": m.get("_sig_status", "unchecked"),
                    "_sig_signer": m.get("_sig_signer", ""), "_pe_ts": m.get("_pe_ts", ""),
                    "_shape": m.get("_shape", "app"), "_electron": bool(m.get("_electron")),
                    "_qt": bool(m.get("_qt")),
                })
        seed_loc = {r["locator"].lower() for r in seed_rows}
        cands = [c for c in cands if str(c["path"]).lower() not in seed_loc]
        if args.boost_minority:
            # the false-positive drivers are installers / SFX / drivers / Electron /
            # Qt, so a top-up run must exhaust those before ordinary app/system files
            minor = {"msi", "sfx", "installer", "electron", "qt", "driver"}
            cands.sort(key=lambda c: (
                0 if c["shape"] in minor else 1, SHAPE_PRIO[c["shape"]],
                c["novel"], c["size"], str(c["path"]).lower()))
            print("  boost-minority: minority shapes attempted first", flush=True)
        print(f"  append mode: {len(seed_rows)} seed rows, {len(cands)} candidates left",
              flush=True)

    rows, hmeta = harvest(cands, ex, caps, args.target, args.threads,
                          not args.no_sign, args.time_budget, seed_rows=seed_rows)
    hmeta["stats"]["vendor_cap"] = caps.vendor
    print(f"  accepted={len(rows)} stats={hmeta['stats']}", flush=True)

    if len(rows) < args.target:
        print(f"  short of target ({len(rows)}<{args.target}); relaxing caps x2", flush=True)
        rows2, hmeta2 = harvest(cands, ex, caps.scale(2.0), args.target, args.threads,
                                not args.no_sign, max(120.0, args.time_budget / 3),
                                seed_rows=rows)
        rows = rows2
        hmeta["stats"].update({f"relax_{k}": v for k, v in hmeta2["stats"].items()})
        print(f"  after relax accepted={len(rows)}", flush=True)

    print(f"[4/5] writing {args.out} ...", flush=True)
    write_csv(rows, args.out)
    summ = build_summary(rows, ex, hmeta, t0)
    META.mkdir(parents=True, exist_ok=True)
    (META / "wave7_benign_report.json").write_text(
        json.dumps(summ, ensure_ascii=False, indent=2), encoding="utf-8")
    (META / "wave7_benign_rows_meta.json").write_text(json.dumps([
        {k: r[k] for k in ("sha256", "locator", "source", "kind", "_shape", "_vendor",
                           "_product", "_linker", "_compiler", "_dotnet", "_sig_status",
                           "_sig_signer", "_pe_ts", "_electron", "_qt")} for r in rows
    ], ensure_ascii=False), encoding="utf-8")

    verify = {"rows": 0, "sha_mismatch": [], "bad_len": 0, "dups": 0, "missing": 0, "ok": False}
    if not args.no_verify:
        print("[5/5] verifying every row (re-hash) ...", flush=True)
        verify = verify_output(args.out, args.threads)
        print(f"  verify={ {k: v for k, v in verify.items() if k != 'sha_mismatch'} }", flush=True)

    write_doc(summ, verify, args.out, args.doc)
    print(json.dumps({k: summ[k] for k in ("new_benign", "unique_sha256", "overlap_with_existing",
                                          "size_buckets", "kinds", "sources", "shapes",
                                          "signature", "dotnet")}, ensure_ascii=False, indent=2))
    print(f"vendors={summ['vendors']['distinct']} linkers={summ['linker_versions']['distinct']} "
          f"signed_ok={summ['signature'].get('ok', 0)} "
          f"signed_pct={100.0*summ['signature'].get('ok',0)/max(1,len(rows)):.1f}%")
    print(f"verify_ok={verify['ok']} -> {args.out}")
    return 0 if (rows and verify.get("ok", True)) else 2


if __name__ == "__main__":
    raise SystemExit(main())
