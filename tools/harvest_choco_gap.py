"""从 Chocolatey 社区源批量下载 .nupkg，提取其中的第三方 EXE/MSI/安装器。

只读下载/解包，不执行安装器；用于补充 4:3:3 的第三方 EXE/安装器白样本。
默认先跑 pilot，确认产出率后再扩大 --limit。

用法：
  .venv\\Scripts\\python.exe tools\\harvest_choco_gap.py --limit 200 --workers 8
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data" / "corpus"
TMP = ROOT / "data" / "tmp" / "choco"
RAW = ROOT / "data" / "raw" / "whites_choco"
OUT = CORPUS / "manifest_white_choco_gap.csv"
REPORT = ROOT / "data" / "reports" / "white_choco_gap.json"
SEVENZIP = ROOT / "tools" / "unpack_tools" / "7z" / "7z.exe"
ODATA = "https://community.chocolatey.org/api/v2/Packages"
UA = "DreamAV-corpus/1.0"
EXTS = {".exe", ".msi", ".msix", ".appx", ".msixbundle", ".appxbundle"}


def known() -> set[str]:
    out: set[str] = set()
    for p in CORPUS.glob("manifest*.csv"):
        try:
            with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
                for row in csv.DictReader(fh):
                    s = (row.get("sha256") or "").strip().lower()
                    if s:
                        out.add(s)
        except Exception:
            continue
    return out


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_pe(p: Path) -> bool:
    try:
        with p.open("rb") as fh:
            if fh.read(2) != b"MZ":
                return False
        pe = pefile.PE(str(p), fast_load=True); pe.close()
        return True
    except Exception:
        return False


def is_container(p: Path) -> bool:
    try:
        with p.open("rb") as fh:
            h = fh.read(8)
        return h.startswith(b"PK") or h == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    except Exception:
        return False


def fetch_ids(limit: int) -> list[tuple[str, str]]:
    ids: list[tuple[str, str]] = []
    skip = 0
    while len(ids) < limit:
        q = urllib.parse.urlencode({
            "$select": "Id,Version,DownloadCount",
            "$orderby": "DownloadCount desc",
            "$top": "100",
            "$skip": str(skip),
        }, quote_via=urllib.parse.quote)
        req = urllib.request.Request(
            f"{ODATA}?{q}",
            headers={"User-Agent": UA, "Accept": "application/atom+xml"},
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            root = ET.fromstring(resp.read())
        ns = {"a": "http://www.w3.org/2005/Atom", "m": "http://schemas.microsoft.com/ado/2007/08/dataservices/metadata",
              "d": "http://schemas.microsoft.com/ado/2007/08/dataservices"}
        entries = root.findall("a:entry", ns)
        if not entries:
            break
        seen_ids: set[str] = {pid for pid, _ in ids}
        for e in entries:
            title = (e.findtext("a:title", default="", namespaces=ns) or "").strip()
            props = e.find("m:properties", ns)
            if props is None or not title:
                continue
            ver = props.findtext("d:Version", default="", namespaces=ns)
            # 同一包会返回多个版本；按 feed 顺序取第一个（最新），避免重复下载
            if title.lower() in seen_ids or not ver:
                continue
            seen_ids.add(title.lower())
            ids.append((title, ver))
        skip += len(entries)
        # OData 本机实测每页最多 40 条，不能因 <100 就停
    return ids[:limit]


def one(pkg: tuple[str, str], out_dir: Path, known_set: set[str]) -> list[dict]:
    pid, ver = pkg
    nupkg = out_dir / f"{pid}.{ver}.nupkg"
    extract = out_dir / f"{pid}.{ver}"
    rows: list[dict] = []
    try:
        if not nupkg.exists():
            url = f"https://community.chocolatey.org/api/v2/package/{urllib.parse.quote(pid)}/{urllib.parse.quote(ver)}"
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = resp.read()
            if len(data) < 1024 or len(data) > 200 * 1024 * 1024:
                return []
            nupkg.write_bytes(data)
        if extract.exists():
            shutil.rmtree(extract, ignore_errors=True)
        extract.mkdir(parents=True, exist_ok=True)
        p = subprocess.run([str(SEVENZIP), "x", "-y", f"-o{extract}", str(nupkg)],
                           capture_output=True, timeout=180)
        if p.returncode != 0:
            return []
        for path in extract.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in EXTS:
                continue
            if path.stat().st_size < 1024:
                continue
            ok = is_pe(path) if path.suffix.lower() == ".exe" else is_container(path)
            if not ok:
                continue
            sha = sha256_file(path)
            if sha in known_set:
                continue
            RAW.mkdir(parents=True, exist_ok=True)
            keep = RAW / f"{sha}{path.suffix.lower()}"
            if not keep.exists():
                shutil.copy2(path, keep)
            rows.append({
                "sha256": sha, "label": 0, "size": keep.stat().st_size,
                "family": "benign", "kind": "file", "locator": str(keep),
                "bucket": "third_installer" if path.suffix.lower() != ".exe" else "third_exe",
                "origin": "choco", "package": pid,
            })
    except Exception:
        return rows
    finally:
        shutil.rmtree(extract, ignore_errors=True)
        try:
            nupkg.unlink()
        except OSError:
            pass
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=200)
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()
    TMP.mkdir(parents=True, exist_ok=True)
    known_set = known()
    print(f"[known] {len(known_set)}", flush=True)
    ids = fetch_ids(args.limit)
    print(f"[feed] {len(ids)} packages", flush=True)
    t0 = time.time()
    rows: list[dict] = []
    seen: set[str] = set()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(one, pkg, TMP, known_set): pkg for pkg in ids}
        for i, fut in enumerate(as_completed(futs), 1):
            for r in fut.result():
                if r["sha256"] not in seen:
                    seen.add(r["sha256"]); rows.append(r)
            if i % 20 == 0 or i == len(ids):
                print(f"[pkg] {i}/{len(ids)} new={len(rows)} {time.time()-t0:.0f}s", flush=True)
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin", "package"]
    with OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader(); w.writerows(rows)
    report = {
        "packages": len(ids), "new": len(rows),
        "buckets": dict(Counter(r["bucket"] for r in rows)),
        "seconds": round(time.time() - t0, 1), "out": str(OUT),
    }
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
