#!/usr/bin/env python
"""wave6 GitHub 静态样本采集（只下载 / 解压 / 静态解析，绝不执行样本）。

来源（均为公开研究仓库，样本仅用于本地静态研究，不重分发）：
    Da2dalus/The-MALWARE-Repo      master，Ransomware/Stealer/Trojan/... 下的 exe/dll
    Endermanch/MalwareDatabase     master，zip/7z（常用密码 infected），含 modern/
    ytisf/theZoo                   master，malware/Binaries/*.zip（按需，可选）

产出：
    data/raw/wave6/<family>/<sha256前12位>_<原名>   真实文件
    data/corpus/manifest_wave6.csv                   列：sha256,label,size,family,kind,locator,timestamp,source
    data/raw/wave6/_meta/harvest_report.json         下载状态码 / 失败清单 / 统计
    docs/SAMPLES6.md                                 由 --report 读取 report 后人工撰写

安全约束：脚本里没有任何 exec/subprocess 执行样本的路径；7z/zip 只用
zipfile / py7zr 解压到临时目录，读完即删。

用法：
    .venv\\Scripts\\python.exe tools\\harvest_github.py malware --dry-run
    .venv\\Scripts\\python.exe tools\\harvest_github.py malware
    .venv\\Scripts\\python.exe tools\\harvest_github.py benign
    .venv\\Scripts\\python.exe tools\\harvest_github.py verify
    .venv\\Scripts\\python.exe tools\\harvest_github.py all
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from collections import Counter
from pathlib import Path
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.features.utils import looks_like_pe  # noqa: E402

WAVE_DIR = ROOT / "data" / "raw" / "wave6"
META_DIR = WAVE_DIR / "_meta"
DOWNLOAD_DIR = WAVE_DIR / "_downloads"
OUT_MANIFEST = ROOT / "data" / "corpus" / "manifest_wave6.csv"
MAIN_MANIFEST = ROOT / "data" / "corpus" / "manifest.csv"
EXTRA_MANIFEST = ROOT / "data" / "corpus" / "manifest_extra.csv"
REPORT_PATH = META_DIR / "harvest_report.json"
DOCS_PATH = ROOT / "docs" / "SAMPLES6.md"

USER_AGENT = "dreamav-research-wave6/1.0 (static corpus study; samples are never executed)"
COLUMNS = [
    "sha256", "label", "size", "family", "kind", "locator", "timestamp", "source",
]
PE_EXT = {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".com", ".drv", ".efi"}
SCRIPT_EXT = {".vbs", ".js", ".bat", ".ps1", ".hta", ".cmd", ".wsf", ".jse"}
ARCHIVE_EXT = {".zip", ".7z"}
# 玩笑程序不是恶意软件，标 label=1 会直接污染分类器：整类排除并计数。
EXCLUDED_TOP = {"joke", "jokes"}
MAX_ENTRY_BYTES = 64 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024
# Endermanch/MalwareDatabase README 明确写密码是 mysubsarethebest；
# ytisf/theZoo 约定 infected。两个都试，避免把「密码不对」误报成「样本损坏」。
ZIP_PASSWORDS = (None, b"infected", b"mysubsarethebest")
SEVENZIP_PASSWORDS = (None, "infected", "mysubsarethebest")

REPOS = {
    "da2dalus": ("Da2dalus/The-MALWARE-Repo", "master"),
    "malwaredb": ("Endermanch/MalwareDatabase", "master"),
    "thezoo": ("ytisf/theZoo", "master"),
}

GB = 1024 ** 3
MB = 1024 ** 2


# ------------------------------------------------------------------ HTTP 基础
def _request(url: str, timeout: int, extra_headers: dict | None = None):
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if extra_headers:
        headers.update(extra_headers)
    req = urlrequest.Request(url, headers=headers)
    return urlrequest.urlopen(req, timeout=timeout)


def http_get_json(url: str, timeout: int = 120, retries: int = 2) -> dict:
    last: Exception | None = None
    for attempt in range(retries + 1):
        try:
            with _request(url, timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urlerror.HTTPError, urlerror.URLError, TimeoutError, OSError, ValueError) as exc:
            last = exc
            if attempt < retries:
                time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"GET {url} 失败: {type(last).__name__}: {last}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _fetch_known_size(url: str, part: Path, expected: int, timeout: int) -> int:
    """按 1MiB 闭区间 Range 分块下载到 part；返回最后 HTTP 状态。

    实测本机代理对 open-ended Range / 无 Range 的大文件会长时间不给响应，
    但对 ``bytes=a-b`` 闭区间稳定返回 206，因此大文件必须分块取。
    """
    last_status = 0
    while True:
        have = part.stat().st_size if part.exists() else 0
        if have >= expected:
            return 206
        end = min(expected - 1, have + CHUNK_BYTES - 1)
        headers = {"Range": f"bytes={have}-{end}"}
        try:
            with _request(url, timeout, headers) as resp:
                last_status = resp.status
                if resp.status == 200:
                    mode = "wb"
                    if part.exists():
                        part.unlink()
                else:
                    mode = "ab" if have else "wb"
                with part.open(mode) as fh:
                    while True:
                        chunk = resp.read(1 << 20)
                        if not chunk:
                            break
                        fh.write(chunk)
                if resp.status == 200:
                    return 200
        except urlerror.HTTPError as exc:
            if exc.code == 416 and part.exists() and part.stat().st_size >= expected:
                return 206
            raise


def download_file(
    url: str,
    dest: Path,
    expected_size: int | None,
    retries: int,
    timeout: int,
    log: list,
) -> dict:
    """带 .part 断点续传与重试的下载；返回 {status, attempts, bytes}。"""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    if dest.exists() and expected_size and dest.stat().st_size == expected_size:
        return {"status": "cached", "attempts": 0, "bytes": expected_size}

    attempts = 0
    status = "error"
    while attempts <= retries:
        attempts += 1
        try:
            if expected_size:
                resp_status = _fetch_known_size(url, part, expected_size, timeout)
            else:
                with _request(url, timeout, None) as resp:
                    resp_status = resp.status
                    if part.exists():
                        part.unlink()
                    with part.open("wb") as fh:
                        while True:
                            chunk = resp.read(1 << 20)
                            if not chunk:
                                break
                            fh.write(chunk)
            size = part.stat().st_size if part.exists() else 0
            if expected_size is not None and size != expected_size:
                part.unlink(missing_ok=True)
                raise OSError(f"size mismatch: got {size}, want {expected_size}")
            os.replace(part, dest)
            log.append({"url": url, "status": "ok", "http": resp_status,
                        "attempts": attempts, "bytes": size})
            return {"status": "ok", "attempts": attempts, "bytes": size}
        except urlerror.HTTPError as exc:
            status = f"http_{exc.code}"
            log.append({"url": url, "status": status, "attempts": attempts, "error": str(exc)})
            if exc.code in (404, 410):
                break
            if exc.code in (403, 429):
                # GitHub 限流：退避更久，仍然只重试 args.retries 次
                time.sleep(15 * attempts)
        except (urlerror.URLError, TimeoutError, OSError) as exc:
            status = f"error_{type(exc).__name__}"
            log.append({"url": url, "status": status, "attempts": attempts, "error": str(exc)})
        if attempts <= retries:
            time.sleep(2 * attempts)
    return {"status": status, "attempts": attempts, "bytes": part.stat().st_size if part.exists() else 0}


# ------------------------------------------------------------------ 树缓存
def load_tree(slug: str, force: bool = False) -> list[dict]:
    cache = META_DIR / f"{slug}_tree.json"
    if cache.exists() and not force:
        data = json.loads(cache.read_text(encoding="utf-8"))
    else:
        repo, ref = REPOS[slug]
        url = f"https://api.github.com/repos/{repo}/git/trees/{ref}?recursive=1"
        data = http_get_json(url)
        META_DIR.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    if data.get("truncated"):
        raise RuntimeError(f"{slug} tree 被截断，需要改用分页 API")
    return [t for t in data.get("tree", []) if t.get("type") == "blob"]


def raw_url(repo: str, ref: str, path: str) -> str:
    quoted = urlparse.quote(path, safe="/")
    return f"https://raw.githubusercontent.com/{repo}/{ref}/{quoted}"


# ------------------------------------------------------------------ 静态解析
def pe_meta_bytes(data: bytes) -> dict:
    out = {
        "is_pe": looks_like_pe(data),
        "timestamp": "",
        "timestamp_raw": 0,
        "is_dll": False,
        "machine": "",
        "pe_error": "",
    }
    if not out["is_pe"]:
        return out
    import pefile

    try:
        pe = pefile.PE(data=data, fast_load=True)
        try:
            ts = int(pe.FILE_HEADER.TimeDateStamp)
            out["timestamp_raw"] = ts
            out["is_dll"] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
            out["machine"] = hex(pe.FILE_HEADER.Machine)
            if 315532800 <= ts <= 2082758400:  # 1980-01-01 .. 2036-01-01，超出视为伪造
                out["timestamp"] = dt.datetime.fromtimestamp(
                    ts, tz=dt.timezone.utc
                ).strftime("%Y-%m-%dT%H:%M:%SZ")
        finally:
            pe.close()
    except Exception as exc:  # noqa: BLE001
        out["pe_error"] = f"{type(exc).__name__}: {exc}"
    return out


def pe_meta_file(path: Path) -> dict:
    # 只读头部 4MiB：PE 头/时间戳都在最前面；大型安装包不整体读入内存。
    try:
        with path.open("rb") as fh:
            head = fh.read(4 * MB)
    except OSError:
        return {"is_pe": False, "timestamp": "", "timestamp_raw": 0, "is_dll": False}
    return pe_meta_bytes(head)


def safe_name(name: str, limit: int = 90) -> str:
    name = Path(name).name
    clean = re.sub(r"[^0-9A-Za-z._\u4e00-\u9fff-]+", "_", name).strip("._")
    return (clean[:limit] or "sample")


def safe_family(family: str) -> str:
    clean = re.sub(r"[^0-9A-Za-z._\u4e00-\u9fff-]+", "_", family).strip("._")
    return (clean[:70] or "unknown")


def source_key(source: str) -> str:
    parts = source.split(":", 2)
    if parts[0] == "github" and len(parts) >= 3:
        return parts[1].split("@")[0]
    if parts[0] == "official":
        return "official:" + (parts[1] if len(parts) > 1 else "?")
    return parts[0]


def kind_for_pe(ext: str, meta: dict) -> str:
    ext = ext.lower()
    if ext == ".dll" or meta.get("is_dll"):
        return "dll"
    if ext in PE_EXT:
        return "exe"
    return "pe"


# ------------------------------------------------------------------ 采集器
class Collector:
    def __init__(self, limit: int, fresh: bool):
        self.limit = limit
        self.lock = threading.RLock()
        self.rows: list[dict] = []
        self.done_sources: set[str] = set()
        self.wave_shas: set[str] = set()
        self.main_shas: set[str] = set()
        self.extra_shas: set[str] = set()
        self.dup_main = 0
        self.dup_extra = 0
        self.dup_wave = 0
        self.too_small = 0
        self.skipped_non_pe = 0
        self.write_errors: list[str] = []
        self.family_counts: Counter = Counter()
        self.source_counts: Counter = Counter()
        self.kind_counts: Counter = Counter()
        self.per_archive: Counter = Counter()
        self.download_log: list[dict] = []
        self.failures: list[dict] = []
        self.failure_counts: Counter = Counter()
        self.progress_done = 0
        self.progress_total = 0
        self._load_known(fresh)

    def record_failure(self, stage: str, reason: str, **extra) -> None:
        with self.lock:
            self.failure_counts[f"{stage}:{reason}"] += 1
            if len(self.failures) < 400:
                self.failures.append({"stage": stage, "reason": reason, **extra})

    def bump_progress(self, label: str = "", every: int = 10) -> None:
        with self.lock:
            self.progress_done += 1
            done = self.progress_done
            total = self.progress_total
        if done % every == 0 or done == total:
            print(f"[progress] {label} {done}/{total} 已入库 {self.accepted}", flush=True)

    def _load_known(self, fresh: bool) -> None:
        for path, target in ((MAIN_MANIFEST, self.main_shas), (EXTRA_MANIFEST, self.extra_shas)):
            if not path.exists():
                continue
            with path.open("r", newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    sha = (row.get("sha256") or "").strip().lower()
                    if sha:
                        target.add(sha)
        if OUT_MANIFEST.exists() and not fresh:
            with OUT_MANIFEST.open("r", newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    sha = (row.get("sha256") or "").strip().lower()
                    if not sha:
                        continue
                    self.rows.append({c: row.get(c, "") for c in COLUMNS})
                    self.wave_shas.add(sha)
                    self.done_sources.add(row.get("source", ""))
                    self.family_counts[row.get("family", "unknown")] += 1
                    self.source_counts[row.get("source", "?")] += 1
                    self.kind_counts[row.get("kind", "?")] += 1

    @property
    def accepted(self) -> int:
        return len(self.rows)

    def _classify_duplicate(self, sha: str) -> str | None:
        if sha in self.main_shas:
            self.dup_main += 1
            return "dup_main_manifest"
        if sha in self.extra_shas:
            self.dup_extra += 1
            return "dup_extra_manifest"
        if sha in self.wave_shas:
            self.dup_wave += 1
            return "dup_wave6"
        return None

    def accept_bytes(
        self,
        data: bytes,
        family: str,
        kind: str,
        source: str,
        name: str,
        label: int = 1,
        timestamp: str = "",
        filetype: str = "",
    ) -> dict | None:
        if len(data) < 512:
            with self.lock:
                self.too_small += 1
            return None
        sha = hashlib.sha256(data).hexdigest()
        fam = safe_family(family)
        dest_dir = WAVE_DIR / fam
        dest = dest_dir / f"{sha[:12]}_{safe_name(name)}"
        with self.lock:
            if source in self.done_sources:
                return None
            dup = self._classify_duplicate(sha)
            if dup:
                self.record_failure("dedupe", dup, sha256=sha, source=source)
                return None
            if self.accepted >= self.limit:
                self.record_failure("limit", "limit_reached", sha256=sha, source=source)
                return None
            # 先占位，防止并发线程重复入库
            self.wave_shas.add(sha)
            self.done_sources.add(source)
            self.rows.append({})  # 占位，下面填充
            slot = len(self.rows) - 1
        try:
            dest_dir.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(dest.name + ".part")
            tmp.write_bytes(data)
            os.replace(tmp, dest)
            actual = sha256_file(dest)
            if actual != sha:
                raise OSError(f"写盘后 sha256 不一致: {actual} != {sha}")
        except OSError as exc:
            with self.lock:
                self.rows[slot] = None  # type: ignore[assignment]
                self.wave_shas.discard(sha)
                self.done_sources.discard(source)
                self.write_errors.append(f"{dest}: {exc}")
            return None
        row = {
            "sha256": sha,
            "label": str(label),
            "size": str(len(data)),
            "family": fam,
            "kind": kind,
            "locator": str(dest.resolve()),
            "timestamp": timestamp,
            "source": source,
        }
        with self.lock:
            self.rows[slot] = row
            self.family_counts[fam] += 1
            self.source_counts[source_key(source)] += 1
            self.kind_counts[kind] += 1
        return row

    def accept_bytes_auto_pe(self, data: bytes, family: str, source: str, name: str) -> dict | None:
        meta = pe_meta_bytes(data)
        if not meta["is_pe"]:
            return None
        return self.accept_bytes(
            data,
            family,
            kind_for_pe(Path(name).suffix, meta),
            source,
            name,
            label=1,
            timestamp=meta["timestamp"],
        )

    def accept_existing_file(
        self,
        path: Path,
        family: str,
        kind: str,
        source: str,
        label: int,
        move: bool = True,
        timestamp: str = "",
    ) -> dict | None:
        size = path.stat().st_size
        sha = sha256_file(path)
        fam = safe_family(family)
        dest_dir = WAVE_DIR / fam
        dest = dest_dir / f"{sha[:12]}_{safe_name(path.name)}"
        with self.lock:
            dup = self._classify_duplicate(sha)
            if dup:
                self.record_failure("dedupe", dup, sha256=sha, source=source)
                return None
            if self.accepted >= self.limit:
                self.record_failure("limit", "limit_reached", sha256=sha, source=source)
                return None
            self.wave_shas.add(sha)
            self.done_sources.add(source)
            self.rows.append({})  # type: ignore[arg-type]
            slot = len(self.rows) - 1
        try:
            dest_dir.mkdir(parents=True, exist_ok=True)
            if move:
                tmp = dest.with_name(dest.name + ".part")
                shutil.move(str(path), str(tmp))
                os.replace(tmp, dest)
            else:
                shutil.copy2(path, dest)
            actual = sha256_file(dest)
            if actual != sha:
                raise OSError(f"写盘后 sha256 不一致: {actual} != {sha}")
        except OSError as exc:
            with self.lock:
                self.rows[slot] = None  # type: ignore[assignment]
                self.wave_shas.discard(sha)
                self.done_sources.discard(source)
                self.write_errors.append(f"{dest}: {exc}")
            return None
        row = {
            "sha256": sha,
            "label": str(label),
            "size": str(size),
            "family": fam,
            "kind": kind,
            "locator": str(dest.resolve()),
            "timestamp": timestamp,
            "source": source,
        }
        with self.lock:
            self.rows[slot] = row
            self.family_counts[fam] += 1
            self.source_counts[source_key(source)] += 1
            self.kind_counts[kind] += 1
        return row

    def final_rows(self) -> list[dict]:
        return [r for r in self.rows if r]

    def write_manifest(self) -> None:
        OUT_MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        rows = sorted(self.final_rows(), key=lambda r: (r["family"], r["sha256"]))
        tmp = OUT_MANIFEST.with_name(OUT_MANIFEST.name + ".part")
        with tmp.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
        os.replace(tmp, OUT_MANIFEST)


# ------------------------------------------------------------------ 解压
def iter_zip_entries(path: Path, max_entry: int = MAX_ENTRY_BYTES):
    """逐条读取 zip 条目（ZipCrypto 用密码 infected），不落盘。"""
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size <= 0 or info.file_size > max_entry:
                continue
            data = None
            last_exc: Exception | None = None
            for pwd in ZIP_PASSWORDS:
                try:
                    with zf.open(info, pwd=pwd) as fh:
                        data = fh.read()
                    break
                except (RuntimeError, NotImplementedError) as exc:  # 加密/不支持
                    last_exc = exc
            if data is None:
                raise RuntimeError(f"无法解压条目 {info.filename}: {last_exc}")
            yield info.filename, data


def iter_zip_entries_soft(path: Path):
    """逐条读取 zip；单条失败记录后继续，返回 (name, data, error)。"""
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size <= 0 or info.file_size > MAX_ENTRY_BYTES:
                continue
            data = None
            err = ""
            for pwd in ZIP_PASSWORDS:
                try:
                    with zf.open(info, pwd=pwd) as fh:
                        data = fh.read()
                    break
                except (RuntimeError, NotImplementedError) as exc:
                    err = f"{type(exc).__name__}: {exc}"
            yield info.filename, data, err


def iter_7z_entries(path: Path, workdir: Path):
    """py7zr 解压到临时目录后逐条读取（读完由调用方删除目录）。"""
    import py7zr

    errors: list[str] = []
    for pwd in SEVENZIP_PASSWORDS:
        try:
            target = workdir / (hashlib.sha256(str(path).encode()).hexdigest()[:10] + ("_pwd" if pwd else ""))
            target.mkdir(parents=True, exist_ok=True)
            with py7zr.SevenZipFile(path, "r", password=pwd) as zf:
                zf.extractall(path=str(target))
            files = [p for p in target.rglob("*") if p.is_file()]
            out = []
            for p in files:
                rel = p.relative_to(target).as_posix()
                if p.stat().st_size <= MAX_ENTRY_BYTES:
                    out.append((rel, p.read_bytes()))
            return out, errors
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{type(exc).__name__}: {exc}")
    return [], errors


# ------------------------------------------------------------------ Da2dalus
def harvest_da2dalus(c: Collector, args, report: dict) -> None:
    repo, ref = REPOS["da2dalus"]
    blobs = load_tree("da2dalus")
    items = []
    skipped = Counter()
    for b in blobs:
        path = b["path"]
        parts = path.split("/")
        top = parts[0] if len(parts) > 1 else ""
        ext = Path(path).suffix.lower()
        if top.lower() in EXCLUDED_TOP:
            skipped["joke_category"] += 1
            continue
        if ext in (".exe", ".dll"):
            if b["size"] > args.max_mb * MB:
                skipped["too_large"] += 1
                continue
            items.append({"path": path, "size": b["size"], "kind": "pe", "top": top})
        elif ext in SCRIPT_EXT:
            if b["size"] > args.max_script_mb * MB:
                skipped["script_too_large"] += 1
                continue
            items.append({"path": path, "size": b["size"], "kind": "script", "top": top})
        else:
            skipped[f"ext_{ext or 'none'}"] += 1
    items.sort(key=lambda x: x["size"])
    report["da2dalus"] = {
        "repo": f"{repo}@{ref}",
        "candidates": len(items),
        "pe_candidates": sum(1 for i in items if i["kind"] == "pe"),
        "script_candidates": sum(1 for i in items if i["kind"] == "script"),
        "skipped": dict(skipped),
    }
    if args.dry_run:
        total = sum(i["size"] for i in items)
        print(f"[dry-run] Da2dalus: {len(items)} 个候选 / {total / MB:.1f} MiB")
        for i in items[:20]:
            print(f"  {i['size']:>9} {i['path']}")
        if len(items) > 20:
            print(f"  ... 其余 {len(items) - 20} 个")
        return

    def work(item):
        source = f"github:{repo}@{ref}:{item['path']}"
        if source in c.done_sources:
            # 断点续跑：已入库的 source 不再下载（避免重复下载几十 MiB）
            c.bump_progress("da2dalus")
            return None
        try:
            url = raw_url(repo, ref, item["path"])
            local = DOWNLOAD_DIR / "da2dalus" / item["path"]
            res = download_file(url, local, item["size"], args.retries, args.timeout, c.download_log)
            if res["status"] not in ("ok", "cached"):
                c.record_failure("download", res["status"], url=url, source=source)
                return None
            data = local.read_bytes()
            if item["kind"] == "script":
                row = c.accept_bytes(
                    data,
                    f"Da2dalus.{item['top'] or 'root'}",
                    "script",
                    source,
                    Path(item["path"]).name,
                    label=1,
                )
            else:
                row = c.accept_bytes_auto_pe(
                    data,
                    f"Da2dalus.{item['top'] or 'root'}",
                    source,
                    Path(item["path"]).name,
                )
            if row:
                local.unlink(missing_ok=True)
            return row
        except Exception as exc:  # noqa: BLE001
            c.record_failure("da2dalus", f"{type(exc).__name__}", source=source, error=str(exc))
            return None
        finally:
            c.bump_progress("da2dalus")

    c.progress_done = 0
    c.progress_total = len(items)
    print(f"[da2dalus] 开始下载 {len(items)} 个候选 / {sum(i['size'] for i in items) / MB:.1f} MiB", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        list(pool.map(work, items))
    c.write_manifest()
    print(f"[da2dalus] 完成：清单已有 {c.accepted} 条（检查点已写盘）", flush=True)


# ------------------------------------------------------------------ MalwareDatabase
def harvest_malwaredb(c: Collector, args, report: dict) -> None:
    repo, ref = REPOS["malwaredb"]
    blobs = load_tree("malwaredb")
    archives = []
    skipped = Counter()
    for b in blobs:
        path = b["path"]
        top = path.split("/")[0] if "/" in path else "(root)"
        ext = Path(path).suffix.lower()
        if ext not in ARCHIVE_EXT:
            continue
        if top.lower() in EXCLUDED_TOP:
            skipped["joke_category"] += 1
            continue
        if b["size"] > args.max_archive_mb * MB:
            skipped["archive_too_large"] += 1
            continue
        archives.append({"path": path, "size": b["size"], "top": top, "ext": ext})
    # modern/ 优先（较新年代），其余按体积从小到大
    archives.sort(key=lambda x: (0 if x["top"] == "modern" else 1, x["size"]))
    if args.malwaredb_limit:
        archives = archives[: args.malwaredb_limit]
    report["malwaredb"] = {
        "repo": f"{repo}@{ref}",
        "archives": len(archives),
        "archive_mb": round(sum(a["size"] for a in archives) / MB, 1),
        "skipped": dict(skipped),
    }
    if args.dry_run:
        print(f"[dry-run] MalwareDatabase: {len(archives)} 个压缩包 / "
              f"{sum(a['size'] for a in archives) / MB:.1f} MiB")
        for a in archives[:20]:
            print(f"  {a['size']:>9} {a['path']}")
        if len(archives) > 20:
            print(f"  ... 其余 {len(archives) - 20} 个")
        return

    def work(arch):
        source_base = f"github:{repo}@{ref}:{arch['path']}"
        got = 0
        try:
            url = raw_url(repo, ref, arch["path"])
            local = DOWNLOAD_DIR / "malwaredb" / arch["path"]
            res = download_file(url, local, arch["size"], args.retries, args.timeout, c.download_log)
            if res["status"] not in ("ok", "cached"):
                c.record_failure("download", res["status"], url=url, source=source_base)
                return
            stem = Path(arch["path"]).stem
            family = f"MalwareDB.{stem}"
            if arch["ext"] == ".zip":
                for name, data, err in iter_zip_entries_soft(local):
                    if got >= args.per_archive:
                        break
                    if data is None:
                        c.record_failure("extract", err or "unknown", source=f"{source_base}!{name}")
                        continue
                    if looks_like_pe(data):
                        row = c.accept_bytes_auto_pe(data, family, f"{source_base}!{name}", Path(name).name)
                    else:
                        # fakescanner 包里混着 jquery/bootstrap/analytics 等正常网站 JS，
                        # 不能当恶意脚本入库（Da2dalus 的脚本才是恶意样本）。
                        with c.lock:
                            c.skipped_non_pe += 1
                        row = None
                    if row:
                        got += 1
            else:
                with tempfile.TemporaryDirectory(dir=str(META_DIR), prefix="7z_") as tmp:
                    entries, errs = iter_7z_entries(local, Path(tmp))
                for err in errs:
                    c.record_failure("extract7z", err, source=source_base)
                for name, data in entries:
                    if got >= args.per_archive:
                        break
                    if looks_like_pe(data):
                        row = c.accept_bytes_auto_pe(data, family, f"{source_base}!{name}", Path(name).name)
                    else:
                        with c.lock:
                            c.skipped_non_pe += 1
                        row = None
                    if row:
                        got += 1
        except Exception as exc:  # noqa: BLE001
            c.record_failure("archive", f"{type(exc).__name__}", source=source_base, error=str(exc))
        finally:
            c.bump_progress("malwaredb")

    c.progress_done = 0
    c.progress_total = len(archives)
    print(f"[malwaredb] 开始下载 {len(archives)} 个压缩包 / "
          f"{sum(a['size'] for a in archives) / MB:.1f} MiB", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        list(pool.map(work, archives))
    c.write_manifest()
    print(f"[malwaredb] 完成：清单已有 {c.accepted} 条（检查点已写盘）", flush=True)


# ------------------------------------------------------------------ theZoo（可选）
def harvest_thezoo(c: Collector, args, report: dict) -> None:
    repo, ref = REPOS["thezoo"]
    blobs = load_tree("thezoo")
    zips = [
        b for b in blobs
        if b["path"].lower().endswith(".zip")
        and "/Binaries/" in b["path"]
        and args.thezoo_min_kb * 1024 <= b["size"] <= args.thezoo_max_mb * MB
    ]
    zips.sort(key=lambda x: x["size"])
    zips = zips[: args.thezoo_limit]
    report["thezoo"] = {"repo": f"{repo}@{ref}", "archives": len(zips),
                       "archive_mb": round(sum(z["size"] for z in zips) / MB, 1)}
    if args.dry_run:
        print(f"[dry-run] theZoo: {len(zips)} 个压缩包 / {sum(z['size'] for z in zips) / MB:.1f} MiB")
        return

    def work(b):
        path = b["path"]
        url = raw_url(repo, ref, path)
        local = DOWNLOAD_DIR / "thezoo" / path
        res = download_file(url, local, b["size"], args.retries, args.timeout, c.download_log)
        if res["status"] not in ("ok", "cached"):
            with c.lock:
                c.failures.append({"stage": "download", "reason": res["status"], "url": url,
                                   "source": f"github:{repo}@{ref}:{path}"})
            return
        family = f"theZoo.{Path(path).stem}"
        source_base = f"github:{repo}@{ref}:{path}"
        got = 0
        try:
            for name, data, err in iter_zip_entries_soft(local):
                if got >= args.per_archive:
                    break
                if data is None:
                    with c.lock:
                        c.failures.append({"stage": "extract", "reason": err or "unknown",
                                           "source": f"{source_base}!{name}"})
                    continue
                if looks_like_pe(data):
                    row = c.accept_bytes_auto_pe(data, family, f"{source_base}!{name}", Path(name).name)
                elif Path(name).suffix.lower() in SCRIPT_EXT:
                    row = c.accept_bytes(data, family, "script", f"{source_base}!{name}", Path(name).name)
                else:
                    row = None
                if row:
                    got += 1
        except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
            with c.lock:
                c.failures.append({"stage": "archive", "reason": f"{type(exc).__name__}: {exc}",
                                   "source": source_base})

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        list(pool.map(work, zips))


# ------------------------------------------------------------------ 大型良性安装包
BENIGN_SPECS = [
    {
        "key": "chrome_msi",
        "name": "googlechromestandaloneenterprise64.msi",
        "url": "https://dl.google.com/tag/s/dl/chrome/install/googlechromestandaloneenterprise64.msi",
        "expected": 171634688,
        "vendor": "Google",
    },
    {
        "key": "wechat",
        "name": "WeChatSetup.exe",
        "url": "https://dldir1.qq.com/weixin/Windows/WeChatSetup.exe",
        "expected": 283125176,
        "vendor": "Tencent",
    },
    {
        "key": "docker_desktop",
        "name": "DockerDesktopInstaller.exe",
        "url": "https://desktop.docker.com/win/main/amd64/Docker%20Desktop%20Installer.exe",
        "expected": 623969712,
        "vendor": "Docker",
    },
    {
        "key": "obs",
        "release": "obsproject/obs-studio",
        "asset_re": r"Windows-x64-Installer\.exe$",
        "vendor": "OBS Project",
    },
]


def resolve_release_asset(slug: str, pattern: str, report: dict) -> dict | None:
    cache = META_DIR / f"release_{slug.replace('/', '_')}.json"
    data = None
    if cache.exists():
        data = json.loads(cache.read_text(encoding="utf-8"))
    else:
        try:
            data = http_get_json(f"https://api.github.com/repos/{slug}/releases/latest")
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            report["benign_failures"].append({"key": slug, "stage": "release_api",
                                              "error": f"{type(exc).__name__}: {exc}"})
            return None
    regex = re.compile(pattern)
    for asset in data.get("assets") or []:
        if regex.search(asset.get("name", "")):
            return {
                "name": asset["name"],
                "url": asset["browser_download_url"],
                "size": int(asset["size"]),
                "tag": data.get("tag_name", ""),
            }
    report["benign_failures"].append({"key": slug, "stage": "asset_match",
                                      "error": f"没有匹配 {pattern} 的资产"})
    return None


def find_signtool() -> Path | None:
    candidates = [
        Path(r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x64\signtool.exe"),
        Path(r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x86\signtool.exe"),
    ]
    for c in candidates:
        if c.exists():
            return c
    for base in (Path(r"C:\Program Files (x86)\Windows Kits\10\bin"), Path(r"C:\Program Files\Windows Kits\10\bin")):
        if base.exists():
            for c in base.rglob("x64/signtool.exe"):
                return c
    return None


def verify_signature(path: Path, report: dict) -> dict:
    result = {"file": str(path), "signtool": None, "powershell": None, "valid": False}
    signtool = find_signtool()
    if signtool:
        try:
            proc = subprocess.run(
                [str(signtool), "verify", "/pa", "/v", str(path)],
                capture_output=True, text=True, errors="replace", timeout=600,
                stdin=subprocess.DEVNULL,
            )
            out = (proc.stdout or "") + (proc.stderr or "")
            result["signtool"] = {
                "returncode": proc.returncode,
                "successfully_verified": "Successfully verified" in out,
                "tail": out.strip().splitlines()[-12:],
            }
            result["valid"] = proc.returncode == 0 and "Successfully verified" in out
        except Exception as exc:  # noqa: BLE001
            result["signtool"] = {"error": f"{type(exc).__name__}: {exc}"}
    try:
        cmd = (
            "$s=Get-AuthenticodeSignature -LiteralPath '" + str(path).replace("'", "''") + "';"
            "Write-Output ('STATUS=' + $s.Status);"
            "if ($s.SignerCertificate) { Write-Output ('SIGNER=' + $s.SignerCertificate.Subject) }"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True, text=True, errors="replace", timeout=300,
            stdin=subprocess.DEVNULL,
        )
        text = (proc.stdout or "") + (proc.stderr or "")
        status = ""
        signer = ""
        for line in text.splitlines():
            if line.startswith("STATUS="):
                status = line.split("=", 1)[1].strip()
            elif line.startswith("SIGNER="):
                signer = line.split("=", 1)[1].strip()
        result["powershell"] = {"status": status, "signer": signer, "returncode": proc.returncode}
        if status in ("Valid",):
            result["valid"] = True
    except Exception as exc:  # noqa: BLE001
        result["powershell"] = {"error": f"{type(exc).__name__}: {exc}"}
    report.setdefault("signature_checks", []).append(result)
    return result


def harvest_benign(c: Collector, args, report: dict) -> None:
    report.setdefault("benign_failures", [])
    report.setdefault("benign", [])
    resolved = []
    for spec in BENIGN_SPECS:
        if "release" in spec:
            asset = resolve_release_asset(spec["release"], spec["asset_re"], report)
            if not asset:
                continue
            resolved.append({**spec, **asset})
        else:
            resolved.append({**spec, "size": spec["expected"]})
    if args.dry_run:
        for item in resolved:
            print(f"[dry-run] benign {item['key']}: {item['size'] / MB:.1f} MiB {item['url']}")
        return

    for item in resolved:
        if len(report["benign"]) >= args.benign_limit:
            break
        if item["size"] < args.min_benign_mb * MB:
            report["benign_failures"].append({"key": item["key"], "stage": "size_gate",
                                              "error": f"size {item['size']} < {args.min_benign_mb} MiB"})
            continue
        local = DOWNLOAD_DIR / "benign" / safe_name(item["name"])
        res = download_file(item["url"], local, item["size"], args.retries, max(args.timeout, 900), c.download_log)
        if res["status"] not in ("ok", "cached"):
            report["benign_failures"].append({
                "key": item["key"], "stage": "download", "reason": res["status"],
                "url": item["url"], "expected_size": item["size"],
            })
            print(f"[benign] 下载失败 {item['key']}: {res['status']}")
            continue
        actual_size = local.stat().st_size
        if actual_size < args.min_benign_mb * MB:
            report["benign_failures"].append({
                "key": item["key"], "stage": "size_gate", "reason": "too_small",
                "size": actual_size, "url": item["url"],
            })
            local.unlink(missing_ok=True)
            continue
        sig = verify_signature(local, report)
        if not sig["valid"]:
            report["benign_failures"].append({
                "key": item["key"], "stage": "signature", "reason": "invalid_or_unverified",
                "url": item["url"], "signature": sig,
            })
            print(f"[benign] 签名未通过 {item['key']}: {sig}")
            continue
        ts = ""
        if local.suffix.lower() in PE_EXT:
            meta = pe_meta_file(local)
            ts = meta.get("timestamp", "")
        source = f"official:{item['vendor']}:{item['url']}"
        row = c.accept_existing_file(
            local, "benign", "installer", source, label=0, move=True, timestamp=ts
        )
        if row:
            report["benign"].append({
                "key": item["key"], "name": item["name"], "size": actual_size,
                "url": item["url"], "sha256": row["sha256"], "signature": sig,
                "timestamp": ts,
            })
            print(f"[benign] 入库 {item['key']} {actual_size / MB:.1f} MiB sha={row['sha256'][:12]}")
        else:
            report["benign_failures"].append({
                "key": item["key"], "stage": "ingest", "reason": "rejected",
                "url": item["url"],
            })


# ------------------------------------------------------------------ 主流程
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="wave6 GitHub 静态样本采集（绝不执行样本）")
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("malware", "benign", "all", "verify"):
        sp = sub.add_parser(name)
        sp.add_argument("--dry-run", action="store_true", help="只打印计划，不联网下载")
        sp.add_argument("--limit", type=int, default=320, help="恶意入库上限（默认 320）")
        sp.add_argument("--benign-limit", type=int, default=4, help="大型良性安装包上限")
        sp.add_argument("--min-benign-mb", type=int, default=100, help="良性安装包最小体积")
        sp.add_argument("--max-mb", type=float, default=8.0, help="单文件恶意样本体积上限（MiB）")
        sp.add_argument("--max-script-mb", type=float, default=1.0, help="脚本体积上限（MiB）")
        sp.add_argument("--max-archive-mb", type=float, default=24.0, help="压缩包体积上限（MiB）")
        sp.add_argument("--per-archive", type=int, default=12, help="单个压缩包最多入库样本数")
        sp.add_argument("--malwaredb-limit", type=int, default=0,
                        help="MalwareDatabase 最多处理多少个压缩包（0=全部；modern/ 优先）")
        sp.add_argument("--jobs", type=int, default=3, help="下载并发（默认 3）")
        sp.add_argument("--retries", type=int, default=2, help="失败重试次数（默认 2）")
        sp.add_argument("--timeout", type=int, default=120, help="单次请求超时秒数")
        sp.add_argument("--fresh", action="store_true", help="忽略已有 manifest_wave6.csv 重新采集")
        sp.add_argument("--include-thezoo", action="store_true", help="追加 theZoo 小压缩包")
        sp.add_argument("--thezoo-limit", type=int, default=40)
        sp.add_argument("--thezoo-min-kb", type=int, default=10)
        sp.add_argument("--thezoo-max-mb", type=float, default=3.0)
    return p


def cmd_malware(args) -> int:
    c = Collector(limit=args.limit, fresh=args.fresh)
    report = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "mode": "malware",
        "config": vars(args),
        "known_main_manifest": len(c.main_shas),
        "known_extra_manifest": len(c.extra_shas),
        "resumed_rows": len(c.rows),
    }
    harvest_da2dalus(c, args, report)
    harvest_malwaredb(c, args, report)
    if args.include_thezoo:
        harvest_thezoo(c, args, report)
    if args.dry_run:
        return 0
    c.write_manifest()
    report.update({
        "rows_total": c.accepted,
        "label_counts": dict(Counter(r["label"] for r in c.final_rows())),
        "kind_counts": dict(c.kind_counts),
        "family_counts": dict(c.family_counts.most_common()),
        "families": len(c.family_counts),
        "duplicates": {
            "main_manifest": c.dup_main,
            "extra_manifest": c.dup_extra,
            "wave6": c.dup_wave,
        },
        "too_small": c.too_small,
        "skipped_non_pe": c.skipped_non_pe,
        "write_errors": c.write_errors,
        "failures": c.failures,
        "downloads": c.download_log,
        "years": dict(sorted(Counter(
            r["timestamp"][:4] for r in c.final_rows() if r["timestamp"]
        ).items())),
        "pe_rows": sum(1 for r in c.final_rows() if looks_like_kind(r["kind"])),
    })
    META_DIR.mkdir(parents=True, exist_ok=True)
    tmp = REPORT_PATH.with_name(REPORT_PATH.name + ".part")
    tmp.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, REPORT_PATH)
    print(f"[wave6] 恶意样本 {c.accepted} 条 / 家族 {len(c.family_counts)} 个")
    print(f"[wave6] 重复: 主清单 {c.dup_main} / extra {c.dup_extra} / wave6 {c.dup_wave}")
    print(f"[wave6] manifest -> {OUT_MANIFEST}")
    print(f"[wave6] report   -> {REPORT_PATH}")
    return 0


def looks_like_kind(kind: str) -> bool:
    return kind in ("exe", "dll", "pe")


def cmd_benign(args) -> int:
    if REPORT_PATH.exists():
        report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    else:
        report = {"generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
    report["mode"] = report.get("mode", "") + "+benign" if report.get("mode") else "benign"
    report["config_benign"] = vars(args)
    c = Collector(limit=10_000, fresh=args.fresh)
    previous_dups = dict(report.get("duplicates") or {})
    harvest_benign(c, args, report)
    if not args.dry_run:
        c.write_manifest()
        report["rows_total"] = c.accepted
        report["benign_count"] = sum(1 for r in c.final_rows() if r["label"] == "0")
        merged_dups = {
            "main_manifest": c.dup_main,
            "extra_manifest": c.dup_extra,
            "wave6": c.dup_wave,
        }
        for key, value in previous_dups.items():
            merged_dups[key] = int(merged_dups.get(key, 0)) + int(value or 0)
        report["duplicates"] = merged_dups
        report["years"] = dict(sorted(Counter(
            r["timestamp"][:4] for r in c.final_rows() if r["timestamp"]
        ).items()))
    META_DIR.mkdir(parents=True, exist_ok=True)
    tmp = REPORT_PATH.with_name(REPORT_PATH.name + ".part")
    tmp.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, REPORT_PATH)
    print(f"[wave6] 大型良性安装包 {len(report.get('benign', []))} 个")
    return 0


def cmd_verify(args) -> int:
    from dreamav.data.corpus import load_manifest

    samples = load_manifest(OUT_MANIFEST)
    main_shas = set()
    if MAIN_MANIFEST.exists():
        with MAIN_MANIFEST.open("r", newline="", encoding="utf-8") as fh:
            main_shas = {(r.get("sha256") or "").strip().lower() for r in csv.DictReader(fh)}
    bad: list[dict] = []
    sizes = 0
    for s in samples:
        path = Path(s.locator)
        if not path.exists():
            bad.append({"sha256": s.sha256, "error": "missing", "locator": s.locator})
            continue
        actual_size = path.stat().st_size
        if actual_size != s.size:
            bad.append({"sha256": s.sha256, "error": f"size {actual_size} != {s.size}", "locator": s.locator})
        if sha256_file(path) != s.sha256:
            bad.append({"sha256": s.sha256, "error": "sha256 mismatch", "locator": s.locator})
        sizes += actual_size
    overlap = [s.sha256 for s in samples if s.sha256.lower() in main_shas]
    labels = Counter(s.label for s in samples)
    kinds = Counter(s.kind for s in samples)
    families = Counter(s.family for s in samples if s.label == 1)
    timestamps = {}
    with OUT_MANIFEST.open("r", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            timestamps[row["sha256"]] = row.get("timestamp", "")
    years = Counter(ts[:4] for ts in timestamps.values() if ts)
    print(f"[verify] load_manifest 读取 {len(samples)} 条（{sizes / MB:.1f} MiB）")
    print(f"[verify] label: 恶意 {labels.get(1, 0)} / 良性 {labels.get(0, 0)}")
    print(f"[verify] kind: {dict(kinds)}")
    print(f"[verify] 家族 {len(families)} 个；恶意家族前 15: {families.most_common(15)}")
    print(f"[verify] 编译年份分布: {dict(sorted(years.items()))}")
    print(f"[verify] 2024-2026 样本: {sum(years.get(y, 0) for y in ('2024', '2025', '2026'))}")
    print(f"[verify] 与 manifest.csv 重叠: {len(overlap)}")
    print(f"[verify] locator/sha256 复核失败: {len(bad)}")
    if bad:
        for b in bad[:10]:
            print(f"  BAD {b}")
    return 0 if not bad and not overlap else 1


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    args = build_parser().parse_args()
    if args.command == "malware":
        return cmd_malware(args)
    if args.command == "benign":
        return cmd_benign(args)
    if args.command == "verify":
        return cmd_verify(args)
    if args.command == "all":
        rc = cmd_malware(args)
        if rc:
            return rc
        return cmd_benign(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
