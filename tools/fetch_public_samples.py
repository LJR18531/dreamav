"""公开源恶意样本采集器（V5）。

用法：
    python tools/fetch_public_samples.py --source thezoo --limit 300 --dry-run
    python tools/fetch_public_samples.py --source thezoo --limit 300 --budget-mb 600
    python tools/fetch_public_samples.py --source github --repo Pyran1/MalwareDatabase --limit 1700
    python tools/fetch_public_samples.py --source mb --limit 100        # 需要 MB_AUTH_KEY

安全约定（重要）：
- **绝不执行任何样本**，只做下载 / 内存解包 / 静态哈希 / 重新打包存储；
- 样本始终以 zip 形式落盘，``dreamav.data.corpus.read_sample`` 在内存中读取；
  下载到的嵌套压缩包在内存里解出 PE 后重新打包成我们自己的 zip，不落明文 exe；
- 单个样本上限 ``--max-sample-mb``（默认 32MB），超限只记录跳过；
- 网络失败重试 3 次并退避，最终失败如实写进报告，不编造样本。

来源：
- ``thezoo``  : GitHub ytisf/theZoo，加密包（密码 infected），按家族目录下载；
- ``github``  : 任意公开样本仓库（--repo），下载 PE blob 或嵌套 zip 中的 PE；
- ``mb``      : MalwareBazaar (abuse.ch) API。**自 2024 起必须带 Auth-Key**，
  从环境变量 ``MB_AUTH_KEY`` 读取；没有 key 时接口返回 401，本工具会明确报错退出，
  不会生成假数据。

每条记录都保存来源 URL 与 sha256，输出到 ``data/reports/harvest_v5_public_<source>.json``。
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

PROJECT = Path(r"E:\le\0Safe\my2dream")
RAW = PROJECT / "data" / "raw"
REPORTS = PROJECT / "data" / "reports"
MANIFEST = PROJECT / "data" / "corpus" / "manifest.csv"
EXTRA = PROJECT / "data" / "corpus" / "manifest_extra.csv"

UA = {"User-Agent": "dreamav-research/0.5 (static sample collection; no execution)"}
PE_SUFFIXES = {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".com", ".drv", ".efi"}
ARCHIVE_SUFFIXES = {".zip"}
PASSWORDS = (b"infected", b"123", b"malware", b"virus", b"123456", b"1")
# Pyran1/MalwareDatabase 里这些顶层目录装的是 Android/ELF/MacOS/脚本/文档，
# 下载下来必然找不到 PE，直接跳过省流量。
SKIP_TOP_DIRS = {
    ".apk", ".elf", "linux", "macos", "js", "sh", "webshell", ".rtf", "dos",
    "7z", ".iso", "log4j", "phishing",
}
RAW_GITHUB = "https://raw.githubusercontent.com/{repo}/{branch}/{path}"
MB_API = "https://mb-api.abuse.ch/api/v1/"

# GitHub raw 在本机网络被 RST（WinError 10054），实测可用的加速镜像：
# gh-proxy.com ~205KB/s、ghproxy.net ~38KB/s，直连 raw 不通。按顺序回退。
MIRRORS = [
    ("direct", ""),
    ("gh-proxy.com", "https://gh-proxy.com/"),
    ("ghproxy.net", "https://ghproxy.net/"),
]


def mirrored_urls(canonical: str) -> list[tuple[str, str]]:
    """返回 [(镜像名, 实际请求 URL)]，直连优先。"""
    out = [("direct", canonical)]
    for name, prefix in MIRRORS:
        if not prefix:
            continue
        out.append((name, prefix + canonical))
    return out



# ----------------------------------------------------------------- HTTP
def http_get(url: str, timeout: int = 90, retries: int = 3, headers: dict | None = None) -> bytes:
    last = ""
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={**UA, **(headers or {})})
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return response.read()
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
            last = f"{type(exc).__name__}: {exc}"
            if attempt < retries:
                time.sleep(1.5 * attempt)
    raise RuntimeError(f"下载失败（{retries} 次重试后）：{url} :: {last}")


def http_get_mirrored(canonical: str, timeout: int = 120, retries: int = 2,
                      allow_direct: bool = True) -> tuple[bytes, str, str]:
    """按镜像链下载，返回 (内容, 镜像名, 实际 URL)。直连失败自动换镜像。"""
    errors: list[str] = []
    for name, url in mirrored_urls(canonical):
        if name == "direct" and not allow_direct:
            continue
        try:
            return http_get(url, timeout=timeout, retries=retries), name, url
        except RuntimeError as exc:
            errors.append(f"{name}: {exc}")
    raise RuntimeError("所有镜像都失败：" + " | ".join(errors[:4]))


def http_json(url: str, timeout: int = 60, retries: int = 3) -> dict:
    return json.loads(http_get(url, timeout=timeout, retries=retries).decode("utf-8", "replace"))


def http_post(url: str, data: dict, headers: dict | None = None, timeout: int = 90,
              retries: int = 3) -> bytes:
    body = urllib.parse.urlencode(data).encode()
    last = ""
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, data=body, headers={**UA, **(headers or {})})
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            last = f"HTTP {exc.code}: {exc.reason}"
            # 401/403 = 认证问题，重试没有意义
            if exc.code in (401, 403):
                raise RuntimeError(f"认证失败 {exc.code}：{url}（abuse.ch 自 2024 起要求 Auth-Key）")
            if attempt < retries:
                time.sleep(1.5 * attempt)
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
            last = f"{type(exc).__name__}: {exc}"
            if attempt < retries:
                time.sleep(1.5 * attempt)
    raise RuntimeError(f"请求失败（{retries} 次重试后）：{url} :: {last}")


# ----------------------------------------------------------------- 工具
def looks_like_pe(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    off = int.from_bytes(data[0x3C:0x40], "little")
    return 0 < off < len(data) - 4 and data[off:off + 4] == b"PE\0\0"


def read_zip_entry(zf: zipfile.ZipFile, name: str) -> bytes:
    try:
        with zf.open(name) as fh:
            return fh.read()
    except RuntimeError:
        for pwd in PASSWORDS:
            try:
                with zf.open(name, pwd=pwd) as fh:
                    return fh.read()
            except RuntimeError:
                continue
        raise


def pe_from_archive(data: bytes, max_bytes: int) -> tuple[bytes | None, str]:
    """从压缩包字节里找第一个 PE 条目（内存解包，不落盘）。

    公开仓库的样本包常见两种加密：ZipCrypto（zipfile 可解）与 AES-256
    （compress_type=99，Python 不支持）。AES 包回退到本机 7z 解到内存。
    """
    names: list[tuple[str, int]] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = [(i.filename, i.file_size) for i in zf.infolist()
                     if not i.is_dir() and i.file_size <= max_bytes]
            for name, _size in names:
                try:
                    blob = read_zip_entry(zf, name)
                except Exception:  # noqa: BLE001
                    continue
                if looks_like_pe(blob):
                    return blob, name
    except zipfile.BadZipFile:
        return None, ""
    return pe_from_archive_7z(data, names, max_bytes)


def find_7z() -> str | None:
    """本机 7z（tools/unpack_tools 里已下载的官方 7-Zip）。"""
    candidate = PROJECT / "tools" / "unpack_tools" / "7z" / "7z.exe"
    if candidate.is_file():
        return str(candidate)
    return None


def pe_from_archive_7z(data: bytes, names: list[tuple[str, int]],
                      max_bytes: int) -> tuple[bytes | None, str]:
    """用 7z -so 把条目解到 stdout（内存），支持 AES 加密包。"""
    exe = find_7z()
    if not exe:
        return None, ""
    if not names:
        return None, ""
    tmp_dir = RAW / "v5_work" / "_tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    tmp = tmp_dir / f"probe_{os.getpid()}_{threading.get_ident()}_{int(time.time() * 1000)}.zip"
    tmp.write_bytes(data)
    try:
        for name, size in names[:40]:
            if size > max_bytes:
                continue
            for pwd in PASSWORDS:
                result = subprocess.run(
                    [exe, "e", "-so", f"-p{pwd.decode('ascii', 'ignore')}", str(tmp), name],
                    capture_output=True, timeout=120,
                )
                if result.returncode == 0 and looks_like_pe(result.stdout):
                    return result.stdout, name
    except (subprocess.SubprocessError, OSError):
        return None, ""
    finally:
        tmp.unlink(missing_ok=True)
    return None, ""


def sanitize(name: str, limit: int = 120) -> str:
    name = name.replace("\\", "/").strip("/")
    name = re.sub(r"[\x00-\x1f:*?\"<>|]+", "_", name)
    return name[:limit] or "sample"


def load_known_shas() -> set[str]:
    known: set[str] = set()
    for path in (MANIFEST, EXTRA):
        if not path.is_file():
            continue
        import csv

        with path.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                sha = (row.get("sha256") or "").strip().lower()
                if len(sha) == 64:
                    known.add(sha)
    return known


class Repacker:
    """把新样本追加进一个 zip（保持恶意样本以压缩包形式落盘）。"""

    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        existing = set()
        if path.exists():
            try:
                with zipfile.ZipFile(path) as zf:
                    existing = {i.filename for i in zf.infolist()}
            except zipfile.BadZipFile:
                path.unlink(missing_ok=True)
        self.zf = zipfile.ZipFile(path, "a", zipfile.ZIP_DEFLATED)
        self.names = existing
        self.written = 0

    def add(self, entry: str, blob: bytes) -> str:
        base = sanitize(entry)
        candidate = base
        n = 1
        while candidate in self.names:
            candidate = f"{base}~{n}"
            n += 1
        self.zf.writestr(candidate, blob)
        self.names.add(candidate)
        self.written += 1
        return candidate

    def close(self) -> None:
        self.zf.close()


def save_report(source: str, payload: dict) -> Path:
    REPORTS.mkdir(parents=True, exist_ok=True)
    out = REPORTS / f"harvest_v5_public_{source}.json"
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return out


def save_partial(source: str, payload: dict) -> None:
    """长任务每 N 条落一次盘，进程被打断也能拿回已下载样本。"""
    try:
        REPORTS.mkdir(parents=True, exist_ok=True)
        path = REPORTS / f"harvest_v5_public_{source}_partial.json"
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass


# ----------------------------------------------------------------- theZoo
def source_thezoo(args, known: set[str]) -> dict:
    repo = "ytisf/theZoo"
    out_dir = RAW / "thezoo"
    out_dir.mkdir(parents=True, exist_ok=True)
    tree = http_json(f"https://api.github.com/repos/{repo}/git/trees/master?recursive=1", retries=3)
    zips = [
        item for item in tree.get("tree", [])
        if item.get("type") == "blob"
        and item["path"].startswith("malware/Binaries/")
        and item["path"].lower().endswith(".zip")
        and 0 < item.get("size", 0) <= args.max_sample_mb * 1024 * 1024
    ]
    zips.sort(key=lambda item: item.get("size", 0))
    plan = []
    for item in zips:
        family = item["path"].split("/")[2]
        target = out_dir / f"{family}__{Path(item['path']).name}"
        fresh = not (target.exists() and target.stat().st_size == item.get("size"))
        plan.append({**item, "family": family, "target": target, "fresh": fresh})
    if args.dry_run:
        fresh = [p for p in plan if p["fresh"]]
        return {
            "dry_run": True, "source": "thezoo", "repo": repo,
            "zips_in_repo": len(plan), "already_present": len(plan) - len(fresh),
            "would_download": len(fresh),
            "budget_mb_would_use": round(sum(p["size"] for p in fresh[: args.limit]) / 1e6, 1),
        }

    budget = args.budget_mb * 1024 * 1024
    used = 0
    records: list[dict] = []
    failures: list[dict] = []
    downloaded = 0
    for item in plan:
        if len(records) >= args.limit or used >= budget:
            break
        if not item["fresh"]:
            continue
        url = RAW_GITHUB.format(repo=repo, branch="master", path=urllib.parse.quote(item["path"]))
        try:
            data, via, _used = http_get_mirrored(url, timeout=180)
        except RuntimeError as exc:
            failures.append({"url": url, "error": str(exc)})
            continue
        item["target"].write_bytes(data)
        downloaded += 1
        used += len(data)
        try:
            with zipfile.ZipFile(item["target"]) as zf:
                for info in zf.infolist():
                    if info.is_dir() or info.file_size > args.max_sample_mb * 1024 * 1024:
                        continue
                    try:
                        blob = read_zip_entry(zf, info.filename)
                    except Exception:  # noqa: BLE001
                        continue
                    if not looks_like_pe(blob):
                        continue
                    digest = hashlib.sha256(blob).hexdigest()
                    if digest in known:
                        continue
                    known.add(digest)
                    records.append({
                        "sha256": digest, "label": 1, "size": len(blob),
                        "family": item["family"], "kind": "zip",
                        "locator": f"{item['target'].resolve()}::{info.filename}",
                        "source_url": url, "download_via": via,
                    })
                    break  # 每个家族包取一个代表样本
        except zipfile.BadZipFile:
            item["target"].unlink(missing_ok=True)
            failures.append({"url": url, "error": "BadZipFile（下载不完整）"})
        if downloaded % 20 == 0:
            print(f"  [thezoo] 下载 {downloaded} 包，已得样本 {len(records)}", flush=True)
            save_partial("thezoo", {"source": "thezoo", "repo": repo, "downloaded_archives": downloaded,
                                    "records": records, "failures": failures})

    return {
        "source": "thezoo", "repo": repo, "download_budget_mb": args.budget_mb,
        "downloaded_archives": downloaded, "already_present": sum(1 for p in plan if not p["fresh"]),
        "records": records, "failures": failures,
    }


# ----------------------------------------------------------------- 通用 GitHub 样本仓库
def source_github(args, known: set[str]) -> dict:
    if not args.repo or "/" not in args.repo:
        raise SystemExit("--source github 需要 --repo OWNER/NAME")
    repo = args.repo
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", repo.replace("/", "__"))
    meta = http_json(f"https://api.github.com/repos/{repo}")
    branch = meta.get("default_branch") or "master"
    tree = http_json(f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1", timeout=120)
    max_bytes = args.max_sample_mb * 1024 * 1024

    candidates: list[dict] = []
    skipped_large = 0
    for item in tree.get("tree", []):
        if item.get("type") != "blob":
            continue
        path = item["path"]
        suffix = Path(path).suffix.lower()
        size = item.get("size", 0)
        if path.split("/")[0].lower() in SKIP_TOP_DIRS:
            continue
        if size < 1024:
            continue  # LFS 指针 / 占位文件
        if suffix not in PE_SUFFIXES and suffix not in ARCHIVE_SUFFIXES:
            continue
        if suffix in PE_SUFFIXES and size > max_bytes:
            skipped_large += 1
            continue
        if suffix in ARCHIVE_SUFFIXES and size > max_bytes * 2:
            skipped_large += 1
            continue
        candidates.append({"path": path, "size": size, "suffix": suffix})

    # 保持目录顺序稳定，便于重复运行
    candidates.sort(key=lambda c: c["path"])
    if args.dry_run:
        return {
            "dry_run": True, "source": "github", "repo": repo, "branch": branch,
            "candidates": len(candidates),
            "direct_pe": sum(1 for c in candidates if c["suffix"] in PE_SUFFIXES),
            "nested_zip": sum(1 for c in candidates if c["suffix"] in ARCHIVE_SUFFIXES),
            "skipped_large": skipped_large,
            "candidate_mb": round(sum(c["size"] for c in candidates) / 1e6, 1),
            "would_take": min(args.limit, len(candidates)),
        }

    repack_path = RAW / "public" / f"{slug}.zip"
    repacker = Repacker(repack_path)
    records: list[dict] = []
    failures: list[dict] = []
    used = 0
    budget = args.budget_mb * 1024 * 1024
    lock_names: set[str] = set()

    def fetch_one(cand: dict) -> dict:
        url = RAW_GITHUB.format(repo=repo, branch=branch, path=urllib.parse.quote(cand["path"]))
        data, via, used_url = http_get_mirrored(url, timeout=180)
        info: dict = {"path": cand["path"], "url": url, "via": via, "bytes": len(data)}
        if cand["suffix"] in PE_SUFFIXES:
            if not looks_like_pe(data):
                info["skip"] = "非 PE（可能是 LFS 指针或文本）"
                return info
            info["blob"] = data
            info["entry"] = cand["path"]
            return info
        blob, entry = pe_from_archive(data, max_bytes)
        if blob is None:
            info["skip"] = "压缩包内未找到 PE"
            return info
        info["blob"] = blob
        info["entry"] = f"{Path(cand['path']).with_suffix('')}/{entry}"
        return info

    pending = candidates[: args.limit]
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {pool.submit(fetch_one, cand): cand for cand in pending}
        for future in as_completed(futures):
            cand = futures[future]
            try:
                info = future.result()
            except Exception as exc:  # noqa: BLE001
                failures.append({"path": cand["path"], "error": f"{type(exc).__name__}: {exc}"})
                continue
            if "skip" in info:
                failures.append({"path": cand["path"], "error": info["skip"]})
                continue
            blob = info["blob"]
            digest = hashlib.sha256(blob).hexdigest()
            if digest in known:
                continue
            known.add(digest)
            entry = repacker.add(info["entry"], blob)
            records.append({
                "sha256": digest, "label": 1, "size": len(blob),
                "family": derive_family(repo, info["path"]), "kind": "zip",
                "locator": f"{repack_path.resolve()}::{entry}",
                "source_url": info["url"], "download_via": info["via"],
                "repo_path": info["path"],
            })
            used += info["bytes"]
            if used >= budget:
                break
            if len(records) % 100 == 0:
                print(f"  [github] {repo} 已入库 {len(records)}，下载 {used / 1e6:.0f}MB", flush=True)
                save_partial("github_" + re.sub(r"[^A-Za-z0-9]+", "_", repo),
                             {"source": "github", "repo": repo, "downloaded_mb": round(used / 1e6, 1),
                              "records": records, "failures": failures})

    repacker.close()
    return {
        "source": "github", "repo": repo, "branch": branch,
        "candidates": len(candidates), "attempted": len(pending),
        "skipped_large": skipped_large, "repack_zip": str(repack_path),
        "downloaded_mb": round(used / 1e6, 1),
        "records": records, "failures": failures,
    }


def derive_family(repo: str, path: str) -> str:
    parts = [p for p in path.split("/") if p]
    if len(parts) >= 3:
        head = parts[0]
        sub = parts[1]
        return sanitize(f"{head}.{sub}", 80)
    if len(parts) == 2:
        return sanitize(parts[0], 80)
    return sanitize(f"public.{repo.split('/')[-1]}", 80)


# ----------------------------------------------------------------- MalwareBazaar
def source_mb(args, known: set[str]) -> dict:
    key = os.environ.get("MB_AUTH_KEY", "").strip()
    headers = {"Auth-Key": key} if key else {}
    if args.dry_run:
        # dry-run 也要验证接口是否可用：先发一个小查询
        try:
            raw = http_post(MB_API, {"query": "get_recent", "selector": "time"}, headers=headers, retries=1)
            status = json.loads(raw.decode("utf-8", "replace")).get("query_status")
            return {"dry_run": True, "source": "mb", "auth_key_present": bool(key),
                    "query_status": status, "reachable": True}
        except RuntimeError as exc:
            return {"dry_run": True, "source": "mb", "auth_key_present": bool(key),
                    "reachable": False, "error": str(exc)}

    if not key:
        raise SystemExit(
            "MalwareBazaar 需要 Auth-Key：请在 abuse.ch 免费注册后设置环境变量 MB_AUTH_KEY。\n"
            "未设置时 mb-api.abuse.ch 返回 401，本工具不会伪造样本（已如实记录缺口）。"
        )

    query = {"query": f"tag:{args.tag}"} if args.tag else {"query": "get_recent", "selector": "time"}
    payload = json.loads(http_post(MB_API, query, headers=headers).decode("utf-8", "replace"))
    if payload.get("query_status") != "ok":
        raise SystemExit(f"MalwareBazaar 查询失败：{payload.get('query_status')}")
    entries = payload.get("data", [])
    print(f"  [mb] 元数据 {len(entries)} 条，开始下载（只存 zip，不执行）", flush=True)

    out_dir = RAW / "mb"
    out_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict] = []
    failures: list[dict] = []
    for meta in entries[: args.limit]:
        sha = (meta.get("sha256_hash") or "").lower()
        if len(sha) != 64:
            continue
        target = out_dir / f"{sha}.zip"
        url = MB_API
        if target.exists():
            data = target.read_bytes()
        else:
            try:
                data = http_post(MB_API, {"query": "get_file", "sha256_hash": sha}, headers=headers,
                                 timeout=180)
            except RuntimeError as exc:
                failures.append({"sha256": sha, "error": str(exc)})
                continue
            target.write_bytes(data)
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    blob = read_zip_entry(zf, info.filename)
                    if not looks_like_pe(blob):
                        continue
                    digest = hashlib.sha256(blob).hexdigest()
                    if digest in known:
                        continue
                    known.add(digest)
                    records.append({
                        "sha256": digest, "label": 1, "size": len(blob),
                        "family": sanitize(meta.get("signature") or "MB.Unknown", 60),
                        "kind": "zip", "locator": f"{target.resolve()}::{info.filename}",
                        "source_url": url,
                    })
                    break
        except zipfile.BadZipFile:
            target.unlink(missing_ok=True)
            failures.append({"sha256": sha, "error": "BadZipFile"})
    return {"source": "mb", "auth_key_present": True, "tag": args.tag,
            "records": records, "failures": failures}


# ----------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="公开源恶意样本采集（只静态存储，不执行）")
    ap.add_argument("--source", required=True, choices=["mb", "thezoo", "github"])
    ap.add_argument("--repo", default="", help="--source github 时的 OWNER/NAME")
    ap.add_argument("--limit", type=int, default=500, help="本次最多入库样本数")
    ap.add_argument("--budget-mb", type=int, default=1500, help="本次下载预算（MB）")
    ap.add_argument("--max-sample-mb", type=int, default=32, help="单样本上限（MB）")
    ap.add_argument("--tag", default="", help="MalwareBazaar tag 查询")
    ap.add_argument("--workers", type=int, default=5)
    ap.add_argument("--dry-run", action="store_true", help="只枚举与探测，不下载不写盘")
    args = ap.parse_args(argv)

    started = time.time()
    known = load_known_shas()
    print(f"[init] 已知 sha256 {len(known)} 条（manifest + extra）", flush=True)

    if args.source == "thezoo":
        result = source_thezoo(args, known)
    elif args.source == "github":
        result = source_github(args, known)
    else:
        result = source_mb(args, known)

    result["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    result["elapsed_sec"] = round(time.time() - started, 1)
    result["args"] = {k: v for k, v in vars(args).items()}
    if not args.dry_run:
        result["new_samples"] = len(result.get("records", []))
        path = save_report(args.source if args.source != "github" else
                           "github_" + re.sub(r"[^A-Za-z0-9]+", "_", args.repo), result)
        print(f"[done] {args.source}: 新增 {result['new_samples']} 条 -> {path}")
        print(f"[done] 报告 {path}")
    else:
        print("[dry-run] " + json.dumps(result, ensure_ascii=False, indent=2)[:2000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
