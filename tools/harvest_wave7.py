"""wave7 恶意 PE 采集器（可复现、断点续传、只静态解析，绝不执行样本）。

用法：
  python tools/harvest_wave7.py plan  [--max-mb 8] [--repos ...]
  python tools/harvest_wave7.py download [--max-mb 8] [--threads 4] [--max-total-mb 150] [--dry-run]
  python tools/harvest_wave7.py verify

来源固定为公开研究仓库的原始二进制；仅本地静态解析（pefile / 文件头），不执行。
产出：data/raw/wave7/<family>/<sha12>_<name> + data/corpus/manifest_wave7_mal.csv
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import sys
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

PROJ = Path(__file__).resolve().parent.parent
CORPUS = PROJ / "data" / "corpus"
RAW = PROJ / "data" / "raw" / "wave7"
META = RAW / "_meta"
TREES = META / "trees"
DOWNLOADS = RAW / "_downloads"
PLAN_FILE = PROJ / "build" / "wave7_plan.json"
OUT_CSV = CORPUS / "manifest_wave7_mal.csv"
LOG_JSONL = META / "harvest_log.jsonl"
FAIL_JSON = META / "failures.json"
STATS_JSON = META / "stats.json"

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) dreamav-research/0.1"}
PE_EXT = (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com", ".pif", ".efi")
CHUNK = 1024 * 1024  # raw.githubusercontent 对 open-ended Range 会卡死，用 1MiB 闭区间
MB = 1024 * 1024
MIN_BYTES = 512
MAX_FILE = 8 * MB  # 单文件上限（覆盖绝大多数恶意 PE，避免拖慢）

# 仓库白名单：公开研究用途，仅本地解析、不重分发
REPOS = [
    {"slug": "Da2dalus/The-MALWARE-Repo", "ref": "master", "label": "Da2dalus",
     "family_mode": "da2dalus", "cap_mb": 20},
    {"slug": "cryptwareapps/Malware-Database", "ref": "main", "label": "Cryptware",
     "family_mode": "category2", "cap_mb": 8},
    {"slug": "mstfknn/malware-sample-library", "ref": "master", "label": "Mstfknn",
     "family_mode": "dir1", "cap_mb": 8},
    {"slug": "InQuest/malware-samples", "ref": "master", "label": "InQuest",
     "family_mode": "dir1", "cap_mb": 8},
    {"slug": "Pyran1/MalwareCollection", "ref": "master", "label": "Pyran1Collection",
     "family_mode": "dir1", "cap_mb": 8},
    {"slug": "RamadhanAmizudin/malware", "ref": "master", "label": "Ramadhan",
     "family_mode": "dir1", "cap_mb": 6},
    {"slug": "MalwareSamples/Windows-Malware-Samples", "ref": "main", "label": "MalwareSamplesWin",
     "family_mode": "dir2", "cap_mb": 6},
    {"slug": "Vichingo455/MalwareDatabase", "ref": "master", "label": "Vichingo",
     "family_mode": "dir1", "cap_mb": 6},
    {"slug": "kh4sh3i/Ransomware-Samples", "ref": "main", "label": "Kh4sh3i",
     "family_mode": "dir1", "cap_mb": 8},
    {"slug": "madhanmaaz/marlowe-malwares", "ref": "master", "label": "Marlowe",
     "family_mode": "dir1", "cap_mb": 8},
    {"slug": "acastillorobles77/MalwareDatabase", "ref": "master", "label": "Acastillo",
     "family_mode": "dir1", "cap_mb": 6},
    {"slug": "mikesiko/PracticalMalwareAnalysis-Labs", "ref": "master", "label": "PMA-Labs",
     "family_mode": "dir2", "cap_mb": 6},
    {"slug": "CYB3RMX/MalwareAnalysis101", "ref": "master", "label": "CYB3RMX",
     "family_mode": "dir1", "cap_mb": 6},
    {"slug": "DarkTux96/MalwareSamples", "ref": "main", "label": "DarkTux96",
     "family_mode": "dir1", "cap_mb": 6},
    {"slug": "x7peeps/MalwareSamples", "ref": "master", "label": "X7peeps",
     "family_mode": "dir1", "cap_mb": 6},
    {"slug": "addliam/MalwareSamples", "ref": "main", "label": "Addliam",
     "family_mode": "dir1", "cap_mb": 6},
    {"slug": "digithorn/malwaresamples", "ref": "master", "label": "Digithorn",
     "family_mode": "dir1", "cap_mb": 6},
    {"slug": "jeroenpijpker/MalwareSamples", "ref": "master", "label": "Jeroen",
     "family_mode": "dir1", "cap_mb": 6},
    {"slug": "Malicious-Mavericks/MalwareSamples", "ref": "main", "label": "MalMav",
     "family_mode": "dir2", "cap_mb": 6},
    {"slug": "securitywarrior/malwaresamples", "ref": "master", "label": "SecWarrior",
     "family_mode": "dir1", "cap_mb": 6},
    {"slug": "corepy/malwaresamples", "ref": "main", "label": "Corepy",
     "family_mode": "dir1", "cap_mb": 6},
    {"slug": "besimaltnok/MalwareSamples", "ref": "master", "label": "Besim",
     "family_mode": "dir1", "cap_mb": 6},
]

# 旧缓存（wave6 已拉过的树）直接复用，省 API 配额
SEED_TREES = {
    "Da2dalus/The-MALWARE-Repo": PROJ / "data" / "raw" / "wave6" / "_meta" / "da2dalus_tree.json",
    "Endermanch/MalwareDatabase": PROJ / "data" / "raw" / "wave6" / "_meta" / "malwaredb_tree.json",
}

_print_lock = threading.Lock()


def log(msg: str) -> None:
    with _print_lock:
        print(msg, flush=True)


def tree_path(slug: str, ref: str) -> Path:
    return TREES / f"{slug.replace('/', '@')}@{ref}.json"


def fetch_tree(spec: dict) -> dict:
    dest = tree_path(spec["slug"], spec["ref"])
    if dest.exists() and dest.stat().st_size > 100:
        return json.loads(dest.read_text(encoding="utf-8"))
    seed = SEED_TREES.get(spec["slug"])
    if seed and seed.exists():
        data = json.loads(seed.read_text(encoding="utf-8"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(seed, dest)
        return data
    url = f"https://api.github.com/repos/{spec['slug']}/git/trees/{spec['ref']}?recursive=1"
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=90) as fh:
                data = json.load(fh)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(json.dumps(data), encoding="utf-8")
            return data
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"tree fetch failed: {last}")


def safe_seg(text: str, limit: int = 40) -> str:
    clean = re.sub(r"[^0-9A-Za-z._\u4e00-\u9fff-]+", "_", text).strip("._")
    return clean[:limit] or "x"


def safe_name(name: str, limit: int = 80) -> str:
    base = Path(name).name
    clean = re.sub(r"[^0-9A-Za-z._\u4e00-\u9fff-]+", "_", base).strip("._")
    return (clean[:limit] or "sample")


def family_for(spec: dict, path: str) -> str:
    parts = [p for p in path.split("/") if p]
    mode = spec["family_mode"]
    if mode == "da2dalus":
        cat = parts[0] if len(parts) > 1 else "root"
        return f"Da2dalus.{safe_seg(cat)}"
    if mode == "category2":
        # cryptwareapps 布局 Malware/<Category>/...（与 Da2dalus 对应）
        cat = parts[1] if len(parts) > 2 else (parts[0] if parts else "root")
        return f"Cryptware.{safe_seg(cat)}"
    if mode == "dir2":
        cat = parts[1] if len(parts) > 2 else (parts[0] if parts else "root")
        return f"{spec['label']}.{safe_seg(cat)}"
    cat = parts[0] if len(parts) > 1 else "root"
    return f"{spec['label']}.{safe_seg(cat, 50)}"


def build_plan(args) -> list[dict]:
    plan: list[dict] = []
    # 已入 wave6 的同一来源路径不再重复下载
    taken: set[str] = set()
    w6 = CORPUS / "manifest_wave6.csv"
    if w6.exists():
        with w6.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                src = row.get("source") or ""
                if src.startswith("github:") and ":" in src[7:]:
                    rest = src[7:]
                    repo, tail = rest.split("@", 1)
                    ref_path = tail.split(":", 1)
                    if len(ref_path) == 2:
                        taken.add(f"{repo}:{ref_path[1]}")
    # Da2dalus 树用于识别 cryptwareapps 镜像文件（同名同大小直接跳过，省带宽）
    da2_by_name: dict[tuple[str, int], str] = {}
    for spec in REPOS:
        if spec["slug"] == "Da2dalus/The-MALWARE-Repo":
            try:
                t = fetch_tree(spec)
            except Exception:  # noqa: BLE001
                break
            da2_by_name = {(Path(e["path"]).name.lower(), e.get("size") or 0): e["path"]
                           for e in (t.get("tree") or []) if e.get("type") == "blob"}
            break
    mirror_skipped = 0
    for spec in REPOS:
        if args.repos and not any(k in spec["slug"] for k in args.repos):
            continue
        try:
            tree = fetch_tree(spec)
        except Exception as exc:  # noqa: BLE001
            log(f"[tree-fail] {spec['slug']}: {exc}")
            continue
        cap = min(args.max_mb, spec.get("cap_mb", args.max_mb)) * MB
        blobs = [e for e in (tree.get("tree") or []) if e.get("type") == "blob"]
        pe = [e for e in blobs if e["path"].lower().endswith(PE_EXT)]
        picked = [e for e in pe if MIN_BYTES <= (e.get("size") or 0) <= cap]
        before = len(picked)
        filtered = []
        for e in picked:
            if f"{spec['slug']}:{e['path']}" in taken:
                continue
            # Da2dalus 的 Joke/ 是玩笑程序，非恶意，不计入黑样本（与 wave6 一致）
            if spec["slug"] == "Da2dalus/The-MALWARE-Repo" and e["path"].startswith("Joke/"):
                continue
            if da2_by_name and spec["slug"] == "cryptwareapps/Malware-Database":
                if (Path(e["path"]).name.lower(), e.get("size") or 0) in da2_by_name:
                    mirror_skipped += 1
                    continue
            filtered.append(e)
        picked = filtered
        log(f"[plan] {spec['slug']}: blobs={len(blobs)} pe={len(pe)} "
            f"picked(<= {cap/MB:.0f}MB)={len(picked)} (去 wave6/镜像 {before-len(picked)})")
        for e in picked:
            plan.append({
                "repo": spec["slug"], "ref": spec["ref"], "path": e["path"],
                "size": e.get("size") or 0, "family": family_for(spec, e["path"]),
            })
    plan.sort(key=lambda x: x["size"])
    PLAN_FILE.parent.mkdir(parents=True, exist_ok=True)
    PLAN_FILE.write_text(json.dumps(plan, ensure_ascii=False, indent=1), encoding="utf-8")
    return plan


# ------------------------------------------------------------------ 已知清单
def read_csv_sha(path: Path, keep_mal_only: bool = True) -> set[str]:
    out: set[str] = set()
    if not path.exists():
        return out
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            if keep_mal_only and row.get("label") not in (None, "1", "malicious"):
                continue
            sha = (row.get("sha256") or "").strip().lower()
            if sha:
                out.add(sha)
    return out


def load_known_shas() -> dict[str, set[str]]:
    return {
        "main": read_csv_sha(CORPUS / "manifest.csv"),
        "wave6": read_csv_sha(CORPUS / "manifest_wave6.csv"),
        "wave7": read_csv_sha(OUT_CSV),
    }


# ------------------------------------------------------------------ PE 解析
def looks_like_pe(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    try:
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    except ValueError:
        return False
    if e_lfanew <= 0 or e_lfanew + 0x18 > len(data):
        return False
    return data[e_lfanew:e_lfanew + 4] == b"PE\0\0"


def pe_meta(data: bytes) -> dict:
    out = {"is_pe": looks_like_pe(data), "timestamp": "", "is_dll": False, "machine": ""}
    if not out["is_pe"]:
        return out
    import pefile

    try:
        pe = pefile.PE(data=data, fast_load=True)
        try:
            ts = int(pe.FILE_HEADER.TimeDateStamp)
            out["is_dll"] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
            out["machine"] = hex(pe.FILE_HEADER.Machine)
            if 315532800 <= ts <= 2082758400:  # 1980..2036，超出视为伪造/0
                out["timestamp"] = dt.datetime.fromtimestamp(
                    ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        finally:
            pe.close()
    except Exception:  # noqa: BLE001
        pass
    return out


def kind_for(ext: str, meta: dict) -> str:
    ext = ext.lower()
    if ext == ".dll" or meta.get("is_dll"):
        return "dll"
    if ext in (".sys", ".drv"):
        return "driver"
    if ext in (".exe", ".scr", ".cpl", ".ocx", ".com", ".pif"):
        return "exe"
    # 解包出来的文件常无扩展名 / .bin：用 PE 头 Characteristics 判定，兜底 pe
    if meta.get("is_pe"):
        return "dll" if meta.get("is_dll") else "exe"
    return "pe"


# ------------------------------------------------------------------ 下载
def raw_url(repo: str, ref: str, path: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{ref}/" + urllib.parse.quote(path, safe="/")


def download_one(item: dict, args) -> dict | None:
    repo, ref, rel = item["repo"], item["ref"], item["path"]
    size = int(item["size"])
    cache_dir = DOWNLOADS / f"{repo.replace('/', '@')}@{ref}"
    cache_dir.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha1(rel.encode("utf-8")).hexdigest()[:16]
    part = cache_dir / f"{key}.part"
    url = raw_url(repo, ref, rel)
    attempt = 0
    while attempt < args.retries:
        attempt += 1
        try:
            have = part.stat().st_size if part.exists() else 0
            if have >= size:
                break
            with part.open("ab") as out:
                pos = have
                while pos < size:
                    end = min(pos + CHUNK, size) - 1
                    headers = dict(UA)
                    headers["Range"] = f"bytes={pos}-{end}"
                    req = urllib.request.Request(url, headers=headers)
                    with urllib.request.urlopen(req, timeout=args.timeout) as fh:
                        chunk = fh.read()
                    if not chunk:
                        raise IOError(f"empty chunk at {pos}")
                    out.write(chunk)
                    pos += len(chunk)
                out.flush()
            if part.stat().st_size == size:
                break
        except Exception as exc:  # noqa: BLE001
            if attempt >= args.retries:
                return {"stage": "download", "repo": repo, "path": rel,
                        "reason": f"{type(exc).__name__}: {exc}"[:160]}
            time.sleep(1.5 * attempt)
    if not part.exists() or part.stat().st_size != size:
        return {"stage": "download", "repo": repo, "path": rel, "reason": "size-mismatch"}
    h = hashlib.sha256()
    with part.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    sha = h.hexdigest()
    with part.open("rb") as fh:
        head = fh.read(4 * MB)
    meta = pe_meta(head)
    if not meta["is_pe"]:
        part.unlink(missing_ok=True)
        return {"stage": "non-pe", "repo": repo, "path": rel, "sha256": sha,
                "reason": "not PE"}
    return {"stage": "ok", "sha256": sha, "size": size, "repo": repo, "ref": ref,
            "path": rel, "family": item["family"], "kind": kind_for(Path(rel).suffix, meta),
            "timestamp": meta["timestamp"], "part": str(part)}


def append_row(row: dict) -> None:
    header = ["sha256", "label", "size", "family", "kind", "locator", "timestamp", "source"]
    exists = OUT_CSV.exists() and OUT_CSV.stat().st_size > 0
    if not exists:
        with OUT_CSV.open("w", encoding="utf-8", newline="") as fh:
            csv.DictWriter(fh, fieldnames=header).writeheader()
    with OUT_CSV.open("a", encoding="utf-8", newline="") as fh:
        csv.DictWriter(fh, fieldnames=header).writerow({k: row.get(k, "") for k in header})


def cmd_download(args) -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if not PLAN_FILE.exists():
        log("plan 不存在，先执行 plan")
        return 2
    plan = json.loads(PLAN_FILE.read_text(encoding="utf-8"))
    known = load_known_shas()
    all_known = known["main"] | known["wave6"] | known["wave7"]
    log(f"[download] plan={len(plan)} 已知 sha={len(all_known)} "
        f"(main={len(known['main'])} wave6={len(known['wave6'])} wave7={len(known['wave7'])})")
    done_shas: set[str] = set(known["wave7"])
    # 断点续传：已成功下载过的路径跳过
    done_paths: set[str] = set()
    if LOG_JSONL.exists():
        for line in LOG_JSONL.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("stage") in ("ok", "dup", "non-pe"):
                done_paths.add(f"{rec['repo']}:{rec['path']}")
    failures: list[dict] = []
    stats = {"accepted": 0, "dup_main": 0, "dup_wave6": 0, "dup_internal": 0,
             "non_pe": 0, "failed": 0, "bytes": 0}
    accepted = 0
    total_bytes = 0
    lock = threading.Lock()
    todo = []
    for item in plan:
        key = f"{item['repo']}:{item['path']}"
        if key in done_paths:
            continue
        todo.append(item)
    log(f"[download] 待处理 {len(todo)} 个（跳过已完成 {len(done_paths)}）")
    if args.dry_run:
        log(f"[dry-run] 将下载 {len(todo)} 个文件 "
            f"{sum(i['size'] for i in todo)/MB:.1f}MB，家族示例: "
            f"{sorted({i['family'] for i in todo})[:8]}")
        return 0

    LOG_JSONL.parent.mkdir(parents=True, exist_ok=True)

    def worker(item: dict) -> dict | None:
        nonlocal total_bytes
        if args.max_total_mb and total_bytes > args.max_total_mb * MB:
            return {"stage": "skipped", "repo": item["repo"], "path": item["path"],
                    "reason": "total-budget"}
        res = download_one(item, args)
        if res is None:
            return None
        if res["stage"] != "ok":
            with lock:
                stats["failed" if res["stage"] == "download" else "non_pe"] += 1
                failures.append(res)
            with LOG_JSONL.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(res, ensure_ascii=False) + "\n")
            return None
        sha = res["sha256"]
        with lock:
            total_bytes += res["size"]
            if sha in known["main"]:
                stats["dup_main"] += 1
                stage = "dup"
            elif sha in known["wave6"]:
                stats["dup_wave6"] += 1
                stage = "dup"
            elif sha in done_shas:
                stats["dup_internal"] += 1
                stage = "dup"
            else:
                done_shas.add(sha)
                stats["accepted"] += 1
                stats["bytes"] += res["size"]
                stage = "ok"
                dest_dir = RAW / res["family"]
                dest_dir.mkdir(parents=True, exist_ok=True)
                dest = dest_dir / f"{sha[:12]}_{safe_name(res['path'])}"
                shutil.move(res["part"], dest)
                res["locator"] = str(dest)
                append_row({
                    "sha256": sha, "label": 1, "size": res["size"],
                    "family": res["family"], "kind": res["kind"],
                    "locator": str(dest), "timestamp": res["timestamp"],
                    "source": f"github:{res['repo']}@{res['ref']}:{res['path']}",
                })
        if stage == "dup":
            Path(res["part"]).unlink(missing_ok=True)
        res["stage"] = stage
        with LOG_JSONL.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(res, ensure_ascii=False) + "\n")
        if stats["accepted"] % 10 == 0:
            log(f"[download] 已入库 {stats['accepted']} 累计 {stats['bytes']/MB:.1f}MB "
                f"(dup_main={stats['dup_main']} dup_w6={stats['dup_wave6']} "
                f"nonPE={stats['non_pe']} fail={stats['failed']})")
        return res

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = [pool.submit(worker, item) for item in todo]
        for fut in as_completed(futures):
            try:
                fut.result()
            except Exception as exc:  # noqa: BLE001
                with lock:
                    stats["failed"] += 1
                    failures.append({"stage": "worker", "reason": f"{type(exc).__name__}: {exc}"[:160]})
    stats["plan"] = len(plan)
    stats["todo"] = len(todo)
    STATS_JSON.write_text(json.dumps(stats, ensure_ascii=False, indent=1), encoding="utf-8")
    FAIL_JSON.write_text(json.dumps(failures[:500], ensure_ascii=False, indent=1), encoding="utf-8")
    log(f"[download] 完成: 入库 {stats['accepted']} ({stats['bytes']/MB:.1f}MB), "
        f"dup_main={stats['dup_main']}, dup_wave6={stats['dup_wave6']}, "
        f"dup_internal={stats['dup_internal']}, nonPE={stats['non_pe']}, fail={stats['failed']}")
    return 0


# ------------------------------------------------------------------ 校验
def cmd_verify(args) -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    import collections

    if not OUT_CSV.exists():
        log(f"[verify] 缺少 {OUT_CSV}")
        return 1
    with OUT_CSV.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    log(f"[verify] manifest 行数 {len(rows)}")
    bad_sha, bad_size, bad_pe = 0, 0, 0
    fam = collections.Counter()
    years = collections.Counter()
    kinds = collections.Counter()
    sources = collections.Counter()
    for row in rows:
        loc = Path(row["locator"])
        if not loc.exists():
            bad_sha += 1
            continue
        h = hashlib.sha256()
        with loc.open("rb") as fh2:
            for block in iter(lambda: fh2.read(1024 * 1024), b""):
                h.update(block)
        if h.hexdigest() != row["sha256"]:
            bad_sha += 1
            continue
        if int(row["size"]) != loc.stat().st_size:
            bad_size += 1
        with loc.open("rb") as fh2:
            head = fh2.read(4 * MB)
        if not looks_like_pe(head):
            bad_pe += 1
        fam[row["family"]] += 1
        kinds[row["kind"]] += 1
        ts = row.get("timestamp") or ""
        years[ts[:4] if ts else "unknown"] += 1
        sources[row["source"].split(":")[1] if ":" in row["source"] else row["source"]] += 1
    shas = [r["sha256"] for r in rows]
    dup_internal = len(shas) - len(set(shas))
    main = {r["sha256"] for r in csv.DictReader((CORPUS / "manifest.csv").open(encoding="utf-8"))}
    wave6 = {r["sha256"] for r in csv.DictReader(
        (CORPUS / "manifest_wave6.csv").open(encoding="utf-8"))}
    overlap_main = len(set(shas) & main)
    overlap_w6 = len(set(shas) & wave6)
    try:
        from dreamav.data.corpus import load_manifest  # noqa: F401

        samples = load_manifest(str(OUT_CSV))
        log(f"[verify] load_manifest 读取 {len(samples)} 条")
    except Exception as exc:  # noqa: BLE001
        log(f"[verify][warn] load_manifest 失败: {type(exc).__name__}: {exc}")
    log(f"[verify] PE 合法: {len(rows) - bad_pe}/{len(rows)}；sha 复核失败 {bad_sha}，size 不符 {bad_size}")
    log(f"[verify] 内部重复 sha {dup_internal}；与 manifest.csv 重叠 {overlap_main}；与 wave6 重叠 {overlap_w6}")
    log(f"[verify] kind: {dict(kinds)}")
    log(f"[verify] 家族 {len(fam)} 个: {dict(fam.most_common())}")
    log(f"[verify] 年份分布: {dict(sorted(years.items()))}")
    log(f"[verify] 来源: {dict(sources.most_common())}")
    ok = (bad_sha == 0 and bad_size == 0 and bad_pe == 0 and dup_internal == 0
          and overlap_main == 0 and overlap_w6 == 0)
    log(f"[verify] 结论: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def cmd_plan(args) -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    plan = build_plan(args)
    from collections import Counter

    fam = Counter(p["family"] for p in plan)
    log(f"[plan] 共 {len(plan)} 个候选，{sum(p['size'] for p in plan)/MB:.1f}MB，"
        f"{len(fam)} 个家族")
    for k, v in fam.most_common(20):
        log(f"    {v:4d}  {k}")
    return 0


# ======================================================================
# --container 模式（wave7b）：样本在密码 infected 的 zip/7z 里
# ======================================================================
RAW7B = PROJ / "data" / "raw" / "wave7b"
META7B = RAW7B / "_meta"
DL7B = RAW7B / "_downloads"
TMP7B = RAW7B / "_tmp"
PLAN7B = PROJ / "build" / "wave7b_plan.json"
OUT_CSV7B = CORPUS / "manifest_wave7b_mal.csv"
LOG7B = META7B / "harvest_log.jsonl"
FAIL7B = META7B / "failures.json"
STATS7B = META7B / "stats.json"
SEVENZ = PROJ / "tools" / "unpack_tools" / "7z" / "7z.exe"
CONTAINER_EXT = (".zip", ".7z", ".rar", ".gz", ".tgz", ".cab")
PASSWORDS = ("infected", "mysubsarethebest", "123456", "")
MAX_PE_INNER = 8 * MB          # 解包后单文件上限（超出的 PE 放弃）
MAX_EXTRACT_BYTES = 400 * MB   # zip 炸弹护栏：解包总量上限
MAX_EXTRACT_FILES = 20000
EXTRACT_TIMEOUT = 120
# 容器仓库：优先级从上到下；tree 来自 wave7/_meta/trees 缓存（theZoo 用 wave6 缓存）
CONTAINER_REPOS = [
    # 按 PE 密度（每 MB 产出）排序：小包优先，昂贵仓库垫底
    {"slug": "mstfknn/malware-sample-library", "ref": "master", "label": "Mstfknn",
     "family_mode": "dir1", "max_mb": 5, "limit": 41},
    {"slug": "Pyran1/MalwareCollection", "ref": "master", "label": "Pyran1Collection",
     "family_mode": "dir1", "max_mb": 5, "limit": 64},
    {"slug": "kh4sh3i/Ransomware-Samples", "ref": "main", "label": "Kh4sh3i",
     "family_mode": "dir1", "max_mb": 5, "limit": 18},
    {"slug": "jstrosch/malware-samples", "ref": "master", "label": "Jstrosch",
     "family_mode": "dir2", "max_mb": 5, "limit": 93, "prefix": "binaries/"},
    {"slug": "fabrimagic72/malware-samples", "ref": "master", "label": "Fabrimagic",
     "family_mode": "dir1", "max_mb": 5, "limit": 103},
    {"slug": "wqsv/MalwareRepository", "ref": "master", "label": "Wqsv",
     "family_mode": "dir1", "max_mb": 3, "limit": 82},
    {"slug": "ytisf/theZoo", "ref": "master", "label": "TheZoo", "family_mode": "stem",
     "max_mb": 5, "limit": 260, "tree": PROJ / "data" / "raw" / "wave6" / "_meta" / "thezoo_tree.json",
     "prefix": "malware/Binaries/", "pass_sibling": True},
    {"slug": "TestAccount4Github/MalwareSamples", "ref": "master", "label": "TestAccount4G",
     "family_mode": "dir1", "max_mb": 5, "limit": 75},
    {"slug": "Da2dalus/The-MALWARE-Repo", "ref": "master", "label": "Da2dalus",
     "family_mode": "da2dalus", "max_mb": 8, "limit": 2},
]


def tree_path_any(slug: str, ref: str) -> Path:
    """wave7/_meta/trees 里按 slug@ref 或 slug 找缓存。"""
    p = TREES / f"{slug.replace('/', '@')}@{ref}.json"
    if p.exists():
        return p
    for cand in TREES.glob(f"{slug.replace('/', '@')}*.json"):
        return cand
    return p


def container_family(spec: dict, path: str) -> str:
    parts = [p for p in path.split("/") if p]
    mode = spec["family_mode"]
    label = spec["label"]
    if mode == "stem":
        return f"{label}.{safe_seg(Path(path).stem, 50)}"
    if mode == "da2dalus":
        return f"{label}.{safe_seg(parts[0] if len(parts) > 1 else 'root')}"
    if mode == "dir2":
        # jstrosch: binaries/<family>/<year>/<month>/x.zip
        cat = parts[1] if len(parts) > 2 else (parts[0] if parts else "root")
        return f"{label}.{safe_seg(cat, 50)}"
    return f"{label}.{safe_seg(parts[0] if len(parts) > 1 else 'root', 50)}"


def build_container_plan(args) -> list[dict]:
    plan: list[dict] = []
    for spec in CONTAINER_REPOS:
        if args.repos and not any(k.lower() in spec["slug"].lower() for k in args.repos):
            continue
        tp = Path(spec["tree"]) if spec.get("tree") else tree_path_any(spec["slug"], spec["ref"])
        if not tp.exists():
            log(f"[cplan][miss] {spec['slug']}: 无 tree 缓存 {tp}")
            continue
        try:
            tree = json.loads(tp.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            log(f"[cplan][bad] {spec['slug']}: {exc}")
            continue
        blobs = [e for e in (tree.get("tree") or []) if e.get("type") == "blob"]
        pref = spec.get("prefix")
        pool = [e for e in blobs
                if Path(e["path"]).suffix.lower() in CONTAINER_EXT
                and MIN_BYTES <= (e.get("size") or 0) <= spec["max_mb"] * MB
                and (not pref or e["path"].startswith(pref))]
        pool.sort(key=lambda e: e.get("size") or 0)
        pool = pool[: spec["limit"]]
        log(f"[cplan] {spec['slug']}: blobs={len(blobs)} 容器候选={len(pool)} "
            f"{sum(e.get('size') or 0 for e in pool)/MB:.1f}MB")
        for e in pool:
            plan.append({
                "repo": spec["slug"], "ref": spec["ref"], "path": e["path"],
                "size": e.get("size") or 0, "family": container_family(spec, e["path"]),
                "label": spec["label"], "pass_sibling": bool(spec.get("pass_sibling")),
            })
    PLAN7B.parent.mkdir(parents=True, exist_ok=True)
    PLAN7B.write_text(json.dumps(plan, ensure_ascii=False, indent=1), encoding="utf-8")
    return plan


def sevenz_extract(archive: Path, outdir: Path, password: str) -> bool:
    """用 7z.exe 解包（不执行任何内容）。返回是否有文件解出。"""
    import subprocess

    if not SEVENZ.exists():
        raise RuntimeError(f"7z 缺失: {SEVENZ}")
    outdir.mkdir(parents=True, exist_ok=True)
    cmd = [str(SEVENZ), "x", "-y", "-bd", f"-p{password}", f"-o{outdir}", str(archive)]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=EXTRACT_TIMEOUT,
                              creationflags=0x08000000)  # CREATE_NO_WINDOW
    except subprocess.TimeoutExpired:
        raise RuntimeError("extract-timeout")
    if proc.returncode != 0:
        return False
    return any(f.is_file() for f in outdir.rglob("*"))


def fetch_pass_sibling(item: dict, args) -> str:
    """theZoo 每个 zip 旁边有 .pass 文件，里面是压缩密码。"""
    p = Path(item["path"])
    sib = str(p.with_suffix(".pass"))
    cache = DL7B / "_pass" / f"{hashlib.sha1(sib.encode()).hexdigest()[:16]}.txt"
    if cache.exists():
        return cache.read_text(encoding="utf-8", errors="replace").strip()
    url = raw_url(item["repo"], item["ref"], sib)
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=40) as fh:
            txt = fh.read(4096).decode("utf-8", "replace").strip()
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(txt, encoding="utf-8")
        return txt
    except Exception:  # noqa: BLE001
        return ""


def tree_bytes(d: Path) -> int:
    return sum(f.stat().st_size for f in d.rglob("*") if f.is_file())


def ingest_extracted(extdir: Path, item: dict, args, state: dict, lock) -> int:
    """把解包目录里的 PE 收进库；返回新增数。"""
    new = 0
    files = [f for f in extdir.rglob("*") if f.is_file()]
    if len(files) > MAX_EXTRACT_FILES:
        state["bomb_guard"] += 1
        return 0
    for f in sorted(files, key=lambda x: x.stat().st_size):
        try:
            size = f.stat().st_size
        except OSError:
            continue
        if size < MIN_BYTES or size > MAX_PE_INNER:
            state["inner_skip"] += 1
            continue
        try:
            with f.open("rb") as fh:
                head = fh.read(4 * MB)
        except OSError:
            continue
        if not looks_like_pe(head):
            state["inner_nonpe"] += 1
            continue
        h = hashlib.sha256()
        with f.open("rb") as fh:
            for block in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(block)
        sha = h.hexdigest()
        meta = pe_meta(head)
        with lock:
            if sha in state["known_main"]:
                state["dup_main"] += 1
                continue
            if sha in state["known_wave6"]:
                state["dup_wave6"] += 1
                continue
            if sha in state["known_wave7"]:
                state["dup_wave7"] += 1
                continue
            if sha in state["seen"]:
                state["dup_internal"] += 1
                continue
            state["seen"].add(sha)
        dest_dir = RAW7B / item["family"]
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / f"{sha[:12]}_{safe_name(f.name)}"
        try:
            shutil.move(str(f), dest)
        except OSError:
            shutil.copyfile(f, dest)
        kind = kind_for(dest.suffix, meta)
        append_row7b({
            "sha256": sha, "label": 1, "size": size, "family": item["family"],
            "kind": kind, "locator": str(dest), "timestamp": meta["timestamp"],
            "source": f"github:{item['repo']}@{item['ref']}:{item['path']}!{f.name}",
        })
        with lock:
            state["accepted"] += 1
            state["bytes"] += size
            state["sources"][item["label"]] = state["sources"].get(item["label"], 0) + 1
            n = state["accepted"]
        if n % 10 == 0:
            log(f"[cdl] 入库 {n} 累计 {state['bytes']/MB:.1f}MB "
                f"(dup main={state['dup_main']} w6={state['dup_wave6']} "
                f"w7={state['dup_wave7']} 内部={state['dup_internal']}, "
                f"非PE={state['inner_nonpe']}, 失败={state['failed']})")
        new += 1
    return new


def append_row7b(row: dict) -> None:
    header = ["sha256", "label", "size", "family", "kind", "locator", "timestamp", "source"]
    exists = OUT_CSV7B.exists() and OUT_CSV7B.stat().st_size > 0
    if not exists:
        with OUT_CSV7B.open("w", encoding="utf-8", newline="") as fh:
            csv.DictWriter(fh, fieldnames=header).writeheader()
    with OUT_CSV7B.open("a", encoding="utf-8", newline="") as fh:
        csv.DictWriter(fh, fieldnames=header).writerow({k: row.get(k, "") for k in header})


def cmd_container_plan(args) -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    from collections import Counter

    plan = build_container_plan(args)
    fam = Counter(p["family"] for p in plan)
    lab = Counter(p["label"] for p in plan)
    log(f"[cplan] 共 {len(plan)} 个容器 {sum(p['size'] for p in plan)/MB:.1f}MB，"
        f"{len(fam)} 个家族，来源 {dict(lab.most_common())}")
    return 0


def cmd_container_download(args) -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if not PLAN7B.exists() or args.replan:
        log("[cdl] 生成容器 plan ...")
        build_container_plan(args)
    plan = json.loads(PLAN7B.read_text(encoding="utf-8"))
    known_main = read_csv_sha(CORPUS / "manifest.csv", keep_mal_only=False)
    known_w6 = read_csv_sha(CORPUS / "manifest_wave6.csv", keep_mal_only=False)
    known_w7 = read_csv_sha(OUT_CSV, keep_mal_only=False) | read_csv_sha(OUT_CSV7B, keep_mal_only=False)
    state = {"accepted": 0, "bytes": 0, "dup_main": 0, "dup_wave6": 0, "dup_wave7": 0,
             "dup_internal": 0, "inner_nonpe": 0, "inner_skip": 0, "failed": 0,
             "bomb_guard": 0, "no_pw": 0, "containers_ok": 0, "containers_try": 0,
             "known_main": known_main, "known_wave6": known_w6, "known_wave7": known_w7,
             "seen": set(known_w7), "sources": {}}
    log(f"[cdl] plan={len(plan)} 个容器 {sum(i['size'] for i in plan)/MB:.1f}MB；"
        f"已知 sha main={len(known_main)} wave6={len(known_w6)} wave7={len(known_w7)}")
    # 断点续传：已完成容器跳过
    done_paths: set[str] = set()
    if LOG7B.exists():
        for line in LOG7B.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("stage") in ("ok", "no-pe"):
                done_paths.add(f"{rec.get('repo')}:{rec.get('path')}")
    todo = [i for i in plan if f"{i['repo']}:{i['path']}" not in done_paths]
    log(f"[cdl] 待处理 {len(todo)}（跳过已完成 {len(done_paths)}）")
    if args.dry_run:
        from collections import Counter

        for k, v in Counter(i["label"] for i in todo).most_common():
            log(f"    {v:4d} {k}")
        return 0
    DL7B.mkdir(parents=True, exist_ok=True)
    TMP7B.mkdir(parents=True, exist_ok=True)
    META7B.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()
    deadline = time.time() + args.time_budget_min * 60
    logf = LOG7B

    def logrec(rec: dict) -> None:
        with lock:
            with logf.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")

    def fail(stage: str, item: dict, reason: str) -> None:
        with lock:
            state["failed"] += 1
        logrec({"stage": stage, "repo": item["repo"], "path": item["path"],
                "family": item["family"], "reason": reason[:200]})
        log(f"[cdl][{stage}] {item['path']} :: {reason[:120]}")

    def worker(item: dict) -> None:
        if time.time() > deadline:
            return
        with lock:
            state["containers_try"] += 1
        repo, ref, rel = item["repo"], item["ref"], item["path"]
        cdir = DL7B / repo.replace("/", "@")
        cdir.mkdir(parents=True, exist_ok=True)
        key = hashlib.sha1(f"{repo}:{rel}".encode()).hexdigest()[:16]
        arch = cdir / f"{key}{Path(rel).suffix.lower()}"
        size = int(item["size"])
        try:
            have = arch.stat().st_size if arch.exists() else 0
            if have != size:
                if arch.exists():
                    arch.unlink()
                part = cdir / f"{key}.part"
                for attempt in range(1, args.retries + 1):
                    try:
                        pos = part.stat().st_size if part.exists() else 0
                        if pos >= size:
                            break
                        with part.open("ab") as out:
                            while pos < size:
                                end = min(pos + CHUNK, size) - 1
                                hdr = dict(UA)
                                hdr["Range"] = f"bytes={pos}-{end}"
                                req = urllib.request.Request(raw_url(repo, ref, rel), headers=hdr)
                                with urllib.request.urlopen(req, timeout=args.timeout) as fh:
                                    chunk = fh.read()
                                if not chunk:
                                    raise IOError(f"empty chunk at {pos}")
                                out.write(chunk)
                                pos += len(chunk)
                        if part.exists() and part.stat().st_size == size:
                            break
                    except Exception:  # noqa: BLE001
                        if attempt >= args.retries:
                            raise
                        time.sleep(1.5 * attempt)
                if not part.exists() or part.stat().st_size != size:
                    raise IOError("size-mismatch")
                part.replace(arch)
        except Exception as exc:  # noqa: BLE001
            fail("download", item, f"{type(exc).__name__}: {exc}")
            return
        ext = TMP7B / key
        shutil.rmtree(ext, ignore_errors=True)
        pw_tried: list[str] = []
        ok = False
        try:
            for pw in PASSWORDS:
                pw_tried.append(pw or "<empty>")
                if sevenz_extract(arch, ext, pw):
                    ok = True
                    break
                shutil.rmtree(ext, ignore_errors=True)
            if not ok and item.get("pass_sibling"):
                spw = fetch_pass_sibling(item, args)
                if spw:
                    for pw in {spw, spw.strip(), spw.strip().lower()}:
                        pw_tried.append(f"sibling:{pw[:24]}")
                        if sevenz_extract(arch, ext, pw):
                            ok = True
                            break
                        shutil.rmtree(ext, ignore_errors=True)
        except Exception as exc:  # noqa: BLE001
            fail("extract", item, f"{type(exc).__name__}: {exc}")
            shutil.rmtree(ext, ignore_errors=True)
            return
        if not ok:
            with lock:
                state["no_pw"] += 1
            fail("no-password", item, f"密码全失败 {pw_tried[:6]}")
            shutil.rmtree(ext, ignore_errors=True)
            try:
                arch.unlink()
            except OSError:
                pass
            return
        try:
            tot = tree_bytes(ext)
            if tot > MAX_EXTRACT_BYTES:
                fail("bomb-guard", item, f"解包 {tot/MB:.0f}MB 超限")
                shutil.rmtree(ext, ignore_errors=True)
                return
            new = ingest_extracted(ext, item, args, state, lock)
        finally:
            shutil.rmtree(ext, ignore_errors=True)
            try:
                arch.unlink()
            except OSError:
                pass
        with lock:
            state["containers_ok"] += 1
        logrec({"stage": "ok" if new else "no-pe", "repo": repo, "path": rel,
                "family": item["family"], "pe_new": new, "bytes": size})

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = [pool.submit(worker, it) for it in todo]
        for fut in as_completed(futures):
            try:
                fut.result()
            except Exception as exc:  # noqa: BLE001
                with lock:
                    state["failed"] += 1
                log(f"[cdl][worker] {type(exc).__name__}: {exc}"[:200])
    stats = {k: v for k, v in state.items()
             if k not in ("known_main", "known_wave6", "known_wave7", "seen")}
    stats["plan"] = len(plan)
    stats["todo"] = len(todo)
    stats["elapsed_min"] = round((time.time() - (deadline - args.time_budget_min * 60)) / 60, 1)
    STATS7B.write_text(json.dumps(stats, ensure_ascii=False, indent=1), encoding="utf-8")
    log(f"[cdl] 完成: 新增 PE {state['accepted']} ({state['bytes']/MB:.1f}MB)，"
        f"容器成功 {state['containers_ok']}/{state['containers_try']}，"
        f"dup main={state['dup_main']} w6={state['dup_wave6']} w7={state['dup_wave7']} "
        f"内部={state['dup_internal']}，非PE={state['inner_nonpe']}，"
        f"无密码={state['no_pw']}，失败={state['failed']}")
    return 0


def cmd_container_verify(args) -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    import collections

    if not OUT_CSV7B.exists():
        log(f"[cverify] 缺少 {OUT_CSV7B}")
        return 1
    with OUT_CSV7B.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    log(f"[cverify] manifest 行数 {len(rows)}")
    bad_sha = bad_size = bad_pe = 0
    fam = collections.Counter()
    years = collections.Counter()
    kinds = collections.Counter()
    sources = collections.Counter()
    for row in rows:
        loc = Path(row["locator"])
        if not loc.exists():
            bad_sha += 1
            continue
        h = hashlib.sha256()
        with loc.open("rb") as fh2:
            for block in iter(lambda: fh2.read(1024 * 1024), b""):
                h.update(block)
        if h.hexdigest() != row["sha256"]:
            bad_sha += 1
            continue
        if int(row["size"]) != loc.stat().st_size:
            bad_size += 1
        with loc.open("rb") as fh2:
            head = fh2.read(4 * MB)
        if not looks_like_pe(head):
            bad_pe += 1
        fam[row["family"]] += 1
        kinds[row["kind"]] += 1
        ts = row.get("timestamp") or ""
        years[ts[:4] if ts else "unknown"] += 1
        src = row["source"]
        sources[src.split(":")[1].split("@")[0] if src.startswith("github:") else src] += 1
    shas = [r["sha256"] for r in rows]
    dup_internal = len(shas) - len(set(shas))
    main = {r["sha256"] for r in csv.DictReader((CORPUS / "manifest.csv").open(encoding="utf-8"))}
    w6 = {r["sha256"] for r in csv.DictReader(
        (CORPUS / "manifest_wave6.csv").open(encoding="utf-8"))}
    w7 = {r["sha256"] for r in csv.DictReader(
        (CORPUS / "manifest_wave7_mal.csv").open(encoding="utf-8"))}
    ov_main, ov_w6, ov_w7 = len(set(shas) & main), len(set(shas) & w6), len(set(shas) & w7)
    try:
        from dreamav.data.corpus import load_manifest

        samples = load_manifest(str(OUT_CSV7B))
        log(f"[cverify] load_manifest 读取 {len(samples)} 条")
    except Exception as exc:  # noqa: BLE001
        log(f"[cverify][warn] load_manifest 失败: {type(exc).__name__}: {exc}")
    log(f"[cverify] PE 合法 {len(rows)-bad_pe}/{len(rows)}；sha 失败 {bad_sha}；size 不符 {bad_size}")
    log(f"[cverify] 内部重复 {dup_internal}；重叠 main={ov_main} wave6={ov_w6} wave7={ov_w7}")
    log(f"[cverify] kind: {dict(kinds)}")
    log(f"[cverify] 家族 {len(fam)}: {dict(fam.most_common(30))}")
    log(f"[cverify] 年份: {dict(sorted(years.items()))}")
    log(f"[cverify] 来源: {dict(sources.most_common())}")
    ok = (bad_sha == bad_size == bad_pe == dup_internal == ov_main == ov_w6 == ov_w7 == 0)
    log(f"[cverify] 结论: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--container", action="store_true", help="wave7b 容器模式（zip/7z 解包）")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "download", "verify"):
        p = sub.add_parser(name)
        p.add_argument("--max-mb", type=int, default=8)
        p.add_argument("--repos", nargs="*", default=None)
        p.add_argument("--threads", type=int, default=4)
        p.add_argument("--retries", type=int, default=3)
        p.add_argument("--timeout", type=int, default=90)
        p.add_argument("--max-total-mb", type=int, default=180)
        p.add_argument("--dry-run", action="store_true")
        p.add_argument("--container", action="store_true", help="容器模式")
        p.add_argument("--replan", action="store_true", help="强制重建容器 plan")
        p.add_argument("--time-budget-min", type=float, default=45.0, help="硬时限（分钟）")
    args = ap.parse_args()
    if args.container:
        return {"plan": cmd_container_plan, "download": cmd_container_download,
                "verify": cmd_container_verify}[args.cmd](args)
    return {"plan": cmd_plan, "download": cmd_download, "verify": cmd_verify}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
