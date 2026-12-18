"""v22 良性样本补采（本机真实软件 + 可选 GitHub 开源小工具）。

安全纪律：只读扫描，不执行、不复制源文件；locator 写原始绝对路径。
严格排除：data/corpus/manifest*.csv 的全部 sha256 + 4 个 v10 特征缓存 npz 的 sha。
输出：
  data/corpus/manifest_v22_benign_new.csv
  data/reports/benign_v22_harvest.json

用法：
  python tools/harvest_benign_v22.py harvest            # 本机目录采集 + 写清单/报告
  python tools/harvest_benign_v22.py harvest --with-github   # 若有 github_tools 目录则一并采集
  python tools/harvest_benign_v22.py fetch-github       # 下载开源小工具 zip 并解包（可选）
  python tools/harvest_benign_v22.py verify             # 独立验收（行数/唯一/排除集/PE 复核/locator）
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import random
import sys
import time
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

import pefile

PROJECT = Path(__file__).resolve().parents[1]
CORPUS = PROJECT / "data" / "corpus"
REPORTS = PROJECT / "data" / "reports"
RAW_GITHUB = PROJECT / "data" / "raw" / "incoming_benign_v22" / "github_tools"
OUT_CSV = CORPUS / "manifest_v22_benign_new.csv"
OUT_JSON = REPORTS / "benign_v22_harvest.json"

HEADER = ["sha256", "label", "size", "family", "kind", "locator"]
TARGET = 1500          # 输出条数（任务允许 1289~1500）
MIN_ROWS = 1289
SEED = "dreamav-v22-benign-20261121"
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
PE_EXT = {".exe", ".dll"}
SKIP_DIR_NAMES = {
    "$recycle.bin", "system volume information", "config.msi", "__pycache__",
}
NPZ_RELS = [
    "data/cache/v10_eval/benign_13397/features.npz",
    "data/cache/v10_eval/benign_4k/features.npz",
    "data/cache/v10/v17_all/features.npz",
    "data/cache/v10/v21_11/features.npz",
]


@dataclass
class Source:
    sid: str
    priority: int
    roots: list
    cap: int
    seen_paths: int = 0
    dir_errors: int = 0
    processed: int = 0
    root_stats: dict = field(default_factory=dict)
    candidates: list = field(default_factory=list)


SOURCES = [
    Source("system32", 1, [Path(r"C:\Windows\System32")], 500),
    Source("syswow64", 1, [Path(r"C:\Windows\SysWOW64")], 500),
    Source("program_files", 2, [Path(r"C:\Program Files")], 500),
    Source("program_files_x86", 2, [Path(r"C:\Program Files (x86)")], 500),
    Source("incoming_benign", 3, [PROJECT / "data" / "raw" / "incoming_benign"], 400),
    Source("programdata", 4, [Path(r"C:\ProgramData")], 400),
    # 本机已安装的开源工具（Git for Windows / Eclipse Temurin / Node.js / Ghost Downloader）
    # 作为网络不可达时对"开源小工具白样本"的补充，全部只读扫描原路径。
    Source("local_oss", 4, [
        Path(r"C:\Program Files\Git"),
        Path(r"C:\Program Files\Eclipse Adoptium"),
        Path(r"C:\Program Files\nodejs"),
        Path(r"C:\Program Files\Ghost Downloader"),
    ], 300),
    Source("github_tools", 5, [RAW_GITHUB], 400),
]

SKIP_KEYS = ["zero", "read_error", "non_pe", "excluded", "dup"]
skips = {k: 0 for k in SKIP_KEYS}
dir_errors = []
_exclusion: set[str] = set()
_exclusion_meta: dict = {}
_seen: set[str] = set()


def is_hex64(v: str) -> bool:
    if len(v) != 64:
        return False
    return all(c in "0123456789abcdef" for c in v)


def load_manifest_shas() -> dict[str, set[str]]:
    per: dict[str, set[str]] = {}
    for p in sorted(CORPUS.glob("manifest*.csv")):
        if p.name == OUT_CSV.name:
            continue
        shas: set[str] = set()
        try:
            with open(p, "r", newline="", encoding="utf-8-sig", errors="replace") as fh:
                reader = csv.reader(fh)
                header = next(reader, None)
                idx = 0
                if header:
                    low = [h.strip().lower() for h in header]
                    if "sha256" in low:
                        idx = low.index("sha256")
                    else:
                        hit = [i for i, h in enumerate(low) if "sha" in h]
                        if hit:
                            idx = hit[0]
                for row in reader:
                    if row and len(row) > idx:
                        v = row[idx].strip().lower()
                        if is_hex64(v):
                            shas.add(v)
        except OSError as e:  # 读不了就明确失败，不静默
            raise SystemExit(f"[exclusion] 无法读取 {p}: {e}")
        per[p.name] = shas
    return per


def load_npz_shas() -> dict[str, set[str]]:
    import numpy as np

    per: dict[str, set[str]] = {}
    for rel in NPZ_RELS:
        p = PROJECT / rel
        if not p.exists():
            raise SystemExit(f"[exclusion] 缺少特征缓存 {p}")
        z = np.load(p, allow_pickle=True)
        arr = z["sha"]
        shas = set()
        for v in arr:
            if isinstance(v, bytes):
                v = v.decode("utf-8", "replace")
            v = str(v).strip().lower()
            if is_hex64(v):
                shas.add(v)
        per[rel] = shas
    return per


def build_exclusion() -> dict:
    manifests = load_manifest_shas()
    npzs = load_npz_shas()
    union: set[str] = set()
    for s in manifests.values():
        union |= s
    for s in npzs.values():
        union |= s
    return {
        "manifests": {k: len(v) for k, v in manifests.items()},
        "npz": {k: len(v) for k, v in npzs.items()},
        "manifests_union": len(set().union(*manifests.values())) if manifests else 0,
        "npz_union": len(set().union(*npzs.values())) if npzs else 0,
        "combined_unique": len(union),
        "_sets": manifests | npzs,
        "_manifests": manifests,
        "_npzs": npzs,
    }


def sha256_file(path: str, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def check_pe(path: str) -> bool:
    """pefile 判有效 PE；打不开抛 OSError，非 PE 返回 False。"""
    try:
        pe = pefile.PE(path, fast_load=True)
    except pefile.PEFormatError:
        return False
    try:
        ok = bool(pe.FILE_HEADER) and getattr(pe, "OPTIONAL_HEADER", None) is not None
    finally:
        pe.close()
    return ok


def list_pe_paths(root: Path) -> tuple[list[str], list[tuple[str, str]]]:
    """遍历目录收集 .exe/.dll 绝对路径；跳过 junction/symlink 目录防环。"""
    paths: list[str] = []
    errs: list[tuple[str, str]] = []
    if not root.exists():
        errs.append((str(root), "root-not-found"))
        return paths, errs
    stack = [str(root)]
    while stack:
        d = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError as e:
            errs.append((d, str(e)))
            continue
        sub: list[str] = []
        for ent in entries:
            try:
                if ent.is_dir(follow_symlinks=False):
                    if ent.name.lower() in SKIP_DIR_NAMES:
                        continue
                    st = ent.stat(follow_symlinks=False)
                    if getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
                        continue
                    sub.append(ent.path)
                elif ent.is_file(follow_symlinks=False):
                    if os.path.splitext(ent.name)[1].lower() in PE_EXT:
                        paths.append(ent.path)
            except OSError:
                continue
        stack.extend(sorted(sub, reverse=True))
    return paths, errs


def stable_order(paths: list[str]) -> list[str]:
    """确定性伪随机顺序：sha256(SEED|lower(path)) 升序，兼顾各软件目录分布。"""
    def key(p: str) -> bytes:
        return hashlib.sha256((SEED + "|" + p.lower()).encode("utf-8", "surrogatepass")).digest()
    return sorted(paths, key=key)


def match_root(src: Source, path: str) -> Path | None:
    pl = os.path.abspath(path).lower()
    best = None
    best_len = -1
    for r in src.roots:
        rl = os.path.abspath(str(r)).lower()
        if (pl == rl or pl.startswith(rl + os.sep)) and len(rl) > best_len:
            best, best_len = r, len(rl)
    return best


def vendor_key(src: Source, path: str) -> str:
    """按来源根目录 + 一级子目录归档，便于来源分布统计。"""
    root = match_root(src, path) or src.roots[0]
    try:
        rel = os.path.relpath(os.path.dirname(path), str(root))
    except ValueError:
        rel = "."
    if rel in (".", ""):
        return f"{root.name}\\(root)"
    first = rel.split(os.sep)[0]
    return f"{root.name}\\{first}"


def harvest(with_github: bool) -> int:
    global _exclusion, _exclusion_meta
    t0 = time.time()
    excluded = build_exclusion()
    _exclusion_meta = {k: v for k, v in excluded.items() if not k.startswith("_")}
    _exclusion = set()
    for s in excluded["_sets"].values():
        _exclusion |= s

    selected_sources = [s for s in SOURCES if with_github or s.sid != "github_tools"]
    for src in selected_sources:
        roots = [r for r in src.roots if r.exists()]
        if not roots:
            continue
        t_src = time.time()
        paths = []
        src.root_stats = {}
        for root in roots:
            rp, errs = list_pe_paths(root)
            paths.extend(rp)
            src.root_stats[str(root)] = {
                "pe_paths_seen": len(rp),
                "dir_errors": len(errs),
                "candidates": 0,
                "selected": 0,
            }
            src.dir_errors += len(errs)
            dir_errors.extend([{"dir": d, "error": e} for d, e in errs])
        src.seen_paths = len(paths)
        cands = []
        for p in stable_order(paths):
            if len(cands) >= src.cap:
                break
            src.processed += 1
            try:
                st = os.stat(p)
            except OSError:
                skips["read_error"] += 1
                continue
            if st.st_size == 0:
                skips["zero"] += 1
                continue
            try:
                ok = check_pe(p)
            except OSError:
                skips["read_error"] += 1
                continue
            except Exception:
                skips["non_pe"] += 1
                continue
            if not ok:
                skips["non_pe"] += 1
                continue
            try:
                sha = sha256_file(p)
                size = os.path.getsize(p)
            except OSError:
                skips["read_error"] += 1
                continue
            if sha in _exclusion:
                skips["excluded"] += 1
                continue
            if sha in _seen:
                skips["dup"] += 1
                continue
            _seen.add(sha)
            cands.append({
                "sha256": sha,
                "size": size,
                "locator": p,
                "source": src.sid,
                "root": str(match_root(src, p) or roots[0]),
                "vendor": vendor_key(src, p),
            })
        src.candidates = cands
        for c in cands:
            src.root_stats[c["root"]]["candidates"] += 1
        print(f"[harvest] {src.sid:18s} roots={len(roots)} seen={src.seen_paths:6d} cand={len(cands):4d} "
              f"dir_err={src.dir_errors:3d} {time.time()-t_src:.1f}s", flush=True)

    # 等额轮转，确定性取前 TARGET 条；来源按优先级顺序
    order = [s for s in selected_sources if s.candidates]
    picked = []
    i = 0
    while len(picked) < TARGET:
        advanced = False
        for src in order:
            if i < len(src.candidates):
                picked.append(src.candidates[i])
                advanced = True
                if len(picked) >= TARGET:
                    break
        if not advanced:
            break
        i += 1
    total_pool = sum(len(s.candidates) for s in selected_sources)

    if len(picked) < MIN_ROWS:
        raise SystemExit(f"[harvest] 候选不足：只取到 {len(picked)} 条 (<{MIN_ROWS})，需扩大来源/上限")

    CORPUS.mkdir(parents=True, exist_ok=True)
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(HEADER)
        for c in picked:
            w.writerow([c["sha256"], 0, c["size"], "benign", "file", c["locator"]])
    manifest_sha = sha256_file(str(OUT_CSV))

    by_source = {s.sid: 0 for s in selected_sources}
    by_vendor: dict[str, int] = {}
    by_ext: dict[str, int] = {}
    sizes: list[int] = []
    for c in picked:
        by_source[c["source"]] += 1
        by_vendor[c["vendor"]] = by_vendor.get(c["vendor"], 0) + 1
        ext = os.path.splitext(c["locator"])[1].lower()
        by_ext[ext] = by_ext.get(ext, 0) + 1
        sizes.append(int(c["size"]))
        for s in selected_sources:
            if s.sid == c["source"] and c["root"] in s.root_stats:
                s.root_stats[c["root"]]["selected"] += 1
                break
    by_dir_sorted = dict(sorted(by_vendor.items(), key=lambda kv: (-kv[1], kv[0])))
    top_vendor = list(by_dir_sorted.items())[:15]
    sizes.sort()
    size_stats = {
        "min": sizes[0],
        "median": sizes[len(sizes) // 2],
        "max": sizes[-1],
        "total": sum(sizes),
        "mean": round(sum(sizes) / len(sizes), 1),
    }

    report = {
        "generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "tool": "tools/harvest_benign_v22.py",
        "seed": SEED,
        "manifest": str(OUT_CSV),
        "manifest_rows": len(picked),
        "manifest_sha256": manifest_sha,
        "target": TARGET,
        "min_required": MIN_ROWS,
        "candidate_pool": total_pool,
        "selection": "按来源等额轮转（来源内顺序 = sha256(SEED|lower(path)) 升序），确定性截取前 TARGET 条",
        "source_priority": "1=System32/SysWOW64, 2=Program Files(+x86), 3=incoming_benign, 4=ProgramData 与其它本地安装目录, 5=GitHub 下载(可选)",
        "supplement_note": "GitHub release 下载实测吞吐约 20-25KB/s（40s 仅 0.5-0.9MB），网络补采不可行；"
                           "改用本机已安装的开源工具（Git for Windows、Eclipse Temurin、Node.js、Ghost Downloader）作为开源白样本补充。",
        "by_source": by_source,
        "by_dir": by_dir_sorted,
        "by_dir_top15": dict(top_vendor),
        "by_extension": by_ext,
        "size_bytes": size_stats,
        "sources": [
            {
                "id": s.sid,
                "priority": s.priority,
                "roots": [str(r) for r in s.roots],
                "cap": s.cap,
                "pe_paths_seen": s.seen_paths,
                "dir_errors": s.dir_errors,
                "files_processed": s.processed,
                "candidates": len(s.candidates),
                "selected": by_source.get(s.sid, 0),
                "root_stats": s.root_stats,
            }
            for s in selected_sources
        ],
        "skips": skips,
        "dir_error_count": len(dir_errors),
        "dir_error_sample": dir_errors[:20],
        "exclusion": {
            "manifests": _exclusion_meta["manifests"],
            "npz": _exclusion_meta["npz"],
            "manifests_union": _exclusion_meta["manifests_union"],
            "npz_union": _exclusion_meta["npz_union"],
            "combined_unique": _exclusion_meta["combined_unique"],
            "intersections": {},
        },
        "verification": {},
        "elapsed_sec": round(time.time() - t0, 1),
    }
    # 交集自检（对每个排除集）
    inter = {}
    for name, s in excluded["_sets"].items():
        inter[name] = sum(1 for c in picked if c["sha256"] in s)
    report["exclusion"]["intersections"] = inter
    if any(inter.values()):
        raise SystemExit(f"[harvest] 与排除集存在交集！{ {k: v for k, v in inter.items() if v} }")

    REPORTS.mkdir(parents=True, exist_ok=True)
    with open(OUT_JSON, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    print(json.dumps({
        "manifest_rows": len(picked),
        "candidate_pool": total_pool,
        "skips": skips,
        "by_source": by_source,
        "inter": inter,
        "manifest": str(OUT_CSV),
        "report": str(OUT_JSON),
        "elapsed_sec": report["elapsed_sec"],
    }, ensure_ascii=False, indent=2), flush=True)
    return 0


def read_manifest(path: Path) -> list[dict]:
    rows = []
    with open(path, "r", newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames != HEADER:
            raise SystemExit(f"[verify] 表头不符: {reader.fieldnames}")
        for r in reader:
            rows.append(r)
    return rows


def verify() -> int:
    t0 = time.time()
    if not OUT_CSV.exists() or not OUT_JSON.exists():
        raise SystemExit("[verify] 缺少清单或报告，先跑 harvest")
    rows = read_manifest(OUT_CSV)
    excluded = build_exclusion()
    union = set()
    for s in excluded["_sets"].values():
        union |= s

    checks: dict = {}
    checks["rows"] = len(rows)
    checks["rows_ok"] = len(rows) >= MIN_ROWS
    shas = [r["sha256"].lower() for r in rows]
    checks["unique_sha"] = len(set(shas)) == len(shas)
    checks["sha_format_ok"] = all(is_hex64(s) for s in shas)
    locators = [r["locator"] for r in rows]
    checks["unique_locator"] = len(set(locators)) == len(locators)
    checks["label_family_kind_ok"] = all(
        r["label"] == "0" and r["family"] == "benign" and r["kind"] == "file" for r in rows
    )
    checks["size_positive"] = all(int(r["size"]) > 0 for r in rows)

    missing, bad_size = [], []
    for r in rows:
        p = r["locator"]
        try:
            st = os.stat(p)
        except OSError:
            missing.append(p)
            continue
        if st.st_size != int(r["size"]):
            bad_size.append(p)
    checks["locators_exist"] = {"checked": len(rows), "missing": missing[:10], "missing_count": len(missing)}
    checks["size_matches"] = {"checked": len(rows), "bad": bad_size[:10], "bad_count": len(bad_size)}

    per_set_inter = {name: sum(1 for s in shas if s in st) for name, st in excluded["_sets"].items()}
    checks["exclusion_intersections"] = per_set_inter
    checks["exclusion_intersection_total"] = sum(1 for s in shas if s in union)

    rng = random.Random(20261121)
    idx = rng.sample(range(len(rows)), min(5, len(rows)))
    sample = []
    for i in idx:
        r = rows[i]
        p = r["locator"]
        item = {"row": i + 1, "locator": p}
        try:
            item["sha_matches_file"] = sha256_file(p).lower() == r["sha256"].lower()
            item["size_matches_file"] = os.path.getsize(p) == int(r["size"])
            item["pe_valid"] = check_pe(p)
        except OSError as e:
            item["error"] = str(e)
            item["pe_valid"] = False
        sample.append(item)
    checks["pe_sample"] = sample
    checks["pe_sample_ok"] = all(s.get("pe_valid") and s.get("sha_matches_file") for s in sample)
    checks["ok"] = bool(
        checks["rows_ok"]
        and checks["unique_sha"]
        and checks["sha_format_ok"]
        and checks["unique_locator"]
        and checks["label_family_kind_ok"]
        and checks["size_positive"]
        and checks["locators_exist"]["missing_count"] == 0
        and checks["size_matches"]["bad_count"] == 0
        and checks["exclusion_intersection_total"] == 0
        and checks["pe_sample_ok"]
    )
    checks["elapsed_sec"] = round(time.time() - t0, 1)

    with open(OUT_JSON, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    report["verification"] = checks
    # 保持 harvest 时的排除集快照数字，同时补充当前交集
    with open(OUT_JSON, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    print(json.dumps(checks, ensure_ascii=False, indent=2), flush=True)
    return 0 if checks["ok"] else 1


# ---------------- 可选：GitHub 开源小工具 ----------------
GITHUB_TOOLS = [
    {"name": "notepadpp", "repo": "notepad-plus-plus/notepad-plus-plus",
     "asset_re": r"npp\.[0-9.]+\.portable\.x64\.zip$"},
    {"name": "winmerge", "repo": "WinMerge/winmerge", "asset_re": r"winmerge-[0-9.]+-x64-exe\.zip$"},
    {"name": "systeminformer", "repo": "winsiderss/systeminformer", "asset_re": r".*-bin\.zip$"},
    {"name": "mingit", "repo": "git-for-windows/git", "asset_re": r"MinGit-[0-9.]+-64-bit\.zip$"},
    {"name": "putty", "url": "https://the.earth.li/~sgtatham/putty/latest/w64/putty.zip", "asset_re": None},
    {"name": "python_embed", "url": "https://www.python.org/ftp/python/3.12.4/python-3.12.4-embed-amd64.zip",
     "asset_re": None},
]


def _http_get(url: str, out: Path, timeout: int = 120) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 dreamav-harvest/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(out, "wb") as fh:
        while True:
            b = resp.read(1 << 20)
            if not b:
                break
            fh.write(b)


def _github_latest_asset(repo: str, asset_re: str) -> tuple[str, str]:
    import re
    api = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(api, headers={"User-Agent": "dreamav-harvest/1.0", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    for a in data.get("assets", []):
        if re.search(asset_re, a["name"]):
            return a["name"], a["browser_download_url"]
    raise SystemExit(f"[fetch-github] {repo} 最新 release 无匹配资产 {asset_re}")


def fetch_github() -> int:
    RAW_GITHUB.mkdir(parents=True, exist_ok=True)
    manifest = []
    for tool in GITHUB_TOOLS:
        name = tool["name"]
        try:
            if tool.get("url"):
                url = tool["url"]
                fname = url.rsplit("/", 1)[-1]
            else:
                fname, url = _github_latest_asset(tool["repo"], tool["asset_re"])
            dest = RAW_GITHUB / f"{name}_{fname}"
            print(f"[fetch-github] {name}: {url}", flush=True)
            _http_get(url, dest)
            digest = sha256_file(str(dest))
            outdir = RAW_GITHUB / name
            outdir.mkdir(parents=True, exist_ok=True)
            outdir_resolved = outdir.resolve()
            with zipfile.ZipFile(dest) as zf:
                for member in zf.infolist():
                    target = (outdir / member.filename).resolve()
                    if outdir_resolved != target and outdir_resolved not in target.parents:
                        print(f"[fetch-github] {name}: 跳过越界条目 {member.filename}", file=sys.stderr)
                        continue
                    zf.extract(member, outdir)
            pe_count = sum(
                1 for dp, dn, fn in os.walk(outdir) for f in fn
                if os.path.splitext(f)[1].lower() in PE_EXT
            )
            manifest.append({"name": name, "source": tool.get("repo") or url, "asset": fname,
                             "archive_sha256": digest, "archive_bytes": dest.stat().st_size,
                             "pe_files_extracted": pe_count})
            print(f"[fetch-github] {name}: {fname} -> {pe_count} PE", flush=True)
        except Exception as e:
            print(f"[fetch-github] {name} 失败: {e}", file=sys.stderr, flush=True)
    if not manifest:
        raise SystemExit("[fetch-github] 全部下载失败，保留本机采集结果")
    meta_path = RAW_GITHUB / "_downloads.json"
    with open(meta_path, "w", encoding="utf-8") as fh:
        json.dump({"generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
                   "downloads": manifest}, fh, ensure_ascii=False, indent=2)
    print(f"[fetch-github] 完成 {len(manifest)} 个工具，元数据 {meta_path}", flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("harvest")
    h.add_argument("--with-github", action="store_true")
    sub.add_parser("verify")
    sub.add_parser("fetch-github")
    args = ap.parse_args()
    if args.cmd == "harvest":
        return harvest(args.with_github)
    if args.cmd == "verify":
        return verify()
    return fetch_github()


if __name__ == "__main__":
    sys.exit(main())
