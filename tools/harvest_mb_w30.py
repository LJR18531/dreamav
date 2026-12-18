"""v30 黑样本增量：MalwareBazaar 最新 PE（exe/dll/sys）下载 + 清单。

与 ``harvest_malwarebazaar.py`` 的区别：不依赖标签索引，直接查 ``get_file_type``
的最近 1000 条/类型，适合「补新鲜样本」；下载后解压、校验 sha256，写 v30 清单。

用法::

    .venv\\Scripts\\python.exe tools/harvest_mb_w30.py --per-type 1000 --limit 3000

安全：只下载、解密到工作区，不执行、不打开展示；样本文件无扩展名。
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.harvest_malwarebazaar import MBClient, load_key, load_excluded_shas, norm  # noqa: E402

API_KEY_FILE = Path(r"E:\le\0Safe\.secrets\mb_api_key.txt")
OUT_DIR = ROOT / "data" / "raw" / "mb_w30" / "files"
CORPUS = ROOT / "data" / "corpus"
MANIFEST = CORPUS / "manifest_mb_w30.csv"
SELECTION = CORPUS / "mb_w30_selection.csv"
REPORT = ROOT / "data" / "reports" / "mb_w30_harvest.json"
PE_TYPES = ("exe", "dll", "sys")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def query_recent(client: MBClient, per_type: int) -> list[dict]:
    rows: list[dict] = []
    for ft in PE_TYPES:
        try:
            res = client.query(query="get_file_type", file_type=ft, limit=str(per_type))
        except Exception as exc:  # noqa: BLE001
            print(f"[query] {ft} 失败: {type(exc).__name__}: {exc}", flush=True)
            continue
        data = res.get("data") if isinstance(res.get("data"), list) else []
        for row in data:
            row = dict(row)
            row["_source_tag"] = f"file_type:{ft}"
            rows.append(row)
        print(f"[query] {ft}: {len(data)} 条", flush=True)
    return rows


def select(rows: list[dict], limit: int, per_sig: int, min_seen: str) -> list[dict]:
    excluded = load_excluded_shas()
    all_excl = set().union(*excluded.values()) if excluded else set()
    # 已下载的 v30 也排除，便于断点续跑
    if MANIFEST.exists():
        with MANIFEST.open("r", newline="", encoding="utf-8") as fh:
            all_excl.update((r.get("sha256") or "").strip().lower() for r in csv.DictReader(fh))

    seen: dict[str, dict] = {}
    stats = Counter()
    for row in rows:
        r = norm(row)
        sha = r["sha256"]
        if not sha:
            stats["no_sha"] += 1
            continue
        if sha in seen:
            stats["dup_index"] += 1
            continue
        seen[sha] = r
    uniq = list(seen.values())
    cands = []
    for r in uniq:
        if r["sha256"] in all_excl:
            stats["excluded"] += 1
            continue
        if r["file_type"] not in PE_TYPES:
            stats[f"type:{r['file_type'] or '?'}"] += 1
            continue
        if r["file_size"] < 2048:
            stats["too_small"] += 1
            continue
        if r["file_size"] > 96 * 1024 * 1024:
            stats["too_big"] += 1
            continue
        if min_seen and r["first_seen"] and r["first_seen"] < min_seen:
            stats["too_old"] += 1
            continue
        cands.append(r)
    cands.sort(key=lambda r: (r["first_seen"] or "", r["sha256"]), reverse=True)
    selected: list[dict] = []
    per_signature: Counter = Counter()
    for r in cands:
        fam = (r["signature"] or "_nosig").lower()
        if per_sig and per_signature[fam] >= per_sig:
            stats["family_cap"] += 1
            continue
        per_signature[fam] += 1
        selected.append(r)
        if limit and len(selected) >= limit:
            break
    print(
        f"[select] 原始 {len(rows)} 唯一 {len(uniq)} 候选 {len(cands)} 选中 {len(selected)} "
        f"（已有清单排除 {stats['excluded']}）",
        flush=True,
    )
    print(f"[select] 类型 {dict(Counter(r['file_type'] for r in selected))}", flush=True)
    print(f"[select] 家族 {per_signature.most_common(12)}", flush=True)
    print(f"[select] 统计 {dict(stats)}", flush=True)
    return selected


def download_one(client: MBClient, row: dict) -> tuple[str, dict, int, str]:
    sha = row["sha256"].strip().lower()
    dst = OUT_DIR / sha
    if dst.exists() and sha256_file(dst) == sha:
        return "skip", row, dst.stat().st_size, ""
    try:
        payload = client.get_file(sha)
    except Exception as exc:  # noqa: BLE001
        return "download_error", row, 0, f"{type(exc).__name__}: {exc}"
    if not payload.startswith(b"PK"):
        return "not_found", row, 0, ""
    try:
        import pyzipper

        with pyzipper.AESZipFile(io.BytesIO(payload)) as zf:
            zf.pwd = b"infected"
            names = [n for n in zf.namelist() if not n.endswith("/")]
            if len(names) != 1:
                raise ValueError(f"zip entries={names[:3]}")
            data = zf.read(names[0])
    except Exception as exc:  # noqa: BLE001
        return "decrypt_error", row, 0, f"{type(exc).__name__}: {exc}"
    if hashlib.sha256(data).hexdigest() != sha:
        return "sha_mismatch", row, 0, ""
    tmp = dst.with_suffix(".part")
    tmp.write_bytes(data)
    tmp.replace(dst)
    return "ok", row, len(data), ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-type", type=int, default=1000)
    ap.add_argument("--limit", type=int, default=3000)
    ap.add_argument("--per-signature", type=int, default=120)
    ap.add_argument("--min-first-seen", default="2026-01-01")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--key-file", default=str(API_KEY_FILE))
    args = ap.parse_args()

    client = MBClient(load_key(Path(args.key_file)), sleep=0.15, verbose=True)
    rows = query_recent(client, max(1, min(1000, args.per_type)))
    selected = select(rows, args.limit, args.per_signature, args.min_first_seen)
    if args.dry_run:
        return 0
    if not selected:
        print("[done] 无可下载样本", flush=True)
        return 0

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    CORPUS.mkdir(parents=True, exist_ok=True)
    fields = [
        "sha256", "label", "size", "family", "kind", "locator", "first_seen",
        "file_type", "signature", "tags", "imphash", "tlsh", "reporter",
        "origin_country", "source_tag",
    ]
    # 先写选择清单（便于断点/审计）
    sel_fields = ["sha256", "md5", "first_seen", "file_type", "file_size", "signature",
                  "tags", "imphash", "tlsh", "reporter", "origin_country", "source_tag"]
    with SELECTION.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=sel_fields)
        w.writeheader()
        for r in selected:
            w.writerow({k: r.get(k, "") for k in sel_fields})

    done: set[str] = set()
    if MANIFEST.exists():
        with MANIFEST.open("r", newline="", encoding="utf-8") as fh:
            done.update((r.get("sha256") or "").strip().lower() for r in csv.DictReader(fh))
    pending = [r for r in selected if r["sha256"] not in done]
    print(f"[download] 待下载 {len(pending)}（清单已有 {len(done)}）", flush=True)
    stats: Counter = Counter()
    t0 = time.time()
    append = MANIFEST.exists()
    with MANIFEST.open("a" if append else "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        if not append:
            writer.writeheader()
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futs = [pool.submit(download_one, client, r) for r in pending]
            for i, fut in enumerate(as_completed(futs), 1):
                status, row, size, err = fut.result()
                stats[status] += 1
                if status in ("ok", "skip"):
                    writer.writerow({
                        "sha256": row["sha256"], "label": "1", "size": size,
                        "family": row["signature"] or "unknown", "kind": "file",
                        "locator": str(OUT_DIR / row["sha256"]),
                        "first_seen": row["first_seen"], "file_type": row["file_type"],
                        "signature": row["signature"], "tags": row["tags"],
                        "imphash": row["imphash"], "tlsh": row["tlsh"],
                        "reporter": row["reporter"], "origin_country": row["origin_country"],
                        "source_tag": row["source_tag"],
                    })
                    fh.flush()
                elif status != "skip" and stats[status] <= 10:
                    print(f"  [{i}/{len(pending)}] {row['sha256'][:12]} {status} {err}", flush=True)
                if i % 50 == 0 or i == len(pending):
                    elapsed = time.time() - t0
                    print(
                        f"  [{i}/{len(pending)}] ok={stats['ok']} skip={stats['skip']} "
                        f"err={len(pending) - stats['ok'] - stats['skip']} {elapsed:.0f}s "
                        f"{stats['ok']/max(1, elapsed):.2f}/s",
                        flush=True,
                    )
    report = {
        "query_rows": len(rows),
        "selected": len(selected),
        "downloaded": stats["ok"],
        "skipped": stats["skip"],
        "stats": dict(stats),
        "manifest": str(MANIFEST),
        "selection": str(SELECTION),
        "elapsed_seconds": round(time.time() - t0, 1),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[done] {json.dumps(report, ensure_ascii=False)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
