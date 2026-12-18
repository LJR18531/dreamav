"""构建 v31 训练池：白 4:3:3、黑:白=1:1.1，优先新样本/已签名来源。

输出：
  data/corpus/manifest_v31_train_pool.csv
  data/reports/v31_pool.json

白：系统 DLL 40% / 第三方 DLL 30% / 第三方 EXE+安装器 30%，目标 16,000。
黑：v2 训练黑 10,255 + 新补 4,290 = 14,545；白:黑 = 1.100。
所有 v2 fixed/temporal/white_vendor/bazaar_test、live/eval 缓存 sha 全部排除。
"""
from __future__ import annotations

import csv
import json
import random
import re
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data" / "corpus"
CACHE = ROOT / "data" / "cache"
OUT = CORPUS / "manifest_v31_train_pool.csv"
REPORT = ROOT / "data" / "reports" / "v31_pool.json"
SEED = 20261128


def read(name: str) -> list[dict]:
    p = CORPUS / name
    if not p.exists():
        return []
    with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def npz_shas(path: Path) -> set[str]:
    if not path.exists():
        return set()
    z = np.load(path, allow_pickle=False)
    out = {str(k).lower() for k in z.files if not k.startswith("__")}
    if "sha" in z.files:
        out |= {str(s).lower() for s in z["sha"]}
    z.close()
    return out


def month(locator: str) -> str:
    m = re.search(r"20\d{2}[-_/]?(\d{2})", locator)
    return m.group(1) if m else "?"


def vendor_bad(r: dict) -> bool:
    blob = " ".join(str(r.get(k) or "") for k in ("locator", "path", "source", "source_installer", "company", "product")).lower()
    return any(x in blob for x in ("videolan", "vlc", "putty"))


def main() -> int:
    rng = random.Random(SEED)
    v2 = read("manifest_v30_attention.csv")
    v2_by = {r["sha256"].lower(): r for r in v2}
    v2_all = set(v2_by)
    v2_test = {r["sha256"].lower() for r in v2 if r["split"] != "train_pool"}
    fixed_fams = {(r.get("family") or "").lower() for r in v2 if r["split"] == "fixed_test" and int(r["label"]) == 1}

    # 注意：不能把整个 v2 都排除，否则 v2 训练黑/白无法复用；只排除 v2 测试集
    # 与评估缓存，训练集靠 seen/v2_all 去重。
    excluded = set(v2_test)
    for rel in (
        "v10_eval/live_heldout/features.npz", "v10_eval/live_oct_heldout/features.npz",
        "v10_eval/benign_4k/features.npz", "v10_eval/benign_13397/features.npz",
    ):
        excluded |= npz_shas(CACHE / rel)

    rows: list[dict] = []
    seen: set[str] = set()

    def add(r: dict, label: int, origin: str, bucket: str) -> bool:
        sha = (r.get("sha256") or "").lower()
        if len(sha) != 64 or sha in seen or sha in excluded:
            return False
        seen.add(sha)
        rows.append({
            "sha256": sha, "label": label, "size": int(r.get("size") or 0),
            "family": r.get("family") or ("benign" if label == 0 else "unknown"),
            "kind": "file", "locator": r.get("locator") or r.get("path") or "",
            "bucket": bucket, "origin": origin,
        })
        return True

    # 黑：v2 已训练黑 + 新补 4,290
    v2_black = [r for r in v2 if r["split"] == "train_pool" and int(r["label"]) == 1]
    for r in v2_black:
        add(r, 1, "v2_train_black", r.get("bucket", "base"))
    black_base = len(rows)
    new_black_by: dict[str, list[dict]] = {}
    for name, origin in (
        ("manifest_incoming_mal.csv", "incoming_mal"),
        ("manifest_mb_w30.csv", "mb_w30"),
        ("manifest_malware_2024_12_new.csv", "mal2024"),
    ):
        for r in read(name):
            sha = (r.get("sha256") or "").lower()
            if sha in excluded or sha in seen:
                continue
            if (r.get("family") or "unknown").lower() in fixed_fams:
                continue
            loc = r.get("locator") or ""
            if origin == "incoming_mal" and month(loc) == "10":
                continue
            if origin == "mb_w30" and (r.get("first_seen") or "").startswith("2026-11"):
                continue
            new_black_by.setdefault(origin, []).append(r)
    for v in new_black_by.values():
        rng.shuffle(v)
    per: Counter = Counter()
    picked = 0
    # 优先新样本（incoming/MB），再用旧 2024-12 补足；避免旧样本淹没新样本
    for origin, cap in (("incoming_mal", 2800), ("mb_w30", 1200), ("mal2024", 4290)):
        got = 0
        for r in new_black_by.get(origin, []):
            if got >= cap or picked >= 4290:
                break
            fam = (r.get("family") or "unknown").lower()
            if per[fam] >= 80:
                continue
            if add(r, 1, origin, "new_black"):
                per[fam] += 1
                got += 1
                picked += 1
        print(f"[black] {origin} picked {got}", flush=True)
        if picked >= 4290:
            break
    print(f"[black] v2 {black_base} + new {picked} = {len(rows)}", flush=True)

    # 白：优先安装包白（已签名来源）与 v27 未用 reserve，再 v27 train
    inst = [r for r in read("manifest_white_w30_installers.csv") if not vendor_bad(r)]
    v27 = [r for r in read("manifest_white_v27_train.csv") if not vendor_bad(r)]
    comp = [r for r in read("white_composition.csv") if not vendor_bad(r)]
    used_v27 = {(r.get("sha256") or "").lower() for r in v27}
    reserve_third = [
        r for r in comp
        if (r.get("sha256") or "").lower() not in used_v27
        and r.get("bucket") in ("third_dll", "third_exe", "third_installer")
    ]
    by_bucket_v27: dict[str, list[dict]] = {}
    for r in v27:
        by_bucket_v27.setdefault(r.get("bucket", ""), []).append(r)
    by_bucket_res: dict[str, list[dict]] = {}
    for r in reserve_third:
        by_bucket_res.setdefault(r.get("bucket", ""), []).append(r)
    for bucket in ("system_dll", "third_dll", "third_exe", "third_installer"):
        rng.shuffle(by_bucket_v27.get(bucket, []))
        rng.shuffle(by_bucket_res.get(bucket, []))
    inst_by: dict[str, list[dict]] = {}
    for r in inst:
        inst_by.setdefault(r.get("bucket", "third_exe"), []).append(r)
    for bucket in inst_by:
        rng.shuffle(inst_by[bucket])

    def take(bucket: str, n: int) -> int:
        got = 0
        # 安装包白优先（third_exe/third_dll）
        for r in inst_by.get(bucket, []):
            if got >= n:
                break
            if add(r, 0, "white_installer", bucket):
                got += 1
        # reserve 优先（v27 未用，更多新样本）
        for r in by_bucket_res.get(bucket, []):
            if got >= n:
                break
            if add(r, 0, "white_reserve", bucket):
                got += 1
        # v27 train 补足
        for r in by_bucket_v27.get(bucket, []):
            if got >= n:
                break
            if add(r, 0, "white_v27", bucket):
                got += 1
        return got

    counts = {
        "system_dll": take("system_dll", 6400),
        "third_dll": take("third_dll", 4800),
        # 4,800 = 4,549 第三方 EXE + 251 安装器（安装器池实际只有 251 个可用）
        "third_exe": take("third_exe", 4549) + take("third_installer", 251),
    }
    print(f"[white] {counts} total {len(rows)-black_base-picked}", flush=True)

    # 精确 1:1.1：白 16,000，黑应 14,545
    black = [r for r in rows if r["label"] == 1]
    white = [r for r in rows if r["label"] == 0]
    if len(black) > 14545:
        # 家族配额下采样
        rng.shuffle(black)
        per = Counter()
        keep = []
        for r in black:
            fam = r["family"].lower()
            if per[fam] >= 1000:
                continue
            per[fam] += 1
            keep.append(r)
            if len(keep) >= 14545:
                break
        black = keep
    rows = black + white
    rng.shuffle(rows)
    print(f"[final] black {len(black)} white {len(white)} ratio white/black {len(white)/max(1,len(black)):.4f}", flush=True)

    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin"]
    with OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader(); w.writerows(rows)
    report = {
        "total": len(rows),
        "black": len(black), "white": len(white),
        "ratio_white_per_black": round(len(white) / max(1, len(black)), 4),
        "white_buckets": dict(Counter(r["bucket"] for r in white)),
        "black_origins": dict(Counter(r["origin"] for r in black)),
        "white_origins": dict(Counter(r["origin"] for r in white)),
        "new_vs_v2": sum(1 for r in rows if r["sha256"] not in v2_all),
        "excluded_v2_tests": len(v2_test),
        "note": "4:3:3 白 16,000；黑 14,545；fixed/temporal/white/bazaar/live 全部排除",
    }
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
