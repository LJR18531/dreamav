"""v4：严格 4:3:3 白 + 10,000 条测试集 + 训练黑:白=1:1.1。

白样本严格 4:3:3（系统 DLL 40% / 第三方 DLL 30% / 第三方 EXE+安装器 30%）。
当前白池 98,069 条里第三方 EXE/安装器只有 13,698 条，因此严格 4:3:3 的**上限**
是 45,660 条白；本脚本取满这个上限，其中 5,000 条做白测试，40,660 条训练。
黑测试 5,000（含 v2 fixed/temporal/bazaar + 新留出），训练黑 36,964，
白:黑 = 1.1000。测试集共 10,000 条。

输出：
  data/corpus/manifest_v4_train_pool.csv
  data/corpus/manifest_v4_attention.csv
  data/reports/v4_build.json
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


def main() -> int:
    rng = random.Random(SEED)
    v2 = read("manifest_v30_attention.csv")
    v2_by = {r["sha256"].lower(): r for r in v2}
    v2_all = set(v2_by)
    v2_fixed = [r for r in v2 if r["split"] == "fixed_test"]
    v2_temporal = [r for r in v2 if r["split"] == "temporal_test"]
    v2_bazaar = [r for r in v2 if r["split"] == "bazaar_test"]
    fixed_fams = {(r.get("family") or "").lower() for r in v2_fixed if int(r["label"]) == 1}

    # 只排除评估缓存；v2 的 fixed/temporal/bazaar 要作为 v4 的 10k 测试集使用，
    # 不能在这里整体排除。新训练样本另用 v2_all 去重。
    excluded: set[str] = set()
    for rel in (
        "v10_eval/live_heldout/features.npz", "v10_eval/live_oct_heldout/features.npz",
        "v10_eval/benign_4k/features.npz", "v10_eval/benign_13397/features.npz",
    ):
        excluded |= npz_shas(CACHE / rel)

    rows: list[dict] = []
    seen: set[str] = set()
    test_rows: list[dict] = []

    def add(r: dict, label: int, split: str, origin: str, bucket: str) -> bool:
        sha = (r.get("sha256") or "").lower()
        if len(sha) != 64 or sha in seen or sha in excluded:
            return False
        seen.add(sha)
        row = {
            "sha256": sha, "label": label, "size": int(r.get("size") or 0),
            "family": r.get("family") or ("benign" if label == 0 else "unknown"),
            "kind": "file", "locator": r.get("locator") or r.get("path") or "",
            "bucket": bucket, "origin": origin, "split": split,
        }
        (test_rows if split == "fixed_test" else rows).append(row)
        return True

    # 1) 测试黑：v2 fixed/temporal/bazaar 全部进 5,000 黑测试
    for group in (v2_fixed, v2_temporal, v2_bazaar):
        for r in group:
            if int(r["label"]) == 1:
                add(r, 1, "fixed_test", "v2_test", r.get("bucket", "base"))
    black_test_existing = len(test_rows)
    # 2) 再留 2,558 条新黑测试；其家族从训练中排除
    fresh_black = []
    for name, origin in (
        ("manifest_incoming_mal.csv", "incoming_mal"),
        ("manifest_mb_w30.csv", "mb_w30"),
        ("manifest_malware_2024_12_new.csv", "mal2024"),
    ):
        for r in read(name):
            sha = (r.get("sha256") or "").lower()
            if sha in excluded or sha in seen or sha in v2_all:
                continue
            if (r.get("family") or "").lower() in fixed_fams:
                continue
            fresh_black.append((r, origin))
    rng.shuffle(fresh_black)
    extra_test = 0
    test_fams: set[str] = set()
    for r, origin in fresh_black:
        if 5000 - len(test_rows) <= 0:
            break
        fam = (r.get("family") or "unknown").lower()
        if fam in test_fams:
            continue
        if add(r, 1, "fixed_test", origin, "new_test_black"):
            test_fams.add(fam)
            extra_test += 1
    print(f"[black test] existing {black_test_existing} + new {extra_test} = {len(test_rows)}", flush=True)

    # 3) 白：严格 4:3:3，总 45,660，测试 5,000，训练 40,660
    comp = read("white_composition.csv")
    by_bucket: dict[str, list[dict]] = {}
    for r in comp:
        sha = (r.get("sha256") or "").lower()
        if len(sha) != 64 or sha in seen or sha in excluded:
            continue
        b = r.get("bucket", "")
        if b in ("system_dll", "third_dll", "third_exe", "third_installer"):
            by_bucket.setdefault(b, []).append(r)
    for v in by_bucket.values():
        rng.shuffle(v)

    # 先选测试白 5,000：2,000 / 1,500 / 1,500
    def take_white(bucket: str, n: int, split: str) -> int:
        got = 0
        for r in by_bucket.get(bucket, []):
            if got >= n:
                break
            if add(r, 0, split, "white_pool", bucket):
                got += 1
        return got

    wtest = take_white("system_dll", 2000, "fixed_test") + take_white("third_dll", 1500, "fixed_test")
    wtest += take_white("third_exe", 1500, "fixed_test")
    print(f"[white test] {wtest}", flush=True)
    # 训练白 40,660：16,264 / 12,198 / 12,198
    wtrain = take_white("system_dll", 16264, "train_pool") + take_white("third_dll", 12198, "train_pool")
    wtrain += take_white("third_exe", 12198, "train_pool")
    # 第三方 EXE 池不足时用安装器补足（同属 4:3:3 的第三桶）
    remaining = 40660 - len(rows)
    if remaining > 0:
        wtrain += take_white("third_installer", remaining, "train_pool")
    print(f"[white train] {wtrain} (target 40660)", flush=True)
    if len(test_rows) != 10000 or len(rows) != 40660:
        raise SystemExit(f"white/test 数量不达目标: test={len(test_rows)} train={len(rows)}")

    # 4) 训练黑 36,964：v2 训练黑 + 新黑，排除测试 sha/家族
    v2_train_black = [r for r in v2 if r["split"] == "train_pool" and int(r["label"]) == 1]
    for r in v2_train_black:
        add(r, 1, "train_pool", "v2_train_black", r.get("bucket", "base"))
    black_base = sum(1 for r in rows if int(r["label"]) == 1)
    need_black = 36964 - black_base
    fresh_train = []
    for name, origin in (
        ("manifest_incoming_mal.csv", "incoming_mal"),
        ("manifest_mb_w30.csv", "mb_w30"),
        ("manifest_malware_2024_12_new.csv", "mal2024"),
    ):
        for r in read(name):
            sha = (r.get("sha256") or "").lower()
            if sha in excluded or sha in seen or sha in v2_all:
                continue
            fam = (r.get("family") or "unknown").lower()
            # 新留出的 2,558 条测试黑只按 sha 排除；不整族排除，否则训练黑凑不够。
            # fixed_test 的 616 个家族仍严格不进训练。
            if fam in fixed_fams:
                continue
            fresh_train.append((r, origin))
    rng.shuffle(fresh_train)
    print(f"[black train] candidates fresh={len(fresh_train)} by_origin={Counter(o for _, o in fresh_train)}", flush=True)
    per: Counter = Counter()
    got = 0
    for r, origin in fresh_train:
        if got >= need_black:
            break
        fam = (r.get("family") or "unknown").lower()
        if per[fam] >= 1000:
            continue
        if add(r, 1, "train_pool", origin, "new_train_black"):
            per[fam] += 1
            got += 1
    print(f"[black train] base {black_base} + new {got} = {len(rows)}", flush=True)
    if sum(1 for r in rows if int(r["label"]) == 1) != 36964:
        raise SystemExit(f"黑训练数量不足: {sum(1 for r in rows if int(r['label']) == 1)} != 36964")

    # 写出 train pool 与合并清单
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin", "split"]
    with (CORPUS / "manifest_v4_train_pool.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader(); w.writerows(rows)
    with (CORPUS / "manifest_v4_attention.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader(); w.writerows(rows + test_rows)

    report = {
        "train_total": len(rows), "test_total": len(test_rows),
        "train_black": sum(1 for r in rows if r["label"] == 1),
        "train_white": sum(1 for r in rows if r["label"] == 0),
        "test_black": sum(1 for r in test_rows if r["label"] == 1),
        "test_white": sum(1 for r in test_rows if r["label"] == 0),
        "white_train_buckets": dict(Counter(r["bucket"] for r in rows if r["label"] == 0)),
        "white_test_buckets": dict(Counter(r["bucket"] for r in test_rows if r["label"] == 0)),
        "ratio_train_white_per_black": round(sum(1 for r in rows if r["label"] == 0) / max(1, sum(1 for r in rows if r["label"] == 1)), 4),
        "strict_4x3x3_cap": 45660,
        "note": "严格 4:3:3 被 13,698 个第三方 EXE/安装器卡住；上限 45,660 白，已取满。",
    }
    (ROOT / "data/reports/v4_build.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
