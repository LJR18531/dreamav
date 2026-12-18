"""v5：把新挖到的 EXE/安装器计入后，严格 4:3:3 的最大白集 + 10k 测试 + 1:1.1。

当前第三方 EXE/安装器池 17,998，因此严格 4:3:3 白上限 = 17,998/0.3 ≈ 59,993。
本脚本取 59,990：
  白测试 5,000（2,000 system / 1,500 third DLL / 1,500 third EXE+installer）
  白训练 54,990（21,996 / 16,497 / 16,497）
  黑训练 49,991（白:黑=1.1000）
  黑测试 5,000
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
    v2_all = {(r["sha256"] or "").lower() for r in v2}
    v2_test = [r for r in v2 if r["split"] != "train_pool"]
    fixed_fams = {(r.get("family") or "").lower() for r in v2 if r["split"] == "fixed_test" and int(r["label"]) == 1}
    eval_excluded = set()
    for rel in (
        "v10_eval/live_heldout/features.npz", "v10_eval/live_oct_heldout/features.npz",
        "v10_eval/benign_4k/features.npz", "v10_eval/benign_13397/features.npz",
    ):
        eval_excluded |= npz_shas(CACHE / rel)

    # ---------- 白 master ----------
    master: dict[str, dict] = {}
    for name in ("white_composition.csv", "manifest_white_exe_gap_union.csv",
                 "manifest_white_choco_gap.csv", "manifest_white_w30_installers.csv"):
        for r in read(name):
            sha = (r.get("sha256") or "").lower()
            if len(sha) != 64 or sha in eval_excluded:
                continue
            loc = r.get("locator") or r.get("path") or ""
            bucket = r.get("bucket") or ""
            if bucket not in ("system_dll", "third_dll", "third_exe", "third_installer"):
                ext = Path(loc).suffix.lower()
                bucket = "third_installer" if ext in (".msi", ".msix", ".appx", ".msixbundle", ".appxbundle") else "third_exe"
            if not loc or bucket not in ("system_dll", "third_dll", "third_exe", "third_installer"):
                continue
            old = master.get(sha)
            if old is None or (old.get("bucket") not in ("third_exe", "third_installer") and bucket in ("third_exe", "third_installer")):
                master[sha] = {
                    "sha256": sha, "label": 0, "size": int(r.get("size") or 0),
                    "family": "benign", "kind": "file", "locator": loc,
                    "bucket": bucket, "origin": "white_master",
                }
    by_bucket: dict[str, list[dict]] = {}
    for r in master.values():
        by_bucket.setdefault(r["bucket"], []).append(r)
    for v in by_bucket.values():
        rng.shuffle(v)
    print("[white master]", {k: len(v) for k, v in by_bucket.items()}, flush=True)

    rows: list[dict] = []
    test_rows: list[dict] = []
    seen: set[str] = set()

    def add(r: dict, label: int, split: str, origin: str, bucket: str, allow_v2: bool = False) -> bool:
        sha = r["sha256"].lower()
        if sha in seen or sha in eval_excluded:
            return False
        if sha in v2_all and not allow_v2:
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

    # ---------- 白测试 5,000：2,000 / 1,500 / 1,500 ----------
    def take_white(bucket: str, n: int, split: str, origin: str, allow_v2: bool = False) -> int:
        got = 0
        for r in by_bucket.get(bucket, []):
            if got >= n:
                break
            if add(r, 0, split, origin, bucket, allow_v2=allow_v2):
                got += 1
        return got

    wt = take_white("system_dll", 2000, "fixed_test", "white_test")
    wt += take_white("third_dll", 1500, "fixed_test", "white_test")
    wt += take_white("third_exe", 1500, "fixed_test", "white_test")
    print(f"[white test] {wt} (target 5000)", flush=True)

    # ---------- 白训练 54,990：21,996 / 16,497 / 16,497 ----------
    wtr = take_white("system_dll", 21996, "train_pool", "white_train", allow_v2=True)
    wtr += take_white("third_dll", 16497, "train_pool", "white_train", allow_v2=True)
    wtr += take_white("third_exe", 16497, "train_pool", "white_train", allow_v2=True)
    print(f"[white train] {wtr} (target 54990)", flush=True)
    if len(test_rows) != 5000 or len(rows) != 54990:
        raise SystemExit(f"白数量不达目标: test={len(test_rows)} train={len(rows)}")

    # ---------- 黑测试 5,000 ----------
    for r in v2_test:
        if int(r["label"]) == 1:
            add(r, 1, "fixed_test", "v2_test", r.get("bucket", "base"), allow_v2=True)
    fresh_black = []
    for name, origin in (
        ("manifest_incoming_mal.csv", "incoming_mal"),
        ("manifest_mb_w30.csv", "mb_w30"),
        ("manifest_malware_2024_12_new.csv", "mal2024"),
    ):
        for r in read(name):
            sha = (r["sha256"] or "").lower()
            if sha in v2_all or sha in seen or sha in eval_excluded:
                continue
            if (r.get("family") or "").lower() in fixed_fams:
                continue
            fresh_black.append((r, origin))
    rng.shuffle(fresh_black)
    for r, origin in fresh_black:
        if len(test_rows) >= 10000:
            break
        add(r, 1, "fixed_test", origin, "new_test_black")
    print(f"[black test] {sum(1 for r in test_rows if r['label']==1)}", flush=True)

    # ---------- 黑训练 49,991 ----------
    v2_black = [r for r in v2 if r["split"] == "train_pool" and int(r["label"]) == 1]
    for r in v2_black:
        add(r, 1, "train_pool", "v2_train_black", r.get("bucket", "base"), allow_v2=True)
    need = 49991 - sum(1 for r in rows if int(r["label"]) == 1)
    per = Counter()
    got = 0
    for r, origin in fresh_black:
        if got >= need:
            break
        fam = (r.get("family") or "unknown").lower()
        if per[fam] >= 10000:
            continue
        if add(r, 1, "train_pool", origin, "new_train_black"):
            per[fam] += 1; got += 1
    print(f"[black train] base + {got} = {sum(1 for r in rows if int(r['label'])==1)}", flush=True)
    if len(test_rows) != 10000 or len(rows) != 104981:
        raise SystemExit(f"总数不达目标: test={len(test_rows)} train={len(rows)}")

    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin", "split"]
    with (CORPUS / "manifest_v5_train_pool.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader(); w.writerows(rows)
    with (CORPUS / "manifest_v5_attention.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader(); w.writerows(rows + test_rows)
    report = {
        "train_total": len(rows), "test_total": len(test_rows),
        "train_black": sum(1 for r in rows if r["label"] == 1),
        "train_white": sum(1 for r in rows if r["label"] == 0),
        "test_black": sum(1 for r in test_rows if r["label"] == 1),
        "test_white": sum(1 for r in test_rows if r["label"] == 0),
        "white_train_buckets": dict(Counter(r["bucket"] for r in rows if r["label"] == 0)),
        "white_test_buckets": dict(Counter(r["bucket"] for r in test_rows if r["label"] == 0)),
        "ratio_train": round(sum(1 for r in rows if r["label"] == 0) / max(1, sum(1 for r in rows if r["label"] == 1)), 4),
        "third_exe_pool": len(by_bucket.get("third_exe", [])) + len(by_bucket.get("third_installer", [])),
        "strict_cap": 62900,
        "chosen_white_total": 59990,
    }
    (ROOT / "data/reports/v5_build.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
