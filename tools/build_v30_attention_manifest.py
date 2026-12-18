"""构建 v30 注意力实验清单：v29 干净基座 + 新黑/新白 + 时间/供应商隔离测试。

输出 ``data/corpus/manifest_v30_attention.csv``，列：
``sha256,label,size,family,kind,locator,bucket,origin,split``

split 约定：
* ``fixed_test``       —— 复用 v29 干净 split 的 test sha，保证与 v29 同口径对比；
* ``temporal_test``    —— 新黑里按月份/最新 first_seen 留出的时间隔离测试；
* ``white_vendor_test``—— 新安装包中整供应商留出的白测试（若已有安装包清单）；
* ``train_pool``       —— 其余，训练脚本内部再切 val。

所有选择都是确定性的（seed 固定）；不修改任何源文件。
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CORPUS = ROOT / "data" / "corpus"
CACHE = ROOT / "data" / "cache"
OUT = CORPUS / "manifest_v30_attention.csv"
REPORT = ROOT / "data" / "reports" / "v30_attention_manifest.json"
SEED = 20261127


def read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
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


def excluded_shas() -> set[str]:
    """只排除评估集；不能把 base manifest 自己排除掉。"""
    out: set[str] = set()
    for rel in (
        "v10_eval/live_heldout/features.npz",
        "v10_eval/live_oct_heldout/features.npz",
        "v10_eval/benign_4k/features.npz",
        "v10_eval/benign_13397/features.npz",
        "v10_eval/wave10_heldout/features.npz",
        "v10_eval/wave7b/features.npz",
        "v10_eval/wave6/features.npz",
    ):
        out |= npz_shas(CACHE / rel)
    return out


def month_of(path: str) -> str:
    m = re.search(r"20\d{2}[-_/](\d{2})", path)
    if not m:
        m = re.search(r"20\d{2}(\d{2})", path)
    return m.group(1) if m else "?"


def cap_sample(rows: list[dict], limit: int, cap: int, rng: random.Random, key: str = "family") -> list[dict]:
    rows = list(rows)
    rng.shuffle(rows)
    per: Counter = Counter()
    out = []
    for r in rows:
        fam = (r.get(key) or "_unknown").lower()
        if cap and per[fam] >= cap:
            continue
        per[fam] += 1
        out.append(r)
        if len(out) >= limit:
            break
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--report", default=str(REPORT))
    args = ap.parse_args()
    rng = random.Random(SEED)

    base = read_csv(CORPUS / "manifest_vision_v29.csv")
    if not base:
        raise SystemExit("缺少 manifest_vision_v29.csv")
    split = json.loads((ROOT / "data/models/seq_attn/v29_clean/split.json").read_text(encoding="utf-8"))
    fixed_test = {s.lower() for s in split["test_sha"]}
    excluded = excluded_shas()

    rows: list[dict] = []
    seen: set[str] = set()

    def add(row: dict) -> bool:
        sha = (row.get("sha256") or "").strip().lower()
        if len(sha) != 64 or sha in seen or sha in excluded:
            return False
        seen.add(sha)
        rows.append(row)
        return True

    for r in base:
        sha = r["sha256"].lower()
        add({
            "sha256": sha, "label": int(r["label"]), "size": int(r["size"]),
            "family": r.get("family", "Unknown"), "kind": r.get("kind", "file"),
            "locator": r["locator"], "bucket": "base", "origin": "v29_clean",
            "split": "fixed_test" if sha in fixed_test else "train_pool",
        })
    base_count = len(rows)
    fixed_fams = {
        (r.get("family") or "Unknown").lower()
        for r in rows
        if r["split"] == "fixed_test" and int(r["label"]) == 1
    }
    print(
        f"[base] {base_count}（fixed_test {sum(1 for r in rows if r['split']=='fixed_test')}，"
        f"fixed 家族 {len(fixed_fams)}）",
        flush=True,
    )

    def vendor_test_file(row: dict) -> bool:
        blob = " ".join(
            str(row.get(k) or "") for k in ("locator", "path", "source", "source_installer", "company", "product")
        ).lower()
        return any(x in blob for x in ("videolan", "vlc", "putty"))

    # base train 里若有 VLC/PuTTY，也从训练移除以保证 vendor 隔离（fixed 不动）
    kept = []
    for r in rows:
        if r["split"] == "train_pool" and vendor_test_file(r):
            continue
        kept.append(r)
    rows = kept
    print(f"[base] 移除 train 中 VLC/PuTTY 后 {len(rows)}", flush=True)

    # ---------------- 新黑：incoming_mal 2026-03..10
    incoming = read_csv(CORPUS / "manifest_incoming_mal.csv")
    inc = []
    for r in incoming:
        sha = (r.get("sha256") or "").lower()
        if sha in excluded or sha in seen:
            continue
        month = month_of(r.get("locator", ""))
        if month not in {"03", "04", "05", "06", "07", "08", "09", "10"}:
            continue
        rr = dict(r)
        rr["_month"] = month
        inc.append(rr)
    # 时间隔离：整个 2026-10 都留出，绝不能有 10 月样本进训练。
    oct_rows = [r for r in inc if r["_month"] == "10"]
    temporal = oct_rows  # 不再只取 300，避免剩余 10 月样本漏进训练
    temporal_shas = {r["sha256"].lower() for r in temporal}
    rest_inc = [r for r in inc if r["sha256"].lower() not in temporal_shas]
    rest_inc = [r for r in rest_inc if (r.get("family") or "Unknown").lower() not in fixed_fams]
    inc_pick = cap_sample(rest_inc, 2200, 100, rng)
    for r in inc_pick + temporal:
        add({
            "sha256": r["sha256"].lower(), "label": 1, "size": int(r["size"]),
            "family": r.get("family", "Unknown"), "kind": "file", "locator": r["locator"],
            "bucket": "incoming_mal", "origin": "incoming_mal",
            "split": "temporal_test" if r["sha256"].lower() in temporal_shas else "train_pool",
        })
    print(f"[new black] incoming_mal {len(inc_pick)} train + {len(temporal)} temporal（已按 fixed 家族过滤）", flush=True)

    # ---------------- 新黑：Bazaar 2026.09
    # fixed_test 里已有 610 条 Bazaar.2026.09；再放 Bazaar 进训练就是同家族泄漏。
    # 因此 Bazaar 只保留 200 条独立的 source-shift 测试，不进训练。
    bz = [r for r in read_csv(CORPUS / "manifest_bazaar_windows_pe.csv") if (r.get("sha256") or "").lower() not in seen]
    rng.shuffle(bz)
    bz_test = bz[:200]
    for r in bz_test:
        add({
            "sha256": r["sha256"].lower(), "label": 1, "size": int(r["size"]),
            "family": r.get("family", "Bazaar.2026.09"), "kind": "file", "locator": r["locator"],
            "bucket": "bazaar", "origin": "bazaar", "split": "bazaar_test",
        })
    print(f"[new black] bazaar 0 train + {len(bz_test)} source-shift test（家族与 fixed 重叠，不进训练）", flush=True)

    # ---------------- 新黑：MB w30 最新
    mb = [r for r in read_csv(CORPUS / "manifest_mb_w30.csv") if (r.get("sha256") or "").lower() not in seen]
    mb = [r for r in mb if (r.get("family") or "unknown").lower() not in fixed_fams]
    mb.sort(key=lambda r: (r.get("first_seen") or "", r.get("sha256") or ""), reverse=True)
    # 整个 2026-11 留出，避免同月样本进训练
    mb_time = [r for r in mb if (r.get("first_seen") or "").startswith("2026-11")]
    mb_time_shas = {r["sha256"].lower() for r in mb_time}
    for r in mb:
        add({
            "sha256": r["sha256"].lower(), "label": 1, "size": int(r["size"]),
            "family": r.get("family", "unknown"), "kind": "file", "locator": r["locator"],
            "bucket": "mb_w30", "origin": "mb_w30",
            "split": "temporal_test" if r["sha256"].lower() in mb_time_shas else "train_pool",
        })
    print(f"[new black] mb_w30 {len(mb)}（temporal {len(mb_time)}，已按 fixed 家族过滤）", flush=True)

    # ---------------- 旧黑补 1000（时间衰减用，家族配额）
    old = [r for r in read_csv(CORPUS / "manifest_malware_2024_12_new.csv") if (r.get("sha256") or "").lower() not in seen]
    old = [r for r in old if (r.get("family") or "unknown").lower() not in fixed_fams]
    old_pick = cap_sample(old, 1000, 40, rng)
    for r in old_pick:
        add({
            "sha256": r["sha256"].lower(), "label": 1, "size": int(r["size"]),
            "family": r.get("family", "unknown"), "kind": "file", "locator": r["locator"],
            "bucket": "mal2024", "origin": "mal2024", "split": "train_pool",
        })
    print(f"[new black] mal2024 {len(old_pick)}", flush=True)

    # ---------------- 新白：v27 未用的第三方 reserve
    comp = read_csv(CORPUS / "white_composition.csv")
    used_white = set()
    for name in ("manifest_white_v27_train.csv", "manifest_white_v27_test.csv"):
        used_white |= {(r.get("sha256") or "").lower() for r in read_csv(CORPUS / name)}
    reserve = [
        r for r in comp
        if (r.get("sha256") or "").lower() not in seen
        and (r.get("sha256") or "").lower() not in used_white
        and (r.get("sha256") or "").lower() not in excluded
        and r.get("bucket") in ("third_dll", "third_exe", "third_installer")
        and not vendor_test_file(r)
    ]
    by_bucket: dict[str, list[dict]] = defaultdict(list)
    for r in reserve:
        by_bucket[r["bucket"]].append(r)
    picks: list[dict] = []
    for bucket, n in (("third_dll", 2000), ("third_exe", 1500), ("third_installer", 500)):
        pool = by_bucket.get(bucket, [])
        rng.shuffle(pool)
        picks.extend(pool[:n])
    for r in picks:
        add({
            "sha256": r["sha256"].lower(), "label": 0, "size": int(r["size"]),
            "family": "benign", "kind": "file", "locator": r["path"],
            "bucket": r["bucket"], "origin": "white_reserve", "split": "train_pool",
        })
    print(f"[new white] reserve {len(picks)}（{Counter(r['bucket'] for r in picks)}）", flush=True)

    # ---------------- 新白：已解包的安装器（若存在）
    inst = read_csv(CORPUS / "manifest_white_w30_installers.csv")
    inst_pick = [r for r in inst if (r.get("sha256") or "").lower() not in seen]
    for r in inst_pick:
        split_name = "white_vendor_test" if vendor_test_file(r) else "train_pool"
        add({
            "sha256": r["sha256"].lower(), "label": 0, "size": int(r["size"]),
            "family": "benign", "kind": "file", "locator": r["locator"],
            "bucket": r.get("bucket", "third_exe"), "origin": "white_installer",
            "split": split_name,
        })
    print(f"[new white] installers {len(inst_pick)}", flush=True)

    # 最终硬闸：训练集绝不允许出现 fixed_test 的恶意家族
    before = len(rows)
    rows = [
        r for r in rows
        if not (r["split"] == "train_pool" and int(r["label"]) == 1
                and (r.get("family") or "Unknown").lower() in fixed_fams)
    ]
    if len(rows) != before:
        print(f"[clean] 移除 train 中 fixed 家族残留 {before - len(rows)} 条", flush=True)

    # ---------------- 统计/写出
    counts = Counter(r["split"] for r in rows)
    labels = Counter((r["split"], r["label"]) for r in rows)
    origins = Counter(r["origin"] for r in rows)
    print(f"[total] {len(rows)} splits={dict(counts)}", flush=True)
    print(f"[total] labels={dict(labels)}", flush=True)
    print(f"[total] origins={dict(origins)}", flush=True)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin", "split"]
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    report = {
        "total": len(rows),
        "base": base_count,
        "splits": dict(counts),
        "labels": {f"{k[0]}:{k[1]}": v for k, v in labels.items()},
        "origins": dict(origins),
        "seed": SEED,
        "out": str(out),
        "note": "fixed_test 复用 v29_clean test sha；temporal/white_vendor 为新增隔离测试",
    }
    rp = Path(args.report)
    rp.parent.mkdir(parents=True, exist_ok=True)
    rp.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[write] {out} / {rp}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
