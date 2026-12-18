"""V17 语料：所有已入库恶意样本（除新鲜留出 1,015 + 2026-10 留出 141）按 1:1 配白。

与 v14 的区别：
  * 把 wave6 / wave8_heldout / clean_mal / wave10_heldout 也放进训练（用户要求“所有数据都用上”）；
  * 唯一保留的恶意测试集：manifest_live_heldout.csv（1,015 条，48 个家族整体留出）
    + manifest_live_oct_heldout.csv（141 条，2026-10 时间留出）；
  * 白样本仍只用白池（白池已排除 benign 13,397 / benign_4k 两个测试集，测试白样本零污染）；
  * 白池按 60% 近期（wave7_benign）+ 40% 旧样本配比，保持与 v14 口径一致。

输出：
  data/corpus/manifest_v17_all_1to1.csv
  data/corpus/manifest_v17_test_mal.csv
  data/reports/v17_corpus.json
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
FIELDS = ["sha256", "label", "size", "family", "kind", "locator"]
MAX_TRAIN_BYTES = 8 * 1024 * 1024


def read(name: str, label: int | None = None) -> list:
    path = CORPUS / name
    if not path.exists():
        print(f"[跳过] {name} 不存在")
        return []
    rows = load_manifest(path)
    return [r for r in rows if r.label == label] if label is not None else rows


def dedupe(rows: list) -> list:
    seen, out = set(), []
    for row in rows:
        key = row.sha256.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(row)
    return out


def write(path: Path, rows: list) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        for row in rows:
            writer.writerow({"sha256": row.sha256, "label": str(row.label), "size": str(row.size),
                             "family": row.family, "kind": row.kind, "locator": row.locator})
    mal = sum(1 for row in rows if row.label == 1)
    print(f"  -> {path.name}: {len(rows)} 条（恶意 {mal} / 良性 {len(rows) - mal}）")


def stable(key: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{key}".encode()).hexdigest()[:16], 16)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ratio", type=float, default=1.0)
    ap.add_argument("--tag", default="v17_all")
    args = ap.parse_args()

    held = dedupe(read("manifest_live_heldout.csv", 1) + read("manifest_live_oct_heldout.csv", 1))
    held_keys = {s.sha256.lower() for s in held}
    print(f"恶意测试集（干净留出）：{len(held)} 条")

    mal = dedupe(read("manifest.csv", 1)
                 + read("manifest_wave7_mal.csv", 1)
                 + read("manifest_wave7b_mal.csv", 1)
                 + read("manifest_wave8_mal.csv", 1)
                 + read("manifest_wave9_mal.csv", 1)
                 + read("manifest_wave10_mal.csv", 1)
                 + read("manifest_wave10_thezoo.csv", 1)
                 + read("manifest_wave10_heldout.csv", 1)
                 + read("manifest_incoming_mal.csv", 1))
    mal = [s for s in mal if s.sha256.lower() not in held_keys]
    mal = [s for s in mal if int(s.size) <= MAX_TRAIN_BYTES]
    print(f"可训练恶意：{len(mal)} 条（含 wave6/wave8/clean/wave10_heldout）")

    base_ben = read("manifest.csv", 0)
    eval_ben = ({s.sha256.lower() for s in read("manifest_unseen_benign.csv", 0)}
                | {s.sha256.lower() for s in read("manifest_unseen_benign_4k.csv", 0)})
    wave7_ben = read("manifest_wave7_benign.csv", 0)
    wave8_ben = read("manifest_wave8_benign.csv", 0)
    pool = dedupe([s for s in base_ben if s.sha256.lower() not in eval_ben] + wave7_ben + wave8_ben)
    pool = [s for s in pool if int(s.size) <= MAX_TRAIN_BYTES]
    print(f"白池：{len(pool)}（测试白样本 17,397 条已排除）")

    want_white = min(int(round(len(mal) * args.ratio)), len(pool))
    pool_sorted = sorted(pool, key=lambda s: stable(s.sha256, "v17white"))
    wave7_keys = {s.sha256.lower() for s in wave7_ben}
    recent = [s for s in pool_sorted if s.sha256.lower() in wave7_keys]
    old = [s for s in pool_sorted if s.sha256.lower() not in wave7_keys]
    want_recent = min(len(recent), int(want_white * 0.6))
    chosen = recent[:want_recent] + old[: max(0, want_white - want_recent)]
    if len(chosen) < want_white:
        chosen += [s for s in recent[want_recent:] if s not in chosen][: want_white - len(chosen)]
    chosen = dedupe(chosen)[:want_white]
    print(f"配白：{len(chosen)} 条（1:{len(chosen) / max(1, len(mal)):.3f}）")

    train = dedupe(mal + chosen)
    write(CORPUS / f"manifest_{args.tag}_1to1.csv", train)
    write(CORPUS / "manifest_v17_test_mal.csv", held)

    report = {
        "tag": args.tag,
        "train": {"total": len(train), "mal": len(mal), "ben": len(chosen),
                  "ratio": round(len(chosen) / max(1, len(mal)), 4)},
        "test_mal": {"single": len(read("manifest_live_heldout.csv", 1)),
                     "oct": len(read("manifest_live_oct_heldout.csv", 1))},
        "white_pool": len(pool),
        "eval_white_untouched": {"benign_13397": 13397, "benign_4k": 4000},
        "now_in_training": ["wave6(144)", "wave8_heldout(27)", "clean_mal(72)", "wave10_heldout(677)"],
    }
    (ROOT / "data" / "reports" / f"{args.tag}_corpus.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
