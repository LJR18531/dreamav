"""构建 V12 语料：1:1 训练清单（现有白样本一条不动；黑样本加入 Live-Malware-DB 新样本）。

与 v11 的差别：
  * 新增 ``manifest_incoming_mal.csv``（Live-Malware-DB 2026-10，PE 已过校验）；
  * 新样本按**家族**稳定切 30% 做留出（`manifest_live_heldout.csv`），其余进训练；
  * 默认 ``--ratio 1.0``（用户要求 1:1），白从现有白池抽，语料白总数不变；
  * 评测口径不变：wave6 / clean-72 / benign 13,397 / benign 4k 不进训练。

输出：
  data/corpus/manifest_v12_train_1to1.csv
  data/corpus/manifest_live_heldout.csv
  data/reports/v12_corpus.json

用法：
  python tools/build_corpus_v12.py
  python tools/build_corpus_v12.py --ratio 1.2
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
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


def split_live(rows: list) -> tuple[list, list, set]:
    """命名家族按家族切 30% 留出；Unknown 家族没有真实家族标签，按样本稳定切 20%。"""
    unknown = [row for row in rows if row.family.lower() == "unknown"]
    named = [row for row in rows if row.family.lower() != "unknown"]
    families = sorted({row.family for row in named})
    held = {family for family in families if stable(family, "v12live") % 100 < 30}
    if not held or len(held) == len(families):
        held = set()
        named_train = [row for row in named if stable(row.sha256, "v12live2") % 5 != 0]
        named_hold = [row for row in named if stable(row.sha256, "v12live2") % 5 == 0]
    else:
        named_train = [row for row in named if row.family not in held]
        named_hold = [row for row in named if row.family in held]
    unknown_train = [row for row in unknown if stable(row.sha256, "v12live2") % 5 != 0]
    unknown_hold = [row for row in unknown if stable(row.sha256, "v12live2") % 5 == 0]
    return named_train + unknown_train, named_hold + unknown_hold, held


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ratio", type=float, default=1.0)
    ap.add_argument("--tag", default="v12", help="输出清单前缀（如 v13）")
    args = ap.parse_args()

    base_mal = read("manifest.csv", 1)
    clean_heldout = read("manifest_unseen_mal.csv", 1)
    wave6 = read("manifest_wave6.csv")
    eval_mal = {s.sha256.lower() for s in clean_heldout} | {s.sha256.lower() for s in wave6}
    wave7 = read("manifest_wave7_mal.csv", 1)
    wave7b = read("manifest_wave7b_mal.csv", 1)
    wave8 = read("manifest_wave8_mal.csv", 1)
    wave9 = read("manifest_wave9_mal.csv", 1)
    wave10 = dedupe(read("manifest_wave10_mal.csv", 1) + read("manifest_wave10_thezoo.csv", 1))
    wave10_train = [s for s in wave10 if stable(s.sha256, "v11wave10") % 5 != 0]
    wave10_hold = [s for s in wave10 if stable(s.sha256, "v11wave10") % 5 == 0]

    live_all = dedupe(read("manifest_incoming_mal.csv", 1))
    live_all = [s for s in live_all if s.sha256.lower() not in eval_mal]
    live_train, live_hold, live_hold_set = split_live(live_all)
    live_hold_fams = sorted({s.family for s in live_hold}) or sorted(live_hold_set)
    print(f"Live-Malware 新样本: total={len(live_all)} train={len(live_train)} heldout={len(live_hold)} "
          f"families={len({s.family for s in live_all})} heldout_families={len(live_hold_fams)}")

    train_mal = dedupe([s for s in base_mal if s.sha256.lower() not in eval_mal]
                       + wave7 + wave7b + wave8 + wave9 + wave10_train + live_train)
    train_mal = [s for s in train_mal if int(s.size) <= MAX_TRAIN_BYTES]
    print(f"可训练恶意：base={len([s for s in base_mal if s.sha256.lower() not in eval_mal])} "
          f"wave7={len(wave7)} wave7b={len(wave7b)} wave8={len(wave8)} wave9={len(wave9)} "
          f"wave10={len(wave10_train)} live={len(live_train)} -> {len(train_mal)}")

    base_ben = read("manifest.csv", 0)
    eval_ben = {s.sha256.lower() for s in read("manifest_unseen_benign.csv", 0)}
    eval_ben |= {s.sha256.lower() for s in read("manifest_unseen_benign_4k.csv", 0)}
    pool = dedupe([s for s in base_ben if s.sha256.lower() not in eval_ben]
                  + read("manifest_wave7_benign.csv", 0) + read("manifest_wave8_benign.csv", 0))
    white_total = len(base_ben) + len(read("manifest_wave7_benign.csv", 0)) + len(read("manifest_wave8_benign.csv", 0))
    pool = [s for s in pool if int(s.size) <= MAX_TRAIN_BYTES]
    print(f"良性池：{len(pool)}（语料白总数 {white_total} 条不动）")

    n_mal = len(train_mal)
    want_white = min(int(round(n_mal * args.ratio)), len(pool))
    if want_white < int(round(n_mal * args.ratio)):
        print(f"!! 白池不足：需要 {int(round(n_mal * args.ratio))}，只有 {len(pool)}；按池上限抽样")
    pool_sorted = sorted(pool, key=lambda s: stable(s.sha256, "v12white"))
    wave7_keys = {s.sha256.lower() for s in read("manifest_wave7_benign.csv", 0)}
    recent = [s for s in pool_sorted if s.sha256.lower() in wave7_keys]
    old = [s for s in pool_sorted if s.sha256.lower() not in wave7_keys]
    want_recent = min(len(recent), int(want_white * 0.6))
    chosen = recent[:want_recent] + old[: max(0, want_white - want_recent)]
    if len(chosen) < want_white:
        chosen += [s for s in recent[want_recent:] if s not in chosen][: want_white - len(chosen)]
    chosen = dedupe(chosen)[:want_white]
    train = dedupe(train_mal + chosen)
    print(f"1:{args.ratio:g} 训练集：{len(train)} 条（恶意 {n_mal} / 良性 {len(chosen)}，"
          f"实际 1:{len(chosen) / max(1, n_mal):.3f}）")

    ratio_tag = f"{args.ratio:g}"
    write(CORPUS / f"manifest_{args.tag}_train_1to{ratio_tag}.csv", train)
    if live_hold:
        write(CORPUS / "manifest_live_heldout.csv", live_hold)

    report = {
        "ratio_requested": args.ratio,
        "train": {"total": len(train), "mal": n_mal, "ben": len(chosen),
                  "ratio": round(len(chosen) / max(1, n_mal), 4)},
        "white_pool": len(pool),
        "white_corpus_total": white_total,
        "live": {"total": len(live_all), "train": len(live_train), "heldout": len(live_hold),
                 "families": len({s.family for s in live_all}), "heldout_families": len(live_hold_fams)},
        "mal_by_source": {"base": len(base_mal), "wave7": len(wave7), "wave7b": len(wave7b),
                          "wave8": len(wave8), "wave9": len(wave9), "wave10_train": len(wave10_train),
                          "live_train": len(live_train)},
        "eval_excluded": {"clean_mal": len(clean_heldout), "wave6": len(wave6)},
    }
    (ROOT / "data" / "reports" / f"{args.tag}_corpus.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
