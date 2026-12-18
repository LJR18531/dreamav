"""构建 V10 语料：合并全部波次、剔除评测集、生成 黑:白 = 1:1.1 训练清单与全量清单。

原则（可复核）：
- **白样本一条不删**：data/corpus/manifest.csv 的全部良性都留在全量清单里；
  评测用的 manifest_unseen_benign(13,397) / _4k(4,000) 也从训练中排除（保持它们是干净测试集）。
- **评测集绝不进训练**：wave6（外部验证）、wave8 的家族留出集、clean-unseen-mal(72) 全部排除。
- 1:1.1 训练清单：黑 = 全部可训练恶意；白 = 1.1 × 黑，按来源分层、哈希种子确定性抽样。
- 同时产出 full 清单（黑全 + 白全），供「样本权重模拟 1:1.1」对照实验。

输出：
  data/corpus/manifest_v10_all.csv           合并去重后的全量（含评测集，仅作总账）
  data/corpus/manifest_v10_train_1to1.1.csv  黑:白 = 1:1.1（训练用）
  data/corpus/manifest_v10_train_full.csv    黑全 + 白全（训练用，权重实验）
  data/corpus/manifest_v10_eval_mal.csv      干净留出恶意（72）
  data/corpus/manifest_wave8_heldout.csv     wave8 家族留出恶意
  data/reports/v10_corpus.json               统计
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
FIELDS = ["sha256", "label", "size", "family", "kind", "locator"]
RATIO = 1.1
SEED = 20261120


def read(name: str, label: int | None = None) -> list:
    path = CORPUS / name
    if not path.exists():
        print(f"[跳过] {name} 不存在")
        return []
    rows = load_manifest(path)
    if label is not None:
        rows = [r for r in rows if r.label == label]
    return rows


def dedupe(rows: list) -> list:
    seen: set[str] = set()
    out = []
    for r in rows:
        key = r.sha256.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def write(path: Path, rows: list) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        for r in rows:
            writer.writerow({
                "sha256": r.sha256, "label": str(r.label), "size": str(r.size),
                "family": r.family, "kind": r.kind, "locator": r.locator,
            })
    mal = sum(1 for r in rows if r.label == 1)
    print(f"  -> {path.name}: {len(rows)} 条（恶意 {mal} / 良性 {len(rows) - mal}）")


def stable_key(sha: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()[:16], 16)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ratio", type=float, default=RATIO)
    ap.add_argument("--seed", type=int, default=SEED)
    args = ap.parse_args()

    # ---------- 恶意池 ----------
    base_mal = read("manifest.csv", 1)
    clean_heldout_mal = read("manifest_unseen_mal.csv", 1)
    wave6 = read("manifest_wave6.csv")
    wave7_mal = read("manifest_wave7_mal.csv", 1)
    wave7b_mal = read("manifest_wave7b_mal.csv", 1)
    wave8_mal = read("manifest_wave8_mal.csv", 1)

    eval_hashes = {s.sha256.lower() for s in clean_heldout_mal}
    eval_hashes |= {s.sha256.lower() for s in wave6}
    base_train_mal = [s for s in base_mal if s.sha256.lower() not in eval_hashes]

    # wave8 家族留出：按「年份 + 家族名」排序后系统抽样（每隔 3 个留 1 个），
    # 保证 2010/2020/2025/2026 各年份桶在训练和留出里都有代表——
    # 随机抽家族可能把 2026 全抽进测试集，训练就学不到最近样本。
    families = sorted({s.family for s in wave8_mal})
    def fam_key(name: str) -> tuple[int, str]:
        parts = name.split(".")
        for part in reversed(parts):
            if part.isdigit() and 1990 <= int(part) <= 2027:
                return (int(part), name)
        return (9999, name)

    ordered = sorted(families, key=fam_key)
    hold_fams = set(ordered[1::3]) if len(ordered) > 2 else set()
    if len(hold_fams) < 2 and len(ordered) > 3:
        hold_fams = set(ordered[: max(2, len(ordered) // 4)])
    wave8_hold = [s for s in wave8_mal if s.family in hold_fams]
    wave8_train = [s for s in wave8_mal if s.family not in hold_fams]

    train_mal = dedupe(base_train_mal + wave7_mal + wave7b_mal + wave8_train)
    print(f"可训练恶意：base={len(base_train_mal)} wave7={len(wave7_mal)} "
          f"wave7b={len(wave7b_mal)} wave8={len(wave8_train)} -> {len(train_mal)}")

    # ---------- 良性池 ----------
    base_ben = read("manifest.csv", 0)
    eval_ben = {s.sha256.lower() for s in read("manifest_unseen_benign.csv", 0)}
    eval_ben |= {s.sha256.lower() for s in read("manifest_unseen_benign_4k.csv", 0)}
    train_ben_pool = dedupe([s for s in base_ben if s.sha256.lower() not in eval_ben])
    wave7_ben = read("manifest_wave7_benign.csv", 0)
    wave8_ben = read("manifest_wave8_benign.csv", 0)
    pool = dedupe(train_ben_pool + wave7_ben + wave8_ben)
    print(f"良性池：base_train={len(train_ben_pool)} wave7={len(wave7_ben)} "
          f"wave8={len(wave8_ben)} -> {len(pool)}")

    # ---------- 1:1.1 ----------
    n_mal = len(train_mal)
    n_white = int(round(n_mal * args.ratio))
    n_white = min(n_white, len(pool))
    # 分层：wave7 精选（2022-2026 时间跨度大）至少占 55%，其余从 base 抽样
    pool_sorted = sorted(pool, key=lambda s: stable_key(s.sha256, "v10white"))
    wave7_keys = {s.sha256.lower() for s in wave7_ben}
    recent = [s for s in pool_sorted if s.sha256.lower() in wave7_keys]
    old = [s for s in pool_sorted if s.sha256.lower() not in wave7_keys]
    want_recent = min(len(recent), max(int(n_white * 0.55), n_white - len(old)))
    chosen = recent[:want_recent]
    need = n_white - len(chosen)
    if need > 0:
        chosen += old[:need]
    if len(chosen) < n_white:  # recent 太多而 old 不够时的兜底
        chosen += [s for s in recent[want_recent:] if s not in chosen][: n_white - len(chosen)]
    chosen = dedupe(chosen)[:n_white]
    train_11 = dedupe(train_mal + chosen)
    print(f"1:{args.ratio} 训练集：{len(train_11)} 条（恶意 {n_mal} / 良性 {len(chosen)}，"
          f"实际 1:{len(chosen) / max(1, n_mal):.3f}）")

    train_full = dedupe(train_mal + pool)
    print(f"full 训练集：{len(train_full)} 条（恶意 {n_mal} / 良性 {len(pool)}，"
          f"实际 1:{len(pool) / max(1, n_mal):.2f}）")

    # ---------- 写盘 ----------
    print("\n写盘：")
    write(CORPUS / "manifest_v10_train_1to1.1.csv", train_11)
    write(CORPUS / "manifest_v10_train_full.csv", train_full)
    write(CORPUS / "manifest_v10_eval_mal.csv", clean_heldout_mal)
    if wave8_hold:
        write(CORPUS / "manifest_wave8_heldout.csv", wave8_hold)
    all_rows = dedupe(base_mal + base_ben + wave7_mal + wave7b_mal + wave8_mal
                      + wave7_ben + wave8_ben + clean_heldout_mal + wave6)
    write(CORPUS / "manifest_v10_all.csv", all_rows)

    def year_of(sample) -> str:
        return ""

    report = {
        "ratio_requested": args.ratio,
        "seed": args.seed,
        "train_11": {"total": len(train_11), "mal": n_mal, "ben": len(chosen),
                     "ratio": round(len(chosen) / max(1, n_mal), 4)},
        "train_full": {"total": len(train_full), "mal": n_mal, "ben": len(pool)},
        "pool_benign_total": len(pool),
        "corpus_benign_total": len(base_ben) + len(wave7_ben) + len(wave8_ben),
        "wave8": {"mal_total": len(wave8_mal), "heldout_families": sorted(hold_fams),
                  "heldout": len(wave8_hold), "train": len(wave8_train)},
        "mal_by_source": {"base": len(base_train_mal), "wave7": len(wave7_mal),
                          "wave7b": len(wave7b_mal), "wave8": len(wave8_train)},
        "excluded_eval": {"clean_mal": len(clean_heldout_mal), "wave6": len(wave6),
                          "benign_13397": len(eval_ben)},
    }
    out = ROOT / "data" / "reports" / "v10_corpus.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
