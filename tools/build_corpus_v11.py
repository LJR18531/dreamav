"""构建 V11 语料：黑:白 = 1:1.2 训练清单（白样本只从现有池抽，不删任何白）。

- 白样本：语料 25,571 条一条不动；训练白从「非评测白池」（12,174 条）按来源分层抽。
- 黑样本：主清单训练恶意 + wave7 + wave7b + wave8 训练切分 + wave9（新挖，家族留出 30% 作最近测试）。
- 评测集（绝不进训练）：wave6、clean-72、13,397/4,000 干净良性、wave8 heldout、wave9 heldout。

输出：
  data/corpus/manifest_v11_train_1to1.2.csv
  data/corpus/manifest_wave9_heldout.csv
  data/reports/v11_corpus.json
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
RATIO = 1.2
SEED = 20261120


def read(name: str, label: int | None = None) -> list:
    path = CORPUS / name
    if not path.exists():
        print(f"[跳过] {name} 不存在")
        return []
    rows = load_manifest(path)
    return [r for r in rows if r.label == label] if label is not None else rows


def dedupe(rows: list) -> list:
    seen, out = set(), []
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
            writer.writerow({"sha256": r.sha256, "label": str(r.label), "size": str(r.size),
                             "family": r.family, "kind": r.kind, "locator": r.locator})
    mal = sum(1 for r in rows if r.label == 1)
    print(f"  -> {path.name}: {len(rows)} 条（恶意 {mal} / 良性 {len(rows) - mal}）")


def stable(sha: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()[:16], 16)


def fam_key(name: str) -> tuple[int, str]:
    for part in reversed(name.split(".")):
        if part.isdigit() and 1990 <= int(part) <= 2027:
            return (int(part), name)
    return (9999, name)


def split_families(rows: list, frac: float = 0.3) -> tuple[list, list, set]:
    fams = sorted({r.family for r in rows}, key=fam_key)
    if len(fams) <= 2:
        return rows, [], set()
    hold = set(fams[1::3]) if len(fams) > 3 else set(fams[: max(1, len(fams) // 4)])
    return ([r for r in rows if r.family not in hold],
            [r for r in rows if r.family in hold], hold)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ratio", type=float, default=RATIO)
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
    # wave10 是 2026-11-20 从 Zenodo 3293593 补下的旧家族变种（Bifrose/SdBot/
    # Lemmy/Tab/Eva/IRCBot...）。按 sha256 稳定切 20% 作留出，其余进训练；
    # 家族粒度不够细（同一家族 80% 训练/20% 留出会高估），因此留出指标只当
    # 「没崩」的 sanity check，产品 KPI 仍看 wave6/wave8/干净良性。
    wave10_train = [s for s in wave10 if stable(s.sha256, "v11wave10") % 5 != 0]
    wave10_hold = [s for s in wave10 if stable(s.sha256, "v11wave10") % 5 == 0]
    print(f"wave10: total={len(wave10)} train={len(wave10_train)} heldout={len(wave10_hold)}")

    wave9_train, wave9_hold, wave9_hold_fams = split_families(wave9)
    print(f"wave9: total={len(wave9)} train={len(wave9_train)} heldout={len(wave9_hold)} "
          f"families={len(wave9_hold_fams)}")

    train_mal = dedupe([s for s in base_mal if s.sha256.lower() not in eval_mal]
                       + wave7 + wave7b + wave8 + wave9_train + wave10_train)
    # 同上：>8MB 的大样本（本轮主要是 几 MB–100MB 的安装器/PUA 样本）不进
    # 训练子集——它们的特征提取单条能卡住一个 worker 十几分钟；语料条目本身保留。
    train_mal = [s for s in train_mal if int(s.size) <= 8 * 1024 * 1024]
    print(f"可训练恶意：base={len([s for s in base_mal if s.sha256.lower() not in eval_mal])} "
          f"wave7={len(wave7)} wave7b={len(wave7b)} wave8={len(wave8)} "
          f"wave9={len(wave9_train)} wave10={len(wave10_train)} -> {len(train_mal)}")

    base_ben = read("manifest.csv", 0)
    eval_ben = {s.sha256.lower() for s in read("manifest_unseen_benign.csv", 0)}
    eval_ben |= {s.sha256.lower() for s in read("manifest_unseen_benign_4k.csv", 0)}
    pool = dedupe([s for s in base_ben if s.sha256.lower() not in eval_ben]
                  + read("manifest_wave7_benign.csv", 0) + read("manifest_wave8_benign.csv", 0))
    # 训练白子集排除超大文件（>64MB）：语料白一条不动，只是不把 100–300MB 的
    # 安装器/大 DLL 塞进训练（单个 256MB 样本的特征提取能卡住一个 worker 十几分钟）。
    pool = [s for s in pool if int(s.size) <= 8 * 1024 * 1024]
    print(f"良性池：{len(pool)}（语料白总数 "
          f"{len(base_ben) + len(read('manifest_wave7_benign.csv', 0)) + len(read('manifest_wave8_benign.csv', 0))} 条不动）")

    n_mal = len(train_mal)
    n_white = min(int(round(n_mal * args.ratio)), len(pool))
    pool_sorted = sorted(pool, key=lambda s: stable(s.sha256, "v11white"))
    wave7_keys = {s.sha256.lower() for s in read("manifest_wave7_benign.csv", 0)}
    recent = [s for s in pool_sorted if s.sha256.lower() in wave7_keys]
    old = [s for s in pool_sorted if s.sha256.lower() not in wave7_keys]
    want_recent = min(len(recent), int(n_white * 0.6))
    chosen = recent[:want_recent] + old[: max(0, n_white - want_recent)]
    if len(chosen) < n_white:
        chosen += [s for s in recent[want_recent:] if s not in chosen][: n_white - len(chosen)]
    chosen = dedupe(chosen)[:n_white]
    train = dedupe(train_mal + chosen)
    print(f"1:{args.ratio} 训练集：{len(train)} 条（恶意 {n_mal} / 良性 {len(chosen)}，"
          f"实际 1:{len(chosen)/max(1,n_mal):.3f}）")

    write(CORPUS / "manifest_v11_train_1to1.2.csv", train)
    if wave9_hold:
        write(CORPUS / "manifest_wave9_heldout.csv", wave9_hold)
    if wave10_hold:
        write(CORPUS / "manifest_wave10_heldout.csv", wave10_hold)
    report = {
        "ratio_requested": args.ratio,
        "train": {"total": len(train), "mal": n_mal, "ben": len(chosen),
                  "ratio": round(len(chosen) / max(1, n_mal), 4)},
        "white_pool": len(pool),
        "white_corpus_total": len(base_ben) + len(read("manifest_wave7_benign.csv", 0))
        + len(read("manifest_wave8_benign.csv", 0)),
        "mal_by_source": {"base": len([s for s in base_mal if s.sha256.lower() not in eval_mal]),
                          "wave7": len(wave7), "wave7b": len(wave7b), "wave8": len(wave8),
                          "wave9_train": len(wave9_train), "wave10_train": len(wave10_train)},
        "wave10": {"total": len(wave10), "train": len(wave10_train), "heldout": len(wave10_hold)},
        "wave9": {"total": len(wave9), "train": len(wave9_train), "heldout": len(wave9_hold),
                  "heldout_families": sorted(wave9_hold_fams)},
        "eval_excluded": {"clean_mal": len(clean_heldout), "wave6": len(wave6)},
    }
    out = ROOT / "data" / "reports" / "v11_corpus.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
