"""生成 V9 平衡训练清单（黑白 1:1 与 1:4 两种口径），并打印统计。

数据来源：
- 恶意：manifest_train_balanced.csv(1,874) + manifest_wave7_mal.csv(98) + manifest_wave7b_mal.csv(534)
- 良性：manifest_train_balanced.csv(6,559) + 精选 wave7 良性(3,758)

为什么要两种口径：1:1 用于"最大化低 FPR 检出"的对照，1:4 用于"尽量多地看良性多样性"的对照。
两者都不包含任何评测集（wave6 / manifest_unseen_*）。
"""

from __future__ import annotations

import csv
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
CURATED_BENIGN = ROOT / "data" / "raw" / "wave7_benign" / "_meta" / "manifest_wave7_benign_curated.csv"
FIELDS = ["sha256", "label", "size", "family", "kind", "locator"]


def read(path: Path, label: int) -> list[dict]:
    if not path.exists():
        print(f"[跳过] {path} 不存在")
        return []
    rows = [s for s in load_manifest(path) if s.label == label]
    return [
        {"sha256": s.sha256, "label": str(s.label), "size": str(s.size),
         "family": s.family, "kind": s.kind, "locator": s.locator}
        for s in rows
    ]


def dedupe(rows: list[dict]) -> list[dict]:
    seen, out = set(), []
    for r in rows:
        if r["sha256"] in seen:
            continue
        seen.add(r["sha256"])
        out.append(r)
    return out


def write(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in FIELDS})
    n_mal = sum(1 for r in rows if r["label"] == "1")
    print(f"  -> {path.name}: {len(rows)} 条（恶意 {n_mal} / 良性 {len(rows)-n_mal}，"
          f"1:{len(rows)/max(1,n_mal):.2f}）")


def main() -> int:
    mal = dedupe(
        read(CORPUS / "manifest_train_balanced.csv", 1)
        + read(CORPUS / "manifest_wave7_mal.csv", 1)
        + read(CORPUS / "manifest_wave7b_mal.csv", 1)
    )
    ben = dedupe(
        read(CORPUS / "manifest_train_balanced.csv", 0)
        + read(CURATED_BENIGN, 0)
    )
    print(f"恶意池 {len(mal)}（{len({r['family'] for r in mal})} 家族）/ 良性池 {len(ben)}")

    # 确定性排序，保证可复现
    mal.sort(key=lambda r: r["sha256"])
    ben.sort(key=lambda r: hashlib.sha256(r["sha256"].encode()).hexdigest())

    print("[1:1]")
    write(CORPUS / "manifest_train_balanced_v9_1to1.csv", mal + ben[: len(mal)])

    print("[1:4]")
    write(CORPUS / "manifest_train_balanced_v9_1to4.csv", mal + ben)

    # 家族覆盖统计
    fam_mal = {r["family"] for r in mal}
    print(f"\n恶意家族数 {len(fam_mal)}；良性来源文件数 {len(ben)}")
    ext = {}
    for r in mal:
        loc = r["locator"]
        name = loc.rsplit("::", 1)[-1] if "::" in loc else loc
        suffix = Path(name).suffix.lower() or "(none)"
        ext[suffix] = ext.get(suffix, 0) + 1
    print("恶意扩展名 top:", sorted(ext.items(), key=lambda kv: -kv[1])[:8])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
