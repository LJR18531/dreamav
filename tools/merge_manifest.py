"""合并基础清单与新增清单（data/corpus/manifest_extra.csv）。

为什么要合并而不是重建
----------------------
``dreamav.cli dataset build`` 会重新枚举 C:\\ 下的 4000 个良性文件，耗时且结果
不稳定（软件更新会改变文件集合）。当前 ``manifest.csv`` 是干净的基准集，
新增样本只需要追加，去重按 sha256 做。

规则：
1. 基准清单里的条目优先，重复 sha256 直接跳过（不覆盖已有标签/家族）；
2. 新增条目的 locator 必须可读：文件真实存在，或 ``zip::entry`` 的 zip 存在；
3. 输出列与 ``manifest.csv`` 完全一致；
4. 打印按标签/家族/来源的统计，方便人工复核是不是真的增加了多样性。
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from dreamav.data.corpus import MANIFEST_COLUMNS  # noqa: E402


def _locator_ok(locator: str) -> tuple[bool, str]:
    if "::" in locator:
        zp, entry = locator.split("::", 1)
        if not Path(zp).is_file():
            return False, f"zip 不存在: {zp}"
        if not entry:
            return False, "zip 条目为空"
        return True, ""
    p = Path(locator)
    if not p.is_file():
        return False, "文件不存在"
    if p.stat().st_size == 0:
        return False, "空文件"
    return True, ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=str(PROJECT_ROOT / "data" / "corpus" / "manifest.csv"))
    ap.add_argument("--extra", default=str(PROJECT_ROOT / "data" / "corpus" / "manifest_extra.csv"))
    ap.add_argument("--out", default=str(PROJECT_ROOT / "data" / "corpus" / "manifest.csv"))
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    base_path = Path(args.base)
    extra_path = Path(args.extra)
    if not base_path.is_file():
        print(f"[错误] 基准清单不存在: {base_path}")
        return 1
    if not extra_path.is_file():
        print(f"[错误] 新增清单不存在: {extra_path}")
        return 1

    with base_path.open(encoding="utf-8", newline="") as fh:
        base = list(csv.DictReader(fh))
    with extra_path.open(encoding="utf-8", newline="") as fh:
        extra = list(csv.DictReader(fh))
    print(f"[输入] 基准 {len(base)} 条，新增候选 {len(extra)} 条")

    seen = {r["sha256"].strip().lower() for r in base}
    merged = list(base)
    dup = bad_locator = invalid = 0
    rejected: list[dict[str, str]] = []
    for r in extra:
        sha = (r.get("sha256") or "").strip().lower()
        label = (r.get("label") or "").strip()
        locator = (r.get("locator") or "").strip()
        family = (r.get("family") or "").strip() or "unknown"
        kind = (r.get("kind") or "file").strip()
        if len(sha) != 64 or not all(c in "0123456789abcdef" for c in sha):
            invalid += 1
            rejected.append({"reason": "sha256 非法", "locator": locator})
            continue
        if label not in ("0", "1"):
            invalid += 1
            rejected.append({"reason": f"label 非法: {label}", "locator": locator})
            continue
        if sha in seen:
            dup += 1
            continue
        ok, why = _locator_ok(locator)
        if not ok:
            bad_locator += 1
            rejected.append({"reason": why, "locator": locator})
            continue
        seen.add(sha)
        merged.append(
            {
                "sha256": sha,
                "label": label,
                "size": (r.get("size") or "0").strip(),
                "family": family,
                "kind": kind,
                "locator": locator,
            }
        )

    added = len(merged) - len(base)
    mal = [r for r in merged if r["label"] == "1"]
    ben = [r for r in merged if r["label"] == "0"]
    fam = Counter(r["family"] for r in mal)
    print(f"[合并] 新增 {added} 条（去重跳过 {dup}，locator 无效 {bad_locator}，格式非法 {invalid}）")
    print(f"[合计] {len(merged)} 条 = 恶意 {len(mal)} / 良性 {len(ben)}，恶意家族 {len(fam)} 个")
    print("[新家族 Top10] " + ", ".join(f"{k}({v})" for k, v in fam.most_common(10)))

    if rejected:
        report = PROJECT_ROOT / "data" / "reports" / "manifest_merge_rejected.json"
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(json.dumps(rejected[:2000], indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[拒绝] {len(rejected)} 条详情 -> {report}")

    if args.dry_run:
        print("[dry-run] 未写盘")
        return 0

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    backup = out_path.with_suffix(".csv.bak")
    if out_path.exists() and not backup.exists():
        backup.write_bytes(out_path.read_bytes())
        print(f"[备份] {backup}")
    with out_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=MANIFEST_COLUMNS)
        writer.writeheader()
        for r in merged:
            writer.writerow({k: r.get(k, "") for k in MANIFEST_COLUMNS})
    print(f"[输出] {out_path}")
    return 0 if added >= 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
