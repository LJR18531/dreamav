"""汇总 v30 新增黑/白数据，写 JSON + Markdown（不修改数据）。"""
from __future__ import annotations

import csv
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data" / "corpus"
REPORTS = ROOT / "data" / "reports"
DOCS = ROOT / "docs"


def rows(name: str) -> list[dict]:
    p = CORPUS / name
    if not p.exists():
        return []
    with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def month(locator: str) -> str:
    m = re.search(r"(20\d{2})[-_/]?(\d{2})", locator)
    return f"{m.group(1)}-{m.group(2)}" if m else "?"


def main() -> int:
    base = rows("manifest_v30_attention.csv")
    new = [r for r in base if r.get("origin") != "v29_clean"]
    black = [r for r in new if int(r["label"]) == 1]
    white = [r for r in new if int(r["label"]) == 0]
    inst = rows("manifest_white_w30_installers.csv")
    mb = rows("manifest_mb_w30.csv")

    black_origin = Counter(r["origin"] for r in black)
    white_origin = Counter(r["origin"] for r in white)
    white_bucket = Counter(r["bucket"] for r in white)
    black_train = [r for r in black if r["split"] == "train_pool"]
    black_eval = [r for r in black if r["split"] != "train_pool"]
    white_train = [r for r in white if r["split"] == "train_pool"]
    white_eval = [r for r in white if r["split"] != "train_pool"]
    black_family = Counter(r.get("family", "Unknown") for r in black).most_common(15)
    white_source = Counter(r.get("source", "") for r in inst).most_common(20)
    sig = Counter((r.get("installer_signature") or "?") for r in inst)
    black_months = Counter(month(r.get("locator", "")) for r in black if r["origin"] == "incoming_mal")

    report = {
        "total_attention_manifest": len(base),
        "new_black": len(black),
        "new_black_train": len(black_train),
        "new_black_eval": len(black_eval),
        "new_white": len(white),
        "new_white_train": len(white_train),
        "new_white_eval": len(white_eval),
        "black_origins": dict(black_origin),
        "white_origins": dict(white_origin),
        "white_buckets": dict(white_bucket),
        "black_top_families": black_family,
        "black_incoming_months": dict(sorted(black_months.items())),
        "installer_whites": len(inst),
        "installer_whites_by_source": dict(white_source),
        "installer_signature": dict(sig),
        "mb_w30_manifest_rows": len(mb),
        "dataset_purpose": {
            "black": "incoming_mal 2026-03..10 + Bazaar.2026.09 + 最新 MalwareBazaar + 旧 2024-12 补充",
            "white": "v27 未用的第三方 EXE/DLL/installer reserve + 官方 winget 安装包解出的 PE",
            "tests": "fixed_test 复用 v29_clean test sha；temporal_test 按月份留出；white_vendor_test 按供应商留出",
        },
        "limitations": [
            "MalwareBazaar 单条下载在 502/超时下会跳过，mb_w30 清单只含成功落盘且 sha256 校验通过的样本",
            "winget 只下载官方包、不执行安装；解包出的 PE 以来源血统保证白，未逐个做 Authenticode 验签",
            "v27 reserve 的第三方白来自本机既有语料，质量高但并非本轮的互联网新增",
        ],
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "v30_data_additions.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    md = [
        "# v30 数据补充（自动汇总）",
        "",
        f"- 注意力清单总数：{len(base):,}",
        f"- 新增黑：**{len(black):,}**（训练 {len(black_train):,} / 时间+源偏移测试 {len(black_eval):,}；{dict(black_origin)}）",
        f"- 新增白：**{len(white):,}**（训练 {len(white_train):,} / 供应商测试 {len(white_eval):,}；{dict(white_origin)}；桶 {dict(white_bucket)}）",
        f"- 安装包解出的白 PE：{len(inst):,}；签名状态 {dict(sig)}",
        f"- MalwareBazaar 本轮成功清单：{len(mb):,}",
        "",
        "## 新黑来源",
        "",
        "| 来源 | 数量 |",
        "|---|---:|",
    ]
    for k, v in black_origin.most_common():
        md.append(f"| {k} | {v:,} |")
    md += ["", "## 新白来源", "", "| 来源 | 数量 |", "|---|---:|"]
    for k, v in white_origin.most_common():
        md.append(f"| {k} | {v:,} |")
    md += ["", "## 安装包白样本（按来源）", "", "| 安装包 | 数量 |", "|---|---:|"]
    for k, v in white_source:
        md.append(f"| {k or '?'} | {v:,} |")
    md += ["", "## 限制", ""]
    for x in report["limitations"]:
        md.append(f"- {x}")
    DOCS.mkdir(parents=True, exist_ok=True)
    (DOCS / "V30_DATA.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
