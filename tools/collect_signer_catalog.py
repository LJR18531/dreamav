"""从白样本清单收集 Authenticode 发布者（用于人工复核后扩充白签名库）。

只读取清单里的 **白样本**，解析签名主体并统计；不执行样本、不写系统。
默认按等距抽样，避免把 4 万多条全解析一遍。

用法：
  python tools/collect_signer_catalog.py --manifest data/corpus/manifest_white_v27_train.csv --limit 12000
  python tools/collect_signer_catalog.py --manifest ... --json-out data/tmp/white_signers.json
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.scan.authstream import verify_authenticode_file  # noqa: E402
from dreamav.scan.trusted_signers import (  # noqa: E402
    publisher_match,
    subject_organizations,
)


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    parser = argparse.ArgumentParser(description="从白样本清单收集签名发布者")
    parser.add_argument("--manifest", action="append", required=True)
    parser.add_argument("--limit", type=int, default=12000)
    parser.add_argument("--json-out", default="")
    args = parser.parse_args()

    rows: list[dict[str, str]] = []
    for manifest in args.manifest:
        path = Path(manifest)
        if not path.is_file():
            continue
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                locator = str(row.get("locator") or "")
                if locator and Path(locator).is_file():
                    rows.append(row)
    if not rows:
        print("没有可读的白样本清单")
        return 2
    limit = max(1, int(args.limit))
    step = max(1, len(rows) // limit)
    sampled = rows[::step][:limit]
    print(f"清单 {len(rows)} 条，等距抽样 {len(sampled)} 条（step={step}）")

    unknown: Counter[str] = Counter()
    known: Counter[str] = Counter()
    samples: dict[str, str] = {}
    statuses: Counter[str] = Counter()
    checked = 0
    signed = 0
    try:
        for index, row in enumerate(sampled):
            if index % 100 == 0:
                print(f"  ... {index}/{len(sampled)}", flush=True)
            path = str(row.get("locator") or "")
            try:
                info = verify_authenticode_file(path)
            except Exception:  # noqa: BLE001
                statuses["parse-error"] += 1
                continue
            checked += 1
            status = str(getattr(info, "status", "") or "unknown")
            statuses[status] += 1
            if status != "ok":
                continue
            signed += 1
            subject = str(getattr(info, "signer_subject", "") or "")
            orgs = subject_organizations(subject)
            if not orgs:
                statuses["no-org"] += 1
                continue
            matched = publisher_match(subject)
            for org in orgs:
                if matched:
                    known[org] += 1
                else:
                    unknown[org] += 1
                samples.setdefault(org, path)
    except KeyboardInterrupt:
        print("已中断，输出当前统计")

    print(f"\n检查 {checked} 个文件，签名有效 {signed}；状态：{dict(statuses)}")
    print(f"名单外主体 {len(unknown)} 个，已覆盖主体 {len(known)} 个")
    for org, count in unknown.most_common(80):
        print(f"  {count:4d}  {org}")
        print(f"        例: {samples.get(org, '')}")
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({
            "checked": checked,
            "signed": signed,
            "unknown": dict(unknown.most_common()),
            "known": dict(known.most_common()),
            "samples": samples,
            "statuses": dict(statuses),
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"JSON 已写入 {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
