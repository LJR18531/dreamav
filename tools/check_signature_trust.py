"""诊断一个文件为什么（不）在签名信任边界内。

用法：
  python tools/check_signature_trust.py "C:\\Program Files\\...\\app.exe"
  python tools/check_signature_trust.py --json path1 path2

只读：解析 Authenticode、查名单、验嵌入式/catalog 链（有缓存），不执行文件。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.scan.trusted_signers import trust_report  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="检查签名信任判定")
    parser.add_argument("paths", nargs="+", help="要检查的文件路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args()

    reports = [trust_report(path) for path in args.paths]
    if args.json:
        print(json.dumps(reports, ensure_ascii=False, indent=2))
        return 0

    for item in reports:
        print(f"\n{item['path']}")
        if not item["exists"]:
            print("  文件不存在")
            continue
        print(f"  签名状态      : {item['signature_status'] or '—'}")
        print(f"  签名主体      : {item['publisher'] or '—'}")
        print(f"  名单命中      : {item['matched_org'] or '—'}")
        print(f"  嵌入式链校验  : {'通过' if item['embedded_ok'] else '未通过'}")
        print(f"  catalog 校验  : {'通过' if item['catalog_ok'] else '未通过'}")
        print(f"  最终 trusted  : {'是' if item['trusted'] else '否'}")
        if item.get("error"):
            print(f"  解析错误      : {item['error']}")
    stats = reports[0].get("cache", {})
    if stats:
        print(f"\n名单组织 {stats.get('organizations')} 个；校验缓存 "
              f"{stats.get('cache_entries')} 条（TTL {stats.get('cache_ttl_hours')} 小时）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
