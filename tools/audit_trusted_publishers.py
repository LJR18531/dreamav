"""审计本机已签名程序，找出「可信签名白名单还没覆盖」的发布者。

用途：名单是人工维护的，跑一遍本机 Program Files 就能拿到真实签名主体，
把确认可信的完整组织名加进 ``scan.extra_trusted_publishers``（或
``dreamav/scan/trusted_signers.py`` 的 ``TRUSTED_ORGS``）。

只读：不执行样本、不写系统；默认最多看 400 个文件、跳过 >50MB 的文件以控制时间。

用法：
  python tools/audit_trusted_publishers.py
  python tools/audit_trusted_publishers.py --limit 800 --json-out data/reports/publishers.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.scan.authstream import verify_authenticode_file  # noqa: E402
from dreamav.scan.trusted_signers import publisher_match, subject_organizations  # noqa: E402

MAX_FILE_BYTES = 50 * 1024 * 1024


def default_roots() -> list[str]:
    roots: list[str] = []
    for env in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        value = os.environ.get(env)
        if value and os.path.isdir(value) and value not in roots:
            roots.append(value)
    local = os.environ.get("LOCALAPPDATA")
    if local:
        programs = os.path.join(local, "Programs")
        if os.path.isdir(programs):
            roots.append(programs)
    return roots


def iter_candidates(roots: list[str], limit: int):
    seen: set[str] = set()
    for root in roots:
        base = Path(root)
        if not base.is_dir():
            continue
        for dirpath, _dirnames, filenames in os.walk(base):
            for name in filenames:
                if not name.lower().endswith((".exe", ".dll")):
                    continue
                path = Path(dirpath, name)
                key = os.path.normcase(os.path.abspath(str(path)))
                if key in seen:
                    continue
                seen.add(key)
                try:
                    if path.stat().st_size > MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                yield path
                if len(seen) >= limit:
                    return


def main() -> int:
    # Windows 控制台默认 GBK：签名主体里可能有中文/非 GBK 字符，不能让打印把审计打断。
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    parser = argparse.ArgumentParser(description="审计未覆盖的可信签名发布者")
    parser.add_argument("--root", action="append", default=None,
                        help="扫描根目录，可重复；默认 Program Files / LocalAppData\\Programs")
    parser.add_argument("--limit", type=int, default=400, help="最多检查多少个文件")
    parser.add_argument("--json-out", default="", help="把结果写成 JSON")
    args = parser.parse_args()

    roots = args.root or default_roots()
    if not roots:
        print("没有可扫描的目录，请用 --root 指定")
        return 2
    limit = max(1, int(args.limit))
    checked = signed = matched = skipped = 0
    unlisted: Counter[str] = Counter()
    samples: dict[str, str] = defaultdict(str)
    listed: Counter[str] = Counter()

    for path in iter_candidates(roots, limit):
        checked += 1
        if checked % 25 == 0:
            print(f"  ... 已检查 {checked} 个", flush=True)
        try:
            sig = verify_authenticode_file(str(path))
        except Exception:  # noqa: BLE001
            skipped += 1
            continue
        if str(getattr(sig, "status", "")).lower() != "ok":
            skipped += 1
            continue
        signed += 1
        subject = str(getattr(sig, "signer_subject", "") or "")
        orgs = subject_organizations(subject)
        if not orgs:
            fallback = str(getattr(sig, "signer_org", "") or getattr(sig, "signer", ""))
            orgs = [fallback] if fallback else ["（主体解析不出来）"]
        hit = publisher_match(subject)
        if hit:
            matched += 1
            listed[hit] += 1
            continue
        org = orgs[0]
        unlisted[org] += 1
        samples.setdefault(org, str(path))

    print(f"\n扫描 {checked} 个文件：签名有效 {signed}，名单命中 {matched}，"
          f"名单外 {sum(unlisted.values())}，无法校验/未签名 {skipped}")
    if unlisted:
        print("\n名单外发布者（按文件数排序，可加入 scan.extra_trusted_publishers）：")
        for org, count in unlisted.most_common(40):
            print(f"  {count:4d}  {org}")
            print(f"        例: {samples[org]}")
    if listed:
        print("\n已覆盖的发布者（前 20）：")
        for org, count in listed.most_common(20):
            print(f"  {count:4d}  {org}")

    if args.json_out:
        payload = {
            "roots": roots,
            "checked": checked,
            "signed": signed,
            "matched": matched,
            "unlisted": dict(unlisted.most_common()),
            "listed": dict(listed.most_common()),
            "samples": dict(samples),
        }
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nJSON 已写入 {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
