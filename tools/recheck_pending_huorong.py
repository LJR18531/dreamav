"""把 Huorong oracle 判过、但现在火绒实时防护关闭的样本标成 pending。

火绒关闭期间“文件没消失”不能证明干净。这里重新做 Authenticode：
- 可信签名 → 保留为白；
- 无签名/非可信 → 从 canonical 白池和哈希白名单移除，写入 pending 清单；
- 源文件不删除，等火绒重新开启后再跑 oracle。

Windows 系统二进制里 windows_system_unsigned / signed_unknown 也按同样规则处理。
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.scan.modern import verify_authenticode  # noqa: E402
from dreamav.scan.trusted_signers import publisher_match  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
OUT = CORPUS / "manifest_white_pending_recheck.csv"
REPORT = ROOT / "data" / "reports" / "pending_recheck_20261205.json"
CANDIDATES = [
    "manifest_white_huorong.csv",
    "manifest_white_program_unsigned_20261204.csv",
    "manifest_white_program_c_unsigned_20261204.csv",
    "manifest_white_appdata_unsigned_20261204.csv",
    "manifest_white_github_new_unsigned_20261205.csv",
    "manifest_white_downloads_unsigned_20261205.csv",
    "manifest_white_choco_20261205.csv",
    "manifest_white_choco_second_20261205.csv",
    "manifest_white_program_audit_unsigned_20261205.csv",
]
WINDOWS = ["manifest_white_windows_system.csv", "manifest_white_windows_apps.csv"]


def trusted(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            if fh.read(2) != b"MZ": return False
        data = path.read_bytes()
        sig = verify_authenticode(data)
        if str(getattr(sig, "status", "")) != "ok": return False
        subj = str(getattr(sig, "signer_subject", "") or "")
        org = str(getattr(sig, "signer_org", "") or "")
        return bool(publisher_match(subj) or publisher_match(f"O={org}"))
    except Exception:
        return False


def main() -> int:
    rows = []; seen = set(); stats = Counter()
    for name in CANDIDATES:
        p = CORPUS / name
        if not p.exists(): continue
        for r in csv.DictReader(p.open(encoding="utf-8", errors="replace")):
            s = (r.get("sha256") or "").lower()
            loc = Path(r.get("locator") or "")
            if len(s) != 64 or s in seen or not loc.is_file(): continue
            seen.add(s)
            if trusted(loc):
                stats["trusted_keep"] += 1; continue
            rows.append(r); stats["pending"] += 1
    for name in WINDOWS:
        p = CORPUS / name
        if not p.exists(): continue
        for r in csv.DictReader(p.open(encoding="utf-8", errors="replace")):
            origin = r.get("origin") or ""
            if origin not in ("windows_system_unsigned", "windows_system_signed",
                              "windows_system_signed_unknown"):
                continue
            s = (r.get("sha256") or "").lower()
            loc = Path(r.get("locator") or "")
            if len(s) != 64 or s in seen or not loc.is_file(): continue
            seen.add(s)
            if trusted(loc):
                stats["trusted_keep"] += 1; continue
            rows.append(r); stats["pending"] += 1
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin"]
    with OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader(); w.writerows(rows)
    report = {"pending": len(rows), "buckets": dict(Counter(r.get("bucket") for r in rows)),
              "stats": dict(stats), "out": str(OUT)}
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
