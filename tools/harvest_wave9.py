"""wave9：从本机未穷尽的压缩包里挖新恶意/PUA 样本（只静态分析，绝不执行）。

目标：在“白样本一条不动”的前提下，尽量多找黑样本。数据源是 D:\\LJR 下
未真正解过的嵌套压缩包（Compressed.zip 180 个条目、样本/病毒样本包等）。
安全：7z 解压到临时目录，只读 PE 头/sha256/Authenticode/PEiD/内嵌 PE；
不运行任何样本；输出限制 20GB，单包超时；去重与现有 29,000+ 条清单零重叠。

用法：
  python tools/harvest_wave9.py --archives "D:\\LJR\\20260419\\Compressed.zip" ...
  python tools/harvest_wave9.py --preset          # 内置优先清单
产物：
  data/corpus/manifest_wave9_mal.csv
  data/raw/wave9_mal/<family>/<sha12>_<name>
  data/reports/wave9_harvest.json
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.scan.authstream import verify_authenticode_file  # noqa: E402

SEVEN = ROOT / "tools" / "unpack_tools" / "7z" / "7z.exe"
WORK = Path(r"D:\datasets\wave9")
MAX_TOTAL_BYTES = 20 * 1024 ** 3
MAX_FILE_BYTES = 300 * 1024 ** 2
MAX_MINUTES = 45
MZ_EXTS = {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".drv", ".efi", ".com"}
CAMPAIGN_WORDS = (
    "chrome", "chorme", "chone", "chorm", "chrom", "chroome", "chrame", "chromne",
    "chrorne", "chronm", "chrrom", "clnrome", "chriding", "chormew", "sougou", "sogou",
    "sougo", "soggou", "wps", "dingtalk", "dding", "dingding", "letsvpn", "kuailian",
    "kuaixcrlespc", "qq", "wechat", "steam", "google", "fake", "病毒", "样本", "银狐",
    "siler", "更新", "updata", "setup", "installer", "破解", "辅助", "外挂",
)
BENIGN_WORDS = ("gradle", "openjdk", "ida-pro", "adobe", "wifi", "火绒", "huorong", "python",
                "nodejs", "vcredist", "directx", "sqlmap", "postgresql")
BRANDS = {
    "Chrome": ("chorme", "chrome", "chone", "chorm", "chrom", "chroome", "chrame", "chromne",
               "chrorne", "chronm", "chrrom", "clnrome", "chriding", "chormew", "谷歌"),
    "Sogou": ("sougou", "sogou", "sougo", "soggou", "sougoshurufa", "soinput", "搜狗"),
    "WPS": ("wps", "officewps", "wps_"),
    "DingTalk": ("dingtalk", "dding", "dingding", "dingtak"),
    "LetsVPN": ("letsvpn", "letsiiivpn", "letsvpm", "letssetup", "lesklvpn"),
    "Kuailian": ("kuailian", "kuaixcrlespc"),
    "Steam": ("steam",),
}
FIELDS = ["sha256", "label", "size", "family", "kind", "locator", "timestamp", "source"]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(4 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pe_year(path: Path) -> int | None:
    try:
        with path.open("rb") as fh:
            head = fh.read(0x1000)
        if len(head) < 0x40 or head[:2] != b"MZ":
            return None
        off = struct.unpack_from("<I", head, 0x3C)[0]
        if off + 12 > len(head) or head[off:off + 4] != b"PE\0\0":
            return None
        ts = struct.unpack_from("<I", head, off + 8)[0]
        if not ts:
            return None
        import datetime
        year = datetime.datetime.fromtimestamp(ts, datetime.UTC).year
        return year if 1990 <= year <= 2027 else None
    except Exception:
        return None


def embedded_count(path: Path, limit: int = 8 * 1024 * 1024) -> int:
    try:
        data = path.read_bytes()[:limit]
    except OSError:
        return 0
    hits, start = 0, 0x200
    while hits < 4:
        idx = data.find(b"MZ", start)
        if idx < 0 or idx + 0x40 > len(data):
            break
        start = idx + 2
        try:
            off = struct.unpack_from("<I", data, idx + 0x3C)[0]
        except struct.error:
            break
        if 0x40 <= off <= 0x1000 and data[idx + off:idx + off + 4] == b"PE\0\0":
            hits += 1
    return hits


def known_hashes() -> set[str]:
    seen: set[str] = set()
    for path in (ROOT / "data" / "corpus").glob("manifest*.csv"):
        try:
            with path.open("r", encoding="utf-8-sig", newline="") as fh:
                for row in csv.DictReader(fh):
                    h = (row.get("sha256") or "").strip().lower()
                    if len(h) == 64:
                        seen.add(h)
        except OSError:
            continue
    return seen


def seven_list(archive: Path) -> list[tuple[str, int]]:
    try:
        out = subprocess.run([str(SEVEN), "l", "-slt", str(archive)], capture_output=True,
                             timeout=60, text=True, encoding="utf-8", errors="replace")
    except Exception:
        return []
    entries: list[tuple[str, int]] = []
    name = None
    size = 0
    for line in out.stdout.splitlines():
        if line.startswith("Path = "):
            name = line[7:]
        elif line.startswith("Size = "):
            try:
                size = int(line[7:])
            except ValueError:
                size = 0
        elif not line.strip() and name:
            if name and not name.lower().endswith((".7z", ".zip", ".rar")):
                entries.append((name, size))
            name, size = None, 0
    return entries


def extract(archive: Path, dest: Path, timeout: int = 300) -> bool:
    dest.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run([str(SEVEN), "x", "-y", f"-o{dest}", "-bso0", "-bsp0", str(archive)],
                       timeout=timeout, check=False)
        return True
    except Exception:
        return False


def brand_of(text: str) -> str | None:
    low = text.lower()
    for brand, keys in BRANDS.items():
        if any(k in low for k in keys):
            return brand
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--archives", nargs="*", default=None)
    ap.add_argument("--preset", action="store_true")
    ap.add_argument("--max-minutes", type=float, default=MAX_MINUTES)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    archives: list[Path] = []
    if args.preset or not args.archives:
        archives = [
            Path(r"D:\LJR\20260419\Compressed.zip"),
            Path(r"D:\LJR\20260419\病毒样本.zip"),
            Path(r"D:\LJR\20260419\样本.zip"),
            Path(r"D:\LJR\20260419\0.zip"),
            Path(r"D:\LJR\20260419\Program2s.zip"),
            Path(r"D:\LJR\20260419\20250125WG和Steam假入库.rar"),
            Path(r"D:\LJR\20260419\fake google.zip"),
        ]
    else:
        archives = [Path(p) for p in args.archives]
    archives = [p for p in archives if p.exists()]
    print(f"外层压缩包 {len(archives)} 个")

    if not SEVEN.exists():
        print(f"[错误] 7z 不存在: {SEVEN}")
        return 2
    WORK.mkdir(parents=True, exist_ok=True)
    known = known_hashes()
    print(f"已知 sha256: {len(known)}")

    started = time.time()
    deadline = started + args.max_minutes * 60
    seen: set[str] = set()
    rows: list[dict] = []
    skipped: list[dict] = []
    total_written = 0
    all_pe = 0

    def walk_pe(root: Path):
        for dirpath, _dirs, files in os.walk(root):
            for f in files:
                p = Path(dirpath) / f
                if p.suffix.lower() not in MZ_EXTS:
                    continue
                try:
                    if p.stat().st_size < 4096 or p.stat().st_size > MAX_FILE_BYTES:
                        continue
                    with p.open("rb") as fh:
                        if fh.read(2) != b"MZ":
                            continue
                except OSError:
                    continue
                yield p

    def process(root: Path, origin: str) -> None:
        nonlocal total_written, all_pe
        for path in walk_pe(root):
            if time.time() > deadline:
                return
            all_pe += 1
            digest = sha256_file(path)
            if digest in known or digest in seen:
                skipped.append({"path": str(path), "reason": "duplicate"})
                continue
            rel = str(path.relative_to(root))
            year = pe_year(path)
            if year is None:
                skipped.append({"path": str(path), "reason": "not_valid_pe"})
                continue
            sig = verify_authenticode_file(str(path), layout_bytes=65536, chunk_bytes=8 << 20)
            signer = (sig.signer_subject or "").strip()
            low = (origin + " " + rel).lower()
            brand = brand_of(low)
            embedded = embedded_count(path)
            benign_hint = any(w in low for w in BENIGN_WORDS)
            trusted_ok = sig.status == "ok" and signer and any(
                s in signer.lower() for s in ("microsoft", "google", "tencent", "kingsoft",
                                              "sogou", "huorong", "beijing huorong", "intel")
            )
            evidence = []
            if brand:
                evidence.append(f"brand={brand}")
            if any(w in low for w in CAMPAIGN_WORDS):
                evidence.append("pathkw")
            if sig.status in ("unsigned", "mismatch"):
                evidence.append(f"auth={sig.status}")
            if embedded:
                evidence.append(f"embedded={embedded}")
            malicious = (
                not trusted_ok
                and sig.status in ("unsigned", "mismatch")
                and (brand or embedded or any(w in low for w in CAMPAIGN_WORDS))
                and not benign_hint
            )
            if not malicious:
                skipped.append({"path": str(path), "reason": "insufficient_evidence",
                                "sig": sig.status, "signer": signer[:60]})
                continue
            seen.add(digest)
            fam = f"PUA.FakeInstaller.{brand}" if brand else "SilerFox.Wave9"
            rows.append({
                "sha256": digest, "label": "1", "size": str(path.stat().st_size),
                "family": fam, "kind": "file", "locator": str(path),
                "timestamp": f"{year:04d}-01-01T00:00:00+00:00" if year else "",
                "source": f"wave9;origin={Path(origin).name};rel={rel};" + ";".join(evidence),
                "_copy": str(path),
            })
            total_written += path.stat().st_size
            print(f"[mal] {fam:32s} {path.stat().st_size/1048576:7.2f}MB {sig.status:8s} "
                  f"{';'.join(evidence)} {rel[:70]}")

    # 外层解压
    for archive in archives:
        if time.time() > deadline or total_written > MAX_TOTAL_BYTES:
            break
        out = WORK / (re.sub(r"[^A-Za-z0-9_.-]+", "_", archive.stem)[:40] + "_d0")
        if not args.dry_run:
            print(f"[解压] {archive.name} -> {out}")
            extract(archive, out, timeout=600)
            process(out, str(archive))
            # 内层压缩包（只解一层，限制体积）
            nested = []
            for dirpath, _dirs, files in os.walk(out):
                for f in files:
                    p = Path(dirpath) / f
                    if p.suffix.lower() in (".zip", ".7z", ".rar") and p.stat().st_size <= 300 * 1024 ** 2:
                        nested.append(p)
            print(f"  内层压缩包 {len(nested)} 个")
            for inner in nested[:60]:
                if time.time() > deadline or total_written > MAX_TOTAL_BYTES:
                    break
                dest = inner.parent / (inner.stem + "_x")
                extract(inner, dest, timeout=300)
                process(dest, f"{archive.name}/{inner.name}")

    print(f"\n扫描 PE {all_pe} 个；收恶意 {len(rows)} 条；跳过 {len(skipped)}；"
          f"耗时 {time.time()-started:.0f}s；写入 {total_written/2**30:.2f}GB")
    if args.dry_run:
        for r in rows:
            print(r["family"], r["size"], r["source"][:140])
        return 0

    dest_root = ROOT / "data" / "raw" / "wave9_mal"
    dest_root.mkdir(parents=True, exist_ok=True)
    for r in rows:
        src = Path(r["_copy"])
        sub = dest_root / r["family"]
        sub.mkdir(parents=True, exist_ok=True)
        target = sub / f"{r['sha256'][:12]}_{src.name}"
        if not target.exists():
            shutil.copy2(src, target)
        r["locator"] = str(target)
    out_csv = ROOT / "data" / "corpus" / "manifest_wave9_mal.csv"
    with out_csv.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r[k] for k in FIELDS})
    years = collections.Counter(r["timestamp"][:4] or "unknown" for r in rows)
    fams = collections.Counter(r["family"] for r in rows)
    report = {
        "archives": [str(p) for p in archives], "pe_scanned": all_pe, "accepted": len(rows),
        "skipped": len(skipped), "families": fams.most_common(30), "years": dict(sorted(years.items())),
        "skipped_detail": skipped[:300], "elapsed_s": round(time.time() - started, 1),
    }
    (ROOT / "data" / "reports" / "wave9_harvest.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"-> {out_csv} ({len(rows)} 条)；家族 {len(fams)}；年份 {dict(sorted(years.items()))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
