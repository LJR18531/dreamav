"""把 v30 下载的官方安装包解出 PE，生成高质量白样本清单。

只解包、不执行安装器；用 7z / innoextract 解压，扫描所有带 MZ 头的文件并用
pefile 验证，按 DLL/EXE/驱动分类。安装包本身也作为 ``third_installer`` 保留。

用法::

    .venv\\Scripts\\python.exe tools/extract_white_installers_w30.py
    # 只处理某个包
    .venv\\Scripts\\python.exe tools/extract_white_installers_w30.py --only VLC
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parents[1]
INSTALLERS = ROOT / "data" / "raw" / "white_installers_w30"
EXTRACTED = ROOT / "data" / "raw" / "whites_w30" / "extracted"
SEVENZIP = ROOT / "tools" / "unpack_tools" / "7z" / "7z.exe"
INNOEXTRACT = ROOT / "tools" / "unpack_tools" / "innoextract" / "innoextract.exe"
CORPUS = ROOT / "data" / "corpus"
MANIFEST = CORPUS / "manifest_white_w30_installers.csv"
REPORT = ROOT / "data" / "reports" / "white_w30_extract.json"
PE_EXT = {".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".efi", ".drv"}
SKIP_EXT = {".yaml", ".yml", ".json", ".txt", ".md", ".msi", ".cab", ".zip", ".7z"}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def signature_status(path: Path) -> tuple[str, str]:
    """用 PowerShell 读 Authenticode 状态/主体；每包只跑一次。"""
    ps = (
        "$s=Get-AuthenticodeSignature -LiteralPath '"
        + str(path).replace("'", "''")
        + "'; "
        + "[pscustomobject]@{status=[string]$s.Status; subject=if($s.SignerCertificate){[string]$s.SignerCertificate.Subject}else{''}} "
        + "| ConvertTo-Json -Compress"
    )
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=60,
        )
        if out.returncode == 0 and out.stdout.strip():
            payload = json.loads(out.stdout.strip())
            return str(payload.get("status", "")), str(payload.get("subject", ""))
    except Exception:
        pass
    return "", ""


def run_extract(installer: Path, dest: Path) -> tuple[bool, str]:
    dest.mkdir(parents=True, exist_ok=True)
    # 1) 7z：MSI/NSIS/zip/SFX 通用
    try:
        p = subprocess.run(
            [str(SEVENZIP), "x", "-y", f"-o{dest}", str(installer)],
            capture_output=True, text=True, timeout=900,
        )
        if p.returncode == 0 and any(dest.rglob("*")):
            return True, "7z"
    except subprocess.TimeoutExpired:
        pass
    # 2) Inno Setup
    try:
        p = subprocess.run(
            [str(INNOEXTRACT), "-d", str(dest), "-e", str(installer)],
            capture_output=True, text=True, timeout=900,
        )
        if p.returncode == 0 and any(dest.rglob("*")):
            return True, "innoextract"
    except subprocess.TimeoutExpired:
        pass
    return False, ""


def classify(pe: pefile.PE, ext: str) -> str:
    try:
        chars = int(getattr(pe.FILE_HEADER, "Characteristics", 0) or 0)
        subsystem = int(getattr(pe.OPTIONAL_HEADER, "Subsystem", 0) or 0)
    except Exception:
        chars, subsystem = 0, 0
    if ext in {".sys", ".drv"} or subsystem == 1:
        return "third_driver"
    if chars & 0x2000:
        return "third_dll"
    return "third_exe"


def scan_pe(path: Path, max_mb: int = 200) -> tuple[bool, str]:
    try:
        if path.stat().st_size < 1024 or path.stat().st_size > max_mb * 1024 * 1024:
            return False, ""
        with path.open("rb") as fh:
            if fh.read(2) != b"MZ":
                return False, ""
        pe = pefile.PE(str(path), fast_load=True)
        bucket = classify(pe, path.suffix.lower())
        pe.close()
        return True, bucket
    except Exception:
        return False, ""


def load_excluded() -> set[str]:
    shas: set[str] = set()
    for p in CORPUS.glob("manifest*.csv"):
        try:
            with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
                for row in csv.DictReader(fh):
                    s = (row.get("sha256") or "").strip().lower()
                    if s:
                        shas.add(s)
        except Exception:
            continue
    return shas


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="只处理文件名包含该子串的安装包")
    ap.add_argument("--max-files", type=int, default=0)
    args = ap.parse_args()

    if not SEVENZIP.exists():
        raise SystemExit(f"缺少 7z: {SEVENZIP}")
    EXTRACTED.mkdir(parents=True, exist_ok=True)
    excluded = load_excluded()
    print(f"[init] 已排除 {len(excluded)} 个 sha", flush=True)

    installers = [p for p in INSTALLERS.iterdir() if p.is_file() and p.suffix.lower() not in {".yaml", ".yml"}]
    if args.only:
        installers = [p for p in installers if args.only.lower() in p.name.lower()]
    installers.sort(key=lambda p: p.stat().st_size)
    print(f"[init] 待解包 {len(installers)} 个安装包", flush=True)

    fields = [
        "sha256", "label", "size", "family", "kind", "locator", "bucket", "source",
        "source_installer", "source_installer_sha", "installer_signature", "installer_subject",
    ]
    written: set[str] = set()
    if MANIFEST.exists():
        with MANIFEST.open("r", newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                if row.get("sha256"):
                    written.add(row["sha256"].lower())
    append = MANIFEST.exists()
    stats = Counter()
    started = time.time()
    with MANIFEST.open("a" if append else "w", newline="", encoding="utf-8") as mf:
        writer = csv.DictWriter(mf, fieldnames=fields)
        if not append:
            writer.writeheader()
        for idx, installer in enumerate(installers, 1):
            isha = sha256_file(installer)
            if isha in excluded:
                stats["installer_excluded"] += 1
                continue
            sig_status, sig_subject = signature_status(installer)
            source = installer.stem[:120]
            dest = EXTRACTED / source
            t0 = time.time()
            ok, method = run_extract(installer, dest)
            print(f"[{idx}/{len(installers)}] {installer.name} -> {method or 'FAIL'} ({time.time()-t0:.0f}s)", flush=True)
            if not ok:
                stats["extract_fail"] += 1
                continue
            stats["extracted"] += 1
            # 安装器本身
            if 1024 <= installer.stat().st_size <= 200 * 1024 * 1024:
                try:
                    with installer.open("rb") as fh:
                        if fh.read(2) == b"MZ":
                            pefile.PE(str(installer), fast_load=True).close()
                            if isha not in written:
                                writer.writerow({
                                    "sha256": isha, "label": "0", "size": installer.stat().st_size,
                                    "family": "benign", "kind": "installer", "locator": str(installer),
                                    "bucket": "third_installer", "source": "installer",
                                    "source_installer": str(installer), "source_installer_sha": isha,
                                    "installer_signature": sig_status, "installer_subject": sig_subject,
                                })
                                written.add(isha)
                                stats["installer_kept"] += 1
                except Exception:
                    pass
            for path in dest.rglob("*"):
                if not path.is_file():
                    continue
                if args.max_files and len(written) >= args.max_files:
                    break
                if path.suffix.lower() in SKIP_EXT:
                    continue
                good, bucket = scan_pe(path)
                if not good:
                    continue
                sha = sha256_file(path)
                if sha in excluded or sha in written:
                    stats["dup"] += 1
                    continue
                writer.writerow({
                    "sha256": sha, "label": "0", "size": path.stat().st_size,
                    "family": "benign", "kind": "file", "locator": str(path),
                    "bucket": bucket, "source": source,
                    "source_installer": str(installer), "source_installer_sha": isha,
                    "installer_signature": sig_status, "installer_subject": sig_subject,
                })
                written.add(sha)
                stats[bucket] += 1
                stats["kept"] += 1
            mf.flush()
    report = {
        "installers": len(installers),
        "stats": dict(stats),
        "manifest": str(MANIFEST),
        "elapsed_seconds": round(time.time() - started, 1),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
