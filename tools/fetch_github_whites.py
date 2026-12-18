"""从 GitHub 官方 Release 拉取 Windows 白样本（只下载/解包，不执行）。

默认仓库都是官方项目；每个 release 只选 Windows 相关资产，限制单文件大小。
下载后解包、按 PE/容器校验、去重，写入 manifest_white_github.csv。
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw" / "github_whites"
KEEP = RAW / "kept"
TMP = RAW / "tmp"
OUT = ROOT / "data" / "corpus" / "manifest_white_github.csv"
REPORT = ROOT / "data" / "reports" / "white_github.json"
SEVENZIP = ROOT / "tools" / "unpack_tools" / "7z" / "7z.exe"
UA = "DreamAV-corpus/1.0"
MAX_ASSET = 450 * 1024 * 1024

REPOS = [
    "microsoft/PowerToys",
    "git-for-windows/git",
    "notepad-plus-plus/notepad-plus-plus",
    "ShareX/ShareX",
    "keepassxreboot/keepassxc",
    "qBittorrent/qBittorrent",
    "microsoft/terminal",
    "VSCodium/vscodium",
    "neovim/neovim",
    "freecad/FreeCAD",
    "openscad/openscad",
    "blender/blender",
    "krita/krita",
    "inkscape/inkscape",
    "audacity/audacity",
    "sumatrapdfreader/sumatrapdf",
    "pbatard/rufus",
    "ip7z/7zip",
    "ventoy/Ventoy",
    "bitcoin/bitcoin",
    "ethereum/go-ethereum",
    "rustdesk/rustdesk",
    "localsend/localsend",
    "obsproject/obs-studio",
    "HandBrake/HandBrake",
    "microsoft/vscode",
    "desktop/desktop",
    "bitwarden/clients",
    "joplinapp/joplin",
    "logseq/logseq",
    "signalapp/Signal-Desktop",
    "element-hq/element-desktop",
    "th-ch/youtube-music",
    "dnSpyEx/dnSpy",
    "icsharpcode/ILSpy",
    "LibreHardwareMonitor/LibreHardwareMonitor",
    "OpenHardwareMonitor/OpenHardwareMonitor",
    "files-community/Files",
    "microsoft/winget-cli",
    "microsoft/WindowsAppSDK",
    "microsoft/WindowsAppRuntime",
    "M2Team/NanaZip",
    "Flow-Launcher/Flow.Launcher",
    "DevToys-app/DevToys",
    "RPCS3/rpcs3",
    "PCSX2/pcsx2",
    "DolphinEmulator/dolphin",
    "melonDS-emu/melonDS",
    "duckstation/duckstation",
    "RetroArch/RetroArch",
    "jgm/pandoc",
    "rust-lang/rustup",
    "cli/cli",
    "BurntSushi/ripgrep",
    "sharkdp/fd",
    "sharkdp/bat",
    "junegunn/fzf",
    "dandavison/delta",
    "jqlang/jq",
    "microsoft/edit",
    "arduino/arduino-ide",
    "desktop/desktop",
    "git-lfs/git-lfs",
    "PowerShell/PowerShell",
    "ajeetdsouza/zoxide",
    "sharkdp/hyperfine",
    "sharkdp/hexyl",
    "sharkdp/diskus",
    "sharkdp/pastel",
    "sharkdp/insect",
    "casey/just",
    "astral-sh/uv",
    "astral-sh/ruff",
    "BurntSushi/xsv",
    "TheZoraiz/ascii-image-converter",
    "nushell/nushell",
    "starship/starship",
    "wez/wezterm",
    "alacritty/alacritty",
]
EXTS = {".exe", ".msi", ".msix", ".msixbundle", ".appx", ".zip", ".7z", ".nupkg"}


def known() -> set[str]:
    out = set()
    for p in (ROOT / "data" / "corpus").glob("manifest*.csv"):
        try:
            with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
                for r in csv.DictReader(fh):
                    s = (r.get("sha256") or "").strip().lower()
                    if s: out.add(s)
        except Exception:
            pass
    return out


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_pe(p: Path) -> bool:
    try:
        import pefile
        with p.open("rb") as fh:
            if fh.read(2) != b"MZ": return False
        pe = pefile.PE(str(p), fast_load=True); pe.close(); return True
    except Exception:
        return False


def is_container(p: Path) -> bool:
    try:
        with p.open("rb") as fh:
            h = fh.read(8)
        return h.startswith(b"PK") or h == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    except Exception:
        return False


def api(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read())


def choose(assets: list[dict]) -> list[dict]:
    out = []
    for a in assets:
        name = str(a.get("name") or "")
        low = name.lower()
        if Path(low).suffix not in EXTS:
            continue
        if any(x in low for x in ("linux", "darwin", "macos", "source", "src.", "symbols", "debug")):
            continue
        # 压缩包可能是 Linux/macOS 包，必须看到 Windows 标识；单文件
        # .exe/.msi/.msix/.nupkg 本身就是 Windows 安装包，不必再要求文件名带 win。
        if Path(low).suffix in (".zip", ".7z") and not any(
            x in low for x in ("win", "windows", "x64", "x86", "amd64", "arm64")
        ):
            continue
        size = int(a.get("size") or 0)
        if size <= 1024 or size > MAX_ASSET:
            continue
        out.append(a)
    return out


def one_asset(repo: str, asset: dict, known_set: set[str]) -> list[dict]:
    name = str(asset.get("name") or "")
    url = str(asset.get("browser_download_url") or "")
    if not name or not url:
        return []
    safe = repo.replace("/", "__")
    target = RAW / safe / name
    target.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    try:
        if not target.exists():
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=180) as resp, target.open("wb") as out:
                shutil.copyfileobj(resp, out, length=1 << 20)
        sha = sha256_file(target)
        digest = str(asset.get("digest") or "").lower()
        if digest.startswith("sha256:") and digest.split(":", 1)[1] != sha:
            return []
        if sha in known_set:
            return []
        # 解包（zip/7z/msi/exe 都尝试；失败则保留外层文件）
        extract = TMP / sha[:16]
        shutil.rmtree(extract, ignore_errors=True)
        extract.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(SEVENZIP), "x", "-y", f"-o{extract}", str(target)],
                       capture_output=True, timeout=300)
        candidates = [p for p in extract.rglob("*") if p.is_file() and p.suffix.lower() in {
            ".exe", ".dll", ".sys", ".msi", ".msix", ".appx"
        }]
        found = 0
        for p in candidates:
            try:
                if p.stat().st_size < 1024: continue
                if p.suffix.lower() in (".exe", ".dll", ".sys") and not is_pe(p): continue
                if p.suffix.lower() not in (".exe", ".dll", ".sys") and not is_container(p): continue
                h = sha256_file(p)
                if h in known_set: continue
                keep = KEEP / f"{h}{p.suffix.lower()}"
                if not keep.exists(): shutil.copy2(p, keep)
                bucket = "third_exe" if p.suffix.lower() == ".exe" else (
                    "third_installer" if p.suffix.lower() in (".msi", ".msix", ".appx") else "third_dll")
                rows.append({"sha256": h, "label": 0, "size": keep.stat().st_size,
                             "family": "benign", "kind": "file", "locator": str(keep),
                             "bucket": bucket, "origin": f"github:{repo}"})
                found += 1
            except Exception:
                continue
        if not found and target.suffix.lower() in (".exe", ".msi", ".msix", ".appx") and sha not in known_set:
            keep = KEEP / f"{sha}{target.suffix.lower()}"
            if not keep.exists(): shutil.copy2(target, keep)
            bucket = "third_installer" if target.suffix.lower() in (".msi", ".msix", ".appx") else "third_exe"
            rows.append({"sha256": sha, "label": 0, "size": keep.stat().st_size,
                         "family": "benign", "kind": "file", "locator": str(keep),
                         "bucket": bucket, "origin": f"github:{repo}"})
        shutil.rmtree(extract, ignore_errors=True)
    except Exception:
        return rows
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", nargs="*", default=REPOS)
    ap.add_argument("--max-assets", type=int, default=60)
    args = ap.parse_args()
    started = time.time()
    RAW.mkdir(parents=True, exist_ok=True); KEEP.mkdir(parents=True, exist_ok=True); TMP.mkdir(parents=True, exist_ok=True)
    ks = known(); print(f"[known] {len(ks)}", flush=True)
    rows: list[dict] = []; seen: set[str] = set()
    if OUT.exists():
        try:
            with OUT.open("r", newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    s = (r.get("sha256") or "").lower()
                    if len(s) == 64 and s not in seen:
                        seen.add(s); rows.append(dict(r))
        except Exception:
            pass
    base_count = len(rows)
    for repo in args.repos:
        if len(rows) - base_count >= args.max_assets:
            break
        try:
            rel = api(f"https://api.github.com/repos/{repo}/releases/latest")
            assets = choose(rel.get("assets") or [])
            print(f"[repo] {repo} assets={len(assets)}", flush=True)
            for a in assets:
                for r in one_asset(repo, a, ks):
                    if r["sha256"] not in seen:
                        seen.add(r["sha256"]); rows.append(r)
                        if len(rows) - base_count >= args.max_assets: break
                if len(rows) - base_count >= args.max_assets: break
        except Exception as exc:
            print(f"[skip] {repo}: {type(exc).__name__}: {exc}", flush=True)
    fields = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin"]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader(); w.writerows(rows)
    report = {"repos": len(args.repos), "new": len(rows), "buckets": dict(Counter(r["bucket"] for r in rows)),
              "seconds": round(time.time() - started, 1), "out": str(OUT),
              "done_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
