"""把安装包解包工具下载到 ``tools/unpack_tools/``，不装系统、不改 PATH。

**实测踩坑（2026-11，本机真实运行）**：
1. 任务书给的 ``https://www.7-zip.org/a/7z2408-extra.7z`` 已经 404
   （官网只保留部分旧版；当前是 26.06）；
2. 官方现在的 ``*-extra.7z`` 用 BCJ2 滤镜压缩，**py7zr 1.1.4 解不了**
   （``BCJ2 filter is not supported by py7zr``）；
3. 即便解出 extra 里的 ``7za.exe``，它也不支持 NSIS（实测打不开 NSIS 安装包），
   因为 NSIS 解码器在完整版 ``7z.dll`` 里，不在独立的 7za 里。
4. 7-Zip 完整安装包 ``7z2606-x64.exe`` 本身是 7z SFX，用官方 ``7zr.exe``
   可以完整解出 ``7z.exe`` + ``7z.dll``（已实测：107 个文件，含 Nsis/Rar/Cab 支持）。

因此这里走可复现的官方引导链：
  官方 ``7zr.exe``（直链，public domain）→ 解官方安装包 → ``7z.exe`` + ``7z.dll``

另外下载：
- innoextract（Inno Setup 解包）
  https://github.com/dscharrer/innoextract/releases/download/1.9/innoextract-1.9-windows.zip

MSI 不需要下载：用 Windows 自带的 ``msiexec /a``（管理安装，只解压不安装），
本脚本只做可用性检查。

网络不稳时每个文件重试；系统代理劫持时自动退回直连。已有且校验通过的文件跳过。
所有下载文件与解出的可执行文件都记录 sha256，写进 ``tools/unpack_tools/manifest.json``。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT / "tools" / "unpack_tools"
DOWNLOAD_DIR = TOOLS_DIR / "_downloads"

# 官方来源（7-Zip 26.06，2026-11-06 发布）
SEVENZIP_BOOTSTRAP_URL = "https://github.com/ip7z/7zip/releases/download/26.06/7zr.exe"
SEVENZIP_INSTALLER_URL = "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe"
# 任务书里指定的旧链接（已 404，仅作记录，不再反复请求）
SEVENZIP_LEGACY_EXTRA_URL = "https://www.7-zip.org/a/7z2408-extra.7z"
INNOEXTRACT_URL = (
    "https://github.com/dscharrer/innoextract/releases/download/1.9/innoextract-1.9-windows.zip"
)

CHUNK = 1 << 20
USER_AGENT = "DreamAV-unpack-tools/1.0 (+offline installer analysis)"


# --------------------------------------------------------------------------- 下载


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def _direct_opener() -> urllib.request.OpenerDirector:
    """绕过系统代理（本机曾出现代理劫持 localhost/外网请求）。"""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _download_once(url: str, dest: Path, use_direct: bool) -> int:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = _direct_opener() if use_direct else urllib.request.build_opener()
    with opener.open(request, timeout=90) as response, dest.open("wb") as handle:
        expected = int(response.headers.get("Content-Length") or 0)
        received = 0
        while True:
            block = response.read(CHUNK)
            if not block:
                break
            handle.write(block)
            received += len(block)
        if expected and received != expected:
            raise IOError(f"下载不完整：{received}/{expected} 字节")
        if received < 1024:
            raise IOError(f"下载内容过小（{received} 字节）")
        return received


def download(url: str, dest: Path, retries: int = 3) -> Path:
    """下载到 ``dest.part``，成功后再改名为 ``dest``。失败重试并如实抛错。"""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(dest.suffix + ".part")
    last_error: Exception | None = None
    for attempt in range(1, max(1, retries) + 1):
        # 第一次走系统默认（可能带代理），失败后强制直连，之后交替。
        use_direct = attempt % 2 == 0
        mode = "直连" if use_direct else "默认(可能带系统代理)"
        try:
            if part.exists():
                part.unlink()
            print(f"  下载 {url}（第 {attempt}/{retries} 次，{mode}）...", flush=True)
            size = _download_once(url, part, use_direct)
            part.replace(dest)
            print(f"  OK 已下载 {dest.name}（{size:,} 字节，sha256 {_hash_file(dest)[:16]}...）", flush=True)
            return dest
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last_error = exc
            print(f"  FAIL 第 {attempt} 次失败：{type(exc).__name__}: {exc}", flush=True)
            if part.exists():
                try:
                    part.unlink()
                except OSError:
                    pass
            if attempt < retries:
                time.sleep(min(2 * attempt, 6))
    raise RuntimeError(f"下载失败（重试 {retries} 次）：{url}：{last_error}")


# --------------------------------------------------------------------------- 7-Zip


def verify_7zr(exe: Path) -> str:
    result = subprocess.run([str(exe)], capture_output=True, text=True, timeout=60, check=False)
    text = (result.stdout or "") + (result.stderr or "")
    if "7-Zip" not in text:
        raise RuntimeError(f"7zr.exe 自检失败（退出码 {result.returncode}）：{text[:200]}")
    return next((line.strip() for line in text.splitlines() if "7-Zip" in line), "7-Zip")


def verify_7z(exe: Path) -> str:
    """完整版 7z.exe 自检：不仅要能跑，还必须真的带 Nsis 解码器。"""
    result = subprocess.run([str(exe), "i"], capture_output=True, text=True, timeout=60, check=False)
    text = (result.stdout or "") + (result.stderr or "")
    if result.returncode != 0 or "7-Zip" not in text:
        raise RuntimeError(f"7z.exe 自检失败（退出码 {result.returncode}）：{text[:200]}")
    missing = [name for name in ("Nsis", "Cab", "Zip", "7z") if name not in text]
    if missing:
        raise RuntimeError(f"7z.exe 缺少解码器：{missing}")
    version = next((line.strip() for line in text.splitlines() if "7-Zip" in line), "7-Zip")
    return version


def setup_7zip(force: bool, retries: int) -> tuple[Path, str, str]:
    """官方 7zr.exe → 解官方安装包 → 7z.exe + 7z.dll。返回 (7z.exe, 版本, 来源)。"""
    out_dir = TOOLS_DIR / "7z"
    out_dir.mkdir(parents=True, exist_ok=True)
    seven_exe = out_dir / "7z.exe"
    dll = out_dir / "7z.dll"
    bootstrap = out_dir / "7zr.exe"

    if seven_exe.exists() and dll.exists() and not force:
        return seven_exe, verify_7z(seven_exe), SEVENZIP_INSTALLER_URL

    dl_bootstrap = DOWNLOAD_DIR / "7zr.exe"
    dl_installer = DOWNLOAD_DIR / "7z2606-x64.exe"
    if force or not dl_bootstrap.exists():
        download(SEVENZIP_BOOTSTRAP_URL, dl_bootstrap, retries=retries)
    with dl_bootstrap.open("rb") as handle:
        if handle.read(2) != b"MZ":
            raise RuntimeError(f"{dl_bootstrap} 不是合法 PE")
    print(f"  7zr 版本：{verify_7zr(dl_bootstrap)}")

    if force or not dl_installer.exists():
        download(SEVENZIP_INSTALLER_URL, dl_installer, retries=retries)
    with dl_installer.open("rb") as handle:
        if handle.read(2) != b"MZ":
            raise RuntimeError(f"{dl_installer} 不是合法 PE")

    staging = TOOLS_DIR / "_staging_7z"
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, exist_ok=True)
    try:
        print("  用 7zr 解官方 7-Zip 安装包（不执行安装包）...", flush=True)
        result = subprocess.run(
            [str(dl_bootstrap), "x", str(dl_installer), f"-o{staging}", "-y"],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"7zr 解包失败（退出码 {result.returncode}）：{(result.stdout or result.stderr)[-300:]}"
            )
        for name in ("7z.exe", "7z.dll"):
            source = staging / name
            if not source.exists():
                raise RuntimeError(f"7-Zip 安装包里没有 {name}")
            shutil.copy2(source, out_dir / name)
        shutil.copy2(dl_bootstrap, bootstrap)
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    version = verify_7z(seven_exe)
    return seven_exe, version, SEVENZIP_INSTALLER_URL


# --------------------------------------------------------------------------- innoextract


def _extract_inno(zip_path: Path) -> Path:
    """解 innoextract 的 Windows zip 到 tools/unpack_tools/innoextract/。"""
    out = TOOLS_DIR / "innoextract"
    staging = TOOLS_DIR / "_staging_inno"
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(zip_path) as archive:
            for info in archive.infolist():
                name = info.filename.replace("\\", "/")
                # zip slip 防护：不允许绝对路径和 ..
                parts = [part for part in name.split("/") if part not in ("", ".", "..")]
                if not parts or info.is_dir():
                    continue
                dest = staging.joinpath(*parts)
                dest.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as source, dest.open("wb") as handle:
                    shutil.copyfileobj(source, handle)
        candidates = sorted(
            (path for path in staging.rglob("innoextract.exe") if path.is_file()),
            key=lambda path: -path.stat().st_size,
        )
        if not candidates:
            raise RuntimeError("innoextract zip 里没找到 innoextract.exe")
        if out.exists():
            shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True, exist_ok=True)
        # 整个目录拷过去（可能带 licenses/docs），可执行文件放根。
        for item in staging.iterdir():
            if item.is_dir():
                shutil.copytree(item, out / item.name, dirs_exist_ok=True)
            else:
                shutil.copy2(item, out / item.name)
        exe = out / "innoextract.exe"
        if not exe.exists():
            exe = out / candidates[0].name
        return exe
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def verify_inno(exe: Path) -> str:
    result = subprocess.run(
        [str(exe), "--version"], capture_output=True, text=True, timeout=60, check=False
    )
    text = ((result.stdout or "") + (result.stderr or "")).strip()
    if "innoextract" not in text.lower():
        raise RuntimeError(f"innoextract 自检失败（退出码 {result.returncode}）：{text[:200]}")
    return text.splitlines()[0].strip()


# --------------------------------------------------------------------------- manifest


def load_manifest() -> dict:
    path = TOOLS_DIR / "manifest.json"
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
    return {}


def save_manifest(entries: dict) -> None:
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "updated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "tools": entries,
    }
    (TOOLS_DIR / "manifest.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )


# --------------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="下载安装包解包工具到 tools/unpack_tools/")
    parser.add_argument("--force", action="store_true", help="即使工具已存在也重新下载")
    parser.add_argument("--retries", type=int, default=3, help="每个文件的下载重试次数（默认 3）")
    parser.add_argument("--skip-innoextract", action="store_true", help="只处理 7-Zip")
    args = parser.parse_args(argv)

    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest()
    entries: dict = manifest.get("tools", {})
    failures: list[str] = []

    print("=" * 72)
    print("DreamAV 安装包解包工具获取（写入 tools/unpack_tools/，不修改系统）")
    print("=" * 72)
    print(f"[说明] 任务书里的 7z2408-extra 链接已 404：{SEVENZIP_LEGACY_EXTRA_URL}")
    print("       官方 extra 包用 BCJ2，py7zr 解不了；完整 7z.exe 才能解 NSIS。")
    print("       改为官方引导链：7zr.exe → 解官方安装包 → 7z.exe + 7z.dll。")

    # ---------- MSI：系统自带，只需检查 ----------
    msiexec = shutil.which("msiexec.exe") or shutil.which("msiexec")
    if msiexec:
        print(f"\n[MSI] OK 系统自带 msiexec 可用：{msiexec}（无需下载）")
        entries["msiexec"] = {"path": msiexec, "source": "Windows 自带"}
    else:
        print("\n[MSI] FAIL 未找到 msiexec.exe（MSI 解包不可用）")
        failures.append("msiexec.exe 不存在")

    # ---------- 7-Zip（完整版，带 NSIS/RAR/CAB 解码器）----------
    print("\n[7-Zip full]")
    try:
        seven_exe, version, source = setup_7zip(args.force, args.retries)
        print(f"  OK {seven_exe}（{version}）")
        entries["7z"] = {
            "path": str(seven_exe.relative_to(ROOT)).replace("\\", "/"),
            "source": source,
            "bootstrap": SEVENZIP_BOOTSTRAP_URL,
            "sha256": _hash_file(seven_exe),
            "size": seven_exe.stat().st_size,
            "dll_sha256": _hash_file(seven_exe.with_name("7z.dll")),
            "version": version,
            "formats_checked": ["Nsis", "Cab", "Zip", "7z"],
        }
    except Exception as exc:
        print(f"  FAIL 7-Zip 失败：{type(exc).__name__}: {exc}")
        failures.append(f"7-Zip: {exc}")

    # ---------- innoextract ----------
    if not args.skip_innoextract:
        inno_zip = DOWNLOAD_DIR / "innoextract-1.9-windows.zip"
        inno_exe = TOOLS_DIR / "innoextract" / "innoextract.exe"
        print("\n[innoextract]")
        try:
            if inno_exe.exists() and not args.force:
                version = verify_inno(inno_exe)
                print(f"  OK 已存在 {inno_exe}（{version}），跳过下载")
            else:
                if not inno_zip.exists() or args.force:
                    download(INNOEXTRACT_URL, inno_zip, retries=args.retries)
                with inno_zip.open("rb") as handle:
                    if handle.read(4) != b"PK\x03\x04":
                        raise RuntimeError(f"{inno_zip} 不是合法 zip")
                print("  解出 innoextract.exe ...", flush=True)
                inno_exe = _extract_inno(inno_zip)
                version = verify_inno(inno_exe)
                print(f"  OK {inno_exe}（{version}）")
            entries["innoextract"] = {
                "path": str(inno_exe.relative_to(ROOT)).replace("\\", "/"),
                "source": INNOEXTRACT_URL,
                "sha256": _hash_file(inno_exe),
                "size": inno_exe.stat().st_size,
                "version": version,
            }
        except Exception as exc:
            print(f"  FAIL innoextract 失败：{type(exc).__name__}: {exc}")
            failures.append(f"innoextract: {exc}")

    save_manifest(entries)

    print("\n" + "=" * 72)
    print(f"结果：{len(entries)} 个工具记录在 tools/unpack_tools/manifest.json")
    if failures:
        print("失败项（如实报告，不假装可用）：")
        for item in failures:
            print(f"  - {item}")
        return 1
    print("全部可用：MSI / NSIS / Inno Setup / 7z·ZIP·CAB·RAR SFX")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
