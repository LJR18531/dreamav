#!/usr/bin/env python3
"""组装并验证 DreamAV 内部验证发布包（不签名、不加载驱动）。

流程：复制已 PyInstaller 冻结并移动好 data/tools/rust 的应用目录 -> 清理冒烟运行态
日志/缓存 -> 按 build.ps1 布局补齐使用说明/扩展/文档/驱动源码/高召回配置/WebView2
宿主/BrewTotal 入口 -> 生成 ZIP、CRC 校验与 SHA-256 清单。

输出是未签名内部验证包，不冒充正式签名发布；WebView2 宿主与 docs 可来自另一份
完整检出，必须在清单记录来源。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

__all__ = ["ReleaseVerificationError", "assemble_verification_release", "read_version"]

_REQUIRED_APP = ("DreamAV.exe", "data", "tools", "rust")
_RUNTIME_CLEAN_DIRS = ("data/logs", "data/cache")


class ReleaseVerificationError(RuntimeError):
    pass


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_tree(source: Path, destination: Path, *, exclude_suffixes: tuple[str, ...] = ()) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(source):
        current = Path(root)
        rel = current.relative_to(source)
        target_dir = destination / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".pytest_cache"))
        for name in sorted(files):
            if name.lower().endswith(exclude_suffixes):
                continue
            shutil.copy2(current / name, target_dir / name)


def read_version(root: Path) -> str:
    text = (root / "dreamav" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'(?m)^__version__\s*=\s*"(\d+\.\d+\.\d+)"', text)
    if not match:
        raise ReleaseVerificationError("无法读取 DreamAV 版本号")
    return match.group(1)


def _source_commit(root: Path) -> str:
    try:
        proc = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(root), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=False)
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except Exception:  # noqa: BLE001
        return ""


def _find_signtool() -> str:
    override = os.environ.get("DREAMAV_SIGNTOOL", "").strip()
    if override and Path(override).is_file():
        return override
    found = shutil.which("signtool")
    if found:
        return found
    candidates: list[Path] = []
    for root in (Path(r"C:\Program Files (x86)\Windows Kits\10\bin"),
        Path(r"C:\Program Files\Windows Kits\10\bin")):
        if root.is_dir():
            candidates.extend(path for path in root.rglob("signtool.exe") if path.parent.name.lower() == "x64")
    if candidates:
        return str(sorted(candidates, key=lambda item: item.as_posix())[-1])
    raise ReleaseVerificationError("未找到 signtool.exe；可设置 DREAMAV_SIGNTOOL 或省略 --sign-thumbprint")


def _sign_binaries(app: Path, thumbprint: str) -> dict[str, Any]:
    """用当前用户证书库中的证书对 DreamAV 自有用户态二进制做 Authenticode 签名。"""
    thumb = str(thumbprint or "").strip().replace(" ", "").upper()
    if not re.fullmatch(r"[0-9A-F]{40}", thumb):
        raise ReleaseVerificationError("签名证书指纹必须是 40 位十六进制 SHA-1 指纹")
    signtool = _find_signtool()
    targets = [
        "DreamAV.exe", "DreamAV.BrewTotal.exe",
        "webhost/DreamAV.WebHost.exe", "webhost/DreamAV.WebHost.dll",
        "rust/dreamav-vaultctl/dreamav-vaultctl.exe", "rust/dreamav-etw/dreamav-etw.exe",
    ]
    signed: list[dict[str, str]] = []
    for rel in targets:
        path = app / rel
        if not path.is_file():
            continue
        proc = subprocess.run(
            [signtool, "sign", "/fd", "SHA256", "/sha1", thumb, "/s", "My",
             "/d", "DreamAV internal verification build", str(path)],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90, check=False)
        if proc.returncode != 0:
            raise ReleaseVerificationError(f"签名失败：{rel}：{(proc.stdout or '').strip()[:300]}")
        quote = str(path).replace("'", "''")
        verify = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command",
             f"(Get-AuthenticodeSignature -LiteralPath '{quote}').Status.ToString()"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30, check=False)
        status = (verify.stdout or "").strip()
        if verify.returncode != 0 or status != "Valid":
            raise ReleaseVerificationError(f"签名验证未通过：{rel}：status={status or verify.returncode}")
        signed.append({"path": rel, "status": status, "sha256": _sha256_file(path)})
    if not signed:
        raise ReleaseVerificationError("没有找到可签名的 DreamAV 自有二进制")
    return {
        "applied": True, "algorithm": "SHA256", "thumbprint": thumb,
        "verified_status": "Valid", "signed_files": signed,
        "note": "使用本机证书库中的指定证书签名并在本机验证；若为自签名/测试证书，"
                "不等于公共 CA 正式发布签名，其他机器信任需由发布方另行配置与验证。",
    }


def _layout_inventory(app: Path) -> tuple[int, int, str, list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    for root, dirs, files in os.walk(app):
        dirs.sort()
        for name in sorted(files):
            path = Path(root) / name
            rows.append({
                "path": path.relative_to(app).as_posix(),
                "size": path.stat().st_size,
                "sha256": _sha256_file(path),
            })
    total = sum(row["size"] for row in rows)
    tree_digest = hashlib.sha256(
        json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
    return len(rows), total, tree_digest, rows


def assemble_verification_release(app_dir: Path | str, output_dir: Path | str, *,
                                  source_root: Path | str, companions_root: Path | str | None = None,
                                  version: str = "", make_zip: bool = True,
                                  now: float | None = None,
                                  sign_thumbprint: str = "") -> dict[str, Any]:
    app_src = Path(app_dir).resolve()
    out_root = Path(output_dir).resolve()
    source = Path(source_root).resolve()
    companions = Path(companions_root).resolve() if companions_root else source
    if not app_src.is_dir():
        raise ReleaseVerificationError(f"冻结应用目录不存在：{app_src}")
    for name in _REQUIRED_APP:
        if not (app_src / name).exists():
            raise ReleaseVerificationError(f"冻结应用目录缺少必需项：{name}")
    if out_root.exists() and any(out_root.iterdir()):
        raise ReleaseVerificationError("输出目录必须不存在或为空，拒绝覆盖已有验证产物")
    out_root.mkdir(parents=True, exist_ok=True)
    app = out_root / "DreamAV"
    shutil.copytree(app_src, app)
    # 清理冒烟运行生成的日志/缓存文件，保留空目录。
    cleaned: list[str] = []
    for rel in _RUNTIME_CLEAN_DIRS:
        target = app / rel
        if target.is_dir():
            for child in target.iterdir():
                if child.is_file():
                    cleaned.append(f"{rel}/{child.name}")
                    child.unlink()

    def require(path: Path, label: str) -> Path:
        if not path.exists():
            raise ReleaseVerificationError(f"缺少随包资产：{label}（{path}）")
        return path

    manual = require(companions / "packaging" / "使用说明.txt", "使用说明.txt")
    docs = require(companions / "docs", "docs 目录")
    webhost = require(companions / "csharp" / "dist" / "webhost-fd", "WebView2 宿主目录")
    if not (webhost / "DreamAV.WebHost.exe").is_file():
        raise ReleaseVerificationError("WebView2 宿主目录缺少 DreamAV.WebHost.exe")
    extension = require(source / "browser-extension", "browser-extension 目录")
    driver = require(source / "driver", "driver 目录")
    config = require(source / "packaging" / "config.highrecall.json", "高召回 config")
    shutil.copy2(manual, app / "使用说明.txt")
    _copy_tree(extension, app / "browser-extension")
    _copy_tree(docs, app / "docs")
    _copy_tree(driver, app / "driver")
    shutil.copy2(config, app / "config.json")
    _copy_tree(webhost, app / "webhost", exclude_suffixes=(".pdb",))
    exe = app / "DreamAV.exe"
    brew = app / "DreamAV.BrewTotal.exe"
    shutil.copy2(exe, brew)
    if _sha256_file(exe) != _sha256_file(brew):
        raise ReleaseVerificationError("DreamAV.BrewTotal.exe 与主程序哈希不一致")
    signature: dict[str, Any] | None = None
    if sign_thumbprint:
        signature = _sign_binaries(app, sign_thumbprint)
    resolved_version = version or read_version(source)
    file_count, total_bytes, layout_sha, rows = _layout_inventory(app)
    manifest: dict[str, Any] = {
        "format": "dreamav-internal-verification-release",
        "version": 1,
        "app_version": resolved_version,
        "created_at": float(now if now is not None else time.time()),
        "source_commit": _source_commit(source),
        "source_root": str(source),
        "companions_root": str(companions),
        "signed": bool(signature),
        "signature": signature,
        "driver_binaries_included": False,
        "layout": {
            "path": "DreamAV", "file_count": file_count, "total_bytes": total_bytes,
            "tree_sha256": layout_sha,
            "includes": ["DreamAV.exe", "DreamAV.BrewTotal.exe", "使用说明.txt", "config.json",
                         "browser-extension/", "docs/", "driver/ (source only)", "webhost/",
                         "data/", "tools/", "rust/vaultctl + rust/etw"],
        },
        "webui_sha256": {
            "index": _sha256_file(app / "_internal" / "dreamav" / "gui_web" / "webui" / "index.html"),
            "app_js": _sha256_file(app / "_internal" / "dreamav" / "gui_web" / "webui" / "app.js"),
        },
        "cleaned_runtime_files": cleaned,
        "notes": [
            "未签名内部验证包，不是正式发布或安装器；未加载驱动。",
            "未在真实 WebView2/Chrome 界面逐项点击；CLI/HTTP/专项测试证据见仓库记录。",
            "WebView2 宿主与 docs 来自 companions_root；扩展、驱动源码来自 source_root。",
        ],
    }
    manifest_path = out_root / "verification-manifest.json"
    if make_zip:
        zip_name = f"DreamAV-{resolved_version}-verification-win64.zip"
        zip_path = out_root / zip_name
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for row in rows:
                full = app / row["path"]
                zf.write(full, "DreamAV/" + row["path"])
        with zipfile.ZipFile(zip_path) as zf:
            bad = zf.testzip()
            entries = len(zf.infolist())
            compressed = sum(info.compress_size for info in zf.infolist())
        if bad is not None or entries != file_count:
            raise ReleaseVerificationError(f"ZIP CRC/条目校验失败：bad={bad} entries={entries} expected={file_count}")
        manifest["zip"] = {
            "name": zip_name, "path": str(zip_path), "size": zip_path.stat().st_size,
            "sha256": _sha256_file(zip_path), "entries": entries, "crc_ok": True,
            "compressed_payload_bytes": compressed,
        }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    manifest["manifest_path"] = str(manifest_path)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DreamAV 内部验证发布包组装器（不签名）")
    parser.add_argument("--app", required=True, type=Path, help="已冻结并完成 data/tools/rust 移动的应用目录")
    parser.add_argument("--output-dir", required=True, type=Path, help="新的空输出目录")
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--companions-root", type=Path, default=None,
                        help="提供 docs/、packaging/使用说明.txt、csharp/dist/webhost-fd 的完整检出（默认同 source-root）")
    parser.add_argument("--version", default="")
    parser.add_argument("--no-zip", action="store_true")
    parser.add_argument("--sign-thumbprint", default="",
                        help="可选：本机证书库中代码签名证书 SHA-1 指纹（仅签 DreamAV 自有用户态二进制）")
    args = parser.parse_args(argv)
    try:
        result = assemble_verification_release(
            args.app, args.output_dir, source_root=args.source_root,
            companions_root=args.companions_root, version=args.version, make_zip=not args.no_zip,
            sign_thumbprint=args.sign_thumbprint)
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, **result}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
