"""发布包瘦身：移除运行期不需要的大文件，并压缩/整理静态数据。

在 PyInstaller onedir 产出并完成目录整理后调用：

    python packaging/slim_release.py dist\\DreamAV

处理内容（可重复执行）：
- 删除已被 spec 排除但仍可能由第三方 hook 带入的 scipy/sklearn/onnx 等训练期依赖；
- 删除静态导入库（unicorn.lib / lib_lightgbm.lib）、PDB、__pycache__、测试目录；保留
  运行期可能按路径加载的 .pyc 模块；
- 删除 webhost 非 x64 运行库与 XML 文档、docs 中的大体积截图/视频；
- 将 data/rules/url_blacklist.json 压缩为 .json.gz（约 60MB -> 6MB，保留 mtime），
  并清理网址库 SQLite 中与主键重复的索引后 VACUUM；
- 清理情报库 SQLite 中与复合主键前缀重复的域名索引并 VACUUM。
"""

from __future__ import annotations

import argparse
import gzip
import os
import shutil
import sqlite3
import sys
import time
from pathlib import Path

_BLOCKED_INTERNAL_DIRS = (
    "scipy", "scipy.libs", "sklearn", "onnx", "onnx.libs", "ml_dtypes", "sympy",
)
_MEDIA_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico",
    ".mp4", ".webm", ".mov", ".avi", ".mkv",
}
_URL_REDUNDANT_INDEXES = ("idx_domains_domain",)
_INTEL_REDUNDANT_INDEXES = (
    "idx_domains_domain", "idx_urlcls_domain", "idx_trusted_domain",
)


def _tree_stats(root: Path) -> tuple[int, int]:
    files = 0
    size = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            try:
                st = os.stat(os.path.join(dirpath, name))
            except OSError:
                continue
            files += 1
            size += st.st_size
    return files, size


def _remove_path(path: Path) -> int:
    """删除文件/目录并返回释放字节数；不存在时返回 0。"""
    if not path.exists() and not path.is_symlink():
        return 0
    if path.is_file() or path.is_symlink():
        size = path.stat().st_size if path.exists() else 0
        try:
            path.unlink()
        except OSError:
            return 0
        return size
    size = 0
    for dirpath, _dirnames, filenames in os.walk(path):
        for name in filenames:
            try:
                size += os.stat(os.path.join(dirpath, name)).st_size
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)
    return size


def _compress_url_json(rules_dir: Path) -> int:
    plain = rules_dir / "url_blacklist.json"
    if not plain.is_file():
        return 0
    tmp = plain.with_name(plain.name + ".gz.tmp")
    try:
        st = plain.stat()
        gz_path = plain.with_name(plain.name + ".gz")
        with plain.open("rb") as src, tmp.open("wb") as raw:
            with gzip.GzipFile(
                filename="", mode="wb", fileobj=raw,
                compresslevel=9, mtime=int(st.st_mtime),
            ) as gz:
                shutil.copyfileobj(src, gz, length=1024 * 1024)
            raw.flush()
            os.fsync(raw.fileno())
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp, gz_path)
        original = st.st_size
        plain.unlink()
        return max(0, original - gz_path.stat().st_size)
    except OSError as exc:
        print(f"[slim] 压缩 url_blacklist.json 失败，保留原文件：{exc}", file=sys.stderr)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return 0


def _optimize_sqlite(path: Path, redundant_indexes: tuple[str, ...], label: str) -> int:
    if not path.is_file():
        return 0
    before = path.stat().st_size
    try:
        con = sqlite3.connect(str(path))
        try:
            for name in redundant_indexes:
                con.execute(f'DROP INDEX IF EXISTS "{name}"')
            con.commit()
            con.execute("VACUUM")
            con.commit()
            row = con.execute("PRAGMA quick_check").fetchone()
            if not row or str(row[0]).lower() != "ok":
                raise sqlite3.DatabaseError(f"quick_check={row!r}")
        finally:
            con.close()
    except sqlite3.Error as exc:
        print(f"[slim] 优化 {label} 失败：{exc}", file=sys.stderr)
        return 0
    after = path.stat().st_size
    print(f"[slim] {label} SQLite：{before / 1048576:.2f} MB -> {after / 1048576:.2f} MB")
    return max(0, before - after)


def slim(app: Path) -> int:
    app = app.resolve()
    if not app.is_dir():
        raise SystemExit(f"应用目录不存在：{app}")
    if not (app / "DreamAV.exe").is_file() and not (app / "DreamAV.BrewTotal.exe").is_file():
        raise SystemExit(f"不是 DreamAV 发布目录：{app}")
    before_files, before_size = _tree_stats(app)
    saved: dict[str, int] = {}

    internal = app / "_internal"
    if internal.is_dir():
        freed = 0
        for name in _BLOCKED_INTERNAL_DIRS:
            freed += _remove_path(internal / name)
        saved["训练期依赖目录"] = freed

        # 静态库 / 调试符号 / Python 缓存 / 测试目录
        freed = 0
        removed_tests = 0
        for dirpath, dirnames, filenames in os.walk(internal):
            here = Path(dirpath)
            # 不要进入大型已删除目录；移除名为 tests/test 的纯测试目录
            for dname in list(dirnames):
                if dname in {"tests", "test"} and here != internal:
                    # 仅处理 site-packages 下的测试目录，避免误删 dreamav 业务模块
                    rel_parts = here.relative_to(internal).parts
                    if rel_parts and rel_parts[0] not in {"dreamav", "data", "rust"}:
                        freed += _remove_path(here / dname)
                        dirnames.remove(dname)
                        removed_tests += 1
                elif dname == "__pycache__":
                    freed += _remove_path(here / dname)
                    dirnames.remove(dname)
            for fname in filenames:
                lower = fname.lower()
                # 只清理静态库/调试符号；纯 Python 模块可能以 .pyc 形式被运行期
                # 按路径加载，不能一概删除（__pycache__ 已随目录整体移除）。
                if lower.endswith((".lib", ".a", ".pdb")):
                    freed += _remove_path(here / fname)
        saved[f"静态库/调试符号/测试({removed_tests} 目录)"] = freed
    else:
        # 极端情况（onedir 结构变化）仍清理常见静态库
        freed = 0
        for dirpath, _dirnames, filenames in os.walk(app / "rust"):
            for fname in filenames:
                if fname.lower().endswith((".lib", ".a", ".pdb")):
                    freed += _remove_path(Path(dirpath) / fname)
        saved["静态库"] = freed

    webhost = app / "webhost"
    if webhost.is_dir():
        freed = 0
        for rel in ("runtimes/win-arm64", "runtimes/win-x86"):
            freed += _remove_path(webhost / rel)
        for dirpath, _dirnames, filenames in os.walk(webhost):
            for fname in filenames:
                lower = fname.lower()
                if lower.endswith(".xml"):
                    freed += _remove_path(Path(dirpath) / fname)
        saved["webhost 非 x64 运行库与 XML 文档"] = freed

    docs = app / "docs"
    if docs.is_dir():
        freed = 0
        for dirpath, _dirnames, filenames in os.walk(docs):
            for fname in filenames:
                if Path(fname).suffix.lower() in _MEDIA_SUFFIXES:
                    freed += _remove_path(Path(dirpath) / fname)
        saved["docs 截图/视频"] = freed

    rules_dir = app / "data" / "rules"
    if rules_dir.is_dir():
        saved["网址库 JSON gzip"] = _compress_url_json(rules_dir)
        gz = rules_dir / "url_blacklist.json.gz"
        if gz.is_file():
            print(f"[slim] 网址库主库 gzip：{gz.stat().st_size / 1048576:.2f} MB")
        saved["网址库 SQLite VACUUM"] = _optimize_sqlite(
            rules_dir / "url_blacklist.json.sqlite3", _URL_REDUNDANT_INDEXES, "网址库")

    intel_db = app / "data" / "intel" / "dreamav_intel.sqlite3"
    saved["情报库 SQLite VACUUM"] = _optimize_sqlite(
        intel_db, _INTEL_REDUNDANT_INDEXES, "情报库")

    after_files, after_size = _tree_stats(app)
    print(f"[slim] 完成：{before_files} 文件 / {before_size / 1048576:.2f} MB"
          f" -> {after_files} 文件 / {after_size / 1048576:.2f} MB"
          f"（减少 {(before_size - after_size) / 1048576:.2f} MB）")
    for label, value in saved.items():
        if value:
            print(f"[slim]   - {label}: {value / 1048576:.2f} MB")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DreamAV 发布包瘦身")
    parser.add_argument("app", help="应用目录（包含 DreamAV.exe 或 DreamAV.BrewTotal.exe）")
    args = parser.parse_args(argv)
    return slim(Path(args.app))


if __name__ == "__main__":
    raise SystemExit(main())