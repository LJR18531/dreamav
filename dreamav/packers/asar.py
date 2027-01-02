"""Electron ASAR 拆解（Enzyme 第 1 层扩展）。

为什么需要：Electron 应用把全部 JS/原生模块打成一个 ``app.asar``，恶意样本
（信息窃取器、挖矿、RAT 的 Electron 壳）真正的逻辑就在里面的 ``main.js`` /
``preload.js`` / ``*.node``。不拆 asar 时它只是一坨二进制，脚本启发式完全看不到。

格式（已用本机真实 asar 校验）：

=====================  ==================================================
偏移                   含义
=====================  ==================================================
``0``                  固定 ``4``（后面这个长度字段本身的宽度）
``4``                  ``header_size``：从偏移 8 到文件数据起始的字节数
``8``                  ``header_size - 4``
``12``                 ``json_len``
``16``                 JSON 头（``{"files": ...}``）
``8 + header_size``    文件数据起始；条目里的 ``offset`` 相对这里
=====================  ==================================================

兜底：若头部字段不自洽（改包/嵌在安装包里），退化为「在文件前 16MB 里找
``{"files"``，用 ``json.raw_decode`` 求 JSON 末尾，4 字节对齐后当数据起点」。
只读、纯内存；单条与总量都有预算，不会把大 asar 整个读进内存两次。
"""

from __future__ import annotations

import json
import struct

__all__ = ["ASAR_MAX_ENTRY_BYTES", "extract_asar", "looks_like_asar"]

ASAR_MAX_ENTRY_BYTES = 32 * 1024 * 1024
ASAR_MAX_TOTAL_BYTES = 64 * 1024 * 1024
ASAR_MAX_ENTRIES = 12
_HEADER_WINDOW = 16 * 1024 * 1024

# 恶意逻辑最常落的位置：原生模块与入口脚本优先，其次配置/页面，最后其它
_PRIORITY_EXTS = (
    ".node", ".exe", ".dll", ".so", ".dylib", ".wasm",
    ".js", ".cjs", ".mjs", ".ps1", ".bat", ".cmd", ".vbs", ".py",
    ".json", ".html", ".asar",
)
_PRIORITY_NAMES = ("main", "preload", "index", "package.json", "app.js")


def _read_header(blob: bytes) -> tuple[dict, int] | None:
    """返回 ``(json 头, 数据起始偏移)``；不是合法 asar 返回 None。"""
    if len(blob) < 16:
        return None
    # ---- 标准布局 ----
    try:
        first, header_size, mirror, json_len = struct.unpack("<IIII", blob[:16])
        data_start = 8 + header_size
        if (
            first == 4
            and mirror == header_size - 4
            and 16 <= header_size <= len(blob)
            and 0 < json_len <= header_size
            and data_start >= 16
            and 16 + json_len <= data_start + 4
        ):
            header = json.loads(blob[16 : 16 + json_len].decode("utf-8", "replace"))
            if isinstance(header, dict) and isinstance(header.get("files"), dict):
                return header, data_start
    except (struct.error, ValueError):
        pass

    # ---- 兜底：在窗口内找 {"files"，用 raw_decode 定 JSON 末尾 ----
    window = blob[:_HEADER_WINDOW]
    index = window.find(b'{"files"')
    if index <= 0:
        return None
    try:
        text = window[index:].decode("utf-8", "replace")
        header, end = json.JSONDecoder().raw_decode(text)
    except (ValueError, UnicodeError):
        return None
    if not isinstance(header, dict) or not isinstance(header.get("files"), dict):
        return None
    data_start = (index + end + 3) & ~3  # 4 字节对齐
    if data_start >= len(blob):
        return None
    return header, data_start


def looks_like_asar(blob: bytes) -> bool:
    return _read_header(blob) is not None


def _walk(node: dict, prefix: str, out: list[tuple[str, dict]], depth: int = 0) -> None:
    if depth > 24 or len(out) > 200_000:
        return
    files = node.get("files")
    if not isinstance(files, dict):
        return
    for name, entry in files.items():
        if not isinstance(entry, dict):
            continue
        path = f"{prefix}/{name}" if prefix else str(name)
        if isinstance(entry.get("files"), dict):
            _walk(entry, path, out, depth + 1)
            continue
        out.append((path, entry))


def _priority(path: str) -> tuple[int, str]:
    lowered = path.lower()
    ext = ""
    dot = lowered.rfind(".")
    if dot > lowered.rfind("/"):
        ext = lowered[dot:]
    if ext in _PRIORITY_EXTS:
        base = _PRIORITY_EXTS.index(ext)
    else:
        base = len(_PRIORITY_EXTS)
    if any(keyword in lowered for keyword in _PRIORITY_NAMES):
        base = min(base, 6)  # 入口文件名再提前
    return base, lowered


def extract_asar(
    blob: bytes,
    max_entries: int = ASAR_MAX_ENTRIES,
    max_entry_bytes: int = ASAR_MAX_ENTRY_BYTES,
    note: list[str] | None = None,
) -> list[tuple[str, bytes]]:
    """拆出 asar 里的文件，返回 ``[(asar:路径, 字节)]``；不是 asar/读不到就空列表。"""
    notes = note if note is not None else []
    parsed = _read_header(blob)
    if parsed is None:
        return []
    header, data_start = parsed
    entries: list[tuple[str, dict]] = []
    _walk(header, "", entries)
    if not entries:
        return []

    limit = max(64 * 1024, int(max_entry_bytes))
    kept: list[tuple[str, bytes]] = []
    total = 0
    skipped_unpacked = 0
    for path, entry in sorted(entries, key=lambda item: _priority(item[0])):
        if len(kept) >= max_entries or total >= ASAR_MAX_TOTAL_BYTES:
            notes.append("asar 条目数/总量达到预算，其余未拆")
            break
        if entry.get("unpacked"):
            skipped_unpacked += 1
            continue
        try:
            offset = int(entry.get("offset") or 0)
            size = int(entry.get("size") or 0)
        except (TypeError, ValueError):
            continue
        if size <= 0:
            continue
        if size > limit:
            notes.append(f"asar 条目 {path} 大小 {size / 1048576:.1f}MB > 预算（未解出）")
            continue
        start = data_start + offset
        if start < 0 or start + size > len(blob):
            notes.append("asar 数据区越界（文件被截断或头被改），只拆了能读到的部分")
            break
        kept.append((f"asar:{path}", blob[start : start + size]))
        total += size
    if skipped_unpacked:
        notes.append(f"{skipped_unpacked} 个 asar 条目声明为 unpacked（数据在外部目录，未解出）")
    return kept
