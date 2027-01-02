"""本地文件指纹校验工具。

纯本地流式读取文件，计算 MD5 / SHA-1 / SHA-256 / SHA-512，
不会上传内容，也不会修改文件。可选把官方发布的摘要粘贴进来，
按摘要长度自动识别算法并比对是否一致。
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import time
from datetime import datetime
from pathlib import Path
from typing import Any

_HASH_ALGORITHMS = ("md5", "sha1", "sha256", "sha512")
_LENGTH_TO_ALGORITHM = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
_ALGORITHM_LABEL = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "sha512": "SHA-512",
}
_PREFIX_RE = re.compile(r"^\s*(?:md5|sha[-\s]?1|sha[-\s]?256|sha[-\s]?512)\s*[:=]\s*", re.IGNORECASE)
_CHUNK_SIZE = 1024 * 1024


def _new_hasher(name: str):
    try:
        return hashlib.new(name, usedforsecurity=False)
    except TypeError:
        return hashlib.new(name)


def _normalize_path(raw: Any) -> tuple[Path | None, str]:
    text = str(raw or "").strip().strip('"').strip("'")
    if not text:
        return None, "请填写或拖入要校验的文件路径"
    try:
        expanded = os.path.expandvars(os.path.expanduser(text))
        path = Path(os.path.abspath(expanded))
    except (OSError, ValueError) as exc:
        return None, f"文件路径无效：{exc}"
    return path, ""


def normalize_expected_digest(raw: Any) -> dict[str, Any]:
    """识别并规范化期望摘要；无法识别时返回带 error 的结果。"""
    text = str(raw or "").strip()
    if not text:
        return {
            "provided": False, "algorithm": "", "label": "", "value": "",
            "matched": None, "error": "",
        }
    compact = _PREFIX_RE.sub("", text, count=1)
    compact = re.sub(r"[\s:\-]", "", compact).lower()
    if not compact or not re.fullmatch(r"[0-9a-f]+", compact):
        return {
            "provided": True, "algorithm": "", "label": "", "value": text[:200],
            "matched": None,
            "error": "期望值不是有效的十六进制摘要（仅支持 MD5 / SHA-1 / SHA-256 / SHA-512）",
        }
    algorithm = _LENGTH_TO_ALGORITHM.get(len(compact), "")
    if not algorithm:
        return {
            "provided": True, "algorithm": "", "label": "", "value": compact[:200],
            "matched": None,
            "error": f"无法识别摘要长度（{len(compact)} 位）；支持 32 / 40 / 64 / 128 位",
        }
    return {
        "provided": True,
        "algorithm": algorithm,
        "label": _ALGORITHM_LABEL[algorithm],
        "value": compact,
        "matched": None,
        "error": "",
    }


def compute_fingerprint(path: Any, expected: Any = "") -> dict[str, Any]:
    """流式计算文件指纹并按期望摘要进行比对。"""
    started = time.perf_counter()
    file_path, error = _normalize_path(path)
    if file_path is None:
        return {"ok": False, "error": error}
    try:
        st = os.stat(file_path)
    except FileNotFoundError:
        return {"ok": False, "error": f"文件不存在：{file_path}"}
    except PermissionError:
        return {"ok": False, "error": f"没有权限读取该文件：{file_path}"}
    except OSError as exc:
        return {"ok": False, "error": f"读取文件信息失败：{exc}"}
    if not stat.S_ISREG(st.st_mode):
        if stat.S_ISDIR(st.st_mode):
            return {"ok": False, "error": "这是文件夹，请选择具体文件"}
        return {"ok": False, "error": "仅支持普通文件，不能计算设备或特殊文件的指纹"}

    hashers = {name: _new_hasher(name) for name in _HASH_ALGORITHMS}
    try:
        with open(file_path, "rb") as handle:
            while True:
                chunk = handle.read(_CHUNK_SIZE)
                if not chunk:
                    break
                for hasher in hashers.values():
                    hasher.update(chunk)
    except PermissionError:
        return {"ok": False, "error": f"没有权限读取该文件：{file_path}"}
    except OSError as exc:
        return {"ok": False, "error": f"读取文件失败：{exc}"}

    digests = {name: hasher.hexdigest() for name, hasher in hashers.items()}
    match = normalize_expected_digest(expected)
    if match["provided"] and not match["error"]:
        actual = digests.get(match["algorithm"], "")
        match["matched"] = bool(actual and actual == match["value"])
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    mtime_text = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    return {
        "ok": True,
        "path": str(file_path),
        "name": file_path.name,
        "size": int(st.st_size),
        "mtime": mtime_text,
        "mtime_ts": float(st.st_mtime),
        "hashes": digests,
        "match": match,
        "elapsed_ms": elapsed_ms,
    }


__all__ = ["compute_fingerprint", "normalize_expected_digest"]