"""哈希黑白名单。

格式：每行一个 SHA256（允许 ``#`` 注释与空行），大小写不敏感。
白名单优先级最高——宁可放过也要保护用户自己的系统文件不被误杀。
"""

from __future__ import annotations

import os
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path

from ..config import MODELS_DIR


def _normalize(digest: str) -> str:
    return digest.strip().lower()


def load_hashes(path: Path | str) -> set[str]:
    p = Path(path)
    if not p.exists():
        return set()
    out: set[str] = set()
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            token = line.split()[0]
            if len(token) == 64:
                out.add(token.lower())
    except OSError:
        return set()
    return out


def save_hashes(path: Path | str, hashes: Iterable[str]) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    uniq = sorted({_normalize(h) for h in hashes if h and len(h.strip()) == 64})
    header = f"# DreamAV hash list\n# updated: {time.strftime('%Y-%m-%dT%H:%M:%S')}\n# count: {len(uniq)}\n"
    payload = header + "\n".join(uniq) + ("\n" if uniq else "")
    fd, tmp_name = tempfile.mkstemp(prefix=p.name + ".", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, p)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
    return p


class HashFilter:
    """哈希名单查询器。热路径上只做集合查询，开销可忽略。"""

    def __init__(self, blacklist: Iterable[str] = (), whitelist: Iterable[str] = ()) -> None:
        self.blacklist: set[str] = {_normalize(h) for h in blacklist}
        self.whitelist: set[str] = {_normalize(h) for h in whitelist}

    @classmethod
    def from_files(cls, blacklist_path: Path | str | None = None, whitelist_path: Path | str | None = None) -> HashFilter:
        black = blacklist_path or (MODELS_DIR / "hash_blacklist.txt")
        white = whitelist_path or (MODELS_DIR / "hash_whitelist.txt")
        # load_hashes 已逐条 strip + lower；直接复用结果，避免对十几万条白名单再跑一遍
        # 推导式规范化（实测哈希引擎初始化可省约 80ms，且不复制一份临时集合）。
        obj = cls.__new__(cls)
        obj.blacklist = load_hashes(black)
        obj.whitelist = load_hashes(white)
        return obj

    def is_blacklisted(self, digest: str) -> bool:
        return _normalize(digest) in self.blacklist

    def is_whitelisted(self, digest: str) -> bool:
        return _normalize(digest) in self.whitelist

    def add_black(self, digest: str) -> None:
        self.blacklist.add(_normalize(digest))

    def add_white(self, digest: str) -> None:
        self.whitelist.add(_normalize(digest))

    def save(self, blacklist_path: Path | str | None = None, whitelist_path: Path | str | None = None) -> tuple[Path, Path]:
        b = save_hashes(blacklist_path or (MODELS_DIR / "hash_blacklist.txt"), self.blacklist)
        w = save_hashes(whitelist_path or (MODELS_DIR / "hash_whitelist.txt"), self.whitelist)
        return b, w

    def describe(self) -> dict:
        return {"blacklist": len(self.blacklist), "whitelist": len(self.whitelist)}
