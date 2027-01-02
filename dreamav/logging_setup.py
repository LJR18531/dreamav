"""日志系统：文件 + 控制台，带轮转，供 CLI 与 GUI 共用。

为什么单独一个模块：
- 扫描是长任务，出问题时用户需要能翻日志定位（GUI 里也要能看）；
- Python 默认 logging 配置比较绕，这里收敛成 ``setup_logging()`` 一次配置；
- 文件写入用 RotatingFileHandler，避免全盘扫描时把磁盘写满。
"""

from __future__ import annotations

import hashlib
import logging
import logging.handlers
import os
import sys
from pathlib import Path

from .config import DATA_DIR, PROJECT_ROOT

LOGGER_NAME = "dreamav"
LOG_DIR = DATA_DIR / "logs"
LOG_FILE: Path | None = LOG_DIR / "dreamav.log"

_FORMAT = "%(asctime)s %(levelname)-5s [%(name)s] %(message)s"
_DATEFMT = "%Y-%m-%d %H:%M:%S"

_configured = False


def setup_logging(
    level: str | int = logging.INFO,
    file_path: Path | str | None = None,
    console: bool = True,
    max_bytes: int = 8 * 1024 * 1024,
    backups: int = 3,
) -> Path | None:
    """返回实际日志路径；冻结包默认日志无法落盘时保留控制台，返回 None。"""
    global _configured, LOG_FILE, LOG_DIR
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)

    if _configured or LOG_FILE is None:
        return LOG_FILE

    formatter = logging.Formatter(_FORMAT, datefmt=_DATEFMT)
    targets = [Path(file_path) if file_path else LOG_FILE]
    allow_fallback = not file_path and getattr(sys, "frozen", False)
    if allow_fallback:
        # 仅回退应用日志；按安装目录隔离，绝不改动规则、访问控制或隔离历史。
        local = Path(os.environ.get("LOCALAPPDATA", ""))
        if local.is_absolute():
            key = hashlib.sha256(os.fsencode(os.path.normcase(PROJECT_ROOT))).hexdigest()[:16]
            targets.append(local / "DreamAV" / key / "logs" / LOG_FILE.name)

    for target in targets:
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.handlers.RotatingFileHandler(
                target, maxBytes=max_bytes, backupCount=backups, encoding="utf-8"
            )
        except OSError:
            if not allow_fallback:
                raise
            continue
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        LOG_FILE, LOG_DIR = target, target.parent
        break
    else:
        LOG_FILE = None
        logger.addHandler(logging.NullHandler())

    if console and sys.stderr is not None:
        stream = logging.StreamHandler(sys.stderr)
        stream.setFormatter(formatter)
        stream.setLevel(logging.WARNING)  # 控制台只显示警告以上，避免刷屏
        logger.addHandler(stream)

    logger.propagate = False
    _configured = True
    if LOG_FILE is None:
        logger.warning("应用日志不可写，本次运行不记录文件日志")
    else:
        logger.info("日志系统就绪 -> %s", LOG_FILE)
    return LOG_FILE


def get_logger(name: str = "core") -> logging.Logger:
    return logging.getLogger(f"{LOGGER_NAME}.{name}")


def tail(path: Path | str | None = None, lines: int = 400) -> list[str]:
    """高效读取日志尾部若干行（GUI 日志页兼容入口）。

    从文件末尾按 64KB 块向前读取，不再把几十 MB 的整份日志读进内存；行数做了上限
    保护，缺失/无权限/空文件均返回空列表。
    """
    try:
        wanted = max(1, min(int(lines), 10_000))
    except (TypeError, ValueError):
        wanted = 400
    target = Path(path) if path else LOG_FILE
    if target is None:
        return []
    try:
        if not target.is_file():
            return []
        size = target.stat().st_size
    except OSError:
        return []
    if size <= 0:
        return []
    chunk_size = 64 * 1024
    max_read = 8 * 1024 * 1024
    position = size
    data = b""
    boundary = b"\n"
    try:
        with target.open("rb") as handle:
            while position > 0 and data.count(b"\n") <= wanted and len(data) < max_read:
                read_size = min(chunk_size, position)
                position -= read_size
                handle.seek(position)
                data = handle.read(read_size) + data
            if position > 0:
                # 判断读取起点是否正好落在行首，避免把完整的第一行也丢掉。
                handle.seek(position - 1)
                boundary = handle.read(1)
    except OSError:
        return []
    if position > 0 and boundary != b"\n":
        # 从块中间开始时丢掉第一段不完整行，避免输出半行乱码。
        newline = data.find(b"\n")
        if newline >= 0:
            data = data[newline + 1:]
    return data.decode("utf-8", "replace").splitlines(keepends=True)[-wanted:]


def clear_log_file(path: Path | str | None = None, backups: bool = True) -> int:
    """安全清空日志文件，返回释放的字节数。

    - 如果根日志器的 RotatingFileHandler 正持有该文件，在 handler 锁内 flush 后
      直接截断同一个流，避免 Windows 上句柄/偏移不同步导致轮转异常或清空失败；
    - 同时清理数字轮转备份（.1/.2/.3），不触碰非数字后缀文件。
    """
    target = Path(path) if path else LOG_FILE
    if target is None:
        return 0
    freed = 0
    cleared_by_handler = False
    logger = logging.getLogger(LOGGER_NAME)
    try:
        resolved_target = target.resolve()
    except OSError:
        resolved_target = target
    for handler in list(logger.handlers):
        if not isinstance(handler, logging.handlers.RotatingFileHandler):
            continue
        try:
            handler_path = Path(handler.baseFilename).resolve()
        except OSError:
            handler_path = Path(handler.baseFilename)
        if handler_path != resolved_target:
            continue
        handler.acquire()
        try:
            stream = getattr(handler, "stream", None)
            if stream is None:
                continue
            handler.flush()
            try:
                freed += max(0, target.stat().st_size)
            except OSError:
                pass
            stream.seek(0)
            stream.truncate(0)
            stream.flush()
            cleared_by_handler = True
        except OSError:
            pass
        finally:
            handler.release()
    if not cleared_by_handler:
        try:
            if target.is_file():
                freed += target.stat().st_size
                with target.open("r+b") as handle:
                    handle.truncate(0)
        except OSError:
            pass
    if backups and target.parent.is_dir():
        prefix = target.name + "."
        try:
            candidates = list(target.parent.glob(target.name + ".*"))
        except OSError:
            candidates = []
        for candidate in candidates:
            suffix = candidate.name[len(prefix):] if candidate.name.startswith(prefix) else ""
            if not suffix.isdigit() or not candidate.is_file():
                continue
            try:
                size = candidate.stat().st_size
                candidate.unlink()
                freed += size
            except OSError:
                pass
    return freed
