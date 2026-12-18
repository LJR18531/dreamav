"""日志系统：文件 + 控制台，带轮转，供 CLI 与 GUI 共用。

为什么单独一个模块：
- 扫描是长任务，出问题时用户需要能翻日志定位（GUI 里也要能看）；
- Python 默认 logging 配置比较绕，这里收敛成 ``setup_logging()`` 一次配置；
- 文件写入用 RotatingFileHandler，避免全盘扫描时把磁盘写满。
"""

from __future__ import annotations

import logging
import logging.handlers
import sys
from pathlib import Path

from .config import DATA_DIR

LOGGER_NAME = "dreamav"
LOG_DIR = DATA_DIR / "logs"
LOG_FILE = LOG_DIR / "dreamav.log"

_FORMAT = "%(asctime)s %(levelname)-5s [%(name)s] %(message)s"
_DATEFMT = "%Y-%m-%d %H:%M:%S"

_configured = False


def setup_logging(
    level: str | int = logging.INFO,
    file_path: Path | str | None = None,
    console: bool = True,
    max_bytes: int = 8 * 1024 * 1024,
    backups: int = 3,
) -> Path:
    """配置根日志器，返回实际使用的日志文件路径。重复调用无副作用。"""
    global _configured
    target = Path(file_path) if file_path else LOG_FILE
    target.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)

    if _configured:
        return target

    formatter = logging.Formatter(_FORMAT, datefmt=_DATEFMT)

    file_handler = logging.handlers.RotatingFileHandler(
        target, maxBytes=max_bytes, backupCount=backups, encoding="utf-8"
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    if console:
        stream = logging.StreamHandler(sys.stderr)
        stream.setFormatter(formatter)
        stream.setLevel(logging.WARNING)  # 控制台只显示警告以上，避免刷屏
        logger.addHandler(stream)

    logger.propagate = False
    _configured = True
    logger.info("日志系统就绪 -> %s", target)
    return target


def get_logger(name: str = "core") -> logging.Logger:
    return logging.getLogger(f"{LOGGER_NAME}.{name}")


def tail(path: Path | str | None = None, lines: int = 400) -> list[str]:
    """读取日志尾部若干行（GUI 日志页用）。"""
    target = Path(path) if path else LOG_FILE
    if not target.exists():
        return []
    try:
        with target.open("r", encoding="utf-8", errors="replace") as handle:
            return handle.readlines()[-lines:]
    except OSError:
        return []
