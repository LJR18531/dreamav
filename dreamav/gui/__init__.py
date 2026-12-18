"""图形界面入口。"""

from __future__ import annotations

__all__ = ["run"]


def run(initial_path: str | None = None) -> int:
    from .main_window import run as _run

    return _run(initial_path)
