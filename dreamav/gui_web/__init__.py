"""WebView2 界面子包。"""

from __future__ import annotations

__all__ = ["api", "app", "run"]


def run(initial_path: str | None = None) -> int:
    from .app import run as _run

    return _run(initial_path)
