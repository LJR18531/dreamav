"""命令行子包。"""

from __future__ import annotations

__all__ = ["main"]


def main(argv=None) -> int:
    from .__main__ import main as _main

    return _main(argv)
