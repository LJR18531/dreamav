"""ETF 研究层入口。

刻意保持惰性导入：``dreamav --version`` 和扫描命令不应该为了 ETF 功能
把 NumPy/pandas 拉起来。直接导入子模块（``dreamav.etf.backtest``）即可。
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "BacktestConfig",
    "BacktestResult",
    "SignalConfig",
    "Trade",
    "compute_metrics",
    "evaluate_signal",
    "run_backtest",
]


def __getattr__(name: str) -> Any:
    if name in {"SignalConfig", "evaluate_signal"}:
        from . import signal

        return getattr(signal, name)
    if name in {"BacktestConfig", "BacktestResult", "Trade", "compute_metrics", "run_backtest"}:
        from . import backtest

        return getattr(backtest, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
