from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from ..etf.data import build_frame, parse_date, read_panel


def register(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("panel", type=Path, help="Local UTF-8 CSV: date, ETF code columns")
    parser.add_argument("--start", type=parse_date, metavar="YYYY-MM-DD", help="First recorded day (lookback still uses earlier rows)")
    parser.add_argument("--end", type=parse_date, metavar="YYYY-MM-DD", help="Last price row to use")
    parser.add_argument("--cost-bps", type=float, default=3.0, metavar="BPS",
                        help="Commission per side in basis points (default 3)")
    parser.add_argument("--slippage-bps", type=float, default=5.0, metavar="BPS",
                        help="Slippage per side in basis points (default 5)")
    parser.add_argument("--cash-yield", type=float, default=0.0, metavar="RATE",
                        help="Annualised cash yield, e.g. 0.015 (default 0)")
    parser.add_argument("--execution", choices=("next_close", "same_close"), default="next_close",
                        help="next_close=T+1 close (default); same_close is optimistic, for comparison only")
    parser.add_argument("--fast-period", type=int, default=20, metavar="N", help="Fast momentum window (default 20)")
    parser.add_argument("--slow-period", type=int, default=26, metavar="N", help="Slow momentum filter (default 26)")
    parser.add_argument("--hysteresis", type=float, default=0.0, metavar="F",
                        help="Keep holding while its fast score is within F of the top (0 disables)")
    parser.add_argument("--min-hold", type=int, default=0, metavar="N",
                        help="Do not switch before holding N trading days (0 disables)")
    parser.add_argument("--equity-out", type=Path, metavar="FILE", help="Write daily equity/drawdown CSV")
    parser.add_argument("--trades-out", type=Path, metavar="FILE", help="Write trade/block log CSV")
    parser.add_argument("--pretty", action="store_true", help="Indent JSON output")
    parser.set_defaults(func=run)


def _write_csv(path: Path, rows: list[dict[str, object]], fieldnames: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def run(args: argparse.Namespace) -> int:
    try:
        import pandas  # noqa: F401  (fail with a clear message when the optional dep is missing)

        from third_party.etf_dual_momentum_core.strategy_core import POOL

        from ..etf.backtest import BacktestConfig, run_backtest
        from ..etf.signal import SignalConfig
    except ModuleNotFoundError as exc:
        if exc.name not in ("numpy", "pandas"):
            raise
        print("ETF backtest requires NumPy and pandas (see requirements.txt)", file=sys.stderr)
        return 1

    try:
        signal = SignalConfig(
            fast_period=args.fast_period,
            slow_period=args.slow_period,
            hysteresis=args.hysteresis,
            min_hold=args.min_hold,
        )
        config = BacktestConfig(
            cost_bps=args.cost_bps,
            slippage_bps=args.slippage_bps,
            cash_yield=args.cash_yield,
            execution=args.execution,
            signal=signal,
            start=args.start,
            end=args.end,
        )
        codes, rows = read_panel(args.panel, POOL)
        panel = build_frame(codes, rows, end=args.end)
        result = run_backtest(panel, config)
    except (OSError, ValueError, TypeError, csv.Error) as exc:
        print(f"ETF backtest input error: {exc}", file=sys.stderr)
        return 1

    if (signal.fast_period, signal.slow_period) != (20, 26):
        result.warnings.append(
            f"非默认动量周期（{signal.fast_period}/{signal.slow_period}），结果仅用于研究；"
            "在 41 行合成样本上调参会严重放大过拟合。"
        )
    payload = result.to_dict()

    try:
        if args.equity_out is not None:
            _write_csv(args.equity_out, result.equity_rows(),
                       ["date", "equity", "drawdown", "position"])
        if args.trades_out is not None:
            _write_csv(args.trades_out, [trade.as_dict() for trade in result.trades],
                       ["date", "action", "code", "price", "notional", "fee", "note"])
    except OSError as exc:
        print(f"ETF backtest output error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(payload, ensure_ascii=False, allow_nan=False, indent=2 if args.pretty else None))
    return 0
