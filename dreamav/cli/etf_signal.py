from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from pathlib import Path

from ..etf.data import build_frame, parse_date, read_panel, read_quotes


def register(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("panel", type=Path, help="Local UTF-8 CSV: date, ETF code columns")
    parser.add_argument("--as-of", type=parse_date, metavar="YYYY-MM-DD", help="Evaluation date in the panel; defaults to the latest date")
    parser.add_argument("--quotes", type=Path, help="Optional local JSON with as_of and quotes")
    parser.add_argument("--holding", metavar="CODE", help="Current holding, used by hysteresis/min-hold")
    parser.add_argument("--held-days", type=int, default=0, metavar="N", help="Trading days already held (default 0)")
    parser.add_argument("--hysteresis", type=float, default=0.0, metavar="F",
                        help="Keep holding while its fast score is within F of the top (0 disables)")
    parser.add_argument("--min-hold", type=int, default=0, metavar="N",
                        help="Do not switch before holding N trading days (0 disables)")
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    try:
        import pandas  # noqa: F401  (fail with a clear message when the optional dep is missing)

        from third_party.etf_dual_momentum_core.strategy_core import POOL

        from ..etf.signal import SignalConfig, evaluate_signal
    except ModuleNotFoundError as exc:
        if exc.name not in ("numpy", "pandas"):
            raise
        print("ETF signal requires NumPy and pandas (see requirements.txt)", file=sys.stderr)
        return 1

    try:
        config = SignalConfig(hysteresis=args.hysteresis, min_hold=args.min_hold)
        if args.held_days < 0:
            raise ValueError("--held-days must be non-negative")
        if args.holding is not None and args.holding not in POOL:
            raise ValueError(f"--holding {args.holding!r} is not in the strategy pool")
        codes, rows = read_panel(args.panel, POOL)
        day = args.as_of if args.as_of is not None else max(rows)
        if day not in rows:
            raise ValueError(f"Evaluation date {day} is not present in the panel")
        panel = build_frame(codes, rows, end=day)
        if args.quotes is not None:
            quotes = read_quotes(args.quotes, codes, day)
        else:
            quotes = {}
            for code, series in panel.items():
                closes = series.dropna()
                if len(closes) >= 2 and closes.index[-1] == panel.index[-1]:
                    quotes[code] = {"price": float(closes.iat[-1]), "prev_close": float(closes.iat[-2])}
    except (OSError, ValueError, csv.Error) as exc:
        print(f"ETF signal input error: {exc}", file=sys.stderr)
        return 1

    result = evaluate_signal(
        panel, quotes, day.isoformat(), config=config,
        holding=args.holding, held_days=args.held_days,
    )
    scores = {code: {field: score if math.isfinite(score) else None for field, score in item.items()}
              for code, item in result["scores"].items()}
    has_data = any(code in quotes and all(score is not None for score in item.values())
                   for code, item in scores.items())
    status = "signal" if result["target"] is not None else "no_candidate" if has_data else "insufficient_data"
    print(json.dumps({**result, "scores": scores, "as_of": day.isoformat(), "status": status,
                      "quote_source": "json" if args.quotes is not None else "panel"}, allow_nan=False))
    return 0
