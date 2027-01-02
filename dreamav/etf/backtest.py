"""日频 ETF 轮动回测。

与上游“只算信号”不同，这里显式建模：

* 信号在收盘后生成，默认**下一个交易日收盘**成交（``next_close``）；
* 佣金与滑点按成交额计；
* 涨跌停：触及跌停不能卖，触及涨停不能买；
* 现金可按年化收益率计息；
* 等权买入持有基准与常用风险指标。

仍然没有建模：100 份整手、最低佣金、盘口深度/排队、融券做空、税费、
盘中价格、停牌期间无法成交。结果只能用于研究，不能当成实盘业绩。
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import date
from typing import Any

import numpy as np
import pandas as pd

from third_party.etf_dual_momentum_core.strategy_core import (
    POOL,
    limit_hit,
    score_matrix,
)

from .signal import SignalConfig, evaluate_signal

TRADING_DAYS = 252
_INITIAL_CAPITAL = 1.0


@dataclass(frozen=True)
class BacktestConfig:
    cost_bps: float = 3.0
    slippage_bps: float = 5.0
    cash_yield: float = 0.0
    execution: str = "next_close"
    signal: SignalConfig = field(default_factory=SignalConfig)
    start: date | None = None
    end: date | None = None

    def __post_init__(self) -> None:
        if not (math.isfinite(self.cost_bps) and self.cost_bps >= 0):
            raise ValueError("cost_bps must be finite and non-negative")
        if not (math.isfinite(self.slippage_bps) and self.slippage_bps >= 0):
            raise ValueError("slippage_bps must be finite and non-negative")
        if not (math.isfinite(self.cash_yield) and self.cash_yield > -1.0):
            raise ValueError("cash_yield must be finite and greater than -1")
        if self.execution not in ("next_close", "same_close"):
            raise ValueError("execution must be 'next_close' or 'same_close'")
        if self.start is not None and self.end is not None and self.start > self.end:
            raise ValueError("start date must not be after end date")


@dataclass(frozen=True)
class Trade:
    date: date
    action: str
    code: str | None
    price: float | None
    notional: float
    fee: float
    note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "date": self.date.isoformat(),
            "action": self.action,
            "code": self.code,
            "price": self.price,
            "notional": self.notional,
            "fee": self.fee,
            "note": self.note,
        }


@dataclass
class BacktestResult:
    config: BacktestConfig
    start: date
    end: date
    trading_days: int
    metrics: dict[str, Any]
    benchmark: dict[str, Any]
    equity: list[tuple[date, float]]
    positions: list[tuple[date, str | None]]
    trades: list[Trade]
    assumptions: list[str]
    warnings: list[str]

    def equity_rows(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        peak = -math.inf
        for (day, value), (_, position) in zip(self.equity, self.positions, strict=True):
            peak = max(peak, value)
            drawdown = value / peak - 1.0 if peak > 0 else 0.0
            rows.append({
                "date": day.isoformat(),
                "equity": float(value),
                "drawdown": float(drawdown),
                "position": position or "CASH",
            })
        return rows

    def to_dict(self) -> dict[str, Any]:
        signal = self.config.signal
        return _clean({
            "status": "ok",
            "strategy": {
                "fast_period": signal.fast_period,
                "slow_period": signal.slow_period,
                "fast_bounds": list(signal.fast_bounds),
                "slow_bounds": list(signal.slow_bounds),
                "hysteresis": signal.hysteresis,
                "min_hold": signal.min_hold,
            },
            "execution": {
                "mode": self.config.execution,
                "cost_bps": self.config.cost_bps,
                "slippage_bps": self.config.slippage_bps,
                "cash_yield": self.config.cash_yield,
            },
            "period": {
                "start": self.start.isoformat(),
                "end": self.end.isoformat(),
                "trading_days": self.trading_days,
            },
            "metrics": self.metrics,
            "benchmark": self.benchmark,
            "trades": [trade.as_dict() for trade in self.trades],
            "assumptions": self.assumptions,
            "warnings": self.warnings,
        })


def compute_metrics(equity: Sequence[float], periods_per_year: int = TRADING_DAYS) -> dict[str, Any]:
    """从权益曲线计算指标；样本不足时返回 None 而不是编造数字。"""
    values = [float(value) for value in equity]
    if not values or not all(math.isfinite(value) and value > 0 for value in values):
        raise ValueError("equity values must be finite and positive")
    result: dict[str, Any] = {
        "days": len(values),
        "final_equity": values[-1],
        "total_return": None,
        "cagr": None,
        "annual_volatility": None,
        "sharpe": None,
        "sortino": None,
        "max_drawdown": None,
        "calmar": None,
        "win_rate": None,
        "best_day": None,
        "worst_day": None,
        "years": None,
    }
    if len(values) < 2:
        return result

    returns = [values[i] / values[i - 1] - 1.0 for i in range(1, len(values))]
    years = (len(values) - 1) / periods_per_year
    total_return = values[-1] / values[0] - 1.0
    cagr = (values[-1] / values[0]) ** (1.0 / years) - 1.0 if years > 0 else None
    mean = sum(returns) / len(returns)
    if len(returns) > 1:
        variance = sum((item - mean) ** 2 for item in returns) / (len(returns) - 1)
        volatility = math.sqrt(variance) * math.sqrt(periods_per_year)
        std = math.sqrt(variance)
    else:
        volatility = 0.0
        std = 0.0
    downside = math.sqrt(sum(min(item, 0.0) ** 2 for item in returns) / len(returns)) * math.sqrt(periods_per_year)

    peak = values[0]
    max_drawdown = 0.0
    for value in values:
        peak = max(peak, value)
        max_drawdown = min(max_drawdown, value / peak - 1.0)

    result.update({
        "total_return": total_return,
        "cagr": cagr,
        "annual_volatility": volatility,
        "sharpe": mean / std * math.sqrt(periods_per_year) if std > 0 else None,
        "sortino": mean / downside * math.sqrt(periods_per_year) if downside > 0 else None,
        "max_drawdown": max_drawdown,
        "calmar": cagr / abs(max_drawdown) if cagr is not None and max_drawdown < 0 else None,
        "win_rate": sum(1 for item in returns if item > 0) / len(returns),
        "best_day": max(returns),
        "worst_day": min(returns),
        "years": years,
    })
    return result


def _clean(value: Any) -> Any:
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {key: _clean(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(item) for item in value]
    if isinstance(value, date):
        return value.isoformat()
    return value


@dataclass
class _Portfolio:
    cash: float = _INITIAL_CAPITAL
    units: float = 0.0
    holding: str | None = None
    held_days: int = 0
    entry_i: int | None = None
    fees: float = 0.0
    slippage: float = 0.0


def _benchmark(
    prices: np.ndarray,
    code_index: dict[str, int],
    codes: Sequence[str],
    start_i: int,
    cash_yield: float,
) -> tuple[list[float], list[str]]:
    available = [
        code for code in codes
        if math.isfinite(prices[start_i, code_index[code]])
        and prices[start_i, code_index[code]] > 0
    ]
    if not available:
        values: list[float] = []
        value = 1.0
        for _ in range(start_i, len(prices)):
            values.append(value)
            value *= 1.0 + cash_yield / TRADING_DAYS
        return values, []
    weight = 1.0 / len(available)
    units = {code: weight / float(prices[start_i, code_index[code]]) for code in available}
    last = {code: float(prices[start_i, code_index[code]]) for code in available}
    values: list[float] = []
    for i in range(start_i, len(prices)):
        for code in available:
            price = prices[i, code_index[code]]
            if math.isfinite(price) and price > 0:
                last[code] = float(price)
        values.append(sum(units[code] * last[code] for code in available))
    return values, available


def run_backtest(panel: pd.DataFrame, config: BacktestConfig | None = None) -> BacktestResult:
    """执行一次日频回测；输入是日期 × 代码的收盘价面板。"""
    config = config or BacktestConfig()
    if not isinstance(panel, pd.DataFrame):
        raise TypeError("panel must be a pandas DataFrame")
    if panel.empty:
        raise ValueError("price panel is empty")

    frame = panel.copy()
    if not isinstance(frame.index, pd.DatetimeIndex):
        frame.index = pd.to_datetime(frame.index)
    if frame.index.has_duplicates:
        raise ValueError("price panel has duplicate dates")
    frame = frame.sort_index()
    if config.end is not None:
        frame = frame.loc[:pd.Timestamp(config.end)]
    if frame.empty:
        raise ValueError("no price rows in the requested date range")

    codes = [code for code in POOL if code in frame.columns]
    if not codes:
        raise ValueError("price panel contains none of the strategy pool codes")
    code_index = {code: index for index, code in enumerate(codes)}
    prices = frame[codes].to_numpy(dtype=float)
    prices = np.where(np.isfinite(prices) & (prices > 0), prices, np.nan)
    if not np.isfinite(prices).any():
        raise ValueError("price panel has no usable prices")

    dates = list(frame.index)
    n_rows = len(dates)
    start_i = 0
    if config.start is not None:
        start_i = int(frame.index.searchsorted(pd.Timestamp(config.start), side="left"))
    if start_i >= n_rows:
        raise ValueError("start date is after the last available price row")

    clean = pd.DataFrame(prices, index=frame.index, columns=codes)
    fast_values = score_matrix(clean, config.signal.fast_period).to_numpy(dtype=float)
    slow_values = score_matrix(clean, config.signal.slow_period).to_numpy(dtype=float)

    prev_close = np.full_like(prices, np.nan)
    last_valid = np.full(len(codes), np.nan)
    for i in range(n_rows):
        prev_close[i] = last_valid
        mask = np.isfinite(prices[i])
        last_valid[mask] = prices[i, mask]

    def market_row(i: int) -> tuple[dict[str, dict[str, float]], dict[str, dict[str, float]]]:
        quotes: dict[str, dict[str, float]] = {}
        scores: dict[str, dict[str, float]] = {}
        for j, code in enumerate(codes):
            price = prices[i, j]
            previous = prev_close[i, j]
            if not (math.isfinite(price) and math.isfinite(previous)):
                continue
            quotes[code] = {"price": float(price), "prev_close": float(previous)}
            scores[code] = {
                config.signal.fast_key: float(fast_values[i, j]),
                config.signal.slow_key: float(slow_values[i, j]),
            }
        return quotes, scores

    portfolio = _Portfolio()
    trades: list[Trade] = []
    spells: list[int] = []
    equity: list[tuple[date, float]] = []
    positions: list[tuple[date, str | None]] = []
    last_close: dict[str, float] = {}
    cost = config.cost_bps / 10_000.0
    slip = config.slippage_bps / 10_000.0

    def execute(target: str | None, reason: str, i: int, day: date) -> None:
        if target == portfolio.holding:
            return
        if portfolio.holding is not None:
            code = portfolio.holding
            j = code_index[code]
            close = prices[i, j]
            previous = prev_close[i, j]
            if not (math.isfinite(close) and close > 0):
                trades.append(Trade(day, "blocked_sell", code, None, 0.0, 0.0, "no close"))
                return
            if limit_hit(code, float(close), float(previous) if math.isfinite(previous) else 0.0):
                trades.append(Trade(day, "blocked_sell", code, float(close), 0.0, 0.0, "limit move"))
                return
            effective = float(close) * (1.0 - slip)
            proceeds = portfolio.units * effective
            fee = proceeds * cost
            portfolio.cash += proceeds - fee
            portfolio.fees += fee
            portfolio.slippage += portfolio.units * (float(close) - effective)
            trades.append(Trade(
                day, "sell", code, float(close), float(portfolio.units * close), float(fee),
                f"switch to {target or 'cash'} ({reason})",
            ))
            if portfolio.entry_i is not None:
                spells.append(i - portfolio.entry_i + 1)
            portfolio.units = 0.0
            portfolio.holding = None
            portfolio.held_days = 0
            portfolio.entry_i = None

        if target is None:
            return
        if target not in code_index:
            raise ValueError(f"target {target!r} is not a column in the price panel")
        j = code_index[target]
        close = prices[i, j]
        previous = prev_close[i, j]
        if not (math.isfinite(close) and close > 0):
            trades.append(Trade(day, "blocked_buy", target, None, 0.0, 0.0, "no close"))
            return
        if limit_hit(target, float(close), float(previous) if math.isfinite(previous) else 0.0):
            trades.append(Trade(day, "blocked_buy", target, float(close), 0.0, 0.0, "limit move"))
            return
        effective = float(close) * (1.0 + slip)
        fee = portfolio.cash * cost
        portfolio.units = (portfolio.cash - fee) / effective
        portfolio.slippage += portfolio.units * (effective - float(close))
        portfolio.fees += fee
        portfolio.cash = 0.0
        portfolio.holding = target
        portfolio.held_days = 0
        portfolio.entry_i = i
        trades.append(Trade(
            day, "buy", target, float(close), float(portfolio.units * close), float(fee),
            f"target {target} ({reason})",
        ))

    pending: tuple[str | None, str, int] | None = None
    for i in range(start_i, n_rows):
        stamp = dates[i]
        day = stamp.date() if hasattr(stamp, "date") else stamp

        if config.execution == "next_close" and pending is not None:
            target, reason, signal_i = pending
            if i > signal_i:
                execute(target, reason, i, day)
                pending = None

        if config.execution == "same_close":
            quotes, score_row = market_row(i)
            signal = evaluate_signal(
                frame, quotes, stamp, config=config.signal,
                holding=portfolio.holding, held_days=portfolio.held_days, scores=score_row,
            )
            execute(signal["target"], signal["reason"], i, day)
            pending = None

        if portfolio.holding is not None:
            j = code_index[portfolio.holding]
            close = prices[i, j]
            if math.isfinite(close) and close > 0:
                last_close[portfolio.holding] = float(close)
            value = portfolio.units * last_close.get(portfolio.holding, 0.0)
        else:
            value = 0.0
        equity.append((day, float(portfolio.cash + value)))
        positions.append((day, portfolio.holding))

        if portfolio.cash > 0 and config.cash_yield:
            portfolio.cash *= 1.0 + config.cash_yield / TRADING_DAYS

        if config.execution == "next_close":
            quotes, score_row = market_row(i)
            signal = evaluate_signal(
                frame, quotes, stamp, config=config.signal,
                holding=portfolio.holding, held_days=portfolio.held_days, scores=score_row,
            )
            pending = (signal["target"], signal["reason"], i)
        if portfolio.holding is not None:
            portfolio.held_days += 1

    if portfolio.holding is not None and portfolio.entry_i is not None:
        spells.append(n_rows - 1 - portfolio.entry_i + 1)

    equity_values = [value for _, value in equity]
    benchmark_values, benchmark_codes = _benchmark(
        prices, code_index, codes, start_i, config.cash_yield,
    )
    metrics = compute_metrics(equity_values)
    executed = [trade for trade in trades if trade.action in ("buy", "sell")]
    blocked = [trade for trade in trades if trade.action.startswith("blocked_")]
    mean_equity = sum(equity_values) / len(equity_values)
    years = max((len(equity_values) - 1) / TRADING_DAYS, 1.0 / TRADING_DAYS)
    metrics.update({
        "trades": len(executed),
        "blocked_trades": len(blocked),
        "exposure": sum(1 for _, position in positions if position is not None) / len(positions),
        "turnover": sum(trade.notional for trade in executed) / mean_equity / years,
        "avg_holding_days": sum(spells) / len(spells) if spells else None,
        "fees": portfolio.fees,
        "slippage": portfolio.slippage,
        "total_costs": portfolio.fees + portfolio.slippage,
        "total_cost_bps": (portfolio.fees + portfolio.slippage) * 10_000.0,
    })

    warnings: list[str] = []
    if len(equity) < config.signal.slow_period + 1:
        warnings.append(
            f"回测区间只有 {len(equity)} 个交易日，短于慢速窗口 + 1；"
            "年化指标对这么短的样本非常敏感。"
        )
    if start_i < config.signal.slow_period:
        warnings.append(
            f"回测起点早于慢速窗口（{config.signal.slow_period} 日），前 "
            f"{config.signal.slow_period - start_i} 个交易日只能空仓。"
        )
    if len(codes) < len(POOL):
        warnings.append(f"面板只包含 {len(codes)}/{len(POOL)} 只标的，候选集与基准都缩小。")
    if not benchmark_codes:
        warnings.append("基准在起点没有可用价格，已退化为现金。")
    if not executed:
        warnings.append("回测期内没有实际成交，指标只反映现金。")
    if portfolio.holding is not None:
        warnings.append(f"回测结束时仍持有 {portfolio.holding}，没有强制平仓。")
    if config.execution == "same_close":
        warnings.append(
            "same_close 用当日收盘信号在当日收盘成交，含无法实现的执行假设；仅用于量化前视偏差。"
        )
    if config.cost_bps == 0 and config.slippage_bps == 0:
        warnings.append("成本与滑点都为 0，结果偏乐观。")

    assumptions = [
        "信号只使用评估日及之前的收盘价；默认在下一个交易日收盘成交（next_close）。",
        "成交价按收盘价加滑点，佣金按成交额计；未建模 100 份整手、最低佣金、盘口深度与排队。",
        "涨跌停按收盘价相对前收盘判断（159915/588000 为 20%，其余 10%），触及即拒绝买入或卖出。",
        "单一 ETF 满仓、不加杠杆、不做空；现金按年化收益率/252 个交易日复利。",
        "基准为回测起点等权买入并持有，不计成本；只包含起点有价格的标的。",
    ]

    return BacktestResult(
        config=config,
        start=equity[0][0],
        end=equity[-1][0],
        trading_days=len(equity),
        metrics=metrics,
        benchmark={
            "kind": "equal_weight_buy_and_hold",
            "codes": benchmark_codes,
            "metrics": compute_metrics(benchmark_values),
        },
        equity=equity,
        positions=positions,
        trades=trades,
        assumptions=assumptions,
        warnings=warnings,
    )
