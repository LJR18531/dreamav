"""上游双动量信号的策略层。

默认参数与 ``third_party/etf_dual_momentum_core`` 完全一致，输出可直接对照；
在此之上只增加两个**有状态**的换仓约束，用来研究换手与滞后：

* ``hysteresis``：当前持仓仍合格，且快速动量分数不低于第一名
  ``(1 - hysteresis)`` 倍时，不换仓；
* ``min_hold``：当前持仓至少持有 N 个交易日后才允许换仓。

两者默认关闭（0 / 0），因此默认输出与上游 ``select_target`` 相同。
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date

import pandas as pd

from third_party.etf_dual_momentum_core.strategy_core import (
    MOMENTUM_GROUPS,
    POOL,
    limit_hit,
    truncate_score,
    weighted_slope_v1,
)

DEFAULT_FAST_PERIOD = 20
DEFAULT_SLOW_PERIOD = 26
DEFAULT_FAST_BOUNDS = (float(MOMENTUM_GROUPS[0]["lower"]), float(MOMENTUM_GROUPS[0]["upper"]))
DEFAULT_SLOW_BOUNDS = (float(MOMENTUM_GROUPS[1]["lower"]), float(MOMENTUM_GROUPS[1]["upper"]))


@dataclass(frozen=True)
class SignalConfig:
    """信号参数；括号内为上游默认值。"""

    fast_period: int = DEFAULT_FAST_PERIOD
    slow_period: int = DEFAULT_SLOW_PERIOD
    fast_bounds: tuple[float, float] = DEFAULT_FAST_BOUNDS
    slow_bounds: tuple[float, float] = DEFAULT_SLOW_BOUNDS
    hysteresis: float = 0.0
    min_hold: int = 0

    def __post_init__(self) -> None:
        if self.fast_period < 2 or self.slow_period < 2:
            raise ValueError("momentum periods must be at least 2")
        for name, bounds in (("fast_bounds", self.fast_bounds), ("slow_bounds", self.slow_bounds)):
            lower, upper = bounds
            if not (math.isfinite(lower) and math.isfinite(upper) and lower < upper):
                raise ValueError(f"{name} must be a finite (lower, upper) pair with lower < upper")
        if not (0.0 <= self.hysteresis < 1.0):
            raise ValueError("hysteresis must be in [0, 1)")
        if self.min_hold < 0:
            raise ValueError("min_hold must be non-negative")

    @property
    def fast_key(self) -> str:
        return f"score{self.fast_period}"

    @property
    def slow_key(self) -> str:
        return f"score{self.slow_period}"


def _score_series(series: pd.Series, period: int) -> float:
    values = series.dropna()
    if len(values) < period:
        return float("nan")
    return truncate_score(weighted_slope_v1(values.iloc[-period:].to_numpy()))


def score_panel(
    panel: pd.DataFrame,
    today: str | date | pd.Timestamp | None = None,
    *,
    config: SignalConfig | None = None,
) -> dict[str, dict[str, float]]:
    """按配置周期计算标的池在指定日期的分数；只使用 ``today`` 及之前的价格。"""
    config = config or SignalConfig()
    day = pd.Timestamp(today) if today is not None else panel.index.max()
    scores: dict[str, dict[str, float]] = {}
    for code in POOL:
        if code not in panel.columns:
            continue
        series = panel[code].loc[:day]
        scores[code] = {
            config.fast_key: _score_series(series, config.fast_period),
            config.slow_key: _score_series(series, config.slow_period),
        }
    return scores


def eligible(
    scores: Mapping[str, Mapping[str, float]],
    quotes: Mapping[str, Mapping[str, float]],
    *,
    config: SignalConfig | None = None,
) -> list[tuple[str, float, float]]:
    """过滤涨跌停/边界/缺失数据，并按快速动量降序排名。"""
    config = config or SignalConfig()
    ranked: list[tuple[str, float, float]] = []
    for code in POOL:
        quote = quotes.get(code)
        if not quote:
            continue
        if limit_hit(code, quote.get("price", 0.0), quote.get("prev_close", 0.0)):
            continue
        item = scores.get(code)
        if not item:
            continue
        fast = item.get(config.fast_key, float("nan"))
        slow = item.get(config.slow_key, float("nan"))
        if not (math.isfinite(fast) and math.isfinite(slow)):
            continue
        if not (config.fast_bounds[0] < fast < config.fast_bounds[1]):
            continue
        if not (config.slow_bounds[0] < slow < config.slow_bounds[1]):
            continue
        ranked.append((code, fast, slow))
    ranked.sort(key=lambda item: (-item[1], item[0]))
    return ranked


def evaluate_signal(
    panel: pd.DataFrame,
    quotes: Mapping[str, Mapping[str, float]],
    today: str | date | pd.Timestamp | None = None,
    *,
    config: SignalConfig | None = None,
    holding: str | None = None,
    held_days: int = 0,
    scores: Mapping[str, Mapping[str, float]] | None = None,
) -> dict[str, object]:
    """返回分数、排名、目标与换仓原因。

    ``scores`` 用于回测中复用已预计算的滚动分数；调用方仍需保证 ``quotes``
    只包含评估日有有效价格的标的。``holding``/``held_days`` 是外部持仓状态，
    函数本身无副作用。
    """
    config = config or SignalConfig()
    day = pd.Timestamp(today) if today is not None else panel.index.max()
    score_table = score_panel(panel, day, config=config) if scores is None else scores
    ranked = eligible(score_table, quotes, config=config)
    held_days = max(0, int(held_days))

    holding_rank = next((item for item in ranked if item[0] == holding), None) if holding else None
    target: str | None = None
    reason = "cash"

    if ranked:
        target, top_score, _ = ranked[0]
        reason = "rank"
        if holding_rank is not None and holding is not None:
            if held_days < config.min_hold:
                target, reason = holding, "min_hold"
            elif config.hysteresis > 0:
                holding_score = holding_rank[1]
                if held_days >= config.min_hold and holding_score >= top_score * (1.0 - config.hysteresis):
                    target, reason = holding, "hysteresis"

    retained = target is not None and target == holding
    return {
        "scores": score_table,
        "ranked": ranked,
        "target": target,
        "reason": reason,
        "holding": holding,
        "held_days": held_days,
        "retained": retained,
    }
