from __future__ import annotations

import json
import math
from pathlib import Path

import pandas as pd
import pytest

from dreamav.cli.__main__ import main
from dreamav.etf.backtest import BacktestConfig, compute_metrics, run_backtest
from dreamav.etf.signal import SignalConfig, evaluate_signal
from third_party.etf_dual_momentum_core.strategy_core import select_target


def _make_panel(days: int = 80) -> pd.DataFrame:
    """518880 先涨后横盘，159915 缓慢上涨：用来触发一次换仓。"""
    index = pd.bdate_range("2024-01-02", periods=days)
    first: list[float] = []
    price = 1.0
    for i in range(days):
        if i:
            price *= math.exp(0.0012 if i < 40 else 0.0)
        first.append(price)
    second = [math.exp(0.0009 * i) for i in range(days)]
    return pd.DataFrame({"518880": first, "159915": second}, index=index)


def _single_panel(days: int = 80, rate: float = 0.0012) -> pd.DataFrame:
    index = pd.bdate_range("2024-01-02", periods=days)
    return pd.DataFrame({"518880": [math.exp(rate * i) for i in range(days)]}, index=index)


def _quotes(panel: pd.DataFrame, day: object) -> dict[str, dict[str, float]]:
    stamp = pd.Timestamp(day)
    quotes: dict[str, dict[str, float]] = {}
    for code in panel.columns:
        series = panel[code].dropna().loc[:stamp]
        if len(series) >= 2 and series.index[-1] == stamp:
            quotes[code] = {"price": float(series.iloc[-1]), "prev_close": float(series.iloc[-2])}
    return quotes


def _normalised(scores: dict[str, dict[str, float]]) -> dict[str, dict[str, float | None]]:
    return {
        code: {key: value if math.isfinite(value) else None for key, value in item.items()}
        for code, item in scores.items()
    }


def test_default_signal_matches_upstream_snapshot() -> None:
    panel = _make_panel()
    day = panel.index[-1]
    quotes = _quotes(panel, day)

    expected = select_target(panel, quotes, day.isoformat())
    actual = evaluate_signal(panel, quotes, day)

    assert actual["target"] == expected["target"]
    assert actual["ranked"] == expected["ranked"]
    assert _normalised(actual["scores"]) == _normalised(expected["scores"])


def _stateful_scores() -> dict[str, dict[str, float]]:
    return {
        "518880": {"score20": 0.3000, "score26": 0.5000},
        "159915": {"score20": 0.2900, "score26": 0.5000},
    }


def test_hysteresis_keeps_holding_inside_buffer() -> None:
    panel = _make_panel(days=40)
    day = panel.index[-1]
    quotes = {code: {"price": 1.0, "prev_close": 1.0} for code in ("518880", "159915")}

    kept = evaluate_signal(
        panel, quotes, day, config=SignalConfig(hysteresis=0.1),
        holding="159915", held_days=10, scores=_stateful_scores(),
    )
    assert (kept["target"], kept["reason"], kept["retained"]) == ("159915", "hysteresis", True)

    switched = evaluate_signal(
        panel, quotes, day, config=SignalConfig(hysteresis=0.01),
        holding="159915", held_days=10, scores=_stateful_scores(),
    )
    assert (switched["target"], switched["reason"], switched["retained"]) == ("518880", "rank", False)


def test_min_hold_overrides_ranking_until_elapsed() -> None:
    panel = _make_panel(days=40)
    day = panel.index[-1]
    quotes = {code: {"price": 1.0, "prev_close": 1.0} for code in ("518880", "159915")}

    held = evaluate_signal(
        panel, quotes, day, config=SignalConfig(min_hold=5),
        holding="159915", held_days=2, scores=_stateful_scores(),
    )
    assert (held["target"], held["reason"]) == ("159915", "min_hold")

    free = evaluate_signal(
        panel, quotes, day, config=SignalConfig(min_hold=5),
        holding="159915", held_days=5, scores=_stateful_scores(),
    )
    assert (free["target"], free["reason"]) == ("518880", "rank")


def test_ineligible_holding_is_sold_even_inside_min_hold() -> None:
    panel = _make_panel(days=40)
    day = panel.index[-1]
    quotes = {code: {"price": 1.0, "prev_close": 1.0} for code in ("518880", "159915")}
    scores = {
        "518880": {"score20": 0.3000, "score26": 0.5000},
        "159915": {"score20": -0.1000, "score26": 0.5000},
    }
    result = evaluate_signal(
        panel, quotes, day, config=SignalConfig(min_hold=5),
        holding="159915", held_days=1, scores=scores,
    )
    assert (result["target"], result["reason"]) == ("518880", "rank")


def test_next_close_executes_one_day_later() -> None:
    panel = _single_panel()
    start = panel.index[30].date()
    result = run_backtest(panel, BacktestConfig(
        start=start, end=panel.index[45].date(), cost_bps=0, slippage_bps=0,
    ))
    buys = [trade for trade in result.trades if trade.action == "buy"]
    assert buys and buys[0].date == panel.index[31].date()
    assert result.equity[0][1] == pytest.approx(1.0)


def test_same_close_is_optimistic_and_executes_on_signal_day() -> None:
    panel = _single_panel()
    start = panel.index[30].date()
    end = panel.index[45].date()
    delayed = run_backtest(panel, BacktestConfig(start=start, end=end, cost_bps=0, slippage_bps=0))
    same = run_backtest(panel, BacktestConfig(
        start=start, end=end, execution="same_close", cost_bps=0, slippage_bps=0,
    ))
    same_buys = [trade for trade in same.trades if trade.action == "buy"]
    assert same_buys and same_buys[0].date == panel.index[30].date()
    assert same.metrics["final_equity"] > delayed.metrics["final_equity"]
    assert any("same_close" in warning for warning in same.warnings)


def test_costs_reduce_equity_without_changing_trade_count() -> None:
    panel = _single_panel()
    start = panel.index[30].date()
    end = panel.index[45].date()
    free = run_backtest(panel, BacktestConfig(start=start, end=end, cost_bps=0, slippage_bps=0))
    paid = run_backtest(panel, BacktestConfig(start=start, end=end, cost_bps=50, slippage_bps=0))

    assert paid.metrics["final_equity"] < free.metrics["final_equity"]
    assert paid.metrics["total_costs"] > 0
    assert paid.metrics["trades"] == free.metrics["trades"] == 1


def test_limit_up_blocks_buy_and_stays_in_cash() -> None:
    panel = _single_panel()
    start = panel.index[30].date()
    execution_day = panel.index[31]
    previous = float(panel.loc[panel.index[30], "518880"])
    panel.loc[execution_day, "518880"] = previous * 1.10

    result = run_backtest(panel, BacktestConfig(
        start=start, end=execution_day.date(), cost_bps=0, slippage_bps=0,
    ))
    assert any(trade.action == "blocked_buy" and trade.date == execution_day.date()
               for trade in result.trades)
    assert not any(trade.action == "buy" for trade in result.trades)
    assert result.metrics["final_equity"] == pytest.approx(1.0)
    assert result.positions[-1][1] is None


def test_limit_down_blocks_sell_and_keeps_position() -> None:
    panel = _make_panel()
    start = panel.index[35].date()
    baseline = run_backtest(panel, BacktestConfig(
        start=start, end=panel.index[70].date(), cost_bps=0, slippage_bps=0,
    ))
    first_sell = next(trade for trade in baseline.trades
                      if trade.action == "sell" and trade.code == "518880")
    sell_i = panel.index.get_loc(pd.Timestamp(first_sell.date))
    previous = float(panel["518880"].iloc[sell_i - 1])
    panel.loc[panel.index[sell_i], "518880"] = previous * 0.90

    result = run_backtest(panel, BacktestConfig(
        start=start, end=panel.index[sell_i].date(), cost_bps=0, slippage_bps=0,
    ))
    assert any(trade.action == "blocked_sell" and trade.date == first_sell.date
               for trade in result.trades)
    assert not any(trade.action == "sell" and trade.date == first_sell.date
                   for trade in result.trades)
    assert result.positions[-1][1] == "518880"


def test_future_prices_do_not_change_past_results() -> None:
    panel = _make_panel()
    start = panel.index[30].date()
    end = panel.index[70].date()
    cutoff = panel.index[50]
    baseline = run_backtest(panel, BacktestConfig(start=start, end=end, cost_bps=0, slippage_bps=0))

    changed = panel.copy()
    changed.loc[changed.index > cutoff] = changed.loc[changed.index > cutoff] * 2.0
    mutated = run_backtest(changed, BacktestConfig(start=start, end=end, cost_bps=0, slippage_bps=0))

    baseline_equity = dict(baseline.equity)
    mutated_equity = dict(mutated.equity)
    for day, value in baseline_equity.items():
        if day <= cutoff.date():
            assert mutated_equity[day] == pytest.approx(value)

    def past_trades(result: object) -> list[tuple[object, str, object]]:
        return [(trade.date, trade.action, trade.code) for trade in result.trades
                if trade.date <= cutoff.date()]

    assert past_trades(baseline) == past_trades(mutated)


def test_metrics_are_none_when_sample_is_too_short() -> None:
    metrics = compute_metrics([1.0, 1.2, 0.9, 1.0])
    assert metrics["max_drawdown"] == pytest.approx(-0.25)
    assert metrics["total_return"] == pytest.approx(0.0)
    assert metrics["win_rate"] == pytest.approx(2 / 3)
    assert compute_metrics([1.0])["cagr"] is None
    assert compute_metrics([1.0])["max_drawdown"] is None


def test_cash_yield_accrues_when_no_candidate_is_eligible() -> None:
    index = pd.bdate_range("2024-01-02", periods=60)
    panel = pd.DataFrame({"518880": [math.exp(-0.001 * i) for i in range(60)]}, index=index)
    result = run_backtest(panel, BacktestConfig(
        start=index[30].date(), end=index[59].date(), cash_yield=0.252,
        cost_bps=0, slippage_bps=0,
    ))
    assert result.trades == []
    assert result.metrics["final_equity"] == pytest.approx(1.001 ** 29, rel=1e-9)


def test_benchmark_is_equal_weight_buy_and_hold() -> None:
    panel = _make_panel(days=60)
    result = run_backtest(panel, BacktestConfig(
        start=panel.index[30].date(), end=panel.index[59].date(), cost_bps=0, slippage_bps=0,
    ))
    assert result.benchmark["kind"] == "equal_weight_buy_and_hold"
    assert result.benchmark["codes"] == ["518880", "159915"]
    assert result.benchmark["metrics"]["final_equity"] > 1.0


def test_cli_backtest_json_and_equity_csv(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    index = pd.bdate_range("2024-01-02", periods=60)
    path = tmp_path / "panel.csv"
    rows = ["date,518880"] + [f"{day.date()},{math.exp(0.001 * i):.8f}"
                              for i, day in enumerate(index)]
    path.write_text("\n".join(rows), encoding="utf-8")
    equity_path = tmp_path / "equity.csv"

    assert main(["etf-backtest", str(path), "--start", str(index[30].date()),
                 "--equity-out", str(equity_path)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["period"]["trading_days"] == 30
    assert payload["execution"]["mode"] == "next_close"
    assert "metrics" in payload and "benchmark" in payload
    header = equity_path.read_text(encoding="utf-8").splitlines()[0]
    assert header == "date,equity,drawdown,position"


def test_cli_rejects_invalid_signal_period(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    index = pd.bdate_range("2024-01-02", periods=40)
    path = tmp_path / "panel.csv"
    rows = ["date,518880"] + [f"{day.date()},1.0000" for day in index]
    path.write_text("\n".join(rows), encoding="utf-8")

    assert main(["etf-backtest", str(path), "--fast-period", "1"]) == 1
    captured = capsys.readouterr()
    assert not captured.out
    assert "momentum periods must be at least 2" in captured.err
