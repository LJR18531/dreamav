from datetime import date, timedelta
import json
from pathlib import Path
import sys

import pytest

from dreamav.cli.__main__ import main


HISTORICAL_DAY = "2026-01-26"
LATEST_DAY = "2026-01-27"


@pytest.fixture
def panel(tmp_path: Path) -> Path:
    path = tmp_path / "panel.csv"
    start = date(2026, 1, 1)
    rows = [f"{start + timedelta(days=i)},{1.003 ** i:.8f},{1.001 ** i:.8f}" for i in range(26)]
    rows.append(f"{LATEST_DAY},2,2")
    path.write_text("\n".join(["date,513100,518880", *reversed(rows)]), encoding="utf-8-sig")
    return path


def test_etf_historical_signal_excludes_future_prices_and_quotes(
    panel: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected_logging(**kwargs: object) -> None:
        pytest.fail("ETF signal must not initialize DreamAV logging")

    monkeypatch.setattr("dreamav.logging_setup.setup_logging", unexpected_logging)
    assert main(["etf-signal", str(panel), "--as-of", HISTORICAL_DAY]) == 0
    historical = json.loads(capsys.readouterr().out)
    assert (historical["as_of"], historical["status"], historical["quote_source"]) == (
        HISTORICAL_DAY, "signal", "panel",
    )
    assert historical["target"] == "513100"
    assert [item[0] for item in historical["ranked"]] == ["513100", "518880"]

    assert main(["etf-signal", str(panel)]) == 0
    latest = json.loads(capsys.readouterr().out)
    assert (latest["as_of"], latest["status"], latest["target"]) == (LATEST_DAY, "no_candidate", None)
    assert latest["ranked"] == []


def test_etf_explicit_quotes_filter_candidates_without_filling_missing_codes(
    panel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    args = ["etf-signal", str(panel), "--as-of", HISTORICAL_DAY]
    assert main(args) == 0
    baseline = json.loads(capsys.readouterr().out)
    assert baseline["target"] == "513100"

    path = tmp_path / "quotes.json"
    quotes = {"513100": {"price": 1.11, "prev_close": 1.0}}
    for expected_target in (None, "518880"):
        if expected_target is not None:
            quotes[expected_target] = {"price": 1.001, "prev_close": 1.0}
        path.write_text(json.dumps({"as_of": HISTORICAL_DAY, "quotes": quotes}), encoding="utf-8")
        assert main([*args, "--quotes", str(path)]) == 0
        actual = json.loads(capsys.readouterr().out)
        assert actual["quote_source"] == "json"
        assert actual["target"] == expected_target
        assert actual["status"] == ("no_candidate" if expected_target is None else "signal")
        assert actual["scores"] == baseline["scores"]


def test_etf_incomplete_history_is_not_a_no_candidate_signal(
    panel: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["etf-signal", str(panel), "--as-of", "2026-01-24"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["status"], result["target"], result["ranked"]) == ("insufficient_data", None, [])
    assert result["scores"]["513100"]["score20"] > 0
    assert result["scores"]["513100"]["score26"] is None


def test_etf_requires_current_close_to_derive_quotes(panel: Path, capsys: pytest.CaptureFixture[str]) -> None:
    prices = panel.read_text(encoding="utf-8-sig")
    panel.write_text(prices.replace(f"{LATEST_DAY},2,2", f"{LATEST_DAY},,", 1), encoding="utf-8")

    assert main(["etf-signal", str(panel)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["as_of"] == LATEST_DAY
    assert 0 < result["scores"]["513100"]["score20"] < 3
    assert 0 < result["scores"]["513100"]["score26"] < 10
    assert (result["status"], result["target"], result["ranked"]) == ("insufficient_data", None, [])


def test_etf_rejects_quote_date_mismatch(panel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "quotes.json"
    path.write_text(json.dumps({"as_of": LATEST_DAY, "quotes": {}}), encoding="utf-8")
    assert main(["etf-signal", str(panel), "--as-of", HISTORICAL_DAY, "--quotes", str(path)]) == 1
    captured = capsys.readouterr()
    assert not captured.out
    assert f"Quote as_of must match the evaluation date {HISTORICAL_DAY}" in captured.err


def test_etf_rejects_nonfinite_close(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "panel.csv"
    path.write_text("date,513100\n2026-01-01,NaN\n", encoding="utf-8")
    assert main(["etf-signal", str(path)]) == 1
    captured = capsys.readouterr()
    assert not captured.out
    assert "CSV line 2, 513100: expected a finite positive price" in captured.err


def test_frozen_cli_does_not_offer_etf_signal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    with pytest.raises(SystemExit) as error:
        main(["--help"])
    assert error.value.code == 0
    help_text = capsys.readouterr().out
    assert "scan" in help_text
    assert "etf-signal" not in help_text
