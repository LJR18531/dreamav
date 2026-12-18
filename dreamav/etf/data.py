"""ETF 价格面板与报价的本地读取。

格式与上游示例一致：CSV 首列 ``date``，其余列是标的池内的 ETF 代码。
这里只做严格的本地解析，不访问网络、不补全缺失价格。
"""

from __future__ import annotations

import csv
import json
import math
from collections.abc import Mapping, Sequence
from datetime import date
from pathlib import Path


def parse_date(text: str) -> date:
    stamp = date.fromisoformat(text)
    if stamp.isoformat() != text:
        raise ValueError("Expected a date in YYYY-MM-DD format")
    return stamp


def parse_price(value: object, field: str) -> float:
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        try:
            number = float(value)
        except (ValueError, OverflowError):
            pass
        else:
            if math.isfinite(number) and number > 0:
                return number
    raise ValueError(f"{field}: expected a finite positive price")


def read_panel(path: Path, pool: Sequence[str]) -> tuple[list[str], dict[date, list[float | None]]]:
    """读取日期 × 代码的价格矩阵；空单元格表示当日缺失，不向前填充。"""
    allowed = set(pool)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        first, *codes = next(reader, []) or [""]
        if (first != "date" or not codes or len(set(codes)) != len(codes)
                or any(code not in allowed for code in codes)):
            raise ValueError("CSV header must start with date, followed by unique ETF codes from the strategy pool")
        rows: dict[date, list[float | None]] = {}
        for row in reader:
            if not row:
                continue
            line = reader.line_num
            if len(row) != len(codes) + 1:
                raise ValueError(f"CSV line {line}: wrong number of columns")
            stamp = parse_date(row[0])
            if stamp in rows:
                raise ValueError(f"CSV line {line}: duplicate date {stamp}")
            rows[stamp] = [parse_price(value, f"CSV line {line}, {code}") if value.strip() else None
                           for code, value in zip(codes, row[1:])]
    if not rows:
        raise ValueError("CSV has no price rows")
    return codes, rows


def build_frame(codes: Sequence[str], rows: Mapping[date, list[float | None]], end: date | None = None):
    """把已解析的行转成日期索引的 DataFrame；pandas 延迟导入以免拖慢 CLI 启动。"""
    import pandas as pd

    days = sorted(stamp for stamp in rows if end is None or stamp <= end)
    if not days:
        raise ValueError(f"No price rows on or before {end.isoformat()}" if end else "CSV has no price rows")
    return pd.DataFrame(
        [rows[stamp] for stamp in days],
        index=pd.DatetimeIndex(days),
        columns=list(codes),
        dtype=float,
    )


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate quote JSON key: {key!r}")
        result[key] = value
    return result


def read_quotes(path: Path, codes: Sequence[str], day: date) -> dict[str, dict[str, float]]:
    """读取最新价/前收盘；只允许标的池内的代码，且日期必须等于评估日。"""
    with path.open(encoding="utf-8-sig") as stream:
        payload = json.load(stream, object_pairs_hook=_unique_fields)
    if (not isinstance(payload, dict) or set(payload) != {"as_of", "quotes"}
            or not isinstance(payload["quotes"], dict)):
        raise ValueError("Quote JSON must contain as_of and a quotes object keyed by ETF code")
    if payload["as_of"] != day.isoformat():
        raise ValueError(f"Quote as_of must match the evaluation date {day}")
    quotes: dict[str, dict[str, float]] = {}
    for code, quote in payload["quotes"].items():
        if code not in codes or not isinstance(quote, dict) or set(quote) != {"price", "prev_close"}:
            raise ValueError(f"Quote {code!r} must match a panel code and contain price and prev_close")
        quotes[code] = {field: parse_price(value, f"Quote {code}.{field}") for field, value in quote.items()}
    return quotes
