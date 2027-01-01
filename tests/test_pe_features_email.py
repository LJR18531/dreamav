"""`_has_email()` 与旧正则 `_EMAIL_RE` 语义一致，且不会在超长字符串上退化。"""

from __future__ import annotations

import random
import time

from dreamav.features.pe_features import _EMAIL_RE, _has_email


def test_has_email_matches_regex_on_random_strings() -> None:
    rng = random.Random(20261218)
    alphabet = "ab1@._-+ \t\u4e2d"
    for _ in range(50_000):
        s = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
        assert _has_email(s) == (_EMAIL_RE.search(s) is not None), repr(s)


def test_has_email_handles_samples() -> None:
    ok = ["a@b.co", "x.y+z@sub.domain.org", "mail me: foo@bar.baz!"]
    bad = ["@b.co", "a@b", "a@.co", "a@b.", "plain", "a@@b.co"]
    for s in ok:
        assert _has_email(s) is True and _EMAIL_RE.search(s)
    for s in bad:
        assert _has_email(s) is False and _EMAIL_RE.search(s) is None


def test_has_email_fast_on_huge_string() -> None:
    """旧正则在 800KB 串上 O(n²) 会卡死（实测样本 3eb9bc97...），新实现线性。"""
    s = "a." * 400_000 + "@" + "b" * 100  # 800KB 本地部分 + '@' + 无有效域
    t = time.perf_counter()
    assert _has_email(s) is False
    assert time.perf_counter() - t < 1.0