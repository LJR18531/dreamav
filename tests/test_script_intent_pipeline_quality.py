"""脚本链的后端切换与意图证据合并。只用内存文本，原生接口始终打桩。"""
from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import dreamav
from dreamav.scan import script_intent, scripts


# 复用已有脚本回归中的无副作用文本，不导入或执行外部样本测试。
_HELLO = "@echo off\necho hello\n"
_OK = "Write-Host 'ok'\r\n"


@pytest.fixture(autouse=True)
def rust(monkeypatch):
    stub = SimpleNamespace(
        available=Mock(return_value=True),
        script_analyze=Mock(return_value=None),
        script_scan=Mock(return_value=None),
    )
    monkeypatch.setitem(sys.modules, "dreamav.rust_core", stub)
    monkeypatch.setattr(dreamav, "rust_core", stub, raising=False)
    return stub


def _finding(sid="intent_test", reason="意图证据", *, role="primary", weight=0.4):
    return script_intent.IntentFinding(sid, "test", "Test", role, weight, reason)


def _intent(*findings, score=0.4, verdict="suspicious"):
    return script_intent.IntentResult(
        verdict=verdict, score=score, kind="bat", findings=list(findings),
        families=["Test"], commands_analyzed=1,
    )


@pytest.mark.parametrize("backend", ["bytes", "text", "python"])
def test_backends_pass_kind_and_filename_to_intent_once(backend, rust, monkeypatch):
    filename = "reports/Good.CMD"
    data = _HELLO.encode()
    if backend == "bytes":
        rust.script_analyze.return_value = {
            "handled": True, "applicable": True, "kind": "bat", "signals": [],
        }
        monkeypatch.setattr(scripts, "_load_fallback", Mock(side_effect=AssertionError))
    elif backend == "text":
        rust.script_scan.return_value = {"signals": []}
    result = _intent(_finding())
    scan_bytes, scan_text = Mock(return_value=result), Mock(return_value=result)
    monkeypatch.setattr(script_intent, "analyze_bytes", scan_bytes)
    monkeypatch.setattr(script_intent, "analyze_text", scan_text)

    merged = scripts.analyze(data, filename)

    assert merged.applicable and merged.kind == "bat" and merged.score == result.score
    assert merged.signals == ["intent_test"]
    rust.script_analyze.assert_called_once_with(data, ".cmd")
    if backend == "bytes":
        rust.script_scan.assert_not_called()
        scripts._load_fallback.assert_not_called()
        scan_bytes.assert_called_once_with(data, filename=filename, kind="bat")
        scan_text.assert_not_called()
    else:
        rust.script_scan.assert_called_once_with(_HELLO, "bat")
        scan_text.assert_called_once_with(_HELLO, filename=filename, kind="bat")
        scan_bytes.assert_not_called()


@pytest.mark.parametrize("raw_bytes, raw_text", [
    (None, None),
    ({"handled": False}, None),
    ({"handled": True}, {"signals": None}),
    ({"handled": True, "applicable": True, "signals": [None]}, {"signals": [None]}),
])
def test_unavailable_or_invalid_rust_results_reach_python(raw_bytes, raw_text, rust, monkeypatch):
    rust.script_analyze.return_value = raw_bytes
    rust.script_scan.return_value = raw_text
    collect = Mock(return_value=[scripts._signal("watchdog_process_poll")])
    monkeypatch.setattr(scripts._load_fallback(), "_collect_signals", collect)
    result = scripts.analyze(_OK.encode("utf-16-le"), "u16.ps1")

    assert result.applicable and result.kind == "ps1"
    assert result.signals == ["watchdog_process_poll"] and result.score == 0.2
    collect.assert_called_once()
    assert collect.call_args.args[0].text == _OK


def test_explicit_non_script_stops_before_intent(rust, monkeypatch):
    rust.script_analyze.return_value = {
        "handled": True, "applicable": False, "kind": "markup", "reason": "标记文本",
    }
    intent = Mock(return_value=_intent(_finding()))
    monkeypatch.setattr(script_intent, "analyze_bytes", intent)
    monkeypatch.setattr(script_intent, "analyze_text", intent)
    result = scripts.analyze(_HELLO.encode(), "style.js")
    assert not result.applicable and result.reasons == ["标记文本"]
    assert result.intent is None and not result.signals and result.score == 0.0
    rust.script_scan.assert_not_called()
    intent.assert_not_called()


def test_correlated_tracks_do_not_compound_or_activate_base_support():
    base = scripts._script_result_from_evidence(
        [scripts._signal("watchdog_loop")], "bat", truncated=True,
    )
    assert base.score == 0.0
    finding = _finding()
    finding.decoded = True
    intent = _intent(finding, finding)
    merged = scripts._merge_script_intent(base, intent)

    assert merged.score == merged.intent["score"] == 0.4
    assert merged.intent["findings"] == [finding.to_dict()]
    assert merged.signals == ["intent_test", "watchdog_loop"]
    assert merged.reasons == [item["reason"] for item in merged.evidence] + [base.reasons[-1]]
    assert merged.reasons[0].count("来自解码后的内嵌载荷") == 1
    assert base.score == 0.0 and base.intent is None and base.signals == ["watchdog_loop"]
    assert finding.reason == "意图证据"


def test_same_id_or_reason_not_reported_twice_and_stronger_base_preserved():
    original = scripts._signal("watchdog_process_poll")
    base = scripts._script_result_from_evidence([original, original], "bat")
    base.score = 0.6  # 模拟已校准的上游分数；不能根据混合证据重新反推。
    intent = _intent(_finding(original["id"]), _finding(reason=original["reason"]))
    merged = scripts._merge_script_intent(base, intent)
    assert merged.score == 0.6 and merged.intent["score"] == 0.4
    assert merged.signals == [original["id"]] and merged.reasons == [original["reason"]]
    assert merged.evidence == base.evidence


def test_malicious_intent_keeps_its_own_score_and_only_caps_script_score():
    base = scripts._script_result_from_evidence([], "bat")
    intent = _intent(_finding(weight=0.9), verdict="malicious", score=0.9)
    merged = scripts._merge_script_intent(base, intent)
    assert merged.score == scripts.SCORE_CAP
    assert merged.intent["score"] == 0.9 and merged.intent["verdict"] == "malicious"


@pytest.mark.parametrize("intent", [
    None, _intent(), _intent(_finding(), score=0.2, verdict="clean"),
    _intent(_finding(role="support")), _intent(_finding(), score=float("nan")),
    _intent(_finding(), verdict="unknown"),
])
def test_unconfirmed_intent_cannot_change_base(intent):
    base = scripts._script_result_from_evidence([scripts._signal("watchdog_process_poll")], "bat")
    assert scripts._merge_script_intent(base, intent) is base


def test_intent_failure_keeps_base_after_native_errors(rust, monkeypatch):
    rust.script_analyze.side_effect = RuntimeError("stub bytes")
    rust.script_scan.side_effect = RuntimeError("stub text")
    monkeypatch.setattr(scripts._load_fallback(), "_collect_signals", Mock(
        return_value=[scripts._signal("watchdog_process_poll")],
    ))
    monkeypatch.setattr(script_intent, "analyze_text", Mock(side_effect=ValueError("stub intent")))
    result = scripts.analyze(_HELLO.encode(), "good.bat")
    assert result.applicable and result.score == 0.2 and result.intent is None
    assert result.signals == ["watchdog_process_poll"]
