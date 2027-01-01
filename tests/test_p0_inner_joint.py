# -*- coding: utf-8 -*-
"""P0 内层联合聚合 / 安装器校准 / modern 强证据豁免 回归测试。"""
from __future__ import annotations

import pytest

from dreamav.config import load_config
from dreamav.scan import modern
from dreamav.scan.engine import ScanEngine


def _bare_engine() -> ScanEngine:
    eng = ScanEngine.__new__(ScanEngine)
    eng.config = load_config()
    return eng


def _item(verdict: str, score: float, tree: float | None = 0.99,
          cnn: float | None = 0.1, name: str = "payload.exe") -> dict:
    return {"name": name, "kind": "pe", "verdict": verdict, "score": score,
            "tree": tree, "cnn": cnn, "signed": False}


def test_installer_inner_platt_calibration_and_monotonic() -> None:
    """非 fast val 重拟合参数（a=0.2856,b=-1.0213）；fast 旧参备份在
    data/models/installer_inner_platt_fast.json。"""
    eng = _bare_engine()
    c = eng._calibrate_installer_inner_tree
    assert c(0.50) == pytest.approx(0.2648, abs=0.01)
    assert c(0.90) == pytest.approx(0.4028, abs=0.01)
    assert c(0.9875) == pytest.approx(0.5564, abs=0.015)
    assert c(0.999) == pytest.approx(0.7214, abs=0.02)
    # 单调
    vals = [c(x) for x in (0.2, 0.5, 0.8, 0.9, 0.95, 0.99, 0.999)]
    assert all(a < b for a, b in zip(vals, vals[1:]))


def test_installer_single_inner_malicious_capped_to_suspicious() -> None:
    eng = _bare_engine()
    out = eng._joint_inner_aggregate(
        outer_score=0.20, outer_verdict="clean", outer_tree=0.10, outer_cnn=0.20,
        items=[_item("malicious", 0.99, 0.99, 0.05)],
        installer_ctx=True, outer_signed_ok=True, outer_signed_trusted=True,
    )
    assert out["usable"] and not out["allow_malicious"]
    assert out["action"] == "cap_suspicious"
    assert out["new_verdict"] in ("suspicious", "clean")
    assert out["joint_score"] < float(eng.config.malicious_threshold)
    assert out["calibrated_inner"] is not None and out["calibrated_inner"] < 0.75


def test_installer_single_unsig_low_cnn_not_malicious() -> None:
    eng = _bare_engine()
    for cnn in (0.05, None):
        out = eng._joint_inner_aggregate(
            outer_score=0.30, outer_verdict="suspicious", outer_tree=0.3, outer_cnn=0.3,
            items=[_item("malicious", 0.98, 0.98, cnn)],
            installer_ctx=True, outer_signed_ok=False, outer_signed_trusted=False,
        )
        assert not out["allow_malicious"]
        assert out["new_verdict"] != "malicious"
        assert out["joint_score"] < 0.75


def test_installer_multiple_inner_malicious_can_be_malicious() -> None:
    eng = _bare_engine()
    items = [_item("malicious", 0.99, 0.99, 0.1, "a.exe"),
             _item("malicious", 0.98, 0.98, 0.1, "b.exe"),
             _item("clean", 0.1, 0.1, 0.1, "c.exe")]
    out = eng._joint_inner_aggregate(
        outer_score=0.80, outer_verdict="suspicious", outer_tree=0.8, outer_cnn=0.8,
        items=items, installer_ctx=True, outer_signed_ok=True, outer_signed_trusted=True,
    )
    assert out["multi_malicious"] and out["allow_malicious"]
    assert out["action"] == "allow_malicious"
    assert out["new_verdict"] == "malicious"
    assert out["joint_score"] >= float(eng.config.malicious_threshold)


def test_weak_installer_outer_malicious_capped_for_qqpinyin() -> None:
    """QQPinyin：外层树 0.782 在阈值边缘，安装器内层仅 1/69 恶意且校准 0.516 → 封顶可疑。"""
    eng = _bare_engine()
    items = [_item("malicious", 0.984744, 0.984744, None, "System.dll")] + [
        _item("clean", 0.05, 0.05, None, f"f{i}.dll") for i in range(68)
    ]
    out = eng._joint_inner_aggregate(
        outer_score=0.7824, outer_verdict="malicious", outer_tree=0.7824, outer_cnn=None,
        items=items, installer_ctx=True, outer_signed_ok=False, outer_signed_trusted=False,
    )
    assert not out["allow_malicious"]
    assert out["action"] == "cap_suspicious"
    assert out["new_verdict"] == "suspicious"
    assert out["joint_score"] < float(eng.config.malicious_threshold)
    # 高置信外层恶意安装器不因该规则被降级
    high = eng._joint_inner_aggregate(
        outer_score=0.95, outer_verdict="malicious", outer_tree=0.95, outer_cnn=None,
        items=items, installer_ctx=True, outer_signed_ok=False, outer_signed_trusted=False,
    )
    assert high["new_verdict"] == "malicious"
    assert high["action"] == "keep_outer_malicious"


def test_clean_outer_multi_inner_malicious_capped_not_malicious() -> None:
    eng = _bare_engine()
    items = [_item("malicious", 0.99, 0.99, 0.1, "a.exe"),
             _item("malicious", 0.98, 0.98, 0.1, "b.exe")]
    out = eng._joint_inner_aggregate(
        outer_score=0.002, outer_verdict="clean", outer_tree=0.002, outer_cnn=0.002,
        items=items, installer_ctx=False, outer_signed_ok=True, outer_signed_trusted=True,
    )
    assert not out["allow_malicious"]
    assert out["new_verdict"] != "malicious"
    assert out["joint_score"] < float(eng.config.malicious_threshold)


def test_installer_multi_malicious_ratio_too_low_blocked() -> None:
    eng = _bare_engine()
    # 2 个恶意 / 100 个已扫 = 2% < 20%：不允许抬恶意
    items = [_item("malicious", 0.99, 0.99, 0.1, f"m{i}.exe") for i in range(2)]
    items += [_item("clean", 0.1, 0.1, 0.1, f"c{i}.dll") for i in range(98)]
    out = eng._joint_inner_aggregate(
        outer_score=0.40, outer_verdict="suspicious", outer_tree=0.4, outer_cnn=0.4,
        items=items, installer_ctx=True, outer_signed_ok=True, outer_signed_trusted=True,
    )
    assert not out["multi_malicious"]
    assert not out["allow_malicious"]
    assert out["new_verdict"] != "malicious"
    assert out["joint_score"] < 0.75


def test_non_installer_single_strong_evidence_only_confirms_suspicious_outer() -> None:
    eng = _bare_engine()
    # 外层干净（0.20）+ 非安装器 + CNN 高 + 外层可信签名：单个内层恶意不得独立抬成恶意
    clean_outer = eng._joint_inner_aggregate(
        outer_score=0.20, outer_verdict="clean", outer_tree=0.2, outer_cnn=0.2,
        items=[_item("malicious", 0.95, 0.95, 0.8)],
        installer_ctx=False, outer_signed_ok=True, outer_signed_trusted=True,
    )
    assert not clean_outer["single_strong"]
    assert not clean_outer["allow_malicious"]
    assert clean_outer["new_verdict"] != "malicious"
    # 外层已可疑（>=0.35）+ CNN 高 + 签名可信：单个内层恶意可确认恶意
    ok = eng._joint_inner_aggregate(
        outer_score=0.80, outer_verdict="suspicious", outer_tree=0.8, outer_cnn=0.8,
        items=[_item("malicious", 0.95, 0.95, 0.8)],
        installer_ctx=False, outer_signed_ok=True, outer_signed_trusted=True,
    )
    assert ok["single_strong"] and ok["allow_malicious"]
    assert ok["new_verdict"] == "malicious"
    # 无签名时单个内层恶意仍最高可疑
    no = eng._joint_inner_aggregate(
        outer_score=0.40, outer_verdict="suspicious", outer_tree=0.4, outer_cnn=0.4,
        items=[_item("malicious", 0.95, 0.95, 0.8)],
        installer_ctx=False, outer_signed_ok=False, outer_signed_trusted=False,
    )
    assert not no["allow_malicious"]
    assert no["new_verdict"] != "malicious"


def test_modern_strong_signature_mismatch_not_weak_capped() -> None:
    assert modern.MODERN_TOTAL_CAP <= 0.60
    # 弱证据仍封顶
    weak = modern.aggregate_modern_score({"brand_QQ": 0.55, "pup_strings": 0.5})
    assert weak <= modern.MODERN_TOTAL_CAP + 1e-6
    # 强证据（摘要不匹配）豁免弱封顶，可到恶意
    strong = modern.aggregate_modern_score({"signature_mismatch": 0.90, "pup_strings": 0.4})
    assert strong == pytest.approx(0.90, abs=1e-6)
    assert strong >= modern.MALICIOUS_SCORE

def test_memory_snapshots_not_counted_as_multiple_inner_malicious() -> None:
    """BASS 良性 PEtite DLL：两份同一内存镜像快照不得当成 multi_mal 抬成恶意。"""
    eng = _bare_engine()
    items = [
        {"name": "最终镜像", "kind": "generic-memory", "verdict": "malicious",
         "score": 0.988922, "tree": 0.988922, "cnn": None},
        {"name": "vm-memory", "kind": "vm-memory", "verdict": "malicious",
         "score": 0.9902, "tree": 0.990153, "cnn": None},
    ]
    out = eng._joint_inner_aggregate(
        outer_score=0.522, outer_verdict="suspicious", outer_tree=0.521954,
        outer_cnn=None, items=items, installer_ctx=False,
        outer_signed_ok=False, outer_signed_trusted=False,
    )
    assert out["scored_n"] == 1
    assert out["malicious_n"] == 1
    assert not out["multi_malicious"]
    assert not out["allow_malicious"]
    assert out["action"] == "cap_suspicious"
    assert out["joint_score"] < float(eng.config.malicious_threshold)
    assert out["new_verdict"] == "suspicious"


def test_rule_downgraded_outer_not_repromoted_by_inner_aggregation() -> None:
    """InstallShield 非 fast 反弹：外层被低 precision YARA 规则降级为可疑后，
    内层少数恶意（3/13=23%）不得把降级结果回抬成恶意。"""
    eng = _bare_engine()
    items = [_item("malicious", 0.99, 0.99, 0.0, f"m{i}.exe") for i in range(3)]
    items += [_item("clean", 0.05, 0.05, 0.0, f"c{i}.dll") for i in range(10)]
    blocked = eng._joint_inner_aggregate(
        outer_score=0.9694, outer_verdict="suspicious", outer_tree=0.9694, outer_cnn=0.0,
        items=items, installer_ctx=True, outer_signed_ok=False, outer_signed_trusted=False,
        outer_rule_downgraded=True,
    )
    assert blocked["outer_rule_downgraded"] is True
    assert blocked["multi_malicious"] is True
    assert blocked["inner_majority_malicious"] is False
    assert not blocked["allow_malicious"]
    assert blocked["new_verdict"] != "malicious"
    assert blocked["joint_score"] < float(eng.config.malicious_threshold) or blocked["new_verdict"] == "suspicious"
    # 对照：未被规则降级时，多内层恶意仍可把外层可疑确认成恶意（原有行为不变）
    allowed = eng._joint_inner_aggregate(
        outer_score=0.80, outer_verdict="suspicious", outer_tree=0.80, outer_cnn=0.1,
        items=items, installer_ctx=True, outer_signed_ok=False, outer_signed_trusted=False,
        outer_rule_downgraded=False,
    )
    assert allowed["outer_rule_downgraded"] is False
    assert allowed["allow_malicious"] and allowed["new_verdict"] == "malicious"


def test_rule_downgraded_outer_repromoted_when_inner_majority_malicious() -> None:
    """第二证据：外层虽被低 precision 规则降级，但内层多数（>=50%）为恶意，
    应允许回抬为恶意（val 两个真恶意安装器 3/6、2/4 的路径）；40% 仍不允许。"""
    eng = _bare_engine()
    majority = [_item("malicious", 0.99, 0.99, 0.0, f"m{i}.exe") for i in range(3)]
    majority += [_item("clean", 0.05, 0.05, 0.0, f"c{i}.dll") for i in range(3)]
    ok = eng._joint_inner_aggregate(
        outer_score=0.94, outer_verdict="suspicious", outer_tree=0.94, outer_cnn=0.0,
        items=majority, installer_ctx=True, outer_signed_ok=False, outer_signed_trusted=False,
        outer_rule_downgraded=True,
    )
    assert ok["outer_rule_downgraded"] is True
    assert ok["inner_majority_malicious"] is True
    assert ok["allow_malicious"] is True
    assert ok["action"] == "allow_malicious"
    assert ok["new_verdict"] == "malicious"
    assert ok["joint_score"] >= float(eng.config.malicious_threshold)

    minority = [_item("malicious", 0.99, 0.99, 0.0, f"m{i}.exe") for i in range(2)]
    minority += [_item("clean", 0.05, 0.05, 0.0, f"c{i}.dll") for i in range(3)]
    no = eng._joint_inner_aggregate(
        outer_score=0.94, outer_verdict="suspicious", outer_tree=0.94, outer_cnn=0.0,
        items=minority, installer_ctx=True, outer_signed_ok=False, outer_signed_trusted=False,
        outer_rule_downgraded=True,
    )
    assert no["multi_malicious"] is True
    assert no["inner_majority_malicious"] is False
    assert not no["allow_malicious"]
    assert no["new_verdict"] != "malicious"

    # 小样本保护：1/2=50% 或 2/2=100% 但 scored_n<4 不允许回抬
    for items in (
        [_item("malicious", 0.99, 0.99, 0.0, "m0.exe"), _item("clean", 0.05, 0.05, 0.0, "c0.dll")],
        [_item("malicious", 0.99, 0.99, 0.0, "m0.exe"), _item("malicious", 0.99, 0.99, 0.0, "m1.exe")],
    ):
        small = eng._joint_inner_aggregate(
            outer_score=0.94, outer_verdict="suspicious", outer_tree=0.94, outer_cnn=0.0,
            items=items, installer_ctx=True, outer_signed_ok=False, outer_signed_trusted=False,
            outer_rule_downgraded=True,
        )
        assert small["inner_majority_malicious"] is False
        assert not small["allow_malicious"]
        assert small["new_verdict"] != "malicious"
