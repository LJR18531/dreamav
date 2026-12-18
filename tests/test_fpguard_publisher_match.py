"""FpGuard 厂商匹配：与引擎共用完整组织名单，且只做等值匹配。"""
from __future__ import annotations

from dreamav.scan.fpguard import _matched_publisher


def test_exact_signer_subject_matches() -> None:
    sig = {
        "signer_precision": "exact",
        "signer_subject": "C=US, O=Microsoft Corporation, CN=Microsoft Corporation",
    }
    assert _matched_publisher(sig)


def test_expanded_vendor_matches() -> None:
    sig = {
        "signer_precision": "exact",
        "signer_subject": "C=US, O=Epic Games, Inc., CN=Epic Games, Inc.",
    }
    assert _matched_publisher(sig) == "Epic Games, Inc."


def test_impostor_subject_is_rejected() -> None:
    sig = {
        "signer_precision": "exact",
        "signer_subject": "C=CN, O=Evil Microsoft Fan Club, CN=Evil Microsoft Fan Club",
    }
    assert _matched_publisher(sig) is None


def test_low_precision_is_rejected() -> None:
    sig = {
        "signer_precision": "low",
        "signer_subject": "Microsoft Corporation",
    }
    assert _matched_publisher(sig) is None


def test_signer_org_fallback() -> None:
    sig = {"signer_precision": "exact", "signer_org": "Valve Corporation"}
    assert _matched_publisher(sig) == "Valve Corporation"


def test_signer_cn_fallback() -> None:
    sig = {"signer_precision": "exact", "signer": "北京火绒网络科技有限公司"}
    assert _matched_publisher(sig)
