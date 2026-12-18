"""可信发布者名单覆盖安全厂商中文名（火绒），以及安装包 §6.7 的可信签名豁免前置条件。"""
from __future__ import annotations

from dreamav.scan.engine import _is_trusted_publisher


def test_huorong_chinese_signer_is_trusted() -> None:
    subject = "C=CN, O=北京火绒网络科技有限公司, CN=北京火绒网络科技有限公司"
    assert _is_trusted_publisher(subject) is True


def test_huorong_english_signer_is_trusted() -> None:
    assert _is_trusted_publisher("C=CN, O=Beijing Huorong Network Technology Co., Ltd.") is True


def test_random_signer_is_not_trusted() -> None:
    assert _is_trusted_publisher("C=CN, O=Yugoslav Loaded Embarrassed") is False
