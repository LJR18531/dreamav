"""静态解释：checksum/PDB/debug 这类常见开发特征不再作为恶意证据展示。"""
from __future__ import annotations

from dreamav.scan.explain import explain_shap


def test_weak_header_features_are_not_malicious_evidence():
    items = [
        {"feature": "header/checksum_valid", "value": 1.0, "direction": "malicious"},
        {"feature": "header/pdb_present", "value": 1.0, "direction": "malicious"},
        {"feature": "header/has_debug", "value": 1.0, "direction": "malicious"},
        {"feature": "general/file_entropy", "value": 7.9, "direction": "malicious"},
    ]
    out = explain_shap(items, {}, limit=10)
    text = "\n".join(out)
    assert "PE 校验和有效" not in text
    assert "残留 PDB" not in text
    assert "存在调试目录" not in text
    assert "文件整体熵" in text
