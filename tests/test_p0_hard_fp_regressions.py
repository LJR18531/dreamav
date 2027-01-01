# -*- coding: utf-8 -*-
"""P0 硬误报回归：融合高树分保护 / modern 封顶与白名单 / 非 x86 ELF / BrewTotal 临时目录。

全量 leakfree test（fast）暴露的 3 类硬误报：
- YARA HVM_Persistence_Registry 硬阻断（Visio / InstallShield / IBM 组件）→ engine 收紧为
  「树+字节模型共识 + 非安装器/有效签名上下文（或第二强证据）」，见 tools/p0_fp_regression.py；
- modern 子规则线性叠加到 1.0（QQPinyin 安装器）→ 总贡献封顶 0.65、max+次要权重、IME 白名单；
- container 非 x86 ELF 兜底 0.90（NVIDIA cuDNN 4 条）→ 无模型可用不是恶意证据，降为低置信可疑。
"""
from __future__ import annotations

import csv
from pathlib import Path

import pytest

from dreamav.config import PROJECT_ROOT, Config, load_config, resolve_scan_temp_dir
from dreamav.models.fusion import fuse
from dreamav.scan import formats, modern


def test_modern_aggregate_caps_total_below_malicious() -> None:
    assert modern.MODERN_TOTAL_CAP < modern.MALICIOUS_SCORE
    # 模拟 QQPinyin：品牌仿冒 0.55 + 未签名 0.10 + 安装器 0.05 + 占位符 0.15 + PUP 0.40
    components = {"brand_QQ": 0.55, "unsigned_or_fake_signature": 0.10,
                  "installer_context": 0.05, "placeholder_version_info": 0.15,
                  "pup_strings": 0.40}
    total = modern.aggregate_modern_score(components)
    assert total <= modern.MODERN_TOTAL_CAP
    assert total < modern.MALICIOUS_SCORE
    assert total == pytest.approx(min(modern.MODERN_TOTAL_CAP, 0.55 + 0.25 * 0.70), abs=1e-6)
    # 多子规则 max + 上限：增加弱子项不会线性和到 1.0
    more = dict(components)
    more.update({"a": 0.12, "b": 0.12, "c": 0.12, "d": 0.12})
    assert modern.aggregate_modern_score(more) <= modern.MODERN_TOTAL_CAP


def test_modern_ime_whitelist() -> None:
    assert modern._is_ime_product("QQPinyin_Setup.exe", {"ProductName": "QQPinyin"})
    assert modern._is_ime_product("x.bin", {"ProductName": "搜狗输入法"})
    assert not modern._is_ime_product("notepad.exe", {"ProductName": "Notepad"})


def _find_split_path(sha_prefix: str) -> Path | None:
    split_csv = PROJECT_ROOT / "data/reports/leakfree_v1.csv"
    if not split_csv.exists():
        return None
    with split_csv.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["sha256"].startswith(sha_prefix):
                p = Path(row["path"])
                return p if p.exists() else None
    return None


def test_qqpinyin_modern_layer_capped_and_whitelisted() -> None:
    """QQPinyin 安装器：modern 层不再叠到 1.0（IME 白名单豁免 + 封顶）。"""
    p = _find_split_path("fa7fea8f362f")
    if p is None:
        pytest.skip("QQPinyin 样本或 leakfree_v1.csv 不在本机")
    data = p.read_bytes()
    res = modern.analyze(data, p.name)
    assert res.score <= modern.MODERN_TOTAL_CAP
    assert res.score < modern.MALICIOUS_SCORE
    assert res.verdict != "malicious"
    joined = " ".join(res.reasons)
    assert "品牌仿冒" not in joined
    assert "白名单豁免" in joined


def test_fusion_high_tree_protection() -> None:
    # 树高置信（≥0.95）+ CNN 分歧低分：高树分保护不得把分数拉低
    out = fuse(0.96, 0.05, tree_weight=0.8, cnn_weight=0.2, disagreement_lift=False,
               tree_protect_threshold=0.95, tree_protect_margin=0.02)
    assert out.score >= 0.94
    assert out.score > 0.8 * 0.96 + 0.2 * 0.05 + 0.1  # 明显高于纯加权 0.778
    # 树中间区间：CNN 仍可参与（0.5×0.8 + 0.95×0.2 = 0.59）
    out_mid = fuse(0.5, 0.95, tree_weight=0.8, cnn_weight=0.2, disagreement_lift=False,
                   tree_protect_threshold=0.95, tree_protect_margin=0.02)
    assert out_mid.score == pytest.approx(0.59, abs=1e-4)
    # 关闭保护（阈值 0）= 旧行为
    out_off = fuse(0.96, 0.05, tree_weight=0.8, cnn_weight=0.2, disagreement_lift=False,
                   tree_protect_threshold=0.0)
    assert out_off.score == pytest.approx(0.8 * 0.96 + 0.2 * 0.05, abs=1e-4)


def test_non_x86_elf_without_markers_is_not_malicious() -> None:
    # 64 位 non-x86 ELF（machine-190，实测 cuDNN 内层容器）无行为特征 → 低置信可疑
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # 64-bit
    hdr[5] = 1  # little-endian
    hdr[16:18] = (2).to_bytes(2, "little")   # ET_EXEC
    hdr[18:20] = (190).to_bytes(2, "little")  # machine-190
    finding = formats.analyze(bytes(hdr), "cudnn_candidate.bin")
    if finding is None:
        return  # 结构过短被拒识也满足「不判恶意」
    if finding.kind == "elf":
        assert finding.verdict != "malicious"
        assert finding.score < 0.75


def test_brewtotal_temp_dir_is_under_install_dir(tmp_path, monkeypatch) -> None:
    """BrewTotal：扫描期提取物统一放安装目录下 data/tmp，不使用 %TEMP% 和 data/cache。"""
    import dreamav.protocol.brewtotal as bt
    import dreamav.scan.engine as engine_mod

    cfg = load_config(PROJECT_ROOT / "packaging" / "config.brewtotal-scanonly.json")
    bt.BrewTotalEngine._apply_deep_config(cfg)
    root = resolve_scan_temp_dir(cfg)
    assert root is not None
    assert root == Path(PROJECT_ROOT) / "data" / "tmp"

    # 引擎层面：_scan_temp_root/_enzyme_temp_dir 指向安装目录下，不碰 data/cache
    cfg2 = Config()
    cfg2.set("cache.enabled", False)
    cfg2.set("scan.temp_dir", str(tmp_path / "data" / "tmp"))
    eng = engine_mod.ScanEngine(cfg2, engines=["hashes"])
    assert eng._scan_temp_root() == tmp_path / "data" / "tmp"
    assert eng._enzyme_temp_dir() == tmp_path / "data" / "tmp" / "enzyme"
    assert (tmp_path / "data" / "tmp").is_dir()

    # installer 工作目录：显式 temp_dir 时只在那里创建，不回落 %TEMP%
    from dreamav.packers.installer import _temp_root, _new_workdir

    explicit = tmp_path / "data" / "tmp" / "enzyme"
    assert _temp_root(explicit) == explicit
    work = _new_workdir(explicit)
    try:
        assert str(work).startswith(str(explicit))
    finally:
        import shutil

        shutil.rmtree(work, ignore_errors=True)