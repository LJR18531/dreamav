"""六引擎状态 / 可开关引擎集合必须反映真实能力（2026-11-21 修）。

背景：
1. Receptor 是真实可用的指令级行为模拟（unicorn+capstone），但 `DEFAULT_ENGINES`
   里一直写死 unavailable，界面顶栏因此长期显示 4/6 引擎可用，用户会以为勾了没用。
2. GUI 复选框以前用 JS 里写死的一份引擎列表初始化；现在改为服务端
   `engine_selection.enabled`，所以这个集合必须包含**已请求**的引擎（尤其是惰性
   加载的 CNN），否则界面会被同步成「只用树模型」。
"""
from __future__ import annotations

from dreamav.config import load_config
from dreamav.scan.engine import ScanEngine


def _build_engine() -> ScanEngine:
    cfg = load_config()
    # 本文件验证无显式选择时的旧标志/惰性加载状态；生产默认已显式切候选 A。
    cfg.set("engines.enabled", None)
    return ScanEngine(cfg, use_cnn=True, use_yara=True, use_enzyme=True)


def test_receptor_status_matches_real_dependencies() -> None:
    info = _build_engine().describe()
    receptor = next(e for e in info["engines"] if e["key"] == "receptor")
    try:
        import capstone  # noqa: F401
        import unicorn  # noqa: F401
        deps = True
    except Exception:
        deps = False
    assert receptor["status"] == ("ready" if deps else "unavailable"), receptor
    assert receptor["loaded"] is deps
    if deps:
        assert "行为模拟" in receptor["note"] or "unicorn" in receptor["note"]


def test_engine_selection_includes_lazy_loaded_engines() -> None:
    info = _build_engine().describe()
    selection = info["engine_selection"]
    assert "tree" in selection["enabled"]
    # CNN 是惰性加载：describe 时 self.cnn 可能是 None，但 request 里必须包含它，
    # 否则 GUI 首次同步复选框会把 CNN 取消勾选（真实踩过：样本被误判为安全）。
    assert "cnn" in selection["enabled"], selection
    assert "receptor" in selection["enabled"]
    assert selection["explicit"] is False
