"""DreamAV 0.52.0 扫描方案与历史复用静态契约测试。"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "dreamav" / "gui_web" / "webui"


def _read(name: str) -> str:
    return (WEB / name).read_text(encoding="utf-8")


def test_scan_plans_markup_and_styles() -> None:
    html = _read("index.html")
    for token in (
        'id="scan-plans"', 'id="scan-plan-chips"', 'id="scan-plan-save"',
        'id="scan-plan-form"', 'id="scan-plan-name"', 'id="scan-plan-confirm"',
        'id="scan-plan-cancel"', 'aria-controls="scan-plan-form"', 'maxlength="40"',
    ):
        assert token in html, token
    # 扫描方案栏位于已选目标之后、最近路径之前；保存表单默认隐藏
    assert html.index('id="target-chips"') < html.index('id="scan-plans"') < html.index('id="recent-paths"')
    form = html[html.index('id="scan-plan-form"'):html.index('id="recent-paths"')]
    assert "hidden" in form
    css = _read("ux.css")
    for token in (
        ".ux-plan-bar", ".ux-plan-label", ".ux-plan-chips", ".ux-plan-item",
        ".ux-plan-chip", ".ux-plan-name", ".ux-plan-meta", ".ux-plan-del",
        ".ux-plan-actions", ".ux-plan-save", ".ux-plan-form", ".ux-plan-form[hidden]",
        ".history-threats", ".history-threat", ".history-threat.is-suspicious",
        ".history-threat-more", ".history-actions",
    ):
        assert token in css, token
    assert "(max-width: 760px)" in css[css.index(".ux-plan-actions"):]


def test_scan_plans_app_contract() -> None:
    app = _read("app.js")
    for symbol in (
        "scanPlans: []", "planFormOpen: false", "categoryCatalog: null",
        "function buildCurrentScanSpec", "function canSaveCurrentPlan",
        "function planSummary", "function planTooltip", "function renderScanPlans",
        "async function loadScanPlans", "function openPlanForm", "function closePlanForm",
        "async function saveCurrentScanPlan", "async function applyPlanById",
        "async function deleteScanPlan", "async function applyScanSpec",
        "scan_plans_list", "scan_plans_save", "scan_plans_delete",
        "data-plan-apply", "data-plan-del", "data-plan-retry",
        "已套用「", "已保存扫描方案「", "已删除扫描方案「",
    ):
        assert symbol in app, symbol
    # 保存表单校验与键盘无障碍
    assert "请先填写方案名称" in app and "当前没有可保存的扫描位置" in app
    assert "event.key === 'Escape'" in app
    # 启动时读取方案；进入扫描时关闭表单并禁用方案操作
    boot = app[app.index("async function boot"):]
    assert "await loadScanPlans();" in boot
    scanning = app[app.index("function setScanning"):app.index("function showProgressBlock")]
    assert "renderScanPlans();" in scanning and "state.planFormOpen = false" in scanning
    # 仅系统项目（无路径）的自定义扫描也允许启动
    start = app[app.index("async function startScan"):app.index("async function stopScan")]
    assert "hasCustomCategories" in start and "state.categories.size > 0" in start


def test_history_reuse_app_contract() -> None:
    app = _read("app.js")
    for symbol in (
        "function findHistorySpec", "async function rerunHistoryScan", "async function saveHistoryAsPlan",
        "data-history-rerun", "data-history-plan", "history-threat", "history-threat-more",
        "旧记录未保存完整扫描参数", "已带入历史扫描配置，确认名称后保存为方案",
    ):
        assert symbol in app, symbol
    render = app[app.index("function renderHistory"):app.index("function findHistorySpec")]
    assert "Array.isArray(row.threats)" in render and "row.spec && typeof row.spec === 'object'" in render
    rerun = app[app.index("async function rerunHistoryScan"):app.index("async function saveHistoryAsPlan")]
    assert "applyScanSpec(row.spec" in rerun and "closePanel()" in rerun and "await startScan()" in rerun
    # 套用历史配置/方案时恢复模式、目标、分类、引擎、深度、显示全部
    apply = app[app.index("async function applyScanSpec"):app.index("function renderTargets")]
    for token in (
        "state.customTargets = nextTargets", "state.categories = nextCategories",
        "await setMode(mode, { focusInput: false })", "applyIntensity(baseLevel)", "setEngineSelection(wantedEngines)",
        "setDepthControl(spec.depth)", "markCustomEngines()", "state.profileOverride", "opt-show-all", "savePrefs()",
    ):
        assert token in apply, token
    start = app[app.index("async function startScan"):app.index("async function stopScan")]
    assert "state.profileOverride || state.intensity" in start


def test_scan_plans_bridge_and_static_versions() -> None:
    app = _read("app.js")
    bridge = app[app.index("window.DreamAVBridge = {"):]
    for symbol in ("loadScanPlans", "applyScanSpec", "applyPlanById", "saveCurrentScanPlan", "loadSchedule"):
        assert symbol in bridge, symbol
    # 0.51 体验层版本保持不变（本版本只在 app.js/index.html/ux.css 增量追加）
    assert "version: '0.51.0'" in _read("ux.js")
    from dreamav.gui_web import ops, server
    from dreamav.scan import plans as scan_plans
    assert scan_plans.MAX_PLANS == 20 and scan_plans.NAME_MAX == 40
    assert "scan_plans_list" in server._ALLOWED and "scan_plans_save" in server._ALLOWED
    assert "data/scan_plans.json" in ops.BACKUP_ALLOWLIST