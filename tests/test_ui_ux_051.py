"""DreamAV 0.51.0 连续性与反馈体验静态契约测试。"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "dreamav" / "gui_web" / "webui"


def _read(name: str) -> str:
    return (WEB / name).read_text(encoding="utf-8")


def test_ux051_assets_order_and_markup() -> None:
    html = _read("index.html")
    assert html.index("guard_clean.css") < html.index("tools_clean.css") < html.index("ux.css")
    assert html.index('<script src="tools_clean.js"></script>') < html.index('<script src="ux.js"></script>')
    assert 'id="recent-paths"' in html
    assert 'aria-label="最近使用的扫描路径"' in html
    ux = _read("ux.js")
    assert "version: '0.51.0'" in ux
    for symbol in ("RETRY_DELAY_MS = 5000", "conn-banner", "conn-retry", "global-progress",
                   "view-backtop", "detail-backtop", "ux-view-backtop", "ux-detail-backtop",
                   "dreamav:connection", "dreamav:busy", "focusHeading", "body.scrollTop > 180"):
        assert symbol in ux, symbol


def test_ux051_recent_scan_paths_contract() -> None:
    app = _read("app.js")
    for symbol in (
        "RECENT_PATHS_MAX = 8", "recentPaths", "rememberRecentPaths", "renderRecentPaths",
        "data-recent-path", "data-recent-clear", "已把最近路径加入扫描目标",
        "已清除最近路径记录", "renderRecentPaths();",
    ):
        assert symbol in app, symbol
    prefs = app[app.index("function savePrefs"):app.index("function applySavedPrefs")]
    assert "recentPaths:" in prefs
    saved = app[app.index("function applySavedPrefs"):app.index("function selectedEngines")]
    assert "prefs.recentPaths" in saved and "renderRecentPaths()" in saved
    add_fn = app[app.index("function addCustomTargets"):app.index("function commitPathInput")]
    assert "rememberRecentPaths(remembered)" in add_fn
    targets_fn = app[app.index("function renderTargets"):app.index("function updateStartButton")]
    assert "renderRecentPaths();" in targets_fn
    scanning = app[app.index("function setScanning"):app.index("function showProgressBlock")]
    assert "renderRecentPaths();" in scanning


def test_ux051_connection_guard_and_progress_contract() -> None:
    app = _read("app.js")
    for symbol in (
        "requestActivity", "emitConnection", "emitBusy", "noteRequestStart", "noteRequestEnd",
        "isNetworkFailure", "fetchOnce", "dreamav:connection", "dreamav:busy",
        "本地服务连接中断，请确认 DreamAV 仍在运行", "280",
    ):
        assert symbol in app, symbol
    call_api = app[app.index("async function callApi"):app.index("/* ---------------------------------------------------------------- 提示 */")]
    assert "fetchOnce()" in call_api and "emitConnection(false)" in call_api and "emitConnection(true)" in call_api
    assert "noteRequestStart();" in call_api and "noteRequestEnd();" in call_api
    ux = _read("ux.js")
    for symbol in (
        "enterOffline", "attemptReconnect", "scheduleRetry", "recover", "retryCount",
        "在自动重试", "已恢复", "重新加载界面", "DreamAVUx.retryConnection",
        "if (offline) recover();", "自动重试",
    ):
        assert symbol in ux, symbol


def test_ux051_styles_and_accessibility_contract() -> None:
    css = _read("ux.css")
    for symbol in (
        ".ux-recent-paths", ".ux-recent-path", ".ux-recent-name", ".ux-recent-dir",
        ".ux-recent-clear", ".ux-view-backtop", ".ux-detail-backtop",
        ".ux-global-progress", ".ux-global-progress.is-active", "ux-global-slide",
        ".ux-conn-banner", ".ux-conn-banner.is-visible", ".ux-conn-banner.is-ok",
        ".ux-conn-retry", "ux-conn-pulse",
        "#scan-title:focus, #panel-title:focus, #detail-title:focus",
        "body.window-mode .ux-view-backtop",
    ):
        assert symbol in css, symbol
    reduced = css[css.index("@media (prefers-reduced-motion: reduce)"):]
    assert ".ux-global-progress > span" in reduced and ".ux-conn-dot" in reduced
    ux = _read("ux.js")
    assert "focusHeading('panel-title')" in ux
    assert "focusHeading(headingId)" in ux
    assert "headingId: 'scan-title'" in ux and "headingId: 'detail-title'" in ux
    assert "aria-hidden" in ux and "role', 'status'" in ux
    assert "retry.hidden = true" in ux


def test_ux051_keeps_050_contracts() -> None:
    ux = _read("ux.js")
    for symbol in ("panel-backtop", "prefers-reduced-motion", "DreamAVUx"):
        assert symbol in ux, symbol
    html = _read("index.html")
    assert 'id="toast-stack"' in html and 'id="recent-paths"' in html
    assert html.count('class="tool-link"') == 13