"""DreamAV 0.49.0 界面减法层（Clarity）静态契约测试。"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "dreamav" / "gui_web" / "webui"


def _read(name: str) -> str:
    return (WEB / name).read_text(encoding="utf-8")


def test_clarity_five_primary_entries_and_pages() -> None:
    html = _read("index.html")
    assert '<nav class="rail"' in html and '<div class="rail-nav">' in html
    workspaces = re.findall(
        r'<button[^>]*class="rail-btn[^"]*"[^>]*data-workspace="([a-z]+)"', html)
    assert workspaces == ["scan", "guard", "toolbox", "logs", "settings"], workspaces
    assert len(workspaces) == 5
    for legacy in ("rail-secondary", "rail-more-btn", "rail-more-pop"):
        assert legacy not in html, f"旧导航残余: {legacy}"
    for view in ("toolbox", "settings", "settings-ai"):
        assert f'data-view="{view}"' in html
    for marker in (
        'id="workspace-bar"', 'id="panel-eyebrow"', 'id="suite-tabs"', 'id="settings-adv-wrap"',
        'id="toolbox-search"', 'id="toolbox-search-clear"', 'id="toolbox-empty"',
        'data-ui-mode-set="standard"', 'data-ui-mode-set="expert"',
        'data-theme-set="light"', 'data-theme-set="dark"', 'data-theme-set="system"',
        'id="settings-open-guide"', 'id="settings-open-tour"', 'id="settings-open-driver"',
        'id="ai-assistant-card"', 'id="guard-more"',
    ):
        if marker == 'id="guard-more"':
            continue  # clarity.js 运行时注入
        assert marker in html, f"缺少界面标记: {marker}"
    # 工具箱把全部 13 个子工具（高级防护中心已迁入设置页，不再作为工具入口）纳入 data-toolbox-target
    targets = re.findall(r'data-toolbox-target="([a-z-]+)"', html)
    assert set(targets) == {
        "quarantine", "startup", "network", "trust", "fingerprint",
        "fileprotect", "suite", "urls", "hardening",
        "trace", "engines", "cobra", "sandbox",
    }, targets


def test_clarity_assets_loaded_last_and_mode_bootstrapped() -> None:
    html = _read("index.html")
    assert "dreamav.uiMode.v1" in html
    assert html.index("polish.css") < html.index("clarity.css")
    assert html.index('<script src="advanced_suite.js"></script>') < html.index('<script src="clarity.js"></script>')
    # 标题栏 eyebrow 位于标题上方，避免“标题/标题”重复由 app.js 处理
    assert html.index('id="panel-eyebrow"') < html.index('id="panel-title"')


def test_clarity_workspace_routing_and_polling_cleanup() -> None:
    app = _read("app.js")
    for symbol in (
        "WORKSPACE_META", "WORKSPACE_OF_PANEL", "WORKSPACE_TABS", "WORKSPACE_TAB_STORAGE",
        "function openWorkspace", "function stopPanelTasksFor", "function renderWorkspaceBar",
        "window.DreamAVBridge =", "openPanel, closePanel, openWorkspace", "dreamav:guard-tab",
    ):
        assert symbol in app, symbol
    assert "function stopLogPolling" in app and "function stopGuardPolling" in app
    assert "DreamAVClarity.onPanelShown" in app
    # 主动防御首次渲染前必须先收敛页签，避免并行加载时整页卡片全部铺开
    guard_branch = app[app.index("async function loadPanel"):app.index("async function loadPanel") + 900]
    assert guard_branch.index("setGuardTab") < guard_branch.index("await Promise.all")
    # 旧窗口菜单仍然保留但只有专家模式可见（CSS 控制），设置窗口走新工作区
    assert "WINDOW_PANEL_MAP" in app


def test_clarity_runtime_script_contract() -> None:
    js = _read("clarity.js")
    for symbol in (
        "dreamav.uiMode.v1", "dreamav.suiteTab.v1",
        "guard-more", "guard-advanced-options", "adv-overview-toggle",
        "setupToolboxClarity", "setupSuiteClarity", "setupAdvancedClarity",
        "setupSettingsClarity", "bindShortcuts", "DreamAVClarity",
        "data-ui-mode-set", "data-theme-set", "button.dataset.toolboxTarget",
    ):
        assert symbol in js, symbol
    for key in ("suite-scenario-card", "suite-vault-card", "suite-mail-card", "suite-rightclick-card"):
        assert key in js
    # 高级防护卡片分组已迁到 advanced_suite.js（由它注入设置页折叠组）
    adv = _read("advanced_suite.js")
    for key in ("install", "exec", "zerotrust", "sensitive", "traffic", "i18n"):
        assert key in adv, key
    assert 'id="access-policy-options"' in _read("index.html")
    assert "'1': 'scan'" in js and "'5': 'settings'" in js
    assert "DreamAVBridge" in js
    css = _read("clarity.css")
    assert 'html[data-ui-mode="standard"]' in css and 'html[data-ui-mode="expert"]' in css
    assert ':not([hidden])' in css  # display:flex !important 不得盖过 [hidden]
    assert "#adv-overview-card:not(.is-open) #adv-checklist" in css


def test_command_palette_exposes_new_entries_and_mode_toggle() -> None:
    enh = _read("enhancements.js")
    assert "title: '工具箱'" in enh and "Bridge.openWorkspace('toolbox')" in enh
    assert "title: '设置与关于'" in enh and "Bridge.openWorkspace('settings')" in enh
    assert "title: '切换标准 / 专家模式'" in enh and "DreamAVClarity" in enh
    assert "title: '高级防护 · 程序与安装控制'" in enh and "title: '安全体验中心'" in enh


def test_i18n_updates_toolbox_links_instead_of_removed_rail_buttons() -> None:
    adv = _read("advanced_suite.js")
    assert ".rail-btn[data-panel=\"suite\"]" not in adv
    assert ".rail-btn[data-panel=\"advanced\"]" not in adv
    assert '.tool-link[data-toolbox-target="suite"]' in adv
    # 高级防护中心页面与工具箱入口已移除，i18n 不再同步该入口
    assert '.tool-link[data-toolbox-target="advanced"]' not in adv