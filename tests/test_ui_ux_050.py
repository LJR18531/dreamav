"""DreamAV 0.50.0 全局体验层（UX）静态契约测试。"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "dreamav" / "gui_web" / "webui"


def _read(name: str) -> str:
    return (WEB / name).read_text(encoding="utf-8")


def test_ux_assets_and_html_contract() -> None:
    html = _read("index.html")
    assert html.index("clarity.css") < html.index("guard_clean.css") < html.index("ux.css")
    assert html.index('<script src="guard_clean.js"></script>') < html.index('<script src="ux.js"></script>')
    assert 'id="toast-stack"' in html and 'aria-live="polite"' in html
    assert 'id="toast"' not in html  # 旧单条 toast 已替换
    assert 'id="retry-connection"' in html and 'id="settings-shortcuts"' in html
    assert html.count("ux-shortcut-row") == 4
    # 0.54 在原有 12 个工具链接上新增「文件指纹校验」，共 13 个
    assert html.count('class="tool-link"') == 13


def test_ux_toast_stack_contract() -> None:
    app = _read("app.js")
    for symbol in (
        "TOAST_LIFE", "TOAST_MAX", "scheduleToastTimer", "pauseToastTimer",
        "resumeToastTimer", "removeToastItem", "toast-stack", "toast-close",
        "toast-progress", ".toast-item:not(.is-leaving)", "is-paused",
    ):
        assert symbol in app, symbol
    assert "#toast-stack" in app
    assert "toastTimer" not in app  # 旧的单条计时器已移除
    css = _read("ux.css")
    for rule in (".toast-stack", ".toast-item", ".toast-close", ".toast-progress", "ux-toast-progress"):
        assert rule in css, rule


def test_ux_confirm_focus_and_guard_single_confirmation() -> None:
    app = _read("app.js")
    # 确认框：焦点恢复、Tab 陷阱、Esc 不穿透
    confirm = app[app.index("function webSecureConfirm"):app.index("function uiConfirm")]
    for symbol in ("previousFocus", 'event.key === "Tab"', "previousFocus.focus", 'event.key === "Escape"', "stopPropagation"):
        assert symbol in confirm, symbol
    assert "document.querySelector('.confirm-overlay')" in app
    # 主动防御启动：所有高影响能力合并为一次确认，不能恢复逐项连续弹窗
    start_guard = app[app.index("async function startGuard"):app.index("async function stopGuard")]
    assert start_guard.count("secureConfirm(") == 1, "startGuard 只应调用一次 secureConfirm"
    for symbol in (
        "const impacts = []", "询问模式会按防护动作处置", "防护模式：恶意文件会被真实隔离",
        "行为链自动处置：命中 Office/浏览器/脚本宿主等父子链", "自适应熔断",
        "敏感动作阻断", "内存自动清除", "R0 精确阻止", "注册表 R0 写前阻断",
        "关键进程句柄保护", "横向渗透自动封禁", "暴破自动封禁",
        "确认启用并启动主动防御？",
    ):
        assert symbol in start_guard, symbol
    # 未启动徽标必须为灰色关闭态，不能再沿用默认绿色圆点
    status = app[app.index("function renderGuardStatus"):app.index("function renderGuardStatus") + 1600]
    for symbol in ("classList.toggle('is-off'", "classList.toggle('is-warn'", "classList.toggle('is-busy'", "classList.toggle('is-ok'"):
        assert symbol in status, symbol
    # 防护组件已跳过/就绪时隐藏“暂不”按钮
    onboarding = app[app.index("async function loadOnboarding"):app.index("async function installOnboarding")]
    assert "declineBtn.hidden = Boolean(data.declined)" in onboarding
    assert "declineBtn.hidden = true" in onboarding


def test_ux_palette_recent_and_toolbox_recent() -> None:
    enh = _read("enhancements.js")
    for symbol in (
        "PALETTE_RECENT_KEY", "readPaletteRecent", "rememberPaletteCommand",
        "palette.previousFocus", "group: '最近使用'", "badge: '最近'",
        "target.focus({ preventScroll: true })",
    ):
        assert symbol in enh, symbol
    clarity = _read("clarity.js")
    for symbol in (
        "dreamav.toolboxRecent.v1", "readToolRecent", "openToolboxTarget",
        "renderRecentTools", "tool-recent-group", "tool-recent-link",
        "一键回到刚打开过的工具",
    ):
        assert symbol in clarity, symbol
    # 最近使用按钮不得复用 .tool-link，避免影响原始 12 入口计数
    assert "button.className = 'tool-recent-link'" in clarity


def test_ux_accessibility_motion_backtop_and_focus_restore() -> None:
    css = _read("ux.css")
    for symbol in (
        "prefers-reduced-motion: reduce", ":focus-visible", ".panel-backtop",
        ".ux-shortcuts", "max-height: min(48vh, 380px)", "scroll-behavior: auto",
    ):
        assert symbol in css, symbol
    ux = _read("ux.js")
    for symbol in ("panel-backtop", "body.scrollTop > 180", "prefers-reduced-motion", "DreamAVUx"):
        assert symbol in ux, symbol
    app = _read("app.js")
    detail_block = app[app.index("function openDetail"):app.index("function closeDetail") + 900]
    assert "detailReturnFocus" in detail_block and "detailReturnFocus.focus" in detail_block
    close_panel = app[app.index("function closePanel"):app.index("async function loadPanel")]
    assert "panel.contains(document.activeElement)" in close_panel
    assert "activeRail.focus" in close_panel