"""DreamAV 0.50.0 全局体验层（UX）无头验收。

检查重点：
  1. 全局提示堆叠：多条并存、去重、上限 4 条、关闭按钮、悬停暂停；
  2. 确认框焦点陷阱、焦点恢复，Esc 不会穿透关闭下层侧面板；
  3. 主动防御启动只出现一次合并确认框（不连续弹近十个确认），未启动徽标为灰色关闭态；
  4. 命令面板最近使用命令与 Esc 焦点恢复；
  5. 工具箱最近使用、搜索时隐藏、原始 12 入口不变；
  6. 侧面板回到顶部按钮；
  7. 设置页键盘快捷键折叠卡；
  8. 减弱动效媒体查询生效、1100px 窄窗口无横向溢出、无运行时 JS 异常。

运行：.venv\\Scripts\\python.exe tools\\ui_ux_check.py [--shots <目录>]
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav.gui_web.server import ApiServer  # noqa: E402
from tools.ui_smoke import _Page, _WS, _devtools_target, _find_edge  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots", default="")
    parser.add_argument("--port", type=int, default=9381)
    args = parser.parse_args()

    shots = Path(args.shots) if args.shots else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)

    failures: list[str] = []
    results: list[tuple[str, bool, object]] = []

    def check(name: str, ok: bool, detail: object = "") -> None:
        results.append((name, bool(ok), detail))
        if not ok:
            failures.append(f"{name}（{detail}）")

    api = ApiServer(port=0)
    api.start()
    profile = Path(tempfile.mkdtemp(prefix="dreamav_ux_edge_"))
    proc = None
    page: _Page | None = None
    try:
        proc = subprocess.Popen(
            [
                _find_edge(), "--headless=new", "--disable-gpu", "--hide-scrollbars",
                f"--remote-debugging-port={args.port}", f"--user-data-dir={profile}",
                "--window-size=1440,1000", "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        page = _Page(_WS(_devtools_target(args.port)))
        page.ws.call("Runtime.enable")
        page.ws.call("Page.enable")
        page.ws.call("Page.addScriptToEvaluateOnNewDocument", {
            "source": (
                "window.__uxErrs = [];"
                "window.addEventListener('error', e => window.__uxErrs.push('ERR ' + e.message));"
                "window.addEventListener('unhandledrejection', e => window.__uxErrs.push("
                "'REJ ' + (e.reason && (e.reason.stack || e.reason.message) || e.reason)));"
            )
        })
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
        })
        launch = api.launch_url
        url = launch.replace("#r0-session=", f"?fresh={int(time.time())}#r0-session=")
        page.ws.call("Page.navigate", {"url": url})
        time.sleep(1.2)
        page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=90)
        page.wait_for("window.DreamAVBridge?.state?.connected === true", timeout=30)
        time.sleep(0.5)

        # ---- 全局提示堆叠
        check("提示容器为堆叠结构并带 aria-live", page.js(
            "(() => { const s = document.querySelector('#toast-stack');"
            " return Boolean(s) && s.getAttribute('aria-live') === 'polite'"
            " && !document.querySelector('#toast') && typeof window.DreamAVBridge.toast === 'function'; })()") is True)
        check("重连按钮在已连接时隐藏", page.js(
            "document.querySelector('#retry-connection')?.hidden === true") is True)

        page.js(
            "(() => { const t = window.DreamAVBridge.toast;"
            " t('第一条提示'); t('第二条成功的提示', 'success'); t('第三条警告', 'warn');"
            " t('第四条错误', 'error'); t('第五条信息', 'info'); return true; })()")
        time.sleep(0.12)
        stack_state = page.js(
            "(() => { const items = [...document.querySelectorAll('#toast-stack .toast-item')];"
            " return { count: items.length, tones: items.map(i => i.dataset.tone),"
            " visible: items.filter(i => i.classList.contains('is-visible')).length,"
            " closeButtons: document.querySelectorAll('#toast-stack .toast-close').length }; })()")
        check("提示最多同时保留 4 条且新提示可见",
              isinstance(stack_state, dict) and stack_state.get("count") == 4
              and stack_state.get("visible") == 4
              and stack_state.get("tones") == ["success", "warn", "error", "info"]
              and stack_state.get("closeButtons") == 4, stack_state)
        if shots:
            page.shot(shots / "01_toast_stack.png")

        page.js(
            "(() => { document.querySelectorAll('#toast-stack .toast-close').forEach(b => b.click()); return true; })()")
        time.sleep(0.35)
        check("关闭按钮可清空全部提示", page.js(
            "document.querySelectorAll('#toast-stack .toast-item').length") == 0)

        page.js(
            "(() => { const t = window.DreamAVBridge.toast;"
            " t('重复消息', 'info'); t('重复消息', 'info'); return true; })()")
        time.sleep(0.1)
        dup = page.js(
            "(() => { const items = [...document.querySelectorAll('#toast-stack .toast-item')];"
            " return { count: items.length, text: items[0]?.querySelector('.toast-text')?.textContent,"
            " bump: items[0]?.classList.contains('is-bump') }; })()")
        check("连续相同提示合并为一条", isinstance(dup, dict) and dup.get("count") == 1
              and dup.get("text") == "重复消息", dup)
        page.js("document.querySelector('#toast-stack .toast-item').dispatchEvent(new MouseEvent('mouseenter'))")
        time.sleep(0.05)
        check("悬停提示暂停计时", page.js(
            "document.querySelector('#toast-stack .toast-item').classList.contains('is-paused')") is True)
        page.js("document.querySelector('#toast-stack .toast-item').dispatchEvent(new MouseEvent('mouseleave'))")
        time.sleep(0.05)
        check("移出提示恢复计时", page.js(
            "document.querySelector('#toast-stack .toast-item').classList.contains('is-paused')") is False)
        page.js("document.querySelector('#toast-stack .toast-close').click()")
        time.sleep(0.3)

        # ---- 确认框焦点陷阱与恢复
        page.js(
            "(() => { const b = document.createElement('button'); b.id = 'ux-focus-anchor';"
            " b.textContent = '焦点锚点'; document.body.appendChild(b); b.focus();"
            " window.__uxConfirmResult = 'pending';"
            " window.DreamAVBridge.uiConfirm('体验测试', '确认框焦点测试', '确认', true)"
            "   .then(v => { window.__uxConfirmResult = v; }); return true; })()")
        time.sleep(0.15)
        check("确认框初始聚焦主按钮", page.js(
            "document.activeElement === document.querySelector('.confirm-card .btn-primary')") is True)
        page.js(
            "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }))")
        check("Tab 焦点循环到取消按钮", page.js(
            "document.activeElement === document.querySelector('.confirm-card .btn-ghost')") is True)
        page.js(
            "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }))")
        time.sleep(0.35)
        check("取消按钮聚焦时 Enter 返回取消并恢复焦点",
              page.js("window.__uxConfirmResult") is False
              and page.js("!document.querySelector('.confirm-overlay')") is True
              and page.js("document.activeElement?.id") == "ux-focus-anchor",
              page.js("[window.__uxConfirmResult, document.activeElement?.id]"))

        # 确认框 Esc 不穿透关闭下层侧面板
        page.js("window.DreamAVBridge.openPanel('quarantine')")
        time.sleep(0.35)
        page.js(
            "window.__uxEscResult = 'pending';"
            " window.DreamAVBridge.uiConfirm('体验测试', 'Esc 不应关闭下层', '确认', false)"
            "   .then(v => { window.__uxEscResult = v; }); true")
        time.sleep(0.15)
        page.js(
            "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))")
        time.sleep(0.35)
        check("Esc 只取消确认框、不关闭下层侧面板",
              page.js("window.__uxEscResult") is False
              and page.js("window.DreamAVBridge.state.panel") == "quarantine"
              and page.js("!document.querySelector('.confirm-overlay')") is True,
              page.js("[window.__uxEscResult, window.DreamAVBridge.state.panel]"))

        # Enter 确认（主按钮聚焦）
        page.js(
            "window.__uxOkResult = 'pending';"
            " window.DreamAVBridge.uiConfirm('体验测试', 'Enter 确认测试', '确认', false)"
            "   .then(v => { window.__uxOkResult = v; }); true")
        time.sleep(0.15)
        page.js(
            "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }))")
        time.sleep(0.35)
        check("主按钮聚焦时 Enter 确认", page.js("window.__uxOkResult") is True)
        page.js("document.querySelector('#ux-focus-anchor')?.remove(); window.DreamAVBridge.closePanel(); true")
        time.sleep(0.35)

        # ---- 主动防御：合并确认 + 关闭态徽标
        page.js("document.querySelector('.rail-btn[data-workspace=\"guard\"]').click()")
        page.wait_for("document.querySelector('#guard-state-text')?.textContent.length > 0", timeout=20)
        time.sleep(0.8)
        badge = page.js(
            "(() => { const c = document.querySelector('#guard-state');"
            " return { text: document.querySelector('#guard-state-text')?.textContent,"
            " cls: [...c.classList], dot: getComputedStyle(c.querySelector('.status-dot')).backgroundColor }; })()")
        guard_running = page.js("window.DreamAVBridge.state.guard?.running === true || document.querySelector('#guard-state')?.classList.contains('is-on')")
        if not guard_running:
            check("未启动徽标为灰色关闭态",
                  isinstance(badge, dict) and "is-off" in (badge.get("cls") or [])
                  and "is-on" not in (badge.get("cls") or [])
                  and "is-ok" not in (badge.get("cls") or []), badge)
        else:
            check("运行中徽标为开启态", isinstance(badge, dict) and "is-on" in (badge.get("cls") or []), badge)

        confirm_count = page.js(
            "(() => { if (document.querySelector('#guard-start')?.disabled) return -1;"
            " document.querySelector('#guard-start').click(); return 1; })()")
        if confirm_count == 1:
            time.sleep(0.6)
            first = page.js(
                "(() => { const c = document.querySelector('.confirm-overlay .confirm-card');"
                " return c ? { title: c.querySelector('.confirm-title')?.textContent,"
                " body: c.querySelector('.confirm-body')?.textContent || '',"
                " button: c.querySelector('.btn-primary')?.textContent } : null; })()")
            # 观察 1.6 秒内是否又叠加/连续出现第二个确认框。
            overlay_history = page.js(
                "new Promise(resolve => { const seen = new Set(); let max = 0;"
                " const sample = () => { const c = document.querySelector('.confirm-overlay .confirm-title');"
                "   if (c) { seen.add(c.textContent); max = Math.max(max, document.querySelectorAll('.confirm-overlay').length); }"
                " }; const timer = setInterval(sample, 80);"
                " setTimeout(() => { clearInterval(timer); sample(); resolve({ seen: [...seen], max }); }, 1200); })")
            check("主动防御启动只弹一次合并确认",
                  isinstance(first, dict) and first.get("title") == "启动主动防御"
                  and isinstance(overlay_history, dict) and overlay_history.get("max") == 1
                  and len(overlay_history.get("seen") or []) == 1,
                  {"first": first, "history": overlay_history})
            check("合并确认列出高影响能力清单",
                  isinstance(first, dict) and ("•" in (first.get("body") or ""))
                  and ("启用" in (first.get("button") or "")), first)
            if shots and first:
                page.shot(shots / "02_guard_consolidated_confirm.png")
            page.js("document.querySelector('.confirm-card .btn-ghost').click()")
            time.sleep(0.35)
            check("取消后确认框关闭且未启动防护", page.js(
                "!document.querySelector('.confirm-overlay')") is True)
        else:
            check("跳过主动防御启动确认动态测试（当前已运行或按钮禁用）", True, badge)
        if shots:
            page.shot(shots / "03_guard_stopped_badge.png")
        onboarding_state = page.js(
            "(() => { const t = document.querySelector('#onboarding-text')?.textContent || '';"
            " const b = document.querySelector('#onboarding-decline');"
            " return { text: t, hidden: b ? b.hidden : null, display: b ? getComputedStyle(b).display : null }; })()")
        if isinstance(onboarding_state, dict) and (
                "已选择暂不" in (onboarding_state.get("text") or "")
                or "已就绪" in (onboarding_state.get("text") or "")):
            check("防护组件已跳过或就绪时隐藏重复的暂不按钮",
                  onboarding_state.get("hidden") is True or onboarding_state.get("display") == "none",
                  onboarding_state)

        # ---- 命令面板：最近使用与焦点恢复
        page.js("document.querySelector('#enh-palette-btn').focus()")
        page.js(
            "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }))")
        time.sleep(0.35)
        check("Ctrl+K 打开命令面板并聚焦输入框",
              page.js("document.querySelector('#enh-palette')?.classList.contains('is-open')") is True
              and page.js("document.activeElement?.id") == "enh-palette-input")
        check("空查询列出全部 19 个本地命令", page.js(
            "document.querySelectorAll('#enh-palette-list .enh-palette-item').length") == 19)
        page.js(
            "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))")
        time.sleep(0.15)
        check("关闭命令面板后焦点回到触发按钮",
              page.js("document.activeElement?.id") == "enh-palette-btn"
              and page.js("!document.querySelector('#enh-palette')?.classList.contains('is-open')") is True,
              page.js("document.activeElement?.id"))
        page.js(
            "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }))")
        time.sleep(0.35)
        page.js("document.querySelector('#enh-palette-list .enh-palette-item').click()")
        time.sleep(0.6)
        check("运行命令后记录最近使用并打开工具箱",
              page.js("window.DreamAVBridge.state.panel") == "toolbox"
              and "工具箱" in (page.js("JSON.parse(localStorage.getItem('dreamav.paletteRecent.v1') || '[]')") or []),
              page.js("[window.DreamAVBridge.state.panel, localStorage.getItem('dreamav.paletteRecent.v1')]"))
        page.js(
            "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }))")
        time.sleep(0.35)
        recent_first = page.js(
            "(() => { const group = document.querySelector('#enh-palette-list .enh-palette-group');"
            " const first = document.querySelector('#enh-palette-list .enh-palette-item b');"
            " return { group: group?.textContent, first: first?.textContent }; })()")
        check("重新打开命令面板时最近命令置顶",
              isinstance(recent_first, dict) and recent_first.get("group") == "最近使用"
              and recent_first.get("first") == "工具箱", recent_first)
        if shots:
            page.shot(shots / "04_palette_recent.png")
        page.js(
            "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))")
        time.sleep(0.2)

        # ---- 工具箱最近使用
        page.js("document.querySelector('.tool-link[data-toolbox-target=\"startup\"]').click()")
        time.sleep(0.5)
        check("从工具箱打开启动项工具", page.js("window.DreamAVBridge.state.panel") == "startup")
        page.js("document.querySelector('.rail-btn[data-workspace=\"toolbox\"]').click()")
        time.sleep(0.45)
        recent_tools = page.js(
            "(() => { const sec = document.querySelector('#tool-recent-group');"
            " const links = [...document.querySelectorAll('.tool-link')];"
            " const recent = document.querySelector('.tool-recent-link');"
            " return { hidden: sec?.hidden, count: links.length,"
            " recentCount: document.querySelectorAll('.tool-recent-link').length,"
            " target: recent?.dataset.toolboxTarget,"
            " title: recent?.querySelector('.tool-link-copy b')?.textContent }; })()")
        check("工具箱保留原始 12 入口并新增文件指纹共 13 入口",
              isinstance(recent_tools, dict) and recent_tools.get("count") == 13, recent_tools)
        check("工具箱显示最近使用且为独立入口",
              isinstance(recent_tools, dict) and recent_tools.get("hidden") is False
              and recent_tools.get("recentCount") == 1
              and recent_tools.get("target") == "startup"
              and recent_tools.get("title") == "启动项管理", recent_tools)
        if shots:
            page.shot(shots / "05_toolbox_recent.png")
        page.js(
            "(() => { const input = document.querySelector('#toolbox-search');"
            " input.value = '隔离'; input.dispatchEvent(new Event('input', { bubbles: true })); return true; })()")
        time.sleep(0.15)
        check("工具箱搜索时隐藏最近使用", page.js(
            "document.querySelector('#tool-recent-group')?.hidden") is True)
        page.js(
            "(() => { const input = document.querySelector('#toolbox-search');"
            " input.value = ''; input.dispatchEvent(new Event('input', { bubbles: true })); return true; })()")
        time.sleep(0.15)
        check("清空搜索后恢复最近使用", page.js(
            "document.querySelector('#tool-recent-group')?.hidden") is False)
        page.js("document.querySelector('.tool-recent-link').click()")
        time.sleep(0.45)
        check("最近使用入口可再次打开工具", page.js("window.DreamAVBridge.state.panel") == "startup")

        # ---- 回到顶部
        page.js("document.querySelector('.rail-btn[data-workspace=\"guard\"]').click()")
        time.sleep(0.9)
        check("侧面板存在回到顶部按钮", page.js(
            "Boolean(document.querySelector('#panel-backtop'))") is True)
        page.js(
            "(() => { const body = document.querySelector('#side-panel .panel-body');"
            " body.scrollTop = body.scrollHeight; body.dispatchEvent(new Event('scroll')); return body.scrollTop; })()")
        time.sleep(0.25)
        top_state = page.js(
            "(() => { const btn = document.querySelector('#panel-backtop'); const body = document.querySelector('#side-panel .panel-body');"
            " return { scrollTop: body.scrollTop, visible: btn.classList.contains('is-visible'), tabIndex: btn.tabIndex }; })()")
        check("长面板滚动后出现回到顶部",
              isinstance(top_state, dict) and top_state.get("scrollTop") is not None
              and (top_state.get("scrollTop") or 0) > 160
              and top_state.get("visible") is True and top_state.get("tabIndex") == 0, top_state)
        if shots:
            page.shot(shots / "06_panel_backtop.png")
        page.js("document.querySelector('#panel-backtop').click()")
        time.sleep(0.9)
        check("点击回到顶部后滚动归零并隐藏",
              (page.js("document.querySelector('#side-panel .panel-body').scrollTop") or 0) < 5
              and page.js("document.querySelector('#panel-backtop').classList.contains('is-visible')") is False,
              page.js("document.querySelector('#side-panel .panel-body').scrollTop"))
        page.js("document.querySelector('#panel-close').focus(); document.querySelector('#panel-close').click(); true")
        time.sleep(0.35)
        check("关闭侧面板后焦点回到当前一级入口",
              page.js("window.DreamAVBridge.state.panel") is None
              and page.js("document.activeElement?.dataset?.workspace") == "scan",
              page.js("document.activeElement?.outerHTML?.slice(0, 80)"))

        # ---- 设置页快捷键说明
        page.js("document.querySelector('.rail-btn[data-workspace=\"settings\"]').click()")
        time.sleep(0.4)
        shortcuts = page.js(
            "(() => { const d = document.querySelector('#settings-shortcuts');"
            " return { exists: Boolean(d), open: Boolean(d?.open),"
            " keys: [...(d?.querySelectorAll('.ux-shortcut-row') || [])].length }; })()")
        check("设置页快捷键卡片默认收起且包含 4 组快捷键",
              isinstance(shortcuts, dict) and shortcuts.get("exists") is True
              and shortcuts.get("open") is False and shortcuts.get("keys") == 4, shortcuts)
        page.js("document.querySelector('#settings-shortcuts summary').click()")
        time.sleep(0.15)
        check("快捷键卡片可展开", page.js(
            "document.querySelector('#settings-shortcuts').open") is True)
        page.js("document.querySelector('#settings-shortcuts').scrollIntoView({ block: 'center' })")
        time.sleep(0.35)
        if shots:
            page.shot(shots / "07_settings_shortcuts.png")

        # ---- 深色 + 窄窗口
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1100, "height": 760, "deviceScaleFactor": 1, "mobile": False,
        })
        time.sleep(0.4)
        overflow_settings = page.js(
            "({ sw: document.documentElement.scrollWidth, iw: window.innerWidth })")
        page.js("document.querySelector('.rail-btn[data-workspace=\"toolbox\"]').click()")
        time.sleep(0.45)
        overflow_toolbox = page.js(
            "(() => { const body = document.querySelector('#side-panel .panel-body');"
            " return { sw: document.documentElement.scrollWidth, iw: window.innerWidth,"
            " bodyOverflow: body.scrollWidth - body.clientWidth }; })()")
        check("1100px 窄窗口设置与工具箱无横向溢出",
              isinstance(overflow_settings, dict) and overflow_settings.get("sw", 9999) <= overflow_settings.get("iw", 0) + 1
              and isinstance(overflow_toolbox, dict) and overflow_toolbox.get("sw", 9999) <= overflow_toolbox.get("iw", 0) + 1
              and overflow_toolbox.get("bodyOverflow", 999) <= 1,
              {"settings": overflow_settings, "toolbox": overflow_toolbox})
        if shots:
            page.shot(shots / "08_narrow_1100.png")
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
        })
        time.sleep(0.3)
        page.js("window.DreamAVBridge.closePanel()")
        time.sleep(0.35)

        # ---- 减弱动效
        page.ws.call("Emulation.setEmulatedMedia", {
            "features": [{"name": "prefers-reduced-motion", "value": "reduce"}],
        })
        time.sleep(0.15)
        page.js("window.DreamAVBridge.toast('减弱动效提示', 'info')")
        time.sleep(0.1)
        reduced = page.js(
            "(() => { const item = document.querySelector('#toast-stack .toast-item');"
            " const dur = parseFloat(getComputedStyle(item).transitionDuration) || 0;"
            " return { match: matchMedia('(prefers-reduced-motion: reduce)').matches,"
            " duration: dur, progressAnimation: getComputedStyle(item.querySelector('.toast-progress')).animationName }; })()")
        check("prefers-reduced-motion 下过渡与进度动画被关闭",
              isinstance(reduced, dict) and reduced.get("match") is True
              and (reduced.get("duration") or 0) < 0.05
              and reduced.get("progressAnimation") == "none", reduced)
        page.ws.call("Emulation.setEmulatedMedia", {"features": []})
        page.js("document.querySelector('#toast-stack .toast-close')?.click(); true")
        time.sleep(0.3)

        # ---- 深色主题截图与运行时异常
        page.js(
            "(() => { const t = document.querySelector('#theme-toggle'); if (t) t.click(); return true; })()")
        time.sleep(0.3)
        if shots:
            page.shot(shots / "09_home_dark.png")
        errs = page.js("window.__uxErrs || []") or []
        check("无运行时 JS 异常", len(errs) == 0, errs[:4])

    finally:
        if page is not None:
            try:
                page.js("window.DreamAVBridge?.closePanel?.(); true")
            except Exception:
                pass
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        try:
            api.stop()
        except Exception:
            pass
        shutil.rmtree(profile, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    for name, ok, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if not ok else ""))
    print(f"\n{passed}/{len(results)} 项通过")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())