"""DreamAV 0.49.0 界面减法层（Clarity）无头验收。

检查重点：
  1. 左侧仅 5 个一级入口，首页默认 3 张概览卡；
  2. 标准 / 专家模式切换与记忆，专家模式自动展开折叠区；
  3. 主动防御立即按页签收敛卡片、低频状态折叠、高级选项折叠、切页段条紧凑；
  4. 工具箱搜索、折叠分组与子页返回；
  5. 高级防护 / 安全体验中心页内标签；
  6. 日志与报告 / 设置与关于工作区页签及持久化；
  7. Alt+1..5 切换与无运行时 JS 异常。

运行：.venv\\Scripts\\python.exe tools\\ui_clarity_check.py [--shots <目录>]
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
    parser.add_argument("--port", type=int, default=0)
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

    api = ApiServer(port=args.port)
    api.start()
    port = 9371
    profile = Path(tempfile.mkdtemp(prefix="dreamav_clarity_edge_"))
    proc = None
    page: _Page | None = None
    try:
        proc = subprocess.Popen(
            [
                _find_edge(), "--headless=new", "--disable-gpu", "--hide-scrollbars",
                f"--remote-debugging-port={port}", f"--user-data-dir={profile}",
                "--window-size=1440,1000", "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        page = _Page(_WS(_devtools_target(port)))
        page.ws.call("Runtime.enable")
        page.ws.call("Page.enable")
        page.ws.call("Page.addScriptToEvaluateOnNewDocument", {
            "source": (
                "window.__clarityErrs = [];"
                "window.addEventListener('error', e => window.__clarityErrs.push('ERR ' + e.message));"
                "window.addEventListener('unhandledrejection', e => window.__clarityErrs.push("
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

        # ---- 首页与 5 入口
        rails = page.js("[...document.querySelectorAll('.rail-btn')].map(b => b.dataset.workspace)")
        check("左侧仅 5 个一级入口", rails == ["scan", "guard", "toolbox", "logs", "settings"], rails)
        check("标准模式入口提示", page.js(
            "document.querySelector('.rail-btn[data-workspace=\"toolbox\"]')?.dataset.tip || ''") == "工具箱 (Alt+3)")
        check("首页标准模式隐藏引擎概览第 4 卡", page.js(
            "[...document.querySelectorAll('#security-overview .overview-item')]"
            ".filter(e => e.offsetParent !== null).length") == 3)
        check("首页标准模式隐藏旧窗口菜单", page.js(
            "getComputedStyle(document.querySelector('.topbar-menu')).display") == "none")
        if shots:
            page.shot(shots / "01_home_standard.png")

        # ---- 主动防御：立即收敛 + 折叠
        page.js("document.querySelector('.rail-btn[data-workspace=\"guard\"]').click()")
        time.sleep(0.35)
        immediate = page.js(
            "[...document.querySelectorAll('.panel-view[data-view=\"guard\"] > .panel-card')]"
            ".filter(c => !c.hidden).map(c => c.id)")
        check("主动防御立即可见仅概览卡片", set(immediate or []) <= {
            "onboarding-card", "guard-health-card", "guard-policy-card",
            "guard-pending-card", "guard-events-card"}, immediate)
        page.wait_for("localStorage.getItem('dreamav.guardTab.v1') === 'overview'", timeout=40)
        time.sleep(0.45)
        check("主动防御分段条紧凑", 250 < page.js(
            "document.querySelector('[data-view=\"guard\"] .subtabs').getBoundingClientRect().width") < 600)
        visual_order = page.js(
            "[...document.querySelectorAll('[data-view=\"guard\"] > .panel-card')]"
            ".filter(c => c.offsetParent !== null)"
            ".sort((a, b) => a.getBoundingClientRect().top - b.getBoundingClientRect().top)"
            ".map(c => c.id).slice(0, 2)")
        check("主动防御概览卡片顺序", visual_order == ["guard-health-card", "guard-policy-card"], visual_order)
        check("低频状态与访问保护默认折叠", page.js(
            "(() => { const m = document.querySelector('#guard-more');"
            " return !m.hidden && !m.classList.contains('is-open')"
            " && m.querySelector('#guard-more-body').getBoundingClientRect().height === 0; })()") is True)
        check("防护策略高级选项默认折叠", page.js(
            "getComputedStyle(document.querySelector('#guard-advanced-options')).display") == "none")
        guard_scroll_h = page.js("document.querySelector('#side-panel .panel-body').scrollHeight")
        check("主动防御概览滚动高度收敛", isinstance(guard_scroll_h, (int, float)) and guard_scroll_h < 4000,
              guard_scroll_h)
        if shots:
            page.shot(shots / "02_guard_overview.png")
        page.js("document.querySelector('#guard-advanced-toggle').click();"
                "document.querySelector('#guard-more-toggle').click()")
        time.sleep(0.25)
        check("点击后展开高级选项与更多状态", page.js(
            "(() => getComputedStyle(document.querySelector('#guard-advanced-options')).display === 'flex'"
            " && document.querySelector('#guard-more').classList.contains('is-open')"
            " && document.querySelector('#guard-more-body').getBoundingClientRect().height > 20)()") is True)
        if shots:
            page.shot(shots / "03_guard_expanded.png")

        page.js("document.querySelector('[data-guard-tab=\"defense\"]').click()")
        time.sleep(0.25)
        defense_cards = page.js(
            "[...document.querySelectorAll('.panel-view[data-view=\"guard\"] > .panel-card')]"
            ".filter(c => c.offsetParent !== null).map(c => c.id)")
        check("病毒防御分区仅 3 卡", defense_cards == ["amsi-card", "memory-card", "enhanced-defense-card"],
              defense_cards)
        check("切分区滚动归顶", page.js(
            "document.querySelector('#side-panel .panel-body').scrollTop") == 0)
        page.js("document.querySelector('[data-guard-tab=\"rules\"]').click()")
        time.sleep(0.2)
        rules_cards = page.js(
            "[...document.querySelectorAll('.panel-view[data-view=\"guard\"] > .panel-card')]"
            ".filter(c => c.offsetParent !== null).map(c => c.id)")
        check("规则中心含增强规则工作台", "rule-studio-card" in (rules_cards or []), rules_cards)

        # ---- 工具箱：搜索 / 折叠 / 子页返回
        page.js("document.querySelector('.rail-btn[data-workspace=\"toolbox\"]').click()")
        time.sleep(0.35)
        check("工具箱仅显示工具箱视图", page.js(
            "[...document.querySelectorAll('.panel-view')]"
            ".filter(v => v.offsetParent !== null).map(v => v.dataset.view)") == ["toolbox"])
        check("工具箱 13 个入口且默认收起低频组", page.js(
            "(() => { const links = [...document.querySelectorAll('.tool-link')]"
            ".filter(e => e.offsetParent !== null).length;"
            " const folds = [...document.querySelectorAll('.tool-group-fold')].map(d => d.open);"
            " return links === 13 && folds.every(x => x === false); })()") is True)
        page.js("(() => { const s = document.querySelector('#toolbox-search');"
                " s.value = '启动项'; s.dispatchEvent(new Event('input', {bubbles:true})); })()")
        time.sleep(0.2)
        check("工具箱搜索定位启动项", page.js(
            "[...document.querySelectorAll('.tool-link')]"
            ".filter(e => e.offsetParent !== null).map(e => e.dataset.toolboxTarget)") == ["startup"])
        if shots:
            page.shot(shots / "04_toolbox_search.png")
        page.js("document.querySelector('#toolbox-search-clear').click()")
        time.sleep(0.15)
        page.js("document.querySelector('[data-toolbox-target=\"suite\"]').click()")
        time.sleep(0.45)
        check("工具箱子页显示返回栏", page.js(
            "document.querySelector('#workspace-bar .ws-back')?.textContent || ''").startswith("← 返回工具箱"))
        check("安全体验中心按标签隐藏卡片", page.js(
            "(() => { const vis = [...document.querySelectorAll('.panel-view[data-view=\"suite\"] "
            "> .panel-card')].filter(c => c.offsetParent !== null).map(c => c.id);"
            " return vis.length === 4 && !vis.includes('suite-vault-card'); })()") is True)
        page.js("document.querySelector('[data-suite-tab=\"privacy\"]').click()")
        time.sleep(0.2)
        check("安全体验中心切到数据与隐私", page.js(
            "[...document.querySelectorAll('.panel-view[data-view=\"suite\"] > .panel-card')]"
            ".filter(c => c.offsetParent !== null).map(c => c.id).includes('suite-vault-card')") is True)
        page.js("document.querySelector('[data-workspace-back=\"toolbox\"]').click()")
        time.sleep(0.35)
        check("返回工具箱", page.js("window.__dreamavCurrentPanel()") == "toolbox")

        page.js("document.querySelector('[data-toolbox-target=\"advanced\"]').click()")
        page.wait_for("document.querySelector('#adv-overview-pill')?.textContent !== '读取中…'", timeout=45)
        time.sleep(0.35)
        check("高级防护常用页签仅 3 张领域卡", page.js(
            "[...document.querySelectorAll('#adv-cards .adv-card')]"
            ".filter(c => !c.hidden).map(c => c.dataset.domain)") == ["install", "exec", "zerotrust"])
        check("高级防护能力自检默认收起", page.js(
            "document.querySelector('#adv-checklist').offsetParent === null") is True)
        page.js("document.querySelector('#adv-overview-toggle').click()")
        time.sleep(0.2)
        check("高级防护能力自检可展开", page.js(
            "document.querySelector('#adv-checklist').offsetParent !== null") is True)
        page.js("document.querySelector('[data-adv-tab=\"ui\"]').click()")
        time.sleep(0.25)
        check("界面语言页签只留多语言卡", page.js(
            "(() => { const vis = [...document.querySelectorAll('#adv-cards .adv-card')]"
            ".filter(c => !c.hidden).map(c => c.dataset.domain);"
            " return vis.length === 1 && vis[0] === 'i18n'"
            " && document.querySelector('#adv-overview-card').hidden; })()") is True)
        if shots:
            page.shot(shots / "05_advanced_ui_tab.png")

        # ---- 设置与关于：模式、主题、AI 卡片
        page.js("document.querySelector('.rail-btn[data-workspace=\"settings\"]').click()")
        time.sleep(0.45)
        check("设置与关于三个工作区页签", page.js(
            "[...document.querySelectorAll('#workspace-bar .ws-tab')].map(b => b.textContent.trim())") ==
            ["常规", "AI 配置助手", "关于"])
        check("设置页 eyebrow 不重复", page.js(
            "document.querySelector('#panel-eyebrow').textContent") == "DreamAV")
        page.js("document.querySelector('[data-theme-set=\"dark\"]').click()")
        time.sleep(0.25)
        check("设置页可切换深色主题并高亮", page.js(
            "document.documentElement.dataset.theme === 'dark'"
            " && document.querySelector('[data-theme-set=\"dark\"]').classList.contains('is-active')") is True)
        page.js("document.querySelector('[data-theme-set=\"light\"]').click()")
        time.sleep(0.2)
        page.js("document.querySelector('[data-ui-mode-set=\"expert\"]').click()")
        time.sleep(0.25)
        check("切换专家模式并写入偏好", page.js(
            "document.documentElement.dataset.uiMode === 'expert'"
            " && localStorage.getItem('dreamav.uiMode.v1') === 'expert'") is True)
        page.js("document.querySelector('.rail-btn[data-workspace=\"guard\"]').click()")
        time.sleep(0.45)
        page.js("document.querySelector('[data-guard-tab=\"overview\"]').click()")
        time.sleep(0.25)
        expert_state = page.js(
            "(() => ({moreBody: document.querySelector('#guard-more-body').offsetParent !== null,"
            " moreToggle: document.querySelector('#guard-more-toggle').offsetParent !== null,"
            " extraDisplay: getComputedStyle(document.querySelector('#guard-advanced-options')).display,"
            " reveal: document.querySelector('#guard-advanced-toggle').offsetParent !== null,"
            " panel: window.__dreamavCurrentPanel(),"
            " views: [...document.querySelectorAll('.panel-view')].filter(v => v.offsetParent !== null).map(v => v.dataset.view),"
            " cards: [...document.querySelectorAll('.panel-view[data-view=\"guard\"] > .panel-card')].filter(c => c.offsetParent !== null).map(c => c.id)}))()")
        check("专家模式自动展开全部折叠区",
              expert_state.get("moreBody") is True and expert_state.get("moreToggle") is False
              and expert_state.get("extraDisplay") == "flex" and expert_state.get("reveal") is False,
              expert_state)
        if shots:
            page.shot(shots / "06_guard_expert.png")
        page.js("document.querySelector('.rail-btn[data-workspace=\"settings\"]').click()")
        time.sleep(0.35)
        page.js("document.querySelector('[data-ui-mode-set=\"standard\"]').click()")
        time.sleep(0.2)
        page.js("document.querySelector('[data-workspace-tab=\"settings-ai\"]').click()")
        time.sleep(0.35)
        check("AI 配置助手归位到独立工作区页签", page.js(
            "window.__dreamavCurrentPanel() === 'settings-ai'"
            " && document.querySelector('#ai-assistant-card').parentElement.dataset.view === 'settings-ai'") is True)
        page.js("document.querySelector('[data-workspace-tab=\"about\"]').click()")
        time.sleep(0.35)
        check("关于页可打开", page.js(
            "(() => { const v = document.querySelector('[data-view=\"about\"]');"
            " return !!v && !v.hidden; })()") is True)
        if shots:
            page.shot(shots / "07_settings_about.png")

        # ---- 日志与报告：页签记忆 + Alt 快捷键
        page.js("document.querySelector('.rail-btn[data-workspace=\"logs\"]').click()")
        time.sleep(0.45)
        check("日志与报告四个工作区页签", page.js(
            "[...document.querySelectorAll('#workspace-bar .ws-tab')].map(b => b.textContent.trim())") ==
            ["日志中心", "时间线", "报告", "计划与历史"])
        page.js("document.querySelector('[data-workspace-tab=\"timeline\"]').click()")
        time.sleep(0.6)
        page.js("document.querySelector('.rail-btn[data-workspace=\"scan\"]').click()")
        time.sleep(0.25)
        page.js("document.querySelector('.rail-btn[data-workspace=\"logs\"]').click()")
        time.sleep(0.4)
        check("日志工作区记住上次时间线页签", page.js(
            "window.__dreamavCurrentPanel() === 'timeline'") is True)
        if shots:
            page.shot(shots / "08_logs_timeline.png")

        page.js("document.querySelector('.rail-btn[data-workspace=\"scan\"]').click()")
        time.sleep(0.2)
        page.js("document.dispatchEvent(new KeyboardEvent('keydown', {key:'2', altKey:true, bubbles:true}))")
        time.sleep(0.35)
        check("Alt+2 打开主动防御", page.js(
            "window.__dreamavCurrentPanel() === 'guard'"
            " && document.querySelector('.rail-btn[data-workspace=\"guard\"]').classList.contains('is-active')") is True)
        page.js("document.dispatchEvent(new KeyboardEvent('keydown', {key:'3', altKey:true, bubbles:true}))")
        time.sleep(0.3)
        check("Alt+3 打开工具箱", page.js("window.__dreamavCurrentPanel()") == "toolbox")
        page.js("document.dispatchEvent(new KeyboardEvent('keydown', {key:'5', altKey:true, bubbles:true}))")
        time.sleep(0.3)
        check("Alt+5 打开设置与关于", page.js(
            "window.__dreamavCurrentPanel() === 'settings' || window.__dreamavCurrentPanel() === 'settings-ai'"
            " || window.__dreamavCurrentPanel() === 'about'") is True)
        page.js("document.dispatchEvent(new KeyboardEvent('keydown', {key:'1', altKey:true, bubbles:true}))")
        time.sleep(0.25)
        check("Alt+1 返回安全扫描主页", page.js(
            "window.__dreamavCurrentPanel() === null"
            " && !document.querySelector('#side-panel').classList.contains('is-open')") is True)
        if shots:
            page.shot(shots / "09_home_after.png")

        errs = page.js("window.__clarityErrs || []") or []
        check("无运行时 JS 异常", len(errs) == 0, errs)

        page.ws.call("Page.navigate", {"url": "about:blank"})
        time.sleep(0.4)
    finally:
        if page is not None:
            try:
                page.ws.sock.close()
            except Exception:
                pass
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except Exception:
                proc.kill()
        try:
            api.stop()
        except Exception:
            pass
        shutil.rmtree(profile, ignore_errors=True)

    for name, ok, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f" -> {detail}"))
    print(f"\n{len(results) - len(failures)}/{len(results)} 项通过")
    if failures:
        print("失败项：")
        for item in failures:
            print(" -", item)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())