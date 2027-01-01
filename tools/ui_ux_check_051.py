"""DreamAV 0.51.0 连续性与反馈体验无头验收。

检查重点：
  1. 最近扫描路径：添加后写入偏好、移除目标后显示最近路径、重载后仍保留、一键复用、清除记录；
  2. 全局慢请求进度条：慢请求超过延迟阈值时出现，请求完成后自动消失；
  3. 主扫描页 / 详情抽屉回到顶部按钮，以及侧面板回到顶部后焦点回到标题；
  4. 本地服务断线守护：断线提示、手动重试失败提示、恢复后自动刷新；
  5. 0.51.0 资源加载与零运行时 JS 异常。

运行：.venv\\Scripts\\python.exe tools\\ui_ux_check_051.py [--shots <目录>] [--port 9382]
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

TEST_PATH = r"C:\Windows\System32\notepad.exe"
TEST_PATH2 = r"C:\Windows\System32\where.exe"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots", default="")
    parser.add_argument("--port", type=int, default=9382)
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
    profile = Path(tempfile.mkdtemp(prefix="dreamav_ux051_edge_"))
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
                "window.__netPending = 0; window.__netLastDone = performance.now();"
                "const __netTrackedFetch = window.fetch.bind(window);"
                "window.fetch = (...a) => {"
                "  window.__netPending += 1;"
                "  let __p;"
                "  try { __p = __netTrackedFetch(...a); }"
                "  catch (e) { window.__netPending = Math.max(0, window.__netPending - 1); return Promise.reject(e); }"
                "  return __p.finally(() => { window.__netPending = Math.max(0, window.__netPending - 1);"
                "    window.__netLastDone = performance.now(); });"
                "};"
            )
        })
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
        })

        def wait_app(timeout: int = 90) -> None:
            page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=timeout)
            page.wait_for("window.DreamAVBridge?.state?.connected === true", timeout=30)
            time.sleep(0.45)

        page.ws.call("Page.navigate", {"url": api.launch_url})
        time.sleep(1.2)
        wait_app()

        # ---- 0.51 资源与初始状态
        initial = page.js(
            "(() => ({ version: window.DreamAVUx?.version,"
            " recent: Boolean(document.querySelector('#recent-paths')),"
            " recentHidden: document.querySelector('#recent-paths')?.hidden,"
            " viewTop: Boolean(document.querySelector('#view-backtop')),"
            " detailTop: Boolean(document.querySelector('#detail-backtop')),"
            " progress: Boolean(document.querySelector('#global-progress')),"
            " banner: Boolean(document.querySelector('#conn-banner')),"
            " bannerHidden: document.querySelector('#conn-banner')?.hidden,"
            " retryApi: typeof window.DreamAVUx?.retryConnection }))()")
        check("0.51 体验层资源与初始状态正确",
              isinstance(initial, dict) and initial.get("version") == "0.51.0"
              and initial.get("recent") is True and initial.get("recentHidden") is True
              and initial.get("viewTop") is True and initial.get("detailTop") is True
              and initial.get("progress") is True and initial.get("banner") is True
              and initial.get("bannerHidden") is True and initial.get("retryApi") == "function",
              initial)

        # ---- 最近扫描路径：添加 -> 记录 -> 移除后显示 -> 一键复用
        page.js("document.querySelector('.mode[data-mode=\"custom\"]').click()")
        page.wait_for("window.DreamAVBridge.state.mode === 'custom'", timeout=15)
        time.sleep(0.25)
        page.js(
            "(() => { const i = document.querySelector('#path-input');"
            f" i.value = {TEST_PATH!r}; i.dispatchEvent(new Event('input', {{ bubbles: true }}));"
            " document.querySelector('#add-path').click(); return true; })()")
        time.sleep(0.2)
        added = page.js(
            "(() => { const prefs = JSON.parse(localStorage.getItem('dreamav.prefs.v1') || '{}');"
            " return { chips: [...document.querySelectorAll('#target-chips .chip-path')].map(x => x.textContent),"
            " recentHidden: document.querySelector('#recent-paths')?.hidden,"
            " recentPaths: prefs.recentPaths || [] }; })()")
        check("添加自定义扫描路径后写入最近路径偏好",
              isinstance(added, dict) and any(TEST_PATH in (p or "") for p in added.get("chips") or [])
              and added.get("recentHidden") is True
              and added.get("recentPaths") == [TEST_PATH], added)
        page.js("document.querySelector('#target-chips .chip-remove').click()")
        time.sleep(0.2)
        recent_shown = page.js(
            "(() => { const box = document.querySelector('#recent-paths');"
            " const b = box?.querySelector('.ux-recent-path');"
            " return { hidden: box?.hidden, count: box?.querySelectorAll('.ux-recent-path').length,"
            " name: b?.querySelector('.ux-recent-name')?.textContent,"
            " dir: b?.querySelector('.ux-recent-dir')?.textContent,"
            " hasClear: Boolean(box?.querySelector('[data-recent-clear]')),"
            " title: b?.title || '' }; })()")
        check("移除目标后显示最近路径按钮（名称 + 目录）",
              isinstance(recent_shown, dict) and recent_shown.get("hidden") is False
              and recent_shown.get("count") == 1 and recent_shown.get("name") == "notepad.exe"
              and recent_shown.get("dir") == r"C:\Windows\System32"
              and recent_shown.get("hasClear") is True
              and TEST_PATH in (recent_shown.get("title") or ""), recent_shown)
        if shots:
            page.shot(shots / "01_recent_paths.png")

        # 重载后仍保留最近路径
        errs_first = page.js("window.__uxErrs || []") or []
        page.js("window.scrollTo(0, 0); location.reload(); true")
        time.sleep(1.0)
        wait_app()
        after_reload = page.js(
            "(() => { const box = document.querySelector('#recent-paths');"
            " const b = box?.querySelector('.ux-recent-path');"
            " return { mode: window.DreamAVBridge.state.mode, hidden: box?.hidden,"
            " count: box?.querySelectorAll('.ux-recent-path').length,"
            " name: b?.querySelector('.ux-recent-name')?.textContent }; })()")
        check("重载界面后最近路径仍保留并可显示",
              isinstance(after_reload, dict) and after_reload.get("mode") == "custom"
              and after_reload.get("hidden") is False and after_reload.get("count") == 1
              and after_reload.get("name") == "notepad.exe", after_reload)

        page.js("document.querySelector('#recent-paths .ux-recent-path').click()")
        time.sleep(0.2)
        reused = page.js(
            "(() => ({ chips: [...document.querySelectorAll('#target-chips .chip-path')].map(x => x.textContent),"
            " recentHidden: document.querySelector('#recent-paths')?.hidden,"
            " focus: document.activeElement?.id }))()")
        check("点击最近路径可一键加入扫描目标",
              isinstance(reused, dict) and any(TEST_PATH in (p or "") for p in reused.get("chips") or [])
              and reused.get("recentHidden") is True and reused.get("focus") == "path-input", reused)

        # 追加第二条并清除最近记录
        page.js("document.querySelector('#target-chips .chip-remove').click()")
        time.sleep(0.15)
        page.js(
            "(() => { const i = document.querySelector('#path-input');"
            f" i.value = {TEST_PATH2!r};"
            " document.querySelector('#add-path').click(); return true; })()")
        time.sleep(0.2)
        page.js("document.querySelectorAll('#target-chips .chip-remove').forEach(b => b.click()); true")
        time.sleep(0.2)
        order = page.js(
            "[...document.querySelectorAll('#recent-paths .ux-recent-name')].map(x => x.textContent)")
        check("最近路径按最近使用排序", order == ["where.exe", "notepad.exe"], order)
        page.js("document.querySelector('#recent-paths [data-recent-clear]').click()")
        time.sleep(0.2)
        cleared = page.js(
            "(() => { const p = JSON.parse(localStorage.getItem('dreamav.prefs.v1') || '{}');"
            " return { hidden: document.querySelector('#recent-paths')?.hidden,"
            " recentPaths: p.recentPaths || [], toast: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) }; })()")
        check("清除记录后隐藏最近路径并写回空偏好",
              isinstance(cleared, dict) and cleared.get("hidden") is True
              and cleared.get("recentPaths") == []
              and any("已清除最近路径记录" in t for t in cleared.get("toast") or []), cleared)
        page.js("document.querySelectorAll('#toast-stack .toast-close').forEach(b => b.click()); true")

        # 切换回快速扫描并关闭面板，准备主视图测试
        page.js("document.querySelector('.mode[data-mode=\"quick\"]').click()")
        page.wait_for("window.DreamAVBridge.state.mode === 'quick'", timeout=15)
        time.sleep(0.25)

        # ---- 全局慢请求进度条
        page.js(
            "(() => { window.__origFetch = window.fetch; window.__slowDone = false;"
            " window.fetch = (...a) => new Promise((resolve, reject) => {"
            "   setTimeout(() => window.__origFetch(...a).then(resolve, reject), 650);"
            " });"
            " window.DreamAVBridge.callApi('get_status').then(() => { window.__slowDone = true; }).catch(() => { window.__slowDone = true; });"
            " return true; })()")
        time.sleep(0.42)
        progress_active = page.js(
            "(() => { const p = document.querySelector('#global-progress');"
            " return { active: p.classList.contains('is-active'), aria: p.getAttribute('aria-hidden') }; })()")
        check("慢请求出现全局进度条",
              isinstance(progress_active, dict) and progress_active.get("active") is True
              and progress_active.get("aria") == "false", progress_active)
        if shots:
            page.shot(shots / "02_global_progress.png")
        page.wait_for("window.__slowDone === true", timeout=5)
        time.sleep(0.35)
        page.js("window.fetch = window.__origFetch; true")
        progress_idle = page.js(
            "(() => { const p = document.querySelector('#global-progress');"
            " return { active: p.classList.contains('is-active'), aria: p.getAttribute('aria-hidden') }; })()")
        check("请求完成后全局进度条隐藏",
              isinstance(progress_idle, dict) and progress_idle.get("active") is False
              and progress_idle.get("aria") == "true", progress_idle)
        page.js("document.querySelectorAll('#toast-stack .toast-close').forEach(b => b.click()); true")

        # ---- 主视图回到顶部与焦点
        page.js(
            "(() => { const v = document.querySelector('#view-scan');"
            " const sp = document.createElement('div'); sp.id = 'ux-view-spacer'; sp.style.height = '1600px';"
            " v.appendChild(sp); v.scrollTop = 900; v.dispatchEvent(new Event('scroll')); return v.scrollTop; })()")
        time.sleep(0.3)
        view_top = page.js(
            "(() => { const b = document.querySelector('#view-backtop'); const v = document.querySelector('#view-scan');"
            " return { scrollTop: v.scrollTop, visible: b.classList.contains('is-visible'), tabIndex: b.tabIndex,"
            " aria: b.getAttribute('aria-hidden') }; })()")
        check("主扫描页滚动后出现回到顶部按钮",
              isinstance(view_top, dict) and (view_top.get("scrollTop") or 0) > 360
              and view_top.get("visible") is True and view_top.get("tabIndex") == 0
              and view_top.get("aria") == "false", view_top)
        if shots:
            page.shot(shots / "03_view_backtop.png")
        page.js("document.querySelector('#view-backtop').click()")
        page.wait_for("(document.querySelector('#view-scan').scrollTop || 0) < 5", timeout=5)
        time.sleep(0.25)
        view_after = page.js(
            "(() => { const b = document.querySelector('#view-backtop');"
            " return { scrollTop: document.querySelector('#view-scan').scrollTop,"
            " visible: b.classList.contains('is-visible'), focus: document.activeElement?.id }; })()")
        check("点击主视图回到顶部后归零、隐藏并聚焦标题",
              isinstance(view_after, dict) and (view_after.get("scrollTop") or 0) < 5
              and view_after.get("visible") is False and view_after.get("focus") == "scan-title", view_after)
        page.js(
            "(() => { document.querySelector('#ux-view-spacer')?.remove();"
            " const v = document.querySelector('#view-scan'); v.scrollTop = 0; v.dispatchEvent(new Event('scroll')); return true; })()")
        time.sleep(0.2)

        # ---- 侧面板回到顶部后焦点回标题
        page.js("document.querySelector('.rail-btn[data-workspace=\"guard\"]').click()")
        page.wait_for("window.DreamAVBridge.state.panel === 'guard'", timeout=20)
        time.sleep(0.7)
        page.js(
            "(() => { const b = document.querySelector('#side-panel .panel-body');"
            " b.scrollTop = b.scrollHeight; b.dispatchEvent(new Event('scroll')); return b.scrollTop; })()")
        time.sleep(0.25)
        page.js("document.querySelector('#panel-backtop').click()")
        page.wait_for("(document.querySelector('#side-panel .panel-body').scrollTop || 0) < 5", timeout=5)
        time.sleep(0.2)
        panel_focus = page.js(
            "(() => ({ focus: document.activeElement?.id,"
            " visible: document.querySelector('#panel-backtop').classList.contains('is-visible'),"
            " viewVisible: document.querySelector('#view-backtop').classList.contains('is-visible') }))()")
        check("侧面板回到顶部后焦点回到面板标题",
              isinstance(panel_focus, dict) and panel_focus.get("focus") == "panel-title"
              and panel_focus.get("visible") is False and panel_focus.get("viewVisible") is False, panel_focus)
        page.js("document.querySelector('#panel-close').click()")
        time.sleep(0.35)

        # ---- 详情抽屉回到顶部（用隔离层直接验证滚动容器）
        page.js(
            "(() => { const d = document.querySelector('#detail'); const b = document.querySelector('#detail-body');"
            " const sp = document.createElement('div'); sp.id = 'ux-detail-spacer'; sp.style.height = '1600px';"
            " b.appendChild(sp); d.classList.add('is-open'); d.setAttribute('aria-hidden', 'false');"
            " b.scrollTop = 700; b.dispatchEvent(new Event('scroll')); return b.scrollTop; })()")
        time.sleep(0.3)
        detail_top = page.js(
            "(() => { const b = document.querySelector('#detail-backtop'); const body = document.querySelector('#detail-body');"
            " return { scrollTop: body.scrollTop, visible: b.classList.contains('is-visible'), tabIndex: b.tabIndex }; })()")
        check("详情抽屉滚动后出现回到顶部按钮",
              isinstance(detail_top, dict) and (detail_top.get("scrollTop") or 0) > 180
              and detail_top.get("visible") is True and detail_top.get("tabIndex") == 0, detail_top)
        if shots:
            page.shot(shots / "04_detail_backtop.png")
        page.js("document.querySelector('#detail-backtop').click()")
        page.wait_for("(document.querySelector('#detail-body').scrollTop || 0) < 5", timeout=5)
        time.sleep(0.25)
        detail_after = page.js(
            "(() => { const b = document.querySelector('#detail-backtop');"
            " return { scrollTop: document.querySelector('#detail-body').scrollTop,"
            " visible: b.classList.contains('is-visible'), focus: document.activeElement?.id }; })()")
        check("点击详情回到顶部后归零、隐藏并聚焦详情标题",
              isinstance(detail_after, dict) and (detail_after.get("scrollTop") or 0) < 5
              and detail_after.get("visible") is False and detail_after.get("focus") == "detail-title", detail_after)
        page.js(
            "(() => { document.querySelector('#ux-detail-spacer')?.remove();"
            " const d = document.querySelector('#detail'); const b = document.querySelector('#detail-body');"
            " b.scrollTop = 0; b.dispatchEvent(new Event('scroll'));"
            " d.classList.remove('is-open'); d.setAttribute('aria-hidden', 'true'); return true; })()")
        time.sleep(0.25)

        # ---- 本地服务断线守护：断线提示 -> 重试失败 -> 恢复刷新
        # 等后台定时探测刚完成后再注入断网，避免旧的在途请求在模拟断网期间返回造成误恢复。
        quiet = page.wait_for(
            "window.__netPending === 0 && (performance.now() - window.__netLastDone) < 150",
            timeout=6.0, interval=0.02)
        check("后台定时探测在网络模拟前已静默", bool(quiet))
        errs_before_conn = page.js("window.__uxErrs || []") or []
        page.js(
            "(() => { window.__origFetch2 = window.fetch; window.__connEvents = [];"
            " window.addEventListener('dreamav:connection', e => window.__connEvents.push("
            " [Math.round(performance.now()), Boolean(e.detail.online), Number(e.detail.failStreak || 0)]));"
            " window.fetch = () => Promise.reject(new TypeError('Failed to fetch'));"
            " window.DreamAVBridge.callApi('get_status').catch(() => {}); return true; })()")
        page.wait_for(
            "document.querySelector('#conn-banner')?.classList.contains('is-visible') === true",
            timeout=1.5, interval=0.05)
        offline = page.js(
            "(() => { const b = document.querySelector('#conn-banner'); const r = document.querySelector('#conn-retry');"
            " return { hidden: b.hidden, visible: b.classList.contains('is-visible'),"
            " text: document.querySelector('#conn-banner-text')?.textContent,"
            " retryHidden: r.hidden, retryText: r.textContent, retryDisabled: r.disabled }; })()")
        check("本地服务断线时显示提示与自动重试说明",
              isinstance(offline, dict) and offline.get("hidden") is False
              and offline.get("visible") is True
              and "连接已中断" in (offline.get("text") or "")
              and "自动重试" in (offline.get("text") or "")
              and offline.get("retryHidden") is False
              and offline.get("retryText") == "立即重试"
              and offline.get("retryDisabled") is False, offline)
        if shots:
            page.shot(shots / "05_connection_banner.png")

        page.js("document.querySelector('#conn-retry').click()")
        page.wait_for(
            "document.querySelector('#conn-banner-text')?.textContent.includes('第 1 次重试') === true"
            " && document.querySelector('#conn-retry')?.disabled === false",
            timeout=1.0, interval=0.05)
        retry_failed = page.js(
            "(() => { const r = document.querySelector('#conn-retry');"
            " return { text: document.querySelector('#conn-banner-text')?.textContent,"
            " retryText: r.textContent, retryDisabled: r.disabled }; })()")
        check("手动重试失败后提示次数并恢复可重试状态",
              isinstance(retry_failed, dict) and "第 1 次重试" in (retry_failed.get("text") or "")
              and "继续自动重试" in (retry_failed.get("text") or "")
              and retry_failed.get("retryText") == "立即重试"
              and retry_failed.get("retryDisabled") is False, retry_failed)

        page.js(
            "(() => { window.__uxOldDoc = 1; window.fetch = window.__origFetch2;"
            " document.querySelector('#conn-retry').click(); return true; })()")
        page.wait_for(
            "document.querySelector('#conn-banner')?.classList.contains('is-ok') === true",
            timeout=3.0, interval=0.1)
        time.sleep(0.15)
        recovered = page.js(
            "(() => ({ ok: document.querySelector('#conn-banner')?.classList.contains('is-ok'),"
            " text: document.querySelector('#conn-banner-text')?.textContent,"
            " toast: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent),"
            " retryDisabled: document.querySelector('#conn-retry')?.disabled,"
            " retryHidden: document.querySelector('#conn-retry')?.hidden,"
            " events: window.__connEvents || [] }))()")
        check("连接恢复后提示并准备自动刷新",
              isinstance(recovered, dict) and recovered.get("ok") is True
              and "连接已恢复" in (recovered.get("text") or "")
              and any("本地服务连接已恢复" in t for t in recovered.get("toast") or []), recovered)

        # 恢复后 900ms 自动刷新：等待旧文档标记消失且新文档已就绪
        reloaded = page.wait_for(
            "window.__uxOldDoc === undefined && window.DreamAVUx?.version === '0.51.0'"
            " && document.querySelector('#conn-banner')?.hidden === true"
            " && window.DreamAVBridge?.state?.connected === true",
            timeout=20.0, interval=0.2)
        after_recovery = page.js(
            "(() => ({ version: window.DreamAVUx?.version, bannerHidden: document.querySelector('#conn-banner')?.hidden,"
            " connected: window.DreamAVBridge?.state?.connected, errs: window.__uxErrs || [] }))()")
        check("恢复后页面自动重新加载并重新连接",
              bool(reloaded) and isinstance(after_recovery, dict)
              and after_recovery.get("version") == "0.51.0"
              and after_recovery.get("bannerHidden") is True
              and after_recovery.get("connected") is True, after_recovery)

        all_errors = list(errs_first) + list(errs_before_conn) + list(after_recovery.get("errs") or [])
        check("无运行时 JS 异常", len(all_errors) == 0, all_errors[:4])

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