"""界面美化 5.0 验收截图：新版功能面板 + 首次向导（含 AI 配置步骤）。

用法：
  .venv\\Scripts\\python.exe tools\\ui_review_round.py --out data\\reports\\ui_polish5
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools.ui_smoke import _Page, _WS, _devtools_target, _find_edge  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT / "data" / "reports" / "ui_polish5"))
    parser.add_argument("--port", type=int, default=9388)
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    ai_cfg = ROOT / "data" / "guard" / "ai_config.json"
    ai_cfg_backup = ai_cfg.read_bytes() if ai_cfg.exists() else None
    # 测试「首次配置」体验：临时移除已有 AI 配置，结束后恢复
    if ai_cfg.exists():
        ai_cfg.unlink()

    from dreamav.gui_web.server import ApiServer

    api_server = ApiServer(port=0)
    base = api_server.start()
    launch_url = api_server.launch_url
    edge = _find_edge()
    profile = (ROOT / "data" / "tmp" / "edgeprof_review5").resolve()
    if profile.exists():
        shutil.rmtree(profile, ignore_errors=True)
    proc = subprocess.Popen([
        edge, "--headless=new", "--disable-gpu", "--hide-scrollbars",
        "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
        "--disable-backgrounding-occluded-windows",
        f"--remote-debugging-port={args.port}", f"--user-data-dir={profile}",
        "--window-size=1440,1000", "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    report: dict = {"errors": [], "checks": {}}
    try:
        page = _Page(_WS(_devtools_target(args.port)))
        page.ws.sock.settimeout(120)  # 软件渲染下 backdrop-filter 截屏偶尔较慢
        page.ws.call("Page.enable")
        page.ws.call("Runtime.enable")
        page.ws.call("Page.navigate", {"url": launch_url.replace("#", "?fresh=1#")})
        page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=90)
        time.sleep(0.8)
        report["checks"]["r0_session_len"] = page.js("(sessionStorage.getItem('dreamav.r0.session') || '').length")
        page.js("document.querySelectorAll('.desktop-alert').forEach((el) => el.remove())")
        page.js("(() => { const s = document.createElement('style'); s.id = '__review-noanim';"
                " s.textContent = '*,*::before,*::after{animation:none!important;transition:none!important;}';"
                " document.head.appendChild(s); return true; })()")

        def shot(name: str):
            page.shot(out / f"{name}.png")

        # 无头 Edge 按需出帧，CSS 动画/过渡可能停在中间态；验收页统一压缩到终态（仅测试注入，不改产品样式）
        finish_anims = "(() => true)()"
        panel_loaded = ("(() => { const v = document.querySelector('.panel-view:not([hidden])');"
                        " if (!v) return false; return !/读取中|正在读取|加载中/.test(v.innerText || ''); })()")

        # 打开首次向导（首次启动会自动弹出；测试环境下若已跳过则点「重新打开」）
        if page.js("document.querySelector('#setup-wizard')?.hidden === true"):
            page.js("document.querySelector('#reopen-guide')?.click()")
        ok_wizard = page.wait_for(
            "!!(document.querySelector('#setup-wizard') && !document.querySelector('#setup-wizard').hidden"
            " && document.querySelector('#wizard-steps .wizard-step-item'))", timeout=25)
        report["checks"]["wizard_open"] = bool(ok_wizard)
        time.sleep(0.5)
        page.js("window.__dreamavSetTheme && window.__dreamavSetTheme('light')")
        page.js("document.querySelector('input[name=\"wizard-theme\"][value=\"light\"]')?.click()")
        time.sleep(0.4)
        shot("wizard_welcome_light")
        report["checks"]["welcome_scroll"] = page.js("(() => { const b = document.querySelector('#wizard-body'); return { c: b.clientHeight, s: b.scrollHeight }; })()")
        report["checks"]["wizard_side_steps"] = page.js("document.querySelectorAll('#wizard-steps .wizard-step-item').length")

        # 向导：AI 配置步骤（浅色）
        page.js("window.__dreamavWizardGo(5)")
        ok_ai = page.wait_for("!!(document.querySelector('#wizard-ai-base-url') && document.querySelectorAll('.wizard-ai-provider').length >= 4)", timeout=15)
        report["checks"]["ai_step_render"] = bool(ok_ai)
        time.sleep(0.45)
        shot("wizard_ai_light")
        report["checks"]["ai_body_scroll"] = page.js("(() => { const b = document.querySelector('#wizard-body'); return { c: b.clientHeight, s: b.scrollHeight }; })()")
        report["checks"]["ai_next_label"] = page.js("document.querySelector('#wizard-next')?.textContent || ''")
        report["checks"]["ai_status_text"] = (page.js("document.querySelector('#wizard-ai-status')?.textContent || ''") or "").strip()
        # 测试连接：缺 Key 的内联校验
        page.js("document.querySelector('#wizard-ai-test-btn').click()")
        time.sleep(0.35)
        report["checks"]["ai_test_validation"] = (page.js("document.querySelector('#wizard-ai-test-result')?.textContent || ''") or "").strip()
        # 切到 DeepSeek 预设，看字段联动
        page.js("document.querySelector('input[name=\"wizard-ai-provider\"][value=\"deepseek\"]').click()")
        time.sleep(0.25)
        report["checks"]["deepseek_base"] = page.js("document.querySelector('#wizard-ai-base-url')?.value || ''")
        report["checks"]["deepseek_model"] = page.js("document.querySelector('#wizard-ai-model')?.value || ''")
        # 校验：没有 API Key 点下一步提示
        page.js("document.querySelector('#wizard-next').click()")
        time.sleep(0.45)
        report["checks"]["missing_key_error"] = (page.js("document.querySelector('#wizard-error')?.textContent || ''") or "").strip()
        page.js("window.__dreamavWizardGo(5)")
        time.sleep(0.3)
        # 深色主题下 AI 步骤
        page.js("window.__dreamavSetTheme && window.__dreamavSetTheme('dark')")
        time.sleep(0.45)
        shot("wizard_ai_dark")
        report["checks"]["ai_body_scroll_dark"] = page.js("(() => { const b = document.querySelector('#wizard-body'); return { c: b.clientHeight, s: b.scrollHeight }; })()")
        page.js("window.__dreamavSetTheme && window.__dreamavSetTheme('light')")
        time.sleep(0.35)

        # 完成页摘要（未配置状态）
        page.js("window.__dreamavWizardGo(6)")
        page.wait_for("document.querySelectorAll('.wizard-summary-row').length >= 7", timeout=10)
        time.sleep(0.35)
        shot("wizard_done_light")
        report["checks"]["done_rows"] = page.js("document.querySelectorAll('.wizard-summary-row').length")
        report["checks"]["done_ai_value"] = page.js("document.querySelectorAll('.wizard-summary-row')[6]?.querySelector('.wizard-summary-value')?.textContent || ''")

        # 返回 AI 步骤，选 Ollama 本地（无需 Key）保存并继续，验证保存链路与摘要
        page.js("document.querySelectorAll('.wizard-summary-row')[6]?.querySelector('[data-wizard-goto]')?.click()")
        page.wait_for("!!document.querySelector('#wizard-ai-base-url')", timeout=10)
        time.sleep(0.3)
        page.js("document.querySelector('input[name=\"wizard-ai-provider\"][value=\"ollama\"]').click()")
        time.sleep(0.25)
        page.js("(() => { const el = document.querySelector('#wizard-ai-enabled'); if (el && !el.checked) el.click(); return true; })()")
        report["checks"]["ollama_base"] = page.js("document.querySelector('#wizard-ai-base-url')?.value || ''")
        report["checks"]["ollama_model"] = page.js("document.querySelector('#wizard-ai-model')?.value || ''")
        page.js("document.querySelector('#wizard-next').click()")
        saved_done = page.wait_for("!!(document.querySelectorAll('.wizard-summary-row').length >= 7 && document.querySelector('.wizard-done-hero'))", timeout=10)
        time.sleep(0.4)
        report["checks"]["ai_save_advanced"] = bool(saved_done)
        report["checks"]["done_ai_value_saved"] = page.js("document.querySelectorAll('.wizard-summary-row')[6]?.querySelector('.wizard-summary-value')?.textContent || ''")
        report["checks"]["done_error"] = (page.js("document.querySelector('#wizard-error')?.textContent || ''") or "").strip()
        shot("wizard_done_ai_saved")
        # 已配置状态回到 AI 步骤的样式
        page.js("window.__dreamavWizardGo(5)")
        time.sleep(0.35)
        report["checks"]["ai_status_saved"] = (page.js("document.querySelector('#wizard-ai-status')?.textContent || ''") or "").strip()
        shot("wizard_ai_saved")
        # 关闭向导
        page.js("document.querySelector('#wizard-close')?.click()")
        time.sleep(0.45)

        # 面板：安全体验中心 / 高级防护中心 / 网络控制 / 报告
        for panel, name in (("suite", "panel_suite_light"), ("advanced", "panel_advanced_light"), ("network", "panel_network_light"), ("reports", "panel_reports_light")):
            page.js(f"window.__dreamavOpenPanel && window.__dreamavOpenPanel('{panel}')")
            ok_loaded = page.wait_for(panel_loaded, timeout=15)
            report["checks"][f"{panel}_loaded"] = bool(ok_loaded)
            page.js(finish_anims)
            time.sleep(0.2)
            page.js("document.querySelectorAll('.desktop-alert').forEach((el) => el.remove())")
            page.js(finish_anims)
            shot(name)
            report["checks"][f"{panel}_overflow"] = page.js("(() => { const v = document.querySelector('.panel-view:not([hidden])'); if (!v) return null; return { scrollW: v.scrollWidth, clientW: v.clientWidth }; })()")

        # 弹窗（确认框）——不要 await 其 Promise；先强制一帧让淡入动画启动，再等稳定后截图
        page.js("(() => { window.__dreamavUiConfirm('清除 AI 密钥', '将从本机 AI 配置中移除已保存的 API Key，接口地址与模型保持不变。确认清除？', '清除密钥', true); return true; })()")
        time.sleep(0.35)
        # 无头模式下 rAF / transition 可能不推进：主动补上 is-open 并关闭过渡，仅用于稳定截图
        page.js("(() => { const ov = document.querySelector('.confirm-overlay'); const card = document.querySelector('.confirm-card'); if (!ov) return false; ov.classList.add('is-open'); ov.style.transition = 'none'; ov.style.opacity = '1'; if (card) { card.style.transition = 'none'; card.style.opacity = '1'; card.style.transform = 'none'; } return true; })()")
        time.sleep(0.35)
        page.js(finish_anims)
        time.sleep(0.15)
        page.js(finish_anims)
        report["checks"]["confirm_overlay_opacity"] = page.js("getComputedStyle(document.querySelector('.confirm-overlay')).opacity")
        report["checks"]["confirm_card_width"] = page.js("Math.round(document.querySelector('.confirm-card')?.getBoundingClientRect().width || 0)")
        shot("confirm_light")
        page.js("document.querySelector('.confirm-overlay .confirm-actions .btn-ghost')?.click()")
        time.sleep(1.2)
        report["checks"]["confirm_overlay_removed"] = page.js("!document.querySelector('.confirm-overlay')")

        # 深色面板抽样
        page.js("window.__dreamavSetTheme && window.__dreamavSetTheme('dark')")
        time.sleep(0.4)
        page.js("window.__dreamavOpenPanel && window.__dreamavOpenPanel('suite')")
        page.wait_for(panel_loaded, timeout=15)
        page.js(finish_anims)
        time.sleep(0.25)
        page.js("document.querySelectorAll('.desktop-alert').forEach((el) => el.remove())")
        page.js(finish_anims)
        shot("panel_suite_dark")
        page.js("window.__dreamavOpenPanel && window.__dreamavOpenPanel('advanced')")
        page.wait_for(panel_loaded, timeout=15)
        page.js(finish_anims)
        time.sleep(0.25)
        page.js("document.querySelectorAll('.desktop-alert').forEach((el) => el.remove())")
        page.js(finish_anims)
        shot("panel_advanced_dark")
        page.js("window.__dreamavOpenPanel && window.__dreamavOpenPanel('network')")
        page.wait_for(panel_loaded, timeout=15)
        page.js(finish_anims)
        time.sleep(0.25)
        page.js("document.querySelectorAll('.desktop-alert').forEach((el) => el.remove())")
        page.js(finish_anims)
        shot("panel_network_dark")
        page.js("window.__dreamavSetTheme && window.__dreamavSetTheme('light')")
        time.sleep(0.35)

        # 首页（openPanel('scan') 关闭当前侧栏面板，回到扫描主界面）
        page.js("window.__dreamavOpenPanel && window.__dreamavOpenPanel('scan')")
        time.sleep(0.6)
        page.js("document.querySelectorAll('.desktop-alert').forEach((el) => el.remove())")
        page.js(finish_anims)
        time.sleep(0.15)
        shot("home_light")
    except Exception as exc:  # noqa: BLE001
        report["errors"].append(f"{type(exc).__name__}: {exc}")
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=8)
        except Exception:  # noqa: BLE001
            proc.kill()
        try:
            api_server.stop()
        except Exception:  # noqa: BLE001
            pass
        shutil.rmtree(profile, ignore_errors=True)
        # 还原测试前的 AI 配置
        if ai_cfg_backup is None:
            if ai_cfg.exists():
                ai_cfg.unlink()
        else:
            ai_cfg.write_bytes(ai_cfg_backup)
    (out / "review_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if not report["errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())