"""全量面板美化验收：逐个打开侧栏面板，输出浅色/深色截图与基础检查。

用法：
  .venv\\Scripts\\python.exe tools\\ui_all_panels_review.py --out data\\reports\\ui_global_polish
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

PANELS = (
    "guard", "fileprotect", "trace", "suite", "advanced", "network",
    "quarantine", "trust", "startup", "urls", "timeline", "reports",
    "engines", "cobra", "sandbox", "schedule", "log", "about",
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT / "data" / "reports" / "ui_global_polish"))
    parser.add_argument("--port", type=int, default=9394)
    parser.add_argument("--only", default="")
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    panels = tuple(p.strip() for p in args.only.split(",") if p.strip()) or PANELS

    from dreamav.gui_web.server import ApiServer

    api_server = ApiServer(port=0)
    api_server.start()
    launch_url = api_server.launch_url
    edge = _find_edge()
    profile = (ROOT / "data" / "tmp" / "edgeprof_allpanels").resolve()
    if profile.exists():
        shutil.rmtree(profile, ignore_errors=True)
    proc = subprocess.Popen([
        edge, "--headless=new", "--disable-gpu", "--hide-scrollbars",
        "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
        "--disable-backgrounding-occluded-windows",
        f"--remote-debugging-port={args.port}", f"--user-data-dir={profile}",
        "--window-size=1440,1000", "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    report: dict = {"errors": [], "panels": {}}
    try:
        page = _Page(_WS(_devtools_target(args.port)))
        page.ws.sock.settimeout(120)
        page.ws.call("Page.enable")
        page.ws.call("Runtime.enable")
        page.ws.call("Page.navigate", {"url": launch_url.replace("#", "?fresh=1#")})
        page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=90)
        time.sleep(0.8)
        page.js("document.querySelectorAll('.desktop-alert').forEach((el) => el.remove())")
        page.js("(() => { const s = document.createElement('style'); s.id = '__review-noanim';"
                " s.textContent = '*,*::before,*::after{animation:none!important;transition:none!important;}';"
                " document.head.appendChild(s); return true; })()")
        # 关闭首次向导（如弹出）
        if page.js("document.querySelector('#setup-wizard')?.hidden === false"):
            page.js("document.querySelector('#wizard-close')?.click()")
            time.sleep(0.4)

        panel_loaded = ("(() => { const v = document.querySelector('.panel-view:not([hidden])');"
                        " if (!v) return false; return !/读取中|正在读取|加载中/.test(v.innerText || ''); })()")

        def clean():
            page.js("document.querySelectorAll('.desktop-alert').forEach((el) => el.remove())")

        def snap(name: str):
            clean()
            page.shot(out / f"{name}.png")

        for theme in ("light", "dark"):
            page.js(f"window.__dreamavSetTheme && window.__dreamavSetTheme('{theme}')")
            time.sleep(0.35)
            for panel in panels:
                info: dict = {}
                try:
                    page.js(f"window.__dreamavOpenPanel && window.__dreamavOpenPanel('{panel}')")
                    page.wait_for(panel_loaded, timeout=15)
                    time.sleep(0.55)
                    clean()
                    snap(f"{panel}_{theme}")
                    info = json.loads(page.js(
                        "JSON.stringify((() => { const v = document.querySelector('.panel-view:not([hidden])');"
                        " if (!v) return {};"
                        " const btn = [...document.querySelectorAll('.seg-btn,.tabs button,.tab-btn,.mode-tab,.subtab,.chip')];"
                        " const style = (el) => { const s = getComputedStyle(el); return { bg: s.backgroundColor, radius: s.borderRadius, shadow: s.boxShadow.slice(0, 60) }; };"
                        " return { view: v.dataset.view, title: document.getElementById('panel-title')?.textContent?.trim() || '',"
                        " viewW: v.clientWidth, viewScrollW: v.scrollWidth,"
                        " h: v.scrollHeight, cards: v.querySelectorAll('.card, .panel-card, .rp-card, .fp-card, .net-card, .guard-card, .adv-card').length,"
                        " buttons: v.querySelectorAll('button').length, inputs: v.querySelectorAll('input,textarea,select').length,"
                        " textLen: (v.innerText || '').length }; })())"
                    ))
                except Exception as exc:  # noqa: BLE001
                    info = {"error": f"{type(exc).__name__}: {exc}"}
                    report["errors"].append(f"{panel}/{theme}: {info['error']}")
                report["panels"][f"{panel}_{theme}"] = info
            # 首页
            page.js("window.__dreamavOpenPanel && window.__dreamavOpenPanel('scan')")
            time.sleep(0.55)
            clean()
            page.shot(out / f"home_{theme}.png")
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
    (out / "panels_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if not report["errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())