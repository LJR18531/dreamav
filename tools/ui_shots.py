"""界面截图工具：只打开页面并截取各视图，不做交互式回归。

用法：
  python tools/ui_shots.py --shots data/reports/ui_xxx
  python tools/ui_shots.py --shots data/reports/ui_xxx --views home,guard,timeline

依赖 Edge headless + 本地 Web API 服务（脚本自行启动）。
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools.ui_smoke import _Page, _WS, _devtools_target, _find_edge  # noqa: E402

VIEWS = ("home", "home-dark", "guard", "guard-rules", "guard-driver",
         "guard-network", "timeline", "trace", "quarantine", "trust", "log", "reports")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots", default=str(ROOT / "data" / "reports" / "ui_shots"))
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--views", default=",".join(VIEWS))
    parser.add_argument("--width", type=int, default=1440)
    parser.add_argument("--height", type=int, default=1000)
    args = parser.parse_args()

    shots = Path(args.shots).resolve()
    shots.mkdir(parents=True, exist_ok=True)
    views = [item.strip() for item in args.views.split(",") if item.strip()]

    from dreamav.gui_web.server import ApiServer

    server = ApiServer(port=args.port)
    base = server.start()
    edge = _find_edge()
    devtools_port = int(os.environ.get("DREAMAV_UI_SMOKE_PORT", "9361"))
    profile = Path(os.environ.get(
        "DREAMAV_UI_SMOKE_PROFILE",
        str(ROOT / "data" / "tmp" / "edgeprof_shots"),
    )).resolve()
    proc = subprocess.Popen([
        edge, "--headless=new", "--disable-gpu", "--hide-scrollbars",
        f"--remote-debugging-port={devtools_port}", f"--user-data-dir={profile}",
        f"--window-size={args.width},{args.height}", "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        page = _Page(_WS(_devtools_target(devtools_port)))
        page.ws.call("Page.enable")
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": args.width, "height": args.height,
            "deviceScaleFactor": 1, "mobile": False,
        })
        page.ws.call("Page.navigate", {"url": f"{base}?fresh=1#r0-session={server.session_token}"})
        page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=90)
        time.sleep(0.6)
        # 首次运行会弹出设置向导；截图前先跳过，避免遮住各个面板。
        page.js("(() => { const w = document.querySelector('#setup-wizard');"
                " const s = document.querySelector('#wizard-skip');"
                " if (w && !w.hidden && s) s.click(); })()")
        time.sleep(0.4)

        for view in views:
            if view == "home-dark":
                page.js("window.__dreamavSetTheme('dark')")
                time.sleep(0.5)
                page.shot(shots / "home_dark.png")
                page.js("window.__dreamavSetTheme('light')")
                time.sleep(0.4)
                continue
            if view == "home":
                page.js("document.querySelector('.rail-btn[data-workspace=\"scan\"]')?.click()")
            elif view.startswith("guard"):
                page.js("document.querySelector('.rail-btn[data-workspace=\"guard\"]')?.click()")
                time.sleep(1.2)
                tab = {"guard": "overview", "guard-rules": "rules",
                       "guard-driver": "driver", "guard-network": "network"}.get(view)
                if tab:
                    page.js(f"document.querySelector('[data-guard-tab=\"{tab}\"]')?.click()")
            else:
                page.js(f"window.DreamAVBridge?.openPanel({view!r})")
            time.sleep(1.0)
            page.shot(shots / f"{view}.png")
            print("shot", view)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        server.stop()
    print("done ->", shots)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
