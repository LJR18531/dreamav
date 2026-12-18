"""Small headless probe for the Guard start button/modal state."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from dreamav.gui_web.server import ApiServer  # noqa: E402
from ui_smoke import _Page, _WS, _devtools_target, _find_edge  # noqa: E402


def main() -> int:
    api = ApiServer(port=0)
    base = api.start()
    edge = _find_edge()
    profile = (ROOT / "data" / "tmp" / "edgeprof_guard_probe").resolve()
    proc = subprocess.Popen([
        edge, "--headless=new", "--disable-gpu", "--hide-scrollbars",
        "--remote-debugging-port=9335", f"--user-data-dir={profile}",
        "--window-size=1440,1000", "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        page = _Page(_WS(_devtools_target(9335)))
        page.ws.call("Page.enable")
        page.ws.call("Page.navigate", {"url": base.replace("#", "?fresh=1#")})
        page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=90)
        page.js("window.__dreamavOpenGuard()")
        page.wait_for("!document.querySelector('[data-view=\"guard\"]').hidden", timeout=15)
        page.wait_for("!!document.querySelector('#guard-start')", timeout=5)
        state = page.js(
            "(() => ({disabled: document.querySelector('#guard-start')?.disabled,"
            " text: document.querySelector('#guard-state-text')?.textContent,"
            " note: document.querySelector('#guard-note')?.textContent}))()")
        print("before", json.dumps(state, ensure_ascii=False))
        page.js("document.querySelector('#guard-start')?.click()")
        modal = page.wait_for("!!document.querySelector('.confirm-card .btn-primary')", timeout=8)
        print("modal", modal)
        if modal:
            page.js("document.querySelector('.confirm-actions .btn-primary')?.click()")
            running = page.wait_for(
                "(document.querySelector('#guard-running')?.textContent || '').startsWith('是')",
                timeout=30)
            print("running", running)
            print("after", json.dumps(page.js(
                "(() => ({running: document.querySelector('#guard-running')?.textContent,"
                " state: document.querySelector('#guard-state-text')?.textContent,"
                " note: document.querySelector('#guard-note')?.textContent,"
                " warnings: document.querySelector('#guard-warnings')?.textContent,"
                " startDisabled: document.querySelector('#guard-start')?.disabled,"
                " toasts: Array.from(document.querySelectorAll('.toast')).map(x => x.textContent)}))()"),
                ensure_ascii=True))
            page.js("document.querySelector('#guard-stop')?.click()")
            stop_modal = page.wait_for("!!document.querySelector('.confirm-card .btn-primary')", timeout=8)
            print("stop_modal", stop_modal)
            if stop_modal:
                page.js("document.querySelector('.confirm-actions .btn-primary')?.click()")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        api.stop()


if __name__ == "__main__":
    raise SystemExit(main())
