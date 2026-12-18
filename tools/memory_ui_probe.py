"""Headless Edge probe for the new memory protection panel.

Uses the same local WebApi + CDP helpers as tools/ui_smoke.py.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from dreamav.gui_web.server import ApiServer  # noqa: E402
from ui_smoke import _Page, _WS, _devtools_target, _find_edge  # noqa: E402


def main() -> int:
    shots = ROOT / "evidence" / "memory_panel.png"
    api_server = ApiServer(port=0)
    base = api_server.start()
    edge = _find_edge()
    devtools_port = 9334
    profile = (ROOT / "data" / "tmp" / "edgeprof_memory_probe").resolve()
    proc = subprocess.Popen([
        edge, "--headless=new", "--disable-gpu", "--hide-scrollbars",
        f"--remote-debugging-port={devtools_port}", f"--user-data-dir={profile}",
        "--window-size=1440,1000", "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        page = _Page(_WS(_devtools_target(devtools_port)))
        page.ws.call("Page.enable")
        page.ws.call("Page.navigate", {"url": base.replace("#", "?fresh=1#")})
        if not page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=90):
            print("FAIL page not ready")
            return 1
        home_shot = ROOT / "evidence" / "home_simple.png"
        page.shot(home_shot)
        score_gone = page.js(
            "!document.querySelector('#score-card') && !document.querySelector('#score-ring')"
            " && !document.querySelector('#score-popover')")
        page.js("window.__dreamavOpenGuard()")
        if not page.wait_for("!document.querySelector('[data-view=\"guard\"]').hidden", timeout=15):
            print("FAIL guard panel not visible")
            return 1
        page.js("document.querySelector('[data-guard-tab=\"defense\"]').click()")
        if not page.wait_for("!document.querySelector('#memory-card').hidden", timeout=10):
            print("FAIL memory card not visible")
            return 1
        checks = {
            "enabled": page.js("!!document.querySelector('#memory-enabled')"),
            "sensitivity_options": page.js("document.querySelectorAll('#memory-sensitivity option').length"),
            "action_options": page.js("document.querySelectorAll('#memory-action option').length"),
            "quarantine": page.js("!!document.querySelector('#memory-quarantine')"),
            "save": page.js("!!document.querySelector('#memory-save')"),
            "backend": page.js("(document.querySelector('#memory-backend')?.textContent || '').trim()"),
            "title": page.js("(document.querySelector('#memory-card .card-title')?.textContent || '').trim()"),
        }
        shots.parent.mkdir(parents=True, exist_ok=True)
        page.shot(shots)

        page.js("document.querySelector('[data-guard-tab=\"driver\"]').click()")
        if not page.wait_for("!document.querySelector('#self-ppl-card').hidden", timeout=10):
            print("FAIL self-PPL card not visible")
            return 1
        page.js("document.querySelector('#self-ppl-refresh')?.click()")
        self_ppl_note = page.js(
            "(document.querySelector('#self-ppl-note')?.textContent || '').trim()")
        self_ppl_available = page.js(
            "!!document.querySelector('#self-ppl-enable') && "
            "!!document.querySelector('#self-ppl-disable')")
        self_ppl_shot = ROOT / "evidence" / "self_ppl_panel.png"
        page.js("document.querySelector('#self-ppl-card')?.scrollIntoView({block:'center'})")
        page.shot(self_ppl_shot)
        ok = (score_gone is True and checks["enabled"] is True
              and checks["sensitivity_options"] == 3
              and checks["action_options"] == 3 and checks["quarantine"] is True
              and checks["save"] is True and "内存防护" in str(checks["title"])
              and bool(checks["backend"]) and self_ppl_available is True
              and bool(self_ppl_note))
        print(json.dumps({"ok": ok, "score_ring_removed": score_gone,
                          "checks": checks,
                          "self_ppl": {"available": self_ppl_available,
                                       "note": self_ppl_note,
                                       "screenshot": str(self_ppl_shot)},
                          "screenshot": str(shots),
                          "home_screenshot": str(home_shot)},
                         ensure_ascii=False))
        return 0 if ok else 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        api_server.stop()


if __name__ == "__main__":
    raise SystemExit(main())
