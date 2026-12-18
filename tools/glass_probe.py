"""Headless Edge probe for the DreamAV liquid-glass visual layer.

Same local WebApi + CDP helpers as tools/memory_ui_probe.py (that probe is kept
untouched). Captures light/dark home and "主动防御 → 病毒防御" screenshots into
evidence/ and reports JS errors, overflow and text contrast regressions.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from dreamav.gui_web.server import ApiServer  # noqa: E402
from ui_smoke import _Page, _WS, _devtools_target, _find_edge  # noqa: E402


ERROR_HOOK = r"""
window.__glassErrors = [];
(function () {
  const push = (kind, text) => {
    try { window.__glassErrors.push(kind + ': ' + String(text).slice(0, 300)); } catch (_) {}
  };
  window.addEventListener('error', (event) => {
    push('error', (event.message || event.type) + ' @ ' + (event.filename || '') + ':' + (event.lineno || 0));
  });
  window.addEventListener('unhandledrejection', (event) => push('rejection', event.reason));
  if (window.console && window.console.error) {
    const original = window.console.error.bind(window.console);
    window.console.error = (...args) => { push('console.error', args.join(' ')); original(...args); };
  }
})();
"""


PAGE_CHECK_JS = r"""
(function () {
  const result = {};
  const app = document.querySelector('.app');
  const grep = (sel) => {
    const el = document.querySelector(sel);
    if (!el) return null;
    const s = getComputedStyle(el);
    return { backdrop: s.backdropFilter || s.webkitBackdropFilter || 'none',
             background: s.backgroundColor };
  };
  result.ready = document.documentElement.dataset.ready === 'true';
  result.theme = document.documentElement.dataset.theme || null;
  const surfaces = {};
  for (const sel of ['.topbar', '.rail', '.overview-item', '.mode.is-active',
                     '.target-bar', '.options', '.table-card', '.panel-card',
                     '.side-panel', '.detail']) {
    const s = grep(sel);
    if (s) surfaces[sel] = s;
  }
  result.surfaces = surfaces;
  const before = app ? getComputedStyle(app, '::before') : null;
  const after = app ? getComputedStyle(app, '::after') : null;
  result.orbs = {
    beforeContent: before ? before.content : null,
    beforeAnimation: before ? before.animationName : null,
    afterAnimation: after ? after.animationName : null,
  };
  const overflow = [];
  const root = document.documentElement;
  if (root.scrollWidth > innerWidth + 1) {
    overflow.push({ where: 'document', scrollWidth: root.scrollWidth, viewport: innerWidth });
  }
  for (const sel of ['.app', '.rail', '.topbar', '.overview', '.modes', '.scan',
                     '.target-bar', '.results', '.table-card', '.page-foot']) {
    const el = document.querySelector(sel);
    if (!el) continue;
    const r = el.getBoundingClientRect();
    if (r.width > 0 && (r.left < -1 || r.right > innerWidth + 1)) {
      overflow.push({ selector: sel, left: Math.round(r.left),
                      right: Math.round(r.right), viewport: innerWidth });
    }
  }
  result.overflow = overflow;

  const parse = (value) => {
    const m = String(value).match(/rgba?\(([^)]+)\)/);
    if (!m) return null;
    const parts = m[1].split(',').map(Number);
    if (parts.length < 3 || parts.some((n) => Number.isNaN(n))) return null;
    return { r: parts[0], g: parts[1], b: parts[2], a: parts.length > 3 ? parts[3] : 1 };
  };
  const lum = ({ r, g, b }) => {
    const f = (v) => {
      v /= 255;
      return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  const over = (fg, bg) => ({
    r: fg.r * fg.a + bg.r * (1 - fg.a),
    g: fg.g * fg.a + bg.g * (1 - fg.a),
    b: fg.b * fg.a + bg.b * (1 - fg.a),
    a: 1,
  });
  const ratio = (fg, bg) => {
    const a = lum(fg);
    const b = lum(bg);
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  };
  const pageBg = parse(getComputedStyle(app).backgroundColor)
    || { r: 255, g: 255, b: 255, a: 1 };
  const baselineProbe = document.createElement('div');
  baselineProbe.style.cssText = 'position:fixed;left:-20px;top:-20px;background:var(--surface)';
  document.body.appendChild(baselineProbe);
  const surfaceBg = parse(getComputedStyle(baselineProbe).backgroundColor);
  baselineProbe.remove();

  const pairs = [
    ['.mode-title', '.mode.is-active'],
    ['.mode-desc', '.mode.is-active'],
    ['.overview-item b', '.overview-item'],
    ['.overview-kicker', '.overview-item'],
    ['.overview-sub', '.overview-item'],
    ['.target-title', '.target-bar'],
    ['.card-title', '.panel-card'],
    ['.panel-desc', '.panel-card'],
    ['.wordmark', '.topbar'],
  ];
  const contrasts = [];
  for (const [textSel, surfaceSel] of pairs) {
    const textEl = document.querySelector(textSel);
    const surfaceEl = document.querySelector(surfaceSel);
    if (!textEl || !surfaceEl) continue;
    const fg = parse(getComputedStyle(textEl).color);
    const glass = parse(getComputedStyle(surfaceEl).backgroundColor);
    if (!fg || !glass) continue;
    const item = {
      text: textSel,
      surface: surfaceSel,
      ratio: Math.round(ratio(fg, over(glass, pageBg)) * 100) / 100,
    };
    if (surfaceBg) {
      item.baseline = Math.round(ratio(fg, surfaceBg) * 100) / 100;
      item.kept = item.ratio >= item.baseline * 0.9 - 0.05;
    }
    contrasts.push(item);
  }
  result.contrasts = contrasts;
  result.minContrast = contrasts.length
    ? Math.min(...contrasts.map((c) => c.ratio)) : null;
  result.contrastKept = contrasts.every((c) => c.kept !== false);

  const rules = [];
  for (const sheet of document.styleSheets) {
    try {
      for (const rule of sheet.cssRules) rules.push(rule.cssText);
    } catch (err) { /* 跨域样式表：本页面没有 */ }
  }
  const css = rules.join('\n');
  result.section = {
    liquidSection: css.includes('--lg-section-name') && css.includes('--lg-glass'),
    keyframes: css.includes('lg-orb-drift'),
    reducedMotion: css.includes('prefers-reduced-motion'),
    opaqueFallback: css.includes('@supports not') && css.includes('backdrop-filter'),
  };
  return result;
})()
"""


PANEL_CHECK_JS = r"""
(function () {
  const panel = document.querySelector('#side-panel');
  const card = document.querySelector('#memory-card');
  const body = document.querySelector('#side-panel .panel-body');
  const guard = document.querySelector('[data-view="guard"]');
  const result = {
    panelOpen: !!panel && panel.classList.contains('is-open'),
    guardVisible: !!guard && !guard.hidden,
    cardVisible: !!card && !card.hidden && card.getBoundingClientRect().height > 0,
    title: card ? (card.querySelector('.card-title')?.textContent || '').trim() : '',
    controls: {
      enabled: !!document.querySelector('#memory-enabled'),
      sensitivityOptions: document.querySelectorAll('#memory-sensitivity option').length,
      actionOptions: document.querySelectorAll('#memory-action option').length,
      quarantine: !!document.querySelector('#memory-quarantine'),
      save: !!document.querySelector('#memory-save'),
    },
    overflow: [],
  };
  if (panel) {
    const s = getComputedStyle(panel);
    result.surface = { backdrop: s.backdropFilter || s.webkitBackdropFilter || 'none',
                       background: s.backgroundColor };
    const r = panel.getBoundingClientRect();
    if (r.width > 0 && (r.left < -1 || r.right > innerWidth + 1)) {
      result.overflow.push({ selector: '#side-panel', left: Math.round(r.left),
                             right: Math.round(r.right), viewport: innerWidth });
    }
  }
  if (card) {
    const s = getComputedStyle(card);
    result.cardSurface = { backdrop: s.backdropFilter || s.webkitBackdropFilter || 'none',
                           background: s.backgroundColor, border: s.borderTopColor };
    const r = card.getBoundingClientRect();
    if (r.width > 0 && (r.left < -1 || r.right > innerWidth + 1)) {
      result.overflow.push({ selector: '#memory-card', left: Math.round(r.left),
                             right: Math.round(r.right), viewport: innerWidth });
    }
  }
  if (body && body.scrollWidth > body.clientWidth + 2) {
    result.overflow.push({ selector: '.panel-body', scrollWidth: body.scrollWidth,
                           clientWidth: body.clientWidth });
  }
  return result;
})()
"""


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def main() -> int:
    shots = {
        "home": ROOT / "evidence" / "glass_home.png",
        "memory": ROOT / "evidence" / "glass_memory.png",
        "options": ROOT / "evidence" / "glass_options.png",
        "home_dark": ROOT / "evidence" / "glass_home_dark.png",
        "memory_dark": ROOT / "evidence" / "glass_memory_dark.png",
    }
    shots["home"].parent.mkdir(parents=True, exist_ok=True)
    api_server = ApiServer(port=0)
    base = api_server.start()
    edge = _find_edge()
    devtools_port = _free_port()
    profile = (ROOT / "data" / "tmp" / "edgeprof_glass_probe").resolve()
    proc = subprocess.Popen([
        edge, "--headless=new", "--disable-gpu", "--hide-scrollbars",
        "--no-first-run", "--no-default-browser-check",
        f"--remote-debugging-port={devtools_port}", f"--user-data-dir={profile}",
        "--window-size=1440,1000", "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        page = _Page(_WS(_devtools_target(devtools_port)))
        page.ws.call("Page.enable")
        page.ws.call("Runtime.enable")
        page.ws.call("Page.addScriptToEvaluateOnNewDocument", {"source": ERROR_HOOK})
        page.ws.call("Page.navigate", {"url": base.replace("#", "?fresh=1#")})
        if not page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=90):
            print("FAIL page not ready")
            return 1
        page.wait_for("!!document.querySelector('.overview-item')", timeout=15)
        time.sleep(1.2)
        page.shot(shots["home"])
        home = page.js(PAGE_CHECK_JS)

        page.js("document.querySelector('#toggle-options').click()")
        if not page.wait_for("!document.querySelector('#options').hidden", timeout=8):
            print("FAIL options popover not visible")
            return 1
        time.sleep(0.35)
        page.shot(shots["options"])
        options_info = page.js(
            "(() => { const el = document.querySelector('#options');"
            " const s = getComputedStyle(el);"
            " const r = el.getBoundingClientRect();"
            " return { backdrop: s.backdropFilter || s.webkitBackdropFilter || 'none',"
            " background: s.backgroundColor,"
            " overflow: !!(r.width > 0 && (r.left < -1 || r.right > innerWidth + 1)) }; })()")
        page.js("document.querySelector('#toggle-options').click()")
        page.wait_for("document.querySelector('#options').hidden", timeout=8)

        page.js("document.documentElement.dataset.theme = 'dark'")
        time.sleep(0.6)
        page.shot(shots["home_dark"])
        dark_home = page.js(PAGE_CHECK_JS)
        page.js("document.documentElement.dataset.theme = 'light'")
        time.sleep(0.4)

        page.js("window.__dreamavOpenGuard()")
        if not page.wait_for("!document.querySelector('[data-view=\"guard\"]').hidden", timeout=15):
            print("FAIL guard panel not visible")
            return 1
        page.js("document.querySelector('[data-guard-tab=\"defense\"]').click()")
        if not page.wait_for("!document.querySelector('#memory-card').hidden", timeout=10):
            print("FAIL memory card not visible")
            return 1
        time.sleep(0.8)
        page.shot(shots["memory"])
        memory = page.js(PANEL_CHECK_JS)

        page.js("document.documentElement.dataset.theme = 'dark'")
        time.sleep(0.6)
        page.shot(shots["memory_dark"])
        memory_dark = page.js(PANEL_CHECK_JS)
        page.js("document.documentElement.dataset.theme = 'light'")

        page.ws.call("Emulation.setEmulatedMedia",
                     {"features": [{"name": "prefers-reduced-motion", "value": "reduce"}]})
        reduced_animation = page.js(
            "getComputedStyle(document.querySelector('.app'), '::before').animationName")
        page.ws.call("Emulation.setEmulatedMedia", {"features": []})

        errors = page.js("window.__glassErrors || []") or []
        broken = [c for c in home.get("contrasts", []) + dark_home.get("contrasts", [])
                  if not c.get("kept", True)]
        required_surfaces = [".topbar", ".rail", ".overview-item",
                             ".mode.is-active", ".target-bar", ".table-card"]
        glass_ok = all(
            "blur" in (home["surfaces"].get(sel, {}).get("backdrop") or "")
            for sel in required_surfaces
        )
        dark_glass_ok = all(
            "blur" in (dark_home["surfaces"].get(sel, {}).get("backdrop") or "")
            for sel in required_surfaces
        )
        checks = {
            "ready": home.get("ready") is True,
            "light_theme": home.get("theme") == "light",
            "glass_surfaces": glass_ok,
            "dark_glass_surfaces": dark_glass_ok,
            "liquid_orbs": home["orbs"]["beforeAnimation"] == "lg-orb-drift"
                            and home["orbs"]["afterAnimation"] == "lg-orb-drift",
            "css_section": all(home["section"].values()),
            "no_overflow": not home.get("overflow") and not dark_home.get("overflow")
                            and not memory.get("overflow") and not memory_dark.get("overflow"),
            "no_js_errors": not errors,
            "memory_visible": memory.get("cardVisible") is True
                              and "内存防护" in str(memory.get("title")),
            "memory_controls": memory["controls"] == {
                "enabled": True, "sensitivityOptions": 3, "actionOptions": 3,
                "quarantine": True, "save": True,
            },
            "panel_glass": "blur" in (memory.get("surface", {}).get("backdrop") or "")
                            and "rgba" in (memory.get("cardSurface", {}).get("background") or ""),
            "options_glass": "blur" in (options_info.get("backdrop") or "")
                              and "rgba" in (options_info.get("background") or "")
                              and options_info.get("overflow") is False,
            "contrast_not_regressed": home.get("contrastKept") is True
                                       and dark_home.get("contrastKept") is True,
            "reduced_motion_stops_orbs": reduced_animation == "none",
        }
        ok = all(checks.values())
        payload = {
            "ok": ok,
            "checks": checks,
            "screenshots": {name: str(path) for name, path in shots.items()},
            "home": {
                "surfaces": home.get("surfaces"),
                "orbs": home.get("orbs"),
                "section": home.get("section"),
                "minContrast": home.get("minContrast"),
                "contrasts": home.get("contrasts"),
                "overflow": home.get("overflow"),
            },
            "dark_home": {
                "minContrast": dark_home.get("minContrast"),
                "contrasts": dark_home.get("contrasts"),
                "overflow": dark_home.get("overflow"),
            },
            "options": options_info,
            "memory": memory,
            "memory_dark": memory_dark,
            "contrast_regressions": broken,
            "reduced_motion_animation": reduced_animation,
            "js_errors": errors,
        }
        print(json.dumps(payload, ensure_ascii=False))
        return 0 if ok else 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        api_server.stop()
        time.sleep(0.3)
        shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
