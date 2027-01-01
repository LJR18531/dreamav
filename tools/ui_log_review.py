"""日志中心界面美化验收：浅色/深色、展开详情、筛选搜索、时间范围、存储弹窗、空状态与窄屏。

用法：
  .venv\\Scripts\\python.exe tools\\ui_log_review.py --out data\\reports\\ui_log_polish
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
    parser.add_argument("--out", default=str(ROOT / "data" / "reports" / "ui_log_polish"))
    parser.add_argument("--port", type=int, default=9392)
    parser.add_argument("--width", type=int, default=1440)
    parser.add_argument("--height", type=int, default=1000)
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    from dreamav.gui_web.server import ApiServer

    api_server = ApiServer(port=0)
    api_server.start()
    launch_url = api_server.launch_url
    edge = _find_edge()
    profile = (ROOT / "data" / "tmp" / "edgeprof_logreview").resolve()
    if profile.exists():
        shutil.rmtree(profile, ignore_errors=True)
    proc = subprocess.Popen([
        edge, "--headless=new", "--disable-gpu", "--hide-scrollbars",
        "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
        "--disable-backgrounding-occluded-windows",
        f"--remote-debugging-port={args.port}", f"--user-data-dir={profile}",
        f"--window-size={args.width},{args.height}", "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    report: dict = {"errors": [], "checks": {}}
    checks = report["checks"]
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
        page.js("document.querySelector('#setup-wizard')?.hidden === false && document.querySelector('#wizard-close')?.click()")
        time.sleep(0.4)
        page.js("window.__dreamavSetTheme && window.__dreamavSetTheme('light')")
        time.sleep(0.3)

        def shot(name: str) -> None:
            page.js("document.querySelectorAll('.desktop-alert').forEach((el) => el.remove())")
            page.shot(out / f"{name}.png")

        def clean_alerts() -> None:
            page.js("document.querySelectorAll('.desktop-alert').forEach((el) => el.remove())")

        loaded_expr = (
            "(() => { const v = document.querySelector('.panel-view:not([hidden])');"
            " if (!v || v.dataset.view !== 'log') return false;"
            " return v.querySelectorAll('.log-item').length > 0 && !/读取中|正在读取|加载中/.test(v.innerText || ''); })()"
        )
        page.js("window.__dreamavOpenPanel && window.__dreamavOpenPanel('log')")
        checks["panel_loaded"] = bool(page.wait_for(loaded_expr, timeout=25))
        if page.js("document.querySelector('.log-source-tab.is-active')?.dataset.logSource") != "guard":
            page.js("document.querySelector('.log-source-tab[data-log-source=\"guard\"]')?.click()")
            page.wait_for(loaded_expr, timeout=20)
        time.sleep(0.6)
        clean_alerts()
        shot("log_light")

        layout = page.js(
            "JSON.stringify((() => {"
            " const v = document.querySelector('.panel-view:not([hidden])');"
            " const body = document.querySelector('#side-panel .panel-body');"
            " const item = document.querySelector('.log-item');"
            " const cs = item ? getComputedStyle(item) : null;"
            " const head = document.querySelector('.log-list-head');"
            " const tabs = [...document.querySelectorAll('.log-source-tab')].map((b) => ({ key: b.dataset.logSource, icon: !!b.querySelector('.log-tab-icon'), active: b.classList.contains('is-active') }));"
            " const wrap = document.querySelector('.log-list-wrap');"
            " return {"
            "  viewOverflow: v ? v.scrollWidth - v.clientWidth : null,"
            "  bodyOverflowX: body ? body.scrollWidth - body.clientWidth : null,"
            "  bodyOverflowY: body ? body.scrollHeight - body.clientHeight : null,"
            "  rowCount: document.querySelectorAll('.log-item').length,"
            "  rowRadius: cs ? cs.borderTopLeftRadius : null,"
            "  rowBg: cs ? cs.backgroundColor : null,"
            "  rowBorderLeft: cs ? cs.borderLeftWidth : null,"
            "  headDisplay: head ? getComputedStyle(head).display : null,"
            "  wrapHeight: wrap ? Math.round(wrap.getBoundingClientRect().height) : null,"
            "  tabCount: tabs.length, tabsWithIcon: tabs.filter((t) => t.icon).length, activeTab: tabs.find((t) => t.active)?.key || '',"
            "  statsText: (document.querySelector('#log-stats-bar')?.innerText || '').replace(/\\s+/g, ' ').trim(),"
            "  statsPills: [...document.querySelectorAll('.log-stat-pill')].map((p) => ({ text: p.textContent.trim(), level: p.dataset.level || '', active: p.classList.contains('is-active') })),"
            "  pathIcon: !!document.querySelector('#log-path .log-path-icon'),"
            "  pathText: (document.querySelector('#log-path')?.innerText || '').trim(),"
            "  modalIcon: !!document.querySelector('.log-modal-icon'),"
            "  searchKbd: (document.querySelector('.log-search-kbd')?.textContent || ''),"
            "  searchKbdOpacity: (() => { const k = document.querySelector('.log-search-kbd'); return k ? getComputedStyle(k).opacity : null; })(),"
            "  liveToggleAppearance: (() => { const el = document.getElementById('log-live'); if (!el) return null; const s = getComputedStyle(el); const r = el.getBoundingClientRect(); return { appearance: s.appearance, w: Math.round(r.width), h: Math.round(r.height) }; })(),"
            "  headHint: getComputedStyle(document.querySelector('.log-list-head') || document.body, '::after').content,"
            "  firstTitleAttr: document.querySelector('.log-item-title')?.getAttribute('title') || '',"
            "  render: (() => { const b = document.querySelector('.log-level-badge[data-level=\"critical\"]'); return b ? { bg: getComputedStyle(b).backgroundColor, color: getComputedStyle(b).color} : null; })()"
            " };"
            "})())"
        )
        checks["layout"] = json.loads(layout)

        # 1) 展开详情
        page.js("(() => { const item = document.querySelector('.log-item[data-level=\"warn\"], .log-item[data-level=\"error\"], .log-item[data-level=\"critical\"], .log-item'); if (item) item.click(); return true; })()")
        opened = page.wait_for(
            "!!(document.querySelector('.log-item.is-open') && document.querySelector('.log-item.is-open .log-item-extra')"
            " && !document.querySelector('.log-item.is-open .log-item-extra').hidden)",
            timeout=8,
        )
        time.sleep(0.35)
        clean_alerts()
        shot("log_light_expanded")
        checks["expanded"] = {
            "open": bool(opened),
            "detailRows": page.js("document.querySelectorAll('.log-item.is-open .log-detail-row').length"),
            "hasRaw": page.js("!!document.querySelector('.log-item.is-open pre.log-raw')"),
            "detailCols": page.js("getComputedStyle(document.querySelector('.log-item.is-open .log-detail-grid') || document.body).gridTemplateColumns"),
            "extraRadius": page.js("getComputedStyle(document.querySelector('.log-item.is-open .log-item-extra') || document.body).borderRadius"),
            "fieldCopyCount": page.js("document.querySelectorAll('.log-item.is-open .log-field-copy').length"),
            "fieldCopyRestOpacity": page.js("(() => { const b = document.querySelector('.log-item.is-open .log-field-copy'); return b ? getComputedStyle(b).opacity : null; })()"),
            "detailValOffsets": json.loads(page.js("JSON.stringify([...new Set([...document.querySelectorAll('.log-item.is-open .log-detail-row:not(.is-long)')].map((r) => Math.round(r.querySelector('.log-detail-val').getBoundingClientRect().left - r.getBoundingClientRect().left)))])")),
            "longRowSpan": page.js("(() => { const r = document.querySelector('.log-item.is-open .log-detail-row.is-long'); const g = document.querySelector('.log-item.is-open .log-detail-grid'); if (!r || !g) return null; return Math.round((r.getBoundingClientRect().width / g.getBoundingClientRect().width) * 100) / 100; })()"),
            "longRowBg": page.js("(() => { const r = document.querySelector('.log-item.is-open .log-detail-row.is-long'); return r ? getComputedStyle(r).backgroundColor : null; })()"),
            "longRowValBg": page.js("(() => { const r = document.querySelector('.log-item.is-open .log-detail-row.is-long .log-detail-val'); return r ? getComputedStyle(r).backgroundColor : null; })()"),
            "detailActions": page.js("document.querySelectorAll('.log-item.is-open .log-detail-actions').length"),
        }
        page.js("(() => { const b = document.querySelector('.log-item.is-open .log-field-copy'); if (b) b.focus(); return true; })()")
        time.sleep(0.2)
        clean_alerts()
        checks["expanded"]["fieldCopyFocusOpacity"] = page.js("(() => { const b = document.querySelector('.log-item.is-open .log-field-copy'); return b ? getComputedStyle(b).opacity : null; })()")
        shot("log_light_copy_focus")
        page.js("document.activeElement && document.activeElement.blur")
        time.sleep(0.15)
        page.js("document.querySelector('.log-item.is-open .log-item-title')?.click()")
        collapsed = page.wait_for("!document.querySelector('.log-item.is-open')", timeout=5)
        checks["expanded"]["collapsed"] = bool(collapsed)

        # 2) 级别统计胶囊筛选
        page.js("document.querySelector('.log-stat-pill[data-log-level-jump=\"error\"]')?.click()")
        filtered = page.wait_for(
            "(() => { const s = document.getElementById('log-level'); const p = document.querySelector('.log-stat-pill[data-log-level-jump=\"error\"]');"
            " return !!s && s.value === 'error' && !!p && p.classList.contains('is-active') && document.querySelectorAll('.log-item').length > 0; })()",
            timeout=15,
        )
        time.sleep(0.4)
        clean_alerts()
        shot("log_light_filtered")
        checks["level_filter"] = {
            "applied": bool(filtered),
            "selectValue": page.js("document.getElementById('log-level')?.value || ''"),
            "activePill": page.js("document.querySelector('.log-stat-pill.is-active')?.textContent?.trim() || ''"),
            "rowLevels": page.js("JSON.stringify([...new Set([...document.querySelectorAll('.log-item')].map((el) => el.dataset.level))])"),
            "statsText": page.js("(document.querySelector('#log-stats-bar')?.innerText || '').replace(/\\s+/g, ' ').trim()"),
        }
        page.js("document.querySelector('.log-stat-pill[data-log-level-jump=\"error\"]')?.click()")
        cleared = page.wait_for(
            "(() => { const s = document.getElementById('log-level'); return !!s && s.value === '' && !document.querySelector('.log-stat-pill.is-active') && document.querySelectorAll('.log-item').length > 0; })()",
            timeout=15,
        )
        checks["level_filter"]["cleared"] = bool(cleared)

        # 3) 搜索 + 高亮 + 清空
        keyword = page.js(
            "(() => { const t = document.querySelector('.log-item-title')?.textContent || '';"
            " const m = t.match(/[\\u4e00-\\u9fa5A-Za-z0-9_.-]{2,}/); return m ? m[0].slice(0, 4) : ''; })()"
        ) or "ETW"
        checks["search"] = {"keyword": keyword}
        page.js(
            "(() => { const el = document.getElementById('log-search'); if (!el) return false;"
            f" el.value = {json.dumps(keyword)}; el.dispatchEvent(new Event('input', {{ bubbles: true }})); return true; }})()"
        )
        searched = page.wait_for(
            "!!(document.querySelectorAll('.log-item').length > 0 && document.querySelector('.log-hit')"
            " && /命中/.test(document.getElementById('log-stats-bar')?.innerText || ''))",
            timeout=15,
        )
        time.sleep(0.3)
        clean_alerts()
        shot("log_light_search")
        checks["search"].update({
            "applied": bool(searched),
            "hits": page.js("document.querySelectorAll('.log-hit').length"),
            "rows": page.js("document.querySelectorAll('.log-item').length"),
            "kbdOpacityWhileQuery": page.js("(() => { const k = document.querySelector('.log-search-kbd'); return k ? getComputedStyle(k).opacity : null; })()"),
            "statsText": page.js("(document.querySelector('#log-stats-bar')?.innerText || '').replace(/\\s+/g, ' ').trim()"),
        })
        page.js("document.getElementById('log-search-clear')?.click()")
        search_cleared = page.wait_for(
            "(() => { const el = document.getElementById('log-search'); return !!el && el.value === '' && !document.querySelector('.log-hit') && document.querySelectorAll('.log-item').length > 0; })()",
            timeout=15,
        )
        checks["search"]["cleared"] = bool(search_cleared)
        checks["search"]["kbdOpacityAfterClear"] = page.js("(() => { const k = document.querySelector('.log-search-kbd'); return k ? getComputedStyle(k).opacity : null; })()")

        # 4) 换行 / 实时开关
        page.js("document.getElementById('log-wrap')?.click()")
        checks["wrap_toggle"] = {
            "offClass": page.js("document.getElementById('log-center')?.classList.contains('is-no-wrap')"),
            "headCols": page.js("getComputedStyle(document.querySelector('.log-item-head') || document.body).gridTemplateColumns"),
        }
        page.js("document.getElementById('log-wrap')?.click()")
        checks["wrap_toggle"]["restored"] = page.js("!document.getElementById('log-center')?.classList.contains('is-no-wrap')")
        page.js("document.getElementById('log-live')?.click()")
        checks["live_toggle"] = {
            "paused": page.js("!!document.querySelector('#log-stats-bar .log-stats-live.is-paused')"),
        }
        page.js("document.getElementById('log-live')?.click()")
        live_back = page.wait_for("!document.querySelector('#log-stats-bar .log-stats-live.is-paused')", timeout=8)
        checks["live_toggle"]["restored"] = bool(live_back)
        time.sleep(0.4)

        # 5) 自定义时间面板
        page.js(
            "(() => { const el = document.getElementById('log-range'); if (!el) return false;"
            " el.value = 'custom'; el.dispatchEvent(new Event('change', { bubbles: true })); return true; })()"
        )
        time_panel = page.wait_for(
            "(() => { const p = document.getElementById('log-time-panel'); return !!p && !p.hidden && p.getBoundingClientRect().height > 0; })()",
            timeout=8,
        )
        time.sleep(0.35)
        clean_alerts()
        shot("log_light_time")
        checks["time_panel"] = {
            "visible": bool(time_panel),
            "height": page.js("Math.round(document.getElementById('log-time-panel')?.getBoundingClientRect().height || 0)"),
            "wrapHeight": page.js("Math.round(document.querySelector('.log-list-wrap')?.getBoundingClientRect().height || 0)"),
            "viewOverflow": page.js("(() => { const v = document.querySelector('.panel-view:not([hidden])'); return v ? v.scrollWidth - v.clientWidth : null; })()"),
            "clearChip": page.js("!!document.querySelector('#log-stats-bar [data-log-clear-filter=\"time\"]')"),
            "resetBtn": page.js("!!document.querySelector('#log-stats-bar [data-log-reset-filters]')"),
        }
        page.js("document.querySelector('#log-stats-bar [data-log-clear-filter=\"time\"]')?.click()")
        time_closed = page.wait_for(
            "(() => { const p = document.getElementById('log-time-panel'); const r = document.getElementById('log-range');"
            " return !!p && p.hidden && !!r && r.value !== 'custom'; })()",
            timeout=10,
        )
        checks["time_panel"]["closedByChip"] = bool(time_closed)
        page.wait_for(loaded_expr, timeout=15)
        time.sleep(0.4)

        # 6) 存储管理弹窗（只切换预设后取消，不改后端设置）
        page.js("document.getElementById('btn-log-settings')?.click()")
        modal_ready = page.wait_for(
            "(() => { const m = document.getElementById('log-settings-modal'); if (!m || m.hidden) return false;"
            " const v = document.getElementById('log-usage-value')?.textContent || '';"
            " return document.querySelectorAll('#log-usage-sources .log-usage-source').length > 0 && !/读取中/.test(v); })()",
            timeout=15,
        )
        time.sleep(0.35)
        clean_alerts()
        shot("log_light_settings")
        checks["settings_modal"] = {
            "ready": bool(modal_ready),
            "width": page.js("Math.round(document.querySelector('.log-modal')?.getBoundingClientRect().width || 0)"),
            "icon": page.js("!!document.querySelector('.log-modal-icon .icon')"),
            "usage": page.js("(document.getElementById('log-usage-value')?.textContent || '').trim()"),
            "sources": page.js("document.querySelectorAll('#log-usage-sources .log-usage-source').length"),
            "presets": page.js("document.querySelectorAll('#log-size-presets .log-size-preset').length"),
            "activePreset": page.js("(document.querySelector('.log-size-preset.is-active')?.textContent || '').trim()"),
            "inputBefore": page.js("document.getElementById('log-size-input')?.value || ''"),
            "cancelStyle": json.loads(page.js("JSON.stringify((() => { const b = document.getElementById('btn-log-settings-cancel'); if (!b) return null; const s = getComputedStyle(b); return { borderWidth: s.borderTopWidth, bg: s.backgroundColor }; })())")),
        }
        page.js(
            "(() => { const el = document.getElementById('log-size-input'); if (!el) return false;"
            " el.value = '1'; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()"
        )
        checks["settings_modal"]["invalidMarked"] = page.js("document.getElementById('log-size-input')?.classList.contains('is-invalid')")
        checks["settings_modal"]["invalidAria"] = page.js("document.getElementById('log-size-input')?.getAttribute('aria-invalid')")
        page.js("document.querySelector('#log-size-presets [data-log-size-preset=\"256\"]')?.click()")
        time.sleep(0.15)
        checks["settings_modal"]["afterPresetClick"] = {
            "input": page.js("document.getElementById('log-size-input')?.value || ''"),
            "active": page.js("(document.querySelector('.log-size-preset.is-active')?.textContent || '').trim()"),
            "invalidCleared": page.js("!document.getElementById('log-size-input')?.classList.contains('is-invalid')"),
        }
        page.js("document.getElementById('btn-log-settings-cancel')?.click()")
        modal_closed = page.wait_for("document.getElementById('log-settings-modal')?.hidden === true", timeout=5)
        checks["settings_modal"]["closed"] = bool(modal_closed)
        checks["settings_modal"]["inputAfterCancel"] = page.js("document.getElementById('log-size-input')?.value || ''")

        # 7) 空状态（用不可能命中的搜索词触发，再点“清空筛选”恢复）
        page.js(
            "(() => { const el = document.getElementById('log-search'); if (!el) return false;"
            " el.value = 'zz-no-such-log-98765'; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()"
        )
        empty_ok = page.wait_for("!!document.querySelector('#log-list .log-empty')", timeout=15)
        time.sleep(0.35)
        clean_alerts()
        shot("log_light_empty")
        checks["empty_state"] = {
            "shown": bool(empty_ok),
            "title": page.js("(document.querySelector('.log-empty .log-empty-title')?.textContent || '').trim()"),
            "hasReset": page.js("!!document.querySelector('.log-empty [data-log-reset-filters]')"),
            "iconRadius": page.js("getComputedStyle(document.querySelector('.log-empty-icon') || document.body).borderRadius"),
        }
        page.js("document.querySelector('.log-empty [data-log-reset-filters]')?.click()")
        empty_reset = page.wait_for(loaded_expr, timeout=15)
        checks["empty_state"]["resetRestored"] = bool(empty_reset)
        time.sleep(0.35)

        # 8) 深色主题
        page.js("window.__dreamavSetTheme && window.__dreamavSetTheme('dark')")
        time.sleep(0.55)
        clean_alerts()
        shot("log_dark")
        checks["dark"] = {
            "theme": page.js("document.documentElement.dataset.theme || ''"),
            "rowOverflow": page.js("(() => { const v = document.querySelector('.panel-view:not([hidden])'); return v ? v.scrollWidth - v.clientWidth : null; })()"),
            "wrapBg": page.js("getComputedStyle(document.querySelector('.log-list-wrap') || document.body).backgroundColor"),
            "tabsBg": page.js("getComputedStyle(document.querySelector('#log-source-tabs') || document.body).backgroundColor"),
        }
        page.js("(() => { const item = document.querySelector('.log-item[data-level=\"warn\"], .log-item[data-level=\"error\"], .log-item[data-level=\"critical\"], .log-item'); if (item) item.click(); return true; })()")
        page.wait_for("!!document.querySelector('.log-item.is-open')", timeout=6)
        time.sleep(0.35)
        clean_alerts()
        shot("log_dark_expanded")
        checks["dark"]["expanded"] = json.loads(page.js(
            "JSON.stringify((() => { const r = document.querySelector('.log-item.is-open .log-detail-row.is-long');"
            " const b = document.querySelector('.log-item.is-open .log-field-copy');"
            " return { longRowBg: r ? getComputedStyle(r).backgroundColor : null,"
            " longRowValBg: (() => { const v = document.querySelector('.log-item.is-open .log-detail-row.is-long .log-detail-val'); return v ? getComputedStyle(v).backgroundColor : null; })(),"
            " fieldCopyRestOpacity: b ? getComputedStyle(b).opacity : null }; })())"
        ))
        page.js("document.querySelector('.log-item.is-open .log-item-title')?.click()")
        time.sleep(0.25)
        page.js("document.getElementById('btn-log-settings')?.click()")
        page.wait_for("document.getElementById('log-settings-modal')?.hidden === false", timeout=8)
        time.sleep(0.6)
        clean_alerts()
        shot("log_dark_settings")
        checks["dark"]["modalWidth"] = page.js("Math.round(document.querySelector('.log-modal')?.getBoundingClientRect().width || 0)")
        page.js("document.getElementById('btn-log-settings-close')?.click()")
        page.wait_for("document.getElementById('log-settings-modal')?.hidden === true", timeout=5)

        # 9) 窄屏适配（1000 / 760 宽）
        page.js("window.__dreamavSetTheme && window.__dreamavSetTheme('light')")
        time.sleep(0.35)
        page.ws.call("Emulation.setDeviceMetricsOverride", {"width": 1000, "height": 760, "deviceScaleFactor": 1, "mobile": False})
        time.sleep(0.55)
        clean_alerts()
        shot("log_light_1000")
        checks["narrow_1000"] = json.loads(page.js(
            "JSON.stringify((() => { const v = document.querySelector('.panel-view:not([hidden])');"
            " const body = document.querySelector('#side-panel .panel-body'); const head = document.querySelector('.log-list-head');"
            " const wrap = document.querySelector('.log-list-wrap');"
            " return { innerW: innerWidth, viewW: v?.clientWidth, viewOverflow: v ? v.scrollWidth - v.clientWidth : null,"
            " bodyOverflowX: body ? body.scrollWidth - body.clientWidth : null, headDisplay: head ? getComputedStyle(head).display : null,"
            " wrapH: Math.round(wrap?.getBoundingClientRect().height || 0), openHeight: body ? body.scrollHeight - body.clientHeight : null }; })())"
        ))
        page.ws.call("Emulation.setDeviceMetricsOverride", {"width": 760, "height": 760, "deviceScaleFactor": 1, "mobile": False})
        time.sleep(0.55)
        clean_alerts()
        shot("log_light_760")
        checks["narrow_760"] = json.loads(page.js(
            "JSON.stringify((() => { const v = document.querySelector('.panel-view:not([hidden])');"
            " const body = document.querySelector('#side-panel .panel-body');"
            " const time = document.querySelector('.log-item-time'); const cat = document.querySelector('.log-item-category');"
            " return { innerW: innerWidth, viewW: v?.clientWidth, viewOverflow: v ? v.scrollWidth - v.clientWidth : null,"
            " bodyOverflowX: body ? body.scrollWidth - body.clientWidth : null,"
            " timeDisplay: time ? getComputedStyle(time).display : null, catDisplay: cat ? getComputedStyle(cat).display : null }; })())"
        ))
        page.ws.call("Emulation.clearDeviceMetricsOverride")
        time.sleep(0.3)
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

    # 自动判定常见回归
    layout_checks = checks.get("layout") or {}
    if layout_checks:
        if layout_checks.get("rowRadius") != "0px" or layout_checks.get("rowBorderLeft") != "0px":
            report["errors"].append(f"日志行仍被全局卡片样式覆盖：{layout_checks.get('rowRadius')} / {layout_checks.get('rowBorderLeft')}")
        if layout_checks.get("tabsWithIcon") != layout_checks.get("tabCount") or not layout_checks.get("tabCount"):
            report["errors"].append("来源标签图标缺失")
        if (layout_checks.get("viewOverflow") or 0) > 0 or (layout_checks.get("bodyOverflowX") or 0) > 0:
            report["errors"].append(f"日志面板出现水平溢出：{layout_checks.get('viewOverflow')} / {layout_checks.get('bodyOverflowX')}")
    if not checks.get("panel_loaded"):
        report["errors"].append("日志面板未能加载日志数据")
    exp = checks.get("expanded") or {}
    if not exp.get("open"):
        report["errors"].append("日志行展开失败")
    if not layout_checks.get("searchKbd"):
        report["errors"].append("搜索框快捷键提示缺失")
    toggle = layout_checks.get("liveToggleAppearance") or {}
    if toggle.get("appearance") != "none" or toggle.get("w") != 24 or toggle.get("h") != 14:
        report["errors"].append(f"实时/换行开关样式未生效：{toggle}")
    if "展开详情" not in str(layout_checks.get("headHint") or ""):
        report["errors"].append("表头操作提示缺失")
    if exp.get("fieldCopyCount", 0) < 1:
        report["errors"].append("逐字段复制按钮缺失")
    elif exp.get("fieldCopyRestOpacity") != "0" or exp.get("fieldCopyFocusOpacity") != "1":
        report["errors"].append(f"逐字段复制按钮显隐异常：rest={exp.get('fieldCopyRestOpacity')} focus={exp.get('fieldCopyFocusOpacity')}")
    if len(exp.get("detailValOffsets") or []) != 1:
        report["errors"].append(f"详情值列未对齐：{exp.get('detailValOffsets')}")
    if (exp.get("longRowSpan") or 0) < 0.95:
        report["errors"].append(f"长字段未独占整行：{exp.get('longRowSpan')}")
    if exp.get("longRowValBg") not in ("rgba(0, 0, 0, 0)", "transparent"):
        report["errors"].append(f"长字段值区域仍有旧底框：{exp.get('longRowValBg')}")
    dark_info = checks.get("dark") or {}
    dark_exp = dark_info.get("expanded") or {}
    if dark_exp.get("longRowBg") == "rgb(233, 238, 246)" or dark_exp.get("longRowBg") == exp.get("longRowBg"):
        report["errors"].append(f"深色主题长字段仍使用浅色底：{dark_exp.get('longRowBg')}")
    modal = checks.get("settings_modal") or {}
    if (modal.get("cancelStyle") or {}).get("borderWidth") != "1px":
        report["errors"].append(f"取消按钮未描边：{modal.get('cancelStyle')}")
    if not modal.get("invalidMarked") or modal.get("invalidAria") != "true":
        report["errors"].append("非法容量输入未标记")
    if not (modal.get("afterPresetClick") or {}).get("invalidCleared"):
        report["errors"].append("切换容量预设后未清除非法标记")
    search_info = checks.get("search") or {}
    if search_info.get("kbdOpacityWhileQuery") != "0" or search_info.get("kbdOpacityAfterClear") != "1":
        report["errors"].append(f"搜索快捷键提示显隐异常：{search_info.get('kbdOpacityWhileQuery')} / {search_info.get('kbdOpacityAfterClear')}")
    time_info = checks.get("time_panel") or {}
    if not time_info.get("clearChip") or not time_info.get("closedByChip"):
        report["errors"].append(f"时间筛选胶囊清除未生效：{time_info}")
    for key, label in (("narrow_1000", "1000px"), ("narrow_760", "760px")):
        info = checks.get(key) or {}
        if (info.get("viewOverflow") or 0) > 0 or (info.get("bodyOverflowX") or 0) > 0:
            report["errors"].append(f"{label} 窄屏出现水平溢出：{info}")

    (out / "review_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if not report["errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())