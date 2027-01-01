"""DreamAV 0.52.0 扫描方案与历史复用无头真实界面验收。

检查重点：
  1. 扫描方案栏初始空态、保存当前配置（自定义目标 + 自定义引擎 + 深度 + 显示全部）；
  2. 方案命名表单：Esc 取消并恢复焦点、空名称校验、同名冲突提示与改名恢复、删除方案；
  3. 方案一键套用：模式 / 路径 / 引擎 / 强度 / 深度 / 显示全部全部还原；重载后方案仍在；
  4. 仅系统项目的自定义方案可套用且「开始扫描」可用；
  5. 扫描历史：威胁文件名摘要、旧记录按钮禁用、新记录「存为方案」带入配置并保存、「再次扫描」按历史参数真实发起扫描并写入新历史；
  6. 0.52.0 资源加载、无横向溢出与零运行时 JS 异常。

运行：.venv\\Scripts\\python.exe tools\\ui_ux_check_052.py [--shots <目录>] [--port 9383]
"""
from __future__ import annotations

import argparse
import json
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
from dreamav.scan import history as scan_history  # noqa: E402
from dreamav.scan import plans as scan_plans  # noqa: E402
from tools.ui_smoke import _Page, _WS, _devtools_target, _find_edge  # noqa: E402

TOASTS_JS = "[...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent)"
CHECKBOX_ENGINES_JS = (
    "[...document.querySelectorAll('.engine-grid input')]"
    ".filter(b => b.checked).map(b => b.id.replace(/^opt-/, ''))"
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots", default="")
    parser.add_argument("--port", type=int, default=9383)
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

    tmp_dir = Path(tempfile.mkdtemp(prefix="dreamav_plans052_"))
    probe_dir = tmp_dir / "probe"
    probe_dir.mkdir()
    probe_file = probe_dir / "dreamav_052_probe.txt"
    probe_file.write_text("DreamAV 0.52 scan plan probe file.\n" * 8, encoding="utf-8")
    plans_file = tmp_dir / "scan_plans.json"
    history_file = tmp_dir / "scan_history.json"

    # 隔离数据文件：绝不写入真实的 data/scan_plans.json 与 data/history/
    scan_plans.PLANS_FILE = plans_file
    scan_history.HISTORY_FILE = history_file
    new_entry = scan_history.append({
        "id": "histnew052",
        "finished_ts": 200.0,
        "finished_at": "2026-12-26 22:15:00",
        "started_at": "2026-12-26 22:14:58",
        "duration_s": 2.0,
        "mode": "custom",
        "profile": "fast",
        "profile_label": "快速",
        "source": "manual",
        "targets": 1,
        "categories": [],
        "stats": {"scanned": 2, "clean": 0, "malicious": 1, "suspicious": 1, "cached": 0},
        "threats": [
            {"path": r"D:\Downloads\evil.exe", "verdict": "malicious", "score": 0.97,
             "reasons": ["资源节尾部高熵", "重复 .rsrc"]},
            {"path": r"D:\Downloads\maybe.exe", "verdict": "suspicious", "score": 0.51,
             "reasons": ["脚本启发式"]},
        ],
        "spec": {
            "mode": "custom",
            "targets": [str(probe_file)],
            "categories": [],
            "engines": ["hashes"],
            "depth": 0,
            "profile": "fast",
            "show_all": False,
        },
        "log": "",
    }, history_file)
    scan_history.append({
        "id": "histold052",
        "finished_ts": 100.0,
        "finished_at": "2026-12-20 10:00:00",
        "started_at": "2026-12-20 09:59:50",
        "duration_s": 10.0,
        "mode": "quick",
        "profile": "fast",
        "profile_label": "快速",
        "source": "manual",
        "targets": 3,
        "categories": [],
        "stats": {"scanned": 10, "clean": 10, "malicious": 0, "suspicious": 0, "cached": 0},
        "threats": [],
        "log": "",
    }, history_file)

    api = ApiServer(port=0)
    api.start()
    profile = Path(tempfile.mkdtemp(prefix="dreamav_plans052_edge_"))
    proc = None
    page: _Page | None = None
    errs_first: list[str] = []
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

        def wait_app(timeout: int = 90) -> None:
            page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=timeout)
            page.wait_for("window.DreamAVBridge?.state?.connected === true", timeout=30)
            time.sleep(0.45)

        def click_plan(name: str) -> None:
            page.js(
                "(() => { const item = [...document.querySelectorAll('#scan-plan-chips .ux-plan-item')]"
                f".find(x => x.querySelector('.ux-plan-name')?.textContent === {json.dumps(name)});"
                " if (!item) return false; item.querySelector('.ux-plan-chip').click(); return true; })()"
            )

        def plan_chips() -> list[dict]:
            return page.js(
                "[...document.querySelectorAll('#scan-plan-chips .ux-plan-item')].map(item => ({"
                "name: item.querySelector('.ux-plan-name')?.textContent || '',"
                "meta: item.querySelector('.ux-plan-meta')?.textContent || '',"
                "title: item.querySelector('.ux-plan-chip')?.title || '',"
                "disabled: Boolean(item.querySelector('.ux-plan-chip')?.disabled)"
                "}))"
            ) or []

        def wait_plan_applied(name: str, timeout: float = 12.0) -> dict:
            page.wait_for(
                "(() => { const item = [...document.querySelectorAll('#scan-plan-chips .ux-plan-item')]"
                f".find(x => x.querySelector('.ux-plan-name')?.textContent === {json.dumps(name)});"
                " return Boolean(item); })()",
                timeout=timeout, interval=0.1,
            )
            return page.js(
                "(() => ({ mode: window.DreamAVBridge.state.mode,"
                " targets: [...window.DreamAVBridge.state.targets],"
                " customTargets: [...window.DreamAVBridge.state.customTargets],"
                " categories: [...window.DreamAVBridge.state.categories.entries()],"
                f" engines: {CHECKBOX_ENGINES_JS},"
                " depth: document.querySelector('#opt-depth')?.value,"
                " depthText: document.querySelector('#depth-value')?.textContent,"
                " intensity: window.DreamAVBridge.state.intensity,"
                " showAll: Boolean(document.querySelector('#opt-show-all')?.checked),"
                " hint: document.querySelector('#intensity-hint')?.textContent || '',"
                " pressed: [...document.querySelectorAll('.seg-btn[data-intensity]')].map(b => b.getAttribute('aria-pressed')),"
                " startDisabled: document.querySelector('#start-scan')?.disabled,"
                " startHidden: document.querySelector('#start-scan')?.hidden,"
                " targetChips: [...document.querySelectorAll('#target-chips .chip-path')].map(x => x.textContent),"
                " toast: " + TOASTS_JS + " }))()"
            )

        page.ws.call("Page.navigate", {"url": api.launch_url})
        time.sleep(1.2)
        wait_app()

        # ---- 初始状态
        initial = page.js(
            "(() => ({ bar: Boolean(document.querySelector('#scan-plans')),"
            " chips: document.querySelectorAll('#scan-plan-chips .ux-plan-item').length,"
            " emptyText: document.querySelector('#scan-plan-chips .ux-plan-empty')?.textContent || '',"
            " formHidden: document.querySelector('#scan-plan-form')?.hidden,"
            " saveDisabled: document.querySelector('#scan-plan-save')?.disabled,"
            " expanded: document.querySelector('#scan-plan-save')?.getAttribute('aria-expanded'),"
            " overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth }))()")
        check("0.52 扫描方案栏初始空态正确",
              isinstance(initial, dict) and initial.get("bar") is True and initial.get("chips") == 0
              and "一键套用" in (initial.get("emptyText") or "")
              and initial.get("formHidden") is True and initial.get("saveDisabled") is False
              and initial.get("expanded") == "false" and int(initial.get("overflowX") or 0) <= 1,
              initial)

        # ---- 构造自定义配置：探测文件 + 深度预设 + 取消 packers + 深度 3 + 显示全部
        page.js("document.querySelector('.mode[data-mode=\"custom\"]').click(); true")
        page.wait_for("window.DreamAVBridge.state.mode === 'custom'", timeout=15)
        time.sleep(0.25)
        page.js(
            "(() => { const i = document.querySelector('#path-input');"
            f" i.value = {json.dumps(str(probe_file))};"
            " document.querySelector('#add-path').click(); return true; })()")
        page.wait_for("window.DreamAVBridge.state.customTargets.length === 1", timeout=10)
        page.js("document.querySelector('.seg-btn[data-intensity=\"deep\"]').click(); true")
        time.sleep(0.15)
        configured = page.js(
            "(() => { const pack = document.querySelector('#opt-packers');"
            " if (pack && pack.checked) { pack.checked = false; pack.dispatchEvent(new Event('change', { bubbles: true })); }"
            " const depth = document.querySelector('#opt-depth');"
            " depth.value = '3'; depth.dispatchEvent(new Event('input', { bubbles: true }));"
            " const all = document.querySelector('#opt-show-all'); all.checked = true;"
            " all.dispatchEvent(new Event('change', { bubbles: true }));"
            f" return {{ engines: {CHECKBOX_ENGINES_JS}, depth: depth.value,"
            " depthText: document.querySelector('#depth-value').textContent,"
            " intensity: window.DreamAVBridge.state.intensity,"
            " hint: document.querySelector('#intensity-hint').textContent }; })()")
        check("自定义配置已切换为自定义引擎 + 深度 3 + 显示全部",
              isinstance(configured, dict) and configured.get("intensity") == ""
              and "packers" not in (configured.get("engines") or [])
              and "tree" in (configured.get("engines") or [])
              and len(configured.get("engines") or []) == 9
              and configured.get("depth") == "3" and configured.get("depthText") == "3"
              and "自定义引擎组合" in (configured.get("hint") or ""), configured)

        # ---- 表单 Esc 取消并还焦点
        page.js("document.querySelector('#scan-plan-save').click(); true")
        page.wait_for("document.querySelector('#scan-plan-form')?.hidden === false", timeout=5, interval=0.1)
        time.sleep(0.2)
        opened = page.js(
            "({ focus: document.activeElement?.id, expanded: document.querySelector('#scan-plan-save')?.getAttribute('aria-expanded'),"
            " saveText: document.querySelector('#scan-plan-save')?.textContent })")
        page.js(
            "document.querySelector('#scan-plan-name').dispatchEvent("
            "new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true })); true")
        time.sleep(0.12)
        escaped = page.js(
            "({ hidden: document.querySelector('#scan-plan-form')?.hidden,"
            " value: document.querySelector('#scan-plan-name')?.value,"
            " focus: document.activeElement?.id,"
            " expanded: document.querySelector('#scan-plan-save')?.getAttribute('aria-expanded') })")
        check("保存表单打开后焦点进入名称输入框，Esc 取消并恢复焦点",
              isinstance(opened, dict) and opened.get("focus") == "scan-plan-name"
              and opened.get("expanded") == "true" and opened.get("saveText") == "收起"
              and isinstance(escaped, dict) and escaped.get("hidden") is True
              and escaped.get("value") == "" and escaped.get("focus") == "scan-plan-save"
              and escaped.get("expanded") == "false", {"opened": opened, "escaped": escaped})

        # ---- 空名称校验
        page.js("document.querySelector('#scan-plan-save').click(); true")
        page.wait_for("document.querySelector('#scan-plan-form')?.hidden === false", timeout=5, interval=0.1)
        page.js("document.querySelector('#scan-plan-confirm').click(); true")
        time.sleep(0.25)
        empty_name = page.js(
            "({ hidden: document.querySelector('#scan-plan-form')?.hidden, focus: document.activeElement?.id,"
            " toast: " + TOASTS_JS + " })")
        check("空名称保存被阻止并提示，表单保持打开",
              isinstance(empty_name, dict) and empty_name.get("hidden") is False
              and any("请先填写方案名称" in t for t in empty_name.get("toast") or []),
              empty_name)

        # ---- 保存第一个方案
        page.js(
            "(() => { const i = document.querySelector('#scan-plan-name'); i.value = '样本深扫';"
            " document.querySelector('#scan-plan-confirm').click(); return true; })()")
        page.wait_for(
            "window.DreamAVBridge.state.scanPlans.length === 1 && window.DreamAVBridge.state.planFormOpen === false",
            timeout=10, interval=0.1)
        time.sleep(0.2)
        saved_rows = scan_plans.list_items(plans_file)
        first_plan = saved_rows[0] if saved_rows else {}
        page_after_save = page.js(
            "({ chips: document.querySelectorAll('#scan-plan-chips .ux-plan-item').length,"
            " formHidden: document.querySelector('#scan-plan-form')?.hidden,"
            " inputValue: document.querySelector('#scan-plan-name')?.value,"
            " toast: " + TOASTS_JS + ","
            " focus: document.activeElement?.id })")
        chips_after_first = plan_chips()
        expected_first = {
            "name": "样本深扫", "mode": "custom", "targets": [str(probe_file)],
            "categories": [], "depth": 3, "intensity": "custom", "profile": "ultra",
            "show_all": True,
        }
        first_ok = bool(first_plan) and all(first_plan.get(k) == v for k, v in expected_first.items())
        first_ok = first_ok and "packers" not in (first_plan.get("engines") or [])
        first_ok = first_ok and len(first_plan.get("engines") or []) == 9
        check("保存当前配置为扫描方案并写入存储",
              first_ok and page_after_save.get("chips") == 1 and page_after_save.get("formHidden") is True
              and page_after_save.get("inputValue") == ""
              and any("已保存扫描方案「样本深扫」" in t for t in page_after_save.get("toast") or []),
              {"plan": first_plan, "page": page_after_save})
        check("方案胶囊显示名称与紧凑参数摘要，悬停包含完整信息",
              len(chips_after_first) == 1
              and chips_after_first[0]["name"] == "样本深扫"
              and "自定义" in chips_after_first[0]["meta"] and "1 个路径" in chips_after_first[0]["meta"]
              and "自定义引擎" in chips_after_first[0]["meta"] and "深度 3" in chips_after_first[0]["meta"]
              and str(probe_file) in chips_after_first[0]["title"]
              and chips_after_first[0]["disabled"] is False, chips_after_first)
        if shots:
            page.shot(shots / "01_plan_saved.png")

        # ---- 同名冲突提示 + 改名保存 + 删除
        page.js("document.querySelector('#scan-plan-save').click(); true")
        page.wait_for("document.querySelector('#scan-plan-form')?.hidden === false", timeout=5, interval=0.1)
        page.js(
            "(() => { const i = document.querySelector('#scan-plan-name'); i.value = '样本深扫';"
            " document.querySelector('#scan-plan-confirm').click(); return true; })()")
        page.wait_for(
            "[...document.querySelectorAll('#toast-stack .toast-text')].some(x => x.textContent.includes('同名方案已存在'))",
            timeout=8, interval=0.1)
        time.sleep(0.15)
        duplicate = page.js(
            "({ formHidden: document.querySelector('#scan-plan-form')?.hidden,"
            " focus: document.activeElement?.id,"
            " confirmDisabled: document.querySelector('#scan-plan-confirm')?.disabled,"
            " chips: document.querySelectorAll('#scan-plan-chips .ux-plan-item').length,"
            " toast: " + TOASTS_JS + " })")
        check("同名方案被拒绝并提示，表单保持打开可修改",
              isinstance(duplicate, dict) and duplicate.get("formHidden") is False
              and duplicate.get("confirmDisabled") is False and duplicate.get("chips") == 1
              and len(scan_plans.list_items(plans_file)) == 1
              and any("同名方案已存在" in t for t in duplicate.get("toast") or []), duplicate)
        page.js(
            "(() => { const i = document.querySelector('#scan-plan-name'); i.value = '临时方案';"
            " document.querySelector('#scan-plan-confirm').click(); return true; })()")
        page.wait_for(
            "window.DreamAVBridge.state.scanPlans.length === 2 && window.DreamAVBridge.state.planFormOpen === false",
            timeout=10, interval=0.1)
        time.sleep(0.15)
        page.js(
            "(() => { const item = [...document.querySelectorAll('#scan-plan-chips .ux-plan-item')]"
            ".find(x => x.querySelector('.ux-plan-name')?.textContent === '临时方案');"
            " if (!item) return false; item.querySelector('.ux-plan-del').click(); return true; })()")
        page.wait_for("window.DreamAVBridge.state.scanPlans.length === 1", timeout=8, interval=0.1)
        time.sleep(0.15)
        deleted = page.js("({ chips: document.querySelectorAll('#scan-plan-chips .ux-plan-item').length,"
                          " toast: " + TOASTS_JS + " })")
        check("删除方案后立即从列表与存储移除",
              isinstance(deleted, dict) and deleted.get("chips") == 1
              and [row["name"] for row in scan_plans.list_items(plans_file)] == ["样本深扫"]
              and any("已删除扫描方案「临时方案」" in t for t in deleted.get("toast") or []), deleted)

        # ---- 切走去参数，再点击方案套用全部配置
        page.js(
            "(() => { document.querySelector('.mode[data-mode=\"quick\"]').click(); return true; })()")
        page.wait_for("window.DreamAVBridge.state.mode === 'quick'", timeout=15)
        time.sleep(0.25)
        page.js(
            "(() => { document.querySelector('.seg-btn[data-intensity=\"fast\"]').click();"
            " const all = document.querySelector('#opt-show-all'); all.checked = false;"
            " all.dispatchEvent(new Event('change', { bubbles: true }));"
            " const clean = document.querySelector('#opt-show-clean'); if (clean) clean.checked = false;"
            " return true; })()")
        time.sleep(0.2)
        before_apply = page.js(
            f"({{ mode: window.DreamAVBridge.state.mode, engines: {CHECKBOX_ENGINES_JS},"
            " depth: document.querySelector('#opt-depth').value, intensity: window.DreamAVBridge.state.intensity,"
            " showAll: document.querySelector('#opt-show-all').checked })")
        click_plan("样本深扫")
        page.wait_for(
            "window.DreamAVBridge.state.mode === 'custom' && window.DreamAVBridge.state.intensity === ''"
            " && document.querySelector('#opt-depth')?.value === '3'",
            timeout=12, interval=0.1)
        time.sleep(0.2)
        applied = wait_plan_applied("样本深扫")
        expected_engines = first_plan.get("engines") or []
        check("点击方案一键还原模式、路径、引擎、深度与显示全部",
              before_apply.get("mode") == "quick" and before_apply.get("intensity") == "fast"
              and applied.get("mode") == "custom" and applied.get("intensity") == ""
              and applied.get("customTargets") == [str(probe_file)]
              and applied.get("targets") == [str(probe_file)]
              and applied.get("categories") == []
              and applied.get("engines") == expected_engines
              and "packers" not in applied.get("engines", [])
              and applied.get("depth") == "3" and applied.get("depthText") == "3"
              and applied.get("showAll") is True
              and applied.get("pressed") == ["false", "false", "false"]
              and "自定义引擎组合" in (applied.get("hint") or "")
              and str(probe_file) in (applied.get("targetChips") or [])
              and any("已套用「样本深扫」" in t for t in applied.get("toast") or []),
              {"before": before_apply, "applied": applied})
        if shots:
            page.shot(shots / "02_plan_applied.png")

        # ---- 仅系统项目的方案：重载后仍在，可套用且开始扫描可用
        category_plan = scan_plans.save({
            "name": "系统服务巡检", "mode": "custom", "categories": ["services"],
            "engines": ["tree", "yara"], "depth": 1, "intensity": "custom", "show_all": False,
        }, plans_file)
        errs_first = page.js("window.__uxErrs || []") or []
        page.js("location.reload(); true")
        time.sleep(1.0)
        wait_app()
        page.wait_for("window.DreamAVBridge.state.scanPlans.length === 2", timeout=20, interval=0.1)
        reloaded_chips = plan_chips()
        click_plan("系统服务巡检")
        page.wait_for(
            "window.DreamAVBridge.state.mode === 'custom' && window.DreamAVBridge.state.categories.has('services')",
            timeout=15, interval=0.1)
        time.sleep(0.25)
        category_applied = wait_plan_applied("系统服务巡检")
        cat_info = (category_applied.get("categories") or [[None, None]])[0][1] or {}
        check("重载后方案仍保留，仅系统项目的自定义方案可套用并允许启动扫描",
              [c["name"] for c in reloaded_chips] == ["系统服务巡检", "样本深扫"]
              and category_plan["id"]
              and category_applied.get("mode") == "custom"
              and category_applied.get("customTargets") == [] and category_applied.get("targets") == []
              and len(category_applied.get("categories") or []) == 1
              and (cat_info.get("label") in ("服务与驱动", "services"))
              and category_applied.get("engines") == ["tree", "yara"]
              and category_applied.get("depth") == "1" and category_applied.get("intensity") == ""
              and category_applied.get("showAll") is False
              and category_applied.get("startDisabled") is False and category_applied.get("startHidden") is False
              and any("服务与驱动" in text for text in category_applied.get("targetChips") or []),
              {"chips": reloaded_chips, "applied": category_applied})
        if shots:
            page.shot(shots / "03_category_plan.png")

        # ---- 历史面板：威胁摘要、旧记录禁用、新记录可复用
        page.js("document.querySelector('.rail-btn[data-workspace=\"logs\"]').click(); true")
        page.wait_for("document.querySelector('[data-workspace-tab=\"schedule\"]') !== null", timeout=15, interval=0.1)
        page.js("document.querySelector('[data-workspace-tab=\"schedule\"]').click(); true")
        page.wait_for(
            "window.DreamAVBridge.state.panel === 'schedule'"
            " && document.querySelectorAll('#history-list .history-item').length === 2",
            timeout=20, interval=0.1)
        time.sleep(0.3)
        history_rows = page.js(
            "[...document.querySelectorAll('#history-list .history-item')].map(row => ({"
            " text: row.textContent,"
            " threats: [...row.querySelectorAll('.history-threat')].map(x => x.textContent),"
            " titles: [...row.querySelectorAll('.history-threat')].map(x => x.title),"
            " more: row.querySelector('.history-threat-more')?.textContent || '',"
            " rerunDisabled: row.querySelector('[data-history-rerun]')?.disabled,"
            " planDisabled: row.querySelector('[data-history-plan]')?.disabled,"
            " rerunId: row.querySelector('[data-history-rerun]')?.dataset.historyRerun || '',"
            " rerunTitle: row.querySelector('[data-history-rerun]')?.title || ''"
            "}))")
        new_row = history_rows[0] if history_rows else {}
        old_row = history_rows[1] if len(history_rows) > 1 else {}
        check("历史行显示威胁文件名摘要，旧记录复用按钮禁用",
              len(history_rows) == 2
              and new_row.get("rerunId") == "histnew052"
              and new_row.get("threats") == ["恶意evil.exe", "可疑maybe.exe"]
              and len(new_row.get("titles") or []) == 2
              and "evil.exe" in (new_row["titles"][0] or "") and "资源节尾部高熵" in new_row["titles"][0]
              and "maybe.exe" in (new_row["titles"][1] or "") and "脚本启发式" in new_row["titles"][1]
              and new_row.get("rerunDisabled") is False and new_row.get("planDisabled") is False
              and old_row.get("rerunId") == "histold052"
              and old_row.get("threats") == []
              and old_row.get("rerunDisabled") is True and old_row.get("planDisabled") is True
              and "旧记录未保存" in (old_row.get("rerunTitle") or ""),
              history_rows)
        if shots:
            page.js(
                "(() => { const card = document.querySelector('#history-list')?.closest('.panel-card');"
                " if (card) card.scrollIntoView({ block: 'center' }); return true; })()")
            time.sleep(0.3)
            page.shot(shots / "04_history_reuse.png")

        # ---- 历史「存为方案」：带入历史配置 + 预填名称 + 保存
        page.js(
            "(() => { const row = [...document.querySelectorAll('#history-list .history-item')]"
            ".find(x => x.querySelector('[data-history-rerun]')?.dataset.historyRerun === 'histnew052');"
            " if (!row) return false; row.querySelector('[data-history-plan]').click(); return true; })()")
        page.wait_for(
            "window.DreamAVBridge.state.panel === null && window.DreamAVBridge.state.planFormOpen === true",
            timeout=15, interval=0.1)
        time.sleep(0.2)
        history_plan_form = page.js(
            "({ panel: window.DreamAVBridge.state.panel,"
            " mode: window.DreamAVBridge.state.mode,"
            " customTargets: [...window.DreamAVBridge.state.customTargets],"
            " categoriesSize: window.DreamAVBridge.state.categories.size,"
            f" engines: {CHECKBOX_ENGINES_JS},"
            " depth: document.querySelector('#opt-depth')?.value,"
            " intensity: window.DreamAVBridge.state.intensity,"
            " formHidden: document.querySelector('#scan-plan-form')?.hidden,"
            " prefill: document.querySelector('#scan-plan-name')?.value || '',"
            " focus: document.activeElement?.id,"
            " toast: " + TOASTS_JS + " })")
        check("历史「存为方案」带入完整配置、预填名称并聚焦输入框",
              isinstance(history_plan_form, dict) and history_plan_form.get("panel") is None
              and history_plan_form.get("mode") == "custom"
              and history_plan_form.get("customTargets") == [str(probe_file)]
              and history_plan_form.get("categoriesSize") == 0
              and history_plan_form.get("engines") == ["hashes"]
              and history_plan_form.get("depth") == "0" and history_plan_form.get("intensity") == ""
              and history_plan_form.get("formHidden") is False
              and "配置" in (history_plan_form.get("prefill") or "")
              and history_plan_form.get("focus") == "scan-plan-name"
              and any("已带入历史扫描配置" in t for t in history_plan_form.get("toast") or []),
              history_plan_form)
        page.js(
            "(() => { const i = document.querySelector('#scan-plan-name'); i.value = '历史复扫方案';"
            " document.querySelector('#scan-plan-confirm').click(); return true; })()")
        page.wait_for(
            "window.DreamAVBridge.state.scanPlans.length === 3 && window.DreamAVBridge.state.planFormOpen === false",
            timeout=10, interval=0.1)
        time.sleep(0.2)
        history_plan = next((row for row in scan_plans.list_items(plans_file) if row["name"] == "历史复扫方案"), {})
        expected_history_plan = {
            "mode": "custom", "targets": [str(probe_file)], "categories": [],
            "engines": ["hashes"], "depth": 0, "intensity": "custom", "profile": "fast",
            "show_all": False,
        }
        check("历史配置可保存为命名方案且参数完整",
              bool(history_plan) and all(history_plan.get(k) == v for k, v in expected_history_plan.items()),
              history_plan)
        if shots:
            page.shot(shots / "05_history_plan_saved.png")

        # ---- 历史「再次扫描」：先把界面切回快速，验证按历史参数恢复并真实发起扫描
        page.js("document.querySelector('.mode[data-mode=\"quick\"]').click(); true")
        page.wait_for("window.DreamAVBridge.state.mode === 'quick'", timeout=15, interval=0.1)
        time.sleep(0.2)
        page.js(
            "(() => { window.__scanReq = []; window.__scanRes = []; window.__origFetchScan = window.fetch;"
            " window.fetch = (...a) => { const u = String(a[0] || '');"
            "   const p = window.__origFetchScan(...a);"
            "   if (u.includes('/api/start_scan')) {"
            "     try { window.__scanReq.push(JSON.parse(a[1].body)); }"
            "     catch (e) { window.__scanReq.push({ raw: String(a[1] && a[1].body) }); }"
            "     p.then(r => r.clone().json().then(j => window.__scanRes.push(j)).catch(() => {}), () => {});"
            "   }"
            "   return p; }; return true; })()")
        page.js("document.querySelector('.rail-btn[data-workspace=\"logs\"]').click(); true")
        page.wait_for("document.querySelector('[data-workspace-tab=\"schedule\"]') !== null", timeout=15, interval=0.1)
        page.js("document.querySelector('[data-workspace-tab=\"schedule\"]').click(); true")
        page.wait_for(
            "window.DreamAVBridge.state.panel === 'schedule'"
            " && document.querySelectorAll('#history-list .history-item').length === 2",
            timeout=20, interval=0.1)
        time.sleep(0.25)
        clicked = page.js(
            "(() => { const row = [...document.querySelectorAll('#history-list .history-item')]"
            ".find(x => x.querySelector('[data-history-rerun]')?.dataset.historyRerun === 'histnew052');"
            " if (!row) return false; row.querySelector('[data-history-rerun]').click(); return true; })()")
        start_resp = None
        deadline = time.time() + 10.0
        while time.time() < deadline:
            start_resp = page.js("(window.__scanRes || [])[0] || null")
            if start_resp is not None:
                break
            time.sleep(0.06)
        # 等待真实扫描完成并写入新历史（最多 90 秒）
        deadline = time.time() + 90.0
        latest_rows: list[dict] = []
        while time.time() < deadline:
            latest_rows = scan_history.load(5, history_file)
            if len(latest_rows) >= 3:
                break
            time.sleep(0.15)
        time.sleep(0.35)
        if latest_rows and len(latest_rows) >= 3:
            page.wait_for("window.DreamAVBridge.state.scanning === false", timeout=10, interval=0.1)
        raw_scan_req = page.js("(window.__scanReq || [])[0] || null")
        scan_req = None
        if isinstance(raw_scan_req, dict):
            req_args = raw_scan_req.get("args")
            scan_req = req_args[0] if isinstance(req_args, list) and req_args else raw_scan_req
        scan_toasts = page.js(TOASTS_JS) or []
        expected_scan = {
            "mode": "custom",
            "targets": [str(probe_file)],
            "categories": [],
            "options": {
                "engines": ["hashes"], "depth": 0, "profile": "fast", "show_all": False,
            },
        }
        check("历史「再次扫描」关闭面板并按历史参数发起扫描",
              clicked is True and isinstance(start_resp, dict) and start_resp.get("ok") is True
              and isinstance(scan_req, dict) and scan_req == expected_scan,
              {"clicked": clicked, "response": start_resp, "rawRequest": raw_scan_req, "request": scan_req, "toasts": scan_toasts})
        latest = latest_rows[0] if latest_rows else {}
        expected_spec = {
            "mode": "custom", "targets": [str(probe_file)], "categories": [],
            "engines": ["hashes"], "depth": 0, "profile": "fast", "show_all": False,
        }
        check("「再次扫描」真实完成并追加带 spec 的新历史",
              len(latest_rows) == 3 and latest.get("id") not in ("histnew052", "histold052")
              and latest.get("spec") == expected_spec
              and int((latest.get("stats") or {}).get("scanned") or 0) >= 1,
              {"latest": latest, "count": len(latest_rows)})

        # ---- 最终：无横向溢出、无 JS 异常、状态恢复
        final_state = page.js(
            "({ scanning: window.DreamAVBridge.state.scanning,"
            " panel: window.DreamAVBridge.state.panel,"
            " overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,"
            " errs: window.__uxErrs || [],"
            " toast: " + TOASTS_JS + " })")
        all_errors = list(errs_first) + list(final_state.get("errs") or [])
        check("无运行时 JS 异常且页面无横向溢出",
              len(all_errors) == 0 and int(final_state.get("overflowX") or 0) <= 1
              and final_state.get("scanning") is False,
              {"errors": all_errors[:4], "final": final_state})

        # ---- 1100px 窄窗口：方案栏自动换行且不产生横向溢出
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1100, "height": 900, "deviceScaleFactor": 1, "mobile": False,
        })
        time.sleep(0.35)
        narrow = page.js(
            "({ overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,"
            " plans: document.querySelectorAll('#scan-plan-chips .ux-plan-item').length,"
            " barWidth: document.querySelector('#scan-plans')?.getBoundingClientRect().width || 0,"
            " saveVisible: (() => { const b = document.querySelector('#scan-plan-save');"
            "   if (!b) return false; const r = b.getBoundingClientRect();"
            "   return r.width > 0 && r.right <= window.innerWidth + 1; })() })")
        check("1100px 窄窗口下方案栏不横向溢出且保存按钮可见",
              narrow.get("overflowX") is not None and int(narrow["overflowX"]) <= 1
              and narrow.get("plans") == 3 and narrow.get("saveVisible") is True,
              narrow)
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
        })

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
        shutil.rmtree(tmp_dir, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    for name, ok, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if not ok else ""))
    print(f"\n{passed}/{len(results)} 项通过")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())