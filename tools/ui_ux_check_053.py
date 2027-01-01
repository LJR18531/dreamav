"""DreamAV 0.53.0 定时计划绑定扫描方案无头真实界面验收。

检查重点：
  1. 计划表单「扫描方式」保留内置 quick/full/custom，并动态出现「我的扫描方案」optgroup；
  2. 选择方案后显示方案摘要与悬停完整参数，隐藏指定目录输入，提交 plan_id；
  3. 绑定方案的计划落盘正确（plan_id / plan_name / mode / targets），不受旧目录输入影响；
  4. 列表显示「扫描方案」徽标与方案摘要；方案被删除后计划标为缺失、禁用「立即运行」并明确提示；
  5. 绑定方案的计划「立即运行」走真实扫描，按方案的引擎/深度/预设/显示全部执行并写入 source=schedule 的历史；
  6. 1440 与 1100 宽度无横向溢出、零运行时 JS 异常。

运行：.venv\\Scripts\\python.exe tools\\ui_ux_check_053.py [--shots <目录>] [--port 9384]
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
from dreamav.scan import schedule as scan_schedule  # noqa: E402
from tools.ui_smoke import _Page, _WS, _devtools_target, _find_edge  # noqa: E402

TOASTS_JS = "[...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent)"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots", default="")
    parser.add_argument("--port", type=int, default=9384)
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

    tmp_dir = Path(tempfile.mkdtemp(prefix="dreamav_sched053_"))
    probe_dir = tmp_dir / "probe"
    probe_dir.mkdir()
    probe_file = probe_dir / "dreamav_053_probe.txt"
    probe_file.write_text("DreamAV 0.53 schedule plan probe file.\n" * 8, encoding="utf-8")
    plans_file = tmp_dir / "scan_plans.json"
    schedules_file = tmp_dir / "schedules.json"
    history_file = tmp_dir / "scan_history.json"

    # 临时隔离：绝不读写真实 data/scan_plans.json、data/schedules.json、历史文件。
    scan_plans.PLANS_FILE = plans_file
    scan_schedule.SCHEDULE_FILE = schedules_file
    scan_history.HISTORY_FILE = history_file

    plan_a = scan_plans.save({
        "name": "探针快扫", "mode": "custom", "targets": [str(probe_file)], "categories": [],
        "engines": ["hashes"], "depth": 0, "intensity": "custom", "profile": "fast",
        "show_all": False,
    }, plans_file)
    plan_b = scan_plans.save({
        "name": "系统服务巡检", "mode": "custom", "targets": [], "categories": ["services"],
        "engines": ["tree", "yara"], "depth": 1, "intensity": "custom", "profile": "ultra",
        "show_all": False,
    }, plans_file)
    # 预置一条绑定已删除方案的计划，验证缺失态。
    doomed = scan_plans.save({
        "name": "已删除的旧方案", "mode": "quick", "engines": ["hashes"], "depth": 0,
        "intensity": "fast", "profile": "fast", "show_all": False,
    }, plans_file)
    missing_schedule = scan_schedule.add({
        "name": "旧方案计划", "kind": "daily", "time": "07:30", "plan_id": doomed["id"],
    }, schedules_file)
    missing_schedule_id = missing_schedule["id"]
    scan_plans.remove(doomed["id"], plans_file)

    api = ApiServer(port=0)
    api.start()
    profile = Path(tempfile.mkdtemp(prefix="dreamav_sched053_edge_"))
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

        def open_schedule() -> None:
            page.js("document.querySelector('.rail-btn[data-workspace=\"logs\"]')?.click(); true")
            page.wait_for(
                "document.querySelector('[data-workspace-tab=\"schedule\"]') !== null",
                timeout=15, interval=0.1,
            )
            page.js("document.querySelector('[data-workspace-tab=\"schedule\"]')?.click(); true")
            page.wait_for(
                "window.DreamAVBridge.state.panel === 'schedule'"
                " && document.querySelectorAll('#schedule-list .schedule-item').length >= 1",
                timeout=20, interval=0.1,
            )
            time.sleep(0.25)

        def wait_schedule_count(expected: int, timeout: float = 10.0) -> bool:
            return bool(page.wait_for(
                f"document.querySelectorAll('#schedule-list .schedule-item').length === {expected}",
                timeout=timeout, interval=0.1,
            ))

        def schedule_rows() -> list[dict]:
            return page.js(
                "[...document.querySelectorAll('#schedule-list .schedule-item')].map(row => ({"
                " id: row.dataset.scheduleId || '', text: row.textContent,"
                " title: row.querySelector('.schedule-title')?.textContent || '',"
                " badge: row.querySelector('.schedule-plan-badge')?.textContent || '',"
                " badgeMissing: Boolean(row.querySelector('.schedule-plan-badge.is-missing')),"
                " badgeTitle: row.querySelector('.schedule-plan-badge')?.title || '',"
                " warn: row.querySelector('.schedule-meta.is-warn')?.textContent || '',"
                " meta: [...row.querySelectorAll('.schedule-meta')].map(x => x.textContent).join(' | '),"
                " runDisabled: Boolean(row.querySelector('[data-schedule-run]')?.disabled),"
                " runTitle: row.querySelector('[data-schedule-run]')?.title || ''"
                "}))"
            ) or []

        def mode_option_values() -> list[str]:
            return page.js(
                "[...document.querySelectorAll('#schedule-mode option')].map(o => o.value)"
            ) or []

        def select_mode(value: str) -> None:
            page.js(
                "(() => { const s = document.querySelector('#schedule-mode');"
                f" s.value = {json.dumps(value)};"
                " s.dispatchEvent(new Event('change', { bubbles: true })); return true; })()"
            )
            time.sleep(0.12)

        def fill_schedule(name: str, time_value: str) -> None:
            page.js(
                "(() => {"
                f" document.querySelector('#schedule-name').value = {json.dumps(name)};"
                f" document.querySelector('#schedule-time').value = {json.dumps(time_value)};"
                " document.querySelector('#schedule-add').click(); return true; })()"
            )

        page.ws.call("Page.navigate", {"url": api.launch_url})
        time.sleep(1.2)
        wait_app()
        open_schedule()
        plan_a_value = f"plan:{plan_a['id']}"
        plan_b_value = f"plan:{plan_b['id']}"
        page.wait_for(
            f"[...document.querySelectorAll('#schedule-mode option')].some(o => o.value === {json.dumps(plan_a_value)})"
            f" && [...document.querySelectorAll('#schedule-mode option')].some(o => o.value === {json.dumps(plan_b_value)})",
            timeout=15, interval=0.1,
        )

        # ---- 1. 表单选项：内置模式 + 我的扫描方案
        initial_options = page.js(
            "[...document.querySelectorAll('#schedule-mode option')].map(o => ({"
            " value: o.value, text: o.textContent.trim(),"
            " group: o.parentElement?.tagName || '', label: o.parentElement?.label || '' }))"
        ) or []
        opt_values = [o.get("value") for o in initial_options]
        option_check = (
            opt_values[:3] == ["quick", "full", "custom"]
            and plan_a_value in opt_values and plan_b_value in opt_values
            and len(opt_values) == 5
            and not any(str(v).startswith("plan:") and v not in (plan_a_value, plan_b_value) for v in opt_values)
            and any(o.get("label") == "我的扫描方案" and o.get("value") == plan_a_value for o in initial_options)
            and any(o.get("text") == "探针快扫" for o in initial_options)
            and any(o.get("text") == "系统服务巡检" for o in initial_options)
        )
        initial_form = page.js(
            "({ hintHidden: document.querySelector('#schedule-plan-hint')?.hidden,"
            " hintText: document.querySelector('#schedule-plan-hint')?.textContent || '',"
            " targetsHidden: document.querySelector('#schedule-targets')?.hidden,"
            " modeTitle: document.querySelector('#schedule-mode')?.title || '',"
            " overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth })"
        )
        check("计划表单动态出现「我的扫描方案」选项并保留三种内置模式",
              option_check and isinstance(initial_form, dict)
              and initial_form.get("hintHidden") is True and initial_form.get("targetsHidden") is True
              and "扫描方案" in (initial_form.get("modeTitle") or "")
              and int(initial_form.get("overflowX") or 0) <= 1,
              {"options": initial_options, "form": initial_form})

        # ---- 2. 缺失方案（预置）的列表展示
        missing_rows = schedule_rows()
        missing_row = next((r for r in missing_rows if r.get("id") == missing_schedule_id), {})
        check("绑定方案被删除的计划标记缺失、禁用立即运行并提示重建",
              len(missing_rows) == 1
              and missing_row.get("badge") == "方案已缺失"
              and missing_row.get("badgeMissing") is True
              and "旧方案计划" in (missing_row.get("title") or "")
              and "已删除的旧方案" in (missing_row.get("meta") or "")
              and "绑定的扫描方案「已删除的旧方案」已删除" in (missing_row.get("warn") or "")
              and missing_row.get("runDisabled") is True
              and "已删除" in (missing_row.get("runTitle") or ""),
              missing_rows)

        # ---- 3. 选择方案 A：表单提示、摘要、悬停详情、名称占位
        select_mode(plan_a_value)
        hint_a = page.js(
            "({ hidden: document.querySelector('#schedule-plan-hint')?.hidden,"
            " text: document.querySelector('#schedule-plan-hint')?.textContent || '',"
            " title: document.querySelector('#schedule-plan-hint')?.title || '',"
            " targetsHidden: document.querySelector('#schedule-targets')?.hidden,"
            " placeholder: document.querySelector('#schedule-name')?.placeholder || '',"
            " selected: document.querySelector('#schedule-mode')?.value || '' })"
        )
        check("选择扫描方案后显示方案摘要与悬停完整参数并隐藏指定目录输入",
              isinstance(hint_a, dict) and hint_a.get("hidden") is False
              and "将套用扫描方案「探针快扫」" in (hint_a.get("text") or "")
              and "1 个路径" in (hint_a.get("text") or "")
              and "深度 0" in (hint_a.get("text") or "")
              and str(probe_file) in (hint_a.get("title") or "")
              and "套用扫描方案「探针快扫」" in (hint_a.get("title") or "")
              and hint_a.get("targetsHidden") is True
              and "探针快扫" in (hint_a.get("placeholder") or "")
              and hint_a.get("selected") == plan_a_value,
              hint_a)
        if shots:
            page.js(
                "(() => { const card = document.querySelector('#schedule-mode')?.closest('.panel-card');"
                " if (card) card.scrollIntoView({ block: 'start' }); return true; })()")
            time.sleep(0.3)
            page.shot(shots / "01_schedule_plan_hint.png")

        # ---- 4. 添加计划 A（绑定探针快扫）
        fill_schedule("探针定时计划", "06:45")
        added_a_ui = wait_schedule_count(2)
        time.sleep(0.2)
        rows_after_a = schedule_rows()
        stored_rows = scan_schedule.list_items(schedules_file)
        stored_a = next((row for row in stored_rows if row.get("name") == "探针定时计划"), {})
        row_a = next((r for r in rows_after_a if r.get("id") == stored_a.get("id")), {})
        toasts_a = page.js(TOASTS_JS) or []
        check("添加绑定方案的计划后落盘 plan_id 且列表显示方案徽标与摘要",
              added_a_ui and bool(stored_a)
              and stored_a.get("plan_id") == plan_a["id"]
              and stored_a.get("plan_name") == "探针快扫"
              and stored_a.get("mode") == "custom" and stored_a.get("targets") == []
              and stored_a.get("time") == "06:45"
              and row_a.get("badge") == "扫描方案" and row_a.get("badgeMissing") is False
              and "方案「探针快扫」" in (row_a.get("meta") or "")
              and "1 个路径" in (row_a.get("meta") or "")
              and row_a.get("runDisabled") is False
              and "探针快扫" in (row_a.get("badgeTitle") or "")
              and any("将按方案「探针快扫」扫描" in t for t in toasts_a),
              {"stored": stored_a, "row": row_a, "toasts": toasts_a})

        # ---- 5. 先切到内置指定目录并写入旧文本，再切方案 B：目标不应被提交
        select_mode("custom")
        custom_ui = page.js(
            "({ targetsHidden: document.querySelector('#schedule-targets')?.hidden,"
            " hintHidden: document.querySelector('#schedule-plan-hint')?.hidden,"
            " hintText: document.querySelector('#schedule-plan-hint')?.textContent || '' })")
        temp_target = r"C:\Windows\Temp"
        page.js(
            "(() => { const t = document.querySelector('#schedule-targets');"
            " t.value = " + json.dumps(temp_target) + "; return true; })()")
        select_mode(plan_b_value)
        hint_b = page.js(
            "({ hidden: document.querySelector('#schedule-plan-hint')?.hidden,"
            " text: document.querySelector('#schedule-plan-hint')?.textContent || '',"
            " title: document.querySelector('#schedule-plan-hint')?.title || '',"
            " targetsHidden: document.querySelector('#schedule-targets')?.hidden,"
            " targetsValue: document.querySelector('#schedule-targets')?.value || '',"
            " placeholder: document.querySelector('#schedule-name')?.placeholder || '' })")
        fill_schedule("服务巡检计划", "07:15")
        added_b_ui = wait_schedule_count(3)
        time.sleep(0.2)
        stored_rows = scan_schedule.list_items(schedules_file)
        stored_b = next((row for row in stored_rows if row.get("name") == "服务巡检计划"), {})
        rows_after_b = schedule_rows()
        row_b = next((r for r in rows_after_b if r.get("id") == stored_b.get("id")), {})
        check("仅系统项目方案可绑定为计划，切换方案后旧目录输入不会提交",
              isinstance(custom_ui, dict) and custom_ui.get("targetsHidden") is False
              and custom_ui.get("hintHidden") is True and custom_ui.get("hintText") == ""
              and isinstance(hint_b, dict) and hint_b.get("hidden") is False
              and "将套用扫描方案「系统服务巡检」" in (hint_b.get("text") or "")
              and "1 个系统项目" in (hint_b.get("text") or "")
              and hint_b.get("targetsHidden") is True
              and hint_b.get("targetsValue") == temp_target
              and "系统服务巡检" in (hint_b.get("placeholder") or "")
              and added_b_ui and stored_b.get("plan_id") == plan_b["id"]
              and stored_b.get("plan_name") == "系统服务巡检"
              and stored_b.get("mode") == "custom" and stored_b.get("targets") == []
              and row_b.get("badge") == "扫描方案"
              and "方案「系统服务巡检」" in (row_b.get("meta") or "")
              and "1 个系统项目" in (row_b.get("meta") or ""),
              {"customUi": custom_ui, "hintB": hint_b, "stored": stored_b, "row": row_b})

        # ---- 6. 绑定探针方案的计划「立即运行」：真实扫描并写入 source=schedule 历史
        plan_a_schedule_id = stored_a["id"]
        clicked_run = page.js(
            "(() => { const row = [...document.querySelectorAll('#schedule-list .schedule-item')]"
            f".find(x => x.dataset.scheduleId === {json.dumps(plan_a_schedule_id)});"
            " if (!row) return false; const b = row.querySelector('[data-schedule-run]');"
            " if (!b || b.disabled) return false; b.click(); return true; })()"
        )
        hist_rows: list[dict] = []
        deadline = time.time() + 90.0
        while time.time() < deadline:
            hist_rows = scan_history.load(5, history_file)
            if hist_rows and int((hist_rows[0].get("stats") or {}).get("scanned") or 0) >= 1:
                break
            time.sleep(0.15)
        time.sleep(0.4)
        page.wait_for("window.DreamAVBridge.state.scanning === false", timeout=15, interval=0.1)
        hist_latest = hist_rows[0] if hist_rows else {}
        expected_spec = {
            "mode": "custom", "targets": [str(probe_file)], "categories": [],
            "engines": ["hashes"], "depth": 0, "profile": "fast", "show_all": False,
        }
        schedule_after_run = next(
            (row for row in scan_schedule.list_items(schedules_file) if row.get("id") == plan_a_schedule_id), {})
        check("绑定方案的计划立即运行按方案参数真实扫描并追加定时历史",
              clicked_run is True and len(hist_rows) >= 1
              and hist_latest.get("source") == "schedule"
              and hist_latest.get("mode") == "custom"
              and hist_latest.get("spec") == expected_spec
              and int((hist_latest.get("stats") or {}).get("scanned") or 0) >= 1
              and schedule_after_run.get("runs") == 1
              and schedule_after_run.get("last_result") == "ok",
              {"clicked": clicked_run, "history": hist_latest, "schedule": schedule_after_run})

        # 回到计划面板：该行显示已运行 1 次
        open_schedule()
        page.wait_for(
            f"(() => {{ const row = [...document.querySelectorAll('#schedule-list .schedule-item')]"
            f".find(x => x.dataset.scheduleId === {json.dumps(plan_a_schedule_id)});"
            " return Boolean(row && row.textContent.includes('已运行 1 次')); })()",
            timeout=15, interval=0.1,
        )
        rows_after_run = schedule_rows()
        row_a_after = next((r for r in rows_after_run if r.get("id") == plan_a_schedule_id), {})
        check("计划列表刷新后显示已运行 1 次且无失败信息",
              "已运行 1 次" in (row_a_after.get("text") or "")
              and "失败" not in (row_a_after.get("text") or "")
              and row_a_after.get("runDisabled") is False,
              row_a_after)
        if shots:
            page.js(
                "(() => { const list = document.querySelector('#schedule-list')?.closest('.panel-card');"
                " if (list) list.scrollIntoView({ block: 'center' }); return true; })()")
            time.sleep(0.3)
            page.shot(shots / "02_schedule_plan_list.png")

        # ---- 7. 删除方案 A：计划转为缺失态，选项移除，方案 B 保留
        page.js(
            "window.DreamAVBridge.callApi('scan_plans_delete', " + json.dumps(plan_a["id"]) + ")"
        )
        page.js("document.querySelector('#schedule-refresh')?.click(); true")
        page.wait_for(
            f"(() => {{ const row = [...document.querySelectorAll('#schedule-list .schedule-item')]"
            f".find(x => x.dataset.scheduleId === {json.dumps(plan_a_schedule_id)});"
            " return Boolean(row && row.querySelector('.schedule-plan-badge.is-missing')); })()",
            timeout=15, interval=0.1,
        )
        time.sleep(0.2)
        rows_after_delete = schedule_rows()
        row_a_missing = next((r for r in rows_after_delete if r.get("id") == plan_a_schedule_id), {})
        options_after_delete = mode_option_values()
        select_after_delete = page.js(
            "({ value: document.querySelector('#schedule-mode')?.value || '',"
            " targetsHidden: document.querySelector('#schedule-targets')?.hidden })")
        check("删除正在被计划使用的方案后计划立即标为缺失、禁用运行并从选项移除",
              row_a_missing.get("badge") == "方案已缺失" and row_a_missing.get("badgeMissing") is True
              and "已删除，请删除此计划后重新创建" in (row_a_missing.get("warn") or "")
              and row_a_missing.get("runDisabled") is True
              and "已删除" in (row_a_missing.get("runTitle") or "")
              and plan_a_value not in options_after_delete
              and plan_b_value in options_after_delete
              and plan_a_value not in [row.get("plan_id") for row in scan_schedule.list_items(schedules_file)]
              and isinstance(select_after_delete, dict),
              {"row": row_a_missing, "options": options_after_delete, "select": select_after_delete})
        if shots:
            page.js(
                "(() => { const list = document.querySelector('#schedule-list')?.closest('.panel-card');"
                " if (list) list.scrollIntoView({ block: 'center' }); return true; })()")
            time.sleep(0.3)
            page.shot(shots / "03_schedule_plan_missing.png")

        # ---- 8. 无 JS 异常 / 横向溢出 / 窄窗口
        state = page.js(
            "({ errs: window.__uxErrs || [],"
            " overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,"
            " panel: window.DreamAVBridge.state.panel })")
        all_errors = list(errs_first) + list(state.get("errs") or [])
        check("无运行时 JS 异常且 1440 宽度无横向溢出",
              len(all_errors) == 0 and int(state.get("overflowX") or 0) <= 1
              and state.get("panel") == "schedule",
              {"errors": all_errors[:4], "state": state})
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1100, "height": 900, "deviceScaleFactor": 1, "mobile": False,
        })
        time.sleep(0.35)
        narrow = page.js(
            "({ overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,"
            " selectWidth: document.querySelector('#schedule-mode')?.getBoundingClientRect().width || 0,"
            " selectRight: document.querySelector('#schedule-mode')?.getBoundingClientRect().right || 0,"
            " innerWidth: window.innerWidth })")
        check("1100px 窄窗口下计划页与方案选择不横向溢出",
              int(narrow.get("overflowX") or 0) <= 1 and narrow.get("selectWidth", 0) > 60
              and narrow.get("selectRight", 0) <= narrow.get("innerWidth", 0) + 1,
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