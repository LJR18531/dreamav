"""DreamAV 0.53.0 定时计划绑定扫描方案静态契约测试。"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "dreamav" / "gui_web" / "webui"


def _read(name: str) -> str:
    return (WEB / name).read_text(encoding="utf-8")


def test_schedule_form_has_plan_hint_and_title() -> None:
    html = _read("index.html")
    assert 'id="schedule-plan-hint"' in html
    assert 'id="schedule-mode" title=' in html
    assert "套用已保存的扫描方案" in html
    css = _read("ux.css")
    for token in (".schedule-plan-hint", ".schedule-plan-badge", ".schedule-plan-badge.is-missing",
                  ".schedule-item .schedule-meta.is-warn"):
        assert token in css, token


def test_schedule_form_dynamic_plan_options() -> None:
    app = _read("app.js")
    for token in (
        "let schedulePlans = []",
        "function renderScheduleFormOptions",
        "function updateScheduleModeFields",
        "function schedulePlanText",
        'optgroup label="我的扫描方案"',
        '`<option value="plan:${escapeHtml(id)}">${escapeHtml(name)}</option>`',
        "schedulePlans = Array.isArray(data.plans) ? data.plans : []",
        "renderScheduleFormOptions();",
        "planSummary(plan)",
        "planTooltip(plan)",
        "hint.hidden = false",
        "payload.plan_id = boundPlanId",
        "将按方案「${boundPlan.name}」扫描",
        "$('#schedule-mode')?.addEventListener('change', updateScheduleModeFields)",
    ):
        assert token in app, token
    assert "event.target.value !== 'custom'" not in app


def test_schedule_list_plan_badge_and_missing_state() -> None:
    app = _read("app.js")
    for token in (
        "schedule-plan-badge",
        "schedule-plan-badge${item.plan_missing ? ' is-missing' : ''}",
        "item.plan_missing",
        "绑定的扫描方案已删除，此计划无法运行；请删除后重新创建",
        "已删除，请删除此计划后重新创建",
        "const runAttrs = item.plan_missing",
    ):
        assert token in app, token
    # 方案缺失时“立即运行”禁用并提示。
    assert '? \' disabled title="绑定的扫描方案已删除，无法运行"\'' in app


def test_schedule_plan_api_contract() -> None:
    api = (ROOT / "dreamav" / "gui_web" / "api.py").read_text(encoding="utf-8")
    for token in (
        "def _schedule_payload_error",
        'row["plan"] = dict(plan) if plan is not None else None',
        '"plans": plans,',
        '"categories": categories,',
        '"engines": list(plan.get("engines") or []),',
    ):
        assert token in api, token