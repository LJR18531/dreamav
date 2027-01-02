"""0.56.0 自适应内存优化与安装拓扑前端测试。"""

from __future__ import annotations

import os
from pathlib import Path

from dreamav.guard.advanced_defense import AdvancedDefenseCenter
from dreamav.guard.memory_tuner import (
    _GIB,
    _MIB,
    AdaptiveMemoryOptimizer,
    classify_tier,
    default_process_probe,
    default_system_probe,
    default_trim_own_working_set,
)
from dreamav.guard.privacy_tools import I18nCatalog

ROOT = Path(__file__).resolve().parents[1]


def _optimizer(tmp_path: Path, *, total_gb: float = 16.0, family: str = "win10",
               load: float = 30.0, own_mb: float = 100.0,
               trimmer=None, gc_calls: list | None = None) -> tuple[AdaptiveMemoryOptimizer, dict]:
    now = {"t": 10_000.0}
    probe = {"total": int(total_gb * _GIB), "load": load, "own": int(own_mb * _MIB)}
    calls = {"trim": 0}

    def system_probe() -> dict:
        total = probe["total"]
        load_now = probe["load"]
        return {"total_bytes": total, "available_bytes": int(total * (1 - load_now / 100.0)),
                "load_percent": load_now}

    def process_probe() -> dict:
        return {"working_set_bytes": probe["own"], "private_bytes": int(probe["own"] * 1.2)}

    def default_trim() -> dict:
        calls["trim"] += 1
        probe["own"] = int(80 * _MIB)
        return {"trimmed": True, "method": "test-trimmer"}

    def collect() -> None:
        if gc_calls is not None:
            gc_calls.append(True)

    opt = AdaptiveMemoryOptimizer(
        tmp_path / "memory_tuner.json", clock=lambda: now["t"],
        system_probe=system_probe, process_probe=process_probe,
        trimmer=trimmer or default_trim, gc_collect=collect,
        family_probe=lambda: family,
    )
    return opt, {"now": now, "probe": probe, "calls": calls}


def test_classify_tier_matches_memory_grades() -> None:
    # Win11：12GB 及以下重度；32GB 及以下中度；48GB 及以上轻度；32~48 中间区间为中度。
    cases = [
        ("win11", 8, "heavy"), ("win11", 12, "heavy"), ("win11", 16, "medium"),
        ("win11", 32, "medium"), ("win11", 40, "medium"), ("win11", 48, "light"),
        ("win11", 64, "light"),
        ("win10", 8, "heavy"), ("win10", 16, "medium"), ("win10", 24, "light"),
        ("legacy", 6, "heavy"), ("legacy", 8, "medium"), ("legacy", 12, "light"),
    ]
    for family, gb, expected in cases:
        assert classify_tier(gb * _GIB, family) == expected, (family, gb, expected)
    assert classify_tier(0, "win11") == "medium"
    assert classify_tier(4 * _GIB, "win11", override="light") == "light"
    assert classify_tier(64 * _GIB, "win11", override="heavy") == "heavy"
    assert classify_tier(64 * _GIB, "win11", override="auto") == "light"


def test_dynamic_budget_scales_with_realtime_load(tmp_path: Path) -> None:
    opt, ctl = _optimizer(tmp_path, total_gb=16.0, family="win10", load=30.0, own_mb=100.0)
    normal = opt.status()["effective"]
    assert normal["tier"] == "medium" and normal["pressure"] == "normal"
    assert normal["cache_budget_mb"] == 48 and normal["scan_workers"] == 3
    assert normal["trim_threshold_mb"] == 160 and normal["should_trim"] is False

    ctl["probe"]["load"] = 70.0
    elevated = opt.status()["effective"]
    assert elevated["pressure"] == "elevated"
    assert elevated["cache_budget_mb"] == 36 and elevated["scan_workers"] == 2
    assert elevated["trim_threshold_mb"] == 136

    ctl["probe"]["load"] = 90.0
    high = opt.status()["effective"]
    assert high["pressure"] == "high"
    assert high["cache_budget_mb"] == 24 and high["scan_workers"] == 1
    assert high["trim_threshold_mb"] == 112
    # 动态预算确实随负载变化，不是固定值。
    assert len({normal["cache_budget_mb"], elevated["cache_budget_mb"], high["cache_budget_mb"]}) == 3
    assert len({normal["trim_threshold_mb"], elevated["trim_threshold_mb"], high["trim_threshold_mb"]}) == 3

    # 同样负载下，大内存机器采用性能优先预算，小内存机器采用更保守预算。
    light_opt, _ = _optimizer(tmp_path / "light", total_gb=64.0, family="win11", load=20.0)
    heavy_opt, _ = _optimizer(tmp_path / "heavy", total_gb=8.0, family="win11", load=20.0)
    light = light_opt.status()["effective"]
    heavy = heavy_opt.status()["effective"]
    assert light["tier"] == "light" and heavy["tier"] == "heavy"
    assert light["cache_budget_mb"] > heavy["cache_budget_mb"]
    assert light["trim_threshold_mb"] > heavy["trim_threshold_mb"]
    assert light["profile"] == "performance_first" and heavy["profile"] == "swap_relief"


def test_trim_only_when_over_dynamic_threshold_and_cooldown(tmp_path: Path) -> None:
    gc_calls: list = []
    opt, ctl = _optimizer(tmp_path, total_gb=8.0, family="win10", load=25.0,
                          own_mb=200.0, gc_calls=gc_calls)
    first = opt.sample(apply=True)
    assert first["effective"]["tier"] == "heavy"  # 8GB win10 => heavy, trim threshold 96MB
    assert first["effective"]["should_trim"] is True
    assert first["action"]["attempted"] is True and first["action"]["trimmed"] is True
    assert first["action"]["freed_bytes"] == 120 * _MIB
    assert first["action"]["gc_ran"] is True and len(gc_calls) == 1
    assert first["stats"]["trims"] == 1 and first["last_trim"]["freed_mb"] == 120.0
    # 回收后自身工作集已降到阈值内：下一次不再重复回收。
    second = opt.sample(apply=True)
    assert second["effective"]["should_trim"] is False
    assert second["action"]["reason"] == "within_budget" and second["stats"]["trims"] == 1
    # 重新超过阈值，在冷却期内跳过，冷却结束后再回收。
    ctl["probe"]["own"] = 220 * _MIB
    ctl["probe"]["load"] = 88.0  # high -> threshold 67.2MB still exceeded
    opt.trimmer = lambda: (ctl["probe"].update(own=int(70 * _MIB)) or {"trimmed": True, "method": "test"})
    ctl["now"]["t"] += 10.0
    cooling = opt.sample(apply=True, ignore_cooldown=False)
    assert cooling["action"]["reason"] == "cooldown" and cooling["stats"]["trims"] == 1
    ctl["now"]["t"] += 61.0
    cooled = opt.sample(apply=True, ignore_cooldown=False)
    assert cooled["action"]["trimmed"] is True and cooled["stats"]["trims"] == 2
    assert len(opt.status()["history"]) <= 20


def test_trim_respects_switches_and_trimmer_failure(tmp_path: Path) -> None:
    def failed_trim() -> dict:
        return {"trimmed": False, "method": "test", "error": "boom"}

    opt, ctl = _optimizer(tmp_path, total_gb=8.0, family="win10", load=20.0,
                          own_mb=200.0, trimmer=failed_trim)
    assert opt.configure({"enabled": False})["ok"] is True
    assert opt.sample(apply=True)["action"]["reason"] == "disabled"
    assert opt.configure({"enabled": True, "auto_trim": False})["ok"] is True
    assert opt.sample(apply=True)["action"]["reason"] == "auto_trim_disabled"
    assert opt.configure({"auto_trim": True})["ok"] is True
    bad = opt.sample(apply=True)
    assert bad["action"]["attempted"] is True and bad["action"]["trimmed"] is False
    assert "boom" in bad["action"]["reason"] and bad["stats"]["trims"] == 0


def test_tick_interval_and_persistence(tmp_path: Path) -> None:
    opt, ctl = _optimizer(tmp_path, total_gb=8.0, family="win10", load=20.0, own_mb=200.0)
    first = opt.tick()
    assert first.get("skipped") is not True and first["action"]["trimmed"] is True
    skipped = opt.tick()
    assert skipped["ok"] is True and skipped["skipped"] is True and skipped["reason"] == "interval"
    ctl["probe"]["own"] = 240 * _MIB
    ctl["now"]["t"] += 61.0
    again = opt.tick()
    assert again.get("skipped") is not True and again["stats"]["trims"] == 2

    # 错误配置被拒绝且不污染当前值。
    before = dict(opt.status()["config"])
    assert opt.configure({"force_tier": "turbo"})["ok"] is False
    assert opt.configure({"min_interval_s": 1})["ok"] is False
    assert opt.configure({"min_interval_s": "abc"})["ok"] is False
    assert opt.status()["config"]["force_tier"] == before["force_tier"]
    assert opt.configure({"force_tier": "light", "min_interval_s": 30})["ok"] is True

    # 新实例读取持久化配置、统计与历史。
    reloaded = AdaptiveMemoryOptimizer(
        tmp_path / "memory_tuner.json", clock=lambda: ctl["now"]["t"],
        system_probe=lambda: {"total_bytes": int(8 * _GIB), "available_bytes": int(7 * _GIB),
                              "load_percent": 12.0},
        process_probe=lambda: {"working_set_bytes": int(50 * _MIB), "private_bytes": int(60 * _MIB)},
        trimmer=lambda: {"trimmed": True, "method": "noop"}, family_probe=lambda: "win10",
    )
    st = reloaded.status()
    assert st["config"]["force_tier"] == "light" and st["config"]["min_interval_s"] == 30.0
    assert st["stats"]["trims"] >= 2 and st["effective"]["forced"] is True
    assert st["effective"]["tier"] == "light"
    # 65 次采样后历史仍被限制在 60 条。
    for _ in range(65):
        reloaded.sample(apply=False)
    doc = reloaded.state_path.read_text(encoding="utf-8")
    assert "\"history\"" in doc
    assert len(reloaded._history) == 60


def test_default_windows_probes_are_real_and_safe() -> None:
    sys_info = default_system_probe()
    proc_info = default_process_probe()
    assert isinstance(sys_info, dict) and isinstance(proc_info, dict)
    if os.name == "nt":
        assert sys_info["total_bytes"] > 0
        assert 0.0 <= sys_info["load_percent"] <= 100.0
        assert proc_info["working_set_bytes"] > 0
        trim = default_trim_own_working_set()
        assert isinstance(trim, dict) and "trimmed" in trim
        assert trim.get("method") == "SetProcessWorkingSetSize"


def test_advanced_center_memory_domain_and_i18n(tmp_path: Path) -> None:
    center = AdvancedDefenseCenter(tmp_path / "guard", settings={})
    st = center.status()
    assert st["ok"] is True and "memory" in st["sections"]
    mem = st["sections"]["memory"]
    assert mem["enabled"] is True
    assert mem["tier"] in ("heavy", "medium", "light")
    assert mem["cache_budget_mb"] >= 8 and mem["scan_workers"] >= 1
    assert any(x["id"] == "memory" and x["ready"] for x in st["checklist"])

    tiers = center.query("memory", "tiers")
    assert tiers["ok"] is True and tiers["rules"]["win11"]["heavy_max_gb"] == 12
    assert tiers["rules"]["win10"]["light_min_gb"] == 24
    assert tiers["rules"]["legacy"]["heavy_max_gb"] == 6
    assert center.query("memory", "status")["ok"] is True
    assert center.query("memory", "history", {"limit": 5})["ok"] is True
    # 只读分派不允许写操作。
    assert center.query("memory", "configure", {"enabled": False})["ok"] is False

    bad = center.action("memory", "configure", {"force_tier": "turbo"})
    assert bad["ok"] is False and "force_tier" in bad["error"]
    good = center.action("memory", "configure", {"enabled": True, "force_tier": "auto",
                                                 "min_interval_s": 30})
    assert good["ok"] is True and good["config"]["min_interval_s"] == 30.0
    applied = center.action("memory", "apply", {})
    assert applied["ok"] is True and "action" in applied and "effective" in applied
    assert isinstance(center.memory_tick(), dict)

    catalog = I18nCatalog(tmp_path / "locale.json")
    for locale in ("zh-CN", "zh-TW", "en", "de", "pt", "ja", "es"):
        bundle = catalog.bundle(locale)
        assert bundle["ok"] is True
        assert bundle["translations"].get("adv.card.memory")


def test_guard_start_stop_owns_memory_tuner_thread(tmp_path: Path) -> None:
    from dreamav.guard.core import Guard

    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "self_protection": False, "mode": "monitor", "baseline_scan": False,
    }, engine_factory=lambda: None, data_dir=tmp_path / "guard-data")
    try:
        assert guard.start()["ok"] is True
        assert guard._memory_thread is not None and guard._memory_thread.is_alive()
        assert guard.advanced_query("memory", "status")["ok"] is True
    finally:
        guard.stop()
    assert guard._memory_thread is None and guard._memory_stop is None


def test_memory_card_and_install_topology_static_assets() -> None:
    web = ROOT / "dreamav" / "gui_web" / "webui"
    js = (web / "advanced_suite.js").read_text(encoding="utf-8")
    assert "['memory', 'adv.card.memory'" in js
    assert "async function loadMemory()" in js and "function bindMemory()" in js
    assert "action('memory', 'configure'" in js and "action('memory', 'apply'" in js
    assert "id=\"mem-enabled\"" in js and "id=\"mem-apply\"" in js
    assert "document.getElementById(`adv-pill-${id}`)" in js
    assert "loadMemory()" in js and "bindMemory()" in js
    # 安装拓扑使用已存在后端数据并带时间线渲染。
    assert "function renderInstallTopology(data)" in js
    assert "id=\"ip-topology\"" in js
    assert "query('install', 'topology')" in js
    assert "INSTALL_ACTION_LABELS" in js and "dll_inject" in js and "scheduled_task" in js