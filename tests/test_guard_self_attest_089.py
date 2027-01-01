"""0.89.0：自保护健康证明采集器对 issues 计数/列表两种形态的兼容回归。"""
from __future__ import annotations

from types import SimpleNamespace

from dreamav.guard.core import Guard


class _Monitor:
    def __init__(self, issues):
        self._issues = issues

    def status(self):
        return {"running": True, "issues": self._issues}


def _collector(monitor):
    guard = Guard.__new__(Guard)
    guard.mode = "protect"
    guard.self_protection = True
    guard.self_protection_interval = 10.0
    guard._self_monitor = monitor
    guard._self_kernel_active = False
    guard._self_handle_active = False
    guard._self_ppl_status = {}
    guard.adaptive_defense = True
    guard.adaptive_action = "alert"
    guard._policy_snapshot_store = SimpleNamespace(current_hash=lambda: "hash")
    return guard._collect_self_attestation()


def test_self_attestation_accepts_integer_issue_count():
    manifest = _collector(_Monitor(2))
    assert manifest["self_protection"]["issues"] == 2
    assert manifest["self_protection"]["monitor_running"] is True


def test_self_attestation_accepts_issue_list_and_bad_types():
    assert _collector(_Monitor(["a", "b", "c"]))["self_protection"]["issues"] == 3
    assert _collector(_Monitor(None))["self_protection"]["issues"] == 0
    assert _collector(_Monitor(True))["self_protection"]["issues"] == 0
    assert _collector(_Monitor("oops"))["self_protection"]["issues"] == 0
