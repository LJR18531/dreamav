"""WebApi 云镜任务中心/自动送检钩子的离线测试。"""

from __future__ import annotations

from pathlib import Path

from dreamav.gui_web import api as api_mod


class FakeAuto:
    def __init__(self) -> None:
        self.submitted: list[dict] = []
        self.settings: dict = {}

    def jobs(self, limit=50):
        return [{"id": "cm-1", "name": "a.exe", "status": "completed"}][:limit]

    def status(self):
        return {"ok": True, "queue": 0, "settings": {"auto_submit": False}}

    def scan_now(self, path, **kwargs):
        return {"ok": True, "result": {"status": "completed", "verdict": "clean"},
                "record": {"id": "cm-2", "actions": []}}

    def submit(self, path, **kwargs):
        self.submitted.append({"path": str(path), **kwargs})
        return {"ok": True, "accepted": True, "job": {"id": "cm-3"}}

    def update_settings(self, **kwargs):
        self.settings.update(kwargs)
        return {"ok": True, "changed": kwargs, "settings": self.settings}

    def network_blocks(self):
        return {"ok": True, "count": 1,
                "entries": [{"address": "1.2.3.4"}]}

    def block_network(self, addresses, reason="manual"):
        return {"ok": True, "added": list(addresses), "reason": reason}

    def unblock_network(self, address):
        return {"ok": True, "removed": address}

    def clear_network_blocks(self):
        return {"ok": True, "count": 1, "removed": ["1.2.3.4"]}


class FakeConfig:
    def __init__(self, auto=True):
        self.auto = auto

    def get(self, key, default=None):
        if key == "cloudmirror.auto_submit":
            return self.auto
        return default


def _api(monkeypatch, auto=True) -> tuple[api_mod.WebApi, FakeAuto, FakeConfig]:
    api = api_mod.WebApi()
    fake = FakeAuto()
    cfg = FakeConfig(auto)
    api._cloudmirror_autopilot = fake
    monkeypatch.setattr(api_mod, "load_config", lambda: cfg)
    return api, fake, cfg


def test_jobs_and_status_use_autopilot(monkeypatch) -> None:
    api, _fake, _cfg = _api(monkeypatch)
    jobs = api.cloudmirror_jobs(10)
    assert jobs["ok"] is True
    assert jobs["jobs"][0]["id"] == "cm-1"
    assert api.cloudmirror_autopilot_status()["ok"] is True
    assert api.cloudmirror_set_autopilot({"auto_submit": True})["ok"] is True


def test_network_block_apis_use_autopilot(monkeypatch) -> None:
    api, _fake, _cfg = _api(monkeypatch)
    assert api.cloudmirror_network_blocks()["count"] == 1
    blocked = api.cloudmirror_block_network(["1.2.3.4"], "test")
    assert blocked["added"] == ["1.2.3.4"]
    assert api.cloudmirror_unblock_network("1.2.3.4")["removed"] == "1.2.3.4"
    assert api.cloudmirror_clear_network_blocks()["count"] == 1


def test_manual_scan_uses_autopilot_and_returns_actions(monkeypatch) -> None:
    api, _fake, _cfg = _api(monkeypatch)
    result = api.cloudmirror_scan("C:/samples/a.exe", False)
    assert result["status"] == "completed"
    assert result["task_id"] == "cm-2"
    assert result["actions"] == []


def test_auto_submit_hook_respects_config(monkeypatch, tmp_path: Path) -> None:
    api, fake, cfg = _api(monkeypatch, auto=False)
    sample = tmp_path / "x.exe"
    sample.write_bytes(b"MZ")
    api._auto_submit_path(sample, source="scan", verdict="suspicious", score=0.8)
    assert fake.submitted == []
    cfg.auto = True
    api._auto_submit_path(sample, source="scan", verdict="suspicious", score=0.8)
    assert len(fake.submitted) == 1
    assert fake.submitted[0]["source"] == "scan"


def test_r0_callback_submits_only_threats(monkeypatch, tmp_path: Path) -> None:
    api, fake, _cfg = _api(monkeypatch)
    sample = tmp_path / "r0.exe"
    sample.write_bytes(b"MZ")
    api._on_r0_result({"path": str(sample), "verdict": "suspicious",
                       "score": 0.6, "sha256": "a" * 64, "trusted": False})
    assert len(fake.submitted) == 1
    assert fake.submitted[0]["source"] == "r0"
    api._on_r0_result({"path": str(sample), "verdict": "clean",
                       "score": 0.0, "trusted": False})
    assert len(fake.submitted) == 1
    api._on_r0_result({"path": str(sample), "verdict": "malicious",
                       "score": 0.9, "trusted": True})
    assert len(fake.submitted) == 1
