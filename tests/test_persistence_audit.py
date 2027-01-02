from __future__ import annotations

from dreamav.scan import (
    path_guard,
    persistence_audit,
    service_audit,
    task_audit,
    wmi_guard,
)


def test_audit_persistence_skips_when_offline_without_records():
    result = persistence_audit.audit_persistence(live=False)
    assert result["ok"] is True
    assert result["sources_run"] == 0
    assert result["finding_count"] == 0
    assert all(v.get("skipped") for v in result["sources"].values())


def test_audit_persistence_empty_records_real_sources():
    result = persistence_audit.audit_persistence(
        tasks=[], wmi=[], services=[], path_env=[])
    assert result["ok"] is True
    assert result["sources_run"] == 4
    assert result["finding_count"] == 0
    assert result["severity"] == "none"


def test_audit_persistence_aggregates_and_sorts(monkeypatch):
    calls = {}

    def fake_tasks(**kwargs):
        calls["tasks"] = kwargs
        return {"ok": True, "items": [
            {"name": "T1", "severity": "high", "score": 78, "reasons": ["writable path"]},
            {"name": "T0", "severity": "none", "score": 0},
        ], "total": 2, "findings_count": 1, "by_severity": {"high": 1, "none": 1}}

    def fake_wmi(**kwargs):
        calls["wmi"] = kwargs
        return {"ok": True, "items": [
            {"kind": "wmi_consumer", "name": "W1", "severity": "critical",
             "score": 95, "issues": ["child_process_consumer"]},
        ], "total": 1, "findings_count": 1, "by_severity": {"critical": 1}}

    def fake_services(**kwargs):
        calls["services"] = kwargs
        return {"ok": True, "items": [
            {"name": "S1", "severity": "medium", "score": 55, "reasons": ["unsigned"]},
        ], "total": 1, "findings_count": 1, "by_severity": {"medium": 1}}

    def fake_path(**kwargs):
        calls["path_env"] = kwargs
        return {"ok": True, "items": [
            {"kind": "env_var", "name": "ComSpec", "severity": "high",
             "score": 82, "reasons": ["outside system32"]},
        ], "total": 1, "findings_count": 1, "by_severity": {"high": 1}}

    monkeypatch.setattr(task_audit, "audit_tasks", fake_tasks)
    monkeypatch.setattr(wmi_guard, "audit_wmi_subscriptions", fake_wmi)
    monkeypatch.setattr(service_audit, "audit_services", fake_services)
    monkeypatch.setattr(path_guard, "audit_path_environment", fake_path)
    result = persistence_audit.audit_persistence(live=True, limit=10)
    assert result["ok"] is True
    assert result["sources_run"] == 4
    assert result["finding_count"] == 4
    assert result["by_severity"] == {"critical": 1, "high": 2, "medium": 1}
    assert result["by_source"] == {"tasks": 1, "wmi": 1,
                                    "services": 1, "path_env": 1}
    assert result["severity"] == "critical"
    assert result["max_score"] == 95.0
    names = [f["name"] for f in result["findings"]]
    assert names == ["W1", "ComSpec", "T1", "S1"]
    assert all("source_label" in f for f in result["findings"])
    assert calls["tasks"]["include_clean"] is False


def test_audit_persistence_collects_source_errors_and_continues(monkeypatch):
    def boom(**kwargs):
        raise RuntimeError("enum failed")

    monkeypatch.setattr(task_audit, "audit_tasks", boom)
    monkeypatch.setattr(wmi_guard, "audit_wmi_subscriptions",
                        lambda **kw: {"ok": True, "items": [], "total": 0})
    result = persistence_audit.audit_persistence(
        tasks=[{}], wmi=[{}], sources=("tasks", "wmi"))
    assert result["ok"] is False
    assert result["sources_run"] == 2
    assert result["errors"] and result["errors"][0]["source"] == "tasks"
    assert "enum failed" in result["errors"][0]["error"]
    assert result["sources"]["wmi"]["ok"] is True


def test_audit_persistence_truncates_findings(monkeypatch):
    def many(**kwargs):
        rows = [{"name": f"T{i}", "severity": "low", "score": 20}
                for i in range(5)]
        return {"ok": True, "items": rows, "total": 5, "findings_count": 5,
                "by_severity": {"low": 5}}

    monkeypatch.setattr(task_audit, "audit_tasks", many)
    result = persistence_audit.audit_persistence(
        tasks=[{}], sources=("tasks",), limit=2)
    assert result["finding_count"] == 5
    assert len(result["findings"]) == 2
    assert result["truncated"] is True


def test_cli_persistence_audit_json_and_unknown_source(monkeypatch, capsys):
    import json

    monkeypatch.setattr(task_audit, "audit_tasks", lambda **kw: {
        "ok": True, "items": [{"name": "Updater", "severity": "high", "score": 80,
                               "reasons": ["writable path"]}],
        "total": 1, "findings_count": 1, "by_severity": {"high": 1},
    })
    for module, attr in ((wmi_guard, "audit_wmi_subscriptions"),
                         (service_audit, "audit_services"),
                         (path_guard, "audit_path_environment")):
        monkeypatch.setattr(module, attr, lambda **kw: {
            "ok": True, "items": [], "total": 0, "by_severity": {},
        })
    assert persistence_audit.main(["--sources", "tasks", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["sources_run"] == 1
    assert payload["finding_count"] == 1
    assert payload["by_source"] == {"tasks": 1}
    assert payload["findings"][0]["name"] == "Updater"

    assert persistence_audit.main(["--sources", "bogus"]) == 2
    assert "未知来源" in capsys.readouterr().out
