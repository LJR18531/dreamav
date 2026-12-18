"""R0 系统关键进程句柄保护：查找、真实 System32 校验和登记结果。"""

from __future__ import annotations

from types import SimpleNamespace

from dreamav.r0.system_protection import (
    find_system_processes,
    normalize_process_names,
    protect_self,
    protect_system_processes,
)


class FakeClient:
    def __init__(self) -> None:
        self.registered: list[int] = []
        self.mode = ""
        self.cleared = 0
        self.fail_pid: int | None = None

    def add_protected_process(self, pid: int) -> None:
        if pid == self.fail_pid:
            raise OSError("access denied")
        self.registered.append(pid)

    def set_protection_mode(self, mode: str) -> None:
        self.mode = mode

    def clear_protected_processes(self) -> None:
        self.cleared += 1
        self.registered.clear()

    def protection_status(self):
        return {"enabled": self.mode == "enabled", "protected_processes": len(self.registered)}


def _proc(pid: int, name: str, exe: str):
    return SimpleNamespace(info={"pid": pid, "name": name, "exe": exe})


def test_normalize_process_names() -> None:
    assert normalize_process_names(["LSASS", r"C:\Windows\System32\lsass.exe"]) == ["lsass.exe"]
    assert normalize_process_names(None) == ["lsass.exe"]
    for bad in ([""], ["*"], [".exe"], ["lsass*.exe"]):
        try:
            normalize_process_names(bad)
        except ValueError:
            pass
        else:  # pragma: no cover
            raise AssertionError(bad)


def test_find_system_processes_requires_real_system32() -> None:
    procs = [
        _proc(600, "lsass.exe", r"C:\Windows\System32\lsass.exe"),
        _proc(601, "lsass.exe", r"C:\Users\Public\lsass.exe"),
        _proc(700, "explorer.exe", r"C:\Windows\explorer.exe"),
    ]
    found = find_system_processes(["lsass.exe"], system_root=r"C:\Windows",
                                  process_iter=lambda _attrs: procs)
    assert found == [{"pid": 600, "name": "lsass.exe",
                      "exe": r"c:\windows\system32\lsass.exe"}]


def test_protect_system_processes_enable_and_disable() -> None:
    client = FakeClient()
    procs = [_proc(600, "lsass.exe", r"C:\Windows\System32\lsass.exe")]
    enabled = protect_system_processes(
        client, enable=True, system_root=r"C:\Windows",
        process_iter=lambda _attrs: procs)
    assert enabled["ok"] is True
    assert enabled["enabled"] is True
    assert client.registered == [600]
    assert client.mode == "enabled"
    assert enabled["status"]["protected_processes"] == 1

    disabled = protect_system_processes(client, enable=False, clear=True)
    assert disabled["ok"] is True
    assert disabled["mode"] == "disabled"
    assert client.mode == "disabled"
    assert client.cleared == 1


def test_protect_system_processes_reports_missing_target() -> None:
    client = FakeClient()
    result = protect_system_processes(
        client, enable=True, system_root=r"C:\Windows",
        process_iter=lambda _attrs: [])
    assert result["ok"] is False
    assert "没有找到" in result["error"]
    assert client.mode == ""


def test_protect_self_registers_current_pid_without_clearing_others() -> None:
    import os

    client = FakeClient()
    enabled = protect_self(client, enable=True)
    assert enabled["ok"] is True
    assert client.registered == [os.getpid()]
    assert client.mode == "enabled"
    disabled = protect_self(client, enable=False)
    assert disabled["ok"] is True
    assert disabled["mode"] == "disabled"
    assert client.cleared == 0


def test_protect_system_processes_reports_partial_failure() -> None:
    client = FakeClient()
    client.fail_pid = 601
    procs = [
        _proc(600, "lsass.exe", r"C:\Windows\System32\lsass.exe"),
        _proc(601, "lsass.exe", r"C:\Windows\System32\lsass.exe"),
    ]
    result = protect_system_processes(
        client, enable=True, system_root=r"C:\Windows",
        process_iter=lambda _attrs: procs)
    assert result["ok"] is False
    assert [item["pid"] for item in result["registered"]] == [600]
    assert result["errors"]
    assert client.mode == "enabled"
