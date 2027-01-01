"""高级文件保护：校验、事务同步、持久化、API/HTTP 权限与协议一致性。"""
from __future__ import annotations

import copy
import ctypes
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from dreamav.access_control import AccessControl, METHOD_PASSWORD
from dreamav.guard import file_access
from dreamav.guard.file_access import (
    FileAccessError,
    FileAccessManager,
    FilterAccessTransport,
    validate_process_path,
    validate_protected_path,
)
from dreamav.gui_web import server as web_server
from dreamav.gui_web.api import WebApi
from dreamav.gui_web.server import ApiServer
from dreamav.r0 import filter_client
from dreamav.r0.filter_client import (
    ACCESS_STATUS_SIZE,
    PROTECT_PORT,
    _AccessStatus,
)


class FakeTransport:
    def __init__(self) -> None:
        self.connected = False
        self.rules: list[dict] | None = None
        self.calls: list[str] = []
        self.fail_connect = False
        self.fail_apply = False
        self.blocked_open = 3
        self.blocked_write = 1
        self.allowed_open = 7

    def connect(self) -> None:
        self.calls.append("connect")
        if self.fail_connect:
            raise FileAccessError("模拟连接失败：驱动未加载")
        self.connected = True

    def apply_policy(self, rules: list[dict]) -> dict:
        self.calls.append("apply")
        if self.fail_apply:
            raise FileAccessError("模拟下发失败：内核返回错误")
        self.rules = copy.deepcopy(rules)
        return self.read_status()

    def clear_policy(self) -> None:
        self.calls.append("clear")
        self.rules = None

    def read_status(self) -> dict:
        rules = self.rules or []
        return {
            "enabled": bool(rules),
            "rule_count": len(rules),
            "process_count": sum(len(r.get("processes", [])) for r in rules),
            "generation": 3 if rules else 0,
            "controller_connected": True,
            "controller_pid": 4321,
            "blocked_open": self.blocked_open,
            "blocked_write": self.blocked_write,
            "allowed_open": self.allowed_open,
        }

    def close(self) -> None:
        self.calls.append("close")
        self.connected = False


def _make_manager(tmp_path, fake: FakeTransport | None = None):
    fake = fake or FakeTransport()
    manager = FileAccessManager(
        tmp_path / "file_access.json",
        transport_factory=lambda: fake,
        log_path=tmp_path / "audit.jsonl",
    )
    return manager, fake


# ------------------------------------------------------------------ 协议与校验
def test_access_protocol_structures_and_driver_constants() -> None:
    assert ctypes.sizeof(_AccessStatus) == 80 == ACCESS_STATUS_SIZE
    assert PROTECT_PORT == r"\DreamAVFilterProtectPort"
    assert filter_client.PROTOCOL_VERSION == 11
    assert not hasattr(filter_client, "ACCESS_MAX_RULES")
    assert not hasattr(filter_client, "ACCESS_MAX_PROCS")
    header = (Path(__file__).resolve().parents[1] / "driver" / "DreamAVFilter" / "FilterProtocol.h")
    text = header.read_text(encoding="utf-8", errors="replace")
    assert "DREAMAV_ACCESS_MAX_RULES" not in text
    assert "DREAMAV_ACCESS_MAX_PROCS" not in text
    for expected in (
        'DREAMAV_FILTER_PROTOCOL_VERSION 11u',
        'DREAMAV_FILTER_PROTECT_PORT L"\\\\DreamAVFilterProtectPort"',
        '#define DREAMAV_ACCESS_RULE_PATH_CHARS 400u',
        "#define DREAMAV_ACCESS_PROC_PATH_CHARS 300u",
        "#define DREAMAV_ACCESS_FLAG_DIRECTORY 1u",
        "#define DREAMAV_ACCESS_PERM_READ 1u",
        "#define DREAMAV_ACCESS_PERM_WRITE 2u",
        "#define DREAMAV_ACCESS_PERM_DELETE 4u",
        "#define DREAMAV_ACCESS_PERM_RENAME 8u",
    ):
        assert expected in text, expected
    assert filter_client.ACCESS_PERM_ALL == 15


def test_validate_protected_path_rules(tmp_path) -> None:
    folder = tmp_path / "secret"
    folder.mkdir()
    file_one = folder / "note.txt"
    file_one.write_text("hi", encoding="utf-8")

    info = validate_protected_path(str(folder), "directory")
    assert info["kind"] == "directory"
    assert info["native_path"].lower().startswith(r"\device\harddiskvolume")
    info_file = validate_protected_path(str(file_one))
    assert info_file["kind"] == "file"
    assert validate_protected_path(str(folder)).get("native_path") == info["native_path"]

    # 类型不匹配
    with pytest.raises(FileAccessError, match="不是文件夹"):
        validate_protected_path(str(file_one), "directory")
    with pytest.raises(FileAccessError, match="不是文件"):
        validate_protected_path(str(folder), "file")
    # 磁盘根、相对路径、网络路径、ADS、不存在
    for bad in ("C:\\", "relative\\path", r"\\server\share\file.txt", str(file_one) + ":ads"):
        with pytest.raises(FileAccessError):
            validate_protected_path(bad)
    with pytest.raises(FileAccessError, match="不存在或无法访问"):
        validate_protected_path(str(tmp_path / "missing-dir"))
    # 系统关键目录及其祖先不能保护
    system_root = os.environ.get("SystemRoot")
    if system_root:
        with pytest.raises(FileAccessError, match="系统关键目录"):
            validate_protected_path(system_root)
    with pytest.raises(FileAccessError):
        validate_protected_path("C:\\Users")


def test_validate_process_path_rules(tmp_path) -> None:
    exe = validate_process_path(sys.executable)
    assert exe["path"].lower().endswith(".exe")
    assert exe["native_path"].lower().startswith(r"\device\harddiskvolume")
    with pytest.raises(FileAccessError, match="可执行程序"):
        validate_process_path(str(tmp_path))
    txt = tmp_path / "not-a-program.txt"
    txt.write_text("x", encoding="utf-8")
    with pytest.raises(FileAccessError, match="可执行程序"):
        validate_process_path(str(txt))


def test_validate_rejects_junction_alias(tmp_path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "alias"
    result = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(real)],
        capture_output=True, text=True,
    )
    if result.returncode != 0 or not link.exists():
        pytest.skip("当前环境无法创建目录联结")
    with pytest.raises(FileAccessError, match="符号链接|目录联结|路径别名"):
        validate_protected_path(str(link))


# ------------------------------------------------------------------ 传输层
def test_transport_apply_policy_sequence_and_failure_cleanup(monkeypatch) -> None:
    instances: list = []

    class FakeClient:
        def __init__(self, port: str = "") -> None:
            self.port = port
            self.calls: list[tuple] = []
            self.closed = False
            self.fail_add = False
            instances.append(self)

        def open(self):
            self.calls.append(("open", self.port))
            return self

        def close(self):
            self.closed = True

        def access_begin(self):
            self.calls.append(("begin",))

        def access_add_rule(self, native_path, *, directory):
            self.calls.append(("add_rule", native_path, bool(directory)))
            if self.fail_add and len(self.calls) > 3:
                raise RuntimeError("add rule failed")

        def access_add_process(self, rule_index, native_process, *, permissions):
            self.calls.append(("add_process", rule_index, native_process, int(permissions)))

        def access_commit(self):
            self.calls.append(("commit",))

        def access_clear(self):
            self.calls.append(("clear",))

        def access_status(self):
            self.calls.append(("status",))
            return {"enabled": True, "rule_count": 1}

    monkeypatch.setattr(file_access, "FilterClient", FakeClient)
    transport = FilterAccessTransport()
    transport.connect()
    client = instances[-1]
    assert client.port == PROTECT_PORT
    rules = [
        {
            "native_path": r"\Device\HarddiskVolume1\Secret",
            "directory": True,
            "processes": [
                {"native_path": r"\Device\HarddiskVolume1\Apps\read.exe", "permissions": "read"},
                {"native_path": r"\Device\HarddiskVolume1\Apps\write.exe", "permissions": "read+modify"},
                {"native_path": r"\Device\HarddiskVolume1\Apps\cleaner.exe", "permissions": "delete+rename"},
            ],
        },
        {
            "native_path": r"\Device\HarddiskVolume1\Secret\file.dat",
            "directory": False,
            "processes": [],
        },
    ]
    status = transport.apply_policy(rules)
    assert status["enabled"] is True
    assert client.calls == [
        ("open", PROTECT_PORT),
        ("begin",),
        ("add_rule", r"\Device\HarddiskVolume1\Secret", True),
        ("add_process", 0, r"\Device\HarddiskVolume1\Apps\read.exe", 1),
        ("add_process", 0, r"\Device\HarddiskVolume1\Apps\write.exe", 3),
        ("add_process", 0, r"\Device\HarddiskVolume1\Apps\cleaner.exe", 12),
        ("add_rule", r"\Device\HarddiskVolume1\Secret\file.dat", False),
        ("commit",),
        ("status",),
    ]

    # 下发失败：重新 begin 清空 staging，并抛出带中文说明的错误
    client.calls.clear()
    client.fail_add = True
    with pytest.raises(FileAccessError, match="下发高级文件保护策略失败"):
        transport.apply_policy(rules)
    assert client.calls[-1] == ("begin",)
    assert ("commit",) not in client.calls
    transport.close()
    assert client.closed is True


def test_transport_connect_error_classification(monkeypatch) -> None:
    class FakeClient:
        status_available = True

        def __init__(self, port: str = "") -> None:
            self.port = port

        def open(self):
            if self.port == PROTECT_PORT:
                raise RuntimeError("连接端口失败: HRESULT=0x80070002")
            if not FakeClient.status_available:
                raise RuntimeError("连接端口失败: HRESULT=0x80070005")
            return self

        def close(self):
            pass

    monkeypatch.setattr(file_access, "FilterClient", FakeClient)
    with pytest.raises(FileAccessError, match="版本过旧"):
        FilterAccessTransport().connect()
    FakeClient.status_available = False
    with pytest.raises(FileAccessError, match="无法连接"):
        FilterAccessTransport().connect()


# ------------------------------------------------------------------ 管理器事务
def test_manager_add_grant_enable_and_persist(tmp_path) -> None:
    manager, fake = _make_manager(tmp_path)
    target = tmp_path / "private"
    target.mkdir()
    status = manager.status()
    assert status["state"] == "disabled" and status["driver_connected"] is True

    added = manager.add_item(str(target), "directory")
    assert added["ok"] is True
    item = added["status"]["items"][0]
    assert item["kind"] == "directory" and item["kind_label"] == "文件夹"
    assert item["process_count"] == 0
    iid = item["id"]
    # 重复路径拒绝
    duplicate = manager.add_item(str(target), "directory")
    assert duplicate["ok"] is False and "已在受保护列表" in duplicate["error"]

    granted = manager.grant_process(iid, sys.executable, "read")
    assert granted["ok"] is True
    item = granted["status"]["items"][0]
    proc = item["processes"][0]
    assert proc["permissions"] == "read" and proc["permissions_label"] == "读取"
    # 重复授权同一程序 = 更新权限，不新增条目；write/read+write 不再隐含删除、重命名
    upgraded = manager.grant_process(iid, sys.executable, "write")
    assert upgraded["ok"] is True
    item = upgraded["status"]["items"][0]
    assert item["process_count"] == 1
    assert item["processes"][0]["permissions"] == "write"
    assert item["processes"][0]["permissions_label"] == "修改"
    assert item["processes"][0]["permission_bits"] == 2
    # 细粒度组合均可独立授权
    for value, canonical, label, bits in (
        ("read+delete", "read+delete", "读取、删除", 5),
        ("modify", "write", "修改", 2),
        ("delete+rename", "delete+rename", "删除、重命名", 12),
        ("read+write+delete+rename", "read+write+delete+rename", "读取、修改、删除、重命名", 15),
        ("read_write", "read+write", "读取、修改", 3),
        ("full", "read+write+delete+rename", "读取、修改、删除、重命名", 15),
        ("读取+删除", "read+delete", "读取、删除", 5),
    ):
        res = manager.grant_process(iid, sys.executable, value)
        assert res["ok"] is True, res
        proc = res["status"]["items"][0]["processes"][0]
        assert (proc["permissions"], proc["permissions_label"], proc["permission_bits"]) == (
            canonical, label, bits)
    # 最后固定为读取+修改（不含删除与重命名），检查下发位掩码
    assert manager.grant_process(iid, sys.executable, "read+write")["ok"] is True
    # 无效权限/路径
    assert manager.grant_process(iid, sys.executable, "admin")["ok"] is False
    assert manager.grant_process(iid, sys.executable, "read+admin")["ok"] is False
    assert manager.grant_process(iid, sys.executable, "")["ok"] is True  # 空值按只读处理
    assert manager.grant_process(iid, sys.executable, "read+write")["ok"] is True
    assert manager.grant_process(iid, str(target), "read")["ok"] is False

    enabled = manager.enable()
    assert enabled["ok"] is True
    st = enabled["status"]
    assert st["state"] == "active" and st["active"] is True
    assert fake.rules and fake.rules[0]["directory"] is True
    assert fake.rules[0]["processes"][0]["permissions"] == "read+write"
    assert fake.rules[0]["processes"][0]["permission_bits"] == 3
    assert st["stats"]["blocked_total"] == 4  # 3 open + 1 write
    assert st["stats"]["allowed_total"] == 7
    assert st["live"]["rule_count"] == 1
    assert st["limits"]["max_rules"] is None and st["limits"]["max_processes"] is None
    assert st["limits"]["unlimited"] is True
    assert {opt["key"] for opt in st["permission_options"]} == {"read", "write", "delete", "rename"}

    # 持久化内容
    saved = json.loads((tmp_path / "file_access.json").read_text(encoding="utf-8"))
    assert saved["version"] == 2
    assert saved["enabled"] is True and len(saved["items"]) == 1
    assert saved["items"][0]["processes"][0]["permissions"] == "read+write"

    # 重新加载新管理器：持久化启用状态会在首次状态刷新时自动下发
    fake2 = FakeTransport()
    manager2 = FileAccessManager(
        tmp_path / "file_access.json",
        transport_factory=lambda: fake2,
        log_path=tmp_path / "audit2.jsonl",
    )
    st2 = manager2.status()
    assert st2["enabled"] is True and st2["active"] is True
    assert fake2.rules and fake2.rules[0]["path"] == item["path"]

    manager.shutdown()
    assert fake.connected is False
    manager2.shutdown()
    events = json.loads((tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert events["action"] == "add_item"
    manager3 = FileAccessManager(tmp_path / "file_access.json", transport_factory=lambda: FakeTransport(),
                                 log_path=tmp_path / "audit.jsonl")
    actions = [event["action"] for event in manager3.events()]
    assert "enable" in actions and "grant_process" in actions
    manager3.shutdown()


def test_manager_add_item_while_enabled_reapplies_and_rolls_back_on_failure(tmp_path) -> None:
    manager, fake = _make_manager(tmp_path)
    folder = tmp_path / "one"
    folder.mkdir()
    file_two = tmp_path / "two.txt"
    file_two.write_text("x", encoding="utf-8")
    first = manager.add_item(str(folder), "directory")
    iid = first["status"]["items"][0]["id"]
    assert manager.enable()["ok"] is True
    assert len(fake.rules) == 1

    # 启用状态下添加 -> 立即重新下发 2 条规则
    second = manager.add_item(str(file_two), "file")
    assert second["ok"] is True and second["status"]["item_count"] == 2
    assert len(fake.rules) == 2
    assert fake.rules[1]["directory"] is False

    # 下发失败：新项不能保存，旧策略保持不变
    fake.fail_apply = True
    failed = manager.add_item(str(tmp_path), "directory")
    assert failed["ok"] is False and "模拟下发失败" in failed["error"]
    assert len(manager.status()["items"]) == 2
    saved = json.loads((tmp_path / "file_access.json").read_text(encoding="utf-8"))
    assert len(saved["items"]) == 2
    fake.fail_apply = False

    # 移除最后一项：自动停用并清空规则
    assert manager.remove_item(iid)["ok"] is True
    remaining = manager.status()["items"][0]["id"]
    result = manager.remove_item(remaining)
    assert result["ok"] is True and result.get("disabled") is True
    assert manager.status()["enabled"] is False and fake.rules is None
    manager.shutdown()


def test_manager_connect_failure_keeps_degraded_and_retries(tmp_path) -> None:
    manager, fake = _make_manager(tmp_path)
    folder = tmp_path / "protected"
    folder.mkdir()
    added = manager.add_item(str(folder), "directory")
    iid = added["status"]["items"][0]["id"]
    assert manager.grant_process(iid, sys.executable, "read")["ok"] is True

    fake.fail_connect = True
    enabled = manager.enable()
    assert enabled["ok"] is False and "模拟连接失败" in enabled["error"]
    st = manager.status(force_refresh=False)
    assert st["enabled"] is False and st["driver_connected"] is False
    saved = json.loads((tmp_path / "file_access.json").read_text(encoding="utf-8"))
    assert saved["enabled"] is False

    # 连接恢复后重新启用
    fake.fail_connect = False
    assert manager.enable()["ok"] is True
    assert manager.status()["state"] == "active"
    manager.shutdown()


def test_legacy_store_v1_write_permission_migrates_to_all_bits(tmp_path) -> None:
    target = tmp_path / "legacy"
    target.mkdir()
    store = tmp_path / "file_access.json"
    store.write_text(json.dumps({
        "version": 1,
        "enabled": False,
        "items": [{
            "id": "legacy1",
            "path": str(target),
            "kind": "directory",
            "label": "旧策略",
            "processes": [{
                "path": sys.executable,
                "name": Path(sys.executable).name,
                "permissions": "write",
            }],
        }],
        "updated_at": 0.0,
    }, ensure_ascii=False), encoding="utf-8")
    manager, fake = _make_manager(tmp_path)
    view = manager.status(force_refresh=False)["items"][0]["processes"][0]
    assert view["permissions"] == "read+write+delete+rename"
    assert view["permission_bits"] == 15
    assert view["permissions_label"] == "读取、修改、删除、重命名"
    manager.shutdown()


def test_manager_many_process_grants_and_revoke(tmp_path, monkeypatch) -> None:
    manager, fake = _make_manager(tmp_path)
    folder = tmp_path / "limit"
    folder.mkdir()
    item = manager.add_item(str(folder), "directory")["status"]["items"][0]
    # 不设固定授权程序数上限：超过旧 16 个上限仍可继续授权
    granted_paths = []
    for index in range(20):
        exe = tmp_path / f"other_{index:02d}.exe"
        if index == 0:
            exe = Path(sys.executable)
        else:
            shutil.copyfile(sys.executable, exe)
        granted_paths.append(str(exe))
        assert manager.grant_process(item["id"], str(exe), "read")["ok"] is True
    status = manager.status(force_refresh=False)
    assert status["items"][0]["process_count"] == 20

    revoked = manager.revoke_process(item["id"], granted_paths[0])
    assert revoked["ok"] is True and revoked["status"]["items"][0]["process_count"] == 19
    assert manager.revoke_process(item["id"], granted_paths[0])["ok"] is False
    manager.shutdown()


# ------------------------------------------------------------------ API / HTTP
class Http:
    def __init__(self, server: ApiServer) -> None:
        self.server = server
        self.origin = server.url.rstrip("/")
        self.session = server._r0_session
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def post(self, name: str, *args, token: str | None = None, session: bool = True):
        headers = {"Content-Type": "application/json", "Origin": self.origin}
        if session:
            headers["X-DreamAV-R0-Session"] = self.session
        if token:
            headers["X-DreamAV-Auth"] = token
        req = urllib.request.Request(
            f"{self.origin}/api/{name}",
            data=json.dumps({"args": list(args)}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with self.opener.open(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8") or "{}")


def test_file_protect_whitelist_sets() -> None:
    for name in (
        "file_protect_status", "file_protect_events",
        "file_protect_enable", "file_protect_disable", "file_protect_add",
        "file_protect_remove", "file_protect_grant", "file_protect_revoke",
        "file_protect_reapply", "file_protect_pick_file",
        "file_protect_pick_folder", "file_protect_pick_program",
    ):
        assert name in web_server._ALLOWED
    for name in ("file_protect_status", "file_protect_events"):
        assert name in web_server._FILE_ACCESS_READS
    for name in (
        "file_protect_enable", "file_protect_disable", "file_protect_add",
        "file_protect_remove", "file_protect_grant", "file_protect_revoke",
        "file_protect_reapply",
    ):
        assert name in web_server._ACCESS_PROTECTED
    # 文件选择器只要求本地会话，不要求访问密码
    assert "file_protect_pick_program" not in web_server._ACCESS_PROTECTED


def test_file_protect_api_http_permissions_and_flow(tmp_path, monkeypatch) -> None:
    api = WebApi()
    api._access = AccessControl(tmp_path / "access.json")
    fake = FakeTransport()
    store = tmp_path / "file_access.json"
    api._file_access = FileAccessManager(
        store,
        transport_factory=lambda: fake,
        log_path=tmp_path / "audit.jsonl",
    )
    folder = tmp_path / "secret"
    folder.mkdir()

    class AllowConfirmer:
        def confirm(self, api, name, args, reason):
            return {"ok": True, "cancelled": False, "error": ""}

    server = ApiServer(api, confirmer=AllowConfirmer())
    server.start()
    http = Http(server)
    try:
        # 首次设置访问保护密码（免旧密码，需要本地会话）
        code, data = http.post("access_configure", METHOD_PASSWORD, "dreamav-pass", True)
        assert code == 200 and data["ok"] is True
        code, data = http.post("access_verify_password", "dreamav-pass")
        token = data["token"]

        # 读状态不需要密码；写操作没有令牌 -> 403 needs_auth
        code, data = http.post("file_protect_status")
        assert code == 200 and data["ok"] is True and data["state"] == "disabled"
        code, data = http.post("file_protect_add", str(folder), "directory", "", session=False)
        assert code == 403 and data.get("ok") is False
        code, data = http.post("file_protect_add", str(folder), "directory", "")
        assert code == 403 and data.get("needs_auth") is True

        code, data = http.post("file_protect_add", str(folder), "directory", "私密资料", token=token)
        assert code == 200 and data["ok"] is True
        iid = data["status"]["items"][0]["id"]
        assert data["status"]["items"][0]["label"] == "私密资料"
        code, data = http.post("file_protect_grant", iid, sys.executable, "read", token=token)
        assert code == 200 and data["ok"] is True
        code, data = http.post("file_protect_enable", token=token)
        assert code == 200 and data["ok"] is True and data["status"]["state"] == "active"
        assert fake.rules and fake.rules[0]["processes"][0]["permissions"] == "read"

        code, data = http.post("file_protect_events", 20)
        assert code == 200 and data["ok"] is True
        assert any(e.get("action") == "enable" for e in data["events"])

        code, data = http.post("file_protect_disable", token=token)
        assert code == 200 and data["ok"] is True and data["status"]["state"] == "disabled"

        # 选择器接口由降权桌面宿主通过 / 原生桥提供，核心进程 HTTP 端点必须拒绝，
        # 避免核心防护进程创建任何窗口或调用原生选择框。
        import dreamav.gui_web.folder_picker as folder_picker

        def forbidden_picker(*_args, **_kwargs):
            raise AssertionError("核心进程不能调用原生选择框")

        monkeypatch.setattr(folder_picker, "pick_files", forbidden_picker)
        monkeypatch.setattr(folder_picker, "pick_folders", forbidden_picker)
        for name in ("file_protect_pick_program", "file_protect_pick_folder", "file_protect_pick_file"):
            code, data = http.post(name)
            assert code == 200 and data["ok"] is False
            assert "桌面宿主" in data["error"]
    finally:
        server.stop()
    assert fake.connected is False


def test_restore_file_protection_skips_when_disabled(tmp_path) -> None:
    api = WebApi()
    fake = FakeTransport()
    api._file_access = FileAccessManager(
        tmp_path / "file_access.json",
        transport_factory=lambda: fake,
        log_path=tmp_path / "audit.jsonl",
    )
    restored = api.restore_file_protection()
    assert restored["ok"] is True and restored["skipped"] is True
    assert fake.rules is None
    api.shutdown_file_protect()