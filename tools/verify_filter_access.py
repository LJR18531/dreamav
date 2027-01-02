"""DreamAVFilter 协议 11 实机验证：细粒度文件权限与动态不限容量。

需要管理员权限，并已安装、加载带测试签名的 DreamAVFilter 0.18.0.0。
脚本直接通过保护端口把规则下发给内核驱动，再用子进程验证允许/拒绝结果；
最后提交超过旧上限（600 条规则 / 单规则 24 个授权程序）的策略，验证动态扩容、
提交与清空复用。"""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "data" / "tmp" / "filter_real_test_20261219"
PYTHON = Path(sys.executable).resolve()


def current_process_native_image() -> str:
    """返回内核视角下的当前进程映像原生路径（与 SeLocateProcessImageName 一致）。

    注意 Python 的 venv ``Scripts\\python.exe`` 是启动转发器：它最终运行的真实映像
    是基础 Python 的 ``python.exe``，因此不能直接用 ``sys.executable`` 做授权路径。
    """
    from ctypes import wintypes

    class UnicodeString(ctypes.Structure):
        _fields_ = [
            ("Length", wintypes.USHORT),
            ("MaximumLength", wintypes.USHORT),
            ("Buffer", wintypes.LPWSTR),
        ]

    ntdll = ctypes.WinDLL("ntdll")
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    ntdll.NtQueryInformationProcess.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
        wintypes.ULONG, ctypes.POINTER(wintypes.ULONG),
    ]
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long
    buffer = ctypes.create_string_buffer(8192)
    returned = wintypes.ULONG(0)
    status = ntdll.NtQueryInformationProcess(
        kernel32.GetCurrentProcess(), 27, buffer, len(buffer), ctypes.byref(returned))
    if status != 0:
        raise OSError(f"NtQueryInformationProcess(ProcessImageFileName) failed: 0x{status & 0xffffffff:08X}")
    info = UnicodeString.from_buffer(buffer)
    path = info.Buffer or ""
    if not path.lower().startswith("\\device\\harddiskvolume"):
        raise OSError(f"意外的进程映像路径: {path!r}")
    return path


def _child_main(argv: list[str]) -> int:
    """在独立子进程中执行一次文件操作，返回 JSON 结果（不连接驱动）。"""
    action = argv[0]
    src = Path(argv[1])
    result: dict[str, object]
    try:
        if action == "read":
            data = src.read_bytes()
            result = {"ok": True, "bytes": len(data)}
        elif action == "write":
            src.write_bytes(b"written-by-child")
            result = {"ok": True}
        elif action == "append":
            with src.open("ab") as handle:
                handle.write(b"+child")
            result = {"ok": True}
        elif action == "delete":
            src.unlink()
            result = {"ok": True}
        elif action == "rename":
            os.replace(src, Path(argv[2]))
            result = {"ok": True}
        elif action == "winmove":
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.MoveFileExW.argtypes = [
                wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
            kernel32.MoveFileExW.restype = wintypes.BOOL
            dst = Path(argv[2])
            if not kernel32.MoveFileExW(str(src), str(dst), 0x1):
                err = ctypes.get_last_error()
                raise OSError(err, ctypes.FormatError(err), str(src), err)
            result = {"ok": True, "dst_exists": dst.exists()}
        else:
            result = {"ok": False, "error": "UnknownAction"}
    except Exception as exc:  # noqa: BLE001
        result = {
            "ok": False,
            "error": type(exc).__name__,
            "winerror": getattr(exc, "winerror", None),
            "message": str(exc),
        }
    print(json.dumps(result, ensure_ascii=False))
    return 0


def _child(action: str, src: Path, dst: Path | None = None) -> dict:
    command = [str(PYTHON), str(Path(__file__).resolve()), "--child", action, str(src)]
    if dst is not None:
        command.append(str(dst))
    proc = subprocess.run(
        command, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=30,
    )
    stdout = proc.stdout.strip().splitlines()
    if not stdout:
        return {"ok": False, "error": "NoOutput", "returncode": proc.returncode,
                "stderr": proc.stderr[-400:]}
    try:
        data = json.loads(stdout[-1])
        data["returncode"] = proc.returncode
        return data
    except json.JSONDecodeError:
        return {"ok": False, "error": "BadOutput", "stdout": proc.stdout[-400:],
                "stderr": proc.stderr[-400:]}


class Report:
    def __init__(self) -> None:
        self.checks: list[dict] = []

    def expect(self, name: str, actual: dict, expected_ok: bool) -> None:
        passed = bool(actual.get("ok")) is bool(expected_ok)
        self.checks.append({
            "name": name,
            "expected_ok": expected_ok,
            "passed": passed,
            "actual": actual,
        })
        print(f"[{'PASS' if passed else 'FAIL'}] {name}: expected_ok={expected_ok} actual={actual}")

    def expect_true(self, name: str, condition: bool, detail: object = None) -> None:
        self.checks.append({
            "name": name, "expected_ok": True, "passed": bool(condition),
            "actual": detail,
        })
        print(f"[{'PASS' if condition else 'FAIL'}] {name}: detail={detail}")

    def expect_error(self, name: str, func, expected_needle: str = "") -> None:
        try:
            func()
        except Exception as exc:  # noqa: BLE001
            message = f"{type(exc).__name__}: {exc}"
            passed = (not expected_needle) or expected_needle.lower() in message.lower()
            self.checks.append({
                "name": name, "expected_ok": True, "passed": passed,
                "actual": {"rejected": True, "message": message},
            })
            print(f"[{'PASS' if passed else 'FAIL'}] {name}: rejected={message}")
            return
        self.checks.append({
            "name": name, "expected_ok": True, "passed": False,
            "actual": {"rejected": False},
        })
        print(f"[FAIL] {name}: 本应被拒绝但调用成功")


def _run(parent_command: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        parent_command, capture_output=True, text=True,
        errors="replace", timeout=timeout,
    )


def _main() -> int:
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("需要管理员权限运行本脚本（用于连接 DreamAVFilter 保护端口）。", file=sys.stderr)
        return 2

    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from dreamav.r0.client import dos_to_native_path
    from dreamav.r0.filter_client import (
        ACCESS_PERM_ALL,
        ACCESS_PERM_DELETE,
        ACCESS_PERM_READ,
        ACCESS_PERM_RENAME,
        ACCESS_PERM_WRITE,
        PROTECT_PORT,
        FilterClient,
        filter_status,
        probe_filter,
    )

    report = Report()
    driver = filter_status()
    report.expect_true("驱动状态端口可读且为协议 11",
                       bool(driver.get("available")) and int(driver.get("version", 0)) == 11,
                       {k: driver.get(k) for k in ("available", "version", "connected", "error")})
    if not driver.get("available"):
        print(json.dumps({"ok": False, "checks": report.checks}, ensure_ascii=False, indent=2))
        return 1
    port_probe = probe_filter(PROTECT_PORT)
    report.expect_true("保护端口可用", bool(port_probe.get("available")), port_probe)

    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    dirs = {name: WORK / name for name in
            ("secret", "writeonly", "deleteonly", "renameblock", "renameok", "full", "bulk")}
    for path in dirs.values():
        path.mkdir()
    (dirs["secret"] / "read.txt").write_bytes(b"secret-read-content")
    (dirs["secret"] / "sub").mkdir()
    (dirs["secret"] / "sub" / "deep.txt").write_bytes(b"nested-secret")
    (dirs["writeonly"] / "target.txt").write_bytes(b"before-child")
    (dirs["deleteonly"] / "victim.txt").write_bytes(b"delete-me")
    (dirs["deleteonly"] / "readme.txt").write_bytes(b"cannot-read")
    (dirs["renameblock"] / "victim.txt").write_bytes(b"rename-blocked")
    (dirs["renameok"] / "victim.txt").write_bytes(b"rename-allowed")
    (dirs["full"] / "read.txt").write_bytes(b"full-read")
    (dirs["full"] / "write.txt").write_bytes(b"full-write-before")
    (dirs["full"] / "rename.txt").write_bytes(b"full-rename")
    (dirs["full"] / "delete.txt").write_bytes(b"full-delete")

    proc_native = current_process_native_image()
    print("INFO_IMAGE " + json.dumps({
        "sys_executable": sys.executable,
        "base_executable": getattr(sys, "_base_executable", ""),
        "native_process_image": proc_native,
    }, ensure_ascii=False))
    child_pid = os.getpid()  # 仅作记录：真正访问文件的是全新子进程

    try:
        with FilterClient(PROTECT_PORT) as client:
            client.access_clear()
            client.access_begin()
            # 规则 0：整个 secret 目录只授权「读取」
            client.access_add_rule(dos_to_native_path(str(dirs["secret"])), directory=True)
            client.access_add_process(0, proc_native, permissions=ACCESS_PERM_READ)
            # 规则 1：只有「修改」
            client.access_add_rule(dos_to_native_path(str(dirs["writeonly"])), directory=True)
            client.access_add_process(1, proc_native, permissions=ACCESS_PERM_WRITE)
            # 规则 2：只有「删除」
            client.access_add_rule(dos_to_native_path(str(dirs["deleteonly"])), directory=True)
            client.access_add_process(2, proc_native, permissions=ACCESS_PERM_DELETE)
            # 规则 3：读取 + 删除，没有「重命名」：可以删，但不能改名
            client.access_add_rule(dos_to_native_path(str(dirs["renameblock"])), directory=True)
            client.access_add_process(
                3, proc_native, permissions=ACCESS_PERM_READ | ACCESS_PERM_DELETE)
            # 规则 4：读取 + 删除 + 重命名（不含修改）：可以改名
            client.access_add_rule(dos_to_native_path(str(dirs["renameok"])), directory=True)
            client.access_add_process(
                4, proc_native,
                permissions=ACCESS_PERM_READ | ACCESS_PERM_DELETE | ACCESS_PERM_RENAME)
            # 规则 5：全部四项权限
            client.access_add_rule(dos_to_native_path(str(dirs["full"])), directory=True)
            client.access_add_process(5, proc_native, permissions=ACCESS_PERM_ALL)
            client.access_commit()
            status = client.access_status()
            report.expect_true("提交后规则生效（6 条规则 / 6 个授权程序）",
                               status["enabled"] == 1 and status["rule_count"] == 6
                               and status["process_count"] == 6, status)

            # 只读规则：读取通过；修改/删除/改名被拒绝
            report.expect("只读: 子进程读取受保护文件", _child("read", dirs["secret"] / "read.txt"), True)
            report.expect("只读: 子进程修改被拒绝",
                          _child("write", dirs["secret"] / "read.txt"), False)
            report.expect("只读: 子进程删除被拒绝",
                          _child("delete", dirs["secret"] / "read.txt"), False)
            report.expect("只读: 子进程重命名被拒绝",
                          _child("rename", dirs["secret"] / "read.txt",
                                 dirs["secret"] / "renamed.txt"), False)
            # 未授权程序：cmd.exe 即使以当前管理员账户运行也要被拒绝
            cmd_read = _run(["cmd.exe", "/d", "/c", "type",
                             str(dirs["secret"] / "read.txt")])
            cmd_nested = _run(["cmd.exe", "/d", "/c", "type",
                               str(dirs["secret"] / "sub" / "deep.txt")])
            report.expect_true("未授权 cmd.exe 读取被拒绝（含子目录）",
                               cmd_read.returncode != 0 and cmd_nested.returncode != 0,
                               {"root_rc": cmd_read.returncode,
                                "root_out": (cmd_read.stdout + cmd_read.stderr)[-200:],
                                "nested_rc": cmd_nested.returncode,
                                "nested_out": (cmd_nested.stdout + cmd_nested.stderr)[-200:]})

            # 修改规则：写入通过；读取/删除被拒绝
            write_existing = _child("write", dirs["writeonly"] / "target.txt")
            report.expect("修改: 子进程写入通过", write_existing, True)
            report.expect("修改: 子进程读取被拒绝",
                          _child("read", dirs["writeonly"] / "target.txt"), False)
            report.expect("修改: 子进程删除被拒绝",
                          _child("delete", dirs["writeonly"] / "target.txt"), False)
            report.expect_true("修改: 文件内容已写入",
                               (dirs["writeonly"] / "target.txt").read_bytes() == b"written-by-child",
                               (dirs["writeonly"] / "target.txt").read_bytes())
            write_new = _child("write", dirs["writeonly"] / "created.txt")
            report.expect_true("修改: 新建文件通过", write_new.get("ok") is True, write_new)

            # 删除规则：删除通过；读取被拒绝
            report.expect("删除: 子进程读取被拒绝",
                          _child("read", dirs["deleteonly"] / "readme.txt"), False)
            report.expect("删除: 子进程删除通过",
                          _child("delete", dirs["deleteonly"] / "victim.txt"), True)
            report.expect_true("删除: 文件已不存在",
                               not (dirs["deleteonly"] / "victim.txt").exists())

            # 重命名位独立校验：有删除无重命名 -> 改名失败；加上重命名 -> 改名成功
            blocked = _child("winmove", dirs["renameblock"] / "victim.txt",
                             dirs["renameblock"] / "renamed.txt")
            report.expect("重命名: 无重命名权限时改名被拒绝", blocked, False)
            report.expect_true("重命名: 拒绝后原文件仍在",
                               (dirs["renameblock"] / "victim.txt").exists())
            rename_ok = _child("winmove", dirs["renameok"] / "victim.txt",
                               dirs["renameok"] / "renamed.txt")
            report.expect("重命名: 有重命名权限时改名通过", rename_ok, True)
            report.expect_true("重命名: 目标文件已生成",
                               (dirs["renameok"] / "renamed.txt").exists())

            # 完全控制：四项操作全部通过
            report.expect("完全控制: 读取通过",
                          _child("read", dirs["full"] / "read.txt"), True)
            report.expect("完全控制: 修改通过",
                          _child("write", dirs["full"] / "write.txt"), True)
            report.expect("完全控制: 重命名通过",
                          _child("rename", dirs["full"] / "rename.txt",
                                 dirs["full"] / "renamed.txt"), True)
            report.expect("完全控制: 删除通过",
                          _child("delete", dirs["full"] / "delete.txt"), True)
            report.expect_true("完全控制: 写入/改名结果已落盘",
                               (dirs["full"] / "write.txt").read_bytes() == b"written-by-child"
                               and (dirs["full"] / "renamed.txt").exists()
                               and not (dirs["full"] / "delete.txt").exists())

            # 动态容量测试：600 条规则、单规则 24 个授权程序（均超过旧 512/16 固定上限）
            bulk_rule_count = 600
            bulk_process_count = 24
            client.access_clear()
            cleared = client.access_status()
            report.expect_true("清空后规则归零",
                               cleared["enabled"] == 0 and cleared["rule_count"] == 0
                               and cleared["process_count"] == 0, cleared)
            bulk_files = []
            for index in range(bulk_rule_count):
                item = dirs["bulk"] / f"rule_{index:03d}.txt"
                item.write_bytes(b"bulk")
                bulk_files.append(item)
            client.access_begin()
            for index, item in enumerate(bulk_files):
                client.access_add_rule(dos_to_native_path(str(item)), directory=False)
                if index == 0:
                    client.access_add_process(0, proc_native, permissions=ACCESS_PERM_READ)
                    for n in range(1, bulk_process_count):
                        dummy = PYTHON.with_name(f"dreamav_dummy_{n:02d}.exe")
                        client.access_add_process(
                            0, dos_to_native_path(str(dummy)), permissions=ACCESS_PERM_READ)
            client.access_commit()
            full_status = client.access_status()
            report.expect_true(
                f"提交成功：{bulk_rule_count} 条规则 / {bulk_process_count} 个授权程序（动态扩容）",
                full_status["enabled"] == 1
                and full_status["rule_count"] == bulk_rule_count
                and full_status["process_count"] == bulk_process_count,
                full_status,
            )
            client.access_clear()
            final_status = client.access_status()
            report.expect_true("清空容量规则后释放资源",
                               final_status["enabled"] == 0
                               and final_status["rule_count"] == 0
                               and final_status["process_count"] == 0,
                               final_status)
        report.expect_true("控制器子进程标识记录", child_pid > 0, {"controller_pid": child_pid})
    except Exception as exc:  # noqa: BLE001
        report.checks.append({"name": "实机测试异常", "passed": False,
                              "actual": f"{type(exc).__name__}: {exc}"})
        print(f"[FAIL] 实机测试异常: {type(exc).__name__}: {exc}")
    finally:
        try:
            from dreamav.r0.filter_client import PROTECT_PORT as _PP
            from dreamav.r0.filter_client import FilterClient as _FC
            with _FC(_PP) as _c:
                _c.access_clear()
        except Exception:  # noqa: BLE001
            pass
        shutil.rmtree(WORK, ignore_errors=True)

    payload = {
        "ok": all(item["passed"] for item in report.checks),
        "driver": driver,
        "port": port_probe,
        "checks": report.checks,
        "passed": sum(1 for item in report.checks if item["passed"]),
        "total": len(report.checks),
    }
    print("REPORT_JSON " + json.dumps(payload, ensure_ascii=False, default=str))
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    if len(sys.argv) >= 2 and sys.argv[1] == "--child":
        raise SystemExit(_child_main(sys.argv[2:]))
    raise SystemExit(_main())