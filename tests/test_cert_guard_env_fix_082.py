"""0.82.0 回归：cert_guard 子进程 PowerShell PSModulePath 清理修复。"""

from __future__ import annotations

import os
import sys

from dreamav.scan import cert_guard


def test_powershell_env_sanitized_for_windows_powershell() -> None:
    env = cert_guard._windows_powershell_env(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    assert env is not None
    psmp = env.get("PSModulePath", "")
    assert "WindowsPowerShell" in psmp
    assert "pwsh" not in psmp.lower() and "sandbox_runtime" not in psmp.lower()
    # pwsh 7 不处理，返回 None
    assert cert_guard._windows_powershell_env(r"C:\Program Files\PowerShell\7\pwsh.exe") is None


def test_cert_guard_real_roots_after_env_fix() -> None:
    if sys.platform != "win32":
        return
    data = cert_guard.audit_root_certs(limit=500)
    assert data["ok"] is True
    assert data["total"] > 0
    assert data["machine_count"] > 0
    # 枚举结果应包含真实信任库位置（非空清单由根存储产生）
    roots = cert_guard.enumerate_root_certs()
    assert roots and any("LocalMachine\\Root" in item.get("location", "") for item in roots)
