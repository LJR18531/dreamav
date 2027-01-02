"""把「引导区 / 系统进程 / 启动项 / 服务与驱动 / 系统组件 / 系统关键位置」
解析成可扫描的路径，并与只读的语义巡检配合。

界面里的复选框是“范围选择”：解析出的文件/目录交给统一文件扫描管线；同时
``WebApi.start_scan`` / CLI ``--category`` 会对相应项目运行 ``live_scan`` 的
只读语义巡检。边界说明：

* **系统进程**：展开进程映像（exe）+ 已加载模块（DLL）做文件扫描，并执行只读
  运行态巡检（命令行强特征、系统进程名伪装、私有可执行内存高置信 MZ/PE 线索）；
  不做完整内存取证、不识别无 PE 头纯 shellcode、不结束进程；
* **引导区**：由 BootGuard 只读扫描器直接分析 MBR/GPT/VBR 与 BIOS/UEFI 启动链，
  不展开为文件路径（物理磁盘读取需要管理员权限）；
* **启动项**：覆盖 Run/RunOnce、启动文件夹、计划任务、Winlogon、AppInit_DLLs、
  IFEO Debugger、AeDebug、BootExecute、BHO、AppCertDlls、Winlogon Notify 与
  Chrome/Edge/Brave 扩展目录；语义巡检另覆盖计划任务/启动劫持/注入配置/WMI/BITS；
* **服务/驱动**：扫描 ImagePath 与 ServiceDll 指向的映像，并执行服务/驱动注册表
  配置只读语义巡检。

所有解析都是只读的（注册表读取、psutil 枚举、计划任务 XML 解析），不修改系统。
路径解析结果按范围缓存 45 秒，避免界面反复勾选时重复枚举几百个进程；语义巡检
每次扫描实时执行。
"""

from __future__ import annotations

import os
import re
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

MAX_PATHS = 3000
_MAX_TASK_FILES = 400
_MAX_IFEO_KEYS = 400
_CACHE_TTL = 45.0
_cache: dict[str, tuple[float, dict[str, Any]]] = {}

CATEGORIES: tuple[dict[str, Any], ...] = (
    {
        "id": "boot", "label": "引导区",
        "desc": "MBR / GPT / VBR 引导扇区 + BIOS/UEFI 启动链（只读）",
        "available": True, "audit_only": True,
    },
    {
        "id": "processes", "label": "系统进程",
        "desc": "进程映像、已加载模块与运行态/内存巡检（只读）", "available": True,
    },
    {
        "id": "autostart", "label": "启动项",
        "desc": "Run、启动文件夹、计划任务、Winlogon 等（含语义巡检）", "available": True,
    },
    {
        "id": "services", "label": "服务与驱动",
        "desc": "ImagePath / ServiceDll 映像与服务/驱动配置巡检",
        "available": True,
    },
    {
        "id": "components", "label": "系统组件", "desc": "System32 / SysWOW64", "available": True,
    },
    {
        "id": "critical", "label": "系统关键位置", "desc": "驱动、计划任务、系统临时目录",
        "available": True,
    },
)


def _expand_env(text: str) -> str:
    def _replace(match: "re.Match[str]") -> str:
        return os.environ.get(match.group(1), match.group(0))

    return re.sub(r"%([^%]+)%", _replace, str(text))


def _system32() -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def _parse_command(command: str) -> str:
    """从命令行里尽力解析出可扫描的目标路径（解析失败返回空串）。"""
    text = str(command or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        candidate = text[1:end] if end > 0 else text[1:]
    else:
        candidate = text.split(" ", 1)[0]
    candidate = _expand_env(candidate.strip())
    if candidate and not os.path.isabs(candidate) and "\\" not in candidate:
        # AppInit_DLLs 之类会只写文件名，按 System32 补全。
        candidate = os.path.join(_system32(), candidate)
    return candidate


def _parse_service_image(command: str) -> str:
    """服务/驱动 ImagePath：处理 \\SystemRoot\\、\\??\\ 前缀和引号。"""
    text = str(command or "").strip().replace("/", "\\")
    if not text:
        return ""
    if text.lower().startswith("\\??\\"):
        text = text[4:]
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    low = text.lower()
    if low.startswith("\\systemroot\\"):
        text = os.path.join(system_root, text[len("\\SystemRoot\\"):])
    elif low.startswith("system32\\"):
        text = os.path.join(system_root, text)
    if text.startswith('"'):
        end = text.find('"', 1)
        text = text[1:end] if end > 0 else text[1:]
    else:
        text = text.split(" ", 1)[0]
    text = _expand_env(text.strip())
    if text and not os.path.isabs(text) and "\\" not in text:
        text = os.path.join(_system32(), text)
    return text


_TRUSTED_VENDORS = (
    "microsoft", "google", "tencent", "intel", "nvidia", "amd", "adobe", "apple",
    "realtek", "jetbrains", "python software foundation", "oracle", "mozilla",
    "valve", "electronic arts", "ubisoft", "logitech", "razer", "samsung",
)


def _vendor_tier(path: str) -> int:
    """0=没有公司信息，1=有公司但不认识，2=常见厂商，3=Microsoft。

    只用于排序，不作为安全判定。读版本资源失败一律当 0（先扫，不放过）。
    """
    if sys.platform != "win32":
        return 0
    try:
        from .file_meta import company_name
        from .trusted_signers import organization_match

        raw_company = company_name(path)
        company = raw_company.lower()
        matched_org = organization_match(raw_company)
    except Exception:  # noqa: BLE001
        return 0
    if not company:
        return 0
    if "microsoft" in company:
        return 3
    if matched_org:
        return 2
    if any(token in company for token in _TRUSTED_VENDORS):
        return 2
    return 1


def _risk_rank(path: str) -> int:
    """扫描优先级：用户可写目录最先，系统目录最后。

    0=用户可写目录（Temp/AppData/用户目录/ProgramData/Windows\\Temp）
    1=Program Files 或其它盘
    2=Windows 下其它目录
    3=System32 / SysWOW64
    4=WinSxS（硬链接海，最后扫）
    """
    try:
        low = os.path.normcase(os.path.abspath(str(path)))
    except OSError:
        return 1

    def within(root: str | None) -> bool:
        if not root:
            return False
        try:
            root_low = os.path.normcase(os.path.abspath(root))
        except OSError:
            return False
        return low == root_low or low.startswith(root_low + os.sep)

    user_roots = (
        os.environ.get("TEMP"), os.environ.get("TMP"),
        os.environ.get("APPDATA"), os.environ.get("LOCALAPPDATA"),
        os.environ.get("USERPROFILE"), os.environ.get("ProgramData"),
        os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp"),
    )
    if any(within(root) for root in user_roots):
        return 0
    windows = os.environ.get("SystemRoot", r"C:\Windows")
    if within(windows):
        if "\\winsxs\\" in low:
            return 4
        if "\\system32\\" in low or "\\syswow64\\" in low:
            return 3
        return 2
    return 1


def _existing(paths: list[str]) -> list[str]:
    """去重、只保留真实存在的路径，并按可疑程度排序。

    排序键：目录风险（用户可写目录最先）→ 公司名可信度（无公司信息最先）
    → 路径名。公司名只对非系统目录读取，避免给几千个系统 DLL 做版本查询。
    """
    unique: dict[str, str] = {}
    for raw in paths:
        text = str(raw or "").strip()
        if not text:
            continue
        try:
            if not (os.path.isfile(text) or os.path.isdir(text)):
                continue
        except OSError:
            continue
        key = os.path.normcase(os.path.abspath(text))
        unique.setdefault(key, text)
    entries: list[tuple[int, int, str, str]] = []
    for text in unique.values():
        rank = _risk_rank(text)
        tier = _vendor_tier(text) if rank <= 1 else 0
        entries.append((rank, tier, text.lower(), text))
    entries.sort()
    return [entry[3] for entry in entries][:MAX_PATHS]


def _vendor_summary(paths: list[str]) -> str:
    """统计非系统模块里有多少个读不到公司信息（会被排到最前面）。"""
    userish = [path for path in paths if _risk_rank(path) <= 1]
    if not userish:
        return ""
    unknown = sum(1 for path in userish if _vendor_tier(path) == 0)
    return f"；非系统模块 {len(userish)} 个，其中 {unknown} 个无公司信息（已优先）"


# ---------------------------------------------------------------- 各范围
def _process_image_paths() -> list[str]:
    try:
        import psutil
    except Exception:  # noqa: BLE001
        return []
    out: list[str] = []
    for process in psutil.process_iter(["pid", "exe"]):
        try:
            image = process.info.get("exe") or ""
        except (psutil.Error, OSError):
            continue
        if image:
            out.append(image)
    return out


def _process_module_paths() -> list[str]:
    """已加载模块（DLL/驱动映像）。psutil 在 Windows 上给的是 DOS 路径。"""
    try:
        import psutil
    except Exception:  # noqa: BLE001
        return []
    out: list[str] = []
    for process in psutil.process_iter(["pid"]):
        try:
            maps = process.memory_maps()
        except (psutil.Error, OSError):
            continue
        for region in maps:
            path = str(getattr(region, "path", "") or "")
            if not path:
                continue
            if path.lower().endswith((".dll", ".exe", ".sys", ".ocx", ".cpl")):
                out.append(path)
            if len(out) >= MAX_PATHS:
                return out
    return out


def _run_registry_paths() -> list[str]:
    if sys.platform != "win32":
        return []
    import winreg

    out: list[str] = []
    targets = (
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
    )
    views = (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY)
    for root, sub in targets:
        for view in views:
            try:
                key = winreg.OpenKey(root, sub, 0, winreg.KEY_READ | view)
            except OSError:
                continue
            with key:
                try:
                    count = winreg.QueryInfoKey(key)[1]
                except OSError:
                    continue
                for index in range(count):
                    try:
                        _name, value, _kind = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    if isinstance(value, str) and value.strip():
                        path = _parse_command(value)
                        if path:
                            out.append(path)
    return out


def _registry_string(root: int, sub: str, value: str) -> str:
    import winreg

    try:
        key = winreg.OpenKey(root, sub)
    except OSError:
        return ""
    with key:
        try:
            data = winreg.QueryValueEx(key, value)[0]
        except OSError:
            return ""
    return str(data or "")


def _winlogon_paths() -> list[str]:
    if sys.platform != "win32":
        return []
    import winreg

    sub = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    out: list[str] = []
    for name in ("Shell", "Userinit", "Taskman"):
        value = _registry_string(winreg.HKEY_LOCAL_MACHINE, sub, name)
        if value:
            out.append(_parse_command(value.split(",")[0]))
    return [path for path in out if path]


def _appinit_paths() -> list[str]:
    if sys.platform != "win32":
        return []
    import winreg

    sub = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
    value = _registry_string(winreg.HKEY_LOCAL_MACHINE, sub, "AppInit_DLLs")
    out: list[str] = []
    for piece in re.split(r"[,;\s]+", value):
        piece = piece.strip()
        if piece:
            out.append(_parse_command(piece))
    return [path for path in out if path]


def _ifeo_debugger_paths() -> list[str]:
    if sys.platform != "win32":
        return []
    import winreg

    base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    out: list[str] = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base, 0,
                              winreg.KEY_READ | winreg.KEY_ENUMERATE_SUB_KEYS)
    except OSError:
        return []
    with root:
        try:
            count = min(int(winreg.QueryInfoKey(root)[0]), _MAX_IFEO_KEYS)
        except OSError:
            count = 0
        for index in range(count):
            try:
                name = winreg.EnumKey(root, index)
            except OSError:
                break
            try:
                sub = winreg.OpenKey(root, name)
            except OSError:
                continue
            with sub:
                try:
                    debugger = str(winreg.QueryValueEx(sub, "Debugger")[0] or "")
                except OSError:
                    continue
            if debugger:
                out.append(_parse_command(debugger))
    return [path for path in out if path]


def _aedebug_paths() -> list[str]:
    """AeDebug 崩溃调试器（HKLM 64/32 位与 HKCU）指向的可执行文件。"""
    if sys.platform != "win32":
        return []
    import winreg

    out: list[str] = []
    for root, sub in (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug"),
        (winreg.HKEY_LOCAL_MACHINE,
         r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows NT\CurrentVersion\AeDebug"),
    ):
        value = _registry_string(root, sub, "Debugger")
        if value.strip():
            path = _parse_command(value)
            if path:
                out.append(path)
    return [path for path in out if path]


def _bootexecute_paths() -> list[str]:
    """Session Manager\\BootExecute 中非默认 autocheck 的原生启动程序。"""
    if sys.platform != "win32":
        return []
    import winreg

    sub = r"SYSTEM\CurrentControlSet\Control\Session Manager"
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, access)
    except OSError:
        return []
    with key:
        try:
            raw = winreg.QueryValueEx(key, "BootExecute")[0]
        except OSError:
            return []
    if isinstance(raw, (list, tuple)):
        entries = [str(item).strip() for item in raw if str(item).strip()]
    elif isinstance(raw, str) and raw.strip():
        entries = [raw.strip()]
    else:
        entries = []
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    out: list[str] = []
    for entry in entries:
        if re.match(r"(?i)^autocheck\s+autochk(?:\s|$)", entry):
            continue
        path = _parse_command(entry)
        low = path.lower()
        if low.startswith("\\??\\") or low.startswith("\\\\?\\"):
            path = path[4:]
        elif low.startswith("\\systemroot\\"):
            path = os.path.join(system_root, path[len("\\SystemRoot\\"):])
        if path:
            out.append(path)
    return out


def _bho_paths() -> list[str]:
    """浏览器辅助对象（BHO）注册的 InprocServer32 DLL。"""
    if sys.platform != "win32":
        return []
    import winreg

    out: list[str] = []
    keys = (
        (winreg.HKEY_CURRENT_USER,
         r"Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"),
        (winreg.HKEY_LOCAL_MACHINE,
         r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"),
    )
    for root, sub in keys:
        try:
            key = winreg.OpenKey(root, sub, 0, winreg.KEY_READ | winreg.KEY_ENUMERATE_SUB_KEYS)
        except OSError:
            continue
        with key:
            try:
                count = winreg.QueryInfoKey(key)[0]
            except OSError:
                continue
            for index in range(count):
                try:
                    clsid = winreg.EnumKey(key, index)
                except OSError:
                    break
                for hive in (root, winreg.HKEY_LOCAL_MACHINE):
                    image = _registry_string(
                        hive, rf"SOFTWARE\Classes\CLSID\{clsid}\InprocServer32", "")
                    if image:
                        out.append(_parse_command(image))
                        break
    return [path for path in out if path]


def _appcert_paths() -> list[str]:
    """AppCertDlls：会被注入到调用特定 API 的进程里的 DLL。"""
    if sys.platform != "win32":
        return []
    import winreg

    sub = r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls"
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub)
    except OSError:
        return []
    out: list[str] = []
    with key:
        try:
            count = winreg.QueryInfoKey(key)[1]
        except OSError:
            count = 0
        for index in range(count):
            try:
                _name, value, _kind = winreg.EnumValue(key, index)
            except OSError:
                break
            if isinstance(value, str) and value.strip():
                out.append(_parse_command(value))
    return [path for path in out if path]


def _winlogon_notify_paths() -> list[str]:
    """Winlogon\\Notify 下注册的 DLL（旧式登录通知持久化）。"""
    if sys.platform != "win32":
        return []
    import winreg

    base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify"
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base, 0,
                              winreg.KEY_READ | winreg.KEY_ENUMERATE_SUB_KEYS)
    except OSError:
        return []
    out: list[str] = []
    with root:
        try:
            count = winreg.QueryInfoKey(root)[0]
        except OSError:
            count = 0
        for index in range(count):
            try:
                name = winreg.EnumKey(root, index)
            except OSError:
                break
            value = _registry_string(winreg.HKEY_LOCAL_MACHINE, base + "\\" + name, "DllName")
            if value:
                out.append(_parse_command(value))
    return [path for path in out if path]


def _browser_extension_paths() -> list[str]:
    """Chrome/Edge/Brave 用户数据下的 Extensions 目录（每个扩展一个目录）。"""
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        return []
    out: list[str] = []
    profiles = (
        r"Google\Chrome\User Data",
        r"Microsoft\Edge\User Data",
        r"BraveSoftware\Brave-Browser\User Data",
    )
    for relative in profiles:
        base = os.path.join(local, relative)
        if not os.path.isdir(base):
            continue
        try:
            entries = list(os.scandir(base))
        except OSError:
            continue
        for entry in entries:
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            extensions = os.path.join(entry.path, "Extensions")
            if os.path.isdir(extensions):
                out.append(extensions)
    return out


def _startup_folder_paths() -> list[str]:
    out: list[str] = []
    for raw in (
        r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
        r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup",
    ):
        path = _expand_env(raw)
        if os.path.isdir(path):
            out.append(path)
    return out


def _task_command(data: bytes) -> str:
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return ""
    for element in root.iter():
        tag = str(element.tag).rsplit("}", 1)[-1]
        if tag != "Exec":
            continue
        for child in element:
            child_tag = str(child.tag).rsplit("}", 1)[-1]
            if child_tag == "Command" and child.text:
                command = _expand_env(child.text.strip())
                if command:
                    return command
    return ""


def _scheduled_task_paths() -> list[str]:
    root = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Tasks"
    if not root.is_dir():
        return []
    out: list[str] = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if not name.lower().endswith(".xml"):
                continue
            try:
                command = _task_command(Path(dirpath, name).read_bytes())
            except OSError:
                continue
            if command:
                out.append(command)
            if len(out) >= _MAX_TASK_FILES:
                return out
    return out


def _service_paths_from_registry() -> list[str]:
    if sys.platform != "win32":
        return []
    import winreg

    out: list[str] = []
    try:
        root = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services",
            0, winreg.KEY_READ | winreg.KEY_ENUMERATE_SUB_KEYS,
        )
    except OSError:
        return []
    with root:
        try:
            count = winreg.QueryInfoKey(root)[0]
        except OSError:
            count = 0
        for index in range(count):
            try:
                name = winreg.EnumKey(root, index)
            except OSError:
                break
            try:
                sub = winreg.OpenKey(root, name)
            except OSError:
                continue
            with sub:
                try:
                    image = winreg.QueryValueEx(sub, "ImagePath")[0]
                except (OSError, TypeError):
                    image = ""
            if image:
                out.append(_parse_service_image(str(image)))
            # svchost 型服务的真实载荷在 Parameters\ServiceDll。
            try:
                sub = winreg.OpenKey(root, name + r"\Parameters")
            except OSError:
                continue
            with sub:
                try:
                    service_dll = winreg.QueryValueEx(sub, "ServiceDll")[0]
                except (OSError, TypeError):
                    service_dll = ""
            if service_dll:
                out.append(_parse_service_image(str(service_dll)))
    return out


def _service_paths_from_psutil() -> list[str]:
    try:
        import psutil
    except Exception:  # noqa: BLE001
        return []
    out: list[str] = []
    for service in psutil.win_service_iter():
        try:
            info = service.as_dict()
        except (psutil.Error, OSError):
            continue
        image = _parse_service_image(info.get("binpath") or "")
        if image:
            out.append(image)
    return out


def _system_dirs() -> list[str]:
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    out: list[str] = []
    for name in ("System32", "SysWOW64"):
        path = root / name
        if path.is_dir():
            out.append(str(path))
    return out


def _critical_dirs() -> list[str]:
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    out: list[str] = []
    for relative in (r"System32\drivers", r"System32\Tasks", "Temp"):
        path = root / relative
        if path.is_dir():
            out.append(str(path))
    return out


def category_meta() -> list[dict[str, Any]]:
    """给界面渲染用：不含实际路径，只有 id/名称/是否可用。"""
    return [
        {"id": item["id"], "label": item["label"], "desc": item["desc"],
         "available": item["available"], "reason": item.get("reason", ""),
         "audit_only": bool(item.get("audit_only", False))}
        for item in CATEGORIES
    ]


def _resolve_uncached(category_id: str) -> dict[str, Any]:
    meta = next((item for item in CATEGORIES if item["id"] == category_id), None)
    if meta is None:
        return {"ok": False, "id": category_id, "available": False,
                "paths": [], "error": f"未知的扫描范围: {category_id}"}
    if not meta["available"]:
        return {"ok": True, "id": category_id, "label": meta["label"],
                "available": False, "paths": [], "count": 0,
                "note": meta.get("reason", "暂不可用")}
    if meta.get("audit_only"):
        return {
            "ok": True, "id": category_id, "label": meta["label"],
            "available": True, "audit_only": True, "paths": [], "count": 0,
            "note": ("引导区由 BootGuard 只读扫描器直接分析 MBR/GPT/VBR 与 BIOS/UEFI 启动链，"
                     "不展开为文件路径（物理磁盘读取需要管理员权限）"),
        }

    if category_id == "processes":
        raw = _process_image_paths() + _process_module_paths()
        note = ("进程映像与已加载模块（DLL）磁盘扫描；运行时命令行异常、系统进程名伪装与"
                "私有可执行内存高置信注入线索由只读进程巡检补充；"
                "用户目录/无公司信息的模块优先")
    elif category_id == "autostart":
        raw = (_run_registry_paths() + _startup_folder_paths() + _scheduled_task_paths()
               + _winlogon_paths() + _appinit_paths() + _ifeo_debugger_paths()
               + _aedebug_paths() + _bootexecute_paths()
               + _bho_paths() + _appcert_paths() + _winlogon_notify_paths()
               + _browser_extension_paths())
        note = ("Run/RunOnce、启动文件夹、计划任务、Winlogon、AppInit_DLLs、IFEO Debugger、"
                "AeDebug、BootExecute、BHO、AppCertDlls、Winlogon Notify、"
                "Chrome/Edge/Brave 扩展目录；另含启动项/计划任务/启动劫持/注入配置/WMI/BITS 语义巡检")
    elif category_id == "services":
        raw = _service_paths_from_registry() or _service_paths_from_psutil()
        note = "服务/驱动的 ImagePath 与 Parameters\\ServiceDll；另含服务与驱动注册表配置语义巡检"
    elif category_id == "components":
        raw = _system_dirs()
        note = "System32 / SysWOW64（不含 WinSxS，避免几十万硬链接）"
    elif category_id == "critical":
        raw = _critical_dirs()
        note = "drivers / Tasks / Windows\\Temp"
    else:  # pragma: no cover - CATEGORIES 与分支保持一致
        raw = []
        note = ""

    paths = _existing(raw)
    if category_id == "processes":
        note += _vendor_summary(paths)
    files = sum(1 for path in paths if os.path.isfile(path))
    dirs = len(paths) - files
    if files and dirs:
        detail = f"{files} 个文件、{dirs} 个目录"
    elif files:
        detail = f"{files} 个文件"
    else:
        detail = f"{dirs} 个目录"
    return {
        "ok": True,
        "id": category_id,
        "label": meta["label"],
        "available": True,
        "paths": paths,
        "count": len(paths),
        "files": files,
        "dirs": dirs,
        "note": note + (f"；已解析 {detail}" if paths else "；没有解析到可扫描的目标"),
    }


def resolve(category_id: str, *, force: bool = False) -> dict[str, Any]:
    """解析一个扫描范围，返回可加入扫描目标的路径列表（带 45 秒缓存）。"""
    if category_id == "boot":
        return _resolve_uncached(category_id)
    if not force:
        cached = _cache.get(category_id)
        if cached is not None and time.time() - cached[0] < _CACHE_TTL:
            return cached[1]
    result = _resolve_uncached(category_id)
    _cache[category_id] = (time.time(), result)
    return result
