"""软件卸载残留巡检与清理（原创，只清理已失效的“添加或删除程序”注册表登记项）。

目的：找出卸载信息中安装目录/卸载程序已不存在、且无法正常卸载的残留登记项；在用户
显式确认并先写入 JSON 备份后，只删除对应的 Uninstall 注册表键，**绝不删除任何磁盘文件
或文件夹**，也不修改系统组件/更新/补丁类登记项。

安全边界：
- 默认只读扫描（``scan()``），不写文件、不改注册表；
- 只分析正常的 Uninstall 子键（忽略 SystemComponent=1、Update/Hotfix、带 ParentKeyName
  的项）；安装目录为空且无卸载命令的项标记为“无法判定”，不提供清理；
- ``clean()`` 必须 ``confirm is True``；逐个键重新读取并复核仍为残留才处理；清理前先
  写备份 JSON（写入失败中止）；单键失败只记录不中断其他项；最多一次处理 100 项；
- 所有注册表读取与删除均可通过参数注入，便于离线测试。
"""
from __future__ import annotations

import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Callable

_MAX_CLEAN = 100
_HIVE_NAMES = ("HKLM64", "HKLM32", "HKCU64", "HKCU32")
_PARENT_PATHS: dict[str, str] = {
    "HKLM64": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM32": r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKCU64": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKCU32": r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
}
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_UNINSTALL_SKIP_RELEASE = {"update", "hotfix", "security update", "hotfix rollup", "service pack"}
_VALUE_NAMES = (
    "DisplayName", "DisplayVersion", "Publisher", "InstallLocation",
    "UninstallString", "QuietUninstallString", "EstimatedSize",
    "SystemComponent", "ReleaseType", "ParentKeyName",
)


def _text(value: Any, limit: int = 300) -> str:
    return str(value or "").strip()[:limit]


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _key_id(hive: str, subkey: str) -> str:
    return f"{hive}:{subkey}"


def _parse_key_id(key_id: Any) -> tuple[str, str] | None:
    text = str(key_id or "").strip()
    if not text or ":" not in text:
        return None
    hive, subkey = text.split(":", 1)
    if hive not in _PARENT_PATHS or not subkey:
        return None
    if len(subkey) > 255 or any(ch in subkey for ch in "\\/:"):
        return None
    if _CTRL_RE.search(subkey) or ".." in subkey or subkey.strip() != subkey:
        return None
    return hive, subkey


def _expand(path: str) -> str:
    text = str(path or "").strip().strip('"').strip()
    if not text:
        return ""
    try:
        return os.path.expandvars(text)
    except Exception:  # noqa: BLE001
        return text


def _is_msi_command(text: str) -> bool:
    low = _text(text, 600).casefold()
    return "msiexec" in low or ".msi" in low


def _extract_uninstall_exe(uninstall_string: str) -> str:
    raw = _expand(uninstall_string)
    if not raw:
        return ""
    if _is_msi_command(raw):
        return ""
    exe = ""
    if raw.startswith('"'):
        end = raw.find('"', 1)
        exe = raw[1:end] if end > 0 else raw[1:]
    else:
        # 未加引号但含空格的路径：截到第一个可执行扩展名为止，避免把
        # "C:\\Program Files\\..." 误切成 "C:\\Program" 造成误报。
        match = re.search(r"\.(?:exe|com|bat|cmd)(?=$|\s)", raw, flags=re.IGNORECASE)
        if match:
            exe = raw[:match.end()]
        else:
            return ""
    exe = exe.strip()
    if len(exe) >= 3 and exe[1] == ":" and exe[2] in ("\\", "/"):
        return exe
    if exe.startswith("\\\\"):
        return exe
    return ""


def _is_system_entry(values: dict[str, Any]) -> bool:
    if _int(values.get("SystemComponent")) == 1:
        return True
    if _text(values.get("ParentKeyName")):
        return True
    release = _text(values.get("ReleaseType")).casefold()
    if release in _UNINSTALL_SKIP_RELEASE:
        return True
    return False


def analyze_entry(raw: dict[str, Any], *, path_exists: Callable[[str], bool] | None = None) -> dict[str, Any]:
    """分析一条卸载登记项；返回带 stale/removable/incomplete 的结果。"""
    exists = path_exists or os.path.exists
    hive = _text(raw.get("hive"), 16)
    subkey = _text(raw.get("subkey"), 255)
    values = raw.get("values") if isinstance(raw.get("values"), dict) else raw
    display = _text(values.get("DisplayName"), 200)
    result: dict[str, Any] = {
        "key_id": _key_id(hive, subkey) if hive in _PARENT_PATHS and subkey else _text(raw.get("key_id"), 320),
        "hive": hive, "subkey": subkey,
        "display_name": display,
        "display_version": _text(values.get("DisplayVersion"), 80),
        "publisher": _text(values.get("Publisher"), 160),
        "install_location": _expand(_text(values.get("InstallLocation"), 500)),
        "uninstall_string": _text(values.get("UninstallString"), 500),
        "estimated_size_kb": max(0, _int(values.get("EstimatedSize"))),
        "stale": False, "removable": False, "incomplete": False,
        "reasons": [],
    }
    if not display or _is_system_entry(values):
        result["skipped"] = True
        result["skip_reason"] = "系统组件/更新/无显示名称项"
        return result
    if result["key_id"] and _parse_key_id(result["key_id"]) is None:
        result["skipped"] = True
        result["skip_reason"] = "键名不受支持"
        return result

    reasons: list[str] = []
    install_location = result["install_location"]
    install_missing = False
    if install_location:
        try:
            exists_loc = bool(exists(install_location))
        except OSError:
            exists_loc = False
        if not exists_loc:
            install_missing = True
            reasons.append("InstallLocation 指向的目录不存在")
    exe = _extract_uninstall_exe(result["uninstall_string"])
    exe_missing = False
    exe_exists = False
    if exe:
        try:
            exe_exists = bool(exists(exe))
        except OSError:
            exe_exists = False
        if not exe_exists:
            exe_missing = True
            reasons.append("卸载程序文件不存在")
    quiet = _text(values.get("QuietUninstallString"), 600)
    cmd_present = bool(result["uninstall_string"] or quiet)

    # 宁可漏报也不误删：只有已安装痕迹确实不存在时才标为可清理残留。
    if exe_missing and install_location and not install_missing:
        # 安装目录仍在，仅卸载程序登记路径失效：程序文件尚未清理，不应当作残留删除登记
        result["incomplete"] = True
        result["reasons"] = ["卸载程序文件不存在，但安装目录仍存在，暂不判定为可清理残留"]
    elif exe_missing and (not install_location or install_missing):
        result["stale"] = True
        result["removable"] = bool(result["key_id"])
        result["reasons"] = reasons
    elif install_missing or not install_location:
        if not cmd_present:
            if install_missing:
                result["stale"] = True
                result["removable"] = bool(result["key_id"])
                result["reasons"] = reasons
            else:
                # 无路径可验证：宁可漏报残留，也不要误删正常卸载登记
                result["incomplete"] = True
                result["reasons"] = ["未登记安装目录与卸载命令，无法判定是否残留"]
        elif exe_exists:
            # 安装目录不在，但卸载程序可用：用户可通过系统卸载/修复，不提供清理
            result["incomplete"] = True
            result["reasons"] = ["安装目录不存在，但卸载程序文件仍存在，可使用系统卸载功能"]
        elif _is_msi_command(result["uninstall_string"]) or _is_msi_command(quiet):
            # Windows Installer 管理的登记不能仅凭 InstallLocation 缺失判为残留
            result["incomplete"] = True
            result["reasons"] = ["卸载命令由 Windows Installer（msiexec）管理，暂不判定为残留"]
        elif install_missing:
            result["incomplete"] = True
            result["reasons"] = ["安装目录不存在，但存在无法校验的卸载命令，暂不判定为残留"]
        else:
            result["incomplete"] = True
            result["reasons"] = ["未登记安装目录，卸载命令无法校验，无法判定是否残留"]
    return result


def _read_registry_entries() -> list[dict[str, Any]]:
    if os.name != "nt":
        return []
    try:
        import winreg
    except ImportError:
        return []
    out: list[dict[str, Any]] = []
    view64 = getattr(winreg, "KEY_WOW64_64KEY", 0)
    for hive in _HIVE_NAMES:
        root_name = "HKEY_LOCAL_MACHINE" if hive.startswith("HKLM") else "HKEY_CURRENT_USER"
        root = getattr(winreg, root_name)
        parent = _PARENT_PATHS[hive]
        try:
            with winreg.OpenKey(root, parent, 0, winreg.KEY_READ | view64) as parent_key:
                index = 0
                while True:
                    try:
                        subkey = winreg.EnumKey(parent_key, index)
                    except OSError:
                        break
                    index += 1
                    if not subkey:
                        continue
                    values: dict[str, Any] = {}
                    try:
                        with winreg.OpenKey(root, parent + "\\" + subkey, 0,
                                            winreg.KEY_READ | view64) as key:
                            for name in _VALUE_NAMES:
                                try:
                                    val, _kind = winreg.QueryValueEx(key, name)
                                except OSError:
                                    continue
                                if isinstance(val, str):
                                    values[name] = _text(val, 600)
                                elif isinstance(val, int):
                                    values[name] = val
                    except OSError:
                        continue
                    if values.get("DisplayName"):
                        out.append({"hive": hive, "subkey": subkey, "values": values})
                    if len(out) >= 4000:
                        return out
        except OSError:
            continue
    return out


def _read_single_entry(hive: str, subkey: str) -> dict[str, Any] | None:
    if os.name != "nt":
        return None
    try:
        import winreg
    except ImportError:
        return None
    root_name = "HKEY_LOCAL_MACHINE" if hive.startswith("HKLM") else "HKEY_CURRENT_USER"
    root = getattr(winreg, root_name)
    parent = _PARENT_PATHS[hive]
    view64 = getattr(winreg, "KEY_WOW64_64KEY", 0)
    values: dict[str, Any] = {}
    try:
        with winreg.OpenKey(root, parent + "\\" + subkey, 0, winreg.KEY_READ | view64) as key:
            for name in _VALUE_NAMES:
                try:
                    val, _kind = winreg.QueryValueEx(key, name)
                except OSError:
                    continue
                if isinstance(val, str):
                    values[name] = _text(val, 600)
                elif isinstance(val, int):
                    values[name] = val
    except OSError:
        return None
    return {"hive": hive, "subkey": subkey, "values": values}


def _delete_registry_key(hive: str, parent: str, subkey: str) -> None:
    if os.name != "nt":
        raise OSError("仅 Windows 支持删除卸载登记项")
    import winreg

    root_name = "HKEY_LOCAL_MACHINE" if hive.startswith("HKLM") else "HKEY_CURRENT_USER"
    root = getattr(winreg, root_name)
    view64 = getattr(winreg, "KEY_WOW64_64KEY", 0)
    # RegDeleteKey 要求父键句柄带 DELETE 权限（0x00010000），仅 KEY_SET_VALUE 不够。
    key_delete = 0x00010000
    with winreg.OpenKey(root, parent, 0, key_delete | view64) as parent_key:
        winreg.DeleteKey(parent_key, subkey)


def scan_uninstall_leftovers(*, entries: list[dict[str, Any]] | None = None,
                            path_exists: Callable[[str], bool] | None = None) -> dict[str, Any]:
    """只读扫描卸载残留；不写文件、不改注册表。"""
    try:
        raw_entries = list(entries) if entries is not None else _read_registry_entries()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"读取卸载登记项失败：{type(exc).__name__}: {exc}",
                "stale": [], "stale_count": 0}
    analyzed = [analyze_entry(item, path_exists=path_exists)
                for item in raw_entries if isinstance(item, dict)]
    usable = [a for a in analyzed if not a.get("skipped")]
    stale = [a for a in usable if a.get("stale")]
    incomplete = [a for a in usable if a.get("incomplete")]
    stale.sort(key=lambda x: (x.get("display_name", "").casefold(), x.get("key_id", "")))
    return {
        "ok": True,
        "stale": stale[:300],
        "stale_count": len(stale),
        "incomplete_count": len(incomplete),
        "checked_count": len(usable),
        "note": "仅删除选中的残留卸载登记项（先备份）；不删除任何磁盘文件或文件夹。",
        "generated_at": time.time(),
    }


def clean_uninstall_leftovers(keys: Any, *, confirm: bool = False,
                              entries: list[dict[str, Any]] | None = None,
                              backup_dir: str | os.PathLike[str] | None = None,
                              deleter: Callable[[str, str, str], Any] | None = None,
                              path_exists: Callable[[str], bool] | None = None,
                              reader: Callable[[str, str], dict[str, Any] | None] | None = None
                              ) -> dict[str, Any]:
    """清理选中的残留卸载登记项：严格确认 -> 复核 -> 备份 -> 只删注册表键。"""
    if isinstance(keys, (list, tuple)):
        raw_keys = list(keys)
    else:
        return {"ok": False, "executed": False, "error": "keys 必须是卸载项 key_id 列表"}
    if not raw_keys:
        return {"ok": False, "executed": False, "error": "至少选择一个要清理的残留卸载项"}
    if len(raw_keys) > _MAX_CLEAN:
        return {"ok": False, "executed": False, "error": f"一次最多清理 {_MAX_CLEAN} 项"}
    parsed: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for key in raw_keys:
        pair = _parse_key_id(key)
        if pair is None:
            return {"ok": False, "executed": False, "error": f"无效的卸载项标识：{str(key)[:120]}"}
        # Windows 注册表键名大小写不敏感：同一键的不同大小写写法只处理一次。
        seen_key = _key_id(pair[0], pair[1]).casefold()
        if seen_key in seen:
            continue
        seen.add(seen_key)
        parsed.append((key, pair[0], pair[1]))
    if confirm is not True:
        return {
            "ok": False, "executed": False, "confirmation_required": True,
            "keys": [k for k, _h, _s in parsed],
            "message": ("将清理选中的残留卸载登记项：先备份为 JSON，再只删除对应 Uninstall 注册表键；"
                        "不会删除任何磁盘文件。必须显式传入 confirm=True 才会执行。"),
            "error": "",
        }
    if backup_dir is None:
        return {"ok": False, "executed": False, "error": "缺少备份目录，已中止清理"}
    if entries is None and os.name != "nt":
        return {"ok": False, "executed": False, "error": "仅 Windows 支持清理卸载登记项"}

    entry_by_key: dict[str, dict[str, Any]] = {}
    for item in (entries or []):
        if not isinstance(item, dict):
            continue
        hive = _text(item.get("hive"), 16)
        subkey = _text(item.get("subkey"), 255)
        if hive in _PARENT_PATHS and subkey:
            entry_by_key[_key_id(hive, subkey).casefold()] = item

    verified: list[tuple[str, str, str, dict[str, Any], dict[str, Any]]] = []
    rejected: list[dict[str, str]] = []
    getter = reader or _read_single_entry
    for key, hive, subkey in parsed:
        raw = entry_by_key.get(_key_id(hive, subkey).casefold())
        if raw is None:
            raw = getter(hive, subkey) if entries is None else None
        if not isinstance(raw, dict):
            rejected.append({"key_id": key, "error": "卸载项不存在或已被移除"})
            continue
        info = analyze_entry(raw, path_exists=path_exists)
        if info.get("skipped"):
            rejected.append({"key_id": key, "error": info.get("skip_reason") or "受保护的卸载项"})
            continue
        if not info.get("stale") or not info.get("removable"):
            rejected.append({"key_id": key, "error": "不满足残留判定（可能已恢复或为无法判定的登记项），拒绝清理"})
            continue
        verified.append((key, hive, subkey, raw, info))
    if not verified:
        return {"ok": False, "executed": False, "error": "没有通过复核的可清理残留项",
                "rejected": rejected, "removed": [], "failed": []}

    backup_path = Path(backup_dir)
    backup_dir_path = backup_path if backup_path.suffix == ".json" else backup_path / (
        f"uninstall_backup_{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}.json")
    backup_items = [{
        "key_id": key, "hive": hive, "subkey": subkey, "parent_path": _PARENT_PATHS[hive],
        "values": raw.get("values") if isinstance(raw.get("values"), dict) else raw,
        "analysis": {k: info.get(k) for k in ("display_name", "display_version", "publisher",
                                                "install_location", "uninstall_string",
                                                "reasons", "stale", "removable")},
    } for key, hive, subkey, raw, info in verified]
    try:
        backup_dir_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = backup_dir_path.with_name(backup_dir_path.name + f".tmp.{os.getpid()}")
        payload = {
            "version": 1, "created_at": time.time(), "note": "清理前备份的卸载登记项；不包含被删除的文件",
            "items": backup_items,
        }
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, backup_dir_path)
    except OSError as exc:
        return {"ok": False, "executed": False,
                "error": f"写入备份失败，已中止清理：{type(exc).__name__}: {exc}",
                "rejected": rejected, "removed": [], "failed": []}

    delete_fn = deleter or _delete_registry_key
    removed: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for key, hive, subkey, _raw, info in verified:
        try:
            delete_fn(hive, _PARENT_PATHS[hive], subkey)
            removed.append({
                "key_id": key, "display_name": info.get("display_name", ""),
                "reasons": list(info.get("reasons") or []),
            })
        except Exception as exc:  # noqa: BLE001
            failed.append({"key_id": key, "display_name": info.get("display_name", ""),
                           "error": f"{type(exc).__name__}: {exc}"})
    ok = len(failed) == 0 and len(removed) > 0
    return {
        "ok": ok,
        "executed": True,
        "removed": removed,
        "removed_count": len(removed),
        "failed": failed,
        "failed_count": len(failed),
        "rejected": rejected,
        "backup_path": str(backup_dir_path),
        "message": (f"已清理 {len(removed)} 个残留卸载登记项" +
                    (f"，{len(failed)} 个失败" if failed else "") +
                    "；仅删除注册表登记，未删除磁盘文件。"),
        "error": "" if ok else ("部分残留项清理失败" if removed else "残留项清理失败"),
    }
