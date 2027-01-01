r"""启动项管理：枚举 Run/RunOnce 与启动目录，支持可逆禁用。

范围与边界：
- 只读枚举：HKLM/HKCU 的 Run、RunOnce、WOW6432Node、Policies\Explorer\Run；
  两个启动目录里的文件。
- 禁用：注册表值删除前把值、类型、原路径写入 ``data/startup/disabled.json``；
  启动目录条目移动到同目录 ``files`` 备份子目录；启用时原样恢复。系统级
  （HKLM 与 ProgramData 启动目录）需要管理员。
- 不碰服务、计划任务、驱动；它们仍由 R3/扫描分类处理。
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import time
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

from ..config import DATA_DIR
from ..elevation import is_admin

BACKUP_PATH = Path(DATA_DIR) / "startup" / "disabled.json"


def _backup_files_dir() -> Path:
    """启动目录备份位置；跟随 BACKUP_PATH，便于测试隔离。"""
    return BACKUP_PATH.parent / "files"

RUN_KEYS: tuple[tuple[str, str, str], ...] = (
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
     "HKLM WOW6432 Run"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
     "HKLM WOW6432 RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
     "HKLM 策略 Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
     "HKCU 策略 Run"),
)

STARTUP_DIRS = (
    r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
    r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup",
)
STARTUP_EXT = {".lnk", ".exe", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".ps1"}

_HIVES = {
    "HKLM": getattr(winreg, "HKEY_LOCAL_MACHINE", None),
    "HKCU": getattr(winreg, "HKEY_CURRENT_USER", None),
}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _command_target(command: str) -> str:
    from ..guard.protect import parse_autostart_command

    return os.path.expandvars(parse_autostart_command(command))


def _company(path: str) -> str:
    try:
        from .file_meta import company_name

        return company_name(path)
    except Exception:  # noqa: BLE001
        return ""


def _resolve_lnk(path: str) -> tuple[str, str]:
    """解析 Windows .lnk 快捷方式目标与参数；失败返回 ("", "")。"""
    try:
        import pythoncom  # type: ignore[import-not-found]
        import win32com.client  # type: ignore[import-not-found]

        pythoncom.CoInitialize()
        shell = None
        shortcut = None
        try:
            shell = win32com.client.Dispatch("WScript.Shell")
            shortcut = shell.CreateShortcut(path)
            target = os.path.expandvars(str(getattr(shortcut, "TargetPath", "") or "").strip())
            arguments = str(getattr(shortcut, "Arguments", "") or "").strip()
            return target, arguments
        finally:
            # 先释放 COM 对象再反初始化，避免 Win32 IUnknown 释放异常。
            shortcut = None
            shell = None
            try:
                pythoncom.CoUninitialize()
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001 - COM 不可用时走二进制解析
        pass
    try:
        data = Path(path).read_bytes()
    except OSError:
        return "", ""
    try:
        if len(data) < 0x4C or int.from_bytes(data[0:4], "little") != 0x4C:
            return "", ""
        flags = int.from_bytes(data[20:24], "little")
        offset = 0x4C
        if flags & 0x1:  # HasLinkTargetIDList
            if offset + 2 > len(data):
                return "", ""
            size = int.from_bytes(data[offset:offset + 2], "little")
            offset += 2 + size
        if flags & 0x2:  # HasLinkInfo
            if offset + 8 > len(data):
                return "", ""
            info_size = int.from_bytes(data[offset:offset + 4], "little")
            header_size = int.from_bytes(data[offset + 4:offset + 8], "little")
            info_flags = int.from_bytes(data[offset + 8:offset + 12], "little")
            local_offset = int.from_bytes(data[offset + 16:offset + 20], "little")
            suffix_offset = int.from_bytes(data[offset + 24:offset + 28], "little")
            base = b""
            suffix = b""
            if info_flags & 0x1 and local_offset < info_size:
                raw = data[offset + local_offset:offset + info_size]
                base = raw.split(b"\x00", 1)[0]
            if suffix_offset < info_size:
                raw = data[offset + suffix_offset:offset + info_size]
                suffix = raw.split(b"\x00", 1)[0]
            if base:
                local = base.decode("mbcs", errors="ignore")
                tail = suffix.decode("mbcs", errors="ignore")
                target = os.path.join(local, tail) if tail and not local.lower().endswith(tail.lower()) else local
                args = ""
                if flags & 0x20:  # HasArguments follows optional blocks
                    off = offset + info_size
                    if flags & 0x4:
                        if off + 2 <= len(data):
                            off += 2 + int.from_bytes(data[off:off + 2], "little")
                    if flags & 0x8:
                        if off + 2 <= len(data):
                            off += 2 + int.from_bytes(data[off:off + 2], "little")
                    if off + 2 <= len(data):
                        count = int.from_bytes(data[off:off + 2], "little")
                        raw_args = data[off + 2:off + 2 + count * (2 if flags & 0x80 else 1)]
                        args = raw_args.decode("utf-16-le" if flags & 0x80 else "mbcs",
                                               errors="ignore").split("\x00", 1)[0]
                if target and os.path.exists(target):
                    return target, args.strip()
    except Exception:  # noqa: BLE001
        pass
    return "", ""


def _publisher(path: str) -> dict[str, Any]:
    """返回签名解析与证书链校验结果；处于可信名单且链校验通过才标记 trusted。"""
    result: dict[str, Any] = {
        "status": "", "subject": "", "trusted": False,
        "verified": False, "signature_type": "",
    }
    if not path or not os.path.isfile(path):
        return result
    try:
        from .authstream import verify_authenticode_file
        from .trusted_signers import (
            catalog_trusted, embedded_chain_valid, publisher_match, signature_trusted,
        )

        info = verify_authenticode_file(path)
        status = str(getattr(info, "status", "") or "")
        subject = str(getattr(info, "signer_subject", "") or "")
        low = status.casefold()
        result.update(status=status, subject=subject)
        trusted = bool(publisher_match(subject) and signature_trusted(path, subject))
        verified = False
        sig_type = ""
        if low in ("ok", "valid", "trusted", "signed"):
            try:
                if embedded_chain_valid(path):
                    verified, sig_type = True, "embedded"
            except Exception:  # noqa: BLE001
                pass
        if not verified and low not in ("mismatch", "invalid", "tampered", "bad", "fail", "error"):
            try:
                if catalog_trusted(path):
                    verified, sig_type = True, "catalog"
            except Exception:  # noqa: BLE001
                pass
        if trusted and not verified:
            trusted = False
        result.update(trusted=bool(trusted), verified=bool(verified or trusted),
                      signature_type=sig_type or ("trusted" if trusted else ""))
        return result
    except Exception:  # noqa: BLE001
        return result


def _trust_label(info: dict[str, Any]) -> str:
    if info.get("trusted"):
        return "可信发布者签名"
    if info.get("verified"):
        return "已签名（证书链有效）"
    status = str(info.get("status") or "").casefold()
    if status in ("mismatch", "invalid", "tampered", "bad", "fail", "error"):
        return "签名校验失败"
    if status:
        return "未签名或无法验证"
    return ""


def _is_user_writable(path: str) -> bool:
    try:
        target = os.path.normcase(os.path.abspath(path))
    except (OSError, ValueError):
        return False
    roots = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            roots.append(os.path.normcase(os.path.abspath(value)))
    roots += [r"c:\users\public"]
    for root in roots:
        if target == root or target.startswith(root + os.sep):
            return True
    return False


def _item_id(hive: str, key: str, name: str) -> str:
    return f"{hive}|{key}|{name}"


def _load_backup() -> dict[str, Any]:
    try:
        payload = json.loads(BACKUP_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    entries = payload.get("entries") if isinstance(payload, dict) else None
    return entries if isinstance(entries, dict) else {}


def _save_backup(entries: dict[str, Any]) -> None:
    BACKUP_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = {"version": 1, "updated": _now(), "entries": entries}
    temp = BACKUP_PATH.with_suffix(BACKUP_PATH.suffix + ".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, BACKUP_PATH)


def _decode_value(value: Any, value_type: int) -> str:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-16-le", errors="replace").rstrip("\x00")
        except Exception:  # noqa: BLE001
            return value.hex()
    return str(value)


def _encode_backup_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bytes):
        return {"encoding": "base64", "value": base64.b64encode(value).decode("ascii")}
    return {"encoding": "text", "value": str(value)}


def _decode_backup_value(entry: dict[str, Any]) -> Any:
    if entry.get("encoding") == "base64":
        return base64.b64decode(str(entry.get("value") or ""))
    return str(entry.get("value") or "")


def _read_run_items() -> list[dict[str, Any]]:
    if winreg is None:
        return []
    items: list[dict[str, Any]] = []
    for hive_name, key_path, source in RUN_KEYS:
        hive = _HIVES.get(hive_name)
        if hive is None:
            continue
        try:
            with winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, raw_value, value_type = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    index += 1
                    if not name:
                        continue
                    command = _decode_value(raw_value, value_type)
                    target = _command_target(command)
                    exists = bool(target and os.path.isfile(target))
                    pub = _publisher(target) if exists else {
                        "status": "", "subject": "", "trusted": False,
                        "verified": False, "signature_type": ""}
                    items.append({
                        "id": _item_id(hive_name, key_path, name),
                        "name": name,
                        "command": command,
                        "path": target,
                        "source": source,
                        "kind": "registry",
                        "enabled": True,
                        "exists": exists,
                        "company": _company(target) if exists else "",
                        "signature_status": pub.get("status", ""),
                        "signature_verified": bool(pub.get("verified")),
                        "signature_type": pub.get("signature_type", ""),
                        "trust_label": _trust_label(pub) if exists else "",
                        "publisher": pub.get("subject", ""),
                        "trusted_publisher": bool(pub.get("trusted")),
                        "user_writable": _is_user_writable(target),
                        "can_disable": True,
                        "hive": hive_name,
                        "key": key_path,
                        "value_name": name,
                    })
        except OSError:
            continue
    return items


def _read_startup_files() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for raw in STARTUP_DIRS:
        root = os.path.expandvars(raw)
        if not os.path.isdir(root):
            continue
        try:
            names = sorted(os.listdir(root))
        except OSError:
            continue
        for name in names:
            path = os.path.join(root, name)
            if not os.path.isfile(path) or Path(name).suffix.lower() not in STARTUP_EXT:
                continue
            lnk_path = ""
            target = path
            command = path
            target_missing = False
            if Path(name).suffix.lower() == ".lnk":
                lnk_path = path
                resolved_target, arguments = _resolve_lnk(path)
                if resolved_target:
                    target = resolved_target
                    command = ('"' + resolved_target + '"' + ((" " + arguments) if arguments else "")).strip()
                    target_missing = not os.path.isfile(resolved_target)
            exists = os.path.isfile(target)
            pub = _publisher(target) if exists else {
                "status": "", "subject": "", "trusted": False,
                "verified": False, "signature_type": ""}
            items.append({
                "id": f"folder|{path}",
                "name": name,
                "command": command,
                "path": target,
                "lnk_path": lnk_path,
                "resolved": bool(target != path),
                "target_missing": target_missing,
                "source": "启动目录",
                "kind": "startup_folder",
                "enabled": True,
                "exists": exists,
                "company": _company(target) if exists else "",
                "signature_status": pub.get("status", "") if exists else (
                    "unparsable" if target == path else ""),
                "signature_verified": bool(pub.get("verified")),
                "signature_type": pub.get("signature_type", ""),
                "trust_label": _trust_label(pub) if exists else "",
                "publisher": pub.get("subject", ""),
                "trusted_publisher": bool(pub.get("trusted")),
                "user_writable": _is_user_writable(target),
                "can_disable": True,
            })
    return items


def _startup_folder_original(item: dict[str, Any]) -> str:
    """启动目录条目在启动目录中的真实文件路径（.lnk 自身，而非目标）。"""
    item_id = str(item.get("id") or "")
    if item_id.startswith("folder|"):
        return item_id.split("|", 1)[1]
    return str(item.get("lnk_path") or item.get("path") or "")


def _disabled_items(active_ids: set[str]) -> list[dict[str, Any]]:
    items = []
    for item_id, entry in _load_backup().items():
        if item_id in active_ids or not isinstance(entry, dict):
            continue
        kind = str(entry.get("kind") or "registry")
        if kind == "startup_folder":
            original = str(entry.get("original_path") or "")
            target = str(entry.get("path") or original)
            exists = bool(target and os.path.isfile(target))
            display_name = Path(original).name if original else str(entry.get("value_name") or "")
            items.append({
                "id": item_id,
                "name": display_name,
                "command": str(entry.get("command") or original),
                "path": target,
                "lnk_path": str(entry.get("lnk_path") or ""),
                "original_path": original,
                "backup_path": str(entry.get("backup_path") or ""),
                "resolved": bool(target and original and os.path.normcase(target) != os.path.normcase(original)),
                "target_missing": not exists,
                "source": f"{entry.get('source') or '启动目录'}（已禁用）",
                "kind": "startup_folder",
                "enabled": False,
                "exists": exists,
                "company": str(entry.get("company") or ""),
                "signature_status": "",
                "publisher": "",
                "trusted_publisher": False,
                "user_writable": bool(entry.get("user_writable")),
                "can_disable": True,
                "hive": "",
                "key": "",
                "value_name": str(entry.get("value_name") or ""),
            })
            continue
        items.append({
            "id": item_id,
            "name": str(entry.get("value_name") or ""),
            "command": str(entry.get("command") or ""),
            "path": str(entry.get("path") or ""),
            "source": f"{entry.get('source') or '自启动'}（已禁用）",
            "kind": "registry",
            "enabled": False,
            "exists": bool(entry.get("path") and os.path.isfile(str(entry.get("path")))),
            "company": str(entry.get("company") or ""),
            "signature_status": "",
            "publisher": "",
            "trusted_publisher": False,
            "user_writable": bool(entry.get("user_writable")),
            "can_disable": True,
            "hive": str(entry.get("hive") or ""),
            "key": str(entry.get("key") or ""),
            "value_name": str(entry.get("value_name") or ""),
        })
    return items


def _sort_key(item: dict[str, Any]) -> tuple:
    return (0 if item.get("enabled") else 1, item.get("source", ""), item.get("name", "").lower())


def startup_items() -> dict[str, Any]:
    active = _read_run_items()
    active += _read_startup_files()
    active_ids = {str(item["id"]) for item in active}
    items = active + _disabled_items(active_ids)
    items.sort(key=_sort_key)
    try:
        from ..gui_web.ops import enrich_startup_items

        items = enrich_startup_items(items)
    except Exception:
        pass
    return {
        "ok": True,
        "items": items,
        "count": len(items),
        "disabled": sum(1 for item in items if not item.get("enabled")),
        "admin": is_admin(),
        "backup_path": str(BACKUP_PATH),
        "note": "禁用会把注册表值或启动目录文件备份到 data/startup 下，可在同一列表中恢复；系统级项目需要管理员权限。",
    }


def _disable_startup_folder(item: dict[str, Any], entries: dict[str, Any]) -> dict[str, Any]:
    item_id = str(item["id"])
    original = _startup_folder_original(item)
    if not original or not os.path.isfile(original):
        return {"ok": False, "error": "启动目录中的文件已不存在，请刷新"}
    if item_id in entries:
        return {"ok": False, "error": "该启动项已经处于禁用状态"}
    backup_dir = _backup_files_dir()
    try:
        backup_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"ok": False, "error": f"创建启动项备份目录失败：{exc}"}
    stamp = time.strftime("%Y%m%d_%H%M%S")
    base_name = Path(original).name or "startup_item"
    backup_path = backup_dir / f"{stamp}_{os.getpid()}_{base_name}"
    counter = 1
    while backup_path.exists():
        backup_path = backup_dir / f"{stamp}_{os.getpid()}_{counter}_{base_name}"
        counter += 1
    try:
        shutil.move(original, str(backup_path))
    except PermissionError:
        return {"ok": False, "error": "没有权限移动该启动项（系统级启动目录需要管理员）"}
    except OSError as exc:
        return {"ok": False, "error": f"禁用启动目录项失败：{exc}"}
    entries[item_id] = {
        "kind": "startup_folder",
        "original_path": original,
        "backup_path": str(backup_path),
        "lnk_path": item.get("lnk_path", ""),
        "source": item.get("source", "启动目录"),
        "command": item.get("command", ""),
        "path": item.get("path", original),
        "company": item.get("company", ""),
        "user_writable": bool(item.get("user_writable")),
        "created": time.time(),
        "created_at": _now(),
    }
    try:
        _save_backup(entries)
    except OSError as exc:
        # 备份索引写入失败时把文件移回原位，避免启动项丢失。
        try:
            shutil.move(str(backup_path), original)
        except OSError:
            pass
        return {"ok": False, "error": f"写入禁用备份失败，已尝试恢复：{exc}"}
    return {"ok": True, "item_id": item_id, "name": item["name"],
            "note": "已禁用；启动目录文件已移入备份区，可在同一列表中恢复"}


def _enable_startup_folder(item_id: str, entry: dict[str, Any], entries: dict[str, Any]) -> dict[str, Any]:
    original = str(entry.get("original_path") or "")
    backup = str(entry.get("backup_path") or "")
    if not original or not backup:
        return {"ok": False, "error": "启动目录备份记录不完整"}
    if not os.path.isfile(backup):
        return {"ok": False, "error": "启动目录备份文件不存在，无法恢复"}
    if os.path.exists(original):
        return {"ok": False, "error": "原启动目录位置已存在同名文件，未覆盖"}
    try:
        parent = os.path.dirname(original)
        if parent:
            os.makedirs(parent, exist_ok=True)
        shutil.move(backup, original)
    except PermissionError:
        return {"ok": False, "error": "没有权限恢复该启动项（系统级启动目录需要管理员）"}
    except OSError as exc:
        return {"ok": False, "error": f"恢复启动目录项失败：{exc}"}
    entries.pop(item_id, None)
    try:
        _save_backup(entries)
    except OSError as exc:
        return {"ok": False, "error": f"启动项已恢复，但清理备份失败：{exc}"}
    return {"ok": True, "item_id": item_id, "note": "已恢复启动"}


def disable_startup(item_id: str) -> dict[str, Any]:
    if winreg is None:
        return {"ok": False, "error": "启动项管理仅支持 Windows"}
    active = _read_run_items() + _read_startup_files()
    item = next((entry for entry in active if entry["id"] == item_id), None)
    if item is None:
        return {"ok": False, "error": "启动项不存在或已变化，请刷新后重试"}
    if not item.get("can_disable"):
        return {"ok": False, "error": "该启动项暂不支持禁用"}
    entries = _load_backup()
    if item_id in entries:
        return {"ok": False, "error": "该启动项已经处于禁用状态"}
    if item.get("kind") == "startup_folder":
        original = _startup_folder_original(item)
        system_dir = os.path.expandvars(
            r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup")
        if os.path.normcase(os.path.abspath(original)).startswith(
                os.path.normcase(os.path.abspath(system_dir)) + os.sep) and not is_admin():
            return {"ok": False, "error": "禁用系统级启动目录项需要管理员权限"}
        return _disable_startup_folder(item, entries)
    if item["hive"] == "HKLM" and not is_admin():
        return {"ok": False, "error": "禁用系统级启动项需要管理员权限"}
    hive = _HIVES.get(item["hive"])
    if hive is None:
        return {"ok": False, "error": "未知注册表根键"}
    try:
        with winreg.OpenKey(hive, item["key"], 0,
                            winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
            name = str(item["value_name"])
            raw_value, value_type = winreg.QueryValueEx(key, name)
            winreg.DeleteValue(key, name)
    except FileNotFoundError:
        return {"ok": False, "error": "启动项已被其他程序删除，请刷新"}
    except PermissionError:
        return {"ok": False, "error": "没有权限修改该启动项（需要管理员）"}
    except OSError as exc:
        return {"ok": False, "error": f"读取/删除启动项失败：{exc}"}
    entries[item_id] = {
        "hive": item["hive"],
        "key": item["key"],
        "value_name": name,
        "value": _encode_backup_value(raw_value),
        "value_type": int(value_type),
        "source": item.get("source", ""),
        "command": item.get("command", ""),
        "path": item.get("path", ""),
        "company": item.get("company", ""),
        "user_writable": bool(item.get("user_writable")),
        "created": time.time(),
        "created_at": _now(),
    }
    try:
        _save_backup(entries)
    except OSError as exc:
        # 恢复刚删除的值，避免“删了但没备份”的不可逆状态。
        try:
            with winreg.OpenKey(hive, item["key"], 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, name, 0, int(value_type), raw_value)
        except OSError:
            pass
        return {"ok": False, "error": f"写入禁用备份失败，已尝试恢复：{exc}"}
    return {"ok": True, "item_id": item_id, "name": item["name"],
            "note": "已禁用；可在同一列表中恢复"}


def enable_startup(item_id: str) -> dict[str, Any]:
    if winreg is None:
        return {"ok": False, "error": "启动项管理仅支持 Windows"}
    entries = _load_backup()
    entry = entries.get(item_id)
    if not isinstance(entry, dict):
        return {"ok": False, "error": "没有找到该启动项的禁用备份"}
    if str(entry.get("kind") or "registry") == "startup_folder":
        return _enable_startup_folder(item_id, entry, entries)
    hive = _HIVES.get(str(entry.get("hive") or ""))
    if hive is None:
        return {"ok": False, "error": "备份中的注册表根键无效"}
    try:
        with winreg.OpenKey(hive, str(entry.get("key") or ""), 0,
                            winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, str(entry.get("value_name") or ""), 0,
                              int(entry.get("value_type") or 1),
                              _decode_backup_value(entry.get("value") or {}))
    except PermissionError:
        return {"ok": False, "error": "没有权限恢复该启动项（需要管理员）"}
    except OSError as exc:
        return {"ok": False, "error": f"恢复启动项失败：{exc}"}
    entries.pop(item_id, None)
    try:
        _save_backup(entries)
    except OSError as exc:
        return {"ok": False, "error": f"启动项已恢复，但清理备份失败：{exc}"}
    return {"ok": True, "item_id": item_id, "note": "已恢复启动"}
