"""Windows PATH 环境变量安全体检（原创只读小工具）。

只读检查系统（HKLM）与当前用户（HKCU）的 PATH 搜索路径及常见风险：
- 空路径项（可能被解释为当前目录）、相对路径项（当前目录/相对路径劫持）；
- 带引号或首尾空白、无法展开的环境变量、重复项；
- 指向不存在目录的条目（仅作清理提示）；
- 系统 PATH 中出现临时目录、下载目录、公共目录或 AppData 等用户可写目录
  （普通权限用户可替换程序，影响以管理员/服务身份启动的进程）；
- System32 未出现在 PATH 中的事实提示。

本模块**只读**：读取注册表与文件系统目录存在性，不修改环境变量、不写注册表、
不执行 PATH 中的任何程序；``machine_path`` / ``user_path`` / ``env`` / ``path_exists``
均可注入，便于离线测试。
"""
from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_MAX_ENTRIES = 400
_MAX_FINDINGS = 200
_ENV_VAR_RE = re.compile(r"%([^%]+)%")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}


def _clean_text(value: Any, limit: int = 300) -> str:
    return "".join(ch for ch in str(value or "") if ch >= " " or ch in "\t").strip()[:limit]


def _norm_root(path: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(path)))


def _is_under(path_norm: str, root_norm: str) -> bool:
    if not path_norm or not root_norm:
        return False
    return path_norm == root_norm or path_norm.startswith(root_norm + os.sep)


def _is_writable_root(path_norm: str, roots: list[str]) -> bool:
    return any(_is_under(path_norm, root) for root in roots)


def _expand_env(text: str, env_map: dict[str, str]) -> tuple[str, list[str]]:
    unresolved: list[str] = []

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        value = env_map.get(name.casefold())
        if value is None:
            if name not in unresolved:
                unresolved.append(name)
            return match.group(0)
        return value

    return _ENV_VAR_RE.sub(replace, text), unresolved


def _as_path_text(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return ";".join(str(item) for item in value)
    return str(value or "")


def _read_registry_paths() -> tuple[dict[str, str], list[str], bool]:
    """Read machine/user PATH from registry (read-only). Returns (layers, errors, available)."""
    if os.name != "nt":
        return {}, ["PATH 注册表读取仅支持 Windows"], False
    try:
        import winreg
    except ImportError:
        return {}, ["无法加载 winreg"], False
    layers: dict[str, str] = {}
    errors: list[str] = []
    available = False
    access64 = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    sources = (
        ("machine", winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
         access64, "系统 PATH"),
        ("user", winreg.HKEY_CURRENT_USER, r"Environment", winreg.KEY_READ, "用户 PATH"),
    )
    for key, root, subkey, access, label in sources:
        try:
            with winreg.OpenKey(root, subkey, 0, access) as handle:
                try:
                    value, _kind = winreg.QueryValueEx(handle, "Path")
                    layers[key] = _as_path_text(value)
                except FileNotFoundError:
                    layers[key] = ""
                available = True
        except OSError as exc:
            errors.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
    return layers, errors, available


def _environment_roots(layer: str, env_map: dict[str, str]) -> tuple[list[str], list[str]]:
    """Return (volatile_roots, profile_roots) normalized for the current environment."""
    user_profile = env_map.get("userprofile") or env_map.get("home") or os.path.expanduser("~")
    try:
        user_profile = os.path.abspath(user_profile)
    except (OSError, ValueError):
        user_profile = ""
    system_root = env_map.get("systemroot") or env_map.get("windir") or r"C:\Windows"
    local = env_map.get("localappdata") or (os.path.join(user_profile, "AppData", "Local") if user_profile else "")
    roaming = env_map.get("appdata") or (os.path.join(user_profile, "AppData", "Roaming") if user_profile else "")
    temp = env_map.get("temp") or (os.path.join(local, "Temp") if local else "")
    tmp = env_map.get("tmp") or temp
    volatile_raw = [
        temp, tmp,
        os.path.join(local, "Temp") if local else "",
        os.path.join(system_root, "Temp"),
        os.path.join(user_profile, "Downloads") if user_profile else "",
        env_map.get("public") or (os.path.join(os.path.dirname(user_profile), "Public") if user_profile else ""),
    ]
    profile_raw = [local, roaming]
    volatile_roots: list[str] = []
    profile_roots: list[str] = []
    for raw in volatile_raw:
        if raw:
            try:
                norm = _norm_root(raw)
            except (OSError, ValueError):
                continue
            if norm not in volatile_roots:
                volatile_roots.append(norm)
    for raw in profile_raw:
        if raw:
            try:
                norm = _norm_root(raw)
            except (OSError, ValueError):
                continue
            if norm not in profile_roots:
                profile_roots.append(norm)
    return volatile_roots, profile_roots


def _add_finding(findings: list[dict[str, Any]], seen: set[tuple[str, str, str]],
                 severity: str, code: str, layer: str, title: str, detail: str,
                 entry: str = "", advice: str = "") -> None:
    key = (code, layer, entry.casefold())
    if key in seen:
        return
    seen.add(key)
    findings.append({
        "severity": severity, "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code, "layer": layer, "entry": entry[:260],
        "title": title, "detail": detail, "advice": advice,
    })


def _build_path_snapshot(machine_text: str, user_text: str, env_map: dict[str, str],
                         exists: Callable[[str], bool], now_ts: float,
                         base_errors: list[str], available: bool) -> dict[str, Any]:
    """Collect all OS facts once; Rust analyzers produce findings/summary."""
    volatile_roots, profile_roots = _environment_roots("machine", env_map)
    system32_norm = _norm_root(os.path.join(env_map.get("systemroot") or r"C:\Windows", "System32"))
    layers: list[dict[str, Any]] = []
    for layer, label, text in (("machine", "系统 PATH", machine_text),
                               ("user", "用户 PATH", user_text)):
        control_error = ""
        if _CTRL_RE.search(text):
            control_error = f"{label}包含控制字符，已忽略异常字符"
            text = _CTRL_RE.sub("", text)
        raw_entries = text.split(";") if text.strip() else []
        entries: list[dict[str, Any]] = []
        for index, raw in enumerate(raw_entries):
            stripped = raw.strip()
            if not stripped:
                entries.append({"empty": True, "raw": raw, "index": index})
                continue
            quoted = '"' in stripped
            cleaned = stripped
            if quoted:
                cleaned = stripped.replace('"', "").strip()
            whitespace = raw != stripped and not quoted
            expanded, unresolved = _expand_env(cleaned, env_map)
            item: dict[str, Any] = {
                "empty": False, "index": index, "raw": raw, "stripped": stripped,
                "quoted": quoted, "whitespace": whitespace, "expanded": expanded,
                "unresolved": unresolved, "is_absolute": False, "norm": "",
                "norm_error": "", "exists": False, "exists_error": "",
            }
            if expanded:
                item["is_absolute"] = os.path.isabs(expanded)
                if item["is_absolute"]:
                    try:
                        norm = _norm_root(expanded)
                    except (OSError, ValueError) as exc:
                        item["norm_error"] = f"{type(exc).__name__}: {exc}"
                    else:
                        item["norm"] = norm
                        try:
                            item["exists"] = bool(exists(expanded))
                        except Exception:  # noqa: BLE001 - 存在性检查失败时不猜测为缺失
                            item["exists"] = True
                            item["exists_error"] = f"无法检查目录是否存在：{expanded[:160]}"
            entries.append(item)
        layers.append({"layer": layer, "label": label, "control_error": control_error,
                       "entries": entries})
    return {
        "available": available, "path_sep": os.sep,
        "volatile_roots": volatile_roots, "profile_roots": profile_roots,
        "system32_norm": system32_norm, "now": now_ts,
        "errors": list(base_errors), "layers": layers,
    }


def audit_path_environment(*, machine_path: Any = None, user_path: Any = None,
                           env: dict[str, Any] | None = None,
                           path_exists: Callable[[str], bool] | None = None,
                           now: float | None = None) -> dict[str, Any]:
    """Read-only PATH security audit; never modifies environment variables or registry."""
    errors: list[str] = []
    available = True
    if machine_path is None and user_path is None:
        layers_raw, read_errors, available = _read_registry_paths()
        errors.extend(read_errors)
        if not available:
            return {"ok": False, "error": "；".join(errors) or "无法读取 PATH 环境变量",
                    "findings": [], "entries": [], "entry_count": 0,
                    "high_count": 0, "medium_count": 0, "low_count": 0}
        machine_text = _as_path_text(layers_raw.get("machine", ""))
        user_text = _as_path_text(layers_raw.get("user", ""))
    else:
        machine_text = "" if machine_path is None else _as_path_text(machine_path)
        user_text = "" if user_path is None else _as_path_text(user_path)

    if env is not None and isinstance(env, dict):
        env_map = {str(k).casefold(): str(v) for k, v in env.items()}
    else:
        env_map = {str(k).casefold(): str(v) for k, v in os.environ.items()}
    exists = path_exists or os.path.isdir
    now_ts = float(now) if now is not None else time.time()

    try:
        _snapshot = _build_path_snapshot(machine_text, user_text, env_map, exists, now_ts, errors, available)
        rust_result = rust_core.tool_analyze("path_env_audit", _snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 快照构建/原生引擎异常时回退 Python 同语义实现
        rust_result = None

    entries: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    seen_findings: set[tuple[str, str, str]] = set()
    layer_counts: dict[str, int] = {}
    total_seen_entries = 0
    system32_norm = _norm_root(os.path.join(env_map.get("systemroot") or r"C:\Windows", "System32"))
    system32_present = False

    for layer, label, text in (("machine", "系统 PATH", machine_text),
                               ("user", "用户 PATH", user_text)):
        if _CTRL_RE.search(text):
            errors.append(f"{label}包含控制字符，已忽略异常字符")
            text = _CTRL_RE.sub("", text)
        raw_entries = text.split(";") if text.strip() else []
        volatile_roots, profile_roots = _environment_roots(layer, env_map)
        seen_norm: set[str] = set()
        layer_entry_count = 0
        empty_seen = False
        for index, raw in enumerate(raw_entries):
            total_seen_entries += 1
            stripped = raw.strip()
            if not stripped:
                if not empty_seen:
                    empty_seen = True
                    _add_finding(
                        findings, seen_findings, "medium", "empty_path_entry", layer,
                        f"{label}包含空路径项",
                        "空路径项（连续分号、开头或结尾分号）可能被部分程序解释为当前目录，"
                        "存在当前目录搜索顺序劫持风险。",
                        entry=raw,
                        advice="移除 PATH 中多余的分号，确保每个路径项都是明确的绝对路径。",
                    )
                continue
            cleaned = stripped
            if '"' in stripped:
                _add_finding(
                    findings, seen_findings, "low", "quoted_path_entry", layer,
                    f"{label}路径项带引号或空白：{stripped[:120]}",
                    "Windows PATH 的路径项通常不应包含引号；带引号的条目可能导致程序无法定位，"
                    "或使实际搜索路径与预期不一致。",
                    entry=stripped,
                    advice="在环境变量编辑器中移除路径两侧的引号与首尾空白。",
                )
                cleaned = stripped.replace('"', "").strip()
            if raw != stripped and '"' not in stripped:
                _add_finding(
                    findings, seen_findings, "low", "whitespace_path_entry", layer,
                    f"{label}路径项带首尾空白：{stripped[:120]}",
                    "PATH 条目首尾的空白可能使路径解析失败或产生意外路径。",
                    entry=stripped,
                    advice="移除路径项首尾空白。",
                )
            expanded, unresolved = _expand_env(cleaned, env_map)
            if unresolved:
                _add_finding(
                    findings, seen_findings, "low", "unresolved_variable", layer,
                    f"{label}存在无法展开的环境变量：%{unresolved[0]}%",
                    f"路径项 {stripped[:160]} 引用了当前环境中不存在的变量："
                    + "、".join(f"%{name}%" for name in unresolved[:5]),
                    entry=stripped,
                    advice="确认环境变量名称拼写，或直接改为明确的绝对路径。",
                )
            if not expanded:
                continue
            is_absolute = os.path.isabs(expanded)
            if not is_absolute:
                layer_entry_count += 1
                _add_finding(
                    findings, seen_findings, "medium", "relative_path_entry", layer,
                    f"{label}包含相对路径：{stripped[:120]}",
                    "相对路径（如 .、bin 或缺少盘符的路径）依赖当前工作目录解析，"
                    "可能被同名程序劫持搜索顺序。",
                    entry=stripped,
                    advice="改用明确的绝对路径，并移除 . 或相对目录条目。",
                )
                if len(entries) < _MAX_ENTRIES:
                    entries.append({
                        "layer": layer, "index": index, "raw": raw[:260], "expanded": expanded[:260],
                        "normalized": expanded[:260], "exists": False,
                        "is_absolute": False, "duplicate": False, "quoted": '"' in stripped,
                    })
                continue
            try:
                norm = _norm_root(expanded)
            except (OSError, ValueError) as exc:
                _add_finding(
                    findings, seen_findings, "low", "invalid_path_entry", layer,
                    f"{label}路径项无效：{stripped[:120]}",
                    f"无法规范化路径：{type(exc).__name__}: {exc}",
                    entry=stripped,
                    advice="检查该路径项是否为合法目录。",
                )
                continue
            duplicate = norm in seen_norm
            if duplicate:
                _add_finding(
                    findings, seen_findings, "low", "duplicate_path_entry", layer,
                    f"{label}包含重复路径：{expanded[:120]}",
                    "同一 PATH 层中重复出现相同目录，只会增加环境变量长度，不增加安全性。",
                    entry=stripped,
                    advice="删除重复的 PATH 条目。",
                )
            seen_norm.add(norm)
            layer_entry_count += 1
            try:
                dir_exists = bool(exists(expanded))
            except Exception:  # noqa: BLE001 - 存在性检查失败时不猜测为缺失
                dir_exists = True
                errors.append(f"无法检查目录是否存在：{expanded[:160]}")
            if not dir_exists:
                _add_finding(
                    findings, seen_findings, "low", "missing_directory", layer,
                    f"{label}目录不存在：{expanded[:120]}",
                    "PATH 中指向不存在目录的条目不会生效，但会增大环境变量长度并干扰排障。",
                    entry=stripped,
                    advice="确认程序是否已卸载；确认无用后删除该条目。",
                )
            if norm == system32_norm:
                system32_present = True
            under_volatile = _is_writable_root(norm, volatile_roots)
            under_profile = _is_writable_root(norm, profile_roots)
            if layer == "machine" and (under_volatile or under_profile):
                _add_finding(
                    findings, seen_findings, "medium", "writable_machine_path", layer,
                    f"系统 PATH 包含用户可写目录：{expanded[:120]}",
                    "该目录位于临时目录、下载、公共目录或用户 AppData 下，普通用户通常可写入。"
                    "如果此处被放入同名程序，可能影响以管理员或服务身份启动的进程。",
                    entry=stripped,
                    advice="将程序安装到受保护目录（如 Program Files），并从系统 PATH 移除用户可写目录。",
                )
            elif layer == "user" and under_volatile:
                _add_finding(
                    findings, seen_findings, "low", "volatile_user_path", layer,
                    f"用户 PATH 包含临时/下载/公共目录：{expanded[:120]}",
                    "临时目录与下载目录中的文件易被替换，不建议作为程序搜索路径。",
                    entry=stripped,
                    advice="将常用程序安装到固定目录并更新用户 PATH。",
                )
            if len(entries) < _MAX_ENTRIES:
                entries.append({
                    "layer": layer, "index": index, "raw": raw[:260], "expanded": expanded[:260],
                    "normalized": norm[:260], "exists": dir_exists,
                    "is_absolute": True, "duplicate": duplicate, "quoted": '"' in stripped,
                })
        layer_counts[layer] = layer_entry_count

    if system32_present is False:
        _add_finding(
            findings, seen_findings, "low", "system32_missing", "machine",
            "PATH 中未发现 System32 目录",
            f"未在系统或用户 PATH 中找到 {system32_norm}；某些程序可能无法找到系统命令。",
            entry="",
            advice="确认是否误删系统 PATH 条目；正常 Windows 系统 PATH 包含 %SystemRoot%\\System32。",
        )

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"], f["layer"], f["entry"]))
    high_count = sum(1 for f in findings if f["severity"] == "high")
    medium_count = sum(1 for f in findings if f["severity"] == "medium")
    low_count = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "available": available,
        "status": "warn" if (high_count or medium_count) else "ok",
        "entries": entries,
        "entry_count": len(entries),
        "total_entries": total_seen_entries,
        "layer_counts": layer_counts,
        "findings": findings[:_MAX_FINDINGS],
        "finding_count": len(findings),
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "errors": errors,
        "warnings": errors,
        "generated_at": now_ts,
        "note": ("只读体检：读取系统与用户 PATH 并检查空路径项、相对路径、用户可写目录、"
                 "重复项与不存在的目录；不修改环境变量或注册表，不执行 PATH 中的程序。"),
    }
