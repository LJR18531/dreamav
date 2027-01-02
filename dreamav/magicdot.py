"""MagicDot（尾部点/空格）路径伪装检测。

Windows Win32 路径转 NT 路径时会去掉每个路径分量末尾的点和空格，而原生 NT
路径（``\\??\\`` / ``\\\\?\\`` 前缀）不会。攻击者据此创建 ``C:\\Windows.\\System32``
这样的隐藏目录或 ``exp_dot.`` 目录，让文件名/目录名在普通枚举与清理工具里
“消失”，同时仍能被进程映像加载或文件创建复用（参考 MagicDot 思路）。

本模块是纯判定逻辑，不直接操作文件系统，供 WESP 防御规则、自保护巡检和
测试共同使用。判定原则：
- 任一路径分量（目录或文件名）以点或空格结尾，或去尾部后与原值不同；
- 允许 ``C:\\``、UNC 前缀、``\\\\?\\`` 扩展前缀；这些本身不作为恶意证据，
  但其中若出现尾部点/空格分量仍会命中；
- 命令行动态扫描只检查看起来像路径的参数，避免把 ``echo wait...`` 误报。
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from typing import Any

_NT_PREFIXES = ("\\\\??\\", "\\??\\", "\\\\.\\", "\\\\?\\")
_DRIVE_RE = re.compile(r"^[A-Za-z]:$")
_SYSTEM_PROCESS_DIRS: dict[str, tuple[str, ...]] = {
    "smss.exe": ("system32",),
    "csrss.exe": ("system32",),
    "wininit.exe": ("system32",),
    "services.exe": ("system32",),
    "lsass.exe": ("system32",),
    "winlogon.exe": ("system32",),
    "svchost.exe": ("system32",),
    "spoolsv.exe": ("system32",),
    "taskhostw.exe": ("system32",),
    "dwm.exe": ("system32",),
    "lsaiso.exe": ("system32",),
    "sihost.exe": ("system32",),
    "explorer.exe": ("",),
}


def _text(path: Any) -> str:
    return os.fspath(path) if isinstance(path, os.PathLike) else str(path or "")


def _clean_path(path: Any) -> str:
    raw = _text(path)
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return raw[1:-1]
    return raw


def strip_nt_prefix(path: str) -> tuple[str, str]:
    """Return ``(prefix, remainder)`` without touching component content."""
    raw = _clean_path(path)
    lower = raw.lower()
    for prefix in _NT_PREFIXES:
        if lower.startswith(prefix.lower()):
            return raw[:len(prefix)], raw[len(prefix):]
    return "", raw


def _components(path: str) -> list[tuple[int, str]]:
    raw = _clean_path(path)
    if not raw:
        return []
    _prefix, rest = strip_nt_prefix(raw)
    parts = re.split(r"[\\/]+", rest)
    result: list[tuple[int, str]] = []
    for index, part in enumerate(parts):
        if not part or part in (".", "..") or _DRIVE_RE.match(part):
            continue
        result.append((index, part))
    return result


def find_magicdot_components(path: Any) -> list[dict[str, Any]]:
    """Return every component that uses a trailing dot/space alias."""
    raw = _text(path)
    matches: list[dict[str, Any]] = []
    for index, part in _components(raw):
        stripped = part.rstrip(" .")
        if not stripped:
            kind = "dot_space" if ("." in part and " " in part) else (
                "dot" if "." in part else "space")
            matches.append({"index": index, "component": part, "kind": kind,
                            "canonical": ""})
            continue
        if stripped == part:
            continue
        suffix = part[len(stripped):]
        if suffix == ".":
            kind = "dot"
        elif suffix == " ":
            kind = "space"
        else:
            kind = "dot_space"
        matches.append({"index": index, "component": part, "kind": kind,
                        "canonical": stripped})
    return matches


def is_magicdot_path(path: Any) -> bool:
    return bool(find_magicdot_components(path))


def canonical_alias(path: Any) -> str:
    """Win32-normalized alias: lowercase and strip trailing dot/space per part.

    This is comparison-only; it deliberately does not resolve the filesystem.
    """
    raw = _clean_path(path)
    if not raw:
        return ""
    prefix, rest = strip_nt_prefix(raw)
    # Normalize slash style but keep leading UNC/device prefix semantic.
    if rest.startswith("\\\\") or rest.startswith("//"):
        lead = "\\\\"
        rest = rest.lstrip("\\/")
    else:
        lead = ""
    parts = re.split(r"[\\/]+", rest)
    normalized: list[str] = []
    for part in parts:
        if not part or part in (".", ".."):
            normalized.append(part)
            continue
        if _DRIVE_RE.match(part):
            normalized.append(part.lower())
            continue
        stripped = part.rstrip(" .")
        normalized.append(stripped.lower())
    body = "\\".join(normalized)
    if lead:
        return "\\\\" + body
    if prefix.lower() in ("\\??\\", "\\\\??\\", "\\\\.\\"):
        return prefix.lower() + body
    return body


def has_nt_device_prefix(path: Any) -> bool:
    raw = _clean_path(path).lower()
    return raw.startswith("\\??\\") or raw.startswith("\\\\??\\")


def _looks_like_path(token: str) -> bool:
    text = token.strip().strip('"').strip("'")
    if len(text) < 4 or text.startswith(("-", "/")):
        # "/" alone can be an option or a root; ignore short option-looking args.
        if not (len(text) >= 3 and text[1:3] in (":\\", ":/")):
            return False
    if re.match(r"^[A-Za-z]:[\\/]", text):
        return True
    if text.startswith(("\\\\", "//", "\\??\\", "\\\\?\\")):
        return True
    # Relative paths such as exp_dot.\mimikatz.exe or dir./tool.exe
    return ("\\" in text or "/" in text) and not text.startswith("http://") \
        and not text.startswith("https://")


def iter_commandline_paths(command_line: Any) -> list[str]:
    if isinstance(command_line, (list, tuple)):
        return [str(item) for item in command_line if _looks_like_path(str(item))]
    raw = _text(command_line)
    if not raw:
        return []
    tokens = re.findall(r'"([^"]+)"|\'([^\']+)\'|(\S+)', raw)
    result: list[str] = []
    for groups in tokens:
        token = next((g for g in groups if g), "")
        if _looks_like_path(token):
            result.append(token)
    return result


def _commandline_magicdot_components(token: str) -> list[dict[str, Any]]:
    """Stricter command-line variant: final-component trailing space alone is ignored.

    Command lines often carry an incidental trailing space on the script/batch
    argument (for example ``cmd /c foo.bat ``); Windows/bash wrappers commonly
    pass that.  Trailing dot on the final component and any trailing dot/space
    on a *directory* component remain high-confidence MagicDot indicators.
    """
    matches: list[dict[str, Any]] = []
    parts = [p for p in re.split(r"[\\/]+", strip_nt_prefix(_clean_path(token))[1])
             if p and p not in (".", "..") and not _DRIVE_RE.match(p)]
    for index, part in enumerate(parts):
        stripped = part.rstrip(" .")
        if not stripped:
            continue
        if stripped == part:
            continue
        is_last = index == len(parts) - 1
        if is_last and not part.endswith("."):
            continue
        suffix = part[len(stripped):]
        kind = "dot" if suffix == "." else ("space" if suffix == " " else "dot_space")
        matches.append({"index": index, "component": part, "kind": kind,
                        "canonical": stripped})
    return matches


def commandline_findings(command_line: Any) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for token in iter_commandline_paths(command_line):
        if token.lower() in seen:
            continue
        seen.add(token.lower())
        matches = _commandline_magicdot_components(token)
        if matches:
            findings.append({
                "rule": "magicdot.commandline",
                "severity": "high",
                "score": 88,
                "path": token,
                "components": matches,
                "reason": "命令行路径包含尾部点/空格分量，可能用于隐藏文件/目录或伪装系统路径",
            })
    return findings


def path_findings(path: Any, *, rule: str = "magicdot.path") -> list[dict[str, Any]]:
    raw = _text(path)
    matches = find_magicdot_components(raw)
    if not matches:
        return []
    severity = "critical" if has_nt_device_prefix(raw) else "high"
    score = 94 if severity == "critical" else 86
    return [{
        "rule": rule,
        "severity": severity,
        "score": score,
        "path": raw,
        "components": matches,
        "reason": "路径包含尾部点/空格分量（MagicDot 别名），可隐藏文件、目录或伪装系统路径",
    }]


def process_findings(
    row: dict[str, Any] | Any,
    *,
    system_root: str | None = None,
) -> list[dict[str, Any]]:
    """Analyze one process row (mapping with pid/name/exe/cmdline or psutil-like)."""
    if hasattr(row, "info"):
        info = row.info
    else:
        info = row if isinstance(row, dict) else getattr(row, "__dict__", {})
    pid = int(info.get("pid") or 0)
    name = str(info.get("name") or "").strip().lower()
    exe = _text(info.get("exe") or "")
    cmdline = info.get("cmdline") or ""
    findings: list[dict[str, Any]] = []
    base = os.path.basename(exe.replace("/", "\\")).lower() if exe else ""

    if exe:
        for finding in path_findings(exe, rule="magicdot.image_path"):
            finding = dict(finding)
            finding.update({"pid": pid, "name": name or base, "exe": exe,
                            "detector": "magicdot_image"})
            findings.append(finding)
        if has_nt_device_prefix(exe) and not findings:
            findings.append({
                "rule": "magicdot.nt_device_image",
                "detector": "magicdot_image",
                "severity": "critical",
                "score": 92,
                "pid": pid,
                "name": name or base,
                "exe": exe,
                "path": exe,
                "reason": "进程映像路径使用 NT 设备前缀，可能绕过 Win32 路径规范化",
            })
        if name in _SYSTEM_PROCESS_DIRS:
            root = os.path.normcase(os.path.normpath(
                system_root or os.environ.get("SystemRoot") or r"C:\Windows"))
            alias = canonical_alias(exe)
            expected_dirs = _SYSTEM_PROCESS_DIRS[name]
            ok = False
            for expected in expected_dirs:
                wanted = os.path.normcase(os.path.join(root, expected)) if expected \
                    else root
                if os.path.dirname(alias.replace("\\", os.sep)) == wanted and \
                        os.path.basename(alias.replace("\\", os.sep)) == name:
                    ok = True
                    break
            if not ok and not any(f["rule"] == "magicdot.image_path" for f in findings):
                findings.append({
                    "rule": "magicdot.system_process_masquerade",
                    "detector": "magicdot_masquerade",
                    "severity": "critical",
                    "score": 94,
                    "pid": pid,
                    "name": name,
                    "exe": exe,
                    "path": exe,
                    "reason": "系统进程名出现在非标准系统目录，结合路径别名可伪装系统进程",
                })
    if cmdline:
        for finding in commandline_findings(cmdline):
            finding = dict(finding)
            finding.update({"pid": pid, "name": name or base, "exe": exe,
                            "detector": "magicdot_commandline"})
            findings.append(finding)
    return findings


def collect_process_findings(
    rows: Iterable[Any] | None = None,
    *,
    include_system: bool = False,
    system_root: str | None = None,
    max_findings: int = 64,
) -> dict[str, Any]:
    """Scan process list for MagicDot paths/masquerade (best effort, read-only)."""
    checked = 0
    errors = 0
    findings: list[dict[str, Any]] = []
    if rows is None:
        try:
            import psutil  # type: ignore[import-untyped]
            rows = psutil.process_iter(["pid", "name", "exe", "cmdline"])
        except Exception:
            rows = []
    for row in rows or []:
        try:
            info = row.info if hasattr(row, "info") else row
            pid = int(info.get("pid") or 0)
            if pid <= 4 and not include_system:
                continue
            name = str(info.get("name") or "").strip().lower()
            if not include_system and name in ("system idle process", "system", "registry",
                                                "memory compression", "secure system"):
                continue
            checked += 1
            for finding in process_findings(row, system_root=system_root):
                findings.append(finding)
                if len(findings) >= max_findings:
                    return {"ok": True, "checked": checked, "errors": errors,
                            "findings": findings, "capped": True}
        except Exception:
            errors += 1
            continue
    return {"ok": True, "checked": checked, "errors": errors,
            "findings": findings, "capped": False}
