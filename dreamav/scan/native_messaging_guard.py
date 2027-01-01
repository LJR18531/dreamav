"""浏览器本机消息宿主（Native Messaging Host）只读巡检（新防护项目）。

只读检查 Chrome / Edge / Firefox / Chromium / Brave 的本机消息宿主注册：
- ``HKLM``/``HKCU`` 下对应 ``NativeMessagingHosts`` 键（64/32 位视图）中的宿主子键，
  默认值为宿主清单（manifest JSON）路径；同一宿主名/同一清单在多个浏览器与位视图下的
  注册聚合为一条记录（``browsers`` 列出全部浏览器）；
- 读取清单 JSON：``name``、``description``、``type``（须为 stdio）、``path``（可为相对
  清单目录的可执行文件）、``allowed_origins``（Chrome/Edge/Chromium/Brave）或
  ``allowed_extensions``（Firefox）。

风险规则：
- 清单或宿主程序位于 Temp/Downloads/Users\\Public 等暂存/公共可写目录 critical；
  指向 UNC/远程 URL high；
- 宿主为脚本文件（.bat/.cmd/.ps1/.vbs/.js/.wsf/.hta 等）或脚本宿主/命令解释器 high，
  带编码/隐藏/下载参数 critical；普通程序带可疑参数 high；
- 机器级（HKLM）宿主程序或清单位于用户可写目录 high（可被替换劫持，所有用户生效）；
- 当前用户（HKCU）宿主程序位于用户可写目录 medium（按用户安装程序常见，提示核实）；
- ``allowed_origins``/``allowed_extensions`` 含通配符（如 ``chrome-extension://*``）high；
  清单 ``name`` 与注册表宿主名不一致 medium；
- HKCU 与 HKLM 注册同一宿主但清单/程序不同：用户可写程序覆盖受信任程序 high，其余 low；
- 清单不存在/JSON 损坏/字段缺失/type 非 stdio/缺少允许来源、宿主程序缺失（且不在风险
  位置）单列 invalid（失效/损坏，不计入风险）；与 HKLM 注册一致或位于系统/程序目录判正常。
本模块只读注册表、清单文件与文件是否存在，不修改/删除注册表或清单、不执行宿主程序、
不启动浏览器、不联网。
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "native_messaging_host": "浏览器本机消息宿主",
}
BROWSER_KEYS: tuple[tuple[str, str], ...] = (
    ("Chrome", r"SOFTWARE\Google\Chrome\NativeMessagingHosts"),
    ("Edge", r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts"),
    ("Firefox", r"SOFTWARE\Mozilla\NativeMessagingHosts"),
    ("Chromium", r"SOFTWARE\Chromium\NativeMessagingHosts"),
    ("Brave", r"SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts"),
)
MAX_MANIFEST_BYTES = 1024 * 1024
_SCRIPT_EXTS = {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta"}
_SCRIPT_HOSTS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "wscript.exe", "wscript",
    "cscript.exe", "cscript", "mshta.exe", "mshta", "rundll32.exe", "rundll32",
    "regsvr32.exe", "regsvr32", "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "cmd.exe", "cmd",
}
_SUSPICIOUS_ARG_RE = re.compile(
    r"(?i)(?:^|\s)-(?:enc|encodedcommand|e)\b|frombase64string|downloadstring|downloadfile|"
    r"invoke-expression|\biex\b|-windowstyle\s+hidden|-w\s+hidden|https?://")
_COMMAND_EXT_RE = re.compile(
    r"(?i)^(.*?\.(?:exe|bat|cmd|com|ps1|vbs|vbe|js|jse|wsf|wsh|hta|scr|pif))(?=\s|,|$)")
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}


def _base_row(kind: str, name: str, location: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind or "未知类型"),
        "name": name,
        "location": location,
        "target": "",
        "value": "",
        "issues": [],
        "reasons": [],
        "risk_reason": "",
        "severity": "none",
        "risk": "none",
        "score": 0,
        "invalid": False,
        "risky": False,
    }


def _finish(row: dict[str, Any]) -> dict[str, Any]:
    severity = row.get("severity") or "none"
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(row.get("issues") or [])) > 1:
        score = min(100, score + 5)
    row["risk"] = severity
    row["score"] = score
    row["invalid"] = severity == "invalid"
    row["risky"] = severity in ("critical", "high", "medium")
    row["risk_reason"] = "；".join(row.get("reasons") or [])
    return row


def _norm_path(path: str) -> str:
    try:
        return os.path.normcase(os.path.abspath(os.path.expandvars(str(path).strip().strip('"'))))
    except (OSError, ValueError):
        return ""


def _under_root(target: str, root: str) -> bool:
    if not target or not root:
        return False
    clean = root.rstrip("\\/")
    if not clean:
        return False
    return target == clean or target.startswith(clean + os.sep)


def _system_roots() -> tuple[str, str]:
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    system_drive = os.environ.get("SystemDrive") or (system_root[:2] if len(system_root) > 2 else "C:")
    public_dir = os.environ.get("PUBLIC") or os.path.join(system_drive + os.sep, "Users", "Public")
    return system_root, public_dir


def _user_writable_roots() -> list[str]:
    roots: list[str] = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            item = _norm_path(value)
            if item:
                roots.append(item)
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        for sub in ("Downloads", "Desktop", "Documents", "AppData"):
            item = _norm_path(os.path.join(userprofile, sub))
            if item:
                roots.append(item)
    system_root, public_dir = _system_roots()
    for value in (os.path.join(system_root, "Temp"), public_dir):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return roots


def _staging_roots() -> list[str]:
    roots: list[str] = []
    for env in ("TEMP", "TMP"):
        value = os.environ.get(env)
        if value:
            item = _norm_path(value)
            if item:
                roots.append(item)
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        item = _norm_path(os.path.join(userprofile, "Downloads"))
        if item:
            roots.append(item)
    system_root, public_dir = _system_roots()
    for value in (os.path.join(system_root, "Temp"), public_dir):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return roots


def _is_under_any(path: str, roots: list[str]) -> bool:
    if not path:
        return False
    target = _norm_path(path)
    if not target:
        return False
    return any(_under_root(target, root) for root in roots)


def _is_user_writable_path(path: str) -> bool:
    return _is_under_any(path, _user_writable_roots())


def _is_staging_path(path: str) -> bool:
    return _is_under_any(path, _staging_roots())


def resolve_host_executable(raw: Any, manifest_dir: str = "") -> dict[str, Any]:
    """解析清单 ``path``：支持引号、参数拆分、相对清单目录路径、环境变量与 UNC/URL。"""
    text = str(raw or "").strip()
    result: dict[str, Any] = {
        "raw": text, "target": "", "arguments": "", "remote": False,
        "relative": False, "unresolved_relative": False, "malformed": "",
    }
    if not text:
        result["malformed"] = "path 为空"
        return result
    if text.startswith('"'):
        end = text.find('"', 1)
        if end < 0:
            target = text[1:].strip()
            arguments = ""
            result["malformed"] = "双引号未闭合"
        else:
            target = text[1:end].strip()
            arguments = text[end + 1:].strip()
            if not target:
                result["malformed"] = "双引号内路径为空"
    else:
        match = _COMMAND_EXT_RE.match(text)
        if match:
            target = match.group(1).strip()
            arguments = text[match.end():].strip()
        else:
            target = text
            arguments = ""
    if not target:
        result["malformed"] = result["malformed"] or "宿主程序路径为空"
        return result
    expanded = target
    remote = False
    low = expanded.lower()
    if low.startswith(("http://", "https://", "ftp://")):
        remote = True
    elif low.startswith("\\\\?\\unc\\"):
        remote = True
        expanded = "\\\\" + expanded[8:]
    elif expanded[:4].lower() in ("\\??\\", "\\\\?\\"):
        expanded = expanded[4:]
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    if expanded[:12].lower() == "\\systemroot\\":
        expanded = os.path.join(system_root, expanded[12:])
    expanded = os.path.expandvars(expanded)
    if expanded.startswith(("\\\\", "//")):
        remote = True
    local_relative = bool(expanded) and not remote and not _DRIVE_RE.match(expanded) \
        and not expanded.startswith("/")
    if local_relative:
        if manifest_dir:
            expanded = os.path.join(manifest_dir, expanded)
        else:
            result["unresolved_relative"] = True
    result.update({
        "target": expanded, "arguments": arguments, "remote": remote,
        "relative": local_relative, "unresolved_relative": result["unresolved_relative"],
    })
    if remote and "://" not in expanded:
        result["unresolved_relative"] = False
    return result


def _read_manifest(record: dict[str, Any]) -> tuple[dict[str, Any] | None, str, str]:
    """读取/获取清单 JSON；返回 (manifest, error, manifest_dir)。"""
    inline = record.get("manifest")
    manifest_path = str(record.get("manifest_path") or "").strip()
    manifest_dir = str(record.get("manifest_dir") or "").strip()
    if inline is not None and not isinstance(inline, dict):
        return None, f"manifest 字段类型异常（{type(inline).__name__}，应为 JSON 对象）", manifest_dir
    if isinstance(inline, dict):
        if not manifest_dir and manifest_path:
            manifest_dir = os.path.dirname(manifest_path)
        return inline, "", manifest_dir
    if not manifest_path:
        return None, "缺少宿主清单路径", manifest_dir
    if not manifest_dir:
        manifest_dir = os.path.dirname(manifest_path)
    try:
        if not os.path.isfile(manifest_path):
            return None, f"清单文件不存在：{manifest_path}", manifest_dir
        if os.path.getsize(manifest_path) > MAX_MANIFEST_BYTES:
            return None, f"清单文件超过 {MAX_MANIFEST_BYTES // 1024} KB 上限：{manifest_path}", manifest_dir
        with open(manifest_path, "r", encoding="utf-8-sig", errors="replace") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        return None, f"清单文件读取/解析失败（{type(exc).__name__}）：{exc}", manifest_dir
    if not isinstance(data, dict):
        return None, "清单 JSON 根节点不是对象", manifest_dir
    return data, "", manifest_dir


def _probe_manifest_executable(manifest_path: str) -> dict[str, Any]:
    """只读探测 HKLM 清单对应的宿主程序位置，用于识别 HKCU 覆盖；失败返回空。"""
    manifest, error, manifest_dir = _read_manifest({"manifest_path": manifest_path})
    if error or manifest is None:
        return {}
    resolved = resolve_host_executable(manifest.get("path"), manifest_dir)
    if resolved["malformed"] or not resolved["target"]:
        return {}
    target = resolved["target"]
    remote = bool(resolved["remote"])
    base = target.replace("/", "\\").rsplit("\\", 1)[-1].lower() if target else ""
    ext = os.path.splitext(base)[1].lower() if base else ""
    try:
        exists = bool(os.path.isfile(target)) if target and not remote and not resolved["unresolved_relative"] else None
    except OSError:
        exists = False
    return {
        "target": target, "remote": remote, "exists": exists,
        "user_writable": bool(target and not remote and _is_user_writable_path(target)),
        "staging": bool(target and not remote and _is_staging_path(target)),
        "script": bool(base in _SCRIPT_HOSTS or ext in _SCRIPT_EXTS),
    }


def analyze_native_messaging_host(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条本机消息宿主记录（可离线传入 manifest 字典/清单路径）。"""
    if not isinstance(record, dict):
        raise TypeError("本机消息宿主记录必须是字典")
    host = str(record.get("host") or "").strip()
    hive = str(record.get("hive") or "HKCU").strip().upper() or "HKCU"
    raw_browsers = record.get("browsers")
    if isinstance(raw_browsers, (list, tuple)):
        browsers = [str(item).strip() for item in raw_browsers if str(item).strip()]
    elif record.get("browser"):
        browsers = [str(record.get("browser")).strip()]
    else:
        browsers = []
    manifest_path = str(record.get("manifest_path") or "").strip()
    location = str(record.get("location") or (
        f"{hive}\\NativeMessagingHosts\\{host}" if host else f"{hive}\\NativeMessagingHosts"))
    display = host or "(缺少宿主名)"
    row = _base_row("native_messaging_host", display, location)
    row.update({"host": host, "hive": hive, "browsers": browsers,
                "browser": browsers[0] if browsers else "", "manifest_path": manifest_path})
    row["value"] = manifest_path
    if not host:
        row["severity"] = "invalid"
        row["issues"].append("empty_native_messaging_host")
        row["reasons"].append("本机消息宿主记录缺少注册表宿主名（失效/损坏，不计入风险）")
        return _finish(row)
    if hive not in ("HKLM", "HKCU"):
        row["severity"] = "invalid"
        row["issues"].append("unknown_native_host_hive")
        row["reasons"].append(f"未知的注册表根键（{hive}），应为 HKLM 或 HKCU（失效/损坏，不计入风险）")
        return _finish(row)
    manifest, manifest_error, manifest_dir = _read_manifest(record)
    if manifest_error or manifest is None:
        row["severity"] = "invalid"
        row["issues"].append("invalid_native_host_manifest")
        row["reasons"].append(f"本机消息宿主 {host} 清单不可用：{manifest_error or '未知错误'}（失效/损坏，不计入风险）")
        return _finish(row)
    manifest_name = str(manifest.get("name") or "").strip()
    description = str(manifest.get("description") or "").strip()
    host_type = str(manifest.get("type") or "").strip().lower()
    raw_origins = manifest.get("allowed_origins")
    if raw_origins is None:
        raw_origins = manifest.get("allowed_extensions")
    origins = [str(item).strip() for item in raw_origins if str(item).strip()] \
        if isinstance(raw_origins, (list, tuple)) else []
    resolved = resolve_host_executable(manifest.get("path"), manifest_dir)
    row.update({
        "manifest_name": manifest_name, "description": description[:200],
        "manifest_type": host_type, "origins": origins,
        "allowed_origins": origins, "arguments": resolved.get("arguments", ""),
    })
    row["value"] = (f"{manifest_path or '(内联清单)'} · path={str(manifest.get('path') or '').strip() or '(空)'}")
    if not manifest_name:
        row["severity"] = "invalid"
        row["issues"].append("missing_manifest_name")
        row["reasons"].append("宿主清单缺少 name 字段（失效/损坏，不计入风险）")
        return _finish(row)
    if not str(manifest.get("path") or "").strip() or resolved["malformed"]:
        row["severity"] = "invalid"
        row["issues"].append("malformed_native_host_path")
        row["reasons"].append(
            f"宿主清单 path 字段缺失或格式异常：{resolved['malformed'] or '为空'}（失效/损坏，不计入风险）")
        return _finish(row)
    if not host_type:
        row["severity"] = "invalid"
        row["issues"].append("missing_native_host_type")
        row["reasons"].append("宿主清单缺少 type 字段（应为 stdio）（失效/损坏，不计入风险）")
        return _finish(row)
    if host_type != "stdio":
        row["severity"] = "invalid"
        row["issues"].append("unsupported_native_host_type")
        row["reasons"].append(f"宿主清单 type 非 stdio（{host_type}），浏览器不会正常加载（失效/损坏）")
        return _finish(row)
    if not isinstance(raw_origins, (list, tuple)) or not origins:
        row["severity"] = "invalid"
        row["issues"].append("missing_allowed_origins")
        row["reasons"].append("宿主清单缺少 allowed_origins/allowed_extensions 或为空/类型异常（失效/损坏，不计入风险）")
        return _finish(row)
    if resolved.get("unresolved_relative"):
        row["severity"] = "invalid"
        row["issues"].append("unresolved_native_host_path")
        row["reasons"].append(
            f"宿主程序使用相对路径但缺少清单目录，无法解析：{resolved['raw']}（失效/损坏，不计入风险）")
        return _finish(row)
    target = resolved["target"]
    row["target"] = target
    base = target.replace("/", "\\").rsplit("\\", 1)[-1].lower() if target else ""
    ext = os.path.splitext(base)[1].lower() if base else ""
    remote = bool(resolved["remote"])
    staging = bool(target and not remote and _is_staging_path(target))
    user_writable = bool(target and not remote and _is_user_writable_path(target))
    script_host = base in _SCRIPT_HOSTS
    script_file = ext in _SCRIPT_EXTS
    script = script_host or script_file
    suspicious_args = bool(_SUSPICIOUS_ARG_RE.search(resolved.get("arguments") or ""))
    manifest_remote = bool(manifest_path.startswith(("\\\\", "//")) and not manifest_path.lower().startswith("\\\\?\\"))
    manifest_staging = bool(manifest_path and not manifest_remote and _is_staging_path(manifest_path))
    manifest_writable = bool(manifest_path and not manifest_remote and _is_user_writable_path(manifest_path))
    row.update({
        "remote_path": remote, "staging_path": staging, "user_writable": user_writable,
        "script_host": script_host, "script_file": script_file,
        "manifest_user_writable": manifest_writable, "manifest_staging": manifest_staging,
    })
    override_exists = record.get("exists")
    if isinstance(override_exists, bool):
        exists: bool | None = override_exists
    elif target and not remote:
        try:
            exists = bool(os.path.isfile(target))
        except OSError:
            exists = False
    else:
        exists = None
    row["exists"] = exists
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    # 清单位置风险
    manifest_risky = False
    if manifest_staging:
        manifest_risky = True
        add("critical", "staging_native_host_manifest",
            f"本机消息宿主清单位于临时/下载/公共可写目录，可被替换为任意扩展授权：{manifest_path}")
    elif manifest_remote:
        manifest_risky = True
        add("high", "remote_native_host_manifest",
            f"本机消息宿主清单位于 UNC/远程路径：{manifest_path}")
    elif manifest_writable and hive == "HKLM":
        manifest_risky = True
        add("high", "hklm_user_writable_manifest",
            f"机器级（HKLM）本机消息宿主清单位于用户可写目录，普通用户可修改授权来源或宿主路径："
            f"{manifest_path}")

    # 宿主程序风险
    asset_risky = bool(manifest_risky or staging or remote or script or suspicious_args
                       or (hive == "HKLM" and user_writable))
    if staging:
        add("critical", "staging_native_host_exe",
            f"本机消息宿主程序位于临时/下载/公共可写目录：{target}")
    if remote:
        add("high", "remote_native_host_exe",
            f"本机消息宿主程序指向 UNC/远程/URL 路径：{target}")
    if script:
        kind_label = "脚本文件" if script_file else "脚本宿主/命令解释器"
        if suspicious_args:
            add("critical", "suspicious_native_host_command",
                f"本机消息宿主通过{kind_label}执行编码/隐藏/下载命令：{resolved['raw'][:160]}")
        else:
            add("high", "script_native_host",
                f"本机消息宿主为{kind_label}（{base or ext}），脚本可被修改后以宿主权限执行：{resolved['raw'][:160]}")
    elif suspicious_args:
        add("high", "suspicious_native_host_args",
            f"本机消息宿主命令行包含编码/隐藏/下载等可疑参数：{resolved['raw'][:160]}")
    if hive == "HKLM" and user_writable:
        add("high", "hklm_user_writable_native_host",
            f"机器级（HKLM）本机消息宿主指向用户可写目录程序，所有用户生效且可被替换劫持：{target}")
    elif hive == "HKCU" and user_writable and exists is not False:
        add("medium", "user_writable_native_host",
            f"当前用户本机消息宿主程序位于用户可写目录（按用户安装程序常见，如非本人安装请核实）：{target}")

    # 清单字段校验
    if manifest_name.lower() != host.lower():
        add("medium", "native_host_name_mismatch",
            f"清单 name（{manifest_name}）与注册表宿主名（{host}）不一致，可能被挂接到其他宿主名：{manifest_path or '(内联清单)'}")
    wildcard_origins = [origin for origin in origins if "*" in origin]
    if wildcard_origins:
        add("high", "wildcard_native_origin",
            f"清单 allowed_origins/allowed_extensions 含通配符（{', '.join(wildcard_origins[:4])}），"
            "任意扩展都可连接该本机宿主，可能被滥用读取本地能力/凭据")

    # HKCU 覆盖 HKLM 同宿主
    hklm_raw = record.get("hklm_manifest_path")
    if hklm_raw is None:
        hklm_raw = record.get("hklm_manifest")
    hklm_manifest_path = hklm_raw if isinstance(hklm_raw, str) else ""
    hklm_manifest_path = hklm_manifest_path.strip()
    same_as_hklm = False
    same_host_executable = False
    if hive == "HKCU" and hklm_manifest_path:
        same_as_hklm = bool(manifest_path and _norm_path(hklm_manifest_path) == _norm_path(manifest_path))
        if not same_as_hklm:
            hklm_probe = _probe_manifest_executable(hklm_manifest_path)
            if hklm_probe and _norm_path(hklm_probe.get("target") or "") == _norm_path(target):
                # 同一宿主程序、仅为不同浏览器使用独立清单（如 Firefox 专用清单文件），正常
                same_host_executable = True
            else:
                hklm_trusted = bool(hklm_probe) and not (
                    hklm_probe.get("staging") or hklm_probe.get("remote") or hklm_probe.get("script")
                    or hklm_probe.get("user_writable"))
                if user_writable and hklm_trusted:
                    add("high", "native_host_hkcu_override",
                        f"当前用户（HKCU）本机消息宿主与 HKLM 注册不同，且 HKCU 程序位于用户可写目录"
                        f"（HKLM：{hklm_probe.get('target')}；HKCU：{target}），可能覆盖受信任的系统宿主")
                else:
                    add("low", "native_host_hkcu_override",
                        f"HKCU 本机消息宿主清单与 HKLM 不同（常见于按用户安装/版本更新，请确认）："
                        f"HKCU={manifest_path or '(内联清单)'}；HKLM={hklm_manifest_path}")
    row["same_as_hklm"] = same_as_hklm
    row["same_host_executable"] = same_host_executable

    if exists is False and not asset_risky:
        row["severity"] = "invalid"
        row["issues"].append("missing_native_host_exe")
        row["reasons"].append(f"本机消息宿主程序不存在：{target}（失效/损坏或卸载残留，不计入风险）")
        return _finish(row)
    if exists is False and asset_risky:
        add("low", "missing_native_host_exe",
            f"本机消息宿主程序文件当前不存在（若位于可写/暂存目录可被放置同名文件）：{target}")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not row["reasons"]:
        if same_as_hklm:
            row["reasons"].append("与 HKLM 注册的宿主清单一致（按用户副本，正常）")
        elif same_host_executable:
            row["reasons"].append("与 HKLM 注册的宿主程序一致（仅浏览器专用清单不同，正常）")
        else:
            row["reasons"].append(
                f"系统/程序目录本机消息宿主（正常）：{target}（允许来源 {len(origins)} 个）")
    return _finish(row)


def analyze_native_messaging_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("本机消息宿主巡检记录必须是字典")
    kind = str(record.get("kind") or "native_messaging_host").strip()
    if kind == "native_messaging_host":
        return analyze_native_messaging_host(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的本机消息宿主巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ registry enumeration
def _read_access(wow: int = 64) -> int:
    access = winreg.KEY_READ
    if wow == 32 and hasattr(winreg, "KEY_WOW64_32KEY"):
        access |= winreg.KEY_WOW64_32KEY
    elif hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _decode_reg_value(value: Any) -> str:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-16-le", errors="replace").rstrip("\x00").strip()
        except Exception:  # noqa: BLE001
            return value.decode("utf-8", errors="replace").strip()
    return str(value if value is not None else "").strip()


def _read_default(root: Any, path: str, access: int) -> str:
    if winreg is None:
        return ""
    try:
        with winreg.OpenKey(root, path, 0, access) as key:
            value, _kind = winreg.QueryValueEx(key, "")
            return _decode_reg_value(value)
    except OSError:
        return ""


def _enum_subkeys(root: Any, path: str, access: int) -> list[str]:
    if winreg is None:
        return []
    names: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, access) as key:
            index = 0
            while True:
                try:
                    names.append(str(winreg.EnumKey(key, index)))
                except OSError:
                    break
                index += 1
    except OSError:
        return []
    return names


def enumerate_native_messaging_hosts() -> list[dict[str, Any]]:
    """只读枚举浏览器本机消息宿主注册；不启动浏览器、不执行宿主程序。"""
    if os.name != "nt" or winreg is None:
        return []
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for hive_name, root in (("HKLM", winreg.HKEY_LOCAL_MACHINE), ("HKCU", winreg.HKEY_CURRENT_USER)):
        for wow in (64, 32):
            access = _read_access(wow)
            for browser, base_key in BROWSER_KEYS:
                for host in _enum_subkeys(root, base_key, access):
                    manifest = _read_default(root, f"{base_key}\\{host}", access)
                    if not manifest:
                        continue
                    key = (hive_name, host.lower(), _norm_path(manifest) or manifest.lower())
                    entry = grouped.get(key)
                    location = f"{hive_name}\\{base_key}\\{host}"
                    if entry is None:
                        grouped[key] = {
                            "kind": "native_messaging_host", "host": host, "hive": hive_name,
                            "browsers": [browser], "manifest_path": manifest,
                            "locations": [location], "location": location,
                            "views": [f"{wow}-bit"],
                        }
                    else:
                        if browser not in entry["browsers"]:
                            entry["browsers"].append(browser)
                        if location not in entry["locations"]:
                            entry["locations"].append(location)
                            entry["location"] = " ; ".join(entry["locations"])
                        if f"{wow}-bit" not in entry["views"]:
                            entry["views"].append(f"{wow}-bit")
    hklm_by_host: dict[str, str] = {}
    for entry in sorted(grouped.values(), key=lambda row: (row["hive"], row["host"].lower(), row["manifest_path"].lower())):
        if entry["hive"] == "HKLM":
            hklm_by_host.setdefault(entry["host"].lower(), entry["manifest_path"])
    records: list[dict[str, Any]] = []
    for key in sorted(grouped):
        entry = grouped[key]
        if entry["hive"] == "HKCU" and entry["host"].lower() in hklm_by_host:
            entry["hklm_manifest_path"] = hklm_by_host[entry["host"].lower()]
        records.append(entry)
    return records


def audit_native_messaging_hosts(records: list[dict[str, Any]] | None = None, *,
                                 limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检浏览器本机消息宿主风险；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt" or winreg is None:
            return {"ok": False, "error": "仅 Windows 支持本机消息宿主巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_native_messaging_hosts()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    analyzed: list[dict[str, Any]] = []
    skipped = 0
    for record in records or []:
        if not isinstance(record, dict):
            skipped += 1
            continue
        try:
            analyzed.append(analyze_native_messaging_record(record))
        except Exception:  # noqa: BLE001 - 单条异常不拖垮整体巡检
            skipped += 1
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["name"].lower(), row["location"].lower()))
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "skipped_count": skipped,
        "by_severity": by_severity,
        "host_count": sum(1 for row in analyzed if row["kind"] == "native_messaging_host"),
        "note": "只读检查 Chrome/Edge/Firefox/Chromium/Brave 的 NativeMessagingHosts 注册表与清单 JSON，"
                "识别暂存/公共可写目录、UNC/远程路径、脚本宿主、用户可写目录宿主与通配符允许来源；"
                "不修改注册表或清单、不执行宿主程序、不启动浏览器、不联网；按用户安装的本地工具宿主请结合环境确认。",
    }
