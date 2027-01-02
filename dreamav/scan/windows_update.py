"""Windows 官方更新匹配、下载与安装（Windows Update Agent，只走 Microsoft 官方服务）。

功能定位：系统修复与补丁巡检发现补丁陈旧/系统文件异常后，匹配当前 Windows 版本与
架构，从 **Windows Update 官方服务** 搜索适用更新，经用户显式确认后由 Windows
Update Agent 下载官方安装包并安装；不访问第三方下载站、不执行任意 URL 下载、不自动
重启、不隐藏/跳过用户确认。

安全边界：
- 搜索脚本为固定 PowerShell/COM 脚本（``Microsoft.Update.Session``，``ServerSelection=2``
  强制 Windows Update 官方服务），不拼接用户输入；
- 安装仅接受严格 GUID 形式的 update_id（最多 50 个，去重），只安装本次官方搜索
  结果中匹配到的未安装软件更新；自动接受该更新自带的 Microsoft 许可条款只发生在
  ``confirm is True`` 之后；
- ``confirm`` 必须是严格布尔 ``True``（``"true"`` / ``1`` 无效），未确认只返回
  ``confirmation_required``，不触发任何下载或安装；
- 不自动重启；安装结果码非成功（含部分成功/失败/中止）如实返回，不宣称修复完成。
- 所有命令执行器均可注入，便于离线单元测试。
"""
from __future__ import annotations

import json
import os
import platform
import re
import time
from collections.abc import Callable
from typing import Any

from .system_repair import (
    _default_runner,
    _normalize_run_result,
    _system32_exe,
    _tail,
    read_os_info,
)

_MAX_UPDATES = 100
_MAX_INSTALL_IDS = 50
_GUID_RE = re.compile(r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$")
_OFFICIAL_SOURCE = "Windows Update 官方服务（Microsoft，Windows Update Agent）"
_OFFICIAL_CATALOG_URL = "https://www.catalog.update.microsoft.com/"


def _normalize_arch() -> str:
    raw = (os.environ.get("PROCESSOR_ARCHITEW6432")
           or os.environ.get("PROCESSOR_ARCHITECTURE")
           or platform.machine() or "").strip().upper()
    mapping = {"AMD64": "x64", "X86": "x86", "ARM64": "ARM64", "IA64": "IA64"}
    return mapping.get(raw, raw or "unknown")


def version_match_info(os_info: dict[str, Any] | None = None) -> dict[str, Any]:
    """当前 Windows 版本/构建/UBR/架构，用于官方更新匹配与界面展示。"""
    info = dict(os_info) if isinstance(os_info, dict) else read_os_info()
    arch = _normalize_arch()
    build = str(info.get("build_full") or info.get("build") or "").strip()
    product = str(info.get("product_name") or "Windows").strip()
    display = str(info.get("display_version") or info.get("release_id") or "").strip()
    parts = [p for p in (product, display, f"Build {build}" if build else "", arch) if p]
    info["architecture"] = arch
    info["build"] = str(info.get("build") or "")
    info["match_key"] = f"{build or 'unknown'}|{arch}"
    info["match_text"] = " · ".join(parts)
    info["os_supported"] = os.name == "nt" and bool(build)
    return info


def _powershell_command(script: str) -> list[str]:
    ps = _system32_exe(r"WindowsPowerShell\v1.0\powershell.exe")
    return [ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]


# 固定脚本：仅查询官方 Windows Update 服务（ssWindowsUpdate = 2），输出 JSON。
_SEARCH_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
try {
  try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $searcher.ServerSelection = 2
  $searcher.Online = $true
  $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $items = @()
  foreach ($u in $result.Updates) {
    $kb = @()
    foreach ($k in $u.KBArticleIDs) { $kb += ("KB" + [string]$k) }
    $cats = @()
    foreach ($c in $u.Categories) { $cats += [string]$c.Name }
    $items += [pscustomobject]@{
      update_id = [string]$u.Identity.UpdateID
      title = [string]$u.Title
      kb = $kb
      categories = $cats
      severity = [string]$u.MsrcSeverity
      size_bytes = [int64]$u.MaxDownloadSize
      reboot_required = [bool]($u.InstallationBehavior.RebootBehavior -ne 0)
      is_downloaded = [bool]$u.IsDownloaded
      eula_accepted = [bool]$u.EulaAccepted
      description = [string]$u.Description
    }
  }
  [pscustomobject]@{ ok = $true; search_result_code = [int]$result.ResultCode; updates = $items } | ConvertTo-Json -Depth 5 -Compress
} catch {
  [pscustomobject]@{ ok = $false; stage = 'search'; error = [string]$_.Exception.Message; updates = @() } | ConvertTo-Json -Depth 5 -Compress
}
""".strip()


def _install_script(update_ids: list[str]) -> str:
    # update_ids 已经过严格 GUID 校验，单引号内插不会引入脚本注入。
    quoted = ", ".join("'" + uid.replace("{", "").replace("}", "") + "'" for uid in update_ids)
    return r"""
$ErrorActionPreference = 'Stop'
$ids = @(__IDS__)
try {
  try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $searcher.ServerSelection = 2
  $searcher.Online = $true
  $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  # 统一去掉可选花括号并转小写，避免 WUA 返回带花括号 GUID 与前端传入格式不一致导致匹配失败。
  $want = @()
  foreach ($id in $ids) { $want += (([string]$id) -replace '^\{|\}$', '').ToLowerInvariant() }
  $downloadColl = New-Object -ComObject Microsoft.Update.UpdateColl
  $selected = @()
  foreach ($u in $result.Updates) {
    $uidNorm = (([string]$u.Identity.UpdateID) -replace '^\{|\}$', '').ToLowerInvariant()
    if ($want -contains $uidNorm) {
      if (-not $u.EulaAccepted) { $u.AcceptEula() }
      $downloadColl.Add($u) | Out-Null
      $selected += $u
    }
  }
  if ($downloadColl.Count -eq 0) {
    [pscustomobject]@{ ok = $false; stage = 'match'; error = '所选更新未在官方更新服务当前匹配结果中找到（可能已安装、已撤回或不再适用当前版本）'; results = @() } | ConvertTo-Json -Depth 5 -Compress
    exit 0
  }
  $downloader = $session.CreateUpdateDownloader()
  $downloader.Updates = $downloadColl
  $downloadResult = $downloader.Download()
  $installColl = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $selected) {
    if ($u.IsDownloaded) { $installColl.Add($u) | Out-Null }
  }
  if ($installColl.Count -eq 0) {
    [pscustomobject]@{ ok = $false; stage = 'download'; error = ('官方更新下载未完成（结果码 ' + [string]$downloadResult.ResultCode + '）'); download_result_code = [int]$downloadResult.ResultCode; results = @() } | ConvertTo-Json -Depth 5 -Compress
    exit 0
  }
  $installer = $session.CreateUpdateInstaller()
  $installer.Updates = $installColl
  $installResult = $installer.Install()
  $items = @()
  for ($i = 0; $i -lt $installColl.Count; $i++) {
    $u = $installColl.Item($i)
    $r = $installResult.GetUpdateResult($i)
    $items += [pscustomobject]@{
      update_id = [string]$u.Identity.UpdateID
      title = [string]$u.Title
      result_code = [int]$r.ResultCode
      reboot_required = [bool]$r.RebootRequired
    }
  }
  $code = [int]$installResult.ResultCode
  [pscustomobject]@{
    ok = ($code -eq 2)
    partial = ($code -eq 3)
    stage = 'install'
    install_result_code = $code
    download_result_code = [int]$downloadResult.ResultCode
    reboot_required = [bool]$installResult.RebootRequired
    results = $items
  } | ConvertTo-Json -Depth 5 -Compress
} catch {
  [pscustomobject]@{ ok = $false; stage = 'error'; error = [string]$_.Exception.Message; results = @() } | ConvertTo-Json -Depth 5 -Compress
}
""".strip().replace("__IDS__", quoted)


def _parse_json_object(text: str) -> dict[str, Any] | None:
    raw = str(text or "").strip()
    if not raw:
        return None
    candidates = [raw]
    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    if lines:
        candidates.append(lines[-1])
    for candidate in candidates:
        try:
            data = json.loads(candidate)
        except (ValueError, TypeError):
            continue
        if isinstance(data, dict):
            return data
    # 最后尝试截取首尾大括号之间的内容（忽略 PowerShell 偶尔输出的前置提示）
    start = raw.find("{")
    end = raw.rfind("}")
    if 0 <= start < end:
        try:
            data = json.loads(raw[start:end + 1])
            if isinstance(data, dict):
                return data
        except (ValueError, TypeError):
            return None
    return None


def _as_list(value: Any, limit: int) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value[:limit]
    return [value][:limit] if value != "" else []


def _clean_text(value: Any, limit: int) -> str:
    text = "".join(ch for ch in str(value or "") if ch >= " " or ch in "\t\r\n").strip()
    return text[:limit]


def _size_text(size: int) -> str:
    n = float(max(0, int(size or 0)))
    if n < 1024:
        return f"{int(n)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        n /= 1024.0
        if n < 1024.0 or unit == "TB":
            return f"{n:.1f} {unit}" if n < 100 else f"{n:.0f} {unit}"
    return f"{int(size)} B"


def normalize_update(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    raw_id = str(item.get("update_id") or item.get("UpdateID") or "").strip()
    if not _GUID_RE.fullmatch(raw_id):
        return None
    uid = raw_id.strip("{}").lower()
    kbs: list[str] = []
    for kb in _as_list(item.get("kb"), 20):
        text = _clean_text(kb, 32).upper()
        if re.fullmatch(r"KB\d{4,10}", text) and text not in kbs:
            kbs.append(text)
    cats = []
    for cat in _as_list(item.get("categories"), 12):
        text = _clean_text(cat, 80)
        if text and text not in cats:
            cats.append(text)
    try:
        size = max(0, int(item.get("size_bytes") or 0))
    except (TypeError, ValueError):
        size = 0
    title = _clean_text(item.get("title"), 240) or ("更新 " + uid)
    return {
        "update_id": uid,
        "title": title,
        "kb": kbs,
        "categories": cats,
        "severity": _clean_text(item.get("severity"), 40),
        "size_bytes": size,
        "size_text": _size_text(size),
        "reboot_required": bool(item.get("reboot_required", False)),
        "is_downloaded": bool(item.get("is_downloaded", False)),
        "eula_accepted": bool(item.get("eula_accepted", False)),
        "description": _clean_text(item.get("description"), 500),
        "source": _OFFICIAL_SOURCE,
    }


def normalize_update_list(payload: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in _as_list(payload, _MAX_UPDATES * 2):
        norm = normalize_update(item)
        if norm is None or norm["update_id"] in seen:
            continue
        seen.add(norm["update_id"])
        out.append(norm)
        if len(out) >= _MAX_UPDATES:
            break
    return out


def _describe_run_failure(res: dict[str, Any], fallback: str) -> str:
    err = str(res.get("error") or "").strip()
    if err:
        return err[:400]
    tail = _tail(str(res.get("stderr") or "") or str(res.get("stdout") or ""), 300).strip()
    return tail or fallback


def scan_official_updates(*, runner: Callable[..., Any] | None = None,
                          timeout: float = 90.0,
                          os_info: dict[str, Any] | None = None) -> dict[str, Any]:
    """匹配当前系统版本并从 Windows Update 官方服务查询待安装更新（只读，不下载）。"""
    info = version_match_info(os_info)
    base = {
        "ok": False, "updates": [], "total": 0, "os": info,
        "source": _OFFICIAL_SOURCE, "official_catalog_url": _OFFICIAL_CATALOG_URL,
        "official_service_only": True, "downloaded": False,
    }
    if os.name != "nt":
        return {**base, "error": "仅 Windows 支持官方更新扫描", "stage": "platform"}
    try:
        timeout_n = max(15.0, min(600.0, float(timeout)))
    except (TypeError, ValueError):
        timeout_n = 90.0
    fn = runner or _default_runner
    started = time.monotonic()
    try:
        raw = fn(_powershell_command(_SEARCH_SCRIPT), timeout_n)
    except Exception as exc:  # noqa: BLE001
        return {**base, "error": f"官方更新扫描执行异常：{type(exc).__name__}: {exc}", "stage": "runner"}
    res = _normalize_run_result(raw)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    if res.get("timed_out"):
        return {**base, "error": "官方更新扫描超时，请检查网络或 Windows Update 服务状态",
                "stage": "timeout", "elapsed_ms": elapsed_ms}
    payload = _parse_json_object(res.get("stdout", ""))
    if not isinstance(payload, dict):
        return {**base, "error": "无法解析官方更新服务返回：" + _describe_run_failure(res, "空输出")[:200],
                "stage": "parse", "returncode": int(res.get("code", -1)), "elapsed_ms": elapsed_ms}
    if payload.get("ok") is not True:
        return {**base, "error": _clean_text(payload.get("error"), 400) or "官方更新服务查询失败",
                "stage": _clean_text(payload.get("stage"), 30) or "search",
                "returncode": int(res.get("code", -1)), "elapsed_ms": elapsed_ms}
    updates = normalize_update_list(payload.get("updates"))
    return {
        **base,
        "ok": True,
        "updates": updates,
        "total": len(updates),
        "message": (f"已匹配 {info.get('match_text') or '当前系统'}，"
                    f"官方更新服务返回 {len(updates)} 个待安装更新"),
        "elapsed_ms": elapsed_ms,
        "returncode": int(res.get("code", 0)),
    }


def normalize_update_ids(update_ids: Any) -> tuple[list[str], str]:
    if isinstance(update_ids, str):
        raw_items = [x.strip() for x in update_ids.replace(";", ",").split(",") if x.strip()]
    elif isinstance(update_ids, (list, tuple)):
        raw_items = list(update_ids)
    else:
        return [], "update_ids 必须是更新 GUID 列表"
    out: list[str] = []
    for item in raw_items:
        if not isinstance(item, str):
            return [], "update_ids 只能包含 GUID 字符串"
        text = item.strip()
        if not _GUID_RE.fullmatch(text):
            return [], f"无效的更新标识：{text[:80]}"
        norm = text.strip("{}").lower()
        if norm not in out:
            out.append(norm)
    if not out:
        return [], "至少选择一个要安装的官方更新"
    if len(out) > _MAX_INSTALL_IDS:
        return [], f"一次最多安装 {_MAX_INSTALL_IDS} 个更新"
    return out, ""


def _normalize_install_results(payload: dict[str, Any]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for item in _as_list(payload.get("results"), 60):
        if not isinstance(item, dict):
            continue
        uid = str(item.get("update_id") or "").strip().strip("{}").lower()
        if not _GUID_RE.fullmatch(uid):
            continue
        try:
            code = int(item.get("result_code", -1))
        except (TypeError, ValueError):
            code = -1
        results.append({
            "update_id": uid,
            "title": _clean_text(item.get("title"), 240),
            "result_code": code,
            "succeeded": code == 2,
            "succeeded_with_errors": code == 3,
            "failed": code in (4, 5),
            "reboot_required": bool(item.get("reboot_required", False)),
        })
    return results


def install_official_updates(update_ids: Any, *, confirm: bool = False,
                             runner: Callable[..., Any] | None = None,
                             timeout: float = 3600.0,
                             os_info: dict[str, Any] | None = None) -> dict[str, Any]:
    """从 Windows Update 官方服务下载并安装所选更新；必须 confirm is True。"""
    ids, id_error = normalize_update_ids(update_ids)
    if id_error:
        return {"ok": False, "executed": False, "stage": "validate", "error": id_error,
                "update_ids": [], "results": [], "source": _OFFICIAL_SOURCE}
    info = version_match_info(os_info)
    if confirm is not True:
        return {
            "ok": False, "executed": False, "confirmation_required": True,
            "stage": "confirm", "update_ids": ids, "os": info,
            "source": _OFFICIAL_SOURCE,
            "message": "将从 Windows Update 官方服务下载并安装所选更新；必须显式传入 confirm=True 才会执行。",
            "error": "",
        }
    if os.name != "nt":
        return {"ok": False, "executed": False, "stage": "platform", "update_ids": ids,
                "error": "仅 Windows 支持官方更新下载与安装", "results": [], "source": _OFFICIAL_SOURCE}
    try:
        timeout_n = max(120.0, min(7200.0, float(timeout)))
    except (TypeError, ValueError):
        timeout_n = 3600.0
    fn = runner or _default_runner
    started = time.monotonic()
    try:
        raw = fn(_powershell_command(_install_script(ids)), timeout_n)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "executed": True, "stage": "runner", "update_ids": ids,
                "error": f"官方更新安装执行异常：{type(exc).__name__}: {exc}",
                "results": [], "source": _OFFICIAL_SOURCE}
    res = _normalize_run_result(raw)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    base = {
        "executed": True, "update_ids": ids, "os": info, "source": _OFFICIAL_SOURCE,
        "elapsed_ms": elapsed_ms, "returncode": int(res.get("code", -1)),
        "results": [], "stdout_tail": _tail(str(res.get("stdout") or ""), 2500),
        "stderr_tail": _tail(str(res.get("stderr") or ""), 1000),
        "note": "不会自动重启；如更新要求重启，请保存工作后手动重启并再次巡检。",
    }
    if res.get("timed_out"):
        return {**base, "ok": False, "timed_out": True, "stage": "timeout",
                "error": "官方更新下载/安装超时已中止；系统可能仍在后台处理，请稍后重新巡检确认。"}
    payload = _parse_json_object(res.get("stdout", ""))
    if not isinstance(payload, dict):
        return {**base, "ok": False, "stage": "parse",
                "error": "无法解析官方更新安装结果：" + _describe_run_failure(res, "空输出")[:250]}
    stage = _clean_text(payload.get("stage"), 30) or "install"
    results = _normalize_install_results(payload)
    if payload.get("ok") is True:
        return {**base, "ok": True, "stage": stage, "results": results,
                "partial": False,
                "install_result_code": int(payload.get("install_result_code") or 2),
                "download_result_code": int(payload.get("download_result_code") or 0),
                "reboot_required": bool(payload.get("reboot_required", False)),
                "message": f"官方更新安装完成（成功 {sum(1 for r in results if r['succeeded'])} 项）"
                           + ("；需要重启后生效" if payload.get("reboot_required") else "")}
    error = _clean_text(payload.get("error"), 400)
    if not error:
        if payload.get("partial") is True:
            error = "部分更新成功、部分失败，请查看结果明细并重新巡检"
        else:
            error = f"官方更新安装未成功（结果码 {payload.get('install_result_code', '未知')}）"
    return {**base, "ok": False, "stage": stage, "results": results,
            "partial": bool(payload.get("partial", False)),
            "install_result_code": payload.get("install_result_code"),
            "download_result_code": payload.get("download_result_code"),
            "reboot_required": bool(payload.get("reboot_required", False)),
            "error": error}
