"""系统证书信任库体检（原创只读小工具）。

通过系统自带的 PowerShell 只读枚举以下证书存储（不读取个人证书存储 ``My``）：
- ``LocalMachine\\Root``（受信任的根证书颁发机构）
- ``LocalMachine\\CA``（中间证书颁发机构）
- ``CurrentUser\\Root``、``CurrentUser\\CA``

只分析证书元数据（主题、指纹、有效期、签名算法、是否含私钥）：
- 已过期或有效期无法解析的证书：按存储聚合为一条低关注提示（内置旧根证书自然过期很常见，
  不逐条刷屏，已过期证书的弱签名也不再按生效风险告警）；
- 尚未生效证书：低关注提示；
- 状态有效且 30 天内到期：需关注（建议确认是否需要更新或清理）；
- 状态有效且使用 MD5/MD2/MD4 弱签名：高关注；
- 状态有效且信任库证书意外包含私钥：需关注（确认是否为有意部署的内部根/测试证书）；
- SHA1 签名证书按存储聚合计数并给出一条低关注提示，避免对大量内置旧根证书逐条告警；
- 同一证书同时存在于 LocalMachine 与 CurrentUser 存储时，发现项与展示项按指纹去重。

本模块**只读**：不导入、导出、删除或修改任何证书与信任设置，不联网校验吊销状态；
``collector`` / ``rows`` / ``now`` 可注入便于离线测试。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Callable

from .. import rust_core

_MAX_ROWS = 2500
_MAX_ITEMS = 200
_MAX_FINDINGS = 200
_EXPIRING_DAYS = 30
_FUTURE_SKEW_SECONDS = 300
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}
_STORE_LABELS = {
    "LocalMachine\\Root": "本地计算机受信任根证书",
    "LocalMachine\\CA": "本地计算机中间证书",
    "CurrentUser\\Root": "当前用户受信任根证书",
    "CurrentUser\\CA": "当前用户中间证书",
}
_ATTENTION_PRIORITY = {
    "weak_signature_md5": ("high", 4),
    "trusted_cert_private_key": ("medium", 3),
    "certificate_expiring_soon": ("medium", 3),
    "certificate_not_yet_valid": ("low", 2),
}
_CODE_TEXT = {
    "weak_signature_md5": "弱签名算法",
    "trusted_cert_private_key": "信任库证书含私钥",
    "certificate_expiring_soon": "即将到期",
    "certificate_not_yet_valid": "尚未生效",
    "expired_certificates": "已过期证书（聚合）",
    "unknown_expiry_certificates": "有效期无法解析（聚合）",
    "legacy_sha1_certificates": "旧版 SHA1 签名证书",
}
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean_text(value: Any, limit: int = 300) -> str:
    return _CTRL_RE.sub("", str(value or "")).strip()[:limit]


def _to_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().casefold() in ("true", "1", "yes", "y")
    return bool(value)


def _parse_time(value: Any) -> float | None:
    """Parse ISO/CIM/''/Date(...)/'' numeric timestamp to UTC epoch seconds."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        try:
            return dt.timestamp()
        except (OSError, OverflowError, ValueError):
            return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:
            ts /= 1000.0
        if ts <= 0:
            return None
        try:
            return ts
        except (OverflowError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    match = re.search(r"/Date\((-?\d+)(?:[+-]\d+)?\)/", text)
    if match:
        try:
            return int(match.group(1)) / 1000.0
        except (ValueError, OverflowError):
            return None
    iso = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except (ValueError, OSError, OverflowError):
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d", "%Y/%m/%d"):
        try:
            dt = datetime.strptime(text[:19], fmt).replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except (ValueError, OSError, OverflowError):
            continue
    return None


def _iso_utc(ts: float | None) -> str:
    if ts is None:
        return ""
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return ""


def _store_label(store: str) -> str:
    return _STORE_LABELS.get(store, store)


def _add_finding(findings: list[dict[str, Any]], seen: set[tuple[str, str, str]],
                 severity: str, code: str, store: str, cert_key: str,
                 title: str, detail: str, advice: str) -> None:
    # 同一证书可能同时存在于 LocalMachine 与 CurrentUser 存储中，按指纹+代码全局去重，
    # 避免同一张内置根证书在两处各报一次造成噪声；存储级聚合项仍按存储分别保留。
    dedupe_scope = store.casefold() if cert_key == "__store__" else ""
    key = (dedupe_scope, cert_key.casefold(), code)
    if key in seen:
        return
    seen.add(key)
    findings.append({
        "severity": severity, "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code, "store": store, "store_label": _store_label(store),
        "certificate_key": cert_key[:120], "title": title[:260],
        "detail": detail[:600], "advice": advice[:300],
    })


def _normalize_cert_row(raw: dict[str, Any], now_ts: float) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    store = _clean_text(raw.get("store") or raw.get("Store") or "Unknown", 80) or "Unknown"
    if "\\" not in store:
        store = store.replace("/", "\\", 1) if "/" in store else store
    subject = _clean_text(raw.get("subject") or raw.get("Subject"), 300)
    thumbprint = _clean_text(raw.get("thumbprint") or raw.get("Thumbprint"), 80).upper()
    friendly = _clean_text(raw.get("friendly_name") or raw.get("FriendlyName"), 160)
    if not subject and not thumbprint:
        return None
    cert_key = thumbprint or subject
    not_before_raw = raw.get("not_before") if "not_before" in raw else raw.get("NotBefore")
    not_after_raw = raw.get("not_after") if "not_after" in raw else raw.get("NotAfter")
    not_before_ts = _parse_time(not_before_raw)
    not_after_ts = _parse_time(not_after_raw)
    algorithm = _clean_text(raw.get("signature_algorithm") or raw.get("SignatureAlgorithm"), 120)
    has_private_key = _to_bool(raw.get("has_private_key") if "has_private_key" in raw else raw.get("HasPrivateKey"))
    days_left: int | None = None
    if not_after_ts is not None:
        days_left = int((not_after_ts - now_ts) // 86400)
    return {
        "store": store, "store_label": _store_label(store),
        "subject": subject or "(无主题)",
        "thumbprint": thumbprint,
        "friendly_name": friendly,
        "not_before": _iso_utc(not_before_ts) if not_before_ts is not None else _clean_text(not_before_raw, 60),
        "not_after": _iso_utc(not_after_ts) if not_after_ts is not None else _clean_text(not_after_raw, 60),
        "not_before_ts": not_before_ts,
        "not_after_ts": not_after_ts,
        "days_left": days_left,
        "signature_algorithm": algorithm,
        "has_private_key": has_private_key,
        "_key": cert_key,
        "_codes": [],
        "_severities": [],
    }


def analyze_certificates(rows: Any, *, now: float | None = None) -> dict[str, Any]:
    """Normalize certificate metadata and build low-noise trust-store findings (Rust-first)."""
    now_ts = float(now) if now is not None else time.time()
    if isinstance(rows, dict):
        raw_rows = [rows]
    elif isinstance(rows, (list, tuple)):
        raw_rows = list(rows)
    else:
        raw_rows = []
    certificates: list[dict[str, Any]] = []
    for raw in raw_rows[:_MAX_ROWS]:
        if not isinstance(raw, dict):
            continue
        norm = _normalize_cert_row(raw, now_ts)
        if norm is not None:
            certificates.append(norm)
    snapshot_certs = [{
        "store": cert["store"],
        "subject": cert["subject"],
        "thumbprint": cert["thumbprint"],
        "friendly_name": cert["friendly_name"],
        "not_before": cert["not_before"],
        "not_after": cert["not_after"],
        "not_before_ts": cert["not_before_ts"],
        "not_after_ts": cert["not_after_ts"],
        "days_left": cert["days_left"],
        "signature_algorithm": cert["signature_algorithm"],
        "has_private_key": cert["has_private_key"],
        "key": cert["_key"],
    } for cert in certificates]
    try:
        rust_result = rust_core.tool_analyze(
            "cert_health", {"now": now_ts, "certificates": snapshot_certs})
        if isinstance(rust_result, dict) and rust_result.get("ok") is True:
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退 Python 同语义实现
        pass
    return _analyze_certificates_python(rows, now=now_ts)


def _analyze_certificates_python(rows: Any, *, now: float | None = None) -> dict[str, Any]:
    """Normalize certificate metadata and build low-noise trust-store findings (pure)."""
    now_ts = float(now) if now is not None else time.time()
    if isinstance(rows, dict):
        raw_rows = [rows]
    elif isinstance(rows, (list, tuple)):
        raw_rows = list(rows)
    else:
        raw_rows = []
    certificates: list[dict[str, Any]] = []
    for raw in raw_rows[:_MAX_ROWS]:
        if not isinstance(raw, dict):
            continue
        norm = _normalize_cert_row(raw, now_ts)
        if norm is not None:
            certificates.append(norm)

    findings: list[dict[str, Any]] = []
    seen_findings: set[tuple[str, str, str]] = set()
    summaries: dict[str, dict[str, Any]] = {}

    def summary_for(store: str) -> dict[str, Any]:
        if store not in summaries:
            summaries[store] = {
                "store": store, "store_label": _store_label(store),
                "certificate_count": 0, "expired_count": 0, "expiring_count": 0,
                "not_yet_valid_count": 0, "unknown_expiry_count": 0,
                "md5_count": 0, "sha1_count": 0, "private_key_count": 0, "attention_count": 0,
            }
        return summaries[store]

    invalid_time_count = 0
    expired_samples: dict[str, list[str]] = {}
    unknown_samples: dict[str, list[str]] = {}
    for cert in certificates:
        store = cert["store"]
        key = cert["_key"]
        subject = cert["subject"]
        label = f"{_store_label(store)}：{subject[:110]}"
        summary = summary_for(store)
        summary["certificate_count"] += 1
        codes: list[str] = []
        severities: list[str] = []

        def add(severity: str, code: str, title: str, detail: str, advice: str,
                item_code: bool = True) -> None:
            _add_finding(findings, seen_findings, severity, code, store, key,
                         title, detail, advice)
            if item_code:
                codes.append(code)
                severities.append(severity)

        not_before_ts = cert["not_before_ts"]
        not_after_ts = cert["not_after_ts"]
        is_expired = not_after_ts is not None and not_after_ts <= now_ts
        is_unknown = not_after_ts is None
        is_future = (not_before_ts is not None and not_before_ts > now_ts + _FUTURE_SKEW_SECONDS)

        # 先统计算法与私钥数量（包含已过期/尚未生效的旧证书，仅作存储事实摘要）。
        alg_low = cert["signature_algorithm"].casefold()
        is_md5 = any(token in alg_low for token in ("md5", "md4", "md2"))
        is_sha1 = (not is_md5) and ("sha1" in alg_low or "sha-1" in alg_low)
        if is_md5:
            summary["md5_count"] += 1
        elif is_sha1:
            summary["sha1_count"] += 1
        if cert["has_private_key"]:
            summary["private_key_count"] += 1

        if is_unknown:
            # 仅按存储聚合，避免单条异常有效期刷屏。
            invalid_time_count += 1
            summary["unknown_expiry_count"] += 1
            unknown_samples.setdefault(store, []).append(subject[:120])
        elif is_expired:
            # 内置旧根/中间证书自然过期很常见，仅按存储聚合低关注提示，不逐条告警，
            # 也不把已过期证书的弱签名当作仍在生效的高风险项。
            summary["expired_count"] += 1
            expired_samples.setdefault(store, []).append(subject[:120])
        elif is_future:
            summary["not_yet_valid_count"] += 1
            add("low", "certificate_not_yet_valid", f"{label} 尚未生效",
                f"证书生效时间为 {cert['not_before']}，晚于当前时间。",
                "确认系统时间是否正确；若为预置证书请确认部署来源。")
        else:
            if cert["days_left"] is not None and cert["days_left"] <= _EXPIRING_DAYS:
                summary["expiring_count"] += 1
                add("medium", "certificate_expiring_soon", f"{label} 将在 {max(0, cert['days_left'])} 天内到期",
                    f"证书到期时间 {cert['not_after']}（剩余约 {max(0, cert['days_left'])} 天）。",
                    "确认该证书是否仍在使用；如为内部根/中间证书或业务证书，请提前安排续期或更新。")
            if is_md5:
                add("high", "weak_signature_md5", f"{label} 使用弱签名算法",
                    f"证书签名算法为 {cert['signature_algorithm'] or '未知'}；MD5/MD4/MD2 已不具备抗碰撞安全性。",
                    "请核实该证书来源；受信任根/中间证书不应使用 MD5 签名，建议由管理员评估移除并更换可信证书。")
            if cert["has_private_key"]:
                add("medium", "trusted_cert_private_key", f"{label} 在信任库中包含私钥",
                    "受信任根/中间证书存储中的证书带有私钥；如果该证书被用于签发其他证书，"
                    "私钥泄露可能导致信任链被伪造。",
                    "确认是否为有意部署的内部根/测试证书；如非必要，请由管理员将私钥移至受保护位置或移除该证书。")

        if codes:
            summary["attention_count"] += 1
        cert["codes"] = list(codes)
        primary = ""
        if codes:
            primary = max(codes, key=lambda c: _ATTENTION_PRIORITY.get(c, ("low", 0))[1])
        cert["status"] = primary or "ok"
        cert["status_label"] = ("正常" if not primary else
                                _SEVERITY_LABEL.get(_ATTENTION_PRIORITY.get(primary, ("low", 0))[0], "提示"))
        cert["severity"] = _ATTENTION_PRIORITY.get(primary, ("none", 0))[0] if primary else "none"

    for store, summary in summaries.items():
        expired_count = summary["expired_count"]
        if expired_count > 0:
            samples = expired_samples.get(store, [])[:3]
            _add_finding(
                findings, seen_findings, "low", "expired_certificates", store, "__store__",
                f"{_store_label(store)}中有 {expired_count} 张已过期证书",
                f"{store} 中有 {expired_count} 张证书已过期（通常为旧根证书或旧中间证书），"
                f"例如：{'；'.join(samples)}。已过期证书不会作为有效信任链，通常只影响旧站点兼容性。",
                "确认没有业务依赖后，可在 certlm.msc/certmgr.msc 中由管理员人工评估是否清理；本工具不修改证书存储。",
            )
        unknown_count = summary["unknown_expiry_count"]
        if unknown_count > 0:
            samples = unknown_samples.get(store, [])[:3]
            _add_finding(
                findings, seen_findings, "low", "unknown_expiry_certificates", store, "__store__",
                f"{_store_label(store)}中有 {unknown_count} 张证书有效期无法解析",
                f"{store} 中有 {unknown_count} 张证书的 NotAfter 缺失或格式无法解析，"
                f"例如：{'；'.join(samples)}。",
                "可使用 certutil 或证书管理器核对这些证书的有效期；本工具不会修改或删除证书。",
            )
        if summary["sha1_count"] > 0:
            _add_finding(
                findings, seen_findings, "low", "legacy_sha1_certificates", store, "__store__",
                f"{_store_label(store)}存在 {summary['sha1_count']} 张 SHA1 签名证书",
                f"{store} 中共有 {summary['sha1_count']} 张 SHA1 签名证书；"
                "内置旧根证书使用 SHA1 较常见，仅作信息提示，不逐条告警。",
                "如为单位自建证书，建议逐步迁移到 SHA-256 及以上签名算法；内置根证书请跟随系统更新。",
            )

    # 同一证书跨存储重复出现时，列表只展示一次（保留先读取到的存储，脚本按 LocalMachine 优先）。
    attention: list[dict[str, Any]] = []
    seen_items: set[str] = set()
    for cert in certificates:
        if not cert["codes"]:
            continue
        item_key = cert["_key"].casefold()
        if item_key in seen_items:
            continue
        seen_items.add(item_key)
        attention.append(cert)
    attention.sort(key=lambda c: (
        -_SEVERITY_RANK.get(c["severity"], 0),
        -(c["days_left"] if c["days_left"] is not None else 999999),
        c["store"].casefold(), c["subject"].casefold(),
    ))
    items: list[dict[str, Any]] = []
    for cert in attention[:_MAX_ITEMS]:
        items.append({k: v for k, v in cert.items() if not k.startswith("_")
                      and k not in ("not_before_ts", "not_after_ts")})
    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["store"], f["code"], f["certificate_key"]))
    store_summary = [summaries[key] for key in sorted(summaries)]
    high_count = sum(1 for f in findings if f["severity"] == "high")
    medium_count = sum(1 for f in findings if f["severity"] == "medium")
    low_count = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "status": "warn" if (high_count or medium_count) else "ok",
        "certificate_count": len(certificates),
        "store_summary": store_summary,
        "store_count": len(store_summary),
        "items": items,
        "item_count": len(items),
        "attention_count": len(attention),
        "findings": findings[:_MAX_FINDINGS],
        "finding_count": len(findings),
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "invalid_time_count": invalid_time_count,
        "note": ("只读体检证书信任库元数据：已过期、30 天内到期、弱签名（MD5 类）与含私钥证书；"
                 "SHA1 仅聚合提示，不逐条告警；不导入/导出/删除/修改证书，不联网校验吊销状态。"),
    }


def _decode_output(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    try:
        raw = bytes(data)
    except Exception:  # noqa: BLE001
        return str(data)
    for enc in ("utf-8", "mbcs", "gbk", "cp1252"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def _parse_json_object(text: str) -> Any:
    raw = str(text or "").strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        pass
    for line in reversed(raw.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            return json.loads(line)
        except ValueError:
            continue
    start = raw.find("{")
    end = raw.rfind("}")
    if 0 <= start < end:
        try:
            return json.loads(raw[start:end + 1])
        except ValueError:
            return None
    return None


def _powershell_exe() -> str:
    root = os.path.abspath(os.environ.get("SystemRoot") or r"C:\Windows")
    return os.path.join(root, "System32", r"WindowsPowerShell\v1.0\powershell.exe")


_CERT_QUERY_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
try { try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {} } catch {}
$locationType = [System.Security.Cryptography.X509Certificates.StoreLocation]
$stores = @(
  @{ loc = $locationType::LocalMachine; locName = 'LocalMachine'; name = 'Root' },
  @{ loc = $locationType::LocalMachine; locName = 'LocalMachine'; name = 'CA' },
  @{ loc = $locationType::CurrentUser; locName = 'CurrentUser'; name = 'Root' },
  @{ loc = $locationType::CurrentUser; locName = 'CurrentUser'; name = 'CA' }
)
$rows = @()
$errs = @()
$truncated = $false
foreach ($s in $stores) {
  if ($rows.Count -ge 2500) { $truncated = $true; break }
  $storeName = $s.locName + '\' + $s.name
  $storeObj = $null
  try {
    # 直接用 .NET X509Store 只读打开，不依赖 Cert: PSDrive，也不会创建/修改存储。
    $storeObj = New-Object System.Security.Cryptography.X509Certificates.X509Store -ArgumentList $s.name, $s.loc
    $flags = [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
    $storeObj.Open($flags)
    foreach ($c in $storeObj.Certificates) {
      if ($rows.Count -ge 2500) { $truncated = $true; break }
      $rows += [pscustomobject]@{
        store = $storeName
        subject = [string]$c.Subject
        thumbprint = [string]$c.Thumbprint
        not_before = $c.NotBefore.ToUniversalTime().ToString('o')
        not_after = $c.NotAfter.ToUniversalTime().ToString('o')
        signature_algorithm = [string]$c.SignatureAlgorithm.FriendlyName
        has_private_key = [bool]$c.HasPrivateKey
        friendly_name = [string]$c.FriendlyName
      }
    }
  } catch {
    $errs += ($storeName + ': ' + [string]$_.Exception.Message)
  } finally {
    if ($storeObj -ne $null) { try { $storeObj.Close() } catch {} }
  }
  if ($truncated) { break }
}
$ok = $true
if ($rows.Count -eq 0 -and $errs.Count -gt 0) { $ok = $false }
[pscustomobject]@{ ok = $ok; rows = $rows; errors = $errs; truncated = $truncated } | ConvertTo-Json -Depth 4 -Compress
""".strip()


def _collect_certificates(timeout: float = 30.0) -> dict[str, Any]:
    if os.name != "nt":
        raise OSError("证书信任库体检仅支持 Windows")
    cmd = [_powershell_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
           "-Command", _CERT_QUERY_SCRIPT]
    kwargs: dict[str, Any] = dict(capture_output=True, timeout=float(timeout), check=False,
                                  stdin=subprocess.DEVNULL)
    kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(cmd, **kwargs)  # noqa: S603 - fixed read-only system query
    stdout = _decode_output(proc.stdout).strip()
    stderr = _decode_output(proc.stderr).strip()
    if int(proc.returncode) != 0:
        raise RuntimeError(f"证书信任库查询失败（退出码 {proc.returncode}）：{(stderr or stdout)[:300]}")
    payload = _parse_json_object(stdout)
    if not isinstance(payload, dict):
        raise RuntimeError("证书信任库查询返回格式无效")
    if payload.get("ok") is not True:
        errors = payload.get("errors")
        if isinstance(errors, (list, tuple)) and errors:
            raise RuntimeError("；".join(str(e) for e in errors[:3])[:300])
        raise RuntimeError(str(payload.get("error") or "证书信任库查询失败"))
    return payload


def scan_cert_health(*, collector: Callable[[], Any] | None = None,
                     rows: Any = None, now: float | None = None) -> dict[str, Any]:
    """Read-only certificate trust-store check; never modifies certificates."""
    failure = {"ok": False, "status": "error", "certificate_count": 0,
               "store_summary": [], "store_count": 0, "items": [], "item_count": 0,
               "attention_count": 0, "findings": [], "finding_count": 0,
               "high_count": 0, "medium_count": 0, "low_count": 0, "errors": [], "warnings": []}
    errors: list[str] = []
    truncated = False
    if rows is not None:
        raw_rows = rows
        if isinstance(raw_rows, dict) and "rows" in raw_rows:
            raw_rows = raw_rows.get("rows")
    else:
        try:
            payload = collector() if collector is not None else _collect_certificates()
        except Exception as exc:  # noqa: BLE001
            return {**failure, "error": f"读取证书信任库失败：{type(exc).__name__}: {exc}"}
        if isinstance(payload, dict) and payload.get("ok") is False:
            raw_err = payload.get("errors")
            msg = payload.get("error")
            if not msg and isinstance(raw_err, (list, tuple)) and raw_err:
                msg = "；".join(str(e) for e in raw_err[:3])
            return {**failure, "error": str(msg or "读取证书信任库失败")[:400],
                    "errors": [str(e)[:300] for e in raw_err[:10]] if isinstance(raw_err, (list, tuple)) else []}
        if isinstance(payload, list):
            raw_rows = payload
        elif isinstance(payload, dict):
            raw_rows = payload.get("rows")
            if raw_rows is None:
                raw_rows = payload.get("certificates")
            raw_err = payload.get("errors")
            if isinstance(raw_err, str) and raw_err.strip():
                errors.append(raw_err[:300])
            elif isinstance(raw_err, (list, tuple)):
                errors.extend(str(e)[:300] for e in raw_err if str(e).strip())
            truncated = payload.get("truncated") is True
        else:
            return {**failure, "error": "证书信任库采集结果格式无效"}
    if isinstance(raw_rows, dict):
        raw_rows = [raw_rows]
    if not isinstance(raw_rows, (list, tuple)):
        return {**failure, "error": "证书信任库返回格式无效"}
    try:
        result = analyze_certificates(list(raw_rows), now=now)
    except Exception as exc:  # noqa: BLE001
        return {**failure, "error": f"分析证书信任库失败：{type(exc).__name__}: {exc}"}
    result["errors"] = errors
    result["warnings"] = [f"证书存储部分读取失败：{err}" for err in errors[:5]]
    result["truncated"] = truncated or len(raw_rows) > _MAX_ROWS
    result["generated_at"] = float(now) if now is not None else time.time()
    return result
