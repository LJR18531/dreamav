"""只读的运行态进程巡检：命令行异常、系统进程名伪装与私有可执行内存线索。

设计目标
--------
- **高信号、低噪声**：只把明确的异常形态升级为风险线索，普通程序/开发工具/安装器
  不因名称或路径猜测而告警；
- **只读**：不结束/挂起进程、不写入目标进程内存、不注入 DLL；
- **可验证**：每条线索都保留 PID、进程名、可执行路径、命令行片段或内存区信息。

覆盖范围
--------
1. 常见 Windows 系统进程名（svchost/lsass/winlogon/...）运行在临时/下载/公共目录；
2. 脚本宿主/代理执行器的强特征命令行：PowerShell 编码命令解码后包含下载执行，
   mshta 远程/脚本 URL，regsvr32 scrobj/远程，rundll32 javascript/远程，
   wscript/cscript 运行临时目录脚本，certutil/bitsadmin 远程下载；
3. 复用 ``memory.scan`` 的**高置信**私有可执行内存 MZ/PE 线索（反射式 DLL/手工映射
   的强线索）。JIT/脚手架等低置信线索只计数提示，不升级为扫描告警。

不识别无 PE 头的纯 shellcode、不还原加密载荷、不能绕过 PPL/受保护进程；权限不足的
进程计入 ``denied``，不当作“没有发现”。
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import time
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import quote

try:  # pragma: no cover - 测试环境可能没有 psutil
    import psutil  # type: ignore[import-untyped]
except Exception:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SEVERITY_SCORE = {"critical": 90, "high": 80, "medium": 55, "low": 25}

# 常见系统进程名：只在这些名字出现在临时/下载/公共可写目录时告警。
SYSTEM_PROCESS_NAMES: frozenset[str] = frozenset({
    "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "lsm.exe", "svchost.exe", "dllhost.exe",
    "spoolsv.exe", "taskhostw.exe", "taskhost.exe", "explorer.exe", "dwm.exe",
    "sihost.exe", "fontdrvhost.exe", "ctfmon.exe", "conhost.exe",
    "runtimebroker.exe", "securityhealthservice.exe", "msmpeng.exe", "msmpsvc.exe",
    "nissrv.exe", "wmiprvse.exe", "userinit.exe", "searchindexer.exe",
    "startmenuexperiencehost.exe", "shellexperiencehost.exe",
    "applicationframehost.exe", "powershell.exe",
})

_SCRIPT_HOSTS = frozenset({
    "wscript.exe", "wscript", "cscript.exe", "cscript",
})
_POWERSHELL_HOSTS = frozenset({
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "powershell_ise.exe",
})
_MSHTA_HOSTS = frozenset({"mshta.exe", "mshta"})
_REGSVR32_HOSTS = frozenset({"regsvr32.exe", "regsvr32"})
_RUNDLL32_HOSTS = frozenset({"rundll32.exe", "rundll32"})
_DOWNLOADER_HOSTS = frozenset({"certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin"})

_SCRIPT_EXTS = (".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1",
                ".bat", ".cmd", ".scr", ".pif")
_ENCODED_ARG_RE = re.compile(
    r"(?i)(?:^|\s)-(?:enc|encodedcommand|ec|e)\s+(?:\"?)([A-Za-z0-9+/=_-]{16,})")
_REMOTE_URL_RE = re.compile(r"(?i)https?://|ftp://|\\\\[A-Za-z0-9_.$%-]+\\")
_POWERSHELL_NETWORK = (
    "downloadstring", "downloadfile", "downloaddata", "webclient",
    "net.webclient", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer",
    "bitsadmin", "certutil",
)
_POWERSHELL_EXEC = (
    "invoke-expression", "iex ", "iex(", "iex.", "frombase64string",
    "reflection.assembly", "start-process", "powershell -enc", "cmd /c",
)
_POWERSHELL_EVASION = (
    "-windowstyle hidden", "-w hidden", "hidden", "-noprofile", "-nop", "-bypass",
    "executionpolicy bypass",
)
_DOWNLOAD_FLAGS_RE = re.compile(
    r"(?i)(?:-urlcache|-split|-f\b|/transfer|\s-transfer\b|-addfile|-download\b)")


def _norm_path(path: str) -> str:
    try:
        return os.path.normcase(os.path.abspath(str(path).strip().strip('"')))
    except (OSError, ValueError):
        return ""


def _staging_roots() -> list[str]:
    roots: list[str] = []
    for env in ("TEMP", "TMP", "PUBLIC"):
        value = os.environ.get(env)
        if value:
            norm = _norm_path(value)
            if norm:
                roots.append(norm)
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    for raw in (os.path.join(system_root, "Temp"),):
        norm = _norm_path(raw)
        if norm:
            roots.append(norm)
    profile = os.environ.get("USERPROFILE")
    if profile:
        norm = _norm_path(os.path.join(profile, "Downloads"))
        if norm:
            roots.append(norm)
    return roots


def is_staging_path(path: str) -> bool:
    """路径是否位于临时/下载/公共可写目录（不包含普通 AppData 应用目录）。"""
    target = _norm_path(path)
    if not target:
        return False
    for root in _staging_roots():
        if target == root or target.startswith(root + os.sep):
            return True
    return False


def _cmdline_text(raw: Any) -> str:
    if isinstance(raw, (list, tuple)):
        parts: list[str] = []
        for item in raw:
            text = str(item or "")
            if not text:
                continue
            parts.append(f'"{text}"' if any(ch.isspace() for ch in text) else text)
        return " ".join(parts)
    return str(raw or "").strip()


def _basename(value: str) -> str:
    text = str(value or "").strip().strip('"')
    if not text:
        return ""
    return re.split(r"[\\/]", text)[-1].lower()


def _decode_encoded_powershell(cmdline: str) -> list[str]:
    decoded_scripts: list[str] = []
    for match in _ENCODED_ARG_RE.finditer(cmdline or ""):
        token = match.group(1).strip()
        if not token:
            continue
        padded = token + "=" * (-len(token) % 4)
        raw: bytes | None = None
        for decoder in (lambda s: base64.b64decode(s, validate=False),
                        lambda s: base64.urlsafe_b64decode(s)):
            try:
                raw = decoder(padded)
                if raw:
                    break
            except (binascii.Error, ValueError):
                raw = None
        if not raw:
            continue
        texts: list[str] = []
        for encoding in ("utf-16-le", "utf-8", "gbk"):
            try:
                text = raw.decode(encoding, errors="strict").replace("\x00", "").strip()
            except (UnicodeDecodeError, LookupError):
                continue
            if text:
                texts.append(text)
        if texts:
            # 优先 UTF-16LE（PowerShell -EncodedCommand 标准编码）；否则选可打印比例最高的。
            decoded_scripts.append(max(
                texts,
                key=lambda item: sum(1 for ch in item if ch.isprintable() and not ch.isspace())
                / max(1, len(item)),
            ))
    return decoded_scripts


def _suspicious_powershell(cmdline: str) -> str:
    lowered = (cmdline or "").lower()
    for script in _decode_encoded_powershell(cmdline):
        low = script.lower()
        has_network = any(token in low for token in _POWERSHELL_NETWORK)
        has_exec = any(token in low for token in _POWERSHELL_EXEC)
        has_evasion = any(token in low for token in _POWERSHELL_EVASION)
        if (has_network and has_exec) or (has_exec and has_evasion) or (
                has_network and has_evasion):
            return ("PowerShell 编码命令解码后包含下载执行/反射加载/隐藏执行特征："
                    f"{script[:120]}")
    has_network = any(token in lowered for token in _POWERSHELL_NETWORK)
    has_exec = any(token in lowered for token in _POWERSHELL_EXEC)
    has_evasion = any(token in lowered for token in _POWERSHELL_EVASION)
    if (has_network and has_exec) or (has_exec and has_evasion):
        return f"PowerShell 命令行包含下载执行/隐藏执行组合特征：{cmdline[:160]}"
    return ""


def analyze_process(record: dict[str, Any]) -> dict[str, Any] | None:
    """分析单个进程快照（纯函数）；返回风险行或 None。

    ``record`` 至少包含 ``pid``/``name``/``exe``/``cmdline``；缺失字段按不可判定处理。
    """
    if not isinstance(record, dict):
        return None
    try:
        pid = int(record.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    name = str(record.get("name") or "").strip()
    exe = str(record.get("exe") or "").strip()
    cmdline = _cmdline_text(record.get("cmdline"))
    base = _basename(exe) or name.lower()
    issues: list[str] = []
    reasons: list[str] = []
    candidates: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)
        candidates.append(level)

    if name.lower() in SYSTEM_PROCESS_NAMES and exe and is_staging_path(exe):
        add("high", "system_name_masquerade",
            f"系统进程名 {name} 运行在临时/下载/公共可写目录：{exe}")

    if base in _POWERSHELL_HOSTS:
        reason = _suspicious_powershell(cmdline)
        if reason:
            add("high", "suspicious_powershell_encoded", reason)
    elif base in _MSHTA_HOSTS:
        if _REMOTE_URL_RE.search(cmdline) or re.search(
                r"(?i)javascript:|vbscript:", cmdline):
            add("high", "mshta_remote_script",
                f"mshta 正在执行远程或脚本 URL：{cmdline[:160]}")
    elif base in _REGSVR32_HOSTS:
        if re.search(r"(?i)scrobj\.dll|/i:\s*https?://|https?://", cmdline):
            add("high", "regsvr32_remote_scriptlet",
                f"regsvr32 正在加载远程脚本/scriptlet：{cmdline[:160]}")
    elif base in _RUNDLL32_HOSTS:
        if re.search(r"(?i)javascript:|vbscript:|https?://", cmdline):
            add("high", "rundll32_remote_script",
                f"rundll32 命令行包含脚本或远程 URL：{cmdline[:160]}")
    elif base in _SCRIPT_HOSTS:
        if _REMOTE_URL_RE.search(cmdline):
            add("high", "script_host_remote",
                f"脚本宿主正在加载远程脚本：{cmdline[:160]}")
        else:
            staged_script = ""
            for token in re.findall(r'[^\s"]+', cmdline):
                cleaned = token.strip('"')
                if cleaned.lower().endswith(_SCRIPT_EXTS) and is_staging_path(cleaned):
                    staged_script = cleaned
                    break
            if staged_script:
                add("high", "script_host_staging_script",
                    f"脚本宿主正在执行临时/下载目录脚本：{staged_script}")
    elif base in _DOWNLOADER_HOSTS:
        if _REMOTE_URL_RE.search(cmdline) and _DOWNLOAD_FLAGS_RE.search(cmdline):
            add("medium", "remote_file_downloader",
                f"{base} 命令行包含远程下载参数：{cmdline[:160]}")

    if not candidates:
        return None
    severity = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0))
    score = _SEVERITY_SCORE.get(severity, 0)
    if len(set(issues)) > 1:
        score = min(100, score + 5)
    return {
        "kind": "process_behavior",
        "name": name or f"PID {pid}",
        "pid": pid,
        "exe": exe,
        "target": exe or name,
        "value": cmdline[:300],
        "issues": issues,
        "reasons": reasons,
        "risk_reason": "；".join(reasons),
        "severity": severity,
        "risk": severity,
        "score": score,
        "risky": severity in ("critical", "high", "medium"),
    }


def enumerate_processes(max_processes: int = 0) -> tuple[list[dict[str, Any]], int]:
    """只读枚举进程快照；返回 (records, denied)。"""
    if psutil is None:
        return [], 0
    try:
        limit = int(max_processes or 0)
    except (TypeError, ValueError):
        limit = 0
    records: list[dict[str, Any]] = []
    denied = 0
    try:
        iterator = psutil.process_iter(["pid", "name", "exe", "cmdline"])
    except Exception:  # noqa: BLE001
        return [], 0
    own_pid = os.getpid()
    for proc in iterator:
        try:
            info = proc.info
            pid = int(info.get("pid") or 0)
        except Exception:  # noqa: BLE001
            continue
        if pid <= 4 or pid == own_pid:
            continue
        name = str(info.get("name") or "")
        exe = str(info.get("exe") or "")
        cmdline = info.get("cmdline")
        if not name and not exe:
            denied += 1
            continue
        if cmdline is None and not exe:
            denied += 1
        records.append({
            "pid": pid,
            "name": name,
            "exe": exe,
            "cmdline": list(cmdline) if isinstance(cmdline, (list, tuple)) else (cmdline or ""),
        })
        if limit > 0 and len(records) >= limit:
            break
    return records, denied


def _memory_rows(memory_result: dict[str, Any], *, limit: int = 200) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """把 memory.scan 结果中的高置信 MZ/PE 线索转为风险行；低置信仅计数。"""
    findings = memory_result.get("findings") if isinstance(memory_result, dict) else None
    findings = findings if isinstance(findings, list) else []
    by_process: dict[tuple[int, str, str], list[dict[str, Any]]] = {}
    low_confidence = 0
    for item in findings:
        if not isinstance(item, dict):
            continue
        if str(item.get("confidence") or "").lower() != "high":
            low_confidence += 1
            continue
        try:
            pid = int(item.get("pid") or 0)
        except (TypeError, ValueError):
            continue
        name = str(item.get("name") or "")
        signature = str(item.get("signature") or "MZ/PE in private executable memory")
        by_process.setdefault((pid, name, signature), []).append(item)
    rows: list[dict[str, Any]] = []
    for (pid, name, signature), items in by_process.items():
        first = items[0]
        addresses = ", ".join(hex(int(item.get("address") or 0)) for item in items[:4])
        reasons = [
            f"进程 {name or pid}（PID {pid}）私有可执行内存发现 MZ/PE 头："
            f"{addresses}（{len(items)} 个区域）；可能是反射式 DLL/手工映射，需人工复核",
        ]
        note = str(first.get("note") or "").strip()
        if note:
            reasons.append(note)
        rows.append({
            "kind": "memory_injection",
            "name": name or f"PID {pid}",
            "pid": pid,
            "exe": str(first.get("path") or ""),
            "target": str(first.get("path") or name),
            "value": signature,
            "issues": ["injected_pe_private_memory"],
            "reasons": reasons,
            "risk_reason": "；".join(reasons),
            "severity": "high",
            "risk": "high",
            "score": 88,
            "risky": True,
            "memory_findings": items[:8],
        })
        if len(rows) >= limit:
            break
    summary = {
        "ok": bool(memory_result.get("ok", True)) if isinstance(memory_result, dict) else False,
        "scanned_processes": int((memory_result or {}).get("scanned_processes") or 0),
        "denied": int((memory_result or {}).get("denied") or 0),
        "skipped_reserved": int((memory_result or {}).get("skipped_reserved") or 0),
        "finding_count": int((memory_result or {}).get("finding_count") or len(findings)),
        "high_confidence": sum(1 for item in findings
                               if isinstance(item, dict)
                               and str(item.get("confidence") or "").lower() == "high"),
        "low_confidence": low_confidence,
        "error": str((memory_result or {}).get("error") or ""),
    }
    return rows, summary


def audit_processes(
    *,
    max_processes: int = 0,
    deep: bool = False,
    include_memory: bool = True,
    model: bool = False,
    records: Iterable[dict[str, Any]] | None = None,
    memory_result: dict[str, Any] | None = None,
    memory_scanner: Callable[..., dict[str, Any]] | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """只读巡检当前进程与私有可执行内存；可传入 records/memory_result 做离线测试。"""
    started = time.perf_counter()
    denied = 0
    if records is None:
        snapshots, denied = enumerate_processes(max_processes)
    else:
        snapshots = [dict(item) for item in records if isinstance(item, dict)]
    findings: list[dict[str, Any]] = []
    for snapshot in snapshots:
        try:
            row = analyze_process(snapshot)
        except Exception:  # noqa: BLE001 - 单个进程记录损坏不影响整体
            row = None
        if row is not None:
            findings.append(row)
    memory_summary: dict[str, Any] = {}
    if include_memory:
        if memory_result is None:
            try:
                if memory_scanner is not None:
                    memory_result = memory_scanner(
                        deep=deep, max_processes=max_processes, model=model)
                else:
                    from . import memory as memory_module

                    memory_result = memory_module.scan(
                        deep=deep, max_processes=max_processes, model=model)
            except Exception as exc:  # noqa: BLE001
                memory_result = {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                                 "findings": []}
        try:
            mem_rows, memory_summary = _memory_rows(memory_result or {})
            findings.extend(mem_rows)
        except Exception as exc:  # noqa: BLE001
            memory_summary = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    by_severity: dict[str, int] = {}
    for row in findings:
        sev = str(row.get("severity") or "none")
        by_severity[sev] = by_severity.get(sev, 0) + 1
    findings.sort(key=lambda row: (
        -_SEVERITY_RANK.get(str(row.get("severity") or "none"), 0),
        -int(row.get("score") or 0),
        str(row.get("name") or "").lower(),
    ))
    scanned_processes = len(snapshots)
    if not scanned_processes and memory_summary:
        scanned_processes = int(memory_summary.get("scanned_processes") or 0)
    risky_count = sum(1 for row in findings
                      if row.get("risky") or str(row.get("severity")) in ("critical", "high", "medium"))
    note = (
        "只读进程巡检：命令行异常 + 系统进程名伪装 + 私有可执行内存高置信 MZ/PE 线索；"
        "低置信内存 sled/标记仅计数提示；不结束/挂起进程、不写目标进程内存。"
    )
    if memory_summary:
        note += (f" 内存检查覆盖 {memory_summary.get('scanned_processes', 0)} 个进程"
                 f"（拒绝访问 {memory_summary.get('denied', 0)} 个，"
                 f"低置信 {memory_summary.get('low_confidence', 0)} 条）。")
    return {
        "ok": True,
        "items": findings[:limit],
        "findings": findings[:limit],
        "findings_count": len(findings),
        "total": scanned_processes,
        "scanned_processes": scanned_processes,
        "risky_count": risky_count,
        "invalid_count": 0,
        "clean_count": max(0, scanned_processes - len(findings)) if scanned_processes else 0,
        "by_severity": by_severity,
        "denied": denied,
        "memory": memory_summary,
        "truncated": len(findings) > limit,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
        "note": note,
    }


def process_uri(row: dict[str, Any], index: int = 0) -> str:
    """生成稳定的进程线索展示 URI（不指向本地文件）。"""
    try:
        pid = int(row.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    name = quote(str(row.get("name") or "unknown").replace(" ", "_"), safe="._-")
    kind = "memory" if row.get("kind") == "memory_injection" else "behavior"
    return f"process://{pid}/{name}/{kind}/{index}"
