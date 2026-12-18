"""网络控制：类似机房/企业服务器的出站管控与单向网络。

新策略只使用 DreamAVWfp 的 IPv4/IPv6 ALE 授权规则，不修改系统防火墙配置。
旧版 Windows 防火墙策略必须先恢复，再应用新策略。
支持的模式：
- normal：不限制；仅给 block_programs 添加阻止规则（可按程序禁止联网）。
- outbound_only：只允许出站，阻止入站（新增入站 Block-All 规则）。
- inbound_only：只允许入站，默认阻止出站（可单独放行程序/地址/端口）。
- lan_only：入站和出站默认阻止，允许已连接接口网段及可选的 DHCP 客户端流量。
- whitelist：出站默认阻止，只放行配置的程序、地址/域名、端口及 DNS/DHCP。
- blocked：在 ALE 授权层拒绝非回环的入站、出站连接。

边界与安全：
- 策略保存在 ``data/security/network_policy.json``，退出应用不会移除驱动中的规则。
  驱动规则表是易失的；应用启动且驱动就绪时才尝试重下发，不提供开机前保护。
- 可能断开远程桌面/远程管理。请在本地控制台或有带外管理时操作；CLI 可在失联时
  运行 ``python -m dreamav network-control restore`` 恢复。
- ``preview`` 不会修改网络规则。``disable`` 仅清除面板规则，并可恢复旧版防火墙配置。
"""
from __future__ import annotations

import ipaddress
import json
import ntpath
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterable

from .config import DATA_DIR
from .network.wfp_policy import NETCTL_RULE_PREFIX, WfpPolicyBackend

__all__ = [
    "NetworkControl",
    "NetworkControlError",
    "WindowsFirewallBackend",
    "build_plan",
    "default_policy",
    "validate_policy",
    "MODE_LABELS",
]

RULE_PREFIX = NETCTL_RULE_PREFIX
WFP_BACKEND = "dreamav-wfp-callout"
MODES = ("normal", "outbound_only", "inbound_only", "lan_only", "whitelist", "blocked")
MODE_LABELS = {
    "normal": "正常上网",
    "outbound_only": "只允许出站",
    "inbound_only": "只允许入站",
    "lan_only": "仅局域网",
    "whitelist": "仅白名单",
    "blocked": "拒绝外部连接",
}
_MAX_ADDRESSES = 128
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


class NetworkControlError(ValueError):
    pass


def _default_state_path() -> Path:
    return Path(DATA_DIR) / "security" / "network_policy.json"


def default_policy() -> dict[str, Any]:
    return {
        "mode": "normal",
        "name": "默认策略",
        "allow_programs": [],
        "block_programs": [],
        "allow_addresses": [],
        "allow_ports": [],
        "allow_dns": True,
        "allow_dhcp": True,
    }


def _clean_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [part for part in re.split(r"[\r\n,;]+", value)]
    elif isinstance(value, (list, tuple, set)):
        items = [str(item) for item in value]
    else:
        raise NetworkControlError("列表字段必须是数组或字符串")
    out: list[str] = []
    for item in items:
        text = str(item).strip()
        if text and text not in out:
            out.append(text)
    return out


def _normalize_program(path: str) -> str:
    text = str(path or "").strip().strip('"')
    if not text or any(ord(ch) < 32 for ch in text) or "*" in text or "?" in text:
        raise NetworkControlError("程序路径必须是明确的本地绝对路径")
    drive, tail = ntpath.splitdrive(text)
    if not (len(drive) == 2 and drive[0].isascii() and drive[0].isalpha() and
            drive[1] == ":" and tail.startswith("\\")):
        raise NetworkControlError("程序路径必须是带盘符的本地绝对路径")
    if ":" in tail:
        raise NetworkControlError("程序路径不能包含额外冒号（数据流）")
    return ntpath.normpath(text)


def _normalize_address(value: str) -> str:
    text = str(value or "").strip().strip('"')
    if not text or "%" in text:
        raise NetworkControlError("地址必须是无接口标识的 IP、CIDR 或域名")
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            return str(network)
        if _DOMAIN_RE.match(text):
            return text.lower()
        address = ipaddress.ip_address(text)
        return str(address)
    except ValueError as exc:
        raise NetworkControlError(f"无效的 IP、CIDR 或域名：{text}") from exc


def _normalize_port(value: Any) -> str:
    text = str(value or "").strip()
    if isinstance(value, dict):
        protocol = str(value.get("protocol") or "TCP").upper()
        port_text = str(value.get("port") or "")
    else:
        match = re.match(r"^(TCP|UDP)\s*[:/]\s*(\d+)$", text, re.IGNORECASE)
        if not match:
            raise NetworkControlError("端口格式应为 TCP:443 或 UDP:53")
        protocol, port_text = match.group(1).upper(), match.group(2)
    if protocol not in ("TCP", "UDP"):
        raise NetworkControlError("端口协议只能是 TCP 或 UDP")
    try:
        port = int(port_text)
    except (TypeError, ValueError) as exc:
        raise NetworkControlError("端口必须是数字") from exc
    if not 1 <= port <= 65535:
        raise NetworkControlError("端口必须在 1..65535")
    return f"{protocol}:{port}"


def validate_policy(payload: dict[str, Any] | None) -> dict[str, Any]:
    raw = dict(default_policy())
    if payload is not None:
        if not isinstance(payload, dict):
            raise NetworkControlError("网络策略必须是对象")
        raw.update(payload)
    mode = str(raw.get("mode") or "normal").strip().lower()
    if mode not in MODES:
        raise NetworkControlError(f"未知网络控制模式：{mode}")
    name = str(raw.get("name") or "默认策略").strip()[:80] or "默认策略"
    allow_programs = [_normalize_program(item) for item in _clean_list(raw.get("allow_programs"))]
    block_programs = [_normalize_program(item) for item in _clean_list(raw.get("block_programs"))]
    allow_addresses = [_normalize_address(item) for item in _clean_list(raw.get("allow_addresses"))]
    allow_ports = [_normalize_port(item) for item in _clean_list(raw.get("allow_ports"))]
    if len(allow_programs) > 128 or len(block_programs) > 128:
        raise NetworkControlError("程序列表最多各 128 项")
    if len(allow_addresses) > 128:
        raise NetworkControlError("地址/域名列表最多 128 项")
    if len(allow_ports) > 128:
        raise NetworkControlError("端口列表最多 128 项")
    if mode == "whitelist" and not (allow_programs or allow_addresses or allow_ports):
        raise NetworkControlError("仅白名单模式至少要允许一个程序、地址或端口")
    return {
        "mode": mode,
        "name": name,
        "allow_programs": allow_programs,
        "block_programs": block_programs,
        "allow_addresses": allow_addresses,
        "allow_ports": allow_ports,
        "allow_dns": bool(raw.get("allow_dns", True)),
        "allow_dhcp": bool(raw.get("allow_dhcp", True)),
    }


def _resolve_addresses(
    addresses: Iterable[str],
    resolver: Callable[..., Any] | None = None,
) -> tuple[list[str], list[str]]:
    resolve = resolver or socket.getaddrinfo
    resolved: list[str] = []
    warnings: list[str] = []
    for item in addresses:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            network = None
        if network is not None:
            text = str(network)
            if text not in resolved:
                resolved.append(text)
            continue
        if not _DOMAIN_RE.match(item):
            warnings.append(f"跳过无效地址：{item}")
            continue
        try:
            infos = resolve(item, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            found = []
            for family, _type, _proto, _canon, sockaddr in infos:
                try:
                    ip = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
                except (ValueError, TypeError, IndexError):
                    continue
                text = str(ip)
                if text not in found:
                    found.append(text)
                    if text not in resolved:
                        resolved.append(text)
            if not found:
                warnings.append(f"域名未解析出地址：{item}")
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"域名解析失败：{item}（{type(exc).__name__}）")
        if len(resolved) >= _MAX_ADDRESSES:
            warnings.append("地址解析数量达到上限，多余项已忽略")
            break
    return resolved[:_MAX_ADDRESSES], warnings


def _rule(name: str, direction: str, action: str, **fields: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "name": RULE_PREFIX + name,
        "direction": direction,
        "action": action,
    }
    for key, value in fields.items():
        if value not in (None, "", 0, False):
            item[key] = value
    return item


def build_plan(policy: dict[str, Any], *, resolver: Callable[..., Any] | None = None) -> dict[str, Any]:
    """生成规则计划，不执行、不修改系统。"""
    checked = validate_policy(policy)
    mode = checked["mode"]
    uses_allowlist = mode in ("whitelist", "inbound_only")
    resolved, warnings = _resolve_addresses(checked["allow_addresses"], resolver) if uses_allowlist else ([], [])
    if mode == "whitelist" and not (resolved or checked["allow_programs"] or checked["allow_ports"]):
        raise NetworkControlError("白名单没有可用的地址、程序或端口：" + "；".join(warnings))
    if uses_allowlist and any(address in ("0.0.0.0/0", "::/0") for address in resolved):
        warnings.append("/0 会允许对应地址族的全部远端地址")
    if mode == "lan_only":
        warnings.append("仅局域网按应用时的已连接接口网段计算（含虚拟接口）；切换网络后请重新应用")
    rules: list[dict[str, Any]] = []
    counter = 0

    def add(prefix: str, direction: str, action: str, **fields: Any) -> None:
        nonlocal counter
        counter += 1
        rules.append(_rule(f"{prefix}-{counter:02d}", direction, action, **fields))

    # 按程序阻止：始终显式加入出/入站 Block，优先级高于普通 Allow。
    for index, program in enumerate(checked["block_programs"], 1):
        add(f"BlockProgram{index:02d}-Out", "Outbound", "Block", program=program)
        add(f"BlockProgram{index:02d}-In", "Inbound", "Block", program=program)

    default_deny: list[str] = []

    def add_dhcp(*, inbound: bool = False) -> None:
        if checked["allow_dhcp"]:
            for family, client_port, server_port in ((4, 68, 67), (6, 546, 547)):
                add(f"Allow-DHCPv{family}-Out", "Outbound", "Allow", protocol="UDP",
                    family=family, local_port=client_port, remote_port=server_port)
                if inbound:
                    add(f"Allow-DHCPv{family}-In", "Inbound", "Allow", protocol="UDP",
                        family=family, local_port=client_port, remote_port=server_port)

    def add_dns() -> None:
        if checked["allow_dns"]:
            add("Allow-DNS-TCP", "Outbound", "Allow", protocol="TCP", remote_port="53")
            add("Allow-DNS-UDP", "Outbound", "Allow", protocol="UDP", remote_port="53")

    def add_allow_lists() -> None:
        for index, program in enumerate(checked["allow_programs"], 1):
            add(f"AllowProgram{index:02d}", "Outbound", "Allow", program=program)
        for index, address in enumerate(resolved, 1):
            add(f"AllowAddress{index:03d}", "Outbound", "Allow", remote_address=address)
        for index, port_spec in enumerate(checked["allow_ports"], 1):
            protocol, port = port_spec.split(":", 1)
            add(f"AllowPort{index:02d}", "Outbound", "Allow",
                protocol=protocol, remote_port=port)

    if mode == "normal":
        pass
    elif mode == "outbound_only":
        default_deny.append("inbound")
    elif mode == "inbound_only":
        default_deny.append("outbound")
        add_allow_lists()
        add_dns()
        add_dhcp()
    elif mode == "lan_only":
        default_deny.extend(("outbound", "inbound"))
        add("Allow-LocalSubnet-Out", "Outbound", "Allow", remote_address="LocalSubnet")
        add("Allow-LocalSubnet-In", "Inbound", "Allow", remote_address="LocalSubnet")
        add_dhcp(inbound=True)
    elif mode == "whitelist":
        default_deny.append("outbound")
        add_allow_lists()
        add_dns()
        add_dhcp()
    elif mode == "blocked":
        default_deny.extend(("outbound", "inbound"))
    else:  # pragma: no cover - validate_policy 已保证
        raise NetworkControlError(f"未知网络模式：{mode}")

    return {
        "mode": mode,
        "name": checked["name"],
        "rules": rules,
        "default_deny": default_deny,
        "resolved_addresses": resolved,
        "warnings": warnings,
        "policy": checked,
    }


# --------------------------------------------------------------- PowerShell
def _ps_quote(value: str) -> str:
    import base64

    encoded = base64.b64encode(str(value).encode("utf-8")).decode("ascii")
    return f"([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}')))"


def _profiles_ps(originals: Iterable[dict[str, Any]]) -> str:
    rows = []
    for profile in originals or []:
        if not isinstance(profile, dict):
            raise NetworkControlError("旧版防火墙备份格式无效")
        name = str(profile.get("name") or "")
        if name not in ("Domain", "Private", "Public"):
            raise NetworkControlError("旧版备份包含无效的防火墙配置文件名")
        if type(profile.get("enabled")) is not bool or any(
                profile.get(key) not in ("Allow", "Block", "NotConfigured")
                for key in ("default_outbound", "default_inbound")):
            raise NetworkControlError(f"旧版防火墙备份格式无效：{name}")
        rows.append(
            "@{ name=" + _ps_quote(name)
            + "; enabled=" + _ps_quote("True" if bool(profile.get("enabled", True)) else "False")
            + "; default_outbound=" + _ps_quote(str(profile.get("default_outbound") or "Allow"))
            + "; default_inbound=" + _ps_quote(str(profile.get("default_inbound") or "Block"))
            + "}"
        )
    return "@(" + ", ".join(rows) + ")"


def build_restore_script(originals: Iterable[dict[str, Any]], disabled_rules: Iterable[dict[str, Any]]) -> str:
    lines = [
        "$ErrorActionPreference='Continue'",
        f"$origProfiles={_profiles_ps(originals)}",
        "$warnings=@()",
        "try {",
        "  $rules=@(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop)",
        "  $rules | Where-Object { $_.DisplayName -like 'DreamAV-NetCtl-*' } | Remove-NetFirewallRule -ErrorAction Stop",
        "} catch { $warnings += '清理旧防火墙规则失败: ' + $_.Exception.Message }",
        "foreach($p in $origProfiles){",
        "  try { Set-NetFirewallProfile -Name $p.name -Enabled $p.enabled -DefaultOutboundAction $p.default_outbound -DefaultInboundAction $p.default_inbound -ErrorAction Stop } catch { $warnings += '恢复防火墙配置 ' + $p.name + ' 失败: ' + $_.Exception.Message }",
        "}",
    ]
    instance_ids = []
    for item in disabled_rules:
        if not isinstance(item, dict) or not isinstance(item.get("instance_id"), str) or not item["instance_id"]:
            raise NetworkControlError("旧版防火墙允许规则备份格式无效")
        instance_ids.append(_ps_quote(item["instance_id"]))
    lines.append("$toEnable=@(" + ", ".join(instance_ids) + ")")
    lines += [
        "foreach($id in $toEnable){",
        "  try { $target=$rules | Where-Object { $_.InstanceID -eq $id }; if($target){ $target | Enable-NetFirewallRule -ErrorAction Stop } } catch { $warnings += '恢复出站允许规则 ' + $id + ' 失败: ' + $_.Exception.Message }",
        "}",
        "[pscustomobject]@{ok=($warnings.Count -eq 0); warnings=$warnings} | ConvertTo-Json -Compress -Depth 4",
    ]
    return "\n".join(lines)


class WindowsFirewallBackend:
    """只读诊断及旧版防火墙策略恢复；不再创建网络面板防火墙规则。"""

    def __init__(self, runner: Callable[[str, int], subprocess.CompletedProcess[str]] | None = None) -> None:
        self._runner = runner or self._run

    @staticmethod
    def _run(script: str, timeout: int = 90) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
             "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n" + script],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )

    def _call(self, script: str, timeout: int = 90) -> tuple[dict[str, Any], subprocess.CompletedProcess[str]]:
        proc = self._runner(script, timeout)
        raw = (proc.stdout or "").strip()
        if raw:
            raw = raw.lstrip("\ufeff")
        data: dict[str, Any] = {}
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    data = parsed
            except ValueError:
                data = {"raw": raw[-1000:]}
        if proc.returncode != 0:
            message = str(data.get("error") or data.get("raw") or (proc.stderr or proc.stdout or "").strip() or f"PowerShell 退出码 {proc.returncode}")
            return {"ok": False, "error": message[:800], "warnings": data.get("warnings") or []}, proc
        return data, proc

    def snapshot(self) -> dict[str, Any]:
        script = r"""
$persistent = @(Get-NetFirewallProfile)
$active = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
$rows = @()
foreach($p in $persistent){
  $a = $active | Where-Object { $_.Name -eq $p.Name } | Select-Object -First 1
  $rows += [pscustomobject]@{
    name = [string]$p.Name
    enabled = [bool]$p.Enabled
    default_outbound = if($a){ [string]$a.DefaultOutboundAction } else { 'Allow' }
    default_inbound = if($a){ [string]$a.DefaultInboundAction } else { 'Block' }
  }
}
$svc = Get-Service mpssvc -ErrorAction SilentlyContinue
[pscustomobject]@{ok=$true; service=if($svc){[string]$svc.Status}else{'missing'}; profiles=$rows} | ConvertTo-Json -Compress -Depth 5
"""
        data, _proc = self._call(script)
        if not data.get("ok"):
            return {"ok": False, "error": data.get("error") or "无法读取 Windows 防火墙状态"}
        return {"ok": True, "service": data.get("service", ""), "profiles": data.get("profiles") or []}

    def status(self) -> dict[str, Any]:
        snap = self.snapshot()
        if not snap.get("ok"):
            return snap
        script = r"""
$rules = @(Get-NetFirewallRule -DisplayName 'DreamAV-NetCtl-*' -ErrorAction SilentlyContinue | Select-Object DisplayName,Direction,Action,Enabled)
[pscustomobject]@{ok=$true; rules=$rules} | ConvertTo-Json -Compress -Depth 4
"""
        data, _proc = self._call(script)
        return {
            "ok": True,
            "service": snap.get("service", ""),
            "profiles": snap.get("profiles") or [],
            "rules": data.get("rules") or [],
            "rules_ok": bool(data.get("ok")),
            "error": data.get("error") or "",
        }

    def restore(self, originals: Iterable[dict[str, Any]], disabled_rules: Iterable[dict[str, Any]]) -> dict[str, Any]:
        script = build_restore_script(originals, disabled_rules)
        data, _proc = self._call(script, timeout=180)
        if not data.get("ok"):
            return {"ok": False, "error": data.get("error") or "恢复 Windows 防火墙配置失败",
                    "warnings": data.get("warnings") or []}
        return {"ok": True, "warnings": data.get("warnings") or []}


def _load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise NetworkControlError(f"不能读取已保存的网络策略，请检查状态文件：{exc}") from exc
    if not isinstance(value, dict):
        raise NetworkControlError("网络策略状态文件格式无效")
    return value


def _atomic_write(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(document, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        try:
            if temp.exists():
                temp.unlink()
        except OSError:
            pass


class NetworkControl:
    def __init__(
        self,
        state_path: Path | str | None = None,
        *,
        backend: WindowsFirewallBackend | Any | None = None,
        wfp_backend: Any | None = None,
        resolver: Callable[..., Any] | None = None,
    ) -> None:
        self.state_path = Path(state_path) if state_path else _default_state_path()
        self.backend = backend or WindowsFirewallBackend()
        self.wfp = wfp_backend or WfpPolicyBackend()
        self.resolver = resolver
        self._lock = threading.RLock()

    @contextmanager
    def _write_lock(self):
        with self._lock:
            if os.name != "nt":
                yield
                return
            import msvcrt

            # CLI and the GUI may operate on the same state file. Windows releases
            # the byte-range lock even if the owning process exits unexpectedly.
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            with self.state_path.with_suffix(".lock").open("a+b") as handle:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                yield

    @staticmethod
    def _legacy(state: dict[str, Any]) -> bool:
        return bool(state.get("original_profiles") or state.get("disabled_allow_rules") or
                    (state.get("backend") != WFP_BACKEND and state.get("active")))

    def _state(self) -> dict[str, Any]:
        value = _load_json(self.state_path)
        for key, kind in (("active", bool), ("policy", dict), ("original_profiles", list),
                          ("disabled_allow_rules", list), ("wfp", dict)):
            if key in value and not isinstance(value[key], kind):
                raise NetworkControlError(f"网络策略状态字段 {key} 格式无效")
        allowed = {"version", "active", "policy", "backend", "wfp", "rules", "applied_at",
                   "updated_at", "warnings", "original_profiles", "disabled_allow_rules"}
        unknown = set(value) - allowed
        if unknown:
            raise NetworkControlError("网络策略状态文件包含未知字段，拒绝自动修改")
        return {
            "active": bool(value.get("active")),
            "policy": value.get("policy") if isinstance(value.get("policy"), dict) else default_policy(),
            "original_profiles": value.get("original_profiles") if isinstance(value.get("original_profiles"), list) else [],
            "disabled_allow_rules": value.get("disabled_allow_rules") if isinstance(value.get("disabled_allow_rules"), list) else [],
            "wfp": value.get("wfp") if isinstance(value.get("wfp"), dict) else {},
            "applied_at": value.get("applied_at"),
            "updated_at": value.get("updated_at"),
            "rules": value.get("rules") if isinstance(value.get("rules"), list) else [],
            "backend": str(value.get("backend") or ""),
            "warnings": value.get("warnings") if isinstance(value.get("warnings"), list) else [],
        }

    def _save(self, state: dict[str, Any]) -> None:
        _atomic_write(self.state_path, state)

    def _audit(self, action: str, payload: dict[str, Any]) -> None:
        try:
            path = Path(DATA_DIR) / "logs" / "network_control_audit.jsonl"
            path.parent.mkdir(parents=True, exist_ok=True)
            row = {"ts": int(time.time()), "action": action, **payload}
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def status(self) -> dict[str, Any]:
        with self._lock:
            state = self._state()
            backend_status: dict[str, Any]
            try:
                backend_status = self.backend.status()
            except Exception as exc:  # noqa: BLE001
                backend_status = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            try:
                wfp_info = self.wfp.inspect()
            except Exception as exc:  # noqa: BLE001
                wfp_info = {"available": False, "ready": False, "capable": False,
                            "error": f"{type(exc).__name__}: {exc}",
                            "owned_rule_count": None, "owned_fingerprint": ""}
            active = bool(state.get("active"))
            policy = default_policy()
            policy_error = ""
            if active:
                try:
                    policy = validate_policy(state["policy"])
                except NetworkControlError as exc:
                    policy_error = str(exc)
            warnings = list(state.get("warnings") or [])
            saved_wfp = state.get("wfp") or {}
            expected_fp = str(saved_wfp.get("fingerprint") or "")
            legacy = self._legacy(state)
            enforced = bool(
                active and not legacy and not policy_error and wfp_info.get("available") and expected_fp
                and wfp_info.get("owned_fingerprint") == expected_fp
                and wfp_info.get("owned_rule_count") == saved_wfp.get("rule_count")
            )
            if legacy:
                warnings.append("仍有旧版 Windows 防火墙策略；请先恢复网络，再应用 WFP 策略")
            elif active and not enforced:
                reason = str(policy_error or wfp_info.get("error") or "WFP 规则表与已保存策略不一致")
                warnings.append("WFP 内核强制未生效：" + reason
                                + "。当前不能依赖 WFP 独立于 Windows 防火墙执行策略")
            orphans = not active and bool(wfp_info.get("owned_rule_count"))
            if orphans:
                warnings.append(
                    f"检测到 {int(wfp_info['owned_rule_count'])} 条未纳入当前策略的 DreamAVWfp "
                    "网络控制规则，可执行“关闭网络控制 / 恢复网络”清理"
                )
            if legacy and not backend_status.get("ok"):
                warnings.append("当前无法读取 Windows 防火墙状态：" + str(backend_status.get("error") or "未知"))
            wfp_view = dict(wfp_info)
            wfp_view.update({
                "enforced": enforced,
                "network_rule_count": int(wfp_info.get("owned_rule_count") or 0),
                "expected_rule_count": saved_wfp.get("rule_count") if active else 0,
            })
            return {
                "ok": True,
                "active": active,
                "policy": policy,
                "current": policy,
                "last_saved_policy": state.get("policy"),
                "rules": state.get("rules") or [],
                "rule_count": wfp_view["network_rule_count"] if wfp_info.get("owned_rule_count") is not None else None,
                "backend": "windows-firewall" if legacy else WFP_BACKEND,
                "legacy_firewall": legacy,
                "mode_labels": dict(MODE_LABELS),
                "firewall": backend_status,
                "wfp": wfp_view,
                "wfp_enforced": enforced,
                "degraded": bool(legacy or orphans or (active and not enforced)),
                "orphaned_wfp_rules": orphans,
                "warnings": list(dict.fromkeys(str(item) for item in warnings)),
                "applied_at": state.get("applied_at"),
                "updated_at": state.get("updated_at"),
                "paths": {"state": str(self.state_path)},
            }

    def preview(self, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            plan = build_plan(self._state()["policy"] if policy is None else policy,
                              resolver=self.resolver)
            plan["wfp"] = self.wfp.preview(plan)
            return {"ok": bool(plan["wfp"]["ok"]), "error": plan["wfp"].get("error", ""),
                    "plan": plan, "mode_labels": dict(MODE_LABELS)}
        except NetworkControlError as exc:
            return {"ok": False, "error": str(exc)}

    def apply(self, policy: dict[str, Any], *, dry_run: bool = False) -> dict[str, Any]:
        if dry_run:
            return {**self.preview(policy), "dry_run": True}
        with self._write_lock():
            return self._apply(policy, self._state())

    def _apply(self, policy: dict[str, Any], previous: dict[str, Any]) -> dict[str, Any]:
        if self._legacy(previous):
            return {"ok": False, "error": "请先恢复旧版 Windows 防火墙策略，再应用 WFP 策略"}
        try:
            plan = build_plan(policy, resolver=self.resolver)
        except NetworkControlError as exc:
            return {"ok": False, "error": str(exc), "warnings": []}
        checked = plan["policy"]
        warnings = list(plan["warnings"])
        wfp_result = self.wfp.apply(plan)
        if not wfp_result.get("ok"):
            return {"ok": False, "error": wfp_result["error"], "warnings": warnings}
        now = int(time.time())
        state = {"version": 2, "active": True, "policy": checked, "backend": WFP_BACKEND,
                 "wfp": {"fingerprint": wfp_result["fingerprint"], "rule_count": wfp_result["rule_count"]},
                 "rules": [rule["name"] for rule in wfp_result["rules"]],
                 "applied_at": now, "updated_at": now, "warnings": warnings}
        try:
            self._save(state)
        except OSError as exc:
            rollback = self.wfp.rollback(wfp_result)
            detail = "已恢复旧规则" if rollback["ok"] else f"{rollback['error']}；请在本地运行 network-control restore"
            return {"ok": False, "error": f"保存网络策略失败：{exc}；{detail}"}
        self._audit("apply", {"mode": checked["mode"], "wfp_rules": wfp_result["rule_count"]})
        plan["wfp"] = {"ok": True, "rules": wfp_result["rules"], "rule_count": wfp_result["rule_count"]}
        status = self.status()
        if not status["wfp_enforced"]:
            status.update(ok=False, error="策略已保存，但未能确认驱动规则已生效，请刷新状态或恢复网络")
        return {**status, "plan": plan}

    def disable(self, *, reason: str = "关闭网络控制", force: bool = False) -> dict[str, Any]:
        with self._write_lock():
            errors: list[str] = []
            warnings: list[str] = []
            try:
                state = self._state()
            except NetworkControlError as exc:
                state = None
                errors.append(f"{exc}；原状态文件仍保留")

            legacy = state is not None and self._legacy(state)
            legacy_ok = not legacy
            if legacy or (force and (state is None or not state["backend"])):
                try:
                    result = self.backend.restore(state["original_profiles"] if state else [],
                                                  state["disabled_allow_rules"] if state else [])
                    warnings.extend(result.get("warnings") or [])
                    legacy_ok = bool(result.get("ok") and not result.get("warnings"))
                    if not legacy_ok:
                        errors.append(str(result.get("error") or "未完整恢复旧版防火墙配置"))
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    errors.append(f"旧版防火墙恢复失败：{exc}")

            # Save disabled intent first. If the state is unwritable, still try to
            # free the network now, but report that startup could reapply it.
            if state is not None and legacy_ok and (state["active"] or legacy):
                try:
                    self._save({"version": 2, "active": False, "policy": state["policy"],
                                "backend": WFP_BACKEND, "updated_at": int(time.time())})
                except OSError as exc:
                    errors.append(f"无法保存关闭状态：{exc}；下次启动前请重试恢复")

            removed = {"ok": True, "removed": 0}
            if state is None or state["active"] or state.get("wfp") or force:
                removed = self.wfp.restore()
            if not removed.get("ok"):
                errors.append(str(removed.get("error") or "移除面板 WFP 规则失败"))
            self._audit("disable", {"reason": reason, "ok": not errors,
                                    "wfp_removed": removed.get("removed", 0)})
            if errors:
                return {"ok": False, "error": "；".join(errors), "warnings": warnings,
                        "wfp_removed": removed.get("removed", 0)}
            return {**self.status(), "wfp_removed": removed.get("removed", 0)}

    def reconcile(self) -> dict[str, Any]:
        """启动时重下发已保存的 WFP 策略；不自动迁移旧版防火墙配置。"""
        if not self.state_path.is_file():
            return {"ok": True, "reconciled": False}
        with self._write_lock():
            state = self._state()
            if not state.get("active") or self._legacy(state):
                return {"ok": True, "active": state["active"], "reconciled": False}
            saved = state.get("wfp") or {}
            expected = str(saved.get("fingerprint") or "")
            if (not re.fullmatch(r"[a-f0-9]{64}", expected) or
                    type(saved.get("rule_count")) is not int or saved["rule_count"] < 0):
                return {"ok": False, "reconciled": False, "error": "已保存的 WFP 策略缺少有效的核验记录"}
            info = self.wfp.inspect()
            if (info.get("available") and expected and info.get("owned_fingerprint") == expected
                    and info.get("owned_rule_count") == saved.get("rule_count")):
                return {"ok": True, "active": True, "reconciled": False,
                        "wfp_enforced": True, "reason": "WFP 规则已与保存的策略一致"}
            if not info.get("available"):
                return {"ok": False, "reconciled": False, "error": info.get("error") or "驱动未就绪"}
            if info.get("owned_rule_count") != 0 or saved["rule_count"] == 0:
                return {"ok": False, "reconciled": False,
                        "error": "驱动内的面板规则与保存记录不一致，请手动重新应用或恢复网络"}
            result = self._apply(state["policy"], state)
            return {**result, "reconciled": result["ok"]}
