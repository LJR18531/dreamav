"""DreamAVWfp 网络控制强制层。

把网络面板生成的规则翻译为 DreamAVWfp 内核规则：

- 显式 BLOCK 仍优先于所有放行（包括 Guard 临时封禁的 IP）；
- PERMIT 只结束本驱动自己的规则扫描并返回 CONTINUE，不越过 Windows 防火墙
  或其他 WFP 提供程序的阻止决定；
- ``MATCH_ALL BLOCK`` 实现面板默认拒绝，只能被面板的 PERMIT 跳过。
  规则由独立的 WFP callout 执行，不随 Windows 防火墙配置文件关闭而删除；
- IP/CIDR 通过 ``PREFIXED`` 前缀匹配；域名由后台周期重解析，``LocalSubnet``
  由后台在网络切换后重算并只在规则指纹变化时重下发；
- 无程序/端口限制的规则保留 ``ANY`` 协议（不再拆成 TCP+UDP）：ALE 授权层覆盖
  所有协议的新建流，通道层逐包 callout 执行显式地址/协议/端口 BLOCK，并在该
  方向没有程序级 PERMIT 时逐包执行默认拒绝（含 ICMP/GRE 等非 TCP/UDP 协议）；
- 显式面板 BLOCK 对回环同样生效，阻止被阻断的程序经本机代理转发；无选择条件的
  默认拒绝仍保留回环以维持 Windows 本地 IPC（RPC/LSP）；
- 替换规则表后驱动重新评估已跟踪的 TCP 流，首条命中 BLOCK 的流立即追断；
- 规则带独立标志和固定编号段，和 Guard 的临时 IP 封禁共存。

驱动 1.9.0（ABI 2，能力位 ``DREAMAV_WFP_CAP_POLICY`` +
``DREAMAV_WFP_CAP_PACKET_FILTER`` + ``DREAMAV_WFP_CAP_POLICY_EVICT``）支持上述
语义。旧驱动或未加载驱动时，apply 返回失败，不会静默退化成仅 Windows 防火墙。
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import threading
from collections.abc import Callable, Iterable
from typing import Any

from . import wfp_client as abi

NETCTL_RULE_PREFIX = "DreamAV-NetCtl-"
REQUIRED_DRIVER = abi.POLICY_DRIVER_VERSION
_POLICY_CAPABILITIES = ("default_deny", "packet_filter", "policy_eviction")


class WfpPolicyError(RuntimeError):
    """WFP 策略翻译、驱动交互或校验失败。"""


def row_id(row: bytes) -> int:
    if len(row) != abi.RULE.size:
        raise WfpPolicyError("WFP 规则记录长度无效")
    return int(abi.RULE.unpack(row)[1])


def is_netctl_row(row: bytes) -> bool:
    """根据 ABI 所有权标志识别规则，不依赖可重复的显示名称。"""
    if len(row) != abi.RULE.size:
        return False
    parts = abi.RULE.unpack(row)
    rid = int(parts[1])
    return abi.NETWORK_ID_START <= rid < abi.NETWORK_ID_LIMIT and bool(parts[3] & abi.NETWORK_POLICY)


def fingerprint_rows(rows: Iterable[bytes]) -> str:
    return hashlib.sha256(b"".join(sorted(bytes(row) for row in rows))).hexdigest()


def split_owned(rows: Iterable[bytes]) -> tuple[list[bytes], list[bytes]]:
    owned: list[bytes] = []
    retained: list[bytes] = []
    for row in rows:
        (owned if is_netctl_row(row) else retained).append(bytes(row))
    return owned, retained


def _describe(entry: dict[str, Any]) -> dict[str, Any]:
    result = {
        "name": str(entry.get("name") or ""),
        "direction": "出站" if entry.get("direction") == "outbound" else "入站",
        "action": "阻止" if entry.get("action") == "Block" else "放行",
    }
    for key in ("program", "remote_address", "protocol", "local_port", "remote_port"):
        value = entry.get(key)
        if value not in (None, "", 0):
            result[key] = value
    if entry.get("match_all"):
        result["match_all"] = True
    if entry.get("packet_default"):
        result["packet_default"] = True
    return result


def _missing_policy_capabilities(version: dict[str, Any]) -> list[str]:
    capabilities = version.get("capabilities")
    if not isinstance(capabilities, dict):
        capabilities = {}
    return [name for name in _POLICY_CAPABILITIES if not capabilities.get(name)]


def _subnet_list(values: Iterable[str] | None) -> list[str]:
    networks: list[str] = []
    for value in values or []:
        try:
            network = ipaddress.ip_network(str(value), strict=False)
        except ValueError as exc:
            raise WfpPolicyError(f"本机局域网网段无效：{value}") from exc
        if network.prefixlen == 0:
            continue
        text = str(network)
        if text not in networks:
            networks.append(text)
    return networks


def build_netctl_rows(
    plan: dict[str, Any],
    *,
    local_subnets: Iterable[str] | None = None,
) -> tuple[list[bytes], list[dict[str, Any]]]:
    """将网络面板规则计划翻译为 WFP 规则，不访问驱动。"""
    subnets = _subnet_list(local_subnets)
    rows: list[bytes] = []
    entries: list[dict[str, Any]] = []
    next_id = abi.NETWORK_ID_START
    broad_blocks = set()

    # Packet-layer enforcement cannot distinguish a program-scoped PERMIT.
    # Only mark default-deny for per-packet evaluation when that direction has
    # no program-based allow rule; ALE still enforces the app-aware default.
    program_permits: set[str] = set()
    for fire_rule in plan.get("rules") or []:
        if (isinstance(fire_rule, dict) and str(fire_rule.get("action") or "") == "Allow"
                and str(fire_rule.get("program") or "")):
            program_permits.add(str(fire_rule.get("direction") or "").lower())

    def add(fields: dict[str, Any], entry: dict[str, Any]) -> None:
        nonlocal next_id
        if next_id >= abi.NETWORK_ID_LIMIT:
            raise WfpPolicyError("WFP 网络控制规则数量超过保留编号段")
        try:
            row = abi.pack_rule(next_id, network_policy=True, **fields)
        except (OSError, ValueError, TypeError) as exc:
            raise WfpPolicyError(f"无法生成 WFP 规则「{entry.get('name', '')}」：{exc}") from exc
        rows.append(row)
        entries.append(_describe(entry))
        next_id += 1
        if fields.get("match_all") and not fields.get("family"):
            broad_blocks.add((fields["direction"], fields.get("protocol", "ANY")))

    for fire_rule in plan.get("rules") or []:
        if not isinstance(fire_rule, dict):
            raise WfpPolicyError("网络控制规则计划格式无效")
        name = str(fire_rule.get("name") or "")
        if not name.startswith(NETCTL_RULE_PREFIX):
            raise WfpPolicyError(f"规则名称缺少 DreamAV 网络控制前缀：{name}")
        direction = str(fire_rule.get("direction") or "").lower()
        if direction not in ("outbound", "inbound"):
            raise WfpPolicyError(f"规则方向无效：{name}")
        firewall_action = str(fire_rule.get("action") or "")
        action = {"Allow": "PERMIT", "Block": "BLOCK"}.get(firewall_action)
        if action is None:
            raise WfpPolicyError(f"规则动作无效：{name}")
        program = str(fire_rule.get("program") or "")
        remote_address = str(fire_rule.get("remote_address") or "")
        protocol = str(fire_rule.get("protocol") or "ANY").strip().upper()
        local_port = fire_rule.get("local_port") or 0
        remote_port = fire_rule.get("remote_port") or 0
        try:
            protocol_code = abi.protocol_number(protocol)
        except ValueError as exc:
            raise WfpPolicyError(f"WFP 规则不支持协议 {protocol}：{name}") from exc
        try:
            local_port = int(local_port) if local_port else 0
            remote_port = int(remote_port) if remote_port else 0
        except (TypeError, ValueError) as exc:
            raise WfpPolicyError(f"规则端口无效：{name}") from exc
        if (local_port or remote_port) and protocol_code not in (6, 17):
            raise WfpPolicyError(f"端口规则必须指定 TCP 或 UDP：{name}")
        # An unconstrained protocol selector is emitted as one ANY rule and is
        # enforced for every IP protocol (ALE for new flows, transport packet
        # layers for every packet where no app/PID selector is involved).
        protocols = (protocol,)
        base_entry: dict[str, Any] = {
            "name": name, "direction": direction, "action": firewall_action,
            "program": program, "remote_address": remote_address,
            "protocol": protocol if protocol_code != 0 else "",
            "local_port": local_port, "remote_port": remote_port,
        }
        common: dict[str, Any] = {"direction": direction, "action": action, "name": name,
                                  "family": fire_rule.get("family", 0)}
        if remote_address == "LocalSubnet":
            if not subnets:
                raise WfpPolicyError("仅局域网模式需要本机局域网网段，但没有枚举到可用网段")
            for subnet in subnets:
                fields = {**common, "remote_address": subnet,
                          "protocol": protocol, "local_port": local_port,
                          "remote_port": remote_port}
                if program:
                    fields["program"] = program
                add(fields, {**base_entry, "remote_address": subnet})
            continue
        has_selector = bool(program or remote_address or local_port or remote_port)
        if action == "BLOCK" and not has_selector:
            # 无选择条件的阻断在驱动中属于默认拒绝组；无程序级放行时同样
            # 下发逐包默认拒绝标记，避免显式 Block All 绕过传输层逐包过滤。
            packet_default = direction not in program_permits
            add({**common, "match_all": True, "protocol": "ANY",
                 "packet_default": packet_default},
                {**base_entry, "match_all": True, "packet_default": packet_default})
            continue
        for selected_protocol in protocols:
            fields = {**common, "remote_address": remote_address, "protocol": selected_protocol,
                      "local_port": local_port, "remote_port": remote_port}
            if program:
                fields["program"] = program
            add(fields, {**base_entry})

    defaults = set(plan.get("default_deny") or ())
    for direction, suffix in (("outbound", "Out"), ("inbound", "In")):
        if direction in defaults:
            if (direction, "ANY") in broad_blocks:
                continue
            packet_default = direction not in program_permits
            name = NETCTL_RULE_PREFIX + f"Default-Deny-{suffix}-ALL"
            add({"direction": direction, "action": "BLOCK", "match_all": True,
                 "protocol": "ANY", "packet_default": packet_default, "name": name},
                {"name": name, "direction": direction, "action": "Block",
                 "match_all": True, "packet_default": packet_default})
    return rows, entries


def _subnets_from_interfaces(interfaces: Iterable[tuple[str, Iterable[tuple[int, str, str]]]]) -> list[str]:
    networks: list[str] = []
    af_inet = int(socket.AF_INET)
    af_inet6 = int(socket.AF_INET6)
    for _name, addresses in interfaces:
        for family, address, netmask in addresses:
            try:
                family_num = int(family)
            except (TypeError, ValueError):
                continue
            if family_num not in (af_inet, af_inet6):
                continue
            text = str(address or "").split("%", 1)[0].strip()
            mask = str(netmask or "").strip()
            if not text or not mask:
                continue
            if mask.isdigit():
                mask = str(int(mask))
            try:
                interface = ipaddress.ip_interface(f"{text}/{mask}")
            except ValueError:
                continue
            ip = interface.ip
            if (family_num == af_inet and ip.version != 4) or (
                    family_num == af_inet6 and ip.version != 6):
                continue
            network = interface.network
            if network.prefixlen in (0, network.max_prefixlen) or (
                    ip.is_loopback or ip.is_unspecified or ip.is_multicast):
                continue
            if ip.version == 6 and getattr(ip, "ipv4_mapped", None) is not None:
                continue
            value = str(network)
            if value not in networks:
                networks.append(value)
    return sorted(networks)


_IPV6_PREFIX_CACHE: dict[tuple[str, ...], list[str]] = {}
_IPV6_PREFIX_LOCK = threading.Lock()
_NETIP_SCRIPT = r"""
$ErrorActionPreference='Stop'
$connected=@(Get-NetIPInterface | Where-Object ConnectionState -eq Connected |
    ForEach-Object { "$($_.InterfaceIndex)/$($_.AddressFamily)" })
$rows=@(Get-NetIPAddress -AddressFamily IPv4,IPv6 | Where-Object {
    $_.AddressState -eq 'Preferred' -and $connected -contains "$($_.InterfaceIndex)/$($_.AddressFamily)"
} | Select-Object IPAddress,PrefixLength)
@{rows=$rows} | ConvertTo-Json -Compress -Depth 4
"""


def _enumerate_windows_netip() -> list[tuple[str, int]]:
    """Read connected interface IPv4/IPv6 addresses with their prefix lengths."""
    if os.name != "nt":
        raise WfpPolicyError("只能从 Windows 网络接口枚举局域网网段")
    executable = shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"
    try:
        proc = subprocess.run(
            [executable, "-NoProfile", "-NonInteractive", "-Command", _NETIP_SCRIPT],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WfpPolicyError(f"无法枚举本机局域网网段：{exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip() or f"退出码 {proc.returncode}"
        raise WfpPolicyError(f"无法枚举本机局域网网段：{detail[:300]}")
    try:
        data = json.loads((proc.stdout or "{}").lstrip("\ufeff"))
    except ValueError as exc:
        raise WfpPolicyError("枚举本机局域网网段的输出无效") from exc
    items = data.get("rows") if isinstance(data, dict) else None
    if isinstance(items, dict):
        items = [items]
    if not isinstance(items, list):
        items = []
    rows: list[tuple[str, int]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        address = str(item.get("IPAddress") or "").split("%", 1)[0].strip()
        try:
            prefix = int(item.get("PrefixLength"))
        except (TypeError, ValueError):
            continue
        if not address or not 0 <= prefix <= 128:
            continue
        rows.append((address, prefix))
    return rows


def _ipv6_subnets_for(addresses: Iterable[str]) -> list[str]:
    """Resolve IPv6 on-link prefixes; psutil on Windows returns IPv6 netmask=None."""
    key = tuple(sorted({str(item).split("%", 1)[0] for item in addresses if item}))
    if not key:
        return []
    with _IPV6_PREFIX_LOCK:
        cached = _IPV6_PREFIX_CACHE.get(key)
        if cached is not None:
            return list(cached)
    try:
        rows = _enumerate_windows_netip()
    except WfpPolicyError:
        return []
    interfaces: list[tuple[str, list[tuple[int, str, str]]]] = [
        ("ps", [(int(socket.AF_INET6), addr, str(prefix))])
        for addr, prefix in rows if ":" in addr
    ]
    found = _subnets_from_interfaces(interfaces)
    with _IPV6_PREFIX_LOCK:
        if len(_IPV6_PREFIX_CACHE) >= 32:
            _IPV6_PREFIX_CACHE.clear()
        _IPV6_PREFIX_CACHE[key] = list(found)
    return found


def system_local_subnets() -> list[str]:
    """只读采样从已连接接口推导的网段（含虚拟接口与 IPv6 局域网）。"""
    if os.name != "nt":
        raise WfpPolicyError("只能从 Windows 网络接口枚举局域网网段")
    try:
        import psutil

        stats = psutil.net_if_stats()
        rows: list[tuple[str, list[tuple[int, str, str]]]] = []
        missing_ipv6: set[str] = set()
        for name, addresses in psutil.net_if_addrs().items():
            status = stats.get(name)
            if status is None or not status.isup:
                continue
            entries: list[tuple[int, str, str]] = []
            for item in addresses:
                family = int(item.family)
                if family not in (int(socket.AF_INET), int(socket.AF_INET6)):
                    continue
                address = str(item.address or "")
                netmask = str(item.netmask or "")
                entries.append((family, address, netmask))
                if family == int(socket.AF_INET6) and not netmask:
                    bare = address.split("%", 1)[0].strip()
                    try:
                        ip = ipaddress.ip_address(bare)
                    except ValueError:
                        continue
                    if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or
                            getattr(ip, "ipv4_mapped", None) is not None):
                        missing_ipv6.add(bare)
            rows.append((name, entries))
        result = _subnets_from_interfaces(rows)
        if missing_ipv6:
            for network in _ipv6_subnets_for(missing_ipv6):
                if network not in result:
                    result.append(network)
            result.sort()
        return result
    except ImportError:
        pass
    except Exception:
        pass
    parsed = _enumerate_windows_netip()
    fallback_rows: list[tuple[str, list[tuple[int, str, str]]]] = []
    for address, prefix in parsed:
        family = int(socket.AF_INET6) if ":" in address else int(socket.AF_INET)
        fallback_rows.append(("ps", [(family, address, str(prefix))]))
    return _subnets_from_interfaces(fallback_rows)


class WfpPolicyBackend:
    """驱动规则表的网络控制所有者；保留非网络控制（Guard）规则。"""

    def __init__(
        self,
        *,
        client_factory: Callable[..., Any] | None = None,
        status_func: Callable[[], dict[str, Any]] | None = None,
        subnet_provider: Callable[[], Iterable[str]] | None = None,
    ) -> None:
        self._client_factory = client_factory or abi.WfpClient
        self._status_func = status_func or abi.driver_status
        self._subnet_provider = subnet_provider or system_local_subnets

    def _rows(self, plan: dict[str, Any]) -> tuple[list[bytes], list[dict[str, Any]], list[str]]:
        needs_subnets = any(
            isinstance(rule, dict) and rule.get("remote_address") == "LocalSubnet"
            for rule in (plan.get("rules") or [])
        )
        subnets: list[str] = []
        if needs_subnets:
            try:
                reported = self._subnet_provider()
            except WfpPolicyError:
                raise
            except Exception as exc:
                raise WfpPolicyError(f"无法枚举本机局域网网段：{exc}") from exc
            subnets = _subnet_list(reported)
        rows, entries = build_netctl_rows(plan, local_subnets=subnets)
        return rows, entries, subnets

    def plan_fingerprint(self, plan: dict[str, Any]) -> str:
        """Return the driver-row fingerprint for a plan without writing rules."""
        rows, _entries, _subnets = self._rows(plan)
        return fingerprint_rows(rows)

    def preview(self, plan: dict[str, Any]) -> dict[str, Any]:
        try:
            rows, entries, subnets = self._rows(plan)
        except WfpPolicyError as exc:
            return {"ok": False, "error": str(exc), "rules": [], "rule_count": 0,
                    "required_driver": REQUIRED_DRIVER, "required_abi": abi.ABI}
        return {"ok": True, "rules": entries, "rule_count": len(rows),
                "required_driver": REQUIRED_DRIVER, "required_abi": abi.ABI,
                "selected_networks": subnets}

    def inspect(self) -> dict[str, Any]:
        try:
            info = dict(self._status_func())
        except Exception as exc:  # noqa: BLE001
            info = {"loaded": None, "ready": False, "error": f"{type(exc).__name__}: {exc}"}
        capabilities = info.get("capabilities")
        if not isinstance(capabilities, dict):
            capabilities = {}
        ready = bool(info.get("ready"))
        missing = _missing_policy_capabilities(info)
        capable = not missing
        result: dict[str, Any] = {
            "loaded": info.get("loaded"),
            "ready": ready,
            "capable": capable,
            "missing_capabilities": missing,
            "version": info.get("version"),
            "abi": info.get("abi"),
            "engine_status": info.get("engine_status"),
            "generation": None,
            "rule_count": None,
            "owned_rule_count": None,
            "owned_fingerprint": "",
            "error": str(info.get("error") or ""),
        }
        if ready:
            try:
                with self._client_factory() as client:
                    generation, rows = client.rules()
                owned, _retained = split_owned(rows)
                result.update({
                    "generation": int(generation),
                    "rule_count": len(rows),
                    "owned_rule_count": len(owned),
                    "owned_fingerprint": fingerprint_rows(owned),
                })
            except Exception as exc:  # noqa: BLE001
                result["error"] = f"WFP 规则读取失败：{exc}"
        if ready and not capable:
            result["error"] = (
                f"DreamAVWfp {info.get('version') or '旧版本'} 缺少网络控制能力"
                f"（{', '.join(missing)}），需要 {REQUIRED_DRIVER} 或更高版本"
            )
        elif not ready and not result["error"]:
            result["error"] = "DreamAVWfp 驱动未就绪"
        result["available"] = bool(ready and capable and not result.get("error"))
        return result

    def apply(self, plan: dict[str, Any]) -> dict[str, Any]:
        try:
            rows, entries, _subnets = self._rows(plan)
            with self._client_factory(write=True) as client:
                version = client.version()
                if not version.get("ready"):
                    return {"ok": False, "error": "DreamAVWfp 未就绪："
                            + str(version.get("engine_status") or "未知状态")}
                missing = _missing_policy_capabilities(version)
                if missing:
                    return {"ok": False, "error":
                            f"DreamAVWfp {version.get('version') or '旧版本'} 缺少网络控制能力"
                            f"（{', '.join(missing)}），需要 {REQUIRED_DRIVER} 或更高版本，"
                            "才能逐包覆盖全部协议、追断既有连接并阻止回环绕过"}
                previous = self._replace_owned(client, rows)
                return {
                    "ok": True,
                    "rule_count": len(rows),
                    "fingerprint": fingerprint_rows(rows),
                    "rules": entries,
                    "_previous_owned": previous,
                }
        except (OSError, ValueError, WfpPolicyError) as exc:
            return {"ok": False, "error": f"应用 DreamAVWfp 内核规则失败：{exc}"}

    def rollback(self, result: dict[str, Any]) -> dict[str, Any]:
        previous = list(result.get("_previous_owned") or [])
        try:
            with self._client_factory(write=True) as client:
                for attempt in range(3):
                    generation, existing = client.rules()
                    owned, retained = split_owned(existing)
                    current = fingerprint_rows(owned)
                    if current == fingerprint_rows(previous):
                        return {"ok": True}
                    if current != result["fingerprint"]:
                        raise WfpPolicyError("网络控制规则已被另一操作修改，拒绝覆盖")
                    if len(retained) + len(previous) > abi.MAX_RULES:
                        raise WfpPolicyError("恢复旧网络控制规则会超过 WFP 规则总数上限")
                    try:
                        client.set_rules([*retained, *previous], generation)
                        break
                    except OSError as exc:
                        if getattr(exc, "winerror", None) != abi.ERROR_REVISION_MISMATCH or attempt == 2:
                            raise
            return {"ok": True}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"回滚 DreamAVWfp 内核规则失败：{exc}"}

    @staticmethod
    def _replace_owned(client: Any, rows: list[bytes], *, expected: str | None = None) -> list[bytes]:
        # CAS retries start from a fresh snapshot so concurrent Guard updates survive.
        ids = {row_id(row) for row in rows}
        for attempt in range(3):
            generation, existing = client.rules()
            owned, retained = split_owned(existing)
            if fingerprint_rows(owned) == fingerprint_rows(rows):
                return owned
            if expected is not None and fingerprint_rows(owned) != expected:
                raise WfpPolicyError("网络控制规则已被另一操作修改，拒绝覆盖")
            if len(retained) + len(rows) > abi.MAX_RULES:
                raise WfpPolicyError(f"WFP 规则总数将超过上限 {abi.MAX_RULES}")
            if ids.intersection(row_id(row) for row in retained):
                raise WfpPolicyError("现有诊断规则占用网络控制保留编号；请先移除该诊断规则")
            try:
                client.set_rules([*retained, *rows], generation)
            except OSError as exc:
                if getattr(exc, "winerror", None) != abi.ERROR_REVISION_MISMATCH or attempt == 2:
                    raise
                continue
            return owned
        raise AssertionError("unreachable")

    def restore(self) -> dict[str, Any]:
        try:
            with self._client_factory(write=True) as client:
                owned = self._replace_owned(client, [])
                if not owned:
                    return {"ok": True, "removed": 0}
                _new_generation, after = client.rules()
                remaining, _retained = split_owned(after)
                if remaining:
                    return {"ok": False, "error": f"仍有 {len(remaining)} 条 DreamAV 网络控制 WFP 规则未移除"}
                return {"ok": True, "removed": len(owned), "total_rules": len(after)}
        except OSError as exc:
            if getattr(exc, "winerror", None) in (2, 3):
                # 驱动未加载/设备不存在，易失规则表并不存在。
                return {"ok": True, "removed": 0, "total_rules": 0, "skipped": True}
            return {"ok": False, "error": f"移除 DreamAVWfp 网络控制规则失败：{exc}"}
        except (ValueError, WfpPolicyError) as exc:
            return {"ok": False, "error": f"移除 DreamAVWfp 网络控制规则失败：{exc}"}
