"""SCL-D/1 与 SCL-D/2 原生发现（UDP 47101）。

SandboxCatch agent 在 UDP 47101 上广播/多播签名公告；DreamAV 发送 probe，
只接受持有同一令牌的 agent。SCL-D/2 额外带 ``boot`` + 严格递增 ``seq``，
重复/旧公告会被丢弃；``state=bye`` 表示正常退出。

实现是只读浏览（browse）模式：不发送公告，令牌只参与 HMAC 校验，不上线。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import socket
import struct
import time
from collections.abc import Iterable
from typing import Any

from .scl import normalize_token

DISCOVERY_GROUP = "239.255.83.67"
DISCOVERY_PORT = 47101
MAX_DATAGRAM = 8 * 1024
MAX_AGENTS = 64
MAX_SEQUENCE = 281474976710655
CLOCK_SKEW_MS = 120_000
_TTL_S = 12.0

_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class DiscoveryError(RuntimeError):
    """发现 socket 或公告校验错误。"""


def _canonical_json(message: dict[str, Any]) -> bytes:
    # QJsonObject 按键排序后 compact 序列化；Python 用 sort_keys 对齐。
    return json.dumps(message, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _proof(token: str, message: dict[str, Any]) -> str:
    return hmac.new(token.encode(), _canonical_json(message), hashlib.sha256).hexdigest()


def _bounded_text(value: Any, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        return ""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return ""
    return value


def verify_announcement(message: dict[str, Any], token: str, *,
                        now_ms: int | None = None) -> dict[str, Any]:
    """校验一条 SCL-D 公告，返回规范化 agent 记录；失败抛 DiscoveryError。"""
    token = normalize_token(token)
    if not isinstance(message, dict):
        raise DiscoveryError("公告不是 JSON 对象")
    protocol = message.get("scl")
    if isinstance(protocol, bool) or not isinstance(protocol, (int, float)) \
            or float(protocol) != int(protocol) or int(protocol) not in (1, 2):
        raise DiscoveryError("发现协议版本不受支持")
    protocol = int(protocol)
    if message.get("kind") != "announce":
        raise DiscoveryError("不是发现公告")
    current = protocol == 2
    boot = ""
    sequence = 0
    state = "alive"
    if current:
        boot = str(message.get("boot") or "")
        if not _HEX32.match(boot):
            raise DiscoveryError("公告 boot id 无效")
        raw_sequence = message.get("seq")
        if isinstance(raw_sequence, bool) or not isinstance(raw_sequence, (int, float)):
            raise DiscoveryError("公告缺少 seq")
        if float(raw_sequence) != int(raw_sequence) or not 1 <= int(raw_sequence) <= MAX_SEQUENCE:
            raise DiscoveryError("公告 seq 无效")
        sequence = int(raw_sequence)
        state = str(message.get("state") or "alive")
        if state not in ("alive", "bye"):
            raise DiscoveryError("公告 state 无效")
    nonce = str(message.get("nonce") or "")
    if not _HEX32.match(nonce):
        raise DiscoveryError("公告 nonce 无效")
    reply_to = message.get("replyTo")
    if reply_to is not None and not _HEX32.match(str(reply_to)):
        raise DiscoveryError("公告 replyTo 无效")
    sent_at = message.get("sentAt")
    if isinstance(sent_at, bool) or not isinstance(sent_at, (int, float)):
        raise DiscoveryError("公告缺少 sentAt")
    sent_at = int(sent_at)
    now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if sent_at <= 0 or abs(now - sent_at) > CLOCK_SKEW_MS:
        raise DiscoveryError("公告时间戳超出可接受范围")
    agent_id = str(message.get("agentId") or "")
    if not _HEX32.match(agent_id):
        raise DiscoveryError("公告 agentId 无效")
    name = _bounded_text(message.get("name"), 128)
    version = _bounded_text(message.get("version"), 64)
    role = _bounded_text(message.get("role"), 64)
    if not name or not version or not role:
        raise DiscoveryError("公告名称/版本/角色无效")
    port = message.get("port")
    if isinstance(port, bool) or not isinstance(port, (int, float)) \
            or float(port) != int(port) or not 1 <= int(port) <= 65535:
        raise DiscoveryError("公告服务端口无效")
    port = int(port)
    service_host = ""
    if message.get("serviceHost") is not None:
        service_host = str(message.get("serviceHost") or "")
        try:
            socket.inet_aton(service_host)
        except OSError as exc:
            raise DiscoveryError("公告 serviceHost 无效") from exc
    capabilities = message.get("capabilities")
    if capabilities is not None and not isinstance(capabilities, dict):
        raise DiscoveryError("公告 capabilities 无效")
    proof = str(message.get("proof") or "").lower()
    if not _HEX64.match(proof):
        raise DiscoveryError("公告缺少 proof")
    unsigned = dict(message)
    unsigned.pop("proof", None)
    expected = _proof(token, unsigned)
    if not hmac.compare_digest(expected, proof):
        raise DiscoveryError("公告 proof 与令牌不匹配")
    return {
        "agentId": agent_id,
        "boot": boot,
        "sequence": sequence,
        "state": state,
        "name": name,
        "version": version,
        "role": role,
        "port": port,
        "serviceHost": service_host,
        "capabilities": capabilities or {},
        "sentAt": sent_at,
    }


def _broadcast_targets(port: int) -> list[tuple[str, int]]:
    targets: list[tuple[str, int]] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            host = info[4][0]
            if host and host not in ("127.0.0.1", "0.0.0.0"):
                octets = host.split(".")
                if len(octets) == 4:
                    targets.append((".".join(octets[:3] + ["255"]), port))
    except OSError:
        pass
    targets.extend([("255.255.255.255", port), ("127.0.0.1", port)])
    return targets


def _probe_packet() -> dict[str, Any]:
    return {
        "scl": 2,
        "kind": "probe",
        "nonce": secrets.token_hex(16),
        "sentAt": int(time.time() * 1000),
        "host": socket.gethostname()[:128],
    }


def discover_agents(token: str, *, timeout_s: float = 6.0,
                    discovery_port: int = DISCOVERY_PORT,
                    targets: Iterable[str] | None = None) -> list[dict[str, Any]]:
    """发送 probe 并收集/校验公告，返回去重后的 agent 列表。

    ``targets`` 可传 ``"host"`` 或 ``"host:port"``，用于跨网段/指定主机；
    默认发往 SCL-D 多播组、各网卡广播地址、255.255.255.255 和 127.0.0.1。
    """
    token = normalize_token(token)
    port = int(discovery_port or DISCOVERY_PORT)
    if not 1 <= port <= 65535:
        raise DiscoveryError("发现端口无效")
    timeout = max(0.5, float(timeout_s))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except OSError:
            pass
        try:
            sock.bind(("", port))
        except OSError as exc:
            raise DiscoveryError(f"无法监听 UDP {port}：{exc}") from exc
        try:
            group = socket.inet_aton(DISCOVERY_GROUP)
            mreq = struct.pack("4s4s", group, socket.inet_aton("0.0.0.0"))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except OSError:
            pass  # 多播加入失败时仍可用广播/本地探测
        destinations: list[tuple[str, int]] = []
        if targets:
            for raw in targets:
                text = str(raw).strip()
                if not text:
                    continue
                host, _, raw_port = text.rpartition(":")
                if not host:
                    host, raw_port = text, str(port)
                try:
                    destinations.append((host, int(raw_port or port)))
                except ValueError:
                    continue
        else:
            destinations.append((DISCOVERY_GROUP, port))
            destinations.extend(_broadcast_targets(port))
        packet = _probe_packet()
        raw = json.dumps(packet, ensure_ascii=False, separators=(",", ":")).encode()
        sent_any = False
        for host, target_port in destinations:
            try:
                sock.sendto(raw, (host, target_port))
                sent_any = True
            except OSError:
                continue
        if not sent_any:
            raise DiscoveryError("没有可发送的发现目标")
        deadlines = [time.monotonic() + 0.25]
        # 广播/多播可能丢包：在超时窗口内重复 probe 两次。
        for extra in (0.8, 1.8):
            if extra < timeout:
                deadlines.append(time.monotonic() + extra)
        stop_at = time.monotonic() + timeout
        sock.settimeout(0.25)
        agents: dict[str, dict[str, Any]] = {}
        sequences: dict[str, tuple[str, int]] = {}
        while time.monotonic() < stop_at:
            now = time.monotonic()
            while deadlines and now >= deadlines[0]:
                offset = deadlines.pop(0)
                wake = max(0.0, offset - now)
                if wake:
                    time.sleep(min(wake, 0.5))
                for host, target_port in destinations:
                    try:
                        sock.sendto(raw, (host, target_port))
                    except OSError:
                        continue
            try:
                data, sender = sock.recvfrom(MAX_DATAGRAM)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(data) > MAX_DATAGRAM:
                continue
            try:
                message = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(message, dict) or message.get("kind") != "announce":
                continue
            try:
                agent = verify_announcement(message, token)
            except DiscoveryError:
                continue
            agent_id = agent["agentId"]
            if agent["state"] == "bye":
                agents.pop(agent_id, None)
                sequences.pop(agent_id, None)
                continue
            previous = sequences.get(agent_id)
            if previous is not None:
                if previous[0] == agent["boot"] and agent["sequence"] <= previous[1]:
                    continue  # 重复/旧公告
            sequences[agent_id] = (agent["boot"], agent["sequence"])
            agent["host"] = agent["serviceHost"] or sender[0]
            agent["verified"] = True
            agent["lastSeen"] = time.time()
            agent["source"] = "scl-d/2" if message.get("scl") == 2 else "scl-d/1"
            agents[agent_id] = agent
        return sorted(agents.values(), key=lambda item: (item["name"].lower(), item["host"]))
    finally:
        sock.close()
