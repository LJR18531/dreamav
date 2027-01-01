"""网络内容抓取、加密流量检测、Web 排除项编辑、高启发范围、0 日/自动化攻击与引擎加速策略。

全部为 DreamAV 原创用户态实现；不依赖任何第三方抓包工具或安全厂商代码。
"""

from __future__ import annotations

import base64
import fnmatch
import html
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, unquote, urlparse

from .protection_policies import DEFAULT_PROTECTED_EXTENSIONS  # noqa: F401  (re-export convenience)

# ---------------------------------------------------------------------------
# 通用小工具
# ---------------------------------------------------------------------------


def _now() -> float:
    return time.time()


def _iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(float(ts if ts is not None else _now())).strftime("%Y-%m-%d %H:%M:%S")


def _text(value: Any, limit: int = 1024) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit]


def _atomic_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def _read_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return json.loads(json.dumps(default, ensure_ascii=False))
    if not isinstance(value, dict):
        return json.loads(json.dumps(default, ensure_ascii=False))
    out = json.loads(json.dumps(default, ensure_ascii=False))
    out.update(value)
    return out


class _Persistent:
    def __init__(self, path: Path | str, defaults: dict[str, Any]) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self.defaults = defaults
        self.data = _read_json(self.path, defaults)

    def save(self) -> None:
        try:
            _atomic_json(self.path, self.data)
        except OSError:
            pass

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self.data, ensure_ascii=False))

    def mutate(self, fn: Callable[[dict[str, Any]], Any]) -> Any:
        with self._lock:
            result = fn(self.data)
            self.save()
            return result


# ===========================================================================
# 1. 流量内容抓取（HTTP/DNS/TLS-SNI 元数据与有界正文预览）
# ===========================================================================

_HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE"}
_TRAFFIC_FLAG_TEXT = {
    "credential_exposure": "明文凭据外泄",
    "cookie_exfiltration": "Cookie 外传",
    "encoded_payload": "编码/脚本载荷",
    "dns_tunneling": "疑似 DNS 隧道",
    "pii_exposure": "疑似敏感个人信息外泄",
    "blocklisted_host": "命中恶意域名库",
    "c2_beacon": "疑似 C2 信标",
    "insecure_http_auth": "不安全的 HTTP 认证",
    "web_exploit": "已知漏洞利用请求（自动阻断）",
}
_C2_HINT_RE = re.compile(
    r"(/gate\.php|/panel/connect|/c2/|/beacon|/ping\?id=|/sockjs/|/submit\.php\?)", re.I)
_CRED_RE = re.compile(r"(password|passwd|pwd|passcode|token|api[_-]?key)\s*=\s*([^&\s]{1,128})", re.I)
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


class TrafficContentInspector:
    """有界流量内容存储与内容风险分析。只分析调用方送入的元数据/预览，不私自抓系统流量。"""

    def __init__(self, max_entries: int = 500, max_body: int = 16384) -> None:
        self._lock = threading.RLock()
        self._entries: deque[dict[str, Any]] = deque(maxlen=max_entries)
        self._max_body = max_body
        self._seq = 0
        self._last_profile: dict[str, Any] = {}
        self._config = {
            "enabled": True,
            "capture_body": True,
            "max_body_bytes": max_body,
            "content_inspection": True,
            "exploit_block": True,
        }

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}
        with self._lock:
            for key in ("enabled", "capture_body", "content_inspection", "exploit_block"):
                if key in patch:
                    self._config[key] = bool(patch[key])
            if "max_body_bytes" in patch:
                try:
                    value = int(patch["max_body_bytes"])
                except (TypeError, ValueError):
                    return {"ok": False, "error": "max_body_bytes 必须是整数"}
                self._max_body = max(512, min(value, 65536))
                self._config["max_body_bytes"] = self._max_body
            return {"ok": True, "config": dict(self._config), "stats": self._stats_locked()}

    def status(self) -> dict[str, Any]:
        with self._lock:
            try:
                from ..network.exploit_shield import rule_catalog
                exploit_rules = rule_catalog()
            except Exception:  # noqa: BLE001
                exploit_rules = []
            return {"ok": True, "config": dict(self._config), "stats": self._stats_locked(),
                    "profiles": {
                        "performance": "性能与冻结进程抓包工具",
                        "privacy": "隐私行为抓包工具",
                        "network": "网络通信抓包工具",
                    },
                    "exploit_shield": {
                        "enabled": bool(self._config.get("exploit_block", True)),
                        "rules": exploit_rules,
                    },
                    "last_profile": self._last_profile}

    # ------------------------------------------------------------ HTTP 解析
    @staticmethod
    def parse_http(raw: str | bytes, direction: str = "outbound") -> dict[str, Any]:
        try:
            from .. import rust_core
            native = rust_core.parse_http(raw, direction)
            if native is not None:
                return native
        except Exception:  # noqa: BLE001 - Rust 不可用时回退 Python 解析
            pass
        if isinstance(raw, (bytes, bytearray)):
            text = bytes(raw).decode("utf-8", "replace")
        else:
            text = str(raw or "")
        if not text:
            return {"ok": False, "error": "HTTP 内容为空"}
        try:
            head, _, body = text.partition("\r\n\r\n")
            if not _:
                head, _, body = text.partition("\n\n")
            lines = [ln for ln in head.replace("\r\n", "\n").split("\n") if ln.strip()]
            if not lines:
                return {"ok": False, "error": "缺少 HTTP 起始行"}
            first = lines[0].split()
            method = first[0].upper() if first else ""
            status = None
            url = ""
            if method in _HTTP_METHODS and len(first) >= 2:
                url = first[1]
            elif first and first[0].upper().startswith("HTTP/"):
                try:
                    status = int(first[1])
                except (IndexError, ValueError):
                    status = None
                method = "RESPONSE"
            else:
                return {"ok": False, "error": "无法识别的 HTTP 起始行"}
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line and len(headers) < 64:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()[:1024]
            return {"ok": True, "direction": direction, "method": method, "url": url[:2048],
                    "status": status, "headers": headers, "body": body}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"HTTP 解析失败: {type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 写入/分析
    def ingest(self, entry: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(entry, dict):
            return {"ok": False, "error": "流量条目必须是对象"}
        with self._lock:
            enabled = bool(self._config.get("enabled", True))
            self._seq += 1
            raw = entry
            protocol = str(entry.get("protocol") or entry.get("type") or "tcp").lower()
            # 支持直接喂原始 HTTP 文本
            if entry.get("raw_http"):
                parsed = self.parse_http(entry.get("raw_http"),
                                         str(entry.get("direction") or "outbound"))
                if parsed.get("ok"):
                    raw = {**entry, **{k: v for k, v in parsed.items() if k != "ok"}}
                    protocol = "http"
            headers = raw.get("headers") if isinstance(raw.get("headers"), dict) else {}
            headers = {str(k).strip().lower(): _text(v, 1024) for k, v in list(headers.items())[:64]}
            body_raw = raw.get("body") or ""
            if isinstance(body_raw, (bytes, bytearray)):
                body_bytes = bytes(body_raw)
            else:
                body_bytes = str(body_raw).encode("utf-8", "replace")
            truncated = len(body_bytes) > self._max_body
            capture_body = bool(self._config.get("capture_body", True))
            body = body_bytes[:self._max_body].decode("utf-8", "replace") if capture_body else ""
            host = str(raw.get("host") or "").strip().lower()
            url = str(raw.get("url") or raw.get("uri") or "")
            if not host and url:
                try:
                    host = (urlparse(url).hostname or "").lower()
                except ValueError:
                    host = ""
            dns_query = str(raw.get("dns_query") or raw.get("query") or "")
            if protocol == "dns" and not dns_query and url:
                dns_query = url
            sni = str(raw.get("sni") or "").strip().lower()
            if not host and sni:
                host = sni
            method = str(raw.get("method") or "").upper()
            direction = str(raw.get("direction") or "outbound").lower()
            process = _text(raw.get("process") or raw.get("process_name") or "", 512)
            flags: list[str] = []
            risk = 0
            url_l = url.lower()
            body_l = body.lower()
            header_blob = "\n".join(f"{k}: {v}" for k, v in headers.items())
            header_l = header_blob.lower()
            if self._config.get("content_inspection", True):
                cred_source = f"{url_l}&{body_l}"
                if _CRED_RE.search(cred_source) and (method == "POST" or "password=" in url_l or "passwd=" in url_l):
                    flags.append("credential_exposure")
                    risk += 45
                if direction == "outbound" and ("cookie:" in header_l or "authorization:" in header_l) \
                        and host and not host.endswith((".microsoft.com", ".windowsupdate.com")):
                    flags.append("cookie_exfiltration")
                    risk += 35
                if method == "POST" and url_l.startswith("http://") and ("authorization:" in header_l or "password=" in body_l):
                    flags.append("insecure_http_auth")
                    risk += 35
                if "powershell" in body_l or "frombase64string" in body_l or "eval(" in body_l:
                    flags.append("encoded_payload")
                    risk += 40
                if _CARD_RE.search(body) and len(re.sub(r"\D", "", body)) >= 13:
                    flags.append("pii_exposure")
                    risk += 25
                if protocol == "dns" and dns_query:
                    labels = dns_query.strip(".").split(".")
                    longest = max((len(x) for x in labels), default=0)
                    many_labels = len(labels[:-2] if len(labels) > 2 else labels) >= 5
                    if longest >= 50 or (many_labels and len(dns_query) >= 80):
                        flags.append("dns_tunneling")
                        risk += 50
                if _C2_HINT_RE.search(url_l) or (
                        "user-agent" in header_l and ("powershell" in header_l or "curl/" in header_l)
                        and direction == "outbound" and method in ("POST", "GET")):
                    flags.append("c2_beacon")
                    risk += 30
            exploit_findings: list[dict[str, Any]] = []
            exploit_cves: list[str] = []
            if (protocol == "http" and method and method != "RESPONSE"
                    and bool(self._config.get("exploit_block", True))):
                try:
                    from ..network.exploit_shield import analyze_http
                    exploit = analyze_http(method, url, headers, body)
                    if isinstance(exploit, dict) and exploit.get("matched"):
                        exploit_findings = list(exploit.get("findings") or [])[:16]
                        exploit_cves = list(exploit.get("cves") or [])[:16]
                        flags.append("web_exploit")
                        risk = max(risk, int(exploit.get("risk") or 100))
                except Exception:  # noqa: BLE001 - 检测失败保持原有流量分析
                    pass
            blocklist = raw.get("blocklist") or entry.get("blocklist")
            if host and isinstance(blocklist, (set, list, tuple)):
                for dom in blocklist:
                    if host == str(dom).lower() or host.endswith("." + str(dom).lower()):
                        flags.append("blocklisted_host")
                        risk += 50
                        break
            flags = list(dict.fromkeys(flags))
            risk = min(100, risk)
            item = {
                "id": f"net_{self._seq}", "ts": _now(), "time": _iso(),
                "protocol": protocol, "direction": direction, "process": process,
                "host": _text(host, 253), "port": raw.get("port"), "url": _text(url, 2048),
                "method": method, "status": raw.get("status"),
                "sni": _text(sni, 253), "dns_query": _text(dns_query, 255),
                "headers": headers, "body_preview": _text(body, self._max_body),
                "body_truncated": truncated, "body_size": len(body_bytes),
                "flags": flags, "flag_labels": [_TRAFFIC_FLAG_TEXT.get(f, f) for f in flags],
                "risk_score": risk, "blocked": False,
                "captured": enabled,
            }
            if exploit_findings:
                item["exploit_findings"] = exploit_findings
                item["cves"] = exploit_cves
                item["exploit_action"] = "block"
            # 高置信风险出站流量默认标记为阻断建议（不自行改系统防火墙）。
            item["recommended_action"] = "block" if risk >= 50 else ("monitor" if risk >= 25 else "allow")
            if enabled:
                self._entries.append(item)
            return {"ok": True, **item, "captured_enabled": enabled}

    def query(self, *, host: str = "", process: str = "", flag: str = "",
              min_risk: int = 0, limit: int = 100) -> dict[str, Any]:
        host_q = str(host or "").strip().lower()
        proc_q = str(process or "").strip().casefold()
        flag_q = str(flag or "").strip()
        try:
            risk_min = int(min_risk or 0)
        except (TypeError, ValueError):
            risk_min = 0
        with self._lock:
            rows = []
            for item in reversed(self._entries):
                if host_q and host_q not in str(item.get("host") or "") and host_q not in str(item.get("url") or "").lower():
                    continue
                if proc_q and proc_q not in str(item.get("process") or "").casefold():
                    continue
                if flag_q and flag_q not in (item.get("flags") or []):
                    continue
                if int(item.get("risk_score") or 0) < risk_min:
                    continue
                rows.append(dict(item))
                if len(rows) >= max(1, min(int(limit or 100), 500)):
                    break
            return {"ok": True, "items": rows, "count": len(rows), "stats": self._stats_locked()}

    def clear(self) -> dict[str, Any]:
        with self._lock:
            count = len(self._entries)
            self._entries.clear()
            return {"ok": True, "cleared": count}

    def export_capture(self, capture_id: str = "") -> dict[str, Any]:
        with self._lock:
            rows = [dict(x) for x in self._entries
                    if not capture_id or x.get("id") == capture_id]
        if not rows:
            return {"ok": False, "error": "未找到抓包记录"}
        return {"ok": True, "count": len(rows), "items": rows, "exported_at": _iso()}

    def _stats_locked(self) -> dict[str, Any]:
        by_proto: dict[str, int] = {}
        flag_counts: dict[str, int] = {}
        high = 0
        for item in self._entries:
            by_proto[item["protocol"]] = by_proto.get(item["protocol"], 0) + 1
            if int(item.get("risk_score") or 0) >= 50:
                high += 1
            for flag in item.get("flags") or []:
                flag_counts[flag] = flag_counts.get(flag, 0) + 1
        return {"total": len(self._entries), "by_protocol": by_proto,
                "flagged": sum(flag_counts.values()), "high_risk": high,
                "exploit_blocked": flag_counts.get("web_exploit", 0),
                "by_flag": flag_counts}

    # ------------------------------------------------------------ 傻瓜式抓包工具（三类）
    def run_profile(self, profile: str, *, processes: list[dict[str, Any]] | None = None,
                    events: list[dict[str, Any]] | None = None,
                    connections: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """无需第三方抓包工具的诊断报告：性能/隐私/网络通信三类。"""
        profile = str(profile or "network").lower()
        if profile not in ("performance", "privacy", "network"):
            return {"ok": False, "error": "抓包工具类型只能是 performance / privacy / network"}
        processes = [p for p in (processes or []) if isinstance(p, dict)]
        events = [e for e in (events or []) if isinstance(e, dict)]
        connections = [c for c in (connections or []) if isinstance(c, dict)]
        ts = _now()
        if profile == "performance":
            frozen, heavy = [], []
            for p in processes:
                name = str(p.get("name") or p.get("process_name") or p.get("exe") or "unknown")
                hung = bool(p.get("hung") or p.get("unresponsive") or p.get("frozen")
                            or p.get("status") == "not responding")
                if hung:
                    frozen.append({"name": name, "pid": p.get("pid"),
                                   "reason": "窗口无响应/进程冻结", "detail": p.get("detail", "")})
                try:
                    cpu = float(p.get("cpu_percent") or p.get("cpu") or 0)
                    mem = float(p.get("memory_mb") or p.get("rss_mb") or 0)
                except (TypeError, ValueError):
                    cpu, mem = 0.0, 0.0
                if cpu >= 70 or mem >= 1500:
                    heavy.append({"name": name, "pid": p.get("pid"), "cpu_percent": cpu,
                                  "memory_mb": mem,
                                  "reason": "CPU 高占用" if cpu >= 70 else "内存占用高"})
            report = {
                "kind": "performance", "title": "性能与冻结进程抓包",
                "summary": f"冻结/无响应 {len(frozen)} 项，高负载 {len(heavy)} 项",
                "frozen": frozen, "heavy": heavy,
                "processes_seen": len(processes),
                "suggestions": [
                    "优先查看冻结列表中占用句柄的进程，可用“文件解除占用”结束占用", 
                    "若高负载来自安全扫描，请确认当前扫描强度与排除项",
                ],
            }
        elif profile == "privacy":
            kinds = {"camera", "microphone", "location", "screen", "clipboard",
                     "cookies", "chat_data", "audio_capture"}
            access = []
            for e in events:
                kind = str(e.get("kind") or e.get("event") or "").lower()
                if kind in kinds or str(e.get("source") or "") == "privacy":
                    access.append({
                        "kind": kind or str(e.get("device") or ""),
                        "process": str(e.get("process") or e.get("process_name") or e.get("path") or ""),
                        "action": str(e.get("action") or ""),
                        "time": e.get("time") or _iso(e.get("ts")),
                    })
            with self._lock:
                sensitive = [dict(x) for x in self._entries if x.get("flags")]
            report = {
                "kind": "privacy", "title": "隐私行为抓包",
                "summary": f"敏感权限事件 {len(access)} 条，带风险标记流量 {len(sensitive)} 条",
                "access_events": access[-100:], "flagged_traffic": sensitive[-100:],
                "suggestions": [
                    "检查非浏览器程序访问浏览器 Cookies/聊天缓存的行为",
                    "对带“明文凭据外泄”“Cookie 外传”标记的流量立即排查来源进程",
                ],
            }
        else:
            protos: dict[str, int] = {}
            for c in connections:
                proto = str(c.get("protocol") or c.get("proto") or "tcp").lower()
                protos[proto] = protos.get(proto, 0) + 1
            with self._lock:
                traffic = [dict(x) for x in list(self._entries)[-100:]]
                stats = self._stats_locked()
            report = {
                "kind": "network", "title": "网络通信抓包",
                "summary": f"连接 {len(connections)} 条（" + ", ".join(
                    f"{k} {v}" for k, v in sorted(protos.items())) + f"），已分析流量 {stats['total']} 条",
                "connections": connections[-100:], "protocols": protos,
                "traffic": traffic, "traffic_stats": stats,
                "suggestions": ["按主机/进程筛选外联，确认可疑连接后可在进程或网络控制中封禁"],
            }
        result = {"ok": True, "profile": profile, "generated_at": ts,
                  "generated_text": _iso(ts), "report": report}
        with self._lock:
            self._last_profile = {k: v for k, v in result.items() if k != "report"}
            self._last_profile["summary"] = report["summary"]
        return result


# ===========================================================================
# 2. 加密流量检测：TLS ClientHello 解析、后量子证书算法识别、异常自动白名单
# ===========================================================================

# OID DER 字节（含 06 09 等标签与长度）→ 名称
_PQ_OIDS: list[tuple[bytes, str]] = [
    (bytes.fromhex("0609608648016503040401"), "ML-KEM-512"),
    (bytes.fromhex("0609608648016503040402"), "ML-KEM-768"),
    (bytes.fromhex("0609608648016503040403"), "ML-KEM-1024"),
    (bytes.fromhex("0609608648016503040311"), "ML-DSA-44"),
    (bytes.fromhex("0609608648016503040312"), "ML-DSA-65"),
    (bytes.fromhex("0609608648016503040313"), "ML-DSA-87"),
] + [
    (bytes.fromhex(f"06096086480165030403{byte:02x}"), f"SLH-DSA-{i}")
    for i, byte in enumerate(range(0x14, 0x24), start=1)
]
_LEGACY_OIDS: list[tuple[bytes, str]] = [
    (bytes.fromhex("06092a864886f70d010101"), "RSA"),
    (bytes.fromhex("06072a8648ce3d0201"), "EC"),
    (bytes.fromhex("06082a8648ce3d040302"), "ECDSA-P256"),
    (bytes.fromhex("06082a8648ce3d040303"), "ECDSA-P384"),
    (bytes.fromhex("06032b6570"), "Ed25519"),
    (bytes.fromhex("06032b6571"), "Ed448"),
    (bytes.fromhex("06092a864886f70d01010a"), "RSASSA-PSS"),
]
_TLS_VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}


def parse_client_hello(data: bytes | bytearray | str) -> dict[str, Any]:
    """解析 TLS ClientHello 以提取 SNI/ALPN/版本；不合法输入返回结构化错误，不抛异常。"""
    try:
        raw = data.encode("utf-8", "replace") if isinstance(data, str) else bytes(data or b"")
        try:
            from .. import rust_core
            native = rust_core.parse_client_hello(raw)
            if native is not None:
                return native
        except Exception:  # noqa: BLE001 - Rust 不可用时回退 Python 解析
            pass
        if len(raw) < 9:
            return {"ok": False, "error": "数据太短，不是 TLS ClientHello"}
        pos = 0
        if raw[0] == 0x16:  # TLS record
            if len(raw) < 5:
                return {"ok": False, "error": "TLS 记录头不完整"}
            rec_len = int.from_bytes(raw[3:5], "big")
            raw = raw[5:5 + rec_len]
            if not raw:
                return {"ok": False, "error": "TLS 记录为空"}
        if raw[0] != 0x01:
            return {"ok": False, "error": "不是 TLS ClientHello 握手"}
        if len(raw) < 4:
            return {"ok": False, "error": "握手长度不足"}
        hs_len = int.from_bytes(raw[1:4], "big")
        body = raw[4:4 + hs_len]
        if len(body) < 38:
            return {"ok": False, "error": "ClientHello 主体不完整"}
        version = int.from_bytes(body[0:2], "big")
        p = 2 + 32
        sid_len = body[p]
        p += 1 + sid_len
        if p + 2 > len(body):
            return {"ok": False, "error": "会话 ID 越界"}
        cs_len = int.from_bytes(body[p:p + 2], "big")
        p += 2 + cs_len
        if p + 1 > len(body):
            return {"ok": False, "error": "密码套件越界"}
        comp_len = body[p]
        p += 1 + comp_len
        if p + 2 > len(body):
            return {"ok": True, "sni": "", "alpn": [], "version": _TLS_VERSIONS.get(version, hex(version))}
        ext_total = int.from_bytes(body[p:p + 2], "big")
        p += 2
        end = min(len(body), p + ext_total)
        sni = ""
        alpn: list[str] = []
        supported_versions: list[str] = []
        while p + 4 <= end:
            etype = int.from_bytes(body[p:p + 2], "big")
            elen = int.from_bytes(body[p + 2:p + 4], "big")
            p += 4
            ext = body[p:p + elen]
            p += elen
            if len(ext) != elen:
                break
            if etype == 0x0000 and len(ext) >= 2:  # server_name
                q = 2
                while q + 3 <= len(ext):
                    ntype = ext[q]
                    nlen = int.from_bytes(ext[q + 1:q + 3], "big")
                    q += 3
                    if q + nlen > len(ext):
                        break
                    if ntype == 0:
                        sni = ext[q:q + nlen].decode("idna", "replace").strip().lower()
                    q += nlen
            elif etype == 0x0010 and len(ext) >= 2:  # ALPN
                q = 2
                while q + 1 <= len(ext):
                    alen = ext[q]
                    q += 1
                    if q + alen > len(ext):
                        break
                    alpn.append(ext[q:q + alen].decode("ascii", "replace"))
                    q += alen
            elif etype == 0x002B and len(ext) >= 1:  # supported_versions
                q = 1
                while q + 2 <= len(ext):
                    v = int.from_bytes(ext[q:q + 2], "big")
                    supported_versions.append(_TLS_VERSIONS.get(v, hex(v)))
                    q += 2
        return {"ok": True, "sni": sni, "alpn": alpn,
                "version": _TLS_VERSIONS.get(version, hex(version)),
                "supported_versions": supported_versions or [_TLS_VERSIONS.get(version, hex(version))]}

    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"TLS 解析异常: {type(exc).__name__}: {exc}"}


def cert_algorithms(data: bytes | bytearray | str) -> list[str]:
    raw = data.encode("latin1", "ignore") if isinstance(data, str) else bytes(data or b"")
    found: list[str] = []
    for oid, name in _PQ_OIDS + _LEGACY_OIDS:
        if oid in raw and name not in found:
            found.append(name)
    return found


def _certificate_raw(data: bytes | bytearray | str) -> bytes | None:
    """Return raw DER bytes for bytes/PEM/base64 certificates; None when not cert-like."""
    if isinstance(data, str):
        text = data.strip()
        if "-----BEGIN CERTIFICATE-----" in text:
            try:
                from ..crypto.pq_cert import decode_pem
                return decode_pem(text)
            except Exception:  # noqa: BLE001
                return None
        try:
            decoded = base64.b64decode("".join(text.split()), validate=True)
        except Exception:  # noqa: BLE001
            return None
        return decoded if decoded[:1] == b"\x30" else None
    raw = bytes(data or b"")
    stripped = raw.lstrip()
    if stripped.startswith(b"-----BEGIN CERTIFICATE-----"):
        try:
            from ..crypto.pq_cert import decode_pem
            return decode_pem(stripped.decode("ascii", "replace"))
        except Exception:  # noqa: BLE001
            return None
    return raw


def assess_certificate(data: bytes | bytearray | str) -> dict[str, Any]:
    raw = _certificate_raw(data)
    algs = cert_algorithms(raw if raw is not None else data)
    structured: dict[str, Any] | None = None
    verification: dict[str, Any] | None = None
    if raw and raw[:1] == b"\x30":
        try:
            from ..crypto import pq_cert
            info = pq_cert.parse_certificate(raw)
            structured = info
            # 自签证书（含 issuer DN 与 subject DN 不同的自签）用自己的公钥可验签成功；
            # CA 签发证书需要签发方公钥，inspect 拿不到时 verification 留空。
            candidate = pq_cert.verify_certificate(raw)
            if candidate.get("valid") and candidate.get("signer") == "self":
                verification = candidate
            elif info.get("issuer") == info.get("subject"):
                verification = candidate
            merged = list(algs)
            for alg in (info.get("signature_algorithm"), info.get("subject_public_algorithm")):
                if alg and alg not in merged:
                    merged.append(str(alg))
            if info.get("mlkem_public") and "ML-KEM-768" not in merged:
                merged.append("ML-KEM-768")
            algs = merged
        except Exception:  # noqa: BLE001 - 非结构化/非本标准证书走 OID 识别
            structured = None
            verification = None
    pq = [a for a in algs if a.startswith(("ML-KEM", "ML-DSA", "SLH-DSA"))]
    legacy = [a for a in algs if a not in pq]
    if pq and legacy:
        state, risk = "hybrid", "transition"
    elif pq:
        state, risk = "post_quantum", "pq_ready"
    elif legacy:
        state, risk = "legacy", "legacy_only"
    else:
        state, risk = "unknown", "unknown"
    return {
        "algorithms": algs, "pq_algorithms": pq, "legacy_algorithms": legacy,
        "pq_ready": bool(pq), "hybrid": bool(pq and legacy), "state": state, "risk": risk,
        "pq_certificate": bool(structured and pq),
        "structured": structured,
        "verification": verification,
        "note": {
            "post_quantum": "证书/握手使用后量子算法",
            "hybrid": "混合后量子算法，平滑迁移中",
            "legacy": "仅传统 RSA/ECC 算法，建议支持后量子混合证书",
            "unknown": "未识别到已知证书算法 OID",
        }[state],
    }


class EncryptedTrafficGuard(_Persistent):
    def __init__(self, path: Path | str, *, clock: Callable[[], float] | None = None) -> None:
        super().__init__(Path(path), {
            "enabled": True,
            "window_s": 300.0,
            "error_threshold": 3,
            "auto_whitelist_on_error": True,
            "whitelist": [],
            "errors": {},
            "events": [],
            "stats": {"handshakes": 0, "errors": 0, "auto_whitelisted": 0},
        })
        self._clock = clock or time.time

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            for key in ("enabled", "auto_whitelist_on_error"):
                if key in patch:
                    data[key] = bool(patch[key])
            if "window_s" in patch:
                try:
                    data["window_s"] = max(10.0, min(float(patch["window_s"]), 3600.0))
                except (TypeError, ValueError):
                    return {"ok": False, "error": "window_s 必须是数字"}
            if "error_threshold" in patch:
                try:
                    data["error_threshold"] = max(1, min(int(patch["error_threshold"]), 100))
                except (TypeError, ValueError):
                    return {"ok": False, "error": "error_threshold 必须是整数"}
            return self._status_locked(data)
        return self.mutate(_apply)

    @staticmethod
    def _domain_clean(domain: str) -> str:
        text = str(domain or "").strip().lower().rstrip(".")
        if text.startswith("*."):
            text = text[2:]
        if not re.fullmatch(r"[a-z0-9._:-]{1,253}", text or ""):
            return ""
        return text

    def is_whitelisted(self, domain: str) -> dict[str, Any] | None:
        dom = self._domain_clean(domain)
        if not dom:
            return None
        snap = self.snapshot()
        for row in snap.get("whitelist", []):
            pat = self._domain_clean(str(row.get("domain") or ""))
            if not pat:
                continue
            raw_pat = str(row.get("domain") or "").lower()
            if dom == pat or dom.endswith("." + pat) or (
                    raw_pat.startswith("*.") and dom.endswith("." + raw_pat[2:])):
                return row
        return None

    def record_scan_error(self, domain: str, error: str = "") -> dict[str, Any]:
        dom = self._domain_clean(domain)
        now = float(self._clock())
        if not dom:
            return {"ok": False, "error": "域名无效"}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            window = float(data.get("window_s") or 300.0)
            errs = data.setdefault("errors", {})
            stamps = [t for t in (errs.get(dom) or []) if now - float(t) <= window]
            stamps.append(now)
            # 只保留有限历史
            if len(stamps) > 50:
                stamps = stamps[-50:]
            errs[dom] = stamps
            stats = data.setdefault("stats", {})
            stats["errors"] = int(stats.get("errors") or 0) + 1
            whitelisted = None
            threshold = int(data.get("error_threshold") or 3)
            if bool(data.get("auto_whitelist_on_error", True)) and len(stamps) >= threshold:
                if not self._find_wl(data, dom):
                    row = {
                        "domain": dom, "reason": "scan_anomaly", "note": _text(error, 200),
                        "added_at": now, "added_text": _iso(now), "error_count": len(stamps),
                        "user_rule": False,
                    }
                    data.setdefault("whitelist", []).append(row)
                    stats["auto_whitelisted"] = int(stats.get("auto_whitelisted") or 0) + 1
                    whitelisted = row
                    self._append_event(data, {
                        "ts": now, "time": _iso(now), "domain": dom, "action": "auto_whitelist",
                        "detail": f"加密流量扫描连续异常 {len(stamps)} 次，自动加入白名单", "error": _text(error, 200),
                    })
            return {"ok": True, "domain": dom, "error_count": len(stamps),
                    "threshold": threshold, "auto_whitelisted": whitelisted,
                    "remaining": max(0, threshold - len(stamps))}

        return self.mutate(_apply)

    @staticmethod
    def _find_wl(data: dict[str, Any], domain: str) -> dict[str, Any] | None:
        dom = domain.lower().lstrip("*.").rstrip(".")
        for row in data.get("whitelist", []):
            pat = str(row.get("domain") or "").lower()
            base = pat[2:] if pat.startswith("*.") else pat.rstrip(".")
            if dom == base or dom.endswith("." + base):
                return row
        return None

    @staticmethod
    def _append_event(data: dict[str, Any], event: dict[str, Any]) -> None:
        rows = data.setdefault("events", [])
        rows.append(event)
        if len(rows) > 300:
            del rows[:-300]

    def inspect_handshake(self, domain: str, data: bytes | bytearray | str) -> dict[str, Any]:
        dom = self._domain_clean(domain)
        if not dom:
            return {"ok": False, "error": "域名无效", "skipped": False}
        wl = self.is_whitelisted(dom)
        if wl is not None:
            return {"ok": True, "domain": dom, "skipped": True, "whitelisted": True,
                    "whitelist": wl, "reason": "扫描白名单：跳过加密流量扫描"}
        try:
            parsed = parse_client_hello(data)
            if not parsed.get("ok"):
                err = self.record_scan_error(dom, str(parsed.get("error") or "TLS 解析失败"))
                return {"ok": False, "domain": dom, "error": parsed.get("error"),
                        "error_tracking": err, "skipped": bool(err.get("auto_whitelisted"))}
            cert = assess_certificate(data)
            result = {"ok": True, "domain": dom, "sni": parsed.get("sni") or "",
                      "alpn": parsed.get("alpn") or [], "version": parsed.get("version") or "",
                      "supported_versions": parsed.get("supported_versions") or [],
                      "certificate": cert, "skipped": False, "whitelisted": False}
            now = float(self._clock())
            def _apply(state: dict[str, Any]) -> dict[str, Any]:
                stats = state.setdefault("stats", {})
                stats["handshakes"] = int(stats.get("handshakes") or 0) + 1
                self._append_event(state, {
                    "ts": now, "time": _iso(now), "domain": dom, "action": "inspected",
                    "sni": result["sni"], "version": result["version"],
                    "pq_ready": cert["pq_ready"], "risk": cert["risk"],
                    "detail": f"加密流量握手检测：{parsed.get('version')} / {cert['note']}",
                })
                return self._status_locked(state)
            result["status"] = self.mutate(_apply)
            return result
        except Exception as exc:  # noqa: BLE001 - 任何扫描异常自动进入异常统计
            err = self.record_scan_error(dom, f"{type(exc).__name__}: {exc}")
            return {"ok": False, "domain": dom, "error": f"{type(exc).__name__}: {exc}",
                    "error_tracking": err, "skipped": bool(err.get("auto_whitelisted"))}

    def inspect_certificate(self, domain: str, cert_bytes: bytes | bytearray | str) -> dict[str, Any]:
        dom = self._domain_clean(domain)
        if not dom:
            return {"ok": False, "error": "域名无效"}
        cert = assess_certificate(cert_bytes)
        now = float(self._clock())
        def _apply(state: dict[str, Any]) -> dict[str, Any]:
            self._append_event(state, {
                "ts": now, "time": _iso(now), "domain": dom, "action": "certificate",
                "pq_ready": cert["pq_ready"], "risk": cert["risk"],
                "algorithms": cert["algorithms"], "detail": cert["note"],
            })
            return {"ok": True, "domain": dom, "certificate": cert}
        return self.mutate(_apply)

    def add_whitelist(self, domain: str, note: str = "") -> dict[str, Any]:
        raw = str(domain or "").strip().lower()
        if not re.fullmatch(r"(\*\.)?[a-z0-9._:-]{1,253}", raw):
            return {"ok": False, "error": "域名格式无效"}
        now = float(self._clock())
        row = {"domain": raw, "reason": "manual", "note": _text(note, 200),
               "added_at": now, "added_text": _iso(now), "user_rule": True}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            if self._find_wl(data, raw):
                return {"ok": False, "error": "白名单域名已存在"}
            data.setdefault("whitelist", []).append(row)
            return self._status_locked(data)
        result = self.mutate(_apply)
        if result.get("ok") is False:
            return result
        return {"ok": True, "item": row, **result}

    def remove_whitelist(self, domain: str) -> dict[str, Any]:
        raw = str(domain or "").strip().lower()
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("whitelist", [])
            kept = [r for r in rows if str(r.get("domain") or "").lower() != raw]
            data["whitelist"] = kept
            if len(kept) == len(rows):
                return {"ok": False, "error": "未找到该白名单"}
            # 删除白名单时清空该域名的异常窗口，避免立即被重新自动加入
            data.get("errors", {}).pop(raw, None)
            return self._status_locked(data)
        return self.mutate(_apply)

    def _status_locked(self, data: dict[str, Any]) -> dict[str, Any]:
        now = float(self._clock())
        window = float(data.get("window_s") or 300.0)
        active_errors = {
            dom: len([t for t in stamps if now - float(t) <= window])
            for dom, stamps in (data.get("errors") or {}).items()
        }
        active_errors = {k: v for k, v in active_errors.items() if v > 0}
        return {"ok": True, "enabled": bool(data.get("enabled", True)),
                "auto_whitelist_on_error": bool(data.get("auto_whitelist_on_error", True)),
                "window_s": window, "error_threshold": int(data.get("error_threshold") or 3),
                "whitelist": data.get("whitelist") or [],
                "active_errors": active_errors,
                "stats": dict(data.get("stats") or {}),
                "events": (data.get("events") or [])[-80:]}

    def status(self) -> dict[str, Any]:
        return self.mutate(lambda data: self._status_locked(data))


# ===========================================================================
# 3. Web 扫描排除项编辑、白规则、网站内容控制、弹窗开关
# ===========================================================================

_CONTENT_CATEGORIES: dict[str, tuple[str, ...]] = {
    "gambling": ("赌博", "博彩", "casino", "betting", "lottery", "时时彩", "六合彩"),
    "adult": ("色情", "成人视频", "porn", "xxx", "adult video", "裸聊"),
    "phishing": ("登录验证", "账号异常", "安全验证", "钓鱼", "phishing", "verify account", "银行验证"),
    "malware": ("立即下载", "木马", "ransomware", "keygen", "破解版", "crack download"),
    "fraud": ("刷单", "返利", "兼职日赚", "投资稳赚", "冒充客服", "杀猪盘"),
    "violence": ("暴力恐怖", "爆炸物教程", "枪支交易"),
}
_ALLOWED_WEB_CATEGORIES = tuple(_CONTENT_CATEGORIES.keys())


class WebContentGuard(_Persistent):
    def __init__(self, path: Path | str) -> None:
        super().__init__(Path(path), {
            "popup_for_url_block": True,
            "scan_https_ports": [443, 8443],
            "trusted_processes": [],
            "blocked_categories": ["gambling", "adult", "phishing", "malware", "fraud"],
            "url_whitelist": [],
            "content_whitelist": [],
            "exclusions": [],
            "events": [],
        })

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            if "popup_for_url_block" in patch:
                data["popup_for_url_block"] = bool(patch["popup_for_url_block"])
            if "scan_https_ports" in patch:
                ports = []
                for p in patch["scan_https_ports"] or []:
                    try:
                        n = int(p)
                    except (TypeError, ValueError):
                        continue
                    if 1 <= n <= 65535:
                        ports.append(n)
                data["scan_https_ports"] = sorted(set(ports)) or [443, 8443]
            if "trusted_processes" in patch and isinstance(patch["trusted_processes"], list):
                data["trusted_processes"] = list(dict.fromkeys(
                    _text(x, 512).strip() for x in patch["trusted_processes"] if _text(x, 512).strip()))[:200]
            if "blocked_categories" in patch and isinstance(patch["blocked_categories"], list):
                cats = [str(c).lower() for c in patch["blocked_categories"]
                        if str(c).lower() in _ALLOWED_WEB_CATEGORIES]
                data["blocked_categories"] = sorted(set(cats))
            return self._status_locked(data)
        return self.mutate(_apply)

    # ------------------------------------------------------------ 排除项编辑
    @staticmethod
    def _norm_pattern(pattern: str, kind: str = "domain") -> str:
        text = str(pattern or "").strip().lower()
        if kind == "url":
            if not re.match(r"^https?://", text):
                text = "http://" + text if "." in text else text
            return text[:1024]
        text = re.sub(r"^[a-z]+://", "", text).split("/")[0].split("?")[0]
        text = text.strip().rstrip(".")
        if not text or any(ch in text for ch in " \t\r\n;\"'<>"):
            return ""
        if text.startswith("*."):
            text = "*." + text[2:].lstrip("*.")
        if not re.fullmatch(r"(\*\.)?[a-z0-9._-]{1,253}", text):
            return ""
        return text

    def add_exclusion(self, pattern: str, kind: str = "domain", note: str = "") -> dict[str, Any]:
        kind = "url" if str(kind) == "url" else "domain"
        pat = self._norm_pattern(pattern, kind)
        if not pat:
            return {"ok": False, "error": "排除项格式无效"}
        row = {"id": f"wex_{os.urandom(5).hex()}",
               "pattern": pat, "kind": kind, "note": _text(note, 200), "created_at": _iso()}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("exclusions", [])
            if any(r.get("pattern") == pat and r.get("kind") == kind for r in rows):
                return {"ok": False, "error": "该排除项已存在"}
            if len(rows) >= 500:
                return {"ok": False, "error": "Web 排除项已达上限 500"}
            rows.append(row)
            return {"ok": True, "item": row, "count": len(rows)}
        return self.mutate(_apply)

    def edit_exclusion(self, item_id: str, pattern: str, note: str | None = None) -> dict[str, Any]:
        """在原有条目基础上直接编辑，避免先新增再删除重复项。"""
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("exclusions", [])
            row = next((r for r in rows if r.get("id") == str(item_id)), None)
            if row is None:
                return {"ok": False, "error": "未找到该 Web 排除项"}
            pat = self._norm_pattern(pattern, str(row.get("kind") or "domain"))
            if not pat:
                return {"ok": False, "error": "排除项格式无效"}
            if any(r is not row and r.get("pattern") == pat and r.get("kind") == row.get("kind") for r in rows):
                return {"ok": False, "error": "修改后的排除项与现有条目重复"}
            row["pattern"] = pat
            row["updated_at"] = _iso()
            if note is not None:
                row["note"] = _text(note, 200)
            return {"ok": True, "item": dict(row), "count": len(rows)}
        return self.mutate(_apply)

    def remove_exclusion(self, item_id: str) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("exclusions", [])
            kept = [r for r in rows if r.get("id") != str(item_id)]
            data["exclusions"] = kept
            return {"ok": len(kept) != len(rows), "count": len(kept)}
        return self.mutate(_apply)

    def merge_exclusions(self, suffix: str, *, make_wildcard: bool = True) -> dict[str, Any]:
        """把随机前缀的重复条目（如 f10.<hash>.dp.example.io）合并成 *.dp.example.io。"""
        raw = str(suffix or "").strip().lower().lstrip("*.").strip(".")
        if not raw or not re.fullmatch(r"[a-z0-9._-]{1,253}", raw):
            return {"ok": False, "error": "后缀格式无效"}
        new_pattern = f"*.{raw}" if make_wildcard else raw
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("exclusions", [])
            replaced, kept = [], []
            for row in rows:
                pat = str(row.get("pattern") or "").lower()
                if row.get("kind", "domain") != "domain":
                    kept.append(row)
                    continue
                bare = pat[2:] if pat.startswith("*.") else pat
                if bare == raw or bare.endswith("." + raw):
                    replaced.append(row)
                    continue
                kept.append(row)
            if not replaced:
                return {"ok": False, "error": "没有找到可合并的同后缀排除项", "suffix": raw}
            if not any(str(r.get("pattern")) == new_pattern and r.get("kind", "domain") == "domain"
                       for r in kept):
                base = replaced[0]
                kept.append({
                    "id": base.get("id"), "pattern": new_pattern, "kind": "domain",
                    "note": base.get("note") or f"由 {len(replaced)} 条相似条目合并",
                    "created_at": base.get("created_at") or _iso(), "updated_at": _iso(),
                    "merged_from": [r.get("pattern") for r in replaced],
                })
            data["exclusions"] = kept
            return {"ok": True, "pattern": new_pattern, "replaced": len(replaced),
                    "removed_ids": [r.get("id") for r in replaced],
                    "items": kept, "count": len(kept)}
        return self.mutate(_apply)

    @staticmethod
    def _domain_match(pattern: str, host: str, *, is_url: bool = False) -> bool:
        pat = str(pattern or "").lower().strip()
        host = str(host or "").lower().strip()
        if not pat or not host:
            return False
        if pat.startswith("http://") or pat.startswith("https://"):
            target = host if host.startswith(("http://", "https://")) else "http://" + host
            return target.startswith(pat)
        if pat.startswith("*."):
            base = pat[2:]
            bare = re.sub(r"^[a-z]+://", "", host).split("/")[0].split("?")[0].split(":")[0].strip(".")
            return bare == base or bare.endswith("." + base)
        bare = re.sub(r"^[a-z]+://", "", host).split("/")[0].split("?")[0].split(":")[0].strip(".")
        return bare == pat.rstrip(".") or bare.endswith("." + pat.rstrip("."))

    def is_excluded(self, url_or_host: str) -> dict[str, Any] | None:
        snap = self.snapshot()
        for row in snap.get("exclusions", []):
            if self._domain_match(str(row.get("pattern") or ""), url_or_host):
                return row
        return None

    def is_whitelisted(self, url_or_host: str) -> dict[str, Any] | None:
        snap = self.snapshot()
        for row in (snap.get("url_whitelist") or []) + (snap.get("content_whitelist") or []):
            pattern = str(row.get("pattern") or row.get("value") or "")
            if self._domain_match(pattern, url_or_host):
                return row
        return None

    def add_whitelist(self, pattern: str, kind: str = "url", note: str = "") -> dict[str, Any]:
        pat = self._norm_pattern(pattern, "domain")
        if not pat:
            return {"ok": False, "error": "白名单格式无效"}
        key = "content_whitelist" if kind == "content" else "url_whitelist"
        row = {"id": f"wwl_{os.urandom(5).hex()}", "pattern": pat, "note": _text(note, 200),
               "created_at": _iso(), "user_rule": True}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault(key, [])
            if any(r.get("pattern") == pat for r in rows):
                return {"ok": False, "error": "白名单已存在"}
            rows.append(row)
            return {"ok": True, "item": row, "count": len(rows)}
        return self.mutate(_apply)

    def remove_whitelist(self, item: str) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            removed = 0
            for key in ("url_whitelist", "content_whitelist"):
                rows = data.setdefault(key, [])
                kept = [r for r in rows if r.get("id") != str(item) and r.get("pattern") != str(item)]
                removed += len(rows) - len(kept)
                data[key] = kept
            return {"ok": removed > 0, "removed": removed}
        return self.mutate(_apply)

    # ------------------------------------------------------------ 扫描与拦截裁决
    def should_scan(self, url: str, process_path: str = "") -> dict[str, Any]:
        text = str(url or "").strip()
        if not text:
            return {"ok": True, "scan": False, "reason": "empty_url"}
        snap = self.snapshot()
        parsed = urlparse(text if "://" in text else "https://" + text)
        scheme = (parsed.scheme or "https").lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        if scheme not in ("http", "https"):
            return {"ok": True, "scan": False, "reason": f"unsupported_scheme:{scheme}"}
        if scheme == "https" and int(port) not in set(int(x) for x in snap.get("scan_https_ports", [443, 8443])):
            return {"ok": True, "scan": False, "reason": "https_port_not_in_scope", "port": port}
        proc = str(process_path or "").strip()
        if proc:
            for pat in snap.get("trusted_processes", []):
                p = os.path.normcase(str(pat)).replace("\\", "/")
                v = os.path.normcase(proc).replace("\\", "/")
                if fnmatch.fnmatchcase(v, p) or fnmatch.fnmatchcase(os.path.basename(v), p):
                    return {"ok": True, "scan": False, "reason": "trusted_process", "pattern": pat}
        if self.is_whitelisted(text):
            return {"ok": True, "scan": False, "reason": "whitelist", "host": host, "port": port}
        if self.is_excluded(text):
            return {"ok": True, "scan": False, "reason": "exclusion", "host": host, "port": port}
        return {"ok": True, "scan": True, "reason": "in_scope", "host": host, "port": port}

    @staticmethod
    def classify_content(text: str) -> list[str]:
        hay = str(text or "").casefold()
        return [cat for cat, words in _CONTENT_CATEGORIES.items()
                if any(word.casefold() in hay for word in words)]

    def evaluate_url(self, url: str, process_path: str = "", *,
                     url_classification: dict[str, Any] | None = None,
                     content: str = "") -> dict[str, Any]:
        scope = self.should_scan(url, process_path)
        parsed = urlparse(str(url) if "://" in str(url) else "https://" + str(url))
        host = (parsed.hostname or "").lower()
        snap = self.snapshot()
        popup_default = bool(snap.get("popup_for_url_block", True))
        if not scope.get("scan"):
            return {"ok": True, "action": "allow", "block": False, "popup": False,
                    "reason": scope.get("reason"), "host": host, "categories": [],
                    "scope": scope}
        blocked_cats = set(str(c).lower() for c in snap.get("blocked_categories", []))
        cats: list[str] = []
        reason = "in_scope"
        classification = url_classification if isinstance(url_classification, dict) else {}
        uc_cat = str(classification.get("category") or classification.get("label") or "").lower()
        uc_cats = [str(c).lower() for c in (classification.get("categories") or [])]
        if classification.get("malicious") or classification.get("block"):
            cats = [uc_cat] if uc_cat else uc_cats
            reason = "url_classification"
        elif uc_cat in blocked_cats:
            cats = [uc_cat]
            reason = "url_category"
        content_cats = self.classify_content(content) if content else []
        content_hit = [c for c in content_cats if c in blocked_cats]
        if content_hit:
            cats = list(dict.fromkeys(cats + content_hit))
            reason = "content_category"
        if not cats:
            return {"ok": True, "action": "allow", "block": False, "popup": False,
                    "reason": "clean", "host": host, "categories": [], "scope": scope}
        wl = self.is_whitelisted(url)
        if wl:
            return {"ok": True, "action": "allow", "block": False, "popup": False,
                    "reason": "whitelist_override", "host": host, "categories": cats,
                    "whitelist": wl}
        popup = popup_default
        page = (
            "<!doctype html><html><head><meta charset='utf-8'><title>DreamAV 已拦截</title></head>"
            "<body style='font-family:system-ui;background:#111;color:#eee;padding:48px'>"
            "<h1>DreamAV 已拦截该网站</h1>"
            f"<p>网址：{html.escape(str(url), quote=True)}</p>"
            f"<p>分类：{html.escape('、'.join(cats))}</p>"
            "<p>如确认安全，可在 DreamAV 的恶意网址拦截白名单中添加规则。</p></body></html>"
        )
        return {"ok": True, "action": "block", "block": True, "popup": popup,
                "reason": reason, "host": host, "categories": cats,
                "html": page, "scope": scope, "severity": "high"}

    def record_event(self, event: dict[str, Any]) -> dict[str, Any]:
        row = {**event, "time": _iso(), "ts": _now()}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("events", [])
            rows.append(row)
            if len(rows) > 300:
                del rows[:-300]
            return {"ok": True, "event": row}
        return self.mutate(_apply)

    def _status_locked(self, data: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "popup_for_url_block": bool(data.get("popup_for_url_block", True)),
                "scan_https_ports": list(data.get("scan_https_ports") or [443, 8443]),
                "trusted_processes": list(data.get("trusted_processes") or []),
                "blocked_categories": list(data.get("blocked_categories") or []),
                "available_categories": list(_ALLOWED_WEB_CATEGORIES),
                "url_whitelist": data.get("url_whitelist") or [],
                "content_whitelist": data.get("content_whitelist") or [],
                "exclusions": data.get("exclusions") or [],
                "events": (data.get("events") or [])[-60:]}

    def status(self) -> dict[str, Any]:
        return self.mutate(lambda data: self._status_locked(data))


# ===========================================================================
# 4. 高启发式扫描范围（U 盘/下载/Web，默认不勾选）
# ===========================================================================

_BINARY_EXTS = {".exe", ".dll", ".msi", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi",
                ".appx", ".msix", ".appxbundle", ".msixbundle"}
_ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".cab", ".iso", ".img"}
_SOURCE_ALIASES = {
    "usb": "usb", "removable": "usb", "外置存储": "usb", "u盘": "usb",
    "download": "download", "downloaded": "download", "下载": "download", "下载保护": "download",
    "web": "web", "network": "web", "网页": "web", "web扫描": "web",
}


class HighHeuristicPolicy(_Persistent):
    def __init__(self, path: Path | str) -> None:
        super().__init__(Path(path), {
            "usb": False,
            "download": False,
            "web": False,
            "heuristic_engine_ready": True,
            "events": [],
        })

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            for key in ("usb", "download", "web"):
                if key in patch:
                    data[key] = bool(patch[key])
            return self._status_locked(data)
        return self.mutate(_apply)

    def _status_locked(self, data: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "usb": bool(data.get("usb", False)),
                "download": bool(data.get("download", False)),
                "web": bool(data.get("web", False)),
                "defaults_unchecked": not (data.get("usb") or data.get("download") or data.get("web")),
                "note": "U 盘保护、下载保护、Web 扫描的高启发式扫描默认不勾选，由用户自行开启。",
                "events": (data.get("events") or [])[-50:]}

    def status(self) -> dict[str, Any]:
        return self.mutate(lambda data: self._status_locked(data))

    def decide(self, source: str, file_name: str, *, signed: bool = True,
               archive: bool | None = None, archive_malicious: bool = False,
               size: int = 0) -> dict[str, Any]:
        """纯判定：不写事件日志，供扫描管线在不改变用户配置的前提下探测范围。"""
        key = _SOURCE_ALIASES.get(str(source or "").strip().lower(), "")
        if not key:
            return {"ok": False, "error": f"未知来源: {source}"}
        snap = self.snapshot()
        name = os.path.basename(str(file_name or ""))
        ext = Path(name).suffix.casefold()
        is_archive = (ext in _ARCHIVE_EXTS) if archive is None else bool(archive)
        is_binary = ext in _BINARY_EXTS
        enabled = bool(snap.get(key, False))
        result = {"ok": True, "source": key, "enabled": enabled, "apply": False,
                  "heuristic": False, "action": "standard", "record_only": False,
                  "reason": "", "archive": is_archive, "binary": is_binary}
        if not enabled:
            result["reason"] = "该范围未开启高启发式扫描（默认不勾选）"
            return result
        if is_archive:
            result.update(apply=True, heuristic=True,
                          record_only=bool(archive_malicious),
                          action="record_only" if archive_malicious else "heuristic_scan",
                          reason="下载压缩包命中恶意时仅记录日志，不自动隔离"
                          if archive_malicious else "压缩包执行高启发式扫描")
        elif is_binary and not signed:
            result.update(apply=True, heuristic=True, action="heuristic_scan",
                          reason="无有效数字签名的可执行文件/驱动/安装包执行高启发式扫描")
        elif is_binary and signed:
            result.update(apply=True, heuristic=True, action="heuristic_scan",
                          reason="可执行文件执行高启发式扫描（已签名不免除检查）")
        else:
            result.update(apply=False, heuristic=False, action="standard",
                          reason="非可执行文件/压缩包，按常规扫描")
        return result

    def evaluate(self, source: str, file_name: str, *, signed: bool = True,
                 archive: bool | None = None, archive_malicious: bool = False,
                 size: int = 0) -> dict[str, Any]:
        result = self.decide(source, file_name, signed=signed, archive=archive,
                             archive_malicious=archive_malicious, size=size)
        if not result.get("ok") or not result.get("apply"):
            return result
        key = str(result["source"])
        name = os.path.basename(str(file_name or ""))
        is_archive = bool(result["archive"])

        def _apply(data: dict[str, Any]) -> None:
            rows = data.setdefault("events", [])
            rows.append({"ts": _now(), "time": _iso(), "source": key, "file_name": name,
                         "signed": bool(signed), "archive": is_archive,
                         "archive_malicious": bool(archive_malicious),
                         "action": result["action"], "record_only": result["record_only"],
                         "reason": result["reason"]})
            if len(rows) > 100:
                del rows[:-100]

        self.mutate(_apply)
        return result


# ===========================================================================
# 5. 0 日 / 自动化攻击防护（基于遥测的快速行为链检测）
# ===========================================================================

_STAGE_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("execution", re.compile(r"(powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|process|exec)", re.I)),
    ("discovery", re.compile(r"(whoami|systeminfo|net user|arp -a|nltest|recon|enum|scan|存活探测)", re.I)),
    ("persistence", re.compile(r"(runkey|startup|service|scheduled|schtasks|注册表|启动项|计划任务|服务)", re.I)),
    ("credential", re.compile(r"(lsass|credential|mimikatz|cookie|密码|凭据|浏览器数据)", re.I)),
    ("impact", re.compile(r"(ransom|encrypt|加密|删除卷影|vssadmin|bcdedit|protect|wiped|shadow)", re.I)),
    ("lateral", re.compile(r"(bruteforce|smb|admin\$|ipc\$|横向|爆破|wmi|psexec)", re.I)),
]


class ZeroDayAutomatedGuard(_Persistent):
    def __init__(self, path: Path | str, *, clock: Callable[[], float] | None = None) -> None:
        super().__init__(Path(path), {
            "enabled": True,
            "burst_window_s": 10.0,
            "burst_threshold": 8,
            "chain_window_s": 60.0,
            "dedupe_s": 120.0,
            "alerts": [],
            "stats": {"observed": 0, "rapid_automation": 0, "multi_stage_chain": 0},
        })
        self._clock = clock or time.time
        self._events: deque[dict[str, Any]] = deque(maxlen=1000)
        self._last_alert: dict[str, float] = {}

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            if "enabled" in patch:
                data["enabled"] = bool(patch["enabled"])
            for key, low, high in (("burst_window_s", 1.0, 300.0),
                                   ("burst_threshold", 3, 200),
                                   ("chain_window_s", 5.0, 600.0),
                                   ("dedupe_s", 1.0, 600.0)):
                if key in patch:
                    try:
                        v = float(patch[key])
                    except (TypeError, ValueError):
                        return {"ok": False, "error": f"{key} 必须是数字"}
                    v = max(low, min(v, high))
                    data[key] = int(v) if key == "burst_threshold" else v
            return self._status_locked(data)
        return self.mutate(_apply)

    @staticmethod
    def _stages_for(event: dict[str, Any]) -> set[str]:
        blob = " ".join(str(event.get(k) or "") for k in (
            "kind", "action", "rule", "detail", "path", "command", "target"))
        return {name for name, pattern in _STAGE_RULES if pattern.search(blob)}

    @staticmethod
    def _actor_for(event: dict[str, Any]) -> str:
        proc = str(event.get("process") or event.get("exe") or event.get("path") or "").strip()
        name = str(event.get("process_name") or event.get("name") or "").strip()
        pid = event.get("pid")
        base = name or os.path.basename(proc.replace("\\", "/")) or "unknown"
        return f"{base}:{pid}" if pid not in (None, "") else base

    def observe(self, event: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(event, dict):
            return {"ok": False, "error": "事件必须是对象"}
        now = float(self._clock())
        kind = str(event.get("kind") or "other")
        action = str(event.get("action") or "")
        # 只观察有安全意义的事件，忽略通知/提示/系统心跳
        if kind in ("prompt", "notification", "heartbeat"):
            return {"ok": True, "observed": False, "reason": "ignored_kind"}
        snap = self.snapshot()
        if not snap.get("enabled", True):
            return {"ok": True, "observed": False, "reason": "disabled"}
        severity = str(event.get("verdict") or event.get("severity") or "info").lower()
        weight = 1.0
        if action in ("blocked", "terminated", "quarantined", "denied"):
            weight += 2.0
        if severity in ("high", "critical"):
            weight += 2.0
        row = {
            "ts": now, "time": _iso(now), "actor": self._actor_for(event),
            "process": str(event.get("process") or event.get("path") or ""),
            "pid": event.get("pid"), "kind": kind, "action": action,
            "rule": str(event.get("rule") or ""), "detail": _text(event.get("detail") or "", 300),
            "stages": sorted(self._stages_for(event)), "weight": weight,
        }
        self._events.append(row)
        burst_window = float(snap.get("burst_window_s") or 10.0)
        chain_window = float(snap.get("chain_window_s") or 60.0)
        burst_threshold = int(snap.get("burst_threshold") or 8)
        dedupe = float(snap.get("dedupe_s") or 120.0)
        recent = [e for e in self._events if now - e["ts"] <= max(chain_window, burst_window)]
        actor_events = [e for e in recent if e["actor"] == row["actor"]]
        burst_events = [e for e in actor_events if now - e["ts"] <= burst_window]
        alert = None
        if len(burst_events) >= burst_threshold:
            alert = self._make_alert(
                "rapid_automation", row, now, dedupe,
                f"进程在 {burst_window:g} 秒内产生 {len(burst_events)} 次高危行为，疑似自动化攻击",
                [e["action"] or e["kind"] for e in burst_events[-8:]],
            )
        if alert is None:
            stage_events = [e for e in actor_events if now - e["ts"] <= chain_window and e["stages"]]
            stage_map: dict[str, dict[str, Any]] = {}
            for e in stage_events:
                for s in e["stages"]:
                    stage_map.setdefault(s, e)
            if len(stage_map) >= 3:
                alert = self._make_alert(
                    "multi_stage_chain", row, now, dedupe,
                    f"进程在 {chain_window:g} 秒内串联 {len(stage_map)} 个攻击阶段："
                    + "、".join(sorted(stage_map)),
                    [f"{e['time']} {e['kind']}:{e['action']} {e['detail']}" for e in stage_events[-12:]],
                )
        if alert is not None:
            def _save(data: dict[str, Any]) -> None:
                alerts = data.setdefault("alerts", [])
                alerts.append(alert)
                if len(alerts) > 200:
                    del alerts[:-200]
                stats = data.setdefault("stats", {})
                stats[alert["rule"]] = int(stats.get(alert["rule"]) or 0) + 1
            self.mutate(_save)
        return {"ok": True, "observed": True, "alert": alert, "weight": weight,
                "actor": row["actor"], "stages": row["stages"]}

    def _make_alert(self, rule: str, row: dict[str, Any], now: float, dedupe: float,
                    detail: str, evidence: list[str]) -> dict[str, Any] | None:
        key = f"{rule}:{row['actor']}"
        if now - self._last_alert.get(key, -1e18) < dedupe:
            return None
        self._last_alert[key] = now
        return {
            "id": f"zda_{int(now)}_{row['actor'].replace(':', '_')}",
            "ts": now, "time": _iso(now), "rule": rule, "severity": "critical"
            if rule == "rapid_automation" else "high",
            "actor": row["actor"], "process": row["process"], "pid": row["pid"],
            "detail": detail, "evidence": evidence,
            "recommended_action": "isolate_process",
            "note": "基于用户态遥测的 0 日/自动化攻击行为链告警，需结合 Guard 处置能力隔离进程。",
        }

    def alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.get("alerts", [])[-max(1, min(int(limit or 100), 200)):]

    def clear(self) -> dict[str, Any]:
        self._events.clear()
        self._last_alert.clear()
        return self.mutate(lambda data: (data.__setitem__("alerts", []),
                                         {"ok": True, "cleared": True})[1])

    def _status_locked(self, data: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "enabled": bool(data.get("enabled", True)),
                "burst_window_s": float(data.get("burst_window_s") or 10.0),
                "burst_threshold": int(data.get("burst_threshold") or 8),
                "chain_window_s": float(data.get("chain_window_s") or 60.0),
                "dedupe_s": float(data.get("dedupe_s") or 120.0),
                "stats": dict(data.get("stats") or {}),
                "alerts": (data.get("alerts") or [])[-80:],
                "recent_events": list(self._events)[-30:],
                "note": "0 日/自动化攻击行为链检测：基于遥测的快速攻击阶段串联与高频自动化判定。"}

    def status(self) -> dict[str, Any]:
        return self.mutate(lambda data: self._status_locked(data))


# ===========================================================================
# 6. 外部 OEM 引擎槽位（可选下载；产品代码不内置任何第三方商标）
# ===========================================================================

class OemEngineManager(_Persistent):
    def __init__(self, path: Path | str) -> None:
        super().__init__(Path(path), {
            "slots": {
                "slot1": {"label": "可选外部查杀引擎 A", "command": [], "enabled": False,
                          "timeout_s": 20.0, "installed": False},
                "slot2": {"label": "可选外部查杀引擎 B", "command": [], "enabled": False,
                          "timeout_s": 20.0, "installed": False},
            },
            "last_scan": {},
        })

    def configure(self, slot: str, patch: dict[str, Any]) -> dict[str, Any]:
        slot = str(slot or "").strip()
        if slot not in ("slot1", "slot2"):
            return {"ok": False, "error": "OEM 槽位只能是 slot1 或 slot2"}
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            row = data.setdefault("slots", {}).setdefault(slot, {
                "label": f"可选外部查杀引擎 {slot}", "command": [], "enabled": False, "timeout_s": 20.0})
            if "label" in patch:
                row["label"] = _text(patch["label"], 120)
            if "command" in patch:
                cmd = patch["command"]
                if isinstance(cmd, str):
                    cmd = [cmd]
                if not isinstance(cmd, list) or any(not isinstance(x, str) for x in cmd):
                    return {"ok": False, "error": "command 必须是字符串数组"}
                row["command"] = [x for x in cmd if x.strip()][:16]
            if "enabled" in patch:
                row["enabled"] = bool(patch["enabled"])
            if "timeout_s" in patch:
                try:
                    row["timeout_s"] = max(1.0, min(float(patch["timeout_s"]), 300.0))
                except (TypeError, ValueError):
                    return {"ok": False, "error": "timeout_s 必须是数字"}
            row["installed"] = bool(row.get("command")) and Path(row["command"][0]).is_file() \
                if row.get("command") else False
            return {"ok": True, "slot": slot, "item": dict(row)}
        return self.mutate(_apply)

    def probe(self, slot: str) -> dict[str, Any]:
        snap = self.snapshot()
        row = (snap.get("slots") or {}).get(str(slot))
        if not isinstance(row, dict):
            return {"ok": False, "error": "未知槽位"}
        cmd = row.get("command") or []
        exe = Path(str(cmd[0])) if cmd else None
        installed = bool(exe and exe.is_file())
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            data["slots"][str(slot)]["installed"] = installed
            return {"ok": True, "slot": slot, "installed": installed,
                    "executable": str(exe) if exe else "", "enabled": bool(row.get("enabled")),
                    "label": row.get("label", "")}
        return self.mutate(_apply)

    def scan(self, slot: str, path: str) -> dict[str, Any]:
        snap = self.snapshot()
        row = (snap.get("slots") or {}).get(str(slot))
        if not isinstance(row, dict):
            return {"ok": False, "error": "未知槽位"}
        if not row.get("enabled"):
            return {"ok": False, "error": "该外部引擎槽位未启用"}
        cmd = list(row.get("command") or [])
        if not cmd or not Path(cmd[0]).is_file():
            return {"ok": False, "error": "外部引擎未安装或可执行文件不存在"}
        if not path or not Path(path).is_file():
            return {"ok": False, "error": "待扫描文件不存在"}
        argv = [*cmd, str(path)]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=float(row.get("timeout_s") or 20.0),
                                  shell=False, encoding="utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "外部引擎扫描超时"}
        except OSError as exc:
            return {"ok": False, "error": f"外部引擎启动失败: {exc}"}
        payload: dict[str, Any] = {}
        for line in reversed((proc.stdout or "").strip().splitlines()):
            try:
                value = json.loads(line)
                if isinstance(value, dict):
                    payload = value
                    break
            except ValueError:
                continue
        result = {
            "ok": proc.returncode == 0 or (
                proc.returncode == 2 and str(payload.get("verdict") or "") == "malicious"),
            "slot": slot, "returncode": proc.returncode,
            "verdict": str(payload.get("verdict") or ("malicious" if proc.returncode == 2 else "unknown")),
            "score": float(payload.get("score") or 0.0),
            "detail": _text(payload.get("detail") or (proc.stderr or "")[:300], 500),
            "engine": _text(payload.get("engine") or "", 120),
            "engine_version": _text(payload.get("engine_version") or "", 40),
            "protocol_version": payload.get("protocol_version"),
            "sha256": _text(payload.get("sha256") or "", 64),
            "raw_stdout": _text(proc.stdout, 1000), "raw_stderr": _text(proc.stderr, 500),
            "time": _iso(),
        }
        def _apply(data: dict[str, Any]) -> None:
            data["last_scan"] = dict(result)
        self.mutate(_apply)
        return result

    @staticmethod
    def reference_cli() -> dict[str, Any]:
        """定位随 DreamAV 交付的 Rust 参考 OEM 引擎（dreamav-core-cli oem-scan）。"""
        try:
            from .. import rust_core

            path = rust_core.cli_path()
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "path": "", "error": f"{type(exc).__name__}: {exc}"}
        if path is None:
            return {"available": False, "path": "",
                    "error": "未找到 dreamav-core-cli（请先构建 Rust 核心或设置 DREAMAV_RUST_CORE_CLI）"}
        return {"available": True, "path": str(path), "error": ""}

    def install_reference(self, slot: str = "slot1") -> dict[str, Any]:
        """把 Rust 参考 OEM 引擎真实接入指定槽位（外部子进程 JSON 协议）。"""
        info = self.reference_cli()
        if not info.get("available"):
            return {"ok": False, "error": info.get("error") or "参考 OEM 引擎不可用"}
        slot = str(slot or "slot1")
        res = self.configure(slot, {
            "label": "DreamAV 参考 OEM 引擎（Rust）",
            "command": [str(info["path"]), "oem-scan"],
            "enabled": True,
            "timeout_s": 20.0,
        })
        if res.get("ok"):
            res = {**res, "reference": True, "reference_path": str(info["path"])}
        return res

    def status(self) -> dict[str, Any]:
        snap = self.snapshot()
        slots = []
        for key in ("slot1", "slot2"):
            row = dict((snap.get("slots") or {}).get(key) or {})
            cmd = row.get("command") or []
            row["slot"] = key
            row["installed"] = bool(cmd and Path(str(cmd[0])).is_file())
            slots.append(row)
        ref = self.reference_cli()
        return {"ok": True, "slots": slots, "last_scan": snap.get("last_scan") or {},
                "reference": {"available": bool(ref.get("available")),
                              "path": str(ref.get("path") or ""),
                              "error": str(ref.get("error") or ""),
                              "command": [str(ref.get("path") or ""), "oem-scan"]
                              if ref.get("available") else []},
                "note": "外部查杀引擎为可选下载槽位，默认不启用；支持第三方 JSON 协议或一键接入 "
                        "DreamAV 参考 OEM 引擎（Rust 子进程）。"}