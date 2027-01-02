"""云镜网络 IOC 遏制：把报告中明确列出的公网 IP 变成可撤销的主机防火墙封禁。

诚实边界：
- 只处理 ``ioc.ip`` 一类**明确标注为 IP** 的字段；不解析域名、不做 DNS
  解析、不把 URL 里的主机名当 IP。报告里的静态字符串可能只是样本内容，
  因此自动封禁必须同时满足「动态沙箱、样本确实执行、结论达到阈值」。
- 封禁复用 ``dreamav.network.wfp``（Windows 防火墙 / WFP 之上的
  ``New-NetFirewallRule``），不是自定义 WFP callout；需要管理员权限。
  没有管理员权限时返回真实错误，不谎报已封禁。
- 记录写在 ``data/cloudmirror/network_blocks.json``，只用于去重、展示和撤销；
  它不是「系统当前防火墙状态」的镜像，重装防火墙/手动删规则后可能失配。
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..config import DATA_DIR

log = logging.getLogger(__name__)

MAX_BLOCK_ADDRESSES = 32
_IP_TYPES = {
    "ip", "ips", "ipv4", "ipv6", "address", "addresses", "remote",
    "remote_ip", "remote_ips", "destination", "destinations", "c2", "c2_ips",
}
_IP_FIELDS = ("ip", "address", "remote", "remote_address", "host", "value", "endpoint")
# 公共 DNS 常被样本/配置文本引用；把它们封了会让整台机器无法解析域名。
# 这是保守跳过，不是「这些地址安全」的判断。
_NEVER_BLOCK = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
    "149.112.112.112", "208.67.222.222", "208.67.220.220",
    "64.6.64.6", "64.6.65.6", "77.88.8.8", "77.88.8.1",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
}


def normalize_public_ip(value: Any) -> str:
    """把 ``1.2.3.4`` / ``1.2.3.4:443`` / ``[2001:db8::1]:443`` / URL 转成公网 IP。

    私网、回环、链路本地、保留/文档地址和公共 DNS 一律返回空串。IPv6 返回
    压缩后的规范文本，便于去重。
    """
    text = str(value or "").strip().strip("\"'")
    if not text or len(text) > 512:
        return ""
    if "://" in text:
        try:
            text = urlsplit(text).hostname or ""
        except ValueError:
            return ""
    if text.startswith("["):
        end = text.find("]")
        if end <= 0:
            return ""
        text = text[1:end]
    elif text.count(":") == 1 and "." in text:
        host, _, port = text.rpartition(":")
        if port.isdigit():
            text = host
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return ""
    if (not address.is_global or address.is_multicast or address.is_loopback
            or address.is_link_local or address.is_reserved
            or address.is_unspecified):
        return ""
    normalized = str(address)
    if normalized in _NEVER_BLOCK:
        return ""
    return normalized


def _values(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        for key in _IP_FIELDS:
            if key in value:
                yield from _values(value.get(key))
        return
    if isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _values(item)
        return
    if value is not None:
        yield str(value)


def extract_ip_iocs(iocs: Iterable[Any] | None, *, limit: int = MAX_BLOCK_ADDRESSES) -> list[str]:
    """从 ``CloudMirrorResult.iocs`` 提取公网 IP，稳定去重并限制数量。"""
    found: list[str] = []
    seen: set[str] = set()
    for item in iocs or []:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type") or "").strip().lower()
        if kind not in _IP_TYPES:
            continue
        for raw in _values(item.get("value")):
            address = normalize_public_ip(raw)
            if address and address not in seen:
                seen.add(address)
                found.append(address)
                if len(found) >= max(1, int(limit)):
                    return found
    return found


def _default_block(remote_address: str, *, name: str = "", protocol: str = "ANY") -> dict[str, Any]:
    from ..network import wfp

    return wfp.block(remote_address=remote_address, protocol=protocol, name=name)


def _default_unblock(display_name: str) -> dict[str, Any]:
    from ..network import wfp

    return wfp.unblock(display_name)


class NetworkBlocker:
    """带持久化去重的 C2 IP 封禁器；``block_fn`` 可注入，便于离线测试。"""

    def __init__(
        self,
        store_path: Path | str | None = None,
        *,
        block_fn: Callable[..., dict[str, Any]] | None = None,
        unblock_fn: Callable[[str], dict[str, Any]] | None = None,
    ) -> None:
        self.path = Path(store_path) if store_path else DATA_DIR / "cloudmirror" / "network_blocks.json"
        self._block_fn = block_fn or _default_block
        self._unblock_fn = unblock_fn or _default_unblock
        self._lock = threading.RLock()
        self._entries: dict[str, dict[str, Any]] = {}
        self._load_error = ""
        self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("version") != 1:
                raise ValueError("网络封禁记录格式无效")
            entries = data.get("entries")
            if not isinstance(entries, list):
                raise ValueError("网络封禁记录 entries 无效")
            loaded: dict[str, dict[str, Any]] = {}
            for item in entries[:1000]:
                if not isinstance(item, dict):
                    continue
                address = normalize_public_ip(item.get("address"))
                if not address:
                    continue
                loaded[address] = {
                    "address": address,
                    "rule": str(item.get("rule") or ""),
                    "created_at": str(item.get("created_at") or ""),
                    "job_id": str(item.get("job_id") or ""),
                    "verdict": str(item.get("verdict") or ""),
                    "reason": str(item.get("reason") or ""),
                }
            self._entries = loaded
        except FileNotFoundError:
            return
        except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
            self._load_error = f"{type(exc).__name__}: {exc}"

    def _save(self) -> None:
        payload = {"version": 1, "updated": time.strftime("%Y-%m-%d %H:%M:%S"),
                   "entries": list(self._entries.values())}
        content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=self.path.name + ".", suffix=".tmp",
                                   dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
        finally:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass

    def active(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._entries.values()]

    def status(self) -> dict[str, Any]:
        with self._lock:
            entries = [dict(item) for item in self._entries.values()]
        return {
            "ok": not self._load_error,
            "count": len(entries),
            "entries": entries,
            "path": str(self.path),
            "error": self._load_error,
            "note": "封禁使用 Windows 防火墙/WFP 规则，需要管理员权限；"
                    "自动封禁仅对动态沙箱中实际执行的恶意样本生效。",
        }

    def block(self, addresses: Iterable[Any], *, reason: str = "", job_id: str = "",
              verdict: str = "", protocol: str = "ANY") -> dict[str, Any]:
        """封禁一组 IP；返回真实成功/失败明细，部分成功不伪装成全部成功。"""
        candidates: list[str] = []
        invalid: list[str] = []
        seen: set[str] = set()
        for raw in addresses or []:
            address = normalize_public_ip(raw)
            if not address:
                text = str(raw or "").strip()
                if text:
                    invalid.append(text)
                continue
            if address not in seen:
                seen.add(address)
                candidates.append(address)
        candidates = candidates[:MAX_BLOCK_ADDRESSES]
        added: list[str] = []
        skipped: list[str] = []
        errors: list[dict[str, str]] = []
        with self._lock:
            if self._load_error:
                return {"ok": False, "added": [], "skipped": [],
                        "invalid": invalid,
                        "error": f"网络封禁记录无法读取，拒绝覆盖：{self._load_error}"}
            for address in candidates:
                if address in self._entries:
                    skipped.append(address)
                    continue
                rule_name = f"NET-{address.replace(':', '_')}"[:60]
                try:
                    response = self._block_fn(remote_address=address, protocol=protocol,
                                              name=rule_name)
                except Exception as exc:  # noqa: BLE001 - 单条失败不应中断其余地址
                    errors.append({"address": address, "error": f"{type(exc).__name__}: {exc}"})
                    continue
                if not isinstance(response, dict) or not response.get("ok"):
                    error = (response or {}).get("error") if isinstance(response, dict) else ""
                    errors.append({"address": address, "error": str(error or "防火墙规则创建失败")})
                    continue
                display = str(((response.get("rule") or {}) if isinstance(response.get("rule"), dict)
                                else {}).get("DisplayName") or rule_name)
                self._entries[address] = {
                    "address": address,
                    "rule": display,
                    "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "job_id": str(job_id or ""),
                    "verdict": str(verdict or ""),
                    "reason": str(reason or ""),
                }
                added.append(address)
            if added:
                try:
                    self._save()
                except OSError as exc:
                    # 记录没落盘时不能假装封禁可撤销：尽力回滚刚创建的规则。
                    for address in added:
                        entry = self._entries.pop(address, None)
                        if entry and entry.get("rule"):
                            try:
                                self._unblock_fn(str(entry["rule"]))
                            except Exception:
                                log.debug("回滚网络封禁规则失败: %s", address, exc_info=True)
                    return {"ok": False, "added": [], "skipped": skipped,
                            "invalid": invalid,
                            "error": f"封禁记录保存失败，已尝试回滚：{exc}"}
        return {
            "ok": not errors and not invalid,
            "added": added,
            "skipped": skipped,
            "invalid": invalid,
            "errors": errors,
        }

    def unblock(self, address: str) -> dict[str, Any]:
        normalized = normalize_public_ip(address)
        if not normalized:
            return {"ok": False, "error": "不是公网 IP"}
        with self._lock:
            if self._load_error:
                return {"ok": False, "error": f"网络封禁记录无法读取：{self._load_error}"}
            entry = self._entries.get(normalized)
            if entry is None:
                return {"ok": False, "error": "该 IP 没有 DreamAV 网络封禁记录"}
            try:
                response = self._unblock_fn(str(entry.get("rule") or ""))
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            if not isinstance(response, dict) or not response.get("ok"):
                error = (response or {}).get("error") if isinstance(response, dict) else ""
                return {"ok": False, "error": str(error or "删除防火墙规则失败")}
            removed = self._entries.pop(normalized, None)
            try:
                self._save()
            except OSError as exc:
                if removed is not None:
                    self._entries[normalized] = removed
                return {"ok": False, "error": f"记录保存失败：{exc}"}
        return {"ok": True, "removed": normalized}

    def clear(self) -> dict[str, Any]:
        removed: list[str] = []
        failed: list[dict[str, str]] = []
        with self._lock:
            if self._load_error:
                return {"ok": False, "removed": [], "failed": [],
                        "error": f"网络封禁记录无法读取：{self._load_error}"}
            snapshot = dict(self._entries)
            for address, entry in list(self._entries.items()):
                try:
                    response = self._unblock_fn(str(entry.get("rule") or ""))
                except Exception as exc:  # noqa: BLE001
                    failed.append({"address": address, "error": f"{type(exc).__name__}: {exc}"})
                    continue
                if isinstance(response, dict) and response.get("ok"):
                    self._entries.pop(address, None)
                    removed.append(address)
                else:
                    failed.append({"address": address,
                                   "error": str((response or {}).get("error") if isinstance(response, dict)
                                                else "删除防火墙规则失败")})
            if removed:
                try:
                    self._save()
                except OSError as exc:
                    self._entries = snapshot
                    return {"ok": False, "removed": [], "failed": failed,
                            "error": f"记录保存失败，内存记录已回滚：{exc}"}
        return {"ok": not failed, "removed": removed, "failed": failed,
                "count": len(removed)}
