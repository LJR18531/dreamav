"""Web/恶意网址防护的用户白名单（永不拦截规则），支持通配后缀与原地编辑。

与 ``scan.exclusions`` 的文件扫描排除项不同：这里只控制恶意网址阻断判定，
不会关闭文件实时保护，也不会删除恶意网址库里已有的原始条目。

匹配语义
--------
一条规则 ``example.com`` 或 ``*.example.com`` 都表示 ``example.com`` 及其
所有子域（与 Chromium DNR ``requestDomains`` 的域名边界一致）。因此
``*.dp.cleanip.io`` 可以一次覆盖随机前缀的
``f10.<hash>.dp.cleanip.io``；``notexample.com`` 不会被误匹配。输入会规范为
小写、去尾部点、可选前导 ``*.``；不接受 IP、私网/保留 TLD、端口或路径。
白名单按“允许优先”覆盖本地恶意网址查询，但原始黑名单条目仍保留用于审计/导出。
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from ..config import DATA_DIR
from . import url_library

__all__ = [
    "ALLOWLIST_FILE",
    "MAX_ALLOW_RULES",
    "AllowlistError",
    "add_rule",
    "clear",
    "is_allowed",
    "list_rules",
    "match_domain",
    "normalize_pattern",
    "remove_rule",
    "status",
    "update_rule",
]

ALLOWLIST_FILE = DATA_DIR / "rules" / "url_allowlist.json"
MAX_ALLOW_RULES = 10_000
_NOTE_MAX = 200
_LOCK = threading.RLock()


class AllowlistError(ValueError):
    """可直接展示给用户的 Web 白名单错误。"""


def _file() -> Path:
    return Path(ALLOWLIST_FILE)


def normalize_pattern(value: Any) -> dict[str, Any]:
    """把用户输入规范成 ``{pattern, domain, wildcard}``；无效时抛 AllowlistError。"""
    raw = str(value or "").strip().strip("\"'")
    if not raw:
        raise AllowlistError("域名规则不能为空")
    if len(raw) > 500 or any(ch.isspace() or ch < " " for ch in raw):
        raise AllowlistError("域名规则过长或包含空白/控制字符")
    wildcard = False
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
        except ValueError as exc:
            raise AllowlistError("网址格式无效") from exc
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise AllowlistError("只支持 http/https 域网址")
        try:
            has_port = parsed.port is not None
        except ValueError as exc:
            raise AllowlistError("网址端口无效") from exc
        if (parsed.username or parsed.password or has_port
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise AllowlistError("只填写域名，不含账号、端口、路径或查询参数")
        raw = parsed.hostname
        if raw.startswith("*."):
            wildcard = True
            raw = raw[2:]
    elif raw.startswith("*."):
        wildcard = True
        raw = raw[2:]
    if any(ch in raw for ch in "/?#@:[]"):
        raise AllowlistError("只填写域名，不含协议、端口、路径或账号")
    domain = raw.strip().rstrip(".").lower()
    if not domain or len(domain) > 253:
        raise AllowlistError("域名格式无效")
    if not url_library._valid_domain(domain):  # noqa: SLF001 - 同一域名校验口径
        raise AllowlistError("域名格式无效，或不支持 IP/私网/保留域名")
    pattern = f"*.{domain}" if wildcard else domain
    return {"pattern": pattern, "domain": domain, "wildcard": wildcard}


def _empty() -> dict[str, Any]:
    return {"version": 1, "rules": [], "updated": ""}


def _validate_document(raw: Any, *, strict: bool) -> dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("version") != 1 or not isinstance(raw.get("rules"), list):
        if strict:
            raise AllowlistError("Web 白名单文件格式损坏")
        return _empty()
    rows = raw["rules"]
    if len(rows) > MAX_ALLOW_RULES:
        if strict:
            raise AllowlistError("Web 白名单条目超过上限")
        rows = rows[:MAX_ALLOW_RULES]
    rules: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            if strict:
                raise AllowlistError("Web 白名单包含不是对象的条目")
            continue
        try:
            normalized = normalize_pattern(row.get("pattern"))
        except AllowlistError:
            if strict:
                raise
            continue
        domain = normalized["domain"]
        if domain in seen:
            if strict:
                raise AllowlistError("Web 白名单包含重复域名")
            continue
        seen.add(domain)
        rule_id = str(row.get("id") or "")
        if not rule_id or len(rule_id) > 80 or "\x00" in rule_id:
            if strict:
                raise AllowlistError("Web 白名单条目 ID 无效")
            rule_id = f"weballow-{uuid.uuid4().hex[:10]}"
        enabled = row.get("enabled", True)
        if type(enabled) is not bool:
            if strict:
                raise AllowlistError("Web 白名单 enabled 必须是布尔值")
            enabled = True
        note = str(row.get("note") or "")
        if len(note) > _NOTE_MAX or "\x00" in note:
            if strict:
                raise AllowlistError("Web 白名单备注过长或包含 NUL")
            note = note[:_NOTE_MAX].replace("\x00", "")
        revision = row.get("revision", 1)
        if type(revision) is not int or revision < 1:
            if strict:
                raise AllowlistError("Web 白名单 revision 无效")
            revision = 1
        created = row.get("created", 0.0)
        updated = row.get("updated", 0.0)
        try:
            created, updated = float(created), float(updated)
        except (TypeError, ValueError):
            if strict:
                raise AllowlistError("Web 白名单时间无效") from None
            created = updated = 0.0
        rules.append({
            "id": rule_id, "pattern": normalized["pattern"], "domain": domain,
            "wildcard": normalized["wildcard"], "note": note, "enabled": enabled,
            "source": "user", "created": created, "updated": updated,
            "revision": revision,
        })
    return {"version": 1, "rules": rules, "updated": str(raw.get("updated") or "")}


def _load(*, strict: bool) -> dict[str, Any]:
    try:
        text = _file().read_text(encoding="utf-8")
    except FileNotFoundError:
        return _empty()
    except OSError as exc:
        if strict:
            raise AllowlistError(f"无法读取 Web 白名单：{type(exc).__name__}") from exc
        return _empty()
    try:
        raw = json.loads(text)
    except ValueError as exc:
        if strict:
            raise AllowlistError("Web 白名单不是有效 JSON") from exc
        return _empty()
    return _validate_document(raw, strict=strict)


def _write(rules: list[dict[str, Any]]) -> None:
    target = _file()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"version": 1, "rules": rules[:MAX_ALLOW_RULES],
                          "updated": time.strftime("%Y-%m-%d %H:%M:%S")},
                         ensure_ascii=False, separators=(",", ":")) + "\n"
    fd, tmp = tempfile.mkstemp(prefix="url_allowlist.", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def _note(value: Any) -> str:
    note = str(value or "").strip()
    if len(note) > _NOTE_MAX or "\x00" in note:
        raise AllowlistError(f"备注最长 {_NOTE_MAX} 个字符且不能包含 NUL")
    return note


def _revision_ok(rule: dict[str, Any], expected_revision: Any) -> bool:
    return expected_revision is None or rule.get("revision") == expected_revision


def list_rules() -> list[dict[str, Any]]:
    with _LOCK:
        return [dict(row) for row in _load(strict=True)["rules"]]


def status() -> dict[str, Any]:
    with _LOCK:
        try:
            rows = _load(strict=True)["rules"]
        except AllowlistError as exc:
            return {"ok": False, "error": str(exc), "count": 0, "enabled_count": 0,
                    "rules": [], "patterns": []}
        enabled = [row for row in rows if row["enabled"]]
        return {
            "ok": True, "count": len(rows), "enabled_count": len(enabled),
            "rules": [dict(row) for row in rows],
            "patterns": [row["pattern"] for row in enabled],
            "note": "域名规则覆盖该域及其子域；白名单只覆盖恶意网址阻断，不关闭文件防护。",
        }


def add_rule(pattern: Any, note: Any = "") -> dict[str, Any]:
    normalized = normalize_pattern(pattern)
    clean_note = _note(note)
    with _LOCK:
        document = _load(strict=True)
        rows = document["rules"]
        if len(rows) >= MAX_ALLOW_RULES:
            raise AllowlistError(f"Web 白名单最多 {MAX_ALLOW_RULES} 条")
        if any(row["domain"] == normalized["domain"] for row in rows):
            raise AllowlistError("该域名（含通配形式）已在白名单中")
        now = time.time()
        rule = {
            "id": f"weballow-{uuid.uuid4().hex[:10]}", **normalized,
            "note": clean_note, "enabled": True, "source": "user",
            "created": now, "updated": now, "revision": 1,
        }
        rows.append(rule)
        _write(rows)
        return dict(rule)


def update_rule(rule_id: str, *, pattern: Any = None, note: Any = None,
                enabled: Any = None, expected_revision: Any = None) -> dict[str, Any]:
    target_id = str(rule_id or "").strip()
    with _LOCK:
        document = _load(strict=True)
        rows = document["rules"]
        existing = next((row for row in rows if row["id"] == target_id), None)
        if existing is None:
            raise AllowlistError("Web 白名单规则不存在")
        if not _revision_ok(existing, expected_revision):
            raise AllowlistError("白名单规则已被其他操作修改，请刷新后重试")
        updated = dict(existing)
        if pattern is not None:
            normalized = normalize_pattern(pattern)
            if any(row["id"] != target_id and row["domain"] == normalized["domain"] for row in rows):
                raise AllowlistError("该域名（含通配形式）已在白名单中")
            updated.update(normalized)
        if note is not None:
            updated["note"] = _note(note)
        if enabled is not None:
            if type(enabled) is not bool:
                raise AllowlistError("enabled 必须是布尔值")
            updated["enabled"] = enabled
        updated["revision"] = int(existing["revision"]) + 1
        updated["updated"] = time.time()
        rows = [updated if row["id"] == target_id else row for row in rows]
        _write(rows)
        return dict(updated)


def remove_rule(rule_id: str, *, expected_revision: Any = None) -> bool:
    target_id = str(rule_id or "").strip()
    with _LOCK:
        document = _load(strict=True)
        rows = document["rules"]
        existing = next((row for row in rows if row["id"] == target_id), None)
        if existing is None:
            return False
        if not _revision_ok(existing, expected_revision):
            raise AllowlistError("白名单规则已被其他操作修改，请刷新后重试")
        _write([row for row in rows if row["id"] != target_id])
        return True


def clear() -> int:
    with _LOCK:
        rows = _load(strict=True)["rules"]
        _write([])
        return len(rows)


def _query_domain(domain: Any) -> str:
    text = str(domain or "").strip().strip("\"'").lower().rstrip(".")
    if "://" in text:
        try:
            text = urlsplit(text).hostname or ""
        except ValueError:
            return ""
    return text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].rstrip(".")


def _matches(domain: str, rule: dict[str, Any]) -> bool:
    if not domain or not rule.get("enabled"):
        return False
    base = str(rule.get("domain") or "").lower().rstrip(".")
    return bool(base) and (domain == base or domain.endswith("." + base))


def is_allowed(domain: Any, rules: Iterable[dict[str, Any]] | None = None) -> bool:
    value = _query_domain(domain)
    if not value or not url_library._valid_domain(value):  # noqa: SLF001
        return False
    rows = rules if rules is not None else status().get("rules", [])
    return any(_matches(value, rule) for rule in rows)


def match_domain(domain: Any, rules: Iterable[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """返回命中的白名单规则；输入不是合法公共域名时返回 None。"""
    value = _query_domain(domain)
    if not value or not url_library._valid_domain(value):  # noqa: SLF001
        return None
    rows = rules if rules is not None else status().get("rules", [])
    for rule in rows:
        if _matches(value, rule):
            return dict(rule)
    return None
