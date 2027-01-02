"""DreamAV 本地情报库运行期查询器。

数据来自 ``dreamav/intel/huorong_extract.py`` 转换生成的
``data/intel/dreamav_intel.sqlite3``（DreamAV 自有格式）。

说明：这里的“火绒兼容指纹”是依据公开/逆向分析还原出的文件内容指纹
（h1 快速 CRC32 采样 + h2 SHA1/Murmur 混合）。当前实现覆盖**非 PE 数据流**
（脚本、文档、配置等）；PE 文件的专用规范化哈希未纳入，PE 样本继续由
DreamAV 现有 PE 特征/烛龙/模型引擎判断。
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import struct
import threading
import zlib
from pathlib import Path
from typing import Any

from ..config import DATA_DIR

INTEL_DIR = DATA_DIR / "intel"
INTEL_DB = INTEL_DIR / "dreamav_intel.sqlite3"
MANIFEST_FILE = INTEL_DIR / "dreamav_intel_manifest.json"

_M = 0x5BD1E995
_MASK32 = 0xFFFFFFFF
_MASK64 = 0xFFFFFFFFFFFFFFFF


def _mix32(value: int) -> int:
    c = (value * _M) & _MASK32
    return ((((c >> 24) ^ c) * _M) & _MASK32)


def huorong_stream_fingerprint(data: bytes, size: int | None = None) -> tuple[int, int]:
    """计算非 PE 数据流的（h1, h2）兼容指纹。

    h1：由 size>>12 的 8 字节小端值与前 256 字节、以及 0x400 步长采样字节
    连续 CRC32 得到（与 fire 引擎快速哈希分支一致）。
    h2：对最多 4MB 内容做 SHA1，再把 5 个 dword 用 Murmur2 风格混合。
    """
    if size is None:
        size = len(data)
    n = max(0, int(size))
    crc = zlib.crc32(struct.pack("<Q", n >> 12)) & _MASK32
    if data:
        crc = zlib.crc32(data[:256], crc) & _MASK32
        for off in range(0, 0x10000, 0x400):
            if off >= len(data):
                break
            crc = zlib.crc32(data[off:off + 1], crc) & _MASK32
    h1 = crc & _MASK32

    digest = hashlib.sha1(data[:0x400000]).digest()
    w = list(struct.unpack("<5I", digest))
    r9 = 0x19870700
    ebx = 0
    for i in range(0, 4, 2):
        r9 = (((r9 * _M) & _MASK32) ^ _mix32(w[i])) & _MASK32
        ebx = (((ebx * _M) & _MASK32) ^ _mix32(w[i + 1])) & _MASK32
    edx = (_mix32(w[4]) ^ ((r9 * _M) & _MASK32)) & _MASK32
    ecx = (((edx ^ (ebx >> 18)) * _M) & _MASK32)
    eax = ((ecx >> 22) ^ ebx) & _MASK32
    edx = (eax * _M) & _MASK32
    eax = ((edx >> 17) ^ ecx) & _MASK32
    ecx = (eax * _M) & _MASK32
    eax = ((ecx >> 19) ^ edx) & _MASK32
    eax = (eax * _M) & _MASK32
    h2 = ((ecx << 32) | eax) & _MASK64
    return h1, h2


def _norm_domain(value: str) -> str:
    text = str(value or "").strip().strip("\"'").lower().rstrip(".")
    if not text:
        return ""
    if "://" in text:
        try:
            from urllib.parse import urlsplit
            text = (urlsplit(text).hostname or "").lower().rstrip(".")
        except Exception:
            return ""
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    text = text.split("@")[-1]
    if text.startswith("*."):
        text = text[2:]
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.strip().lower().rstrip(".")


class IntelStore:
    """只读查询 ``dreamav_intel.sqlite3``；结果做进程内缓存。"""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path or INTEL_DB)
        self._fp_lock = threading.Lock()
        self._fp_index: dict[tuple[int, int], dict[str, str]] | None = None
        self._trusted_loaded = False
        self._trusted_exact: set[str] = set()
        self._trusted_wildcard: list[str] = []
        self._ips_loaded = False
        self._ip_rules: list[tuple[Any, str, str]] = []
        self._soft_loaded = False
        self._soft_names: set[str] = set()
        self._soft_app: dict[str, dict[str, str]] = {}
        self._risk_loaded = False
        self._risk_rows: list[dict[str, str]] = []
        self._behavior_loaded = False
        self._behavior_rows: list[dict[str, Any]] = []
        self._autorun_loaded = False
        self._autorun_rows: list[dict[str, Any]] = []
        self._autorun_compiled: list[tuple[re.Pattern[str] | None, re.Pattern[str] | None, dict[str, Any]]] = []
        self._autorun_compiled_ready = False
        self._autorun_lock = threading.Lock()
        self._hips_loaded = False
        self._hips_rules: list[dict[str, Any]] = []
        self._hips_user: list[dict[str, Any]] = []
        self._hips_auto: list[dict[str, Any]] = []

    # ---- 基础 ----
    def available(self) -> bool:
        return self.db_path.is_file()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        return con

    def _query(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        if not self.available():
            return []
        try:
            con = self._connect()
            try:
                return con.execute(sql, params).fetchall()
            finally:
                con.close()
        except sqlite3.Error:
            return []

    # ---- 指纹 ----
    def _ensure_fp_index(self) -> dict[tuple[int, int], dict[str, str]]:
        if self._fp_index is not None:
            return self._fp_index
        with self._fp_lock:
            if self._fp_index is not None:
                return self._fp_index
            index: dict[tuple[int, int], dict[str, str]] = {}
            if self.available():
                try:
                    con = self._connect()
                    try:
                        for row in con.execute(
                            "SELECT kind, key, h1, h2, name FROM fingerprints"
                        ):
                            try:
                                key = (int(row["h1"]), int(str(row["h2"]), 16))
                            except (TypeError, ValueError):
                                continue
                            index[key] = {
                                "kind": str(row["kind"]),
                                "key": str(row["key"]),
                                "name": str(row["name"]),
                            }
                    finally:
                        con.close()
                except sqlite3.Error:
                    index = {}
            self._fp_index = index
            return index

    def lookup_fingerprint(self, h1: int, h2: int) -> dict[str, str] | None:
        """按 (h1, h2) 走 SQLite 主键索引精确查询，避免首次调用加载 38 万行到内存字典。

        旧实现 ``_ensure_fp_index`` 在首次非 PE 扫描时构建全量 dict（约 1~3 秒、
        数百 MB 峰值内存）；``fingerprints`` 主键为 ``(kind, h1, h2)``，直接
        按 ``kind IN ('white','black')`` + h1/h2 查询可命中索引，单次约 1ms。
        ``_ensure_fp_index`` 保留给需要全量视图的调用方/测试，不在扫描热路径使用。
        """
        h1v = int(h1) & _MASK32
        h2v = int(h2) & _MASK64
        if not self.available():
            return None
        try:
            con = self._connect()
            try:
                row = con.execute(
                    "SELECT kind, key, name FROM fingerprints "
                    "WHERE kind IN ('white', 'black') AND h1 = ? AND h2 = ? "
                    "ORDER BY CASE kind WHEN 'white' THEN 0 ELSE 1 END LIMIT 1",
                    (h1v, f"{h2v:016x}"),
                ).fetchone()
            finally:
                con.close()
        except sqlite3.Error:
            return None
        if row is None:
            return None
        return {
            "kind": str(row["kind"]),
            "key": str(row["key"]),
            "name": str(row["name"]),
        }

    def fingerprint_count(self, kind: str | None = None) -> int:
        if not self.available():
            return 0
        try:
            con = self._connect()
            try:
                if kind:
                    row = con.execute(
                        "SELECT COUNT(*) AS c FROM fingerprints WHERE kind = ?", (kind,)
                    ).fetchone()
                else:
                    row = con.execute("SELECT COUNT(*) AS c FROM fingerprints").fetchone()
                return int(row["c"]) if row else 0
            finally:
                con.close()
        except sqlite3.Error:
            return 0

    # ---- 域名 ----
    def lookup_domain(self, domain: str) -> dict[str, Any] | None:
        """精确查询恶意域名；返回与 url_library.lookup 兼容的结构。"""
        value = _norm_domain(domain)
        if not value:
            return None
        rows = self._query(
            "SELECT category, source FROM domains WHERE domain = ?", (value,)
        )
        if not rows:
            return None
        cats = sorted({str(r["category"]) for r in rows if str(r["category"])})
        sources = sorted({str(r["source"]) for r in rows if str(r["source"])})
        return {
            "domain": value,
            "categories": cats or ["malicious"],
            "sources": sources or ["DreamAV 情报库"],
        }

    def lookup_domain_suffix(self, domain: str) -> dict[str, Any] | None:
        value = _norm_domain(domain)
        if not value:
            return None
        labels = value.split(".")
        for index in range(max(0, len(labels) - 1)):
            candidate = ".".join(labels[index:])
            hit = self.lookup_domain(candidate)
            if hit:
                hit["matched_domain"] = value
                hit["match_type"] = "exact" if index == 0 else "suffix"
                return hit
        return None

    def classify_domain(self, domain: str) -> list[dict[str, str]]:
        """查询网址分类库（赌博/色情/风险/新闻/购物等）。"""
        value = _norm_domain(domain)
        if not value:
            return []
        rows = self._query(
            "SELECT category, source FROM url_categories WHERE domain = ? ORDER BY category",
            (value,),
        )
        return [{"category": str(r["category"]), "source": str(r["source"])} for r in rows]

    def search_domains(self, query: str, limit: int = 50) -> list[dict[str, Any]]:
        q = _norm_domain(query) or str(query or "").strip().lower()
        if not q or not self.available():
            return []
        try:
            limit = max(1, min(200, int(limit)))
        except (TypeError, ValueError):
            limit = 50
        rows = self._query(
            "SELECT domain, category, source FROM domains "
            "WHERE domain LIKE ? OR domain LIKE ? ORDER BY domain LIMIT ?",
            (q + "%", "%" + q + "%", limit * 4),
        )
        grouped: dict[str, dict[str, Any]] = {}
        for row in rows:
            domain = str(row["domain"])
            item = grouped.setdefault(
                domain, {"domain": domain, "categories": [], "sources": []}
            )
            if str(row["category"]) not in item["categories"]:
                item["categories"].append(str(row["category"]))
            if str(row["source"]) not in item["sources"]:
                item["sources"].append(str(row["source"]))
        return list(grouped.values())[:limit]

    # ---- 可信域名 ----
    def _ensure_trusted(self) -> None:
        if self._trusted_loaded:
            return
        rows = self._query("SELECT domain FROM trusted_domains")
        exact: set[str] = set()
        wildcard: list[str] = []
        for row in rows:
            raw = str(row["domain"] or "").strip().strip("\"'").lower().rstrip(".")
            if not raw:
                continue
            if raw.startswith("*."):
                suffix = raw[2:]
                if suffix:
                    wildcard.append(suffix)
            else:
                # 兼容形如 "*.example.com" / ".example.com" 的条目
                if raw.startswith("."):
                    raw = raw[1:]
                if raw:
                    exact.add(raw)
        self._trusted_exact = exact
        self._trusted_wildcard = wildcard
        self._trusted_loaded = True

    def is_trusted_domain(self, domain: str) -> bool:
        value = _norm_domain(domain)
        if not value:
            return False
        self._ensure_trusted()
        if value in self._trusted_exact:
            return True
        return any(value == d or value.endswith("." + d) for d in self._trusted_wildcard)

    # ---- IP 黑名单 ----
    def _ensure_ips(self) -> None:
        if self._ips_loaded:
            return
        rules: list[tuple[Any, str, str]] = []
        for row in self._query("SELECT entry, memo, source FROM ips"):
            raw = str(row["entry"] or "").strip()
            if not raw:
                continue
            try:
                if "-" in raw and "/" not in raw:
                    a, b = raw.split("-", 1)
                    net = (ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip()))
                elif "/" in raw:
                    net = ipaddress.ip_network(raw, strict=False)
                else:
                    net = ipaddress.ip_address(raw)
                rules.append((net, str(row["memo"] or ""), str(row["source"] or "")))
            except ValueError:
                continue
        self._ip_rules = rules
        self._ips_loaded = True

    def lookup_ip(self, ip: str) -> dict[str, str] | None:
        addr = str(ip or "").strip()
        if not addr:
            return None
        try:
            target = ipaddress.ip_address(addr)
        except ValueError:
            return None
        self._ensure_ips()
        for rule, memo, source in self._ip_rules:
            hit = False
            if isinstance(rule, tuple):
                hit = rule[0] <= target <= rule[1]
            elif isinstance(rule, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                hit = target.version == rule.version and target in rule
            else:
                hit = target == rule
            if hit:
                return {"ip": addr, "memo": memo, "source": source}
        return None

    # ---- 驱动黑名单 ----
    def lookup_driver(self, sha256: str | None = None, filename: str | None = None) -> dict[str, Any] | None:
        if sha256:
            rows = self._query(
                "SELECT * FROM drivers WHERE lower(sha256) = ?", (str(sha256).lower(),)
            )
            if rows:
                return dict(rows[0])
        if filename:
            base = Path(str(filename)).name.lower()
            rows = self._query(
                "SELECT * FROM drivers WHERE lower(filename) = ?", (base,)
            )
            if rows:
                return dict(rows[0])
        return None

    # ---- 软件白名单 / 风险软件 ----
    def _ensure_soft(self) -> None:
        if self._soft_loaded:
            return
        names: set[str] = set()
        app: dict[str, dict[str, str]] = {}
        for row in self._query("SELECT name, kind, crc32 FROM software_whitelist"):
            name = str(row["name"] or "")
            if not name:
                continue
            names.add(name)
            if name.startswith("APP:"):
                token = name[4:].strip().lower()
                if token:
                    app[token] = {"name": name, "kind": str(row["kind"] or "APP")}
        self._soft_names = names
        self._soft_app = app
        self._soft_loaded = True

    def lookup_software(self, name_or_proc: str) -> dict[str, str] | None:
        raw = str(name_or_proc or "").strip()
        if not raw:
            return None
        self._ensure_soft()
        if raw in self._soft_names:
            return {"name": raw}
        stem = Path(raw.replace("\\", "/")).name.lower()
        if stem.endswith(".exe"):
            stem = stem[:-4]
        hit = self._soft_app.get(stem)
        return dict(hit) if hit else None

    def _ensure_risk(self) -> None:
        if self._risk_loaded:
            return
        cols = ("entry_key", "id", "name", "clsname", "recname", "target", "source")
        rows = self._query("SELECT entry_key, id, name, clsname, recname, target, source FROM risk_software")
        self._risk_rows = [{k: str(row[k] or "") for k in cols} for row in rows]
        # 兼容旧 schema（没有 entry_key/target/source 时把 name 当键）
        if self._risk_rows and not any(r.get("entry_key") for r in self._risk_rows):
            for r in self._risk_rows:
                r["entry_key"] = r.get("name", "")
        self._risk_loaded = True

    @staticmethod
    def _basename(raw: str) -> str:
        text = str(raw or "").strip().strip('"').replace("/", "\\")
        base = text.rsplit("\\", 1)[-1].strip()
        if base.lower().endswith(".exe"):
            return base[:-4].lower()
        return base.lower()

    def lookup_risk_software(self, name: str) -> dict[str, Any] | None:
        """按名称/规则名/程序基名查询风险软件（含 RSK 条目与 POPUP/PUP）。

        RiskSoftware_60 中同一个名称（如 PsExec）可能对应多条脱敏程序记录；
        命中多条时返回 ``matches`` 列表，保留全部条目。
        """
        raw = str(name or "").strip().lower()
        if not raw:
            return None
        self._ensure_risk()
        base = self._basename(raw)
        matches: list[dict[str, str]] = []
        for row in self._risk_rows:
            row_base = self._basename(row.get("target", ""))
            if (raw == row["name"].lower()
                    or raw in row["recname"].lower()
                    or raw == row["entry_key"].lower()
                    or (base and base == row_base)
                    or (base and row_base and base in row["name"].lower())):
                matches.append(dict(row))
        if not matches:
            return None
        first = dict(matches[0])
        if len(matches) > 1:
            first["matches"] = matches
        first["count"] = len(matches)
        return first

    def match_risk_software(self, text: str, limit: int = 4) -> list[dict[str, str]]:
        """从启动项命令行/路径里匹配风险软件或弹窗/PUP 定义（只返回命中的脱敏条目）。"""
        hay = str(text or "").replace("/", "\\").lower()
        if not hay:
            return []
        self._ensure_risk()
        basenames = {self._basename(part) for part in re.split(r"[\s\"']+", hay) if part}
        out: list[dict[str, str]] = []
        seen: set[str] = set()
        for row in self._risk_rows:
            cls = row.get("clsname", "").upper()
            key = row.get("entry_key") or row.get("name", "")
            if key in seen:
                continue
            hit = False
            if cls == "POPUP":
                token = row.get("name", "").strip().lower()
                disp = row.get("recname", "").strip().lower()
                if (len(token) >= 3 and token in hay) or (len(disp) >= 3 and disp in hay):
                    hit = True
            else:
                target = self._basename(row.get("target", ""))
                name_low = row.get("name", "").strip().lower()
                if target and target in basenames:
                    hit = True
                elif len(name_low) >= 3 and name_low in hay:
                    hit = True
            if hit:
                seen.add(key)
                out.append(dict(row))
                if len(out) >= max(1, int(limit)):
                    break
        return out

    def risk_software(self) -> list[dict[str, str]]:
        self._ensure_risk()
        return [dict(r) for r in self._risk_rows]

    def risk_software_summary(self) -> dict[str, Any]:
        self._ensure_risk()
        by_cls: dict[str, int] = {}
        by_name: dict[str, int] = {}
        for row in self._risk_rows:
            cls = row.get("clsname") or "UNKNOWN"
            by_cls[cls] = by_cls.get(cls, 0) + 1
            by_name[row.get("name", "")] = by_name.get(row.get("name", ""), 0) + 1
        return {"total": len(self._risk_rows), "by_class": by_cls, "unique_names": len(by_name)}

    # ---- 行为规则目录（只读情报；DreamAV 自有归一结构） ----
    def _ensure_behavior(self) -> None:
        if self._behavior_loaded:
            return
        cols = ("name", "category", "subfamily", "threshold", "policy_count",
                "exception_count", "has_control", "has_timeout")
        rows = self._query(
            "SELECT name, category, subfamily, threshold, policy_count, exception_count, "
            "has_control, has_timeout FROM behavior_rules ORDER BY name"
        )
        out: list[dict[str, Any]] = []
        for row in rows:
            item: dict[str, Any] = {"name": str(row["name"]), "category": str(row["category"] or ""),
                                    "subfamily": str(row["subfamily"] or "")}
            for k in ("threshold", "policy_count", "exception_count", "has_control", "has_timeout"):
                item[k] = int(row[k] or 0)
            out.append(item)
        self._behavior_rows = out
        self._behavior_loaded = True

    def lookup_behavior(self, name: str) -> dict[str, Any] | None:
        raw = str(name or "").strip()
        if not raw:
            return None
        self._ensure_behavior()
        low = raw.lower()
        for row in self._behavior_rows:
            if row["name"].lower() == low:
                return dict(row)
        # 支持家族/子家族前缀查询，例如 ADV:Ransom 或 Ransom/Genalocker
        probe = low[4:] if low.startswith("adv:") else low
        for row in self._behavior_rows:
            if probe and probe in row["name"].lower():
                return dict(row)
        return None

    def search_behavior(self, query: str = "", category: str = "", limit: int = 80) -> list[dict[str, Any]]:
        self._ensure_behavior()
        q = str(query or "").strip().lower()
        c = str(category or "").strip().lower()
        out: list[dict[str, Any]] = []
        for row in self._behavior_rows:
            if c and row["category"].lower() != c:
                continue
            if q and q not in row["name"].lower() and q not in row["subfamily"].lower():
                continue
            out.append(dict(row))
            if len(out) >= max(1, int(limit)):
                break
        return out

    def behavior_summary(self) -> dict[str, Any]:
        self._ensure_behavior()
        by_cat: dict[str, int] = {}
        policies = 0
        for row in self._behavior_rows:
            cat = row["category"] or "Other"
            by_cat[cat] = by_cat.get(cat, 0) + 1
            policies += int(row.get("policy_count") or 0)
        top = sorted(by_cat.items(), key=lambda kv: (-kv[1], kv[0]))
        return {"total": len(self._behavior_rows), "categories": dict(top),
                "policy_count": policies}

    # ---- 启动项画像（火绒 autoruns 目录 → DreamAV 自有匹配） ----
    @staticmethod
    def _wildcard_regex(pattern: str) -> re.Pattern[str] | None:
        text = str(pattern or "").strip()
        if not text or text == "*":
            return None
        parts: list[str] = []
        for ch in text.replace("/", "\\"):
            if ch == "*":
                parts.append(".*")
            elif ch == "?":
                parts.append(".")
            else:
                parts.append(re.escape(ch))
        try:
            return re.compile("^" + "".join(parts) + "$", re.IGNORECASE)
        except re.error:
            return None

    def _ensure_autorun(self) -> None:
        """只读取启动项画像行；通配正则按需编译（见 _ensure_autorun_compiled）。

        status()/autorun_summary()` 只需要行数统计，不应为了计数把 2000+ 条
        name/path 通配模式编译成正则（实测单次约 0.4s，且每个引擎实例都要付）。
        """
        if self._autorun_loaded:
            return
        with self._autorun_lock:
            if self._autorun_loaded:
                return
            rows = self._query(
                "SELECT kind, name_pattern, path_pattern, suggest, description, image "
                "FROM autorun_profiles ORDER BY kind, name_pattern"
            )
            items: list[dict[str, Any]] = []
            for row in rows:
                items.append({
                    "kind": str(row["kind"] or ""),
                    "name_pattern": str(row["name_pattern"] or ""),
                    "path_pattern": str(row["path_pattern"] or ""),
                    "suggest": int(row["suggest"] or 0),
                    "description": str(row["description"] or ""),
                    "image": str(row["image"] or ""),
                })
            self._autorun_rows = items
            self._autorun_loaded = True

    def _ensure_autorun_compiled(self) -> None:
        """首次真正匹配启动项时才编译通配正则，线程安全且只做一次。"""
        self._ensure_autorun()
        if self._autorun_compiled_ready:
            return
        with self._autorun_lock:
            if self._autorun_compiled_ready:
                return
            self._autorun_compiled = [
                (self._wildcard_regex(item["name_pattern"]),
                 self._wildcard_regex(item["path_pattern"]), item)
                for item in self._autorun_rows
            ]
            self._autorun_compiled_ready = True

    def lookup_autorun(self, name: str = "", command: str = "", path: str = "") -> dict[str, Any] | None:
        """按启动项名称/命令行/可执行路径匹配已知画像；返回最可信的一条。"""
        self._ensure_autorun_compiled()
        if not self._autorun_compiled:
            return None
        name_s = str(name or "").replace("/", "\\").strip()
        cmd_s = str(command or "").replace("/", "\\").strip().strip('"')
        path_s = str(path or "").replace("/", "\\").strip().strip('"')
        name_base = self._basename(name_s)
        name_cands: list[str] = []
        for cand in (name_s, name_base):
            if cand:
                name_cands.append(cand)
                name_cands.append("\\" + cand)
        path_cands: list[str] = []
        for raw in (path_s, cmd_s):
            if not raw:
                continue
            path_cands.append(raw)
            base = self._basename(raw)
            if base:
                path_cands.append("\\" + base)
                path_cands.append(base)
        best: tuple[int, dict[str, Any]] | None = None
        for name_re, path_re, item in self._autorun_compiled:
            name_ok = name_re is None or any(name_re.fullmatch(c) for c in name_cands)
            path_ok = path_re is None or any(path_re.fullmatch(c) for c in path_cands)
            if not name_re and not path_re:
                continue
            if name_re is not None and path_re is not None:
                if name_ok and path_ok:
                    score = 3
                elif path_ok:
                    score = 2
                elif name_ok and not path_s and not cmd_s:
                    score = 1
                else:
                    continue
            elif path_re is not None:
                if not path_ok:
                    continue
                score = 2
            else:
                if not name_ok:
                    continue
                score = 1
            if best is None or score > best[0]:
                match = dict(item)
                match["matched_by"] = "name+path" if name_ok and path_ok else (
                    "path" if path_ok else "name")
                best = (score, match)
                if score >= 3:
                    break
        return best[1] if best else None

    def autorun_summary(self) -> dict[str, Any]:
        self._ensure_autorun()
        by_kind: dict[str, int] = {}
        suggest: dict[str, int] = {}
        for row in self._autorun_rows:
            by_kind[row["kind"]] = by_kind.get(row["kind"], 0) + 1
            if row["suggest"]:
                suggest[row["kind"]] = suggest.get(row["kind"], 0) + 1
        return {"total": len(self._autorun_rows), "by_kind": by_kind,
                "suggest_disable": suggest}

    # ---- HIPS 防护基线 / 用户规则摘要 ----
    def _ensure_hips(self) -> None:
        if self._hips_loaded:
            return
        self._hips_rules = [
            {"source": str(r["source"] or ""), "category": str(r["category"] or ""),
             "recname": str(r["recname"] or ""), "target": str(r["target"] or ""),
             "power": int(r["power"] or 0), "tm": int(r["tm"] or 0)}
            for r in self._query("SELECT source, category, recname, target, power, tm FROM hips_rules")
        ]
        self._hips_user = [
            {"id": int(r["id"] or 0), "label": str(r["label"] or ""),
             "power": int(r["power"] or 0), "tm": int(r["tm"] or 0),
             "action_count": int(r["action_count"] or 0),
             "action_types": str(r["action_types"] or "")}
            for r in self._query("SELECT id, label, power, tm, action_count, action_types "
                                 "FROM hips_user_rules ORDER BY id")
        ]
        self._hips_auto = [
            {"mt": int(r["mt"] or 0), "at": int(r["at"] or 0), "count": int(r["count"] or 0)}
            for r in self._query("SELECT mt, at, count FROM hips_user_auto ORDER BY mt, at")
        ]
        self._hips_loaded = True

    def hips_summary(self) -> dict[str, Any]:
        self._ensure_hips()
        by_cat: dict[str, int] = {}
        by_source: dict[str, int] = {}
        for row in self._hips_rules:
            by_cat[row["category"]] = by_cat.get(row["category"], 0) + 1
            by_source[row["source"]] = by_source.get(row["source"], 0) + 1
        return {
            "system_rules": len(self._hips_rules), "by_category": by_cat,
            "by_source": by_source, "user_rules": len(self._hips_user),
            "auto_allow_rows": sum(x["count"] for x in self._hips_auto),
            "user_rule_labels": [x["label"] for x in self._hips_user[:20]],
        }

    def hips_rules(self, category: str = "", source: str = "") -> list[dict[str, Any]]:
        self._ensure_hips()
        c = str(category or "").strip().lower()
        s = str(source or "").strip().lower()
        return [dict(r) for r in self._hips_rules
                if (not c or r["category"].lower() == c) and (not s or r["source"].lower() == s)]

    def download_suffixes(self, proc: str = "") -> list[str]:
        """查询进程下载中临时后缀规则（download.db 自有转换）。"""
        if proc:
            rows = self._query("SELECT ext FROM download_rules WHERE lower(proc)=lower(?)", (proc,))
        else:
            rows = self._query("SELECT ext FROM download_rules ORDER BY proc, ext")
        return [str(r["ext"]) for r in rows if r["ext"]]

    def clean_catalog(self) -> list[dict[str, Any]]:
        return [{"category": str(r["category"]), "item_count": int(r["item_count"] or 0)}
                for r in self._query("SELECT category, item_count FROM clean_catalog ORDER BY category")]

    def popup_groups(self) -> list[dict[str, Any]]:
        return [
            {"gname": str(r["gname"] or ""), "enabled": int(r["enabled"] or 0),
             "item_count": int(r["item_count"] or 0), "window_count": int(r["window_count"] or 0)}
            for r in self._query("SELECT gname, enabled, item_count, window_count FROM popup_groups ORDER BY gname")
        ]

    def software_whitelist(self) -> list[str]:
        self._ensure_soft()
        return sorted(self._soft_names)

    # ---- 策略/其它 ----
    def policies(self, kind: str) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT name, payload FROM policies WHERE kind = ? ORDER BY name", (kind,)
        )
        out: list[dict[str, Any]] = []
        for row in rows:
            try:
                payload: Any = json.loads(str(row["payload"]))
            except Exception:
                payload = str(row["payload"])
            out.append({"name": str(row["name"]), "payload": payload})
        return out

    # ---- 状态 ----
    def scan_counts(self) -> dict[str, int]:
        """扫描引擎启动使用的轻量计数（不打开 SQLite、不算摘要）。

        构建清单 ``counts`` 已包含指纹/规则/启动项画像等规模，正常直接读取；
        清单缺失或字段不全时才回退到 ``status(include_summary=False)`` 做 SQL 统计。
        """
        keys = ("fingerprint_white", "fingerprint_black", "domains",
                "risk_software", "behavior_rules", "autorun_profiles")
        try:
            manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
            mc = manifest.get("counts") if isinstance(manifest, dict) else None
        except (OSError, ValueError):
            mc = None
        if isinstance(mc, dict):
            required = ("white_fingerprints", "black_fingerprints", "malicious_domain_rows",
                        "risk_software", "behavior_rules", "autorun_profiles")
            if all(key in mc for key in required):
                try:
                    return {
                        "fingerprint_white": int(mc["white_fingerprints"]),
                        "fingerprint_black": int(mc["black_fingerprints"]),
                        "domains": int(mc["malicious_domain_rows"]),
                        "risk_software": int(mc["risk_software"]),
                        "behavior_rules": int(mc["behavior_rules"]),
                        "autorun_profiles": int(mc["autorun_profiles"]),
                    }
                except (TypeError, ValueError):
                    pass
        if not self.available():
            return {key: 0 for key in keys}
        sql_counts = self.status(include_summary=False).get("counts") or {}
        return {key: int(sql_counts.get(key, 0) or 0) for key in keys}

    def status(self, *, include_summary: bool = True) -> dict[str, Any]:
        """情报库状态。``include_summary=False`` 只统计行数，供扫描引擎初始化用。

        扫描引擎启动只需要 counts 做引擎注册表描述；不必为此加载风险软件、行为、
        启动画像、HIPS 全部摘要（其中启动项画像的摘要过去还会顺带编译全部通配正则）。
        """
        if not self.available():
            return {"ok": False, "available": False, "path": str(self.db_path), "note": "尚未生成 DreamAV 情报库"}
        summary: dict[str, Any] = {}
        try:
            manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
            if isinstance(manifest, dict):
                summary = manifest
        except (OSError, ValueError):
            manifest = {}
        counts: dict[str, int] = {}
        tables = ("fingerprints", "domains", "url_categories", "trusted_domains",
                  "ips", "drivers", "software_whitelist", "risk_software", "policies",
                  "behavior_rules", "autorun_profiles", "hips_rules", "hips_user_rules",
                  "hips_user_auto", "popup_groups", "download_rules", "clean_catalog")
        try:
            con = self._connect()
            try:
                for table in tables:
                    try:
                        row = con.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()
                        counts[table] = int(row["c"]) if row else 0
                    except sqlite3.Error:
                        counts[table] = 0
                rows = con.execute("SELECT kind, COUNT(*) AS c FROM fingerprints GROUP BY kind").fetchall()
                counts["fingerprint_white"] = next((int(r["c"]) for r in rows if str(r["kind"]) == "white"), 0)
                counts["fingerprint_black"] = next((int(r["c"]) for r in rows if str(r["kind"]) == "black"), 0)
            finally:
                con.close()
        except sqlite3.Error:
            pass
        out = {
            "ok": True,
            "available": True,
            "path": str(self.db_path),
            "generated_at": summary.get("generated_at", ""),
            "source": summary.get("source", ""),
            "counts": counts,
            "summary": {},
            "note": "DreamAV 自有格式情报库（火绒库只读转换；原始私有库未复制进项目）",
        }
        if include_summary:
            out["summary"] = {
                "risk_software": self.risk_software_summary(),
                "behavior": self.behavior_summary(),
                "autorun": self.autorun_summary(),
                "hips": self.hips_summary(),
            }
        if isinstance(summary, dict):
            out["schema_version"] = summary.get("schema_version", 1)
            out["inventory"] = summary.get("inventory", {})
        return out


_default_store: IntelStore | None = None
_default_lock = threading.Lock()


def get_intel_store(refresh: bool = False) -> IntelStore:
    """获取默认情报库单例（文件不存在也返回对象，available() 为 False）。"""
    global _default_store
    if refresh or _default_store is None:
        with _default_lock:
            if refresh or _default_store is None:
                _default_store = IntelStore()
    return _default_store