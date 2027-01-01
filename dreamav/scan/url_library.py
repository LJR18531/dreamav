"""恶意网址库：支持本地导入、公开订阅源与 DreamAV 情报库（含火绒只读转换库）。

边界（重要）：
- **不抓取第三方私有云**；火绒私有 ``db/malurl.db`` / ``db/urlcls.db`` 不在这里
  直接解密，而是由 ``dreamav.intel.huorong_extract`` 只读提取并转换为 DreamAV
  自有格式 ``data/intel/dreamav_intel.sqlite3`` 后，在查询时自动合并。
- 支持 JSON / CSV / TXT 等文本导出；从文本中递归提取 URL/域名。
- 只接受域名/URL，不接受 IP、localhost、私网域名；去重后最多 5000 条
  （Chromium DNR 动态规则上限）。
- 导入后写入本地 ``data/rules/url_blacklist.json``；浏览器扩展需用户再次选择
  该文件导入（或直接把火绒导出文件给扩展）。
"""

from __future__ import annotations

import gzip
import json
import os
import re
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from ..config import DATA_DIR

URL_LIBRARY_FILE = DATA_DIR / "rules" / "url_blacklist.json"
MAX_DOMAINS = 5_000_000
_DOMAIN_RE = re.compile(
    r"(?<![a-z0-9@._-])(?:\*\.)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63})(?::\d{1,5})?(?:[/?#][^\s\"'<>]*)?",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_PRIVATE_SUFFIXES = (
    ".local", ".lan", ".internal", ".localhost", ".home", ".corp", ".example",
    ".invalid", ".test",
)
# 火绒导出文本里常混有文件名；别把 README.txt 当成域名。
_FILE_SUFFIXES = {
    "txt", "exe", "dll", "sys", "bin", "dat", "db", "json", "xml", "csv",
    "log", "ini", "cfg", "conf", "zip", "7z", "rar", "cab", "msi", "bat",
    "cmd", "ps1", "vbs", "js", "py", "pyc", "doc", "docx", "xls", "xlsx",
    "pdf", "png", "jpg", "jpeg", "gif", "bmp", "ico", "mp3", "mp4", "avi",
}


def _valid_domain(value: str) -> bool:
    text = str(value or "").strip().lower().rstrip(".")
    if text.startswith("*."):
        text = text[2:]
    if not text or len(text) > 253:
        return False
    if text in ("localhost",) or text.endswith(_PRIVATE_SUFFIXES):
        return False
    labels = text.split(".")
    if len(labels) < 2:
        return False
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
           for label in labels):
        return False
    # 纯数字最后一段基本是 IP/版本号；常见文件扩展名不是 TLD。
    if labels[-1].isdigit() or labels[-1] in _FILE_SUFFIXES:
        return False
    return True


def normalize_domain(value: str) -> str:
    raw = str(value or "").strip().strip("\"'")
    if not raw:
        return ""
    if "://" in raw:
        try:
            raw = urlsplit(raw).hostname or ""
        except ValueError:
            return ""
    raw = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    raw = raw.split("@")[-1]
    # 去掉端口（IPv6 不在域名范围内）
    if raw.count(":") == 1:
        raw = raw.split(":", 1)[0]
    raw = raw.strip().lower().rstrip(".")
    return raw if _valid_domain(raw) else ""


def extract_domains(text: str, limit: int = MAX_DOMAINS) -> list[str]:
    """从任意 JSON/CSV/TXT 文本中提取域名；按出现顺序稳定去重。"""
    found: list[str] = []
    seen: set[str] = set()
    raw = str(text or "")
    for match in _URL_RE.finditer(raw):
        domain = normalize_domain(match.group(0))
        if domain and domain not in seen:
            seen.add(domain)
            found.append(domain)
            if len(found) >= limit:
                return found
    for match in _DOMAIN_RE.finditer(raw):
        domain = normalize_domain(match.group(1))
        if domain and domain not in seen:
            seen.add(domain)
            found.append(domain)
            if len(found) >= limit:
                return found
    return found


def _index_path() -> Path:
    return URL_LIBRARY_FILE.with_name(URL_LIBRARY_FILE.name + ".index.json")


def _db_path() -> Path:
    return URL_LIBRARY_FILE.with_name(URL_LIBRARY_FILE.name + ".sqlite3")


def _gzip_path() -> Path:
    """发布包用 gzip 压缩主库（约 60MB -> 6MB）；运行时仍优先读明文 JSON。"""
    return URL_LIBRARY_FILE.with_name(URL_LIBRARY_FILE.name + ".gz")


def _payload_mtime() -> float:
    for path in (URL_LIBRARY_FILE, _gzip_path()):
        try:
            if path.is_file():
                return float(path.stat().st_mtime)
        except OSError:
            continue
    return 0.0


def _write_sqlite(payload: dict[str, Any]) -> None:
    """为 30 万/500 万条提供 O(log n) 查询；失败时搜索回退 JSON。"""
    path = _db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    try:
        if tmp.exists():
            tmp.unlink()
        con = sqlite3.connect(str(tmp))
        try:
            con.execute("PRAGMA journal_mode=OFF")
            con.execute("PRAGMA synchronous=OFF")
            con.execute("CREATE TABLE domains (domain TEXT PRIMARY KEY, "
                        "categories TEXT NOT NULL, sources TEXT NOT NULL)")
            rows = []
            for item in payload.get("entries") or []:
                domain = str(item.get("domain") or "")
                if not domain:
                    continue
                rows.append((domain,
                             ",".join(str(c) for c in (item.get("categories") or [])),
                             ",".join(str(s) for s in (item.get("sources") or []))))
            con.executemany("INSERT OR REPLACE INTO domains VALUES (?,?,?)", rows)
            con.commit()
        finally:
            con.close()
        os.replace(tmp, path)
    except Exception:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _write_index(payload: dict[str, Any]) -> None:
    entries = payload.get("entries") or []
    counts: dict[str, int] = {}
    for item in entries:
        if not isinstance(item, dict):
            continue
        for category in item.get("categories") or ["unknown"]:
            key = str(category or "unknown")
            counts[key] = counts.get(key, 0) + 1
    domains = payload.get("domains") or []
    index = {
        "version": 1,
        "count": len(domains),
        "source": payload.get("source", ""),
        "source_file": payload.get("source_file", ""),
        "imported_at": payload.get("imported_at", ""),
        "max_domains": payload.get("max_domains", MAX_DOMAINS),
        "truncated": bool(payload.get("truncated")),
        "sample": [str(item) for item in domains[:12]],
        "categories": counts,
        "feeds": payload.get("feeds") if isinstance(payload.get("feeds"), list) else [],
        "note": payload.get("note", ""),
    }
    path = _index_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp",
                               dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(index, ensure_ascii=False, separators=(",", ":")) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def _write(payload: dict[str, Any]) -> None:
    URL_LIBRARY_FILE.parent.mkdir(parents=True, exist_ok=True)
    # 30 万条时 indent=2 会把文件撑到 60MB；紧凑 JSON 减少 UI 读取和磁盘压力。
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
    fd, tmp = tempfile.mkstemp(prefix="url_blacklist.", suffix=".tmp",
                               dir=str(URL_LIBRARY_FILE.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, URL_LIBRARY_FILE)
        # 导入/清空后明文 JSON 成为最新主库；移除旧压缩回退副本，避免以后
        # 明文被移走时回退到过期内容。
        try:
            _gzip_path().unlink(missing_ok=True)
        except OSError:
            pass
        _write_index(payload)
        _write_sqlite(payload)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def _read_payload_text() -> str:
    try:
        if URL_LIBRARY_FILE.is_file():
            return URL_LIBRARY_FILE.read_text(encoding="utf-8")
    except OSError:
        pass
    gz_path = _gzip_path()
    if gz_path.is_file():
        try:
            with gzip.open(gz_path, "rt", encoding="utf-8") as handle:
                return handle.read()
        except (OSError, EOFError, ValueError):
            pass
    return ""


def load() -> dict[str, Any]:
    try:
        text = _read_payload_text()
        if not text:
            raise ValueError("empty url library payload")
        data = json.loads(text)
        if isinstance(data, dict):
            entries = data.get("entries")
            if not isinstance(entries, list):
                entries = []
            normalized: list[dict[str, Any]] = []
            for item in entries:
                if not isinstance(item, dict):
                    continue
                domain = normalize_domain(str(item.get("domain") or ""))
                if not domain:
                    continue
                cats = [str(cat) for cat in (item.get("categories") or []) if str(cat)]
                sources = [str(src) for src in (item.get("sources") or []) if str(src)]
                normalized.append({"domain": domain,
                                    "categories": cats or ["unknown"],
                                    "sources": sources or [str(data.get("source") or "本地")],
                                    "feed_categories": (item.get("feed_categories")
                                                       if isinstance(item.get("feed_categories"), dict) else {})})
            if not normalized:
                domains = data.get("domains")
                if isinstance(domains, list):
                    normalized = [{"domain": str(item), "categories": ["unknown"],
                                   "sources": [str(data.get("source") or "本地")]}
                                  for item in domains if str(item)]
            data["entries"] = normalized
            data["domains"] = [item["domain"] for item in normalized]
            data["count"] = len(data["domains"])
            return data
    except (OSError, ValueError):
        pass
    return {"version": 1, "source": "", "count": 0, "domains": [],
            "entries": [], "imported_at": "", "max_domains": MAX_DOMAINS}


def import_text(text: str, *, source: str = "本地导入",
                source_file: str = "") -> dict[str, Any]:
    domains = extract_domains(text)
    existing = load()
    feed_names = {str(item.get("id")): str(item.get("name") or item.get("id"))
                  for item in existing.get("feeds") or [] if isinstance(item, dict)}
    entries = {str(item.get("domain")): dict(item)
               for item in existing.get("entries") or [] if item.get("domain")}
    source_name = str(source or "本地导入")[:80]
    for domain in domains:
        row = entries.setdefault(domain, {"domain": domain, "categories": [], "sources": [],
                                          "feed_categories": {}})
        row.setdefault("categories", [])
        row.setdefault("sources", [])
        row.setdefault("feed_categories", {})
        if "unknown" in row["categories"]:
            row["categories"].remove("unknown")
        if row["feed_categories"]:
            feed_categories = set(row["feed_categories"].values())
            row["categories"] = [cat for cat in row["categories"]
                                  if cat == "local" or cat in feed_categories]
            feed_sources = {feed_names.get(feed_id, feed_id)
                            for feed_id in row["feed_categories"]}
            row["sources"] = [name for name in row["sources"] if name not in feed_names.values()
                              or name in feed_sources]
        if "local" not in row["categories"]:
            row["categories"].append("local")
        if source_name not in row["sources"]:
            row["sources"].append(source_name)
    rows = list(entries.values())[:MAX_DOMAINS]
    feeds = existing.get("feeds") if isinstance(existing.get("feeds"), list) else []
    payload = {
        "version": 1,
        "source": str(source or "本地导入")[:120],
        "source_file": str(source_file or "")[:260],
        "imported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "count": len(rows),
        "truncated": len(entries) >= MAX_DOMAINS,
        "max_domains": MAX_DOMAINS,
        "domains": [item["domain"] for item in rows],
        "entries": rows,
        "feeds": feeds,
        "note": "来源：用户本地导入的网址清单；不抓取第三方私有云，不解密私有数据库。",
    }
    _write(payload)
    return payload


def _row_dict(domain: str, categories: str, sources: str) -> dict[str, Any]:
    return {
        "domain": domain,
        "categories": [item for item in str(categories or "").split(",") if item],
        "sources": [item for item in str(sources or "").split(",") if item],
    }


def search(query: str, limit: int = 50) -> list[dict[str, Any]]:
    q = str(query or "").strip().lower()
    if not q:
        return []
    try:
        limit = max(1, min(200, int(limit)))
    except (TypeError, ValueError):
        limit = 50
    path = _db_path()
    if path.is_file():
        try:
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                rows = con.execute(
                    "SELECT domain, categories, sources FROM domains "
                    "WHERE domain LIKE ? OR domain LIKE ? ORDER BY domain LIMIT ?",
                    (q + "%", "%" + q + "%", limit),
                ).fetchall()
                out = [_row_dict(*row) for row in rows]
                if len(out) < limit:
                    try:
                        from ..intel.store import get_intel_store
                        seen = {item["domain"] for item in out}
                        for item in get_intel_store().search_domains(q, limit - len(out)):
                            if item.get("domain") not in seen:
                                out.append(item)
                            if len(out) >= limit:
                                break
                    except Exception:  # noqa: BLE001 - 情报库异常不影响主库查询
                        pass
                return out[:limit]
            finally:
                con.close()
        except sqlite3.Error:
            pass
    data = load()
    out: list[dict[str, Any]] = []
    for item in data.get("entries") or []:
        if q in str(item.get("domain") or ""):
            out.append({"domain": item.get("domain"),
                        "categories": item.get("categories") or [],
                        "sources": item.get("sources") or []})
            if len(out) >= limit:
                break
    if len(out) < limit:
        try:
            from ..intel.store import get_intel_store
            seen = {item["domain"] for item in out}
            for item in get_intel_store().search_domains(q, limit - len(out)):
                if item.get("domain") not in seen:
                    out.append(item)
                if len(out) >= limit:
                    break
        except Exception:  # noqa: BLE001
            pass
    return out[:limit]


def lookup(domain: str) -> dict[str, Any] | None:
    value = normalize_domain(domain)
    if not value:
        return None
    path = _db_path()
    if path.is_file():
        try:
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                row = con.execute(
                    "SELECT domain, categories, sources FROM domains WHERE domain = ?",
                    (value,),
                ).fetchone()
                if row:
                    return _row_dict(*row)
            finally:
                con.close()
        except sqlite3.Error:
            pass
    for item in load().get("entries") or []:
        if item.get("domain") == value:
            return {"domain": value,
                    "categories": item.get("categories") or [],
                    "sources": item.get("sources") or []}
    try:
        from ..intel.store import get_intel_store
        hit = get_intel_store().lookup_domain(value)
        if hit:
            return hit
    except Exception:  # noqa: BLE001 - 情报库异常不影响主库查询
        pass
    return None


def lookup_domain(domain: str) -> dict[str, Any] | None:
    """Look up exact domain, then parent domains on DNS label boundaries."""
    value = normalize_domain(domain)
    if not value:
        return None
    labels = value.split(".")
    for index in range(len(labels) - 1):
        hit = lookup(".".join(labels[index:]))
        if hit:
            hit["matched_domain"] = value
            hit["match_type"] = "exact" if index == 0 else "suffix"
            return hit
    return None


def clear() -> int:
    old = int(load().get("count") or 0)
    _write({"version": 1, "source": "", "count": 0, "domains": [], "entries": [],
            "imported_at": "", "max_domains": MAX_DOMAINS})
    return old


def export_text() -> str:
    return "\n".join(load().get("domains") or []) + ("\n" if load().get("count") else "")


def _huorong_roots() -> list[Path]:
    roots: list[Path] = []
    for env in ("ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        base = os.environ.get(env)
        if not base:
            continue
        for name in ("Huorong", "火绒"):
            path = Path(base) / name
            if path.is_dir() and path not in roots:
                roots.append(path)
    return roots


def huorong_status() -> dict[str, Any]:
    """只读探测火绒库文件，并报告 DreamAV 自有情报库转换状态。"""
    roots = _huorong_roots()
    dbs: list[dict[str, Any]] = []
    for root in roots:
        for name in ("db/malurl.db", "db/urlcls.db", "db/popblk.db"):
            path = root / name
            if not path.is_file():
                # ProgramData 的 db 目录是 Sysdiag/db，单独兜底
                path = root / "Sysdiag" / name
            if not path.is_file():
                continue
            try:
                size = path.stat().st_size
                magic = path.read_bytes()[:8]
            except OSError:
                continue
            dbs.append({
                "path": str(path),
                "size": size,
                "magic": magic.hex(),
                "format": "VARDYHFS" if magic == b"VARDYHFS" else "unknown",
                "readable_text": False,
                "note": "火绒私有格式/被占用，本程序不解密；请使用火绒界面导出规则。",
            })
    intel = None
    try:
        from ..intel.store import get_intel_store
        intel = get_intel_store().status()
    except Exception:  # noqa: BLE001
        intel = None
    return {
        "installed": bool(roots),
        "roots": [str(path) for path in roots],
        "databases": dbs,
        "db_detected": bool(dbs),
        "dreamav_intel": intel,
        "note": "火绒 VARDYHFS 库由 DreamAV 转换器只读解析为 data/intel/dreamav_intel.sqlite3 后自动参与查询；也可继续导入文本规则导出。",
    }


def _intel_pack_status() -> dict[str, Any] | None:
    try:
        from ..intel.store import get_intel_store
        return get_intel_store().status()
    except Exception:  # noqa: BLE001
        return None


def status() -> dict[str, Any]:
    # 优先读小索引：30 万条主库 35MB，界面状态不能每次解析整份 JSON。
    index_path = _index_path()
    try:
        if index_path.is_file() and index_path.stat().st_mtime >= _payload_mtime():
            index = json.loads(index_path.read_text(encoding="utf-8"))
            if isinstance(index, dict):
                return {
                    "ok": True,
                    "count": int(index.get("count") or 0),
                    "source": index.get("source", ""),
                    "source_file": index.get("source_file", ""),
                    "imported_at": index.get("imported_at", ""),
                    "max_domains": MAX_DOMAINS,
                    "truncated": int(index.get("count") or 0) >= MAX_DOMAINS,
                    "sample": index.get("sample") or [],
                    "categories": index.get("categories") or {},
                    "feeds": index.get("feeds") if isinstance(index.get("feeds"), list) else [],
                    "note": index.get("note") or "",
                    "intel_pack": _intel_pack_status(),
                }
    except (OSError, ValueError, TypeError):
        pass
    data = load()
    counts: dict[str, int] = {}
    for item in data.get("entries") or []:
        for category in item.get("categories") or ["unknown"]:
            counts[str(category)] = counts.get(str(category), 0) + 1
    return {
        "ok": True,
        "count": int(data.get("count") or 0),
        "source": data.get("source", ""),
        "source_file": data.get("source_file", ""),
        "imported_at": data.get("imported_at", ""),
        "max_domains": MAX_DOMAINS,
        "truncated": bool(data.get("truncated")),
        "sample": (data.get("domains") or [])[:12],
        "categories": counts,
        "feeds": data.get("feeds") if isinstance(data.get("feeds"), list) else [],
        "note": "只使用用户本地导入的清单与公开源；不抓取第三方私有云，不解密私有数据库。",
        "intel_pack": _intel_pack_status(),
    }
