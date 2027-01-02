"""公开恶意网址源：手动/后台更新，按来源标记类别。

只使用公开、可下载的聚合源；不抓取第三方安全软件的私有云接口。

- URLhaus 镜像：恶意软件/远控下载；
- phishing-filter：钓鱼/仿冒；
- Phishing Army：社区钓鱼；
- BlocklistProject：malware / phishing / scam / ransomware 分类列表。

各源许可证/条款以源站为准。DreamAV 不把抓取结果打包进发布包，只在用户
更新时写入本机 ``data/rules/url_blacklist.json``。
"""

from __future__ import annotations

import time
import urllib.request
from collections.abc import Callable
from typing import Any

from . import url_library

CATEGORY_LABELS = {
    "malware": "恶意软件/远控",
    "phishing": "仿冒/钓鱼",
    "ransomware": "勒索软件",
    "scam": "诈骗",
    "local": "本地导入",
    "unknown": "未分类",
}

PUBLIC_FEEDS: tuple[dict[str, Any], ...] = (
    {
        "id": "urlhaus", "name": "URLhaus 镜像", "category": "malware",
        "url": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
        "homepage": "https://gitlab.com/malware-filter/urlhaus-filter",
        "license": "见源站", "max_bytes": 16 * 1024 * 1024,
    },
    {
        "id": "phishing_filter", "name": "钓鱼网址镜像", "category": "phishing",
        "url": "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt",
        "homepage": "https://gitlab.com/malware-filter/phishing-filter",
        "license": "见源站", "max_bytes": 24 * 1024 * 1024,
    },
    {
        "id": "phishing_army", "name": "Phishing Army", "category": "phishing",
        "url": "https://phishing.army/download/phishing_army_blocklist_extended.txt",
        "homepage": "https://phishing.army/",
        "license": "见源站（社区使用条款）", "max_bytes": 24 * 1024 * 1024,
    },
    {
        "id": "blocklist_malware", "name": "BlocklistProject 恶意软件", "category": "malware",
        "url": "https://blocklistproject.github.io/Lists/malware.txt",
        "homepage": "https://github.com/blocklistproject/Lists",
        "license": "见源站", "max_bytes": 96 * 1024 * 1024,
        "optional": True, "optional_reason": "源约 72MB，默认不下载；全量更新时启用",
    },
    {
        "id": "blocklist_phishing", "name": "BlocklistProject 钓鱼", "category": "phishing",
        "url": "https://blocklistproject.github.io/Lists/phishing.txt",
        "homepage": "https://github.com/blocklistproject/Lists",
        "license": "见源站", "max_bytes": 24 * 1024 * 1024,
    },
    {
        "id": "blocklist_scam", "name": "BlocklistProject 诈骗", "category": "scam",
        "url": "https://blocklistproject.github.io/Lists/scam.txt",
        "homepage": "https://github.com/blocklistproject/Lists",
        "license": "见源站", "max_bytes": 8 * 1024 * 1024,
    },
    {
        "id": "blocklist_ransomware", "name": "BlocklistProject 勒索", "category": "ransomware",
        "url": "https://blocklistproject.github.io/Lists/ransomware.txt",
        "homepage": "https://github.com/blocklistproject/Lists",
        "license": "见源站", "max_bytes": 8 * 1024 * 1024,
    },
)

_UA = "DreamAV/0.14.3 (+https://localhost; local URL library updater)"


def _fetch(url: str, timeout: float, max_bytes: int) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": _UA})
    with urllib.request.urlopen(request, timeout=max(5.0, float(timeout))) as response:
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = response.read(min(1024 * 1024, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        if total > max_bytes:
            raise ValueError(f"源响应超过 {max_bytes // 1024 // 1024}MB")
        charset = response.headers.get_content_charset() or "utf-8"
        return raw.decode(charset, errors="replace")


def parse_hosts(text: str, limit: int = url_library.MAX_DOMAINS) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "!", ";")):
            continue
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.replace("\t", " ").split()
        candidate = ""
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::1"):
            candidate = parts[1]
        else:
            candidate = parts[0]
        domain = url_library.normalize_domain(candidate)
        if domain and domain not in seen:
            seen.add(domain)
            out.append(domain)
            if len(out) >= limit:
                break
    return out


def _merge(feed_domains: list[tuple[str, str, str]],
           feed_results: list[dict[str, Any]]) -> dict[str, Any]:
    """feed_domains: (domain, category, source_name)；按 domain 合并类别。"""
    existing = url_library.load()
    entries: dict[str, dict[str, Any]] = {}
    successful = {str(item.get("id")) for item in feed_results if item.get("ok")}
    old_feed_names = {str(item.get("id")): str(item.get("name") or item.get("id"))
                      for item in existing.get("feeds") or [] if isinstance(item, dict)}
    prior_feed_results = {str(item.get("id")): item for item in existing.get("feeds") or []
                          if isinstance(item, dict)}
    for result in feed_results:
        prior_feed_results[str(result.get("id"))] = result
    merged_feed_results = list(prior_feed_results.values())
    for item in existing.get("entries") or []:
        domain = str(item.get("domain") or "")
        if not domain:
            continue
        feed_categories = dict(item.get("feed_categories") or {})
        categories = list(item.get("categories") or ["unknown"])
        sources = list(item.get("sources") or [])
        for feed_id in successful:
            old_category = feed_categories.pop(feed_id, None)
            if old_category in categories and old_category not in feed_categories.values():
                categories.remove(old_category)
            old_name = old_feed_names.get(feed_id)
            remaining_names = {old_feed_names.get(key, key) for key in feed_categories}
            if old_name in sources and old_name not in remaining_names:
                sources.remove(old_name)
        entries[domain] = {
            "domain": domain,
            "categories": categories,
            "sources": sources,
            "feed_categories": feed_categories,
        }
    for domain, category, source in feed_domains:
        row = entries.setdefault(domain, {"domain": domain, "categories": [],
                                          "sources": [], "feed_categories": {}})
        feed_id = next((str(item.get("id")) for item in feed_results
                        if item.get("ok") and item.get("name") == source), "")
        if category and category not in row["categories"]:
            row["categories"].append(category)
        if feed_id:
            row.setdefault("feed_categories", {})[feed_id] = category
        if source and source not in row["sources"]:
            row["sources"].append(source)
        if len(entries) >= url_library.MAX_DOMAINS:
            break
    rows = [row for row in entries.values()
            if row.get("feed_categories") or row["sources"]
            or any(category != "unknown" for category in row["categories"])]
    rows = rows[: url_library.MAX_DOMAINS]
    for row in rows:
        row["categories"] = [cat for cat in row["categories"] if cat] or ["unknown"]
    payload = {
        "version": 1,
        "source": "公开源",
        "source_file": "",
        "imported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "count": len(rows),
        "truncated": len(entries) >= url_library.MAX_DOMAINS,
        "max_domains": url_library.MAX_DOMAINS,
        "domains": [row["domain"] for row in rows],
        "entries": rows,
        "feeds": merged_feed_results,
        "note": "公开源只在本机更新；各源许可证/条款以源站为准，不在发布包内分发。",
    }
    url_library._write(payload)
    return payload


def update(feed_ids: list[str] | None = None, *,
           timeout: float = 45.0,
           fetcher: Callable[[str, float], str] | None = None,
           include_optional: bool = False) -> dict[str, Any]:
    wanted = set(feed_ids or [])
    results: list[dict[str, Any]] = []
    collected: list[tuple[str, str, str]] = []
    for feed in PUBLIC_FEEDS:
        if wanted and feed["id"] not in wanted:
            continue
        if not wanted and feed.get("optional") and not include_optional:
            continue
        started = time.perf_counter()
        result = {
            "id": feed["id"], "name": feed["name"], "url": feed["url"],
            "homepage": feed["homepage"], "license": feed["license"],
            "category": feed["category"],
            "category_label": CATEGORY_LABELS.get(feed["category"], feed["category"]),
        }
        try:
            if fetcher is not None:
                text = fetcher(feed["url"], timeout)
            else:
                text = _fetch(feed["url"], timeout, int(feed.get("max_bytes") or 24 * 1024 * 1024))
            domains = parse_hosts(text)
            result.update(ok=True, count=len(domains),
                          elapsed_s=round(time.perf_counter() - started, 2))
            collected.extend((domain, feed["category"], feed["name"]) for domain in domains)
        except Exception as exc:  # noqa: BLE001 - 单源失败不阻断其它源
            result.update(ok=False, count=0, error=f"{type(exc).__name__}: {exc}",
                          elapsed_s=round(time.perf_counter() - started, 2))
        results.append(result)
    payload = _merge(collected, results)
    return {
        "ok": any(item.get("ok") for item in results),
        "feeds": results,
        "count": payload["count"],
        "imported_at": payload["imported_at"],
        "truncated": payload.get("truncated", False),
        "categories": {key: label for key, label in CATEGORY_LABELS.items()},
    }


def status() -> dict[str, Any]:
    data = url_library.load()
    feeds = data.get("feeds")
    if not isinstance(feeds, list):
        feeds = []
    return {
        "ok": True,
        "feeds": feeds,
        "available": [
            {key: feed[key] for key in
             ("id", "name", "url", "homepage", "license", "category", "category_label")}
            for feed in (
                {**feed, "category_label": CATEGORY_LABELS.get(feed["category"], feed["category"])}
                for feed in PUBLIC_FEEDS
            )
        ],
        "count": int(data.get("count") or 0),
        "source": data.get("source", ""),
        "imported_at": data.get("imported_at", ""),
        "categories": url_library.status().get("categories", {}),
        "note": "公开源需用户手动更新；不自动联网，不打包第三方数据。",
    }
