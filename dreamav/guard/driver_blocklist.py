"""在线漏洞驱动名单（Microsoft + LOLDrivers）的下载、解析与落盘。

数据源
------
``https://aka.ms/VulnerableDriverBlockList`` 会重定向到 Microsoft 下载站，返回一个
ZIP；其中 ``VulnerableDriverBlockList/DriverPolicy_Enforced.xml`` 是 WDAC
``SiPolicy`` XML。名单里的 ``Deny`` 元素用 ``Hash`` 属性给出驱动文件的 SHA-1
（40 位十六进制）或 SHA-256（64 位十六进制），``FriendlyName`` 形如
``Agent64\\05f052_... Hash Sha256`` 或 ``ASIO32.sys Hash Sha1``。
``https://www.loldrivers.io/api/drivers.json`` 是 LOLDrivers 社区维护的漏洞驱动
目录；每个条目的 ``KnownVulnerableSamples`` 里有样本 ``SHA256`` 与
``ResearchEvidence.OriginalFilename``。``update_all`` 同时下载两个来源、按
SHA-256 去重合并；单个来源失败时不覆盖已有缓存。
DreamAVKernel 0.13.13 的驱动名单按 SHA-256 匹配，因此本模块只保留 64 位哈希，
SHA-1 一律丢弃。

能力边界
--------
- 只使用标准库（urllib / zipfile / ElementTree），不引入第三方依赖。
- ``parse_blocklist_xml`` / ``parse_blocklist_zip`` 是纯函数：不联网、不写盘，
  方便用离线 fixture 回归。
- ``fetch`` 是唯一联网入口；``update`` 的 ``fetcher`` 可注入，测试不碰网络。
- 下载结果写到 ``data/guard/vulnerable_drivers.json``：先写同目录临时文件，再
  ``os.replace`` 原子替换；进程中断或磁盘写满不会留下半截 JSON。
- 内核当前最多接收 8192 条哈希（``MAX_HASHES``），文件里保留完整名单，
  ``hashes()`` 按文档顺序截断到 ``MAX_HASHES``；截断是确定性行为，不会随机丢条目。
- 名单数据不随安装包分发，也不在测试中联网；更新由用户或上层显式调用。

JSON 结构（version 1）
----------------------
``{"version": 1, "source": url, "updated_at": <unix>, "count": N,
"hashes": [{"name": ..., "sha256": ...}, ...]}``；多源更新额外带
``"sources": [{"id", "url", "count", "fetched_at"}, ...]`` 和每行的
``"sources"``（命中的来源 id）。

``load`` 会做完整校验：版本、类型、``count`` 与数组长度、每个 SHA-256 是否为
64 位十六进制；任何一项不合法都返回 ``version=0`` 的错误文档而不是抛异常，
避免上层拿到半信任的名单。
"""

from __future__ import annotations

import io
import gzip
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Callable

try:  # 正常从包内导入；脱离包做单文件测试时退回到相对目录。
    from ..config import DATA_DIR as _DATA_DIR
except Exception:  # noqa: BLE001 - 回退到 Path("data")，不影响模块可用性
    _DATA_DIR = Path("data")

__all__ = [
    "DEFAULT_PATH",
    "DEFAULT_URL",
    "LOLDRIVERS_URL",
    "MAX_HASHES",
    "SOURCES",
    "USER_AGENT",
    "fetch",
    "hashes",
    "load",
    "names",
    "parse_blocklist_xml",
    "parse_blocklist_zip",
    "parse_loldrivers_json",
    "update",
    "update_all",
]

# Microsoft 官方漏洞驱动阻止列表的稳定短链（会 302 到下载站）。
DEFAULT_URL = "https://aka.ms/VulnerableDriverBlockList"
LOLDRIVERS_URL = "https://www.loldrivers.io/api/drivers.json"
# 多源更新默认同时覆盖微软官方名单与 LOLDrivers 社区目录。
SOURCES: tuple[dict[str, str], ...] = (
    {"id": "microsoft", "url": DEFAULT_URL, "kind": "microsoft",
     "label": "Microsoft Vulnerable Driver Block List"},
    {"id": "loldrivers", "url": LOLDRIVERS_URL, "kind": "loldrivers",
     "label": "LOLDrivers"},
)
# 落盘位置：<repo>/data/guard/vulnerable_drivers.json（可用 DREAMAV_ROOT 改写）。
DEFAULT_PATH: Path = Path(_DATA_DIR) / "guard" / "vulnerable_drivers.json"
USER_AGENT = "DreamAV-blocklist/0.35"
# DreamAVKernel 0.13.13 的名单容量；文件保留全量，交给内核时截断。
MAX_HASHES = 8192
# 真实 ZIP 约 0.33MB；给镜像/未来扩容留足余量，同时防止无限读取。
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024

_PREFERRED_XML = "DriverPolicy_Enforced.xml"
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
# FriendlyName = "<名字> Hash [Page ]Sha1|Sha256"；只截到 " Hash" 之前。
_NAME_HASH = re.compile(r"\s+Hash\b", re.IGNORECASE)


# ---------------------------------------------------------------- 基础工具
def _to_bytes(data: Any, what: str = "data") -> bytes:
    """接受 bytes/bytearray/memoryview（以及误传的 str），统一成 bytes。"""
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{what} 必须是 bytes")


def _xml_head(data: bytes) -> str:
    """尽量把文件头解码成文本，用于判断「这是 XML 而不是 ZIP」。"""
    for encoding in ("utf-8-sig", "utf-16", "utf-32"):
        try:
            return data.decode(encoding).lstrip("\ufeff").lstrip()
        except (UnicodeDecodeError, LookupError):
            continue
    return ""


def _looks_like_xml(data: bytes) -> bool:
    head = _xml_head(data)
    return head.startswith("<?xml") or head.startswith("<SiPolicy")


def _xml_root(xml_bytes: bytes) -> ET.Element:
    """解析 XML 根节点；兼容 UTF-8/UTF-16 BOM 与声明编码不一致的情况。"""
    data = _to_bytes(xml_bytes, "xml_bytes")
    if not data.strip():
        raise ValueError("名单 XML 为空")
    try:
        return ET.fromstring(data)
    except ET.ParseError as first:
        # 例如 UTF-16 字节里仍写着 encoding="utf-8"：Expat 会拒绝，先解码成
        # 文本（ElementTree 允许带声明的字符串）再试。BOM 用对应编码去掉。
        for encoding in ("utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32"):
            try:
                text = data.decode(encoding)
            except (UnicodeDecodeError, LookupError):
                continue
            text = text.lstrip("\ufeff")
            try:
                return ET.fromstring(text)
            except ET.ParseError:
                continue
        raise ValueError(f"名单 XML 解析失败: {first}") from first


def _extract_name(friendly_name: Any) -> str:
    """从 FriendlyName 提取驱动文件名。

    - 反斜杠前的是目录/产品前缀，取第一段；
    - 再截掉 `` Hash ...`` 后缀；
    - ``.sys`` 文件名统一小写（其余名字保留原始大小写）。
    """
    text = str(friendly_name or "").strip()
    if not text:
        return ""
    text = text.split("\\", 1)[0]
    text = _NAME_HASH.split(text, maxsplit=1)[0].strip()
    if text.lower().endswith(".sys"):
        text = text.lower()
    return text


def _name_rank(name: str) -> tuple[int, str, str]:
    """同一个 SHA-256 对应多个名字时的确定性取舍顺序。

    优先裸 ``.sys`` 文件名（信息量最大），其次非空名字，最后空名字；
    同档按小写字典序，保证与 XML 元素顺序无关。
    """
    lowered = name.lower()
    if lowered.endswith(".sys"):
        return (0, lowered, name)
    if name:
        return (1, lowered, name)
    return (2, "", "")


def _select_xml_member(members: list[str]) -> str | None:
    """在 ZIP 成员里选真正的 WDAC 策略 XML（优先非 LegacyFormat）。"""
    xml_members = [name for name in members if name.lower().endswith(".xml")]
    if not xml_members:
        return None
    for name in xml_members:
        normalized = name.replace("\\", "/").lower()
        if normalized.endswith(_PREFERRED_XML.lower()):
            return name
    non_legacy = [name for name in xml_members if "legacy" not in name.lower()]
    if non_legacy:
        return sorted(non_legacy)[0]
    return sorted(xml_members)[0]


# ---------------------------------------------------------------- 解析
def parse_blocklist_xml(xml_bytes: bytes) -> list[dict[str, str]]:
    """从 WDAC SiPolicy XML 中提取 SHA-256 名单。

    遍历所有带 ``Hash`` 属性的元素：只接受 64 位十六进制，按 SHA-256 去重，
    输出按哈希升序排列，结构为 ``{"name": str, "sha256": str}``（哈希小写）。
    SHA-1（40 位）与非十六进制值直接忽略；空元素/无 ``Hash`` 的元素也忽略。
    """
    root = _xml_root(xml_bytes)
    best: dict[str, str] = {}
    for element in root.iter():
        raw_hash = element.get("Hash")
        if not raw_hash:
            continue
        sha256 = raw_hash.strip().lower()
        if not _HEX64.match(sha256):
            continue
        name = _extract_name(element.get("FriendlyName"))
        current = best.get(sha256)
        if current is None or _name_rank(name) < _name_rank(current):
            best[sha256] = name
    return [{"name": best[sha256], "sha256": sha256} for sha256 in sorted(best)]


def parse_blocklist_zip(data: bytes) -> list[dict[str, str]]:
    """解析下载结果：ZIP（官方格式）或直接的 XML 字节。

    - 以 ``<?xml`` / ``<SiPolicy`` 开头（允许 BOM/空白）时按 XML 解析；
    - 否则按 ZIP 打开，优先取 ``DriverPolicy_Enforced.xml``，跳过
      ``*_LegacyFormat.xml``；
    - 无法识别的数据抛 ``ValueError``，由 :func:`update` 转成失败结果。
    """
    raw = _to_bytes(data)
    if not raw:
        raise ValueError("名单数据为空")
    if _looks_like_xml(raw):
        return parse_blocklist_xml(raw)
    if not raw.startswith(b"PK"):
        head = _xml_head(raw)
        if head.startswith("<?xml") or head.startswith("<SiPolicy"):
            return parse_blocklist_xml(raw)
        raise ValueError("无法识别的名单格式（既不是 ZIP 也不是 XML）")
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as exc:
        raise ValueError(f"名单 ZIP 损坏: {exc}") from exc
    with archive:
        member = _select_xml_member(archive.namelist())
        if member is None:
            raise ValueError("名单 ZIP 中没有找到 XML 策略文件")
        return parse_blocklist_xml(archive.read(member))


def parse_loldrivers_json(data: bytes) -> list[dict[str, str]]:
    """从 LOLDrivers ``api/drivers.json`` 提取 SHA-256 名单。

    顶层是驱动条目数组，每个条目可有多个 ``KnownVulnerableSamples``。只读取
    样本自身的 ``SHA256``（不读 ``Authentihash``/Rich header 等派生哈希）；
    同哈希保留 ``.sys`` 文件名优先的确定性名称；输出按哈希升序。
    """
    raw = _to_bytes(data)
    if not raw.strip():
        raise ValueError("LOLDrivers 名单为空")
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"LOLDrivers JSON 解析失败: {exc}") from exc
    if isinstance(document, dict):
        # 兼容个别镜像把顶层包成 {"drivers": [...]} 的形态。
        document = document.get("drivers") or document.get("Drivers")
    if not isinstance(document, list):
        raise ValueError("LOLDrivers 名单顶层必须是数组")
    best: dict[str, str] = {}
    for entry in document:
        if not isinstance(entry, dict):
            continue
        samples = entry.get("KnownVulnerableSamples")
        if not isinstance(samples, list):
            continue
        for sample in samples:
            if not isinstance(sample, dict):
                continue
            raw_hash = sample.get("SHA256") or sample.get("sha256")
            if not isinstance(raw_hash, str):
                continue
            sha256 = raw_hash.strip().lower()
            if not _HEX64.match(sha256):
                continue
            evidence = sample.get("ResearchEvidence")
            evidence = evidence if isinstance(evidence, dict) else {}
            name = str(evidence.get("OriginalFilename")
                       or sample.get("Filename")
                       or entry.get("Filename") or entry.get("Name") or "").strip()
            name = _extract_name(name)
            current = best.get(sha256)
            if current is None or _name_rank(name) < _name_rank(current):
                best[sha256] = name
    if not best:
        raise ValueError("LOLDrivers 名单中没有可用的 SHA-256 哈希")
    return [{"name": best[sha256], "sha256": sha256} for sha256 in sorted(best)]


def _parse_source(kind: str, payload: bytes) -> list[dict[str, str]]:
    if kind == "microsoft":
        return parse_blocklist_zip(payload)
    if kind == "loldrivers":
        return parse_loldrivers_json(payload)
    raise ValueError(f"未知名单来源类型: {kind}")


# ---------------------------------------------------------------- 网络与落盘
def _fetch_once(url: str, timeout: float) -> bytes:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/zip, application/xml, */*",
            "Accept-Encoding": "gzip",
        },
    )
    with urllib.request.urlopen(request, timeout=max(5.0, float(timeout))) as response:  # noqa: S310 - 固定 HTTPS 官方源
        encoding = str(response.headers.get("Content-Encoding") or "").lower()
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_DOWNLOAD_BYTES:
                raise RuntimeError(
                    f"名单响应超过 {MAX_DOWNLOAD_BYTES // 1024 // 1024}MB 上限")
            chunks.append(chunk)
    raw = b"".join(chunks)
    if encoding == "gzip" and raw:
        try:
            raw = gzip.decompress(raw)
        except (OSError, EOFError) as exc:
            raise RuntimeError(f"下载名单失败: gzip 响应损坏: {exc}") from exc
        if len(raw) > MAX_DOWNLOAD_BYTES:
            raise RuntimeError(
                f"名单解压后超过 {MAX_DOWNLOAD_BYTES // 1024 // 1024}MB 上限")
    return raw


def fetch(url: str = DEFAULT_URL, timeout: float = 90) -> bytes:
    """下载官方漏洞驱动名单，返回 ZIP（或 XML）原始字节。

    使用 ``urllib`` 默认 opener，HTTP 3xx 会跟随重定向；发送
    ``Accept-Encoding: gzip`` 并在本地解压（LOLDrivers JSON 解压后约 36MB）。
    失败统一抛 ``RuntimeError``，消息只保留状态码/原因，不打印完整响应体或
    本地路径。
    """
    try:
        data = _fetch_once(url, timeout)
    except RuntimeError:
        raise
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"下载名单失败: HTTP {exc.code} {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"下载名单失败: {exc.reason}") from exc
    except (TimeoutError, OSError, ValueError) as exc:
        raise RuntimeError(f"下载名单失败: {type(exc).__name__}: {exc}") from exc
    if not data:
        raise RuntimeError("下载名单失败: 响应为空")
    return data


def _atomic_write_json(target: Path, document: dict[str, Any]) -> None:
    """同目录临时文件 + fsync + os.replace，保证目标文件要么旧要么完整新。"""
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    fd, temp_name = tempfile.mkstemp(
        dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp")
    temp = Path(temp_name)
    try:
        try:
            handle = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        except Exception:  # pragma: no cover - fdopen 几乎不失败，失败时避免泄漏 fd
            os.close(fd)
            raise
        with handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, target)
    finally:
        try:
            if temp.exists():
                temp.unlink()
        except OSError:  # pragma: no cover - 清理失败不掩盖原始异常
            pass


def update(url: str = DEFAULT_URL, path: Path | str = DEFAULT_PATH,
           fetcher: Callable[[str], bytes] | None = None) -> dict[str, Any]:
    """下载并原子更新本地名单；失败只返回错误，不留下部分文件。

    参数
    ----
    url: 名单地址，默认官方短链。
    path: 目标 JSON 路径，默认 :data:`DEFAULT_PATH`。
    fetcher: 可注入的下载函数（签名 ``fetcher(url) -> bytes``），测试用假函数；
        为 ``None`` 时使用 :func:`fetch`。

    返回
    ----
    成功：``{"ok": True, "count": N, "source": url, "path": str, "updated_at": int}``；
    失败：``{"ok": False, "count": 0, "source": url, "path": str, "error": ...}``。
    解析不到任何 SHA-256 时按失败处理，绝不把空名单覆盖到旧文件上。
    """
    target = Path(path)
    fetch_fn = fetch if fetcher is None else fetcher
    try:
        payload = fetch_fn(url)
        if isinstance(payload, str):  # 容忍注入的 fetcher 直接返回 XML 文本
            payload = payload.encode("utf-8")
        entries = parse_blocklist_zip(payload)
        if not entries:
            raise ValueError("名单中没有可用的 SHA-256 哈希")
    except Exception as exc:  # noqa: BLE001 - 更新失败只报告，不向 UI 抛异常
        return {
            "ok": False,
            "count": 0,
            "source": url,
            "path": str(target),
            "error": f"{type(exc).__name__}: {exc}",
        }

    updated_at = int(time.time())
    document = {
        "version": 1,
        "source": url,
        "updated_at": updated_at,
        "count": len(entries),
        "hashes": entries,
    }
    try:
        _atomic_write_json(target, document)
    except Exception as exc:  # noqa: BLE001 - 权限/磁盘错误只报告
        return {
            "ok": False,
            "count": 0,
            "source": url,
            "path": str(target),
            "error": f"{type(exc).__name__}: {exc}",
        }
    return {
        "ok": True,
        "count": len(entries),
        "source": url,
        "path": str(target),
        "updated_at": updated_at,
    }


def update_all(
    *,
    path: Path | str = DEFAULT_PATH,
    fetcher: Callable[[str], bytes] | None = None,
    sources: list[dict[str, str]] | tuple[dict[str, str], ...] | None = None,
) -> dict[str, Any]:
    """下载全部默认来源并合并 SHA-256 名单，全成功才原子替换缓存。

    默认来源为 :data:`SOURCES`（Microsoft + LOLDrivers）。任何来源下载或解析
    失败都会返回 ``ok=False`` 且不改动旧缓存，避免把“部分来源”误当成全量。
    合并按 SHA-256 去重，保留每个哈希来自哪些来源以及优先的 ``.sys`` 名称。
    """
    target = Path(path)
    selected = [dict(item) for item in (sources if sources is not None else SOURCES)]
    if not selected:
        return {"ok": False, "count": 0, "path": str(target),
                "error": "没有配置任何名单来源", "sources": []}
    fetch_fn = fetcher
    if fetch_fn is None:
        def fetch_fn(source_url: str) -> bytes:
            return fetch(source_url, timeout=240)
    collected: list[tuple[dict[str, str], list[dict[str, str]]]] = []
    for definition in selected:
        source_id = str(definition.get("id") or "")
        url = str(definition.get("url") or "")
        kind = str(definition.get("kind") or "")
        if not source_id or not url or not kind:
            return {"ok": False, "count": 0, "path": str(target),
                    "error": "来源定义缺少 id/url/kind", "sources": []}
        try:
            payload = fetch_fn(url)
            if isinstance(payload, str):
                payload = payload.encode("utf-8")
            entries = _parse_source(kind, bytes(payload))
            if not entries:
                raise ValueError("名单中没有可用的 SHA-256 哈希")
        except Exception as exc:  # noqa: BLE001 - 单源失败只报告，不写盘
            return {
                "ok": False,
                "count": 0,
                "source": "+".join(str(item.get("id") or "") for item in selected),
                "path": str(target),
                "error": f"来源 {source_id} 更新失败: {type(exc).__name__}: {exc}",
                "sources": [
                    {"id": item.get("id", ""), "url": item.get("url", ""),
                     "label": item.get("label", "")}
                    for item in selected
                ],
            }
        collected.append((definition, entries))

    merged: dict[str, dict[str, Any]] = {}
    for definition, entries in collected:
        source_id = str(definition["id"])
        for entry in entries:
            sha256 = entry["sha256"]
            name = entry["name"]
            current = merged.get(sha256)
            if current is None:
                merged[sha256] = {"name": name, "sha256": sha256, "sources": [source_id]}
            else:
                if _name_rank(name) < _name_rank(current["name"]):
                    current["name"] = name
                if source_id not in current["sources"]:
                    current["sources"].append(source_id)
    rows: list[dict[str, Any]] = []
    for sha256 in sorted(merged):
        row = merged[sha256]
        rows.append({"name": row["name"], "sha256": sha256,
                     "sources": sorted(row["sources"])})
    if not rows:
        return {"ok": False, "count": 0, "path": str(target),
                "error": "合并后名单为空", "sources": []}

    updated_at = int(time.time())
    source_meta: list[dict[str, Any]] = []
    for index, (definition, entries) in enumerate(collected):
        source_id = str(definition["id"])
        unique = sum(1 for row in rows if row["sources"] == [source_id])
        source_meta.append({
            "id": source_id,
            "label": str(definition.get("label") or source_id),
            "url": str(definition["url"]),
            "kind": str(definition["kind"]),
            "count": len(entries),
            "unique": unique,
            "overlap": len(entries) - unique,
            "fetched_at": updated_at,
        })
    source_label = "+".join(item["id"] for item in source_meta)
    document: dict[str, Any] = {
        "version": 1,
        "source": source_label,
        "updated_at": updated_at,
        "count": len(rows),
        "sources": source_meta,
        "hashes": rows,
    }
    try:
        _atomic_write_json(target, document)
    except Exception as exc:  # noqa: BLE001 - 权限/磁盘错误只报告
        return {
            "ok": False,
            "count": 0,
            "source": source_label,
            "path": str(target),
            "error": f"{type(exc).__name__}: {exc}",
            "sources": source_meta,
        }
    return {
        "ok": True,
        "count": len(rows),
        "source": source_label,
        "path": str(target),
        "updated_at": updated_at,
        "sources": source_meta,
        "multi_source": sum(1 for row in rows if len(row["sources"]) > 1),
    }


# ---------------------------------------------------------------- 读取
def _error_doc(message: str) -> dict[str, Any]:
    return {"version": 0, "count": 0, "hashes": [], "error": message}


def _validate_document(document: Any) -> dict[str, Any]:
    """校验名单文档并返回规范化副本；不合法时抛 ValueError。"""
    if not isinstance(document, dict):
        raise ValueError("名单根节点必须是 JSON 对象")
    version = document.get("version")
    if type(version) is not int or version != 1:
        raise ValueError(f"名单版本不支持: {version!r}")
    rows = document.get("hashes")
    if not isinstance(rows, list):
        raise ValueError("hashes 必须是数组")
    count = document.get("count")
    if type(count) is not int:
        raise ValueError("count 必须是整数")
    if count != len(rows):
        raise ValueError(f"count 与 hashes 长度不一致: {count} != {len(rows)}")
    source = document.get("source", "")
    if not isinstance(source, str):
        raise ValueError("source 必须是字符串")
    updated_at = document.get("updated_at", 0)
    if type(updated_at) is not int:
        raise ValueError("updated_at 必须是整数")
    entries: list[dict[str, Any]] = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"hashes[{index}] 必须是对象")
        name = row.get("name")
        if not isinstance(name, str):
            raise ValueError(f"hashes[{index}].name 必须是字符串")
        raw_hash = row.get("sha256")
        if not isinstance(raw_hash, str):
            raise ValueError(f"hashes[{index}].sha256 必须是字符串")
        sha256 = raw_hash.strip().lower()
        if not _HEX64.match(sha256):
            raise ValueError(f"hashes[{index}].sha256 不是 64 位十六进制")
        normalized_row: dict[str, Any] = {"name": name, "sha256": sha256}
        if "sources" in row:
            row_sources = row.get("sources")
            if (not isinstance(row_sources, list)
                    or not all(isinstance(item, str) and item for item in row_sources)):
                raise ValueError(f"hashes[{index}].sources 必须是非空字符串数组")
            normalized_row["sources"] = list(row_sources)
        entries.append(normalized_row)
    result: dict[str, Any] = {
        "version": 1,
        "source": source,
        "updated_at": updated_at,
        "count": len(entries),
        "hashes": entries,
    }
    if "sources" in document:
        raw_sources = document.get("sources")
        if not isinstance(raw_sources, list):
            raise ValueError("sources 必须是数组")
        clean_sources: list[dict[str, Any]] = []
        for index, item in enumerate(raw_sources):
            if not isinstance(item, dict):
                raise ValueError(f"sources[{index}] 必须是对象")
            source_id = item.get("id")
            source_url = item.get("url")
            if not isinstance(source_id, str) or not source_id:
                raise ValueError(f"sources[{index}].id 必须是非空字符串")
            if not isinstance(source_url, str):
                raise ValueError(f"sources[{index}].url 必须是字符串")
            clean: dict[str, Any] = {"id": source_id, "url": source_url}
            for key in ("label", "kind"):
                if key in item:
                    if not isinstance(item[key], str):
                        raise ValueError(f"sources[{index}].{key} 必须是字符串")
                    clean[key] = item[key]
            for key in ("count", "unique", "overlap", "fetched_at"):
                if key in item:
                    if type(item[key]) is not int:
                        raise ValueError(f"sources[{index}].{key} 必须是整数")
                    clean[key] = item[key]
            clean_sources.append(clean)
        result["sources"] = clean_sources
    return result


def load(path: Path | str = DEFAULT_PATH) -> dict[str, Any]:
    """读取并校验本地名单；任何错误都转成 ``version=0`` 的错误文档。

    成功返回原文档（``version/source/updated_at/count/hashes``），失败返回
    ``{"version": 0, "count": 0, "hashes": [], "error": ...}``，不抛异常。
    校验包括：版本必须为 1、``count`` 与数组长度一致、每个 ``sha256`` 为
    64 位十六进制、``name`` 为字符串；坏哈希不会被悄悄过滤成短名单。
    """
    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8-sig")
        document = json.loads(text)
        return _validate_document(document)
    except FileNotFoundError:
        return _error_doc(f"名单文件不存在: {target}")
    except Exception as exc:  # noqa: BLE001 - 加载失败只报告，不抛出
        return _error_doc(f"{type(exc).__name__}: {exc}")


def hashes(path: Path | str = DEFAULT_PATH) -> list[bytes]:
    """返回名单中的 SHA-256 原始摘要（32 字节），最多 :data:`MAX_HASHES` 条。

    读取失败或文档不合法时返回空列表。截断顺序跟随文档顺序（``update`` 写入
    时按 SHA-256 升序），因此结果是确定性的。
    """
    document = load(path)
    output: list[bytes] = []
    seen: set[bytes] = set()
    for row in document.get("hashes") or []:
        if len(output) >= MAX_HASHES:
            break
        try:
            digest = bytes.fromhex(str(row.get("sha256") or ""))
        except (TypeError, ValueError):
            continue
        if len(digest) != 32 or digest in seen:
            continue
        seen.add(digest)
        output.append(digest)
    return output


def names(path: Path | str = DEFAULT_PATH) -> list[str]:
    """返回名单中的 ``.sys`` 驱动文件名（小写、去重、按字典序）。

    非 ``.sys`` 名字（例如 Microsoft 名单里 ``Agent64\\...`` 这类前缀）不返回，
    避免把产品目录名当成驱动名交给内核做基名匹配。
    """
    document = load(path)
    found: set[str] = set()
    for row in document.get("hashes") or []:
        name = str(row.get("name") or "").strip().lower()
        if name.endswith(".sys"):
            found.add(name)
    return sorted(found)
