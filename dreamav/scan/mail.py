"""邮件附件防护（第一切片）：标准 MIME `.eml` 的安全解码与内存扫描。

能力边界
--------
* 支持标准 RFC 822 / MIME ``.eml``（含嵌套 ``message/rfc822`` 中的附件）与 Outlook
  二进制 ``.msg`` 的基础属性/附件流解析（见 ``outlook_msg.py``；不完整支持嵌入 MSG/
  引用型附件/加密消息，跳过项会明确报告）。
* **不直接接入** Outlook/Thunderbird/Foxmail/网易邮箱大师/PWA 的邮箱数据库；用户需从
  客户端导出/另存为 ``.eml`` 或 ``.msg``。PST/OLM 邮箱库暂不支持。
* 扫描 MIME 附件（有文件名或 Content-Disposition: attachment 的叶部件）；同时从正文
  text/plain / text/html 提取 HTTP(S) 链接并去重，可选交给调用方的本地 URL 库查询
  回调比对（白名单优先）。**不访问/不点开链接、不加载远程图片**，不做 SPF/DKIM/DMARC、
  发件人信誉或钓鱼页面启发式；未命中本地库只表示“未知”，不代表安全。
* 不执行附件，不将附件解包到磁盘，只在内存中交给现有 `ScanEngine.scan_bytes`。
  引擎自身的压缩包/脚本/机器学习检测仍适用。
* 附件数与解码后总字节/单附件字节/整封邮件大小都有硬上限；超限项进入 ``skipped``
  并标记 ``limits_hit``，不会静默当成干净。
"""

from __future__ import annotations

import hashlib
import html
import re
import stat
import time
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

__all__ = [
    "MailError",
    "MAX_MESSAGE_BYTES",
    "MAX_ATTACHMENT_BYTES",
    "MAX_TOTAL_ATTACHMENT_BYTES",
    "MAX_ATTACHMENTS",
    "extract_attachments",
    "extract_body_urls",
    "scan_email_file",
    "capabilities",
]

MAX_MESSAGE_BYTES = 64 * 1024 * 1024
MAX_ATTACHMENT_BYTES = 32 * 1024 * 1024
MAX_TOTAL_ATTACHMENT_BYTES = 64 * 1024 * 1024
MAX_ATTACHMENTS = 64
MAX_MIME_DEPTH = 20
MAX_BODY_URLS = 100
MAX_BODY_BYTES = 1024 * 1024
MAX_URL_LENGTH = 2048
_URL_RE = re.compile(r"(?i)\b(?:https?|hxxps?)://[^\s<>\"'`]+")
_DEFANG_RE = re.compile(r"\[\.\]|\(\.\)|\{\.\}")


class MailError(ValueError):
    """可直接展示给用户的邮件扫描错误。"""


def capabilities() -> dict[str, Any]:
    """只读能力声明，供界面展示真实支持范围。"""
    return {
        "ok": True,
        "supported_formats": [".eml", ".msg"],
        "unsupported_formats": {
            ".pst": "Outlook PST 邮箱数据库尚未直接解析；请把目标邮件另存为 .msg/.eml 后扫描。",
            ".olm": "Outlook for Mac OLM 邮箱库尚未直接解析；请导出目标邮件后扫描。",
        },
        "max_message_bytes": MAX_MESSAGE_BYTES,
        "max_attachment_bytes": MAX_ATTACHMENT_BYTES,
        "max_total_attachment_bytes": MAX_TOTAL_ATTACHMENT_BYTES,
        "max_attachments": MAX_ATTACHMENTS,
        "clients": [
            {"name": "Outlook Classic", "mode": "支持仅基础的 .msg 解析（嵌入/引用/加密消息跳过）；也可另存为 .eml；未做原生插件"},
            {"name": "Outlook PWA", "mode": "需先下载标准 .eml；未做浏览器扩展正文采集"},
            {"name": "Mozilla Thunderbird", "mode": "使用“另存为 .eml”；未直接读取邮箱库"},
            {"name": "网易邮箱大师", "mode": "版本支持导出 .eml 时可用；未做原生插件"},
            {"name": "Foxmail", "mode": "版本支持导出/另存为 .eml 时可用；未做原生插件"},
        ],
        "note": "支持标准 .eml 与 Outlook .msg 基础属性/附件的内存扫描与正文 HTTP(S) 链接提取；.msg 的嵌入/引用附件与加密消息不解析并明确提示；链接仅交本地恶意网址库/白名单比对，不访问、不加载远程内容，也不做邮件认证/钓鱼启发式。",
    }


def _sanitize_filename(value: Any, index: int) -> str:
    raw = str(value or "").replace("\x00", "")
    # 仅用于展示/日志标签，不用于写盘；仍移除路径分隔符与目录层级。
    raw = raw.replace("\\", "/").split("/")[-1]
    cleaned = "".join(ch if ch >= " " and ch != "\x7f" else "_" for ch in raw).strip().strip(".")
    if not cleaned:
        cleaned = f"attachment-{index}.bin"
    if len(cleaned) > 200:
        stem = Path(cleaned).stem[:180]
        suffix = Path(cleaned).suffix[:19]
        cleaned = stem + suffix
    return cleaned


def _is_attachment(part: Any) -> bool:
    disposition = ""
    try:
        disposition = str(part.get_content_disposition() or "").lower()
    except Exception:  # noqa: BLE001 - 畸形头不能中断整封邮件
        disposition = ""
    try:
        filename = part.get_filename()
    except Exception:  # noqa: BLE001
        filename = None
    return disposition == "attachment" or bool(filename)


def _message_field(msg: Any, name: str, limit: int = 300) -> str:
    try:
        value = msg.get(name, "")
        return str(value).replace("\x00", "")[:limit]
    except Exception:  # noqa: BLE001
        return ""


def extract_attachments(data: bytes, *, max_message_bytes: int = MAX_MESSAGE_BYTES,
                        max_attachment_bytes: int = MAX_ATTACHMENT_BYTES,
                        max_total_attachment_bytes: int = MAX_TOTAL_ATTACHMENT_BYTES,
                        max_attachments: int = MAX_ATTACHMENTS,
                        max_depth: int = MAX_MIME_DEPTH
                        ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """解析邮件字节，返回 ``(headers, attachments, skipped)``。

    ``attachments`` 元素含内存 ``data``；调用方负责不把该字节直接 JSON 返回给界面。
    """
    if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) > max_message_bytes:
        raise MailError(f"邮件超过 {max_message_bytes // (1024 * 1024)} MiB 上限")
    raw = bytes(data)
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as exc:  # noqa: BLE001 - 邮件格式畸形统一转成可展示错误
        raise MailError(f"邮件格式无法解析：{type(exc).__name__}") from exc
    attachments: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    total = 0
    max_skipped_details = 128

    def skip(index: int, filename: Any, reason: str, **extra: Any) -> None:
        if len(skipped) < max_skipped_details:
            skipped.append({"index": index, "filename": filename, "reason": reason, **extra})

    stack: list[tuple[Any, int]] = [(message, 0)]
    while stack:
        part, depth = stack.pop()
        if depth > max_depth:
            index = len(attachments) + len(skipped)
            skip(index, _sanitize_filename(None, index), "MIME 嵌套层数超过上限")
            continue
        try:
            is_multi = bool(part.is_multipart())
        except Exception:  # noqa: BLE001
            is_multi = False
        if is_multi:
            try:
                children = list(part.get_payload() or [])
            except Exception:  # noqa: BLE001
                children = []
            for child in reversed(children):
                if hasattr(child, "get_content_type"):
                    stack.append((child, depth + 1))
            continue
        if not _is_attachment(part):
            continue
        index = len(attachments) + len(skipped)
        if len(attachments) >= max_attachments:
            skip(index, _sanitize_filename(part.get_filename(), index), "附件数量超过上限")
            continue
        try:
            payload = part.get_payload(decode=True)
            if payload is None:
                raw_payload = part.get_payload()
                payload = raw_payload.encode("utf-8", "replace") if isinstance(raw_payload, str) else b""
            payload = bytes(payload)
        except Exception as exc:  # noqa: BLE001
            skip(index, _sanitize_filename(part.get_filename(), index),
                 f"附件解码失败：{type(exc).__name__}")
            continue
        filename = _sanitize_filename(part.get_filename(), index)
        if len(payload) > max_attachment_bytes:
            skip(index, filename, "附件超过单文件大小上限", size=len(payload))
            continue
        if total + len(payload) > max_total_attachment_bytes:
            skip(index, filename, "解码后附件总大小超过上限", size=len(payload))
            continue
        try:
            content_type = str(part.get_content_type())
        except Exception:  # noqa: BLE001
            content_type = "application/octet-stream"
        total += len(payload)
        attachments.append({
            "index": index, "filename": filename, "content_type": content_type,
            "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
            "data": payload,
        })
    headers = {
        "subject": _message_field(message, "Subject"),
        "from": _message_field(message, "From"),
        "to": _message_field(message, "To"),
        "message_id": _message_field(message, "Message-ID", 500),
        "content_type": str(getattr(message, "get_content_type", lambda: "message/rfc822")()),
    }
    return headers, attachments, skipped


def _result_dict(result: Any) -> dict[str, Any]:
    if isinstance(result, dict):
        return dict(result)
    if hasattr(result, "to_dict"):
        return dict(result.to_dict())
    return {
        "verdict": str(getattr(result, "verdict", "error")),
        "score": float(getattr(result, "score", 0.0) or 0.0),
        "reasons": list(getattr(result, "reasons", []) or []),
        "error": str(getattr(result, "error", "") or ""),
        "engine": getattr(result, "engine", ""),
    }


def _normalize_verdict(result: dict[str, Any]) -> str:
    verdict = result.get("verdict", "error")
    verdict = str(getattr(verdict, "value", verdict) or "error").lower()
    return verdict if verdict in ("clean", "suspicious", "malicious", "error") else "error"


def _normalize_url_candidate(raw: Any) -> dict[str, Any] | None:
    """安全规范化正文候选链接；仅接受 http(s)，移除凭据，不发起任何请求。"""
    text = html.unescape(str(raw or "")).strip()
    text = "".join(ch for ch in text if ch >= " " and ch != "\x7f").strip()
    text = text.strip("\"'")
    if not text:
        return None
    defanged = False
    if text.startswith("//"):
        text = "https:" + text
    if re.match(r"(?i)^hxxps?://", text):
        scheme = "https" if text[:5].lower() == "hxxps" else "http"
        text = scheme + text[text.find("://"):]
        defanged = True
    if _DEFANG_RE.search(text):
        text = _DEFANG_RE.sub(".", text)
        defanged = True
    text = text.rstrip(".,;:!?")
    if not text or len(text) > MAX_URL_LENGTH:
        return None
    try:
        parts = urlsplit(text)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return None
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname.lower().rstrip(".")
    if not host or len(host) > 253 or any(ch.isspace() for ch in host):
        return None
    try:
        if any(ord(ch) > 127 for ch in host):
            host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if not re.fullmatch(r"[a-z0-9._:\[\]-]+", host):
        return None
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority += f":{port}"
    # 丢弃 URL 中的 user:password@，避免在报告中扩散凭据。
    normalized = f"{parts.scheme.lower()}://{authority}{parts.path}"
    if parts.query:
        normalized += "?" + parts.query
    if len(normalized) > MAX_URL_LENGTH:
        return None
    return {"url": normalized, "domain": host, "defanged": defanged}


class _HtmlUrlParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.texts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name.lower() == "href" and value:
                self.hrefs.append(value)

    def handle_data(self, data: str) -> None:
        if data:
            self.texts.append(data)


def extract_urls_from_parts(parts: list[tuple[str, str]], *, max_urls: int = MAX_BODY_URLS
                            ) -> tuple[list[dict[str, Any]], bool]:
    """从 ``(content_type, decoded_text)`` 列表提取并去重 HTTP(S) 链接。"""
    limit_urls = max(1, min(int(max_urls), 500))
    urls: list[dict[str, Any]] = []
    seen: set[str] = set()
    truncated = False

    def add(raw_url: Any, source: str) -> None:
        nonlocal truncated
        if len(urls) >= limit_urls:
            truncated = True
            return
        normalized = _normalize_url_candidate(raw_url)
        if normalized is None:
            return
        key = normalized["url"]
        if key in seen:
            return
        seen.add(key)
        urls.append({**normalized, "source": source})

    for ctype, text in parts:
        if not text or truncated:
            continue
        if ctype == "text/html":
            parser = _HtmlUrlParser()
            try:
                parser.feed(text)
                parser.close()
            except Exception:  # noqa: BLE001
                pass
            for href in parser.hrefs:
                add(href, "html_href")
            text_for_regex = " ".join(parser.texts)
        else:
            text_for_regex = text
        for match in _URL_RE.finditer(html.unescape(text_for_regex)):
            add(match.group(0), "text")
            if truncated:
                break
    return urls, truncated


def extract_body_urls(data: bytes, *, max_urls: int = MAX_BODY_URLS,
                      max_body_bytes: int = MAX_BODY_BYTES) -> tuple[list[dict[str, Any]], bool]:
    """从非附件正文提取 HTTP(S) 链接，返回 (去重后链接, 是否截断)。

    仅解析 text/plain 与 text/html 的可见文本及 href；不抓取远程资源、不执行脚本。
    """
    if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) > MAX_MESSAGE_BYTES:
        raise MailError(f"邮件超过 {MAX_MESSAGE_BYTES // (1024 * 1024)} MiB 上限")
    raw = bytes(data)
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as exc:  # noqa: BLE001
        raise MailError(f"邮件格式无法解析：{type(exc).__name__}") from exc
    limit_body = max(1024, min(int(max_body_bytes), MAX_MESSAGE_BYTES))
    truncated = False
    body_bytes = 0
    text_parts: list[tuple[str, str]] = []

    stack: list[tuple[Any, int]] = [(message, 0)]
    while stack and not truncated:
        part, depth = stack.pop()
        if depth > MAX_MIME_DEPTH:
            truncated = True
            break
        try:
            is_multi = bool(part.is_multipart())
        except Exception:  # noqa: BLE001
            is_multi = False
        if is_multi:
            try:
                children = list(part.get_payload() or [])
            except Exception:  # noqa: BLE001
                children = []
            for child in reversed(children):
                if hasattr(child, "get_content_type"):
                    stack.append((child, depth + 1))
            continue
        if _is_attachment(part):
            continue
        try:
            ctype = str(part.get_content_type()).lower()
        except Exception:  # noqa: BLE001
            continue
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            payload = part.get_payload(decode=True)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(payload, (bytes, bytearray)):
            continue
        payload = bytes(payload)
        remaining = limit_body - body_bytes
        if remaining <= 0:
            truncated = True
            break
        if len(payload) > remaining:
            payload = payload[:remaining]
            truncated = True
        body_bytes += len(payload)
        if not payload:
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset, "replace")
        except LookupError:
            text = payload.decode("utf-8", "replace")
        text_parts.append((ctype, text))
    urls, urls_truncated = extract_urls_from_parts(text_parts, max_urls=max_urls)
    return urls, bool(truncated or urls_truncated)


def scan_email_file(path: Path | str, scanner: Callable[[bytes, str], Any], *,
                    max_message_bytes: int = MAX_MESSAGE_BYTES,
                    max_attachment_bytes: int = MAX_ATTACHMENT_BYTES,
                    max_total_attachment_bytes: int = MAX_TOTAL_ATTACHMENT_BYTES,
                    max_attachments: int = MAX_ATTACHMENTS,
                    max_depth: int = MAX_MIME_DEPTH,
                    max_urls: int = MAX_BODY_URLS,
                    max_body_bytes: int = MAX_BODY_BYTES,
                    url_lookup: Callable[[str, str], dict[str, Any]] | None = None) -> dict[str, Any]:
    """读取一封邮件并在内存中扫描附件/提取正文链接；不解包到磁盘、不执行或访问链接。"""
    target = Path(path)
    suffix = target.suffix.lower()
    if suffix and suffix not in (".eml", ".email", ".msg"):
        raise MailError("邮件扫描只接受标准 .eml 或 Outlook .msg")
    try:
        info = target.lstat()
    except OSError as exc:
        raise MailError("邮件文件不存在或无法访问") from exc
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(
            stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
        raise MailError("只支持扫描普通本地 .eml / .msg 文件")
    if info.st_size > max_message_bytes:
        raise MailError(f"邮件超过 {max_message_bytes // (1024 * 1024)} MiB 上限")
    try:
        data = target.read_bytes()
    except OSError as exc:
        raise MailError("邮件文件无法读取") from exc
    if len(data) > max_message_bytes:
        raise MailError(f"邮件超过 {max_message_bytes // (1024 * 1024)} MiB 上限")
    is_msg = suffix == ".msg"
    if is_msg:
        from .outlook_msg import MsgError, extract_msg

        try:
            parsed_msg = extract_msg(
                target, max_message_bytes=max_message_bytes,
                max_attachment_bytes=max_attachment_bytes,
                max_total_attachment_bytes=max_total_attachment_bytes,
                max_attachments=max_attachments, max_body_bytes=max_body_bytes)
        except MsgError as exc:
            raise MailError(str(exc)) from exc
        headers = parsed_msg["headers"]
        attachments = parsed_msg["attachments"]
        skipped = parsed_msg["skipped"]
        raw_urls, urls_truncated = extract_urls_from_parts(
            [("text/plain", parsed_msg["body_plain"]), ("text/html", parsed_msg["body_html"])],
            max_urls=max_urls)
    else:
        headers, attachments, skipped = extract_attachments(
            data, max_message_bytes=max_message_bytes,
            max_attachment_bytes=max_attachment_bytes,
            max_total_attachment_bytes=max_total_attachment_bytes,
            max_attachments=max_attachments, max_depth=max_depth)
        raw_urls, urls_truncated = extract_body_urls(
            data, max_urls=max_urls, max_body_bytes=max_body_bytes)
    results: list[dict[str, Any]] = []
    for attachment in attachments:
        label = f"{target.name}!{attachment['filename']}"
        item = {
            "index": attachment["index"], "filename": attachment["filename"],
            "content_type": attachment["content_type"], "size": attachment["size"],
            "sha256": attachment["sha256"],
        }
        try:
            raw_result = scanner(attachment["data"], label)
            normalized = _result_dict(raw_result)
            verdict = _normalize_verdict(normalized)
            item.update({
                "verdict": verdict, "score": float(normalized.get("score", 0.0) or 0.0),
                "reasons": list(normalized.get("reasons", []) or [])[:8],
                "error": str(normalized.get("error", "") or ""),
            })
            if normalized.get("engine"):
                item["engine"] = str(normalized["engine"])
        except Exception as exc:  # noqa: BLE001 - 单个附件失败不能吞掉整个报告
            item.update({"verdict": "error", "score": 0.0, "reasons": [],
                         "error": f"{type(exc).__name__}: {str(exc)[:200]}"})
        results.append(item)
    verdicts = [item["verdict"] for item in results]
    urls: list[dict[str, Any]] = []
    for raw_url in raw_urls:
        entry = dict(raw_url)
        if url_lookup is None:
            entry["verdict"] = "unchecked"
        else:
            try:
                looked = url_lookup(entry["url"], entry["domain"])
                if not isinstance(looked, dict):
                    raise TypeError("URL 查询未返回对象")
                verdict = str(looked.get("verdict") or "error").lower()
                if verdict not in ("malicious", "allowed", "unknown", "error"):
                    verdict = "error"
                entry["verdict"] = verdict
                for key in ("categories", "sources", "allow_pattern", "matched_domain",
                            "match_type", "error"):
                    if key in looked and looked[key] is not None:
                        value = looked[key]
                        if isinstance(value, list):
                            entry[key] = [str(item)[:160] for item in value[:8]]
                        else:
                            entry[key] = str(value)[:300]
            except Exception as exc:  # noqa: BLE001 - 单个链接查询失败不影响附件结果
                entry.update({"verdict": "error",
                              "error": f"{type(exc).__name__}: {str(exc)[:160]}"})
        urls.append(entry)
    url_verdicts = [item["verdict"] for item in urls]
    url_malicious = url_verdicts.count("malicious")
    url_allowed = url_verdicts.count("allowed")
    url_unknown = url_verdicts.count("unknown")
    url_error = url_verdicts.count("error")
    overall = ("malicious" if "malicious" in verdicts or url_malicious else
               "suspicious" if "suspicious" in verdicts else
               "error" if "error" in verdicts or url_error else
               "partial" if skipped or urls_truncated else "clean")
    note = "仅在内存中解码并交引擎扫描，未执行附件、未将附件解包到磁盘。"
    if skipped:
        note += f" 有 {len(skipped)} 个附件因超限或解码失败被跳过，详见 skipped。"
    if urls:
        note += (f" 正文提取 {len(urls)} 个去重 HTTP(S) 链接：本地库恶意 {url_malicious}、"
                 f"白名单 {url_allowed}、未命中 {url_unknown}"
                 + ("、未检查" if "unchecked" in url_verdicts else "")
                 + ("、查询失败 " + str(url_error) if url_error else "")
                 + "；没有访问或点开这些链接。")
    if urls_truncated:
        note += " 正文长度或链接数量达到上限，其余内容/链接未检查。"
    if not attachments and not skipped and not urls:
        note = ("未发现邮件附件或正文 HTTP(S) 链接（邮件头、认证与发件人信誉未分析）。"
                if is_msg else "未发现 MIME 附件或正文 HTTP(S) 链接（邮件头、认证与发件人信誉未分析）。")
    limits_hit = bool(skipped or urls_truncated)
    return {
        "ok": True, "path": str(target), "message": headers, "size": len(data),
        "format": "outlook-msg" if is_msg else "mime-eml",
        "attachment_count": len(attachments), "attachments": results,
        "skipped": skipped, "verdict": overall,
        "url_count": len(urls), "urls": urls, "urls_truncated": bool(urls_truncated),
        "url_malicious_count": url_malicious, "url_allowed_count": url_allowed,
        "url_unknown_count": url_unknown, "url_error_count": url_error,
        "limits_hit": limits_hit,
        "scanned_at": time.time(), "note": note,
    }
