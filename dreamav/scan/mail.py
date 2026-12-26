"""邮件附件防护（第一切片）：标准 MIME `.eml` 的安全解码与内存扫描。

能力边界
--------
* 支持标准 RFC 822 / MIME ``.eml``（含嵌套 ``message/rfc822`` 中的附件）。
* **不直接接入** Outlook/Thunderbird/Foxmail/网易邮箱大师/PWA 的邮箱数据库；用户需从
  客户端导出/另存为 ``.eml``。Outlook 二进制 ``.msg`` 暂不支持，会明确报错而不是假装扫描。
* 只扫描 MIME 附件（有文件名或 Content-Disposition: attachment 的叶部件），不分析正文
  钓鱼链接、SPF/DKIM/DMARC；不执行附件，不将附件解包到磁盘，只在内存中交给现有
  `ScanEngine.scan_bytes`。引擎自身的压缩包/脚本/机器学习检测仍适用。
* 附件数与解码后总字节/单附件字节/整封邮件大小都有硬上限；超限项进入 ``skipped``
  并标记 ``limits_hit``，不会静默当成干净。
"""

from __future__ import annotations

import hashlib
import stat
import time
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any, Callable

__all__ = [
    "MailError",
    "MAX_MESSAGE_BYTES",
    "MAX_ATTACHMENT_BYTES",
    "MAX_TOTAL_ATTACHMENT_BYTES",
    "MAX_ATTACHMENTS",
    "extract_attachments",
    "scan_email_file",
    "capabilities",
]

MAX_MESSAGE_BYTES = 64 * 1024 * 1024
MAX_ATTACHMENT_BYTES = 32 * 1024 * 1024
MAX_TOTAL_ATTACHMENT_BYTES = 64 * 1024 * 1024
MAX_ATTACHMENTS = 64
MAX_MIME_DEPTH = 20


class MailError(ValueError):
    """可直接展示给用户的邮件扫描错误。"""


def capabilities() -> dict[str, Any]:
    """只读能力声明，供界面展示真实支持范围。"""
    return {
        "ok": True,
        "supported_formats": [".eml"],
        "unsupported_formats": {
            ".msg": "Outlook 二进制 MSG 尚未实现原生解析；请在 Outlook 中另存为 .eml 后扫描。",
        },
        "max_message_bytes": MAX_MESSAGE_BYTES,
        "max_attachment_bytes": MAX_ATTACHMENT_BYTES,
        "max_total_attachment_bytes": MAX_TOTAL_ATTACHMENT_BYTES,
        "max_attachments": MAX_ATTACHMENTS,
        "clients": [
            {"name": "Outlook Classic", "mode": "需客户端支持导出/另存为 .eml；未做原生插件"},
            {"name": "Outlook PWA", "mode": "需先下载标准 .eml；未做浏览器扩展正文采集"},
            {"name": "Mozilla Thunderbird", "mode": "使用“另存为 .eml”；未直接读取邮箱库"},
            {"name": "网易邮箱大师", "mode": "版本支持导出 .eml 时可用；未做原生插件"},
            {"name": "Foxmail", "mode": "版本支持导出/另存为 .eml 时可用；未做原生插件"},
        ],
        "note": "首版只支持标准 .eml 的附件扫描，不执行附件、不落盘解包，也不扫描邮件正文链接。",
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


def scan_email_file(path: Path | str, scanner: Callable[[bytes, str], Any], *,
                    max_message_bytes: int = MAX_MESSAGE_BYTES,
                    max_attachment_bytes: int = MAX_ATTACHMENT_BYTES,
                    max_total_attachment_bytes: int = MAX_TOTAL_ATTACHMENT_BYTES,
                    max_attachments: int = MAX_ATTACHMENTS,
                    max_depth: int = MAX_MIME_DEPTH) -> dict[str, Any]:
    """读取一封邮件并在内存中扫描附件；不把附件解包到磁盘、不执行它们。"""
    target = Path(path)
    suffix = target.suffix.lower()
    if suffix == ".msg":
        raise MailError("Outlook 二进制 .msg 暂不支持；请另存为 .eml 后扫描")
    if suffix and suffix not in (".eml", ".email"):
        raise MailError("邮件附件扫描首版只接受 .eml（标准 MIME 邮件）")
    try:
        info = target.lstat()
    except OSError as exc:
        raise MailError("邮件文件不存在或无法访问") from exc
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(
            stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
        raise MailError("只支持扫描普通本地 .eml 文件")
    if info.st_size > max_message_bytes:
        raise MailError(f"邮件超过 {max_message_bytes // (1024 * 1024)} MiB 上限")
    try:
        data = target.read_bytes()
    except OSError as exc:
        raise MailError("邮件文件无法读取") from exc
    if len(data) > max_message_bytes:
        raise MailError(f"邮件超过 {max_message_bytes // (1024 * 1024)} MiB 上限")
    headers, attachments, skipped = extract_attachments(
        data, max_message_bytes=max_message_bytes,
        max_attachment_bytes=max_attachment_bytes,
        max_total_attachment_bytes=max_total_attachment_bytes,
        max_attachments=max_attachments, max_depth=max_depth)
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
    overall = ("malicious" if "malicious" in verdicts else
               "suspicious" if "suspicious" in verdicts else
               "error" if "error" in verdicts else
               "partial" if skipped else "clean")
    note = "仅在内存中解码并交引擎扫描，未执行附件、未将附件解包到磁盘。"
    if skipped:
        note += f" 有 {len(skipped)} 个附件因超限或解码失败被跳过，详见 skipped。"
    if not attachments and not skipped:
        note = "未发现 MIME 附件（正文与邮件头未做钓鱼链接/认证分析）。"
    return {
        "ok": True, "path": str(target), "message": headers, "size": len(data),
        "attachment_count": len(attachments), "attachments": results,
        "skipped": skipped, "limits_hit": bool(skipped), "verdict": overall,
        "scanned_at": time.time(), "note": note,
    }
