"""Outlook 二进制 MSG（OLE 复合文件）只读基础解析。

仅支持 MSG 的标准属性流：
- 主题 ``0037001F``、发件人 ``0C1A001F``、收件人 ``0E04001F``、Message-ID ``1035001F``。
- 纯文本正文 ``1000001F``（Unicode）/``1000001E``（ANSI）与 HTML 正文 ``10130102``。
- 顶层附件存储 ``__attach_version1.0_#00000000`` 内的长/短文件名、MIME 类型与
  二进制附件数据 ``37010102``。嵌入 MSG / 引用型附件 / 加密消息不完整解析。

边界：
- 只读；不执行、不落盘解包附件，不访问网络，不解析宏/脚本。
- 每个属性流/附件读取都有大小上限；超限、缺失或畸形进入 ``skipped``。
- 不是完整 MAPI 实现：不还原 RTF 正文、不解析传输头/签名/加密，不保证所有厂商
  自定义 MSG 均可读取；失败会明确报错，不假装扫描过。
"""

from __future__ import annotations

import hashlib
import stat
from pathlib import Path
from typing import Any

from .mail import (MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS, MAX_BODY_BYTES, MAX_MESSAGE_BYTES,
                   MAX_TOTAL_ATTACHMENT_BYTES)

__all__ = ["MsgError", "extract_msg"]

_HEADER_LIMIT = 64 * 1024
_ATTACH_PREFIX = "__attach_version1.0_#"


class MsgError(ValueError):
    """可直接展示的 MSG 读取错误。"""


def _clean_filename(name: str, index: int) -> str:
    raw = str(name or "").replace("\x00", "")
    raw = raw.replace("\\", "/").split("/")[-1]
    cleaned = "".join(ch if ch >= " " and ch != "\x7f" else "_" for ch in raw).strip().strip(".")
    if not cleaned:
        cleaned = f"msg-attachment-{index}.bin"
    if len(cleaned) > 200:
        stem = Path(cleaned).stem[:180]
        suffix = Path(cleaned).suffix[:19]
        cleaned = stem + suffix
    return cleaned


def _read_prop(ole: Any, name: str, limit: int) -> tuple[bytes | None, bool]:
    """读取属性流；返回 (bytes|None, oversized)。"""
    try:
        if not ole.exists(name):
            return None, False
        size = int(ole.get_size(name))
        if size < 0 or size > limit:
            return None, True
        stream = ole.openstream(name)
        try:
            data = stream.read(limit + 1)
        finally:
            stream.close()
        if len(data) > limit:
            return None, True
        return bytes(data), False
    except Exception:  # noqa: BLE001 - 损坏属性流按缺失处理
        return None, False


def _text_prop(ole: Any, name: str, limit: int = _HEADER_LIMIT) -> str:
    data, oversized = _read_prop(ole, name, limit)
    if data is None or oversized:
        return ""
    if "001F" in name:
        try:
            text = data.decode("utf-16-le", "replace")
        except Exception:  # noqa: BLE001
            return ""
    else:
        text = data.decode("utf-8", "replace")
    return text.replace("\x00", "").strip()[: limit // 2]


def _html_text(data: bytes | None) -> str:
    if not data:
        return ""
    try:
        if data.startswith(b"\xff\xfe"):
            return data[2:].decode("utf-16-le", "replace").replace("\x00", "")[: MAX_BODY_BYTES // 2]
        if data.startswith(b"\xfe\xff"):
            return data[2:].decode("utf-16-be", "replace").replace("\x00", "")[: MAX_BODY_BYTES // 2]
        if data.startswith(b"\xef\xbb\xbf"):
            data = data[3:]
        return data.decode("utf-8", "replace")[:MAX_BODY_BYTES // 2]
    except Exception:  # noqa: BLE001
        return ""


def extract_msg(path: Path | str, *,
                max_message_bytes: int = MAX_MESSAGE_BYTES,
                max_attachment_bytes: int = MAX_ATTACHMENT_BYTES,
                max_total_attachment_bytes: int = MAX_TOTAL_ATTACHMENT_BYTES,
                max_attachments: int = MAX_ATTACHMENTS,
                max_body_bytes: int = MAX_BODY_BYTES) -> dict[str, Any]:
    """读取 Outlook MSG 的属性与附件到内存；不执行、不写盘。"""
    try:
        import olefile
    except ImportError as exc:  # pragma: no cover - 运行环境已带 olefile
        raise MsgError("当前环境缺少 olefile，无法解析 Outlook .msg；请改用 .eml") from exc
    target = Path(path)
    try:
        info = target.lstat()
    except OSError as exc:
        raise MsgError("MSG 文件不存在或无法访问") from exc
    if (not stat.S_ISREG(info.st_mode) or
            int(getattr(info, "st_file_attributes", 0) or 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
        raise MsgError("只支持扫描普通本地 .msg 文件")
    if info.st_size > max_message_bytes:
        raise MsgError(f"MSG 超过 {max_message_bytes // (1024 * 1024)} MiB 上限")
    try:
        ole = olefile.OleFileIO(str(target))
    except Exception as exc:  # noqa: BLE001 - 非 OLE / 加密损坏统一报错
        raise MsgError(f"MSG 不是有效的 Outlook OLE 复合文件或已损坏：{type(exc).__name__}") from exc
    try:
        streams = ole.listdir(streams=True, storages=False)
        flat_names = {path[-1] for path in streams if len(path) == 1}
        recognized = (
            "__substg1.0_0037001F", "__substg1.0_0037001E",
            "__substg1.0_1000001F", "__substg1.0_1000001E", "__substg1.0_10130102",
            "__substg1.0_0C1A001F", "__substg1.0_0E04001F", "__substg1.0_1035001F",
        )
        if not flat_names or not any(name in flat_names for name in recognized):
            raise MsgError("MSG 中未找到 Outlook 属性流")
        headers = {
            "subject": _text_prop(ole, "__substg1.0_0037001F"),
            "from": _text_prop(ole, "__substg1.0_0C1A001F"),
            "to": _text_prop(ole, "__substg1.0_0E04001F"),
            "message_id": _text_prop(ole, "__substg1.0_1035001F", 4096),
            "content_type": "application/vnd.ms-outlook",
        }
        plain_raw, plain_oversized = _read_prop(ole, "__substg1.0_1000001F", max_body_bytes)
        ansi_raw, ansi_oversized = _read_prop(ole, "__substg1.0_1000001E", max_body_bytes)
        if plain_raw is not None:
            body_plain = plain_raw.decode("utf-16-le", "replace").replace("\x00", "")
        elif ansi_raw is not None:
            body_plain = ansi_raw.decode("utf-8", "replace")
        else:
            body_plain = ""
        html_raw, html_oversized = _read_prop(ole, "__substg1.0_10130102", max_body_bytes)
        body_html = _html_text(html_raw)
        skipped: list[dict[str, Any]] = []
        if plain_oversized or ansi_oversized:
            skipped.append({"index": 0, "filename": "正文(text/plain)",
                            "reason": "正文超过大小上限，未解析"})
        if html_oversized:
            skipped.append({"index": 0, "filename": "正文(text/html)",
                            "reason": "HTML 正文超过大小上限，未解析"})
        # 枚举顶层附件存储。
        storage_names: list[str] = []
        try:
            for path_parts in ole.listdir(streams=False, storages=True):
                if len(path_parts) == 1 and path_parts[0].startswith(_ATTACH_PREFIX):
                    storage_names.append(path_parts[0])
        except Exception:  # noqa: BLE001
            storage_names = []
        storage_names = sorted(set(storage_names))
        attachments: list[dict[str, Any]] = []
        total_bytes = 0
        for index, storage in enumerate(storage_names):
            if len(attachments) >= max_attachments:
                skipped.append({"index": len(attachments) + len(skipped), "filename": storage,
                                "reason": "附件数量超过上限"})
                continue
            prefix = storage + "/"
            sub_streams = [p[-1] for p in streams if len(p) == 2 and p[0] == storage]
            def subread(suffix: str, limit: int) -> tuple[bytes | None, bool]:
                name = "__substg1.0_" + suffix
                if name not in sub_streams:
                    return None, False
                return _read_prop(ole, prefix + name, limit)
            name_raw, _ = subread("3707001F", 4096)  # PR_ATTACH_LONG_FILENAME
            if name_raw is None:
                name_raw, _ = subread("3704001F", 4096)  # PR_ATTACH_FILENAME
            if name_raw is None:
                name_raw, _ = subread("3001001F", 4096)  # PR_DISPLAY_NAME
            filename = _clean_filename(
                name_raw.decode("utf-16-le", "replace") if name_raw else "", index)
            mime_raw, _ = subread("370E001F", 1024)
            content_type = (_text_prop_stream(mime_raw) or "application/octet-stream")[:120]
            method_raw, _ = subread("37050003", 16)
            method = int.from_bytes(method_raw[:4], "little") if method_raw and len(method_raw) >= 4 else None
            if method in (4, 5):  # by reference / embedded message
                skipped.append({"index": len(attachments) + len(skipped), "filename": filename,
                                "reason": "引用型或嵌入 MSG 附件暂不支持直接扫描"})
                continue
            data_raw, oversized = subread("37010102", max_attachment_bytes)
            if data_raw is None:
                skipped.append({"index": len(attachments) + len(skipped), "filename": filename,
                                "reason": "附件缺少二进制数据流" if not oversized else "附件超过单文件大小上限"})
                continue
            if len(data_raw) > max_attachment_bytes or oversized:
                skipped.append({"index": len(attachments) + len(skipped), "filename": filename,
                                "size": len(data_raw), "reason": "附件超过单文件大小上限"})
                continue
            if total_bytes + len(data_raw) > max_total_attachment_bytes:
                skipped.append({"index": len(attachments) + len(skipped), "filename": filename,
                                "size": len(data_raw), "reason": "解码后附件总大小超过上限"})
                continue
            total_bytes += len(data_raw)
            attachments.append({
                "index": len(attachments) + len(skipped), "filename": filename,
                "content_type": content_type, "size": len(data_raw),
                "sha256": hashlib.sha256(data_raw).hexdigest(), "data": data_raw,
            })
        return {"headers": headers, "attachments": attachments, "skipped": skipped,
                "body_plain": body_plain[:max_body_bytes // 2], "body_html": body_html}
    except MsgError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise MsgError(f"MSG 解析失败：{type(exc).__name__}: {str(exc)[:160]}") from exc
    finally:
        try:
            ole.close()
        except Exception:  # noqa: BLE001
            pass


def _text_prop_stream(raw: bytes | None) -> str:
    if not raw:
        return ""
    try:
        return raw.decode("utf-16-le", "replace").replace("\x00", "").strip()
    except Exception:  # noqa: BLE001
        return ""
