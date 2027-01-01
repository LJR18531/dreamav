"""Outlook ``.msg``（OLE 复合文档）解析器。

用于 DreamAV 邮件附件防护：从 .msg 中提取主题、发件人、正文与附件原始字节，
再交给统一的附件裁决与链接分类链路。仅做只读解析，不执行任何嵌入对象，
不依赖 Outlook 客户端或 COM；兼容小型/大型复合文档由 ``olefile`` 负责。

注意：不解析 PST/OST 邮箱数据库（它们是另一种存储格式，单文件可达数十 GB），
只解析独立 .msg 邮件文件以及 Outlook COM 事件推送的新邮件内容。
"""

from __future__ import annotations

import io
import re
from typing import Any

MAX_MSG_BYTES = 100 * 1024 * 1024
MAX_ATTACHMENT_BYTES = 64 * 1024 * 1024
MAX_ATTACHMENTS = 100

_STREAM_RE = re.compile(r"^__substg1\.0_([0-9A-Fa-f]{4})([0-9A-Fa-f]{4})$")
_STORAGE_PREFIX = "__attach_version1.0_#"


class MsgParseError(ValueError):
    """.msg 复合文档无法解析或结构不完整。"""


def _decode_text(prop_type: str, raw: bytes) -> str:
    if prop_type.upper() == "001F":
        try:
            text = raw.decode("utf-16-le", "ignore")
        except Exception:  # noqa: BLE001 - 解码失败按空文本处理
            return ""
    else:
        for encoding in ("utf-8", "gb18030", "cp1252"):
            try:
                text = raw.decode(encoding)
                break
            except UnicodeDecodeError:
                continue
        else:
            text = raw.decode("latin-1", "ignore")
    return text.replace("\x00", "").strip()


def _stream_tag(path: list[str]) -> tuple[str, str] | None:
    match = _STREAM_RE.match(str(path[-1] if path else ""))
    if not match:
        return None
    return match.group(1).upper(), match.group(2).upper()


def _pick_text(streams: list[tuple[list[str], str, str, bytes]], props: tuple[str, ...]) -> str:
    """按属性优先级取顶层文本属性，优先 Unicode (001F)，其次 8 位编码。"""
    for prop in props:
        for types in (("001F",), ("001E", "001A")):
            for path, tag, ptype, data in streams:
                if len(path) != 1 or tag != prop or ptype not in types:
                    continue
                text = _decode_text(ptype, data)
                if text:
                    return text
    return ""


def _pick_stream(streams: list[tuple[list[str], str, str, bytes]],
                 prop: str, types: tuple[str, ...]) -> bytes:
    for path, tag, ptype, data in streams:
        if len(path) == 1 and tag == prop and ptype in types:
            return data
    return b""


def _attachment_name(children: list[tuple[str, str, bytes]]) -> str:
    for prop in ("3707", "3704"):
        for types in (("001F",), ("001E", "001A")):
            for tag, ptype, data in children:
                if tag == prop and ptype in types:
                    name = _decode_text(ptype, data)
                    if name:
                        # 去掉路径分隔符与控制字符，避免后续落盘异常
                        name = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", name).strip(" .")
                        if name:
                            return name[:180]
    return ""


def parse_msg_bytes(raw: bytes) -> dict[str, Any]:
    """解析 .msg 字节流，返回邮件元数据与附件字节列表。"""
    if not isinstance(raw, (bytes, bytearray)):
        raise MsgParseError("邮件内容必须是字节")
    if len(raw) > MAX_MSG_BYTES:
        raise MsgParseError("邮件文件超过 100 MB 上限")
    try:
        import olefile
    except Exception as exc:  # noqa: BLE001
        raise MsgParseError("缺少 olefile 组件，无法解析 Outlook .msg") from exc
    try:
        ole = olefile.OleFileIO(io.BytesIO(bytes(raw)))
    except Exception as exc:  # noqa: BLE001
        raise MsgParseError(f"不是有效的 Outlook .msg 复合文档: {type(exc).__name__}") from exc
    try:
        # 一次读取全部属性流（带大小上限，避免畸形文件放大内存）
        streams: list[tuple[list[str], str, str, bytes]] = []
        total = 0
        for entry in ole.listdir(streams=True, storages=False):
            path = [str(part) for part in entry]
            parsed = _stream_tag(path)
            if not parsed:
                continue
            tag, ptype = parsed
            try:
                size = int(ole.get_size(entry))
            except Exception:  # noqa: BLE001
                continue
            if size < 0 or size > MAX_MSG_BYTES or total + size > MAX_MSG_BYTES * 2:
                continue
            try:
                data = ole.openstream(entry).read()
            except Exception:  # noqa: BLE001
                continue
            total += len(data)
            streams.append((path, tag, ptype, data))
    finally:
        try:
            ole.close()
        except Exception:  # noqa: BLE001
            pass

    subject = _pick_text(streams, ("0037",))
    sender_name = _pick_text(streams, ("0C1A", "0042"))
    sender_email = _pick_text(streams, ("0065", "5D01", "5D02"))
    from_addr = sender_email or sender_name
    if sender_email and sender_name and sender_name != sender_email:
        from_addr = f"{sender_name} <{sender_email}>"
    to_addr = _pick_text(streams, ("0E04", "0E03"))
    body = _pick_text(streams, ("1000",))
    html_raw = _pick_stream(streams, "1013", ("0102", "001F", "001E", "001A"))
    html_text = ""
    if html_raw:
        if html_raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            html_text = _decode_text("001F", html_raw)
        else:
            for encoding in ("utf-8", "gb18030", "cp1252"):
                try:
                    html_text = html_raw.decode(encoding)
                    break
                except UnicodeDecodeError:
                    continue
            if not html_text:
                html_text = html_raw.decode("latin-1", "ignore")
        html_text = html_text.replace("\x00", "")

    # 按附件存储分组：__attach_version1.0_#00000000/...
    groups: dict[str, list[tuple[str, str, bytes]]] = {}
    for path, tag, ptype, data in streams:
        if len(path) < 2:
            continue
        storage = path[0]
        if not storage.lower().startswith(_STORAGE_PREFIX):
            continue
        groups.setdefault(storage, []).append((tag, ptype, data))

    attachments: list[dict[str, Any]] = []
    for storage in sorted(groups)[:MAX_ATTACHMENTS]:
        children = groups[storage]
        name = _attachment_name(children)
        payload = b""
        for tag, ptype, data in children:
            if tag == "3701" and ptype == "0102":
                payload = data
                break
        if not name:
            name = f"attachment-{len(attachments) + 1}.bin"
        item: dict[str, Any] = {"name": name, "size": len(payload), "content_type": ""}
        if len(payload) > MAX_ATTACHMENT_BYTES:
            item["skipped"] = "too_large"
        elif payload:
            item["data"] = payload
        else:
            # 内嵌邮件 (PR_ATTACH_DATA_OBJ) 或仅链接附件，无独立字节可扫描
            item["skipped"] = "embedded_or_empty"
        attachments.append(item)

    return {
        "ok": True,
        "format": "msg",
        "subject": subject,
        "from": from_addr,
        "to": to_addr,
        "body": body[:2_000_000],
        "html": html_text[:2_000_000],
        "attachments": attachments,
    }


def parse_msg(path: str) -> dict[str, Any]:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_MSG_BYTES + 1)
    except OSError as exc:
        raise MsgParseError(f"读取失败: {exc}") from exc
    if len(raw) > MAX_MSG_BYTES:
        raise MsgParseError("邮件文件超过 100 MB 上限")
    return parse_msg_bytes(raw)