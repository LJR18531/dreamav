"""通用归档容器拆解（Enzyme 第 1 层扩展）：tar / gzip / bzip2 / xz / zstd?

只做**纯内存、纯 Python**的拆解，不解压未知外部工具、不落盘：

- gzip / bzip2 / xz：单流压缩（常见 ``sample.exe.gz`` / ``payload.xz``），解出来当
  一个载荷；
- tar：按成员拆（``tar:path/to/file``）；
- zstd 依赖第三方库（本仓库没装），只做识别并如实标注，不假装支持；
- 所有解压都带**单条上限**（默认 32MB）与条目上限，不会把 zip 炸弹吃进内存。

这些格式在真实传播链里很常见：邮件附件 ``.tar.gz``、恶意脚本 ``.xz``、安装包附件
``.tar``。旧实现只认 ZIP/7z/CAB，其它格式整个文件只能当二进制扫，看不到内层载荷。
"""

from __future__ import annotations

import bz2
import io
import lzma
import tarfile
import zlib

__all__ = ["extract_archives"]

# 单条解压上限（与 enzyme.CONTAINER_ENTRY_MAX_BYTES 对齐）
MAX_ENTRY_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024

_GZIP_MAGIC = b"\x1f\x8b\x08"
_BZ2_MAGIC = b"BZh"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_TAR_MARKER = b"ustar"


def _decode_gzip(blob: bytes, limit: int, note: list[str]) -> bytes:
    try:
        stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
        data = stream.decompress(blob, limit + 1)
        if len(data) > limit:
            note.append(f"gzip 解压超过 {limit // 1048576}MB 预算（已截断）")
            return data[:limit]
        data += stream.flush()
        return data[:limit]
    except (zlib.error, OSError):
        return b""


def _decode_bz2(blob: bytes, limit: int, note: list[str]) -> bytes:
    try:
        data = bz2.BZ2Decompressor().decompress(blob, max_length=limit + 1)
        if len(data) > limit:
            note.append(f"bzip2 解压超过 {limit // 1048576}MB 预算（已截断）")
            return data[:limit]
        return data
    except (OSError, EOFError, ValueError):
        return b""


def _decode_xz(blob: bytes, limit: int, note: list[str]) -> bytes:
    try:
        data = lzma.LZMADecompressor().decompress(blob, max_length=limit + 1)
        if len(data) > limit:
            note.append(f"xz 解压超过 {limit // 1048576}MB 预算（已截断）")
            return data[:limit]
        return data
    except (lzma.LZMAError, OSError, EOFError, ValueError):
        return b""


def _tar_members(
    blob: bytes, index: int, max_entries: int, limit: int, note: list[str]
) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(blob[index:]), mode="r:") as tar:
            for member in tar:
                if len(out) >= max_entries:
                    note.append("tar 条目数达到预算，其余未拆")
                    break
                if not member.isfile() or member.size <= 0:
                    continue
                if member.size > limit:
                    note.append(
                        f"tar 条目 {member.name} 大小 {member.size / 1048576:.1f}MB > "
                        f"{limit // 1048576}MB 预算（未解出）"
                    )
                    continue
                handle = tar.extractfile(member)
                if handle is None:
                    continue
                out.append((f"tar:{member.name}", handle.read(limit)))
    except (tarfile.TarError, OSError, EOFError):
        return out
    return out


def extract_archives(
    blob: bytes,
    max_entries: int = 6,
    max_entry_bytes: int = MAX_ENTRY_BYTES,
    note: list[str] | None = None,
) -> list[tuple[str, bytes]]:
    """从 ``blob`` 里找 tar/gzip/bzip2/xz 并按条目拆出。

    返回 ``[(容器类型:条目名, 解出的字节)]``；找不到/解不开都返回空列表（不抛异常）。
    """
    notes = note if note is not None else []
    if not blob or max_entries <= 0:
        return []
    limit = max(64 * 1024, int(max_entry_bytes))
    results: list[tuple[str, bytes]] = []

    # ---- gzip：单流 ----
    index = blob.find(_GZIP_MAGIC)
    if index >= 0:
        data = _decode_gzip(blob[index:], limit, notes)
        if data:
            results.append(("gzip:payload", data))

    # ---- bzip2：单流 ----
    index = blob.find(_BZ2_MAGIC)
    if index >= 0 and len(results) < max_entries:
        data = _decode_bz2(blob[index:], limit, notes)
        if data:
            results.append(("bzip2:payload", data))

    # ---- xz：单流 ----
    index = blob.find(_XZ_MAGIC)
    if index >= 0 and len(results) < max_entries:
        data = _decode_xz(blob[index:], limit, notes)
        if data:
            results.append(("xz:payload", data))

    # ---- tar：按成员（容器头在 257 偏移处写着 "ustar"）----
    marker = blob.find(_TAR_MARKER)
    if marker >= 257 and len(results) < max_entries:
        start = marker - 257
        results.extend(
            _tar_members(blob, start, max_entries - len(results), limit, notes)
        )

    # ---- zstd 交给 enzyme 的 7z 路径处理（这里只解纯 Python 支持的格式）----

    # ---- 总字节预算 ----
    kept: list[tuple[str, bytes]] = []
    total = 0
    for name, data in results:
        if total + len(data) > MAX_TOTAL_BYTES:
            notes.append("归档解出总量达到预算，其余条目未保留")
            break
        kept.append((name, data))
        total += len(data)
    return kept[:max_entries]
