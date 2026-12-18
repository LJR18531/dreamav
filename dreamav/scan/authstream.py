"""流式 Authenticode 校验（V8）：超过 256MB 分析上限的文件也能验证嵌入签名。

为什么需要这个模块
------------------
``modern.verify_authenticode(data, layout)`` 是**基于内存字节**的实现：摘要必须
覆盖整个 PE 镜像（除 CheckSum 字段、证书表目录项与证书表本身），所以调用方必须
把整份文件读进内存。生产路径 ``scan.max_file_bytes`` = 256MB，超过上限的文件只
把前 256MB 送进分析（见 ``engine._read_capped_with_sha256``），此时
``verify_authenticode(..., truncated=True)`` 只能返回 ``skipped``。

后果是最致命的一类误报：283MB 的官方 WeChatSetup.exe 明明是 CN=Tencent 的有效
签名，签名校验却被跳过，模型在截断前缀上给出高恶意分。本模块不动 256MB 的
**分析**上限，只把**签名校验**从「需要整份数据」改成「按需 seek 的流式摘要」：

1. 只读文件头（默认 64KB）解析 PE 头 → Security 数据目录（偏移/大小）；头部超过
   ``layout_bytes`` 时退化为按字段 seek 的解析（``_parse_pe_layout_stream``），判定
   规则与 ``modern.parse_pe_layout`` 逐条一致；
2. seek 到证书表，只读 WIN_CERTIFICATE 记录（真实签名 1KB~1MB，而不是整个文件）；
3. 复用 ``modern._parse_pkcs7`` 解析 PKCS#7 → SpcIndirectDataContent.DigestInfo，
   得到摘要算法（sha1/sha256/sha384/sha512/md5）与签名内摘要；PKCS#7 里多个
   SignerInfo（双签名）由 ``_parse_pkcs7`` 按 issuer+serial 匹配，本模块不假设只有一个；
4. ``hashlib`` 增量喂区间：``[0, CheckSum)``、``(CheckSum+4, 证书目录项)``、
   ``(证书目录项+8, 证书表)``，跳过证书表，再把证书表之后的数据喂到 EOF
   （每块默认 8MB），**峰值内存与文件大小无关**；
5. 与签名内摘要比对 → ok / mismatch；任何结构问题 → unsigned/unparsable，
   **绝不把解析失败当 mismatch**（与 modern 层同一条纪律）。

返回的 ``SignatureInfo`` 与 ``modern.verify_authenticode`` **完全同构**，engine 侧
可以直接替换；文件读不了（不存在/权限/读到 EOF 不够）一律抛 **OSError**，由调用方
决定怎么记（不在这里吞掉）。``truncated`` 字段恒为 ``False``：本模块验证的是磁盘
上的完整文件，即便调用方只把前 256MB 送进分析。

限制：只回答「文件是否在签名后被改过」，不验证书链/信任/吊销/时间戳；不支持
catalog 签名（大量 Windows 系统文件是 catalog 签名，PE 里没有嵌入证书，本方法只能
报 unsigned）。详见 ``docs/V8_AUTHSTREAM.md``。
"""

from __future__ import annotations

import hashlib
import hmac
import time
from pathlib import Path
from typing import Any

from .modern import (
    DerError,
    SignatureInfo,
    _align4,
    _parse_pkcs7,
    _printable_hints,
    _u16,
    _u32,
    parse_pe_layout,
)

__all__ = ["verify_authenticode_file", "DIGEST_CHUNK_BYTES", "CERT_RECORD_MAX_BYTES"]

# 摘要分块大小：8MB。真实大安装包实测吞吐 ~1GiB/s，块再大收益很小，反而抬高
# 峰值内存；8MB 让「文件大小 >> 内存占用」这个性质在任何文件上都成立。
DIGEST_CHUNK_BYTES = 8 * 1024 * 1024

# 单条 WIN_CERTIFICATE 记录里 PKCS#7 blob 的读取上限。真实嵌入签名 1KB~1MB
# （本机 manifest 抽样中最大 951KB）；超过 32MB 的记录只可能是畸形/恶意构造，
# 拒绝读入内存并报 unparsable。解析 PKCS#7 需要整段字节，所以这里必须有个上限。
CERT_RECORD_MAX_BYTES = 32 * 1024 * 1024

# 与 modern._win_certificate_blobs 一致：Security 目录里最多看 8 条记录。
MAX_CERT_RECORDS = 8

# 头部定长字段（magic..数据目录）需要读到的字节数：PE32+ 的 112 + 16*8 = 240。
_OPTIONAL_FIXED_BYTES = 240


class _CertRecordTooLarge(ValueError):
    """WIN_CERTIFICATE 记录超过 ``CERT_RECORD_MAX_BYTES``（畸形/恶意构造的证书表）。"""


# ===================================================================== 读取工具
def _read_exact(fh: Any, offset: int, size: int, path: str) -> bytes:
    """从 ``offset`` 读满 ``size`` 字节；读不满就抛 OSError（文件被截断/改动）。"""
    if size <= 0:
        return b""
    fh.seek(offset)
    block = fh.read(size)
    if len(block) != size:
        raise OSError(
            f"读取 {path} 失败：偏移 {offset} 期望 {size} 字节，实际 {len(block)} 字节"
            "（文件可能被截断或扫描期间被改动）"
        )
    return block


def _parse_pe_layout_stream(fh: Any, file_size: int, path: str) -> dict[str, Any] | None:
    """``modern.parse_pe_layout`` 的 seek 版：判定规则逐条一致，但只读必要的字节。

    需要读的窗口只有：0x40 字节 DOS 头、24 字节 NT 头、magic 起的 240 字节定长字段、
    ``num_sections × 40`` 的节区表（上限 96 项）。因此 OptionalHeader 再大、
    ``layout_bytes`` 再小，也不会因为「头部超出预读窗口」把一个合法 PE 判成非 PE。
    """
    if file_size < 0x40:
        return None
    dos = _read_exact(fh, 0, 0x40, path)
    if dos[:2] != b"MZ":
        return None
    e_lfanew = _u32(dos, 0x3C)
    if e_lfanew < 0x40 or e_lfanew + 24 > file_size:
        return None
    nt = _read_exact(fh, e_lfanew, 24, path)
    if nt[:4] != b"PE\0\0":
        return None
    num_sections = _u16(nt, 6)          # COFF.num_sections（coff = e_lfanew + 4，+2）
    size_optional = _u16(nt, 20)        # COFF.size_of_optional_header（coff + 16）
    opt = e_lfanew + 24
    if size_optional < 96 or opt + size_optional > file_size:
        return None
    fixed = _read_exact(fh, opt, min(_OPTIONAL_FIXED_BYTES, file_size - opt), path)
    magic = _u16(fixed, 0)
    if magic == 0x10B:                  # PE32
        data_dirs = 96
    elif magic == 0x20B:                # PE32+
        data_dirs = 112
    else:
        return None
    if data_dirs + 16 * 8 > len(fixed) or opt + data_dirs + 16 * 8 > file_size:
        return None
    size_of_headers = _u32(fixed, 60)
    checksum_off = opt + 64
    directories = [
        (_u32(fixed, data_dirs + i * 8), _u32(fixed, data_dirs + i * 8 + 4)) for i in range(16)
    ]
    cert_dir_off = opt + data_dirs + 4 * 8
    cert_offset, cert_size = directories[4]

    max_sections = min(int(num_sections), 96)
    sec_off = opt + size_optional
    section_bytes = max_sections * 40
    if sec_off + section_bytes > file_size:
        return None
    table = _read_exact(fh, sec_off, section_bytes, path) if section_bytes else b""
    sections: list[dict[str, int]] = []
    for i in range(max_sections):
        entry = i * 40
        sections.append(
            {
                "virtual_size": _u32(table, entry + 8),
                "virtual_address": _u32(table, entry + 12),
                "raw_size": _u32(table, entry + 16),
                "raw_pointer": _u32(table, entry + 20),
            }
        )
    return {
        "e_lfanew": e_lfanew,
        "num_sections": num_sections,
        "size_optional": size_optional,
        "optional_header_offset": opt,
        "checksum_offset": checksum_off,
        "cert_dir_entry_offset": cert_dir_off,
        "size_of_headers": size_of_headers,
        "directories": directories,
        "sections": sections,
        "is_pe64": magic == 0x20B,
        "has_cert_table": cert_size > 0,
        "cert_offset": cert_offset,
        "cert_size": cert_size,
    }


# ===================================================================== 证书表
def _find_pkcs7_record(
    fh: Any, layout: dict[str, Any], file_size: int, path: str
) -> dict[str, Any] | None:
    """在 Security 目录里找**第一条**非空 PKCS#7 WIN_CERTIFICATE（type 0x0002）。

    等价于 ``modern._win_certificate_blobs`` 之后再 ``next(type == 2 and blob)``，
    但是惰性读取：非 PKCS#7 记录只读 8 字节头，不把 blob 读进内存；找到目标记录
    立即返回（modern 层同样只验证第一条，所以不需要读后面的记录）。
    """
    offset = int(layout["cert_offset"])
    size = int(layout["cert_size"])
    if offset <= 0 or size <= 0 or offset >= file_size:
        return None
    end = min(file_size, offset + size)
    pos = offset
    for _ in range(MAX_CERT_RECORDS):
        if pos + 8 > end:
            return None
        header = _read_exact(fh, pos, 8, path)
        length = _u32(header, 0)
        revision = _u16(header, 4)
        cert_type = _u16(header, 6)
        if length < 8 or pos + length > end:
            # 与 modern 一致：一条记录不合法就停止枚举（不是继续扫垃圾）
            return None
        if cert_type == 0x0002 and length > 8:
            blob_len = length - 8
            if blob_len > CERT_RECORD_MAX_BYTES:
                raise _CertRecordTooLarge(
                    f"WIN_CERTIFICATE 记录 {length} 字节超过读取上限 "
                    f"{CERT_RECORD_MAX_BYTES} 字节（畸形证书表？）"
                )
            blob = _read_exact(fh, pos + 8, blob_len, path)
            return {
                "offset": pos,
                "length": length,
                "revision": revision,
                "type": cert_type,
                "blob": blob,
            }
        pos = _align4(pos + length)
    return None


# ===================================================================== 摘要
def _digest_ranges(layout: dict[str, Any], file_size: int) -> list[tuple[int, int]]:
    """按 Authenticode 规范返回要喂进哈希的 ``[start, end)`` 区间。

    与 ``modern.authenticode_digest`` 的区间完全等价：跳过 CheckSum(4B)、
    Certificate Table 数据目录项(8B) 与证书表本身；证书表之后的数据（overlay）
    同样要哈希。所有区间按升序返回，零长度区间交给调用方跳过。
    """
    header_end = int(layout["size_of_headers"])
    if header_end <= 0 or header_end > file_size:
        raise ValueError("SizeOfHeaders 非法")
    checksum_off = int(layout["checksum_offset"])
    cert_dir_off = int(layout["cert_dir_entry_offset"])
    exclusions = sorted(((checksum_off, 4), (cert_dir_off, 8)), key=lambda item: item[0])
    for off, length in exclusions:
        if off < 0 or off + length > header_end:
            raise ValueError("CheckSum/证书目录项不在头部范围内")

    ranges: list[tuple[int, int]] = []
    pos = 0
    for off, length in exclusions:
        if off < pos:
            raise ValueError("排除区间重叠")
        ranges.append((pos, off))
        pos = off + length
    ranges.append((pos, header_end))

    if layout.get("has_cert_table"):
        cert_offset = int(layout["cert_offset"])
        cert_size = int(layout["cert_size"])
        if cert_offset < header_end or cert_offset > file_size:
            raise ValueError("证书表偏移非法")
        cert_end = min(cert_offset + cert_size, file_size)
        ranges.append((header_end, cert_offset))
        if cert_end < file_size:
            ranges.append((cert_end, file_size))
    else:
        # 正常路径不会走到：没有证书表时 verify 早已返回 unsigned。
        # 保留完整实现，便于离线工具把它当「计算任意 PE 摘要」复用。
        ranges.append((header_end, file_size))
    return ranges


def _stream_authenticode_digest(
    fh: Any,
    layout: dict[str, Any],
    file_size: int,
    algorithm: str,
    path: str,
    *,
    header: bytes = b"",
    chunk_bytes: int = DIGEST_CHUNK_BYTES,
) -> bytes:
    """流式重算 PE 镜像摘要；``header`` 是已读入的文件头，避免重复读同一段。"""
    if algorithm not in hashlib.algorithms_available:
        raise ValueError(f"hashlib 不支持 {algorithm}")
    chunk = max(4096, int(chunk_bytes))
    hasher = hashlib.new(algorithm)
    header_len = len(header)
    for start, end in _digest_ranges(layout, file_size):
        if end <= start:
            continue
        cursor = start
        if cursor < header_len:                     # 已预读的头部直接用，省一次读
            stop = min(end, header_len)
            hasher.update(header[cursor:stop])
            cursor = stop
        if cursor >= end:
            continue
        fh.seek(cursor)
        remaining = end - cursor
        while remaining > 0:
            block = fh.read(min(chunk, remaining))
            if not block:
                raise OSError(
                    f"读取 {path} 失败：偏移 {end - remaining} 处提前 EOF"
                    "（文件可能被截断或扫描期间被改动）"
                )
            hasher.update(block)
            remaining -= len(block)
    return hasher.digest()


# ===================================================================== 入口
def _verify_with_handle(
    fh: Any,
    path: Path,
    file_size: int,
    info: SignatureInfo,
    layout_bytes: int,
    chunk_bytes: int,
) -> SignatureInfo:
    """对已打开的文件句柄做完整校验；状态机与 modern.verify_authenticode 对齐。"""
    label = str(path)
    header_limit = max(0, min(int(layout_bytes), file_size))
    header = _read_exact(fh, 0, header_limit, label) if header_limit else b""
    layout = parse_pe_layout(header) if header else None
    if layout is None:
        # 头部超过预读窗口 / OptionalHeader 异常大时走 seek 版解析；
        # 判定规则与 modern.parse_pe_layout 完全一致（见函数 docstring）。
        layout = _parse_pe_layout_stream(fh, file_size, label)
    if layout is None:
        info.status = "unparsable"
        info.error = "不是有效 PE（或 PE 头畸形）"
        return info
    info.has_cert_table = bool(layout.get("has_cert_table"))
    if not info.has_cert_table:
        info.status = "unsigned"
        return info

    try:
        record = _find_pkcs7_record(fh, layout, file_size, label)
    except _CertRecordTooLarge as exc:
        info.status = "unparsable"
        info.error = f"证书表损坏: {exc}"
        return info
    if record is None:
        info.status = "unparsable"
        info.error = "Security 目录非空，但没有 PKCS#7 WIN_CERTIFICATE"
        return info
    blob = record["blob"]

    try:
        parsed = _parse_pkcs7(bytes(blob))
    except DerError as exc:
        # 证书表存在但结构不可解析：Windows 也把这种文件当「未签名」；
        # 本层显式标 unparsable，绝不冒充 mismatch（与 modern 同）。
        info.status = "unparsable"
        info.error = f"PKCS#7 解析失败: {exc}"
        hints = _printable_hints(bytes(blob))
        if hints:
            info.signer_precision = "low"
            info.signer_subject = " / ".join(hints)
            info.signer = hints[0]
        return info

    info.algorithm = parsed.get("algorithm")
    info.certificate_count = int(parsed.get("certificate_count") or 0)
    info.signer_count = int(parsed.get("signer_count") or 0)
    embedded = parsed.get("embedded_digest")
    if embedded:
        info.embedded_digest = bytes(embedded).hex()
    # 只有摘要、没有证书/签名者的 SignedData 不是可用签名：显式 unparsable。
    if info.certificate_count == 0 or info.signer_count == 0:
        info.status = "unparsable"
        info.error = "SignedData 缺少证书或签名者"
        return info
    signer_cert = (parsed.get("signer_certificates") or [None])[0]
    if signer_cert:
        info.signer = signer_cert.get("cn") or ""
        info.signer_org = signer_cert.get("org") or ""
        info.signer_subject = signer_cert.get("display") or ""
    if not info.signer_subject:
        # 证书在但主体解析不出来：退化为可打印字符串，并明确标注不精确。
        hints = _printable_hints(bytes(blob))
        info.signer_precision = "low"
        info.signer_subject = " / ".join(hints) if hints else None
        info.signer = hints[0] if hints else None
    if not embedded:
        info.status = "unparsable"
        info.error = "SignedData 里没有找到摘要"
        return info

    try:
        computed = _stream_authenticode_digest(
            fh,
            layout,
            file_size,
            str(info.algorithm),
            label,
            header=header,
            chunk_bytes=chunk_bytes,
        )
    except ValueError as exc:
        info.status = "unparsable"
        info.error = f"摘要重算失败: {exc}"
        return info
    info.computed_digest = computed.hex()
    info.status = "ok" if hmac.compare_digest(computed, bytes(embedded)) else "mismatch"
    return info


def verify_authenticode_file(
    path: str | Path,
    *,
    layout_bytes: int = 65536,
    chunk_bytes: int = DIGEST_CHUNK_BYTES,
) -> SignatureInfo:
    """流式验证磁盘文件的嵌入 Authenticode 摘要（不验证书链/信任）。

    与 ``modern.verify_authenticode(data)`` 的返回值**完全同构**：status 取值
    ``ok`` / ``mismatch`` / ``unsigned`` / ``unparsable``，字段含 signer_subject、
    algorithm、computed_digest、embedded_digest、证书/签名者数量与 error。
    本函数不会返回 ``skipped``：它验证的是磁盘上的完整文件，``truncated`` 恒为
    ``False``。

    参数
    ----
    layout_bytes：预读的文件头字节数，默认 65536。头部更大时自动退化为按字段
        seek 解析，结果与预读大小无关。
    chunk_bytes：摘要分块大小，默认 8MB；只影响 I/O 粒度与峰值内存。

    异常
    ----
    OSError：路径不存在、无权限、目录、或扫描期间文件被截断导致读不满；
        调用方需要自己决定记 ERROR 还是别的（本函数不吞读错误）。
    其它异常按 modern 层纪律兜底为 ``unparsable`` + error，绝不冒充 mismatch。

    线程安全：无全局状态，可并发调用（同一文件并发读也安全）。打开的文件句柄在
    返回前关闭；本函数不做任何写操作，不执行样本。
    """
    started = time.perf_counter()
    p = Path(path)
    info = SignatureInfo()
    try:
        file_size = p.stat().st_size
        with p.open("rb") as fh:
            return _verify_with_handle(fh, p, file_size, info, layout_bytes, chunk_bytes)
    except OSError:
        raise
    except Exception as exc:  # pragma: no cover - 防御性兜底，与 modern 层同一纪律
        info.status = "unparsable"
        info.error = f"{type(exc).__name__}: {exc}"
        return info
    finally:
        info.elapsed_ms = (time.perf_counter() - started) * 1000.0
