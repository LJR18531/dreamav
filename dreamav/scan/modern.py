"""现代威胁静态检测层（V7）：Authenticode 完整性 + 品牌仿冒 + PUP 组合规则。

为什么单独做一层
----------------
V6 引擎的树/CNN 模型是在 2018-2024 年的语料上训练的，对 2025-2026 年才出现的
「伪造 Chrome 安装器」「证书没换但文件被改」这类样本天然偏弱（模型没见过）。
但这些样本有一个共同点：**签名和品牌信息本身就是证据**，不需要跑模型。

本模块只做静态、只读、幂等分析，不执行样本，不依赖 cryptography/asn1crypto
（环境里没装），PKCS#7 / X.509 / VS_VERSIONINFO 全部用纯 Python 解析：

1. Authenticode 摘要重算（核心）
   - 从 PE Security 数据目录取出 WIN_CERTIFICATE → PKCS#7 SignedData →
     SpcIndirectDataContent.DigestInfo（摘要算法 OID + 签名时记录的摘要）；
   - 按 Authenticode 规范重算 PE 镜像摘要：排除 CheckSum 字段、排除
     Certificate Table 数据目录项、排除证书表本身；其余从头部连续哈希到证书表，
     证书表之后若还有数据也哈希（见 ``authenticode_digest`` 里对「节区间隙」的
     实测说明：拼接节区的写法在 10 个真实签名文件上会算错）；
   - 与签名里的 digest 比对：ok / mismatch / unsigned / unparsable / skipped。
     **解析失败一律 unparsable，绝不把失败当 mismatch**（否则误报会失控）。
     **文件超过单文件分析上限被截断时一律 skipped，绝不把「只算了一半文件摘要」
     当成 mismatch**（否则所有 >256MB 的合法签名大文件都会变成误报）；截断文件也
     不做品牌仿冒评分，因为证书主体可能落在没读到的后半段。
     不验证证书链/信任/吊销——本层只回答「文件是否在签名后被改过」。

2. 品牌仿冒
   - 品牌表：Chrome/Google/Edge/Microsoft/Windows/Tencent/QQ/DingTalk/Steam/
     Adobe，以及 wave5 语料里出现的 WPS/LetsVPN；中文别名（谷歌浏览器/谷歌/
     腾讯/钉钉/快连）按子串匹配；
   - 从文件名 + 版本信息（CompanyName/ProductName/FileDescription/InternalName/
     OriginalFileName 等）里找品牌声明；编辑距离 1-2 的近似拼写（Chorme/Googl/
     Choorme/Chrorne/Chone/Letsvpm）也算声明；
   - 声明方与签名主体（证书 Subject CN/O）比对：签名主体不属于该品牌 → 仿冒候选；
   - 精确度护栏（6000 良性实测逼出来的）：微软系（Microsoft/Windows/Edge）声明
     不参与评分（大量系统组件是 catalog 签名）；库/驱动只对近似拼写计分
     （合法软件内嵌 Chromium/CEF 组件）；只有「安装器/产品」语义的文件名声明
     才算强声明；「未签名 + 自称受保护系统组件名 + 实际文件名不符」单独一条规则。

3. PUP 组合规则
   - 品牌仿冒 + 未签名/伪证书表 + 静默安装参数（/S、/VERYSILENT、/qn…）、
     自启动字符串（CurrentVersion\\Run、schtasks）、进程创建字符串 → PUP 评分；
   - 占位符版本信息（TODO: <公司名>、LCC、XXX）、「原文件名与实际文件名不符」、
     伪造微软公司名（Microsoft Corpora）也是加分项。

评分与判定
----------
``score`` 是「现代威胁证据强度」，0-1，沿用引擎相同的阈值：
>= 0.75 恶意（malicious）、>= 0.35 可疑（suspicious）、否则 clean。
它和现有引擎是**并集**关系（见 ``combine_with_engine`` 与 docs/V7_MODERN.md），
不会把引擎已经判恶意的样本降级。

性能
----
- 无证书表 → 不做摘要重算，直接 unsigned；
- 版本信息只解析 RT_VERSION 资源（几 KB），不扫全文件；
- PUP 字符串只在「已出现品牌仿冒/伪装」的候选样本上扫，且只扫头部 4MB + 尾部
  1MB（40 个标记 ~50ms/候选）；普通文件根本不进这个分支；
- 大文件摘要用 memoryview 流式 update，不复制整份文件；6000 良性实测
  mean 1.3ms / p95 3.0ms（含所有签名验证），大安装包单文件 40-150ms 属于
  全文件摘要的固有成本。
实测见 docs/V7_MODERN.md 与 data/reports/modern_eval.json。
"""

from __future__ import annotations

import hashlib
import hmac
import re
import struct
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# 判定阈值与引擎保持一致（dreamav/config.py: verdict.*）
MALICIOUS_SCORE = 0.75
SUSPICIOUS_SCORE = 0.35

# modern 层弱证据总贡献上限：低于恶意阈值，弱子项最多把分数抬到「可疑待复核」，
# 不能独立把样本判成恶意（实测 QQPinyin 安装器被品牌仿冒+静默参数+其它子项
# 线性相加叠到 1.0 → 硬误报）。强/确定性证据（signature_mismatch）不受此上限约束。
MODERN_TOTAL_CAP = 0.60
# 确定性/强证据子项：不参与弱证据封顶（Authenticode 摘要不匹配 0.90 → 判恶意）。
MODERN_STRONG_COMPONENTS = frozenset({"signature_mismatch"})
# 多子规则不再线性相加：取最强分项 + 次要分项 × 0.25，再受总上限约束。
MODERN_SECONDARY_WEIGHT = 0.25

# 本层最多读入做版本信息/字符串检查的字节数（防止把几百 MB 的安装包整份扫描）。
# 注意：Authenticode 摘要必须覆盖整个镜像（除了证书表），不能截断。
VERSION_RESOURCE_MAX_BYTES = 4 * 1024 * 1024

# ------------------------------------------------------------------ OID 常量
_OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")          # 1.2.840.113549.1.7.2
_OID_SPC_INDIRECT = bytes.fromhex("2b060104018237020104")        # 1.3.6.1.4.1.311.2.1.4
_OID_DIGEST_ALGS = {
    bytes.fromhex("2b0e03021a"): "sha1",                          # 1.3.14.3.2.26
    bytes.fromhex("608648016503040201"): "sha256",                # 2.16.840.1.101.3.4.2.1
    bytes.fromhex("608648016503040202"): "sha384",
    bytes.fromhex("608648016503040203"): "sha512",
    bytes.fromhex("2a864886f70d0205"): "md5",                     # 1.2.840.113549.2.5
}
# X.509 Name 属性 OID（DER content bytes）
_OID_ATTR = {
    bytes.fromhex("550403"): "CN",                                # 2.5.4.3
    bytes.fromhex("55040a"): "O",                                 # 2.5.4.10
    bytes.fromhex("55040b"): "OU",
    bytes.fromhex("550406"): "C",
    bytes.fromhex("550407"): "L",
    bytes.fromhex("550408"): "ST",
    bytes.fromhex("550405"): "SERIALNUMBER",
    bytes.fromhex("2a864886f70d010901"): "E",                     # emailAddress
}


# ===================================================================== DER
class DerError(ValueError):
    """DER 解析失败（截断、长度越界、结构不是预期类型）。"""


def _u16(data: bytes | bytearray | memoryview, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes | bytearray | memoryview, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _der_item(data: bytes | memoryview, pos: int, end: int) -> tuple[int, int, int]:
    """读取一个 DER TLV，返回 ``(tag, content_start, content_end)``。"""
    if pos + 2 > end:
        raise DerError("DER 截断")
    tag = data[pos]
    if tag & 0x1F == 0x1F:  # 高 tag number（本模块用不到，显式拒绝）
        raise DerError("不支持多字节 tag")
    first = data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        if n == 0:
            raise DerError("不支持不定长编码")
        if n > 4 or pos + n > end:
            raise DerError("DER 长度字段非法")
        length = int.from_bytes(bytes(data[pos : pos + n]), "big")
        pos += n
    content_end = pos + length
    if content_end > end:
        raise DerError("DER 长度越界")
    return tag, pos, content_end


def _der_children(data: bytes | memoryview, start: int, end: int) -> Iterable[tuple[int, int, int]]:
    """遍历构造类型内容里的所有 TLV。"""
    pos = start
    while pos < end:
        tag, cs, ce = _der_item(data, pos, end)
        yield tag, cs, ce
        pos = ce


def _der_items(
    data: bytes | memoryview, start: int, end: int
) -> Iterable[tuple[int, int, int, int]]:
    """遍历 TLV，额外返回 item 起点 ``(tag, item_start, content_start, content_end)``。"""
    pos = start
    while pos < end:
        tag, cs, ce = _der_item(data, pos, end)
        yield tag, pos, cs, ce
        pos = ce


def _der_oid(data: memoryview, cs: int, ce: int) -> bytes:
    return bytes(data[cs:ce])


def _align4(value: int) -> int:
    return (value + 3) & ~3


# ===================================================================== PE 布局
def parse_pe_layout(data: bytes) -> dict[str, Any] | None:
    """纯 Python 解析 PE 头里本层需要的字段；不是 PE 或结构畸形返回 None。"""
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        e_lfanew = _u32(data, 0x3C)
        if e_lfanew < 0x40 or e_lfanew + 24 > len(data):
            return None
        if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
            return None
        coff = e_lfanew + 4
        num_sections = _u16(data, coff + 2)
        size_optional = _u16(data, coff + 16)
        opt = coff + 20
        if size_optional < 96 or opt + size_optional > len(data):
            return None
        magic = _u16(data, opt)
        if magic == 0x10B:       # PE32
            data_dirs = opt + 96
        elif magic == 0x20B:     # PE32+
            data_dirs = opt + 112
        else:
            return None
        size_of_headers = _u32(data, opt + 60)
        checksum_off = opt + 64
        # 数据目录 16 项 × 8 字节：0 导出 / 1 导入 / 2 资源 / 3 异常 / 4 安全 ...
        if data_dirs + 16 * 8 > len(data):
            return None
        directories = [
            (_u32(data, data_dirs + i * 8), _u32(data, data_dirs + i * 8 + 4)) for i in range(16)
        ]
        cert_dir_off = data_dirs + 4 * 8
        cert_offset, cert_size = directories[4]

        sections: list[dict[str, int]] = []
        sec_off = opt + size_optional
        max_sections = min(int(num_sections), 96)  # 正常 PE 不可能有 96 个节区
        for i in range(max_sections):
            entry = sec_off + i * 40
            if entry + 40 > len(data):
                return None
            sections.append(
                {
                    "virtual_size": _u32(data, entry + 8),
                    "virtual_address": _u32(data, entry + 12),
                    "raw_size": _u32(data, entry + 16),
                    "raw_pointer": _u32(data, entry + 20),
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
    except (struct.error, ValueError, IndexError):
        return None


def _rva_to_file_offset(layout: dict[str, Any], rva: int) -> int | None:
    for sec in layout["sections"]:
        va = sec["virtual_address"]
        span = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + span:
            delta = rva - va
            if delta < sec["raw_size"]:
                return sec["raw_pointer"] + delta
            return None
    return None


# ===================================================================== Authenticode
def _win_certificate_blobs(data: bytes, layout: dict[str, Any]) -> list[dict[str, Any]]:
    """枚举 Security 数据目录里的 WIN_CERTIFICATE 记录（可能有多条）。"""
    out: list[dict[str, Any]] = []
    offset = int(layout["cert_offset"])
    size = int(layout["cert_size"])
    file_len = len(data)
    if offset <= 0 or size <= 0 or offset >= file_len:
        return out
    end = min(file_len, offset + size)
    pos = offset
    for _ in range(8):
        if pos + 8 > end:
            break
        length = _u32(data, pos)
        revision = _u16(data, pos + 4)
        cert_type = _u16(data, pos + 6)
        if length < 8 or pos + length > end:
            break
        out.append(
            {
                "offset": pos,
                "length": length,
                "revision": revision,
                "type": cert_type,
                "blob": data[pos + 8 : pos + length],
            }
        )
        pos = _align4(pos + length)
    return out


def _parse_algorithm(der: bytes | memoryview, cs: int, ce: int) -> str | None:
    children = list(_der_children(der, cs, ce))
    if not children or children[0][0] != 0x06:
        return None
    return _OID_DIGEST_ALGS.get(_der_oid(der, children[0][1], children[0][2]))


def _parse_digest_info(der: bytes | memoryview, cs: int, ce: int) -> tuple[str | None, bytes | None]:
    """DigestInfo ::= SEQUENCE { AlgorithmIdentifier, digest OCTET STRING }"""
    children = list(_der_children(der, cs, ce))
    if len(children) < 2:
        raise DerError("DigestInfo 字段不足")
    algorithm = _parse_algorithm(der, children[0][1], children[0][2])
    if children[1][0] != 0x04:
        raise DerError("DigestInfo.digest 不是 OCTET STRING")
    digest = bytes(der[children[1][1] : children[1][2]])
    return algorithm, digest


def _parse_spc_indirect_digest(content: bytes | memoryview) -> tuple[str | None, bytes | None, str | None]:
    """解析 SpcIndirectDataContent，返回 (摘要算法, 签名内摘要, 失败原因)。"""
    tag, cs, ce = _der_item(content, 0, len(content))
    if tag != 0x30:
        return None, None, "SpcIndirectDataContent 不是 SEQUENCE"
    fields = list(_der_children(content, cs, ce))
    if len(fields) < 2:
        return None, None, "SpcIndirectDataContent 字段不足"
    digest_info = fields[1]
    if digest_info[0] != 0x30:
        return None, None, "DigestInfo 不是 SEQUENCE"
    algorithm, digest = _parse_digest_info(content, digest_info[1], digest_info[2])
    if algorithm is None:
        return None, None, "不支持的签名摘要算法（OID 未识别）"
    if digest is None or not digest:
        return None, None, "签名内摘要为空"
    return algorithm, digest, None


def _decode_asn1_string(data: memoryview, tag: int, cs: int, ce: int) -> str:
    raw = bytes(data[cs:ce])
    try:
        if tag == 0x0C:
            return raw.decode("utf-8", "replace")
        if tag == 0x1E:
            return raw.decode("utf-16-be", "replace")
        if tag in (0x13, 0x16, 0x14, 0x1A):
            return raw.decode("latin-1", "replace")
        if tag == 0x1C:
            return raw.decode("utf-32-be", "replace")
    except Exception:
        pass
    return raw.decode("latin-1", "replace")


def _parse_name(der: bytes | memoryview, start: int, end: int) -> list[tuple[str, str]]:
    """Name ::= SEQUENCE OF SET OF SEQUENCE { OID, value }"""
    out: list[tuple[str, str]] = []
    try:
        for tag, cs, ce in _der_children(der, start, end):
            if tag != 0x31:  # SET
                continue
            for atag, acs, ace in _der_children(der, cs, ce):
                if atag != 0x30:
                    continue
                parts = list(_der_children(der, acs, ace))
                if len(parts) < 2 or parts[0][0] != 0x06:
                    continue
                key = _OID_ATTR.get(_der_oid(der, parts[0][1], parts[0][2]))
                if key is None:
                    continue
                out.append((key, _decode_asn1_string(der, parts[1][0], parts[1][1], parts[1][2])))
    except DerError:
        pass
    return out


def _subject_display(attrs: list[tuple[str, str]]) -> tuple[str, str, str]:
    """从 Name 属性里拼出 (CN, O, 完整展示串)。"""
    cn = next((v for k, v in attrs if k == "CN"), "")
    org = next((v for k, v in attrs if k == "O"), "")
    parts = [f"{k}={v}" for k, v in attrs if k in ("CN", "O", "OU", "C")]
    return cn, org, ", ".join(parts)


def _parse_certificate(der: bytes | memoryview, start: int, end: int) -> dict[str, Any] | None:
    """提取证书序列号与 Subject（只解析本层需要的字段，不做链验证）。"""
    try:
        tag, cs, ce = _der_item(der, start, end)
        if tag != 0x30:
            return None
        children = list(_der_children(der, cs, ce))
        if not children or children[0][0] != 0x30:
            return None
        tcs, tce = children[0][1], children[0][2]
        fields = list(_der_children(der, tcs, tce))
        idx = 0
        serial: int | None = None
        if fields and fields[0][0] == 0xA0:  # version [0] EXPLICIT
            idx = 1
        if idx < len(fields) and fields[idx][0] == 0x02:
            serial = int.from_bytes(bytes(der[fields[idx][1] : fields[idx][2]]), "big")
            idx += 1
        idx += 1  # signature AlgorithmIdentifier
        idx += 1  # issuer
        idx += 1  # validity
        if idx >= len(fields) or fields[idx][0] != 0x30:
            return None
        attrs = _parse_name(der, fields[idx][1], fields[idx][2])
        cn, org, display = _subject_display(attrs)
        return {
            "serial": serial,
            "cn": cn,
            "org": org,
            "display": display,
            "subject_attrs": attrs,
        }
    except DerError:
        return None


def _parse_signer_infos(der: bytes | memoryview, start: int, end: int) -> list[dict[str, Any]]:
    """从 SignerInfos SET 里取每个 SignerInfo 的 (issuer, serial)，用于匹配证书。"""
    out: list[dict[str, Any]] = []
    try:
        for tag, cs, ce in _der_children(der, start, end):
            if tag != 0x30:
                continue
            fields = list(_der_children(der, cs, ce))
            if len(fields) < 3 or fields[0][0] != 0x02 or fields[1][0] != 0x30:
                continue
            ias = fields[1]
            issuer_start = ias[1]
            serial: int | None = None
            issuer_attrs: list[tuple[str, str]] = []
            for it_tag, ics, ice in _der_children(der, issuer_start, ias[2]):
                if it_tag == 0x30 and not issuer_attrs:
                    issuer_attrs = _parse_name(der, ics, ice)
                elif it_tag == 0x02:
                    serial = int.from_bytes(bytes(der[ics:ice]), "big")
            _, _, issuer_display = _subject_display(issuer_attrs)
            out.append({"serial": serial, "issuer": issuer_display})
    except DerError:
        pass
    return out


def _parse_pkcs7(blob: bytes) -> dict[str, Any]:
    """解析 PKCS#7 ContentInfo → SignedData，返回摘要算法 + 签名内摘要 + 证书主体。"""
    view = memoryview(blob)
    tag, cs, ce = _der_item(view, 0, len(view))
    if tag != 0x30:
        raise DerError("ContentInfo 不是 SEQUENCE")
    outer = list(_der_children(view, cs, ce))
    if not outer or outer[0][0] != 0x06:
        raise DerError("ContentInfo 缺少 contentType")
    if _der_oid(view, outer[0][1], outer[0][2]) != _OID_SIGNED_DATA:
        raise DerError("ContentInfo.contentType 不是 signedData")
    if len(outer) < 2:
        raise DerError("ContentInfo 缺少 content")
    ctag, ccs, cce = _der_item(view, outer[1][1], outer[1][2])
    if ctag != 0x30:
        raise DerError("SignedData 不是 SEQUENCE")
    signed = list(_der_children(view, ccs, cce))
    if len(signed) < 3:
        raise DerError("SignedData 字段不足")

    # encapContentInfo: SEQUENCE { eContentType OID, [0] EXPLICIT OCTET STRING }
    encap = signed[2]
    if encap[0] != 0x30:
        raise DerError("encapContentInfo 不是 SEQUENCE")
    encap_fields = list(_der_children(view, encap[1], encap[2]))
    if len(encap_fields) < 2 or encap_fields[0][0] != 0x06:
        raise DerError("encapContentInfo 缺少 eContentType")
    if _der_oid(view, encap_fields[0][1], encap_fields[0][2]) != _OID_SPC_INDIRECT:
        raise DerError("eContentType 不是 SpcIndirectDataContent")
    econtent = encap_fields[1]
    if econtent[0] != 0xA0:
        raise DerError("eContent 不是 [0] EXPLICIT")
    inner_tag, ics, ice = _der_item(view, econtent[1], econtent[2])
    if inner_tag == 0x04:  # 标准：OCTET STRING 包着 SpcIndirectDataContent 的 DER
        content = view[ics:ice]
    elif inner_tag == 0x30:  # 少数实现直接放结构体
        content = view[econtent[1] : econtent[2]]
    else:
        raise DerError("eContent 里的内容类型未知")
    algorithm, digest, err = _parse_spc_indirect_digest(content)
    if err:
        raise DerError(err)

    # certificates [0] IMPLICIT SET OF Certificate；signerInfos 是最后一个 SET
    certificates: list[dict[str, Any]] = []
    for item in signed[3:]:
        if item[0] == 0xA0:
            for ctag2, cstart2, _, cend2 in _der_items(view, item[1], item[2]):
                if ctag2 != 0x30:
                    continue
                cert = _parse_certificate(view, cstart2, cend2)
                if cert is not None:
                    certificates.append(cert)
    signer_infos: list[dict[str, Any]] = []
    if len(signed) >= 4 and signed[-1][0] == 0x31:
        signer_infos = _parse_signer_infos(view, signed[-1][1], signed[-1][2])

    # 按 SignerInfo 的 issuer+serial 匹配证书；匹配不到时退化为第一张证书
    signer_certs: list[dict[str, Any]] = []
    for info in signer_infos:
        matched = next(
            (c for c in certificates if info["serial"] is not None and c["serial"] == info["serial"]),
            None,
        )
        if matched is not None:
            signer_certs.append(matched)
    if not signer_certs and certificates:
        signer_certs = certificates[:1]
    return {
        "algorithm": algorithm,
        "embedded_digest": bytes(digest) if digest is not None else None,
        "certificate_count": len(certificates),
        "signer_count": len(signer_infos),
        "certificates": certificates,
        "signer_certificates": signer_certs,
    }


def authenticode_digest(data: bytes, layout: dict[str, Any], algorithm: str) -> bytes:
    """按 Authenticode / PE 规范重算镜像摘要。

    规范（Microsoft "Calculating the PE Image Hash"）：
      1. 头部 [0, SizeOfHeaders)：跳过 CheckSum(4) 与 Certificate Table 目录项(8)；
      2. 节区数据按 PointerToRawData 升序哈希 SizeOfRawData 字节（为 0 的跳过）；
      3. 节区之后的数据（gap/overlay）继续哈希，直到证书表；
      4. 跳过证书表本身；证书表之后若还有数据，也要哈希。

    实现说明：真实签名的文件里，节区之间可能存在**间隙**、SizeOfHeaders 之后也
    可能不是紧贴第一个节区。实测 6000 个良性签名文件中 10 个（Git for Windows /
    搜狗 / 阿里保护）用「拼接节区 + ΣSizeOfRawData 之后的数据」会算错，而
    「从头部到证书表连续哈希、只挖掉 CheckSum 和证书目录项」全部匹配。这与
    Authenticode 规范第 3 步的意图一致（未属于任何节区的数据同样在哈希范围内），
    因此这里采用前者等价、对真实文件更稳的连续区间实现。
    """
    if algorithm not in hashlib.algorithms_available:
        raise ValueError(f"hashlib 不支持 {algorithm}")
    h = hashlib.new(algorithm)
    view = memoryview(data)
    file_len = len(view)

    header_end = int(layout["size_of_headers"])
    if header_end <= 0 or header_end > file_len:
        raise ValueError("SizeOfHeaders 非法")
    checksum_off = int(layout["checksum_offset"])
    cert_dir_off = int(layout["cert_dir_entry_offset"])
    exclusions = sorted([(checksum_off, 4), (cert_dir_off, 8)], key=lambda item: item[0])
    # 排除项必须落在头部范围内，否则规范无法套用（畸形文件）
    for off, length in exclusions:
        if off < 0 or off + length > header_end:
            raise ValueError("CheckSum/证书目录项不在头部范围内")

    pos = 0
    for off, length in exclusions:
        if off < pos:
            raise ValueError("排除区间重叠")
        h.update(view[pos:off])
        pos = off + length
    if pos < header_end:
        h.update(view[pos:header_end])

    if layout.get("has_cert_table"):
        cert_offset = int(layout["cert_offset"])
        cert_end = min(cert_offset + int(layout["cert_size"]), file_len)
        if cert_offset < header_end or cert_offset > file_len:
            raise ValueError("证书表偏移非法")
        h.update(view[header_end:cert_offset])
        if cert_end < file_len:
            h.update(view[cert_end:file_len])
    else:
        # 正常情况下未签名文件不会走到这里；保留完整实现便于离线验签工具复用。
        h.update(view[header_end:file_len])
    return h.digest()


def _printable_hints(blob: bytes, limit: int = 3) -> list[str]:
    """证书 DER 解析失败时，从 blob 里捞可打印字符串做展示（并标注不精确）。"""
    hints: list[str] = []
    # UTF-16LE：证书里 CN/O 常见 ASCII/中文混排
    for match in re.finditer(rb"(?:[\x20-\x7e]\x00){4,80}", blob):
        text = match.group().decode("utf-16-le", "replace").strip()
        if _looks_like_org(text):
            hints.append(text)
        if len(hints) >= limit:
            return hints
    for match in re.finditer(rb"[\x20-\x7e]{5,80}", blob):
        text = match.group().decode("latin-1", "replace").strip()
        if _looks_like_org(text):
            hints.append(text)
        if len(hints) >= limit:
            return hints
    return hints


_ORG_HINTS = (
    "corp", "inc", "ltd", "llc", "gmbh", "co.", "company", "software", "technology",
    "google", "microsoft", "valve", "tencent", "alibaba", "adobe", "sordum",
)


def _looks_like_org(text: str) -> bool:
    low = text.lower()
    return any(h in low for h in _ORG_HINTS) and not low.startswith(("http", "\\"))


@dataclass
class SignatureInfo:
    """Authenticode 摘要验证结果。

    status 取值：
    - ``ok``：重算摘要与签名里的摘要一致；
    - ``mismatch``：不一致（确定性恶意证据：签名后文件被改过）；
    - ``unsigned``：没有证书表（对截断文件同样可信，证书目录在 PE 头里）；
    - ``unparsable``：证书表存在但结构解析失败（**不等于** mismatch）；
    - ``skipped``：文件被截断（只分析了前 N 字节），摘要必须覆盖整文件 → 无法校验。
      skipped 与 unparsable 必须区分：前者是「我们没资格下结论」，后者是「文件结构坏了」。
    """

    status: str = "unparsable"
    has_cert_table: bool = False
    algorithm: str | None = None
    embedded_digest: str | None = None
    computed_digest: str | None = None
    signer: str | None = None
    signer_org: str | None = None
    signer_subject: str | None = None
    signer_precision: str = "exact"  # exact=DER 解析；low=可打印字符串兜底
    certificate_count: int = 0
    signer_count: int = 0
    elapsed_ms: float = 0.0
    error: str | None = None
    truncated: bool = False

    @property
    def valid(self) -> bool:
        return self.status == "ok"

    @property
    def has_signer(self) -> bool:
        return self.status in ("ok", "mismatch") and bool(self.signer_subject)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "has_cert_table": self.has_cert_table,
            "algorithm": self.algorithm,
            "embedded_digest": self.embedded_digest,
            "computed_digest": self.computed_digest,
            "signer": self.signer,
            "signer_org": self.signer_org,
            "signer_subject": self.signer_subject,
            "signer_precision": self.signer_precision,
            "certificate_count": self.certificate_count,
            "signer_count": self.signer_count,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "error": self.error,
            "truncated": bool(self.truncated),
        }


def verify_authenticode(
    data: bytes,
    layout: dict[str, Any] | None = None,
    *,
    truncated: bool = False,
) -> SignatureInfo:
    """验证 PE 的嵌入 Authenticode 摘要；不验证证书链/信任（本层只看完整性）。

    ``truncated=True`` 表示 ``data`` 只是文件前 N 字节：此时摘要无法覆盖整文件，
    结果显式为 ``skipped``（不是 unparsable，更不是 mismatch）。
    """
    started = time.perf_counter()
    info = SignatureInfo(truncated=bool(truncated))
    try:
        if layout is None:
            layout = parse_pe_layout(data)
        if layout is None:
            info.status = "unparsable"
            info.error = "不是有效 PE（或 PE 头畸形）"
            return info
        info.has_cert_table = bool(layout.get("has_cert_table"))
        if truncated:
            # 证书表是否存在写在 PE 头的数据目录里，截断也能读到 → unsigned 结论可信；
            # 但只要「声称有证书表」，摘要就必须覆盖整个镜像，截断时不能下结论。
            if not info.has_cert_table:
                info.status = "unsigned"
                info.error = "文件被截断，但头部数据目录里没有证书表 → 可确认未签名"
                return info
            info.status = "skipped"
            info.error = (
                f"文件超过单文件分析上限被截断（只分析了前 {len(data)} 字节），"
                "Authenticode 摘要必须覆盖整文件，无法校验 → skipped"
            )
            return info
        if not info.has_cert_table:
            info.status = "unsigned"
            return info

        certs = _win_certificate_blobs(data, layout)
        pkcs7 = next((c for c in certs if c["type"] == 0x0002 and c["blob"]), None)
        if pkcs7 is None:
            info.status = "unparsable"
            info.error = "Security 目录非空，但没有 PKCS#7 WIN_CERTIFICATE"
            return info
        try:
            parsed = _parse_pkcs7(bytes(pkcs7["blob"]))
        except DerError as exc:
            # 证书表存在但结构不可解析：Windows 也把这种文件当「未签名」；
            # 本层显式标 unparsable，绝不冒充 mismatch。
            info.status = "unparsable"
            info.error = f"PKCS#7 解析失败: {exc}"
            hints = _printable_hints(bytes(pkcs7["blob"]))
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
        # 只有摘要、没有证书/签名者的 SignedData 不是可用签名：显式 unparsable，
        # 不能因为「摘要算得上」就报 ok。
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
            # 证书在但主体解析不出来：退化为可打印字符串，并明确标注不精确
            hints = _printable_hints(bytes(pkcs7["blob"]))
            info.signer_precision = "low"
            info.signer_subject = " / ".join(hints) if hints else None
            info.signer = hints[0] if hints else None
        if not embedded:
            info.status = "unparsable"
            info.error = "SignedData 里没有找到摘要"
            return info

        computed = authenticode_digest(data, layout, str(info.algorithm))
        info.computed_digest = computed.hex()
        info.status = "ok" if hmac.compare_digest(computed, bytes(embedded)) else "mismatch"
        return info
    except ValueError as exc:
        info.status = "unparsable"
        info.error = f"摘要重算失败: {exc}"
        return info
    except Exception as exc:  # pragma: no cover - 防御性兜底，绝不拖垮整次扫描
        info.status = "unparsable"
        info.error = f"{type(exc).__name__}: {exc}"
        return info
    finally:
        info.elapsed_ms = (time.perf_counter() - started) * 1000.0


# ===================================================================== 版本信息
_STRING_KEYS = {
    "CompanyName", "ProductName", "FileDescription", "InternalName",
    "OriginalFilename", "OriginalFileName", "LegalCopyright", "FileVersion",
    "ProductVersion", "Comments", "LegalTrademarks", "PrivateBuild", "SpecialBuild",
}


def _parse_vs_versioninfo(blob: bytes) -> dict[str, str]:
    """解析 VS_VERSIONINFO（RT_VERSION）资源，返回 StringFileInfo 里的键值。"""
    out: dict[str, str] = {}

    def walk(start: int, limit: int, depth: int) -> None:
        if depth > 5 or start + 6 > limit:
            return
        wlen = _u16(blob, start)
        wvalue_len = _u16(blob, start + 2)
        wtype = _u16(blob, start + 4)
        if wlen < 6:
            return
        item_end = min(start + wlen, limit)
        pos = start + 6
        chars: list[str] = []
        while pos + 2 <= item_end:
            unit = blob[pos : pos + 2]
            if unit == b"\x00\x00":
                pos += 2
                break
            chars.append(unit.decode("utf-16-le", "replace"))
            pos += 2
        key = "".join(chars)
        pos = _align4(pos)
        value: str | None = None
        value_bytes = 0
        if wtype == 1 and wvalue_len > 0:
            value_end = min(pos + wvalue_len * 2, item_end)
            raw = blob[pos:value_end]
            value_bytes = wvalue_len * 2
            try:
                value = raw.decode("utf-16-le", "replace").split("\x00", 1)[0]
            except Exception:
                value = None
        elif wtype == 0 and wvalue_len > 0:
            value_bytes = wvalue_len  # 二进制值（VS_FIXEDFILEINFO 等）
        if key in _STRING_KEYS and value is not None:
            out.setdefault(key, value.strip())
        child = _align4(pos + value_bytes)
        guard = 0
        while child + 6 <= item_end:
            child_len = _u16(blob, child)
            if child_len < 6:
                break
            walk(child, min(child + child_len, item_end), depth + 1)
            child = _align4(child + child_len)
            guard += 1
            if guard > 128:
                break

    try:
        walk(0, len(blob), 0)
    except (struct.error, IndexError, ValueError):
        return out
    return out


def extract_version_info(data: bytes, layout: dict[str, Any] | None = None) -> dict[str, str]:
    """从 PE 的 RT_VERSION 资源读版本信息；失败返回空 dict（不抛异常）。"""
    try:
        if layout is None:
            layout = parse_pe_layout(data)
        if layout is None:
            return {}
        res_rva, res_size = layout["directories"][2]
        if not res_rva or not res_size:
            return {}
        base = _rva_to_file_offset(layout, res_rva)
        if base is None or base + 16 > len(data):
            return {}

        def entries(dir_abs: int) -> list[tuple[int, int]]:
            if dir_abs < 0 or dir_abs + 16 > len(data):
                return []
            count = _u16(data, dir_abs + 12) + _u16(data, dir_abs + 14)
            result: list[tuple[int, int]] = []
            for i in range(min(count, 4096)):
                entry = dir_abs + 16 + i * 8
                if entry + 8 > len(data):
                    break
                result.append((_u32(data, entry), _u32(data, entry + 4)))
            return result

        # 第 1 层：资源类型，找 RT_VERSION(16)
        target = None
        for name, offset in entries(base):
            if not (name & 0x80000000) and name == 16:
                target = offset
                break
        if target is None or not (target & 0x80000000):
            return {}
        # 第 2 层：资源名；第 3 层：语言。取第一个叶子即可
        level = base + (target & 0x7FFFFFFF)
        for _ in range(2):
            leafs = entries(level)
            if not leafs:
                return {}
            offset = leafs[0][1]
            if offset & 0x80000000:
                level = base + (offset & 0x7FFFFFFF)
                continue
            data_entry = base + offset
            if data_entry + 16 > len(data):
                return {}
            data_rva = _u32(data, data_entry)
            data_size = _u32(data, data_entry + 4)
            if data_size <= 0 or data_size > VERSION_RESOURCE_MAX_BYTES:
                return {}
            value_offset = _rva_to_file_offset(layout, data_rva)
            if value_offset is None:
                return {}
            blob = data[value_offset : value_offset + data_size]
            return _parse_vs_versioninfo(blob)
        return {}
    except (struct.error, IndexError, ValueError):
        return {}


# ===================================================================== 品牌表
@dataclass(frozen=True)
class _Brand:
    name: str
    tokens: tuple[str, ...]       # 品牌名（小写）出现在文件名/版本信息里即视为声明
    signers: tuple[str, ...]     # 合法签名主体里应出现的小写片段
    variant_ok: bool = True      # 是否接受编辑距离 1-2 的近似拼写
    kind: str = "company"        # company/browser/os/app
    aliases: tuple[str, ...] = ()      # 中文别名/连写别名（按子串匹配）
    filename_strong: bool = False      # 文件名里出现即强声明（品牌词本身不像英文单词）


BRANDS: tuple[_Brand, ...] = (
    _Brand("Chrome", ("chrome",), ("google",), True, "browser", ("谷歌浏览器",)),
    _Brand("Google", ("google",), ("google",), True, "company", ("谷歌",)),
    _Brand("Edge", ("edge",), ("microsoft",), False, "browser"),
    _Brand("Microsoft", ("microsoft",), ("microsoft",), True, "company"),
    _Brand("Windows", ("windows",), ("microsoft",), False, "os"),
    _Brand("Tencent", ("tencent",), ("tencent",), True, "company", ("腾讯",)),
    _Brand("QQ", ("qq",), ("tencent",), False, "app"),
    _Brand("DingTalk", ("dingtalk", "ding talk"), ("alibaba", "dingtalk"), True, "app", ("钉钉",), True),
    _Brand("Steam", ("steam",), ("valve",), False, "app"),
    _Brand("Adobe", ("adobe",), ("adobe",), True, "company", ("奥多比",)),
    # WPS / LetsVPN 是 wave5（2025-2026）语料里出现仿冒的产品，任务品牌表之外新增：
    # 它们的品牌词不是常见英文单词，文件名里出现即可信；合法签名主体分别是
    # 金山（Kingsoft）与 LetsVPN 自己（实测语料中假样本全部未签名）。
    _Brand("WPS", ("wps",), ("kingsoft",), False, "app", ("wps",), True),
    _Brand("LetsVPN", ("letsvpn",), ("letsvpn",), True, "app", ("快连",), True),
)

# 同一家公司的子品牌/产品线：Chrome/Google 同属 Google，Edge/Microsoft/Windows
# 同属微软，QQ/Tencent 同属腾讯。声称多个「不同集团」才说明是乱贴品牌。
_BRAND_GROUP = {
    "Chrome": "google", "Google": "google",
    "Edge": "microsoft", "Microsoft": "microsoft", "Windows": "microsoft",
    "Tencent": "tencent", "QQ": "tencent",
    "DingTalk": "alibaba", "Steam": "valve", "Adobe": "adobe",
    "WPS": "wps", "LetsVPN": "letsvpn",
}


def _brand_groups(brands: Iterable[str]) -> set[str]:
    return {_BRAND_GROUP.get(b, b.lower()) for b in brands}


# 与品牌名编辑距离很近、但属于常见英文单词的 token：避免 "chore.exe"/"widows" 被误判
_VARIANT_STOPWORDS = {
    "chore", "chores", "chorea", "choral", "chroma", "chromo", "chromic",
    "widow", "widows", "steam", "stream", "streams", "adobes", "above",
}

# 库/驱动类文件：大量合法软件内嵌 Chromium/CEF 组件（chrome_elf.dll、pdfium.dll、
# chromehtml.dll），这些组件的版本信息里合法地写着 Google 的版权/内部名。
# 本层对库文件不再把「品牌名出现在文件名/版本信息里」当仿冒证据（只有近似拼写
# 仍算），否则 6000 条良性里会误报几十个。代价：伪造的 steam_api64.dll 这类
# 库级仿冒要靠其他引擎/规则，见 docs/V7_MODERN.md「限制」。
_LIBRARY_SUFFIXES = {".dll", ".sys", ".ocx", ".cpl", ".node", ".drv", ".efi"}
# 产品/安装器语义：文件名里出现这些词才把品牌名当成「产品名声明」
_PRODUCT_WORDS = (
    "install", "setup", "update", "download", "browser", "launcher", "player",
    "client", "tool", "installer", "安装", "下载", "浏览器", "启动", "更新",
)
# 近似拼写只对这几个品牌做（其余 brand token 太短或本身是英文单词，误报风险高）
_VARIANT_BRANDS = {"chrome", "google", "microsoft", "tencent", "dingtalk", "adobe", "letsvpn"}

# 版本信息里能说明「这是安装/下载器」的上下文
_INSTALLER_CONTEXT = (
    "install", "setup", "downloader", "installer", "安装", "下载器", "安装程序",
)
# 浏览器类上下文
_BROWSER_CONTEXT = ("browser", "浏览器", "chrome", "chromium", "edge", "firefox")

# PUP 字符串标记：只在出现品牌仿冒/占位符的候选样本上才扫
_PUP_MARKERS: dict[str, tuple[bytes, ...]] = {
    "silent_install": (
        b"/S ", b'/S"', b"/s ", b"/silent", b"/SILENT", b"/Silent",
        b"/VERYSILENT", b"/verysilent", b"/SUPPRESSMSGBOXES", b"/suppressmsgboxes",
        b"/qn", b"/QN", b"/quiet", b"/QUIET", b"/passive", b"/PASSIVE",
        b"-silent", b"--silent", b"-verysilent", b"/NCRC", b"/NOCANCEL",
    ),
    "autostart": (
        b"CurrentVersion\\Run", b"CurrentVersion\\RunOnce", b"\\Startup\\",
        b"StartupFolder", b"shell:startup", b"schtasks", b"SCHTASKS", b"Schtasks",
    ),
    "process_exec": (
        b"CreateProcessW", b"CreateProcessA", b"WinExec", b"ShellExecuteW",
        b"ShellExecuteA", b"CreateRemoteThread",
    ),
    "installer_markers": (
        b"Inno Setup", b"Nullsoft", b"NSIS", b"InstallShield", b"Wise Installer",
    ),
}

# 占位符版本信息（伪造者没填完/随手填的痕迹）
_PLACEHOLDER_PATTERNS = (
    "todo", "<公司名>", "<公司名稱>", "lorem", "ipsum", "xxx", "tbd",
    "company name", "your company", "testcompany", "lcc @",
)

# 受保护的系统组件名：未签名文件在版本信息里自称这些名字、实际文件名却不是，
# 是「伪装系统组件」的强证据（例如 GW2YHem.exe 自称 MDEServer.exe）。
_PROTECTED_SYSTEM_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "smss.exe", "explorer.exe", "taskmgr.exe", "regedit.exe",
    "cmd.exe", "powershell.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "msiexec.exe", "conhost.exe", "dwm.exe", "spoolsv.exe", "wuauclt.exe",
    "consent.exe", "wmiprvse.exe", "werfault.exe", "dllhost.exe",
    "mdeserver.exe", "runtimebroker.exe", "sihost.exe", "ctfmon.exe",
    "systemsettings.exe", "securityhealthservice.exe", "msmpeng.exe",
}


_HASH_STEM_RE = re.compile(
    r"^(?:[0-9a-f]{16,64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"
)
_TEMP_STEM_RE = re.compile(r"^(?:tmp|temp|download|dl|unknown|未确认|新建)[-_0-9a-z]*$")
# 隔离区/查杀记录的常见命名：q_<hash>、quarantine-<id>、<hash>_<时间戳>、{GUID}
_QUARANTINE_STEM_RE = re.compile(
    r"^(?:q|quar|quarantine|av|virus|infected|malware|bad)[-_][0-9a-z_-]{6,}$"
    r"|^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$"
    r"|^[0-9a-f]{12,64}[-_]\d{6,}$"
)
_SYSTEM_DIR_HINTS = (
    "/windows/system32/", "/windows/syswow64/", "/windows/winsxs/", "/windows/servicing/",
)

# 输入法产品白名单：产品名与其它品牌词重叠（QQPinyin → 声称 QQ、Sogou/搜狗 等）是
# 正常的命名现象；静默安装参数也是安装器的常见行为。命中这些产品时不做品牌仿冒/PUP 计分。
_IME_WHITELIST_TOKENS = (
    "qqpinyin", "qq拼音", "qq输入法", "sogou", "搜狗", "sogoupy", "微软拼音", "microsoft pinyin",
    "baidupinyin", "百度输入法", "iflytek", "讯飞输入法", "rime", "小狼毫", "weasel",
    "微信输入法", "wubi", "五笔输入法", "极点五笔", "万能五笔", "fcitx", "ibus",
)


def aggregate_modern_score(components: dict[str, float]) -> float:
    """把 modern 各子项聚合成总分：弱证据「最强一项 + 次要项 × 0.25」，封顶 MODERN_TOTAL_CAP。

    线性累加会让多个弱子项（品牌仿冒 + 未签名 + 安装器参数 + PUP 字符串 …）叠到
    1.0 独立判恶意（实测 QQPinyin 安装器）；弱证据只允许把分数抬到「可疑待复核」。
    确定性强证据（``signature_mismatch`` 0.90）不受弱证据封顶影响，仍可判恶意。
    """
    if not components:
        return 0.0
    strong = max(
        (float(v) for k, v in components.items() if k in MODERN_STRONG_COMPONENTS),
        default=0.0,
    )
    weak = {k: float(v) for k, v in components.items() if k not in MODERN_STRONG_COMPONENTS}
    weak_score = 0.0
    if weak:
        primary = max(weak.values())
        secondary = max(0.0, sum(weak.values()) - primary)
        weak_score = min(MODERN_TOTAL_CAP, primary + MODERN_SECONDARY_WEIGHT * secondary)
    return min(1.0, max(strong, weak_score))


def _is_ime_product(filename: str, version_info: dict[str, str]) -> bool:
    """文件名/版本信息是否指向已知输入法产品（白名单豁免）。"""
    parts = [
        str(filename or ""),
        str(version_info.get("ProductName") or ""),
        str(version_info.get("InternalName") or ""),
        str(version_info.get("OriginalFilename") or ""),
        str(version_info.get("FileDescription") or ""),
        str(version_info.get("CompanyName") or ""),
    ]
    low = " ".join(parts).lower()
    return any(tok in low for tok in _IME_WHITELIST_TOKENS)


def _looks_like_opaque_filename(path: str) -> bool:
    """文件名是哈希/UUID/下载临时名 → 不能据此认定「伪装系统组件」。

    平台侧的重命名（SHA256 命名、隔离区、浏览器下载临时名）会让正常系统组件出现
    「版本信息与文件名不一致」——这是命名环境造成的，不是恶意特征。
    """
    stem = Path(str(path or "").replace("\\", "/")).stem.lower().strip()
    if not stem:
        return False
    stem = re.sub(r"\s*\(\d+\)$", "", stem)  # "download (1)" 这类重复下载名
    if _HASH_STEM_RE.match(stem) or _TEMP_STEM_RE.match(stem) or _QUARANTINE_STEM_RE.match(stem):
        return True
    # 形如 "<sha256> (1)" 的重复下载名
    return bool(re.match(r"^(?:[0-9a-f]{12,64})(?:[ _-]?\(?\d+\)?)?$", stem))


def _in_system_directory(path: str) -> bool:
    low = str(path or "").replace("\\", "/").lower()
    return any(h in low for h in _SYSTEM_DIR_HINTS)


def _masquerade_exempt(filename: str, sig_status: str) -> bool:
    """系统目录**只在有效签名时**才豁免「伪装系统组件」判定。

    仅凭路径在 System32 不豁免：恶意软件也能把文件放进/伪装到系统目录。
    """
    return _in_system_directory(filename) and str(sig_status) == "ok"


def _system_component_masquerade(
    filename: str, version_info: dict[str, str]
) -> tuple[bool, str | None]:
    """未签名文件自称是 Windows 系统组件、实际文件名却不同 → 伪装（弱证据）。

    文件名不参与硬判定：位于系统目录的文件、以及文件名为哈希/UUID/临时下载名的
    文件（被平台重命名、隔离、下载中）一律不算伪装。
    """
    original = ""
    for key in ("OriginalFilename", "OriginalFileName"):
        if version_info.get(key):
            original = version_info[key].strip()
            break
    if not original or not filename:
        return False, None
    declared = Path(original).name.lower()
    if declared not in _PROTECTED_SYSTEM_NAMES:
        return False, None
    actual = Path(filename).name.lower()
    if actual == declared:
        return False, None
    if _looks_like_opaque_filename(filename):
        return False, None
    # 系统目录不单独豁免（恶意也能放进 System32）；analyze() 里仅「系统目录 + 有效签名」才豁免。
    return True, original


def _normalize_company(value: str) -> str:
    low = (value or "").lower()
    for token in ("(r)", "(c)", "(tm)", "®", "©", "™"):
        low = low.replace(token, "")
    low = re.sub(r"\s+", " ", low).strip(" .;,")
    return low


_MS_ALLOWED_COMPANY = {
    "microsoft", "microsoft corporation", "microsoft corp", "microsoft corp.",
    "microsoft windows", "microsoft windows operating system",
}


def _mutated_microsoft_company(version_info: dict[str, str]) -> str | None:
    """CompanyName 自称微软但拼写被改（如 "Microsoft Corpora"）→ 伪造公司名。

    只检查 CompanyName：ProductName/LegalCopyright 里合法出现 "Microsoft® Windows®"
    的情况很多（6000 良性实测 2000+ 条），不能作为仿冒证据。
    另外要求名字里没有 "."：微软系程序集名（Microsoft.AzureRepos、
    Microsoft.Windows.ApplicationModel.*）会被生成器写进 CompanyName，那是正常的。
    """
    value = (version_info.get("CompanyName") or "").strip()
    if not value:
        return None
    normalized = _normalize_company(value)
    if not normalized.startswith("microsoft") or "." in normalized:
        return None
    if normalized in _MS_ALLOWED_COMPANY or normalized.startswith("microsoft corporation"):
        return None
    # 只认「微软公司名的拼写变形」，不认完全无关的 MicrosoftXXX 产品名
    if _damerau_levenshtein(normalized, "microsoft corporation", 6) <= 4:
        return value
    return None


@dataclass
class BrandClaim:
    brand: str
    text: str
    source: str          # filename / CompanyName / ProductName / ...
    matched: str         # 命中的 token
    variant: bool = False
    strength: str = "strong"   # strong / weak
    signer_match: bool = False

    def weight(self) -> float:
        if self.strength == "strong":
            return 0.65 if self.variant else 0.55
        # 弱声明（FileDescription/LegalCopyright）经常只是功能描述，例如
        # "Windows Update Blocker"；只留很低的证据权重，不能单独抬到可疑。
        return 0.12 if self.variant else 0.10

    def to_dict(self) -> dict[str, Any]:
        return {
            "brand": self.brand,
            "text": self.text[:160],
            "source": self.source,
            "matched": self.matched,
            "variant": self.variant,
            "strength": self.strength,
            "signer_match": self.signer_match,
        }


def _tokenize(text: str) -> list[str]:
    """把文件名/版本信息拆成 token；处理 CamelCase 与中英混排。"""
    if not text:
        return []
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    return [t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if t]


def _damerau_levenshtein(a: str, b: str, limit: int = 3) -> int:
    """有上限的 Damerau-Levenshtein 距离（相邻换位算 1 次编辑）。"""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] | None = None
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if (
                prev2 is not None
                and j > 1
                and ca == b[j - 2]
                and a[i - 2] == cb
            ):
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return min(prev[len(b)], limit + 1)


_INSTALLER_WORD_CANDIDATES = ("setup", "install", "installer", "update", "browser", "downloader")


def _product_like(low: str, matched: str) -> bool:
    """文件名/字段名是否像「产品/安装器」，而不是组件式命名。

    除固定词表外还容忍拼写错误（setnp→setup、staller→installer）与版本号命名
    （Chrome253-x64、bf-chrome-03-12-01），因为伪造者经常故意拼错。
    """
    if any(word in low for word in _PRODUCT_WORDS):
        return True
    if re.match(rf"^{re.escape(matched)}(?:[0-9]|v[0-9])", low):
        return True
    if matched in low and len(re.findall(r"\d+", low)) >= 2:
        return True
    for token in _tokenize(low):
        if len(token) < 4:
            continue
        for word in _INSTALLER_WORD_CANDIDATES:
            if abs(len(token) - len(word)) <= 2 and _damerau_levenshtein(token, word, 2) <= 2:
                return True
    return False


def _claim_strength(
    source: str,
    text: str,
    filename: str,
    brand: _Brand,
    matched: str,
    variant: bool,
) -> str:
    """判断一条品牌声明有多可信。

    - 文件名/公司名/产品名里的**安装器、浏览器、更新器**语义 = 强声明；
    - 组件式命名（chrome_elf.dll、AppSharingChromeHook.dll）里的品牌词 = 弱声明，
      因为合法软件内嵌 Chromium/CEF 组件时就会这么命名；
    - FileDescription / LegalCopyright / FileVersion = 弱声明，通常只是功能描述
      或版本号（如 "2.53.0.windows.2"、"Windows Update Blocker"）。
    """
    if source in ("FileDescription", "LegalCopyright", "Comments", "FileVersion", "ProductVersion"):
        return "weak"
    if source in ("CompanyName", "ProductName"):
        return "strong"

    low = (text or "").lower()
    productish = _product_like(low, matched)
    is_library = Path(filename).suffix.lower() in _LIBRARY_SUFFIXES if filename else False
    if source == "filename":
        if is_library:
            return "weak"
        if variant or brand.filename_strong:
            return "strong"
        stem = Path(low).stem
        if stem == matched:
            return "strong"
        return "strong" if productish else "weak"
    # InternalName / OriginalFilename 等版本信息字段
    if variant:
        return "strong" if productish else "weak"
    return "strong" if productish else "weak"


def _detect_claims(filename: str, version_info: dict[str, str]) -> list[BrandClaim]:
    """从文件名与版本信息里提取品牌声明（含近似拼写、中文别名）。"""
    sources: list[tuple[str, str]] = [("filename", Path(filename).name if filename else "")]
    for key, value in version_info.items():
        if value:
            sources.append((key, value))

    claims: list[BrandClaim] = []
    for source, text in sources:
        if not text:
            continue
        low_text = text.lower()
        tokens = _tokenize(text)
        for brand in BRANDS:
            matched_token = ""
            variant = False
            # 中文别名 / 连写别名：按子串匹配（WPSoffice、谷歌浏览器、letsvpn.world）
            for alias in brand.aliases:
                if alias[0].isascii():
                    if re.search(rf"(?<![a-z0-9]){re.escape(alias)}", low_text):
                        matched_token = alias
                        break
                elif alias in low_text:
                    matched_token = alias
                    break
            if not matched_token:
                for token in tokens:
                    for brand_token in brand.tokens:
                        if len(brand_token) <= 3:
                            # wps/wpsles、qq/qqmusic 这类连写：短品牌词允许前缀匹配
                            if token == brand_token or token.startswith(brand_token):
                                matched_token, variant = brand_token, False
                                break
                        elif token == brand_token:
                            matched_token, variant = brand_token, False
                            break
                        elif token.startswith(brand_token) and len(token) <= len(brand_token) + 8:
                            # chrome253 / googleupdate / microsoftedge 之类
                            matched_token, variant = brand_token, False
                            break
                    if matched_token:
                        break
            if not matched_token and brand.variant_ok:
                for token in tokens:
                    if len(token) < 4 or token.isdigit():
                        continue
                    for brand_token in brand.tokens:
                        if brand_token not in _VARIANT_BRANDS:
                            continue
                        if abs(len(token) - len(brand_token)) > 2:
                            continue
                        if token in _VARIANT_STOPWORDS:
                            continue
                        if token[0] != brand_token[0]:
                            continue
                        dist = _damerau_levenshtein(token, brand_token, 2)
                        if 1 <= dist <= 2:
                            # 允许 "googl"/"chrom"（截断）与 "chorme"（换位）这类近似；
                            # 要求末字符相同或互为前缀，减少 chroma/chore 之类的误伤；
                            # WPS/LetsVPN 这类独特品牌词放宽到任意位置，容忍 letsvpm 这种错拼。
                            if (
                                brand_token.startswith(token)
                                or token[-1] == brand_token[-1]
                                or brand.filename_strong
                            ):
                                matched_token, variant = brand_token, True
                                break
                    if matched_token:
                        break
            if matched_token:
                strength = _claim_strength(source, text, filename, brand, matched_token, variant)
                claims.append(
                    BrandClaim(
                        brand=brand.name,
                        text=text,
                        source=source,
                        matched=matched_token,
                        variant=variant,
                        strength=strength,
                    )
                )
    # 同一品牌同一来源去重，保留最强者
    best: dict[tuple[str, str], BrandClaim] = {}
    for claim in claims:
        key = (claim.brand, claim.source)
        old = best.get(key)
        if old is None or claim.weight() > old.weight():
            best[key] = claim
    return list(best.values())


def _signer_text(sig: SignatureInfo) -> str:
    parts = [sig.signer_subject or "", sig.signer or "", sig.signer_org or ""]
    return " ".join(parts).lower()


def _brand_signer_matches(brand_name: str, signer_text: str) -> bool:
    brand = next((b for b in BRANDS if b.name == brand_name), None)
    if brand is None:
        return False
    return any(token in signer_text for token in brand.signers)


def detect_brand_mismatch(
    filename: str,
    version_info: dict[str, str],
    sig: SignatureInfo,
) -> dict[str, Any]:
    """品牌仿冒判定：返回 claims、mismatch、suspected_brand、signer。"""
    claims = _detect_claims(filename, version_info)
    signer_text = _signer_text(sig) if sig.has_signer else ""
    for claim in claims:
        claim.signer_match = bool(signer_text) and _brand_signer_matches(claim.brand, signer_text)
    mismatched = [c for c in claims if not c.signer_match]
    suspected = sorted({c.brand for c in mismatched})
    return {
        "claims": claims,
        "mismatch": bool(mismatched),
        "suspected_brand": suspected[0] if suspected else None,
        "suspected_brands": suspected,
        "signer": sig.signer_subject,
        "signer_matched_brand": sorted({c.brand for c in claims if c.signer_match}),
        "mismatched_claims": mismatched,
    }


# ===================================================================== PUP
# PUP 字符串只在候选样本上扫，且只扫「头部 + 尾部」有限区域：真实安装器的静默
# 参数/自启字符串都在 stub 或数据段前部；整份扫 100+ MB 安装包会让单文件从毫秒
# 级涨到几十秒（实测 144MB 单次正则 26s、40 个 bytes.find 也要数秒）。
PUP_SCAN_HEAD_BYTES = 4 * 1024 * 1024
PUP_SCAN_TAIL_BYTES = 1024 * 1024

_PUP_MARKER_TO_KIND: dict[bytes, str] = {}
for _kind, _markers in _PUP_MARKERS.items():
    for _marker in _markers:
        _PUP_MARKER_TO_KIND.setdefault(_marker, _kind)
# 小写化后去重：bytes.find 大小写不敏感需要先把扫描区域转小写（5MB 约几毫秒）
_PUP_LOWER_TO_MARKER: dict[bytes, tuple[bytes, str]] = {
    marker.lower(): (marker, kind) for marker, kind in _PUP_MARKER_TO_KIND.items()
}


def _pup_scan_region(data: bytes) -> bytes:
    """取扫描区域：小文件全扫，大文件取头部 + 尾部。"""
    if len(data) <= PUP_SCAN_HEAD_BYTES + PUP_SCAN_TAIL_BYTES:
        return data
    return data[:PUP_SCAN_HEAD_BYTES] + data[-PUP_SCAN_TAIL_BYTES:]


def _pup_strings(data: bytes) -> dict[str, list[str]]:
    """扫描安装/自启/进程创建标记；只在候选样本上调用。

    只扫头部 4MB + 尾部 1MB（见常量说明），用 40 次 bytes.find 而不是整文件正则：
    26MB 样本实测 ~75ms；普通文件根本不进这个分支。
    """
    region = _pup_scan_region(data)
    low = region.lower()
    out: dict[str, list[str]] = {}
    for marker_lower, (canonical, kind) in _PUP_LOWER_TO_MARKER.items():
        if marker_lower in low:
            bucket = out.setdefault(kind, [])
            if len(bucket) < 6:
                bucket.append(canonical.decode("latin-1", "replace"))
    return out


def _placeholder_strings(version_info: dict[str, str]) -> list[str]:
    found: list[str] = []
    for key, value in version_info.items():
        low = (value or "").lower()
        for pattern in _PLACEHOLDER_PATTERNS:
            if pattern in low:
                found.append(f"{key}={value.strip()[:80]}")
                break
    return found


# ===================================================================== 结果
@dataclass
class ModernResult:
    score: float = 0.0
    verdict: str = "clean"          # malicious / suspicious / clean
    detection: str = ""             # Motif:PUA.FakeInstaller
    category: str = ""              # PUA.FakeInstaller / Trojan.TamperedBinary
    reasons: list[str] = field(default_factory=list)
    signature: dict[str, Any] = field(default_factory=dict)
    brand: dict[str, Any] = field(default_factory=dict)
    pup: dict[str, Any] = field(default_factory=dict)
    version_info: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    is_pe: bool = False

    def to_dict(self) -> dict[str, Any]:
        brand = dict(self.brand)
        flat_claims = [
            (c.to_dict() if isinstance(c, BrandClaim) else c) for c in brand.get("claims", [])
        ]
        flat_mismatch = [
            (c.to_dict() if isinstance(c, BrandClaim) else c)
            for c in brand.get("mismatched_claims", [])
        ]
        brand["claims"] = flat_claims
        brand["mismatched_claims"] = flat_mismatch
        return {
            "score": round(float(self.score), 4),
            "verdict": self.verdict,
            "detection": self.detection,
            "category": self.category,
            "reasons": self.reasons,
            "signature": self.signature,
            "brand": brand,
            "pup": self.pup,
            "version_info": self.version_info,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "is_pe": self.is_pe,
        }


def _verdict_for(score: float) -> str:
    if score >= MALICIOUS_SCORE:
        return "malicious"
    if score >= SUSPICIOUS_SCORE:
        return "suspicious"
    return "clean"


def _installer_context(texts: Iterable[str]) -> bool:
    joined = " ".join(t for t in texts if t).lower()
    return any(k in joined for k in _INSTALLER_CONTEXT)


def _browser_context(texts: Iterable[str]) -> bool:
    joined = " ".join(t for t in texts if t).lower()
    return any(k in joined for k in _BROWSER_CONTEXT)


def _original_filename_mismatch(filename: str, version_info: dict[str, str]) -> tuple[bool, str | None]:
    original = ""
    for key in ("OriginalFilename", "OriginalFileName"):
        if version_info.get(key):
            original = version_info[key].strip()
            break
    if not original or not filename:
        return False, None
    # 平台/隔离区重命名（哈希、UUID、下载临时名）不算「改名伪装」
    if _looks_like_opaque_filename(filename):
        return False, original
    actual_stem = Path(filename).stem.lower()
    original_stem = Path(original).stem.lower()
    if not actual_stem or not original_stem:
        return False, original
    # 只把「明显是另一个名字」当伪装信号；ChromeSetup_1.1 vs Chrome 也可能是版本号差异
    if actual_stem == original_stem:
        return False, original
    if actual_stem.startswith(original_stem) or original_stem.startswith(actual_stem):
        return False, original
    return True, original


def analyze(
    data: bytes,
    filename: str = "",
    *,
    version_info: dict[str, str] | None = None,
    measure: bool = True,
    truncated: bool = False,
) -> ModernResult:
    """对单个文件做现代威胁静态分析（签名完整性 + 品牌仿冒 + PUP 组合）。

    ``truncated=True``：``data`` 只是文件前 N 字节（文件 > 单文件分析上限）。
    这时 Authenticode 只能给出 ``skipped``，品牌仿冒/伪装/PUP 也一律不计分——
    签名主体与品牌声明可能在后半段，凭前缀下「仿冒」结论是误报来源。
    返回结果里仍然带 signature/brand/version_info 供报告展示。
    """
    started = time.perf_counter()
    layout = parse_pe_layout(data)
    result = ModernResult(is_pe=layout is not None)

    sig = verify_authenticode(data, layout, truncated=truncated)
    result.signature = sig.to_dict()
    if version_info is None:
        version_info = extract_version_info(data, layout)
    result.version_info = dict(version_info)

    # 白名单豁免（P0 收紧）：
    # 1) 有效签名（sig.status == "ok"）：签名本身已经证明文件未被篡改，品牌声明差异
    #    只是分销/代签/打包差异，不再做品牌仿冒 / 伪装 / PUP 计分（HashMismatch 除外）。
    # 2) 输入法产品（QQPinyin 等）：产品名里的品牌词与其它品牌重叠属正常，豁免。
    signed_ok = sig.status == "ok"
    ime_exempt = _is_ime_product(filename, version_info)
    whitelist_exempt = signed_ok or ime_exempt

    brand = detect_brand_mismatch(filename, version_info, sig)
    result.brand = brand
    mismatched: list[BrandClaim] = brand.get("mismatched_claims", [])
    claims: list[BrandClaim] = brand.get("claims", [])
    placeholder = _placeholder_strings(version_info)

    # 微软系（Microsoft/Windows/Edge）品牌声明**不参与仿冒评分**。原因（6000 良性
    # 实测）：大量 Windows 系统组件（含 Edge/WebView2 组件）是 catalog 签名，PE 里
    # 没有嵌入证书，按嵌入签名看就是「未签名但自称 Microsoft Corporation/Edge」，
    # 这是正常状态；另有第三方软件合法重签分发微软运行库。只看字节无法验证
    # catalog 签名，硬把这两类当仿冒会造成上千条误报。
    # 对「伪装系统组件」保留一条专门规则：未签名 + 实际文件名 ≠ 自称的
    # 受保护系统组件名（例如 GW2YHem.exe 自称 MDEServer.exe）。
    # 限制：完全未签名的假 Edge/微软安装器会被这条政策放过（见 docs/V7_MODERN.md）。
    os_brands = {"Microsoft", "Windows", "Edge"}
    os_claims = [c for c in mismatched if c.brand in os_brands]
    scored_mismatched = [c for c in mismatched if c.brand not in os_brands]
    if whitelist_exempt:
        scored_mismatched = []
    # 库/驱动文件只保留「近似拼写」的品牌声明（例如 chorme_elf.dll）。
    # 合法软件内嵌 Chromium/CEF 组件的文件名、CompanyName、InternalName 里本来就
    # 会出现 Chrome/Google，按普通文件规则会大面积误报（6000 良性实测 31 条，
    # 其中 24 条是这类组件），所以库文件不做普通品牌仿冒判定。
    if filename and Path(filename).suffix.lower() in _LIBRARY_SUFFIXES:
        scored_mismatched = [c for c in scored_mismatched if c.variant]
    strong_scored = [c for c in scored_mismatched if c.strength == "strong"]
    sys_masq, sys_declared = _system_component_masquerade(filename, version_info)
    signed_by_microsoft = sig.has_signer and _brand_signer_matches("Microsoft", _signer_text(sig))
    sys_masq_scored = (
        bool(sys_masq)
        and not signed_by_microsoft
        and not whitelist_exempt
        and sig.status != "mismatch"
        and not _masquerade_exempt(filename, sig.status)
    )
    mutated_ms = _mutated_microsoft_company(version_info)
    mutated_ms_scored = (
        bool(mutated_ms) and not signed_by_microsoft and not whitelist_exempt
        and sig.status != "mismatch"
    )
    brand["scored_brands"] = sorted({c.brand for c in scored_mismatched})
    brand["ignored_os_claims"] = sorted({c.brand for c in os_claims})
    brand["system_component_masquerade"] = sys_declared if sys_masq_scored else None
    brand["mutated_microsoft_company"] = mutated_ms if mutated_ms_scored else None

    source_texts = [filename] + [str(v) for v in version_info.values()]
    installer_ctx = _installer_context(source_texts)
    browser_ctx = _browser_context(source_texts)

    # ---- 截断文件：签名无法验证 → 本层不做任何评分 ----
    # 只看前缀就断言「签名不匹配」会把所有 >256MB 的合法签名大文件打成恶意；
    # 只看前缀断言「品牌仿冒」也可能因为签名主体在后半段而误报。所以这里显式
    # 把状态固定为 skipped，并把分数压成 0，理由写清楚「为什么不下结论」。
    if sig.status == "skipped":
        brand["scored_brands"] = []
        brand["truncated_signature_skipped"] = True
        result.score = 0.0
        result.verdict = "clean"
        result.category = ""
        result.detection = ""
        result.reasons = [
            f"文件超过单文件分析上限被截断（只分析了前 {len(data) / 1048576:.1f}MB）："
            "Authenticode 摘要必须覆盖整文件，状态记为 skipped（不是 mismatch/unparsable）；"
            f"品牌仿冒/PUP 判定依赖签名主体，截断时不计分（{sig.error}）"
        ]
        result.pup = {
            "strings": {},
            "placeholder": placeholder,
            "installer_context": installer_ctx,
            "browser_context": browser_ctx,
            "components": {},
        }
        if measure:
            result.elapsed_ms = (time.perf_counter() - started) * 1000.0
        return result

    # 只有出现「参与评分的品牌仿冒」/「伪装系统组件」/「伪造微软公司名」时才扫
    # PUP 字符串；普通未签名软件/合法签名软件一律不扫，既省时间也避免误报。
    pup_strings: dict[str, list[str]] = {}
    if scored_mismatched or sys_masq_scored or mutated_ms_scored:
        pup_strings = _pup_strings(data)

    score = 0.0
    components: dict[str, float] = {}
    reasons: list[str] = []
    if ime_exempt:
        brand["whitelist_exempt"] = "ime"
        reasons.append(
            "输入法产品白名单豁免：品牌声明/PUP 不计分（输入法产品名与品牌词重叠、静默安装参数均属正常）"
        )
    elif signed_ok and claims:
        brand["whitelist_exempt"] = "valid_signature"
        reasons.append("有效签名白名单豁免：品牌声明/PUP 不计分（Authenticode 摘要校验通过）")

    # ---- 1) 签名完整性：HashMismatch 是强证据（签名内摘要与重算摘要不一致） ----
    if sig.status == "mismatch":
        score += 0.90
        components["signature_mismatch"] = 0.90
        reasons.append(
            "Authenticode 摘要不匹配（HashMismatch）：签名记录 "
            f"{sig.algorithm}:{(sig.embedded_digest or '')[:16]}…，"
            f"按 PE 规范重算 {(sig.computed_digest or '')[:16]}…"
            "（可能是签名后被篡改，也可能是从别的文件搬来的签名块；"
            "本层不做证书链/信任验证）"
        )
    elif sig.status == "unparsable" and sig.has_cert_table:
        reasons.append(f"证书表存在但无法解析（{sig.error}），按未签名处理")

    # ---- 2) 品牌仿冒（不含微软/Windows，见上面的说明） ----
    masquerade, original_name = _original_filename_mismatch(filename, version_info)
    if scored_mismatched:
        best_claim = max(scored_mismatched, key=lambda c: c.weight())
        weight = best_claim.weight()
        score += weight
        components[f"brand_{best_claim.brand}"] = round(weight, 3)
        signer_desc = sig.signer_subject or "未签名"
        variant_note = "（近似拼写）" if best_claim.variant else ""
        reasons.append(
            f"品牌仿冒：{best_claim.source}「{best_claim.text.strip()[:80]}」"
            f"{variant_note}声称 {best_claim.brand}，但签名主体是 {signer_desc}"
            + ("（仅弱声明：功能描述里的品牌词）" if best_claim.strength == "weak" else "")
        )
        brands = brand.get("scored_brands") or []
        # 只有「强声明」才给配套加分；弱声明单独不足以说明冒充。
        if len(_brand_groups(brands)) > 1:
            score += 0.05
            components["multi_brand"] = 0.05
            reasons.append("同时声称多个不同集团的品牌：" + "、".join(brands[:4]))
        if strong_scored:
            if sig.status in ("unsigned", "unparsable"):
                score += 0.10
                components["unsigned_or_fake_signature"] = 0.10
            elif sig.status == "ok":
                score += 0.10
                components["signed_by_other_party"] = 0.10
            if masquerade and original_name:
                score += 0.12
                components["masquerade_filename"] = 0.12
                reasons.append(f"版本信息里的原文件名是 {original_name}，与实际文件名不符（伪装）")
            if installer_ctx:
                score += 0.05
                components["installer_context"] = 0.05

    # ---- 2.5) 伪装 Windows 系统组件（未签名 + 实际文件名不是自称的系统组件） ----
    # 弱证据：单条「版本信息与文件名不一致」最多把现代层推到可疑（<0.75），
    # 不能独立判恶意；需与占位符版本信息/伪造公司名/品牌仿冒等其它分项叠加。
    if sys_masq_scored:
        add = 0.45 if sig.status in ("unsigned", "unparsable") else 0.30
        score += add
        components["system_component_masquerade"] = add
        reasons.append(
            f"伪装系统组件（弱证据）：版本信息自称 {sys_declared}（Windows 受保护组件名），"
            f"实际文件名为 {Path(filename).name if filename else '未知'}"
            + ("，且没有任何有效嵌入签名" if sig.status in ("unsigned", "unparsable") else "")
        )

    # ---- 2.6) 伪造微软公司名（CompanyName 是 "Microsoft Corpora" 这类变形） ----
    if mutated_ms_scored:
        add = 0.60
        score += add
        components["mutated_microsoft_company"] = add
        reasons.append(
            f"公司名伪造：CompanyName「{mutated_ms}」是微软公司名的变形"
            + ("，且文件没有任何有效嵌入签名" if sig.status in ("unsigned", "unparsable") else "")
        )
        if sig.status in ("unsigned", "unparsable"):
            score += 0.10
            components["mutated_ms_unsigned"] = 0.10
        if installer_ctx:
            score += 0.05
            components["mutated_ms_installer"] = 0.05

    # ---- 3) 占位符版本信息（伪造者没填完的痕迹） ----
    if placeholder and not whitelist_exempt:
        add = 0.15 if (scored_mismatched or sys_masq_scored or mutated_ms_scored) else 0.08
        score += add
        components["placeholder_version_info"] = add
        reasons.append("版本信息含占位符：" + "；".join(placeholder[:2]))

    # ---- 4) PUP 字符串组合（只在品牌仿冒/伪装/伪造公司名成立时才计分） ----
    pup_score = 0.0
    if scored_mismatched or sys_masq_scored or mutated_ms_scored:
        if pup_strings.get("silent_install"):
            pup_score += 0.18
            reasons.append("发现静默安装参数：" + "、".join(pup_strings["silent_install"][:4]))
        if pup_strings.get("autostart"):
            pup_score += 0.10
            reasons.append("发现自启动/计划任务字符串：" + "、".join(pup_strings["autostart"][:3]))
        if pup_strings.get("process_exec"):
            pup_score += 0.08
            reasons.append("发现进程创建 API 字符串：" + "、".join(pup_strings["process_exec"][:3]))
        if pup_strings.get("installer_markers"):
            pup_score += 0.04
            reasons.append("安装包特征：" + "、".join(pup_strings["installer_markers"][:3]))
        pup_score = min(pup_score, 0.40)
    if pup_score:
        score += pup_score
        components["pup_strings"] = round(pup_score, 3)

    # ---- 多子规则聚合（P0）：不再线性相加到 1.0 ----
    # 取最强分项 + 次要分项 × 0.25；弱证据受 MODERN_TOTAL_CAP（0.60 < 恶意阈值 0.75）
    # 约束（只能抬到「可疑待复核」）；signature_mismatch 等强证据不受弱封顶影响。
    score = aggregate_modern_score(components) if components else score
    score = round(min(max(score, 0.0), 1.0), 4)
    verdict = _verdict_for(score)
    category = ""
    if verdict != "clean":
        if sig.status == "mismatch":
            category = "Trojan.TamperedBinary"
        elif scored_mismatched:
            if browser_ctx:
                category = "PUA.FakeBrowser"
            elif installer_ctx:
                category = "PUA.FakeInstaller"
            else:
                category = "PUA.Impersonation"
        elif sys_masq_scored:
            category = "PUA.Masquerade"
        elif mutated_ms_scored:
            category = "PUA.FakeInstaller" if installer_ctx else "PUA.Masquerade"
        elif placeholder:
            category = "PUA.SuspiciousVersionInfo"
    detection = f"Motif:{category}" if category else ""

    result.score = score
    result.verdict = verdict
    result.category = category
    result.detection = detection
    result.reasons = reasons
    result.pup = {
        "strings": pup_strings,
        "placeholder": placeholder,
        "installer_context": installer_ctx,
        "browser_context": browser_ctx,
        "components": components,
    }
    if measure:
        result.elapsed_ms = (time.perf_counter() - started) * 1000.0
    return result


# 兼容不同调用习惯的别名
scan_modern = analyze


def combine_with_engine(
    engine_score: float,
    engine_verdict: str,
    modern: ModernResult,
    *,
    malicious_threshold: float = MALICIOUS_SCORE,
    suspicious_threshold: float = SUSPICIOUS_SCORE,
) -> dict[str, Any]:
    """把现代层结果与现有引擎判定合并（并集，只升不降）。

    规则：``score = max(engine_score, modern.score)``；判定按同一阈值重算。
    这样现代层只能补充证据，永远不会把引擎已判的恶意/可疑降级；引擎 ERROR
    状态原样保留（由调用方决定是否用现代层覆盖）。
    """
    modern_score = float(modern.score)
    combined = max(float(engine_score or 0.0), modern_score)
    if engine_verdict == "error":
        verdict = "error"
    elif combined >= malicious_threshold:
        verdict = "malicious"
    elif combined >= suspicious_threshold:
        verdict = "suspicious"
    else:
        verdict = "clean"
    detection = modern.detection if modern_score > float(engine_score or 0.0) and modern.detection else ""
    return {
        "score": round(combined, 4),
        "verdict": verdict,
        "modern_score": round(modern_score, 4),
        "engine_score": round(float(engine_score or 0.0), 4),
        "detection": detection,
        "raised_by_modern": modern_score > float(engine_score or 0.0) and modern.verdict != "clean",
    }
