"""BIOS/UEFI 启动链 + MBR/GPT/VBR 引导区只读巡检与基线保护。

设计目标：
- 启动区解析（MBR 分区表、GPT 主/备头与分区表 CRC、VBR BPB 与引导代码熵、
  嵌入 PE 检测）全部在 Rust 核心完成；缺少新 DLL 时保留语义一致的 Python 回退。
- 只读：不写物理磁盘、不改固件变量/BCD/启动配置。物理磁盘读取需要管理员权限，
  普通权限会如实标注“未读取物理磁盘”，仍会巡检固件配置、启动链文件与已有基线。
- BIOS/引导保护：检查 UEFI Secure Boot、TestSigning、NOINTEGRITYCHECKS、内核调试、
  VBS/HVCI/LSA PPL，验证 bootmgr/bootmgfw/winload/ci/ntoskrnl 等启动链文件签名，
  并将 BIOS 标识、启动链文件哈希、MBR/GPT/VBR 哈希保存为基线；后续巡检发现变化
  生成高危告警（BIOS 更新、系统更新或恶意篡改均需人工确认）。
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import math
import os
import struct
import sys
import time
import zlib
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from .. import rust_core
from ..config import DATA_DIR

SCHEMA = 1
BOOT_SCHEMA = 1
HIGH_ENTROPY_THRESHOLD = 7.2
MAX_HISTORY = 100

SEVERITY_SCORE = {"critical": 100, "high": 80, "medium": 55, "low": 25, "invalid": 0, "none": 0}
_SEVERITY_RANK = {"critical": 5, "high": 4, "invalid": 4, "medium": 3, "low": 2, "none": 0}
_ANOMALY_RISK = {"critical": 60, "high": 40, "medium": 15, "low": 5}

KIND_LABELS = {
    "firmware_secure_boot": "安全启动 (Secure Boot)",
    "firmware_mode": "固件启动模式",
    "firmware_test_signing": "内核测试签名",
    "firmware_integrity": "内核完整性检查",
    "firmware_debug": "内核调试启动",
    "firmware_vbs": "虚拟化安全 (VBS)",
    "firmware_hvci": "内存完整性 (HVCI)",
    "firmware_lsa": "LSA 保护",
    "boot_file": "启动链文件",
    "boot_files": "启动链完整性",
    "mbr": "MBR 主引导记录",
    "gpt": "GPT 分区表",
    "vbr": "VBR 卷引导扇区",
    "baseline": "引导区基线变更",
}

BOOT_FILE_CANDIDATES: tuple[dict[str, Any], ...] = (
    {"label": "bootmgfw.efi", "rel": r"Boot\EFI\bootmgfw.efi", "root": "windows",
     "role": "UEFI 启动管理器", "verify": True, "firmware": "uefi"},
    {"label": "bootmgr", "rel": r"Boot\PCAT\bootmgr", "root": "windows",
     "role": "BIOS 启动管理器", "verify": True, "firmware": "bios"},
    {"label": "winload.efi", "rel": r"System32\winload.efi", "root": "windows",
     "role": "UEFI OS 加载器", "verify": True, "firmware": "uefi"},
    {"label": "winload.exe", "rel": r"System32\winload.exe", "root": "windows",
     "role": "BIOS OS 加载器", "verify": True, "firmware": "bios"},
    {"label": "winresume.efi", "rel": r"System32\winresume.efi", "root": "windows",
     "role": "UEFI 恢复加载器", "verify": True, "firmware": "uefi"},
    {"label": "winresume.exe", "rel": r"System32\winresume.exe", "root": "windows",
     "role": "BIOS 恢复加载器", "verify": True, "firmware": "bios"},
    {"label": "ci.dll", "rel": r"System32\ci.dll", "root": "windows",
     "role": "代码完整性模块", "verify": True, "firmware": "any"},
    {"label": "bootvid.dll", "rel": r"System32\bootvid.dll", "root": "windows",
     "role": "启动视频驱动", "verify": True, "firmware": "any"},
    {"label": "ntoskrnl.exe", "rel": r"System32\ntoskrnl.exe", "root": "windows",
     "role": "Windows 内核", "verify": True, "firmware": "any"},
    {"label": "hal.dll", "rel": r"System32\hal.dll", "root": "windows",
     "role": "硬件抽象层", "verify": True, "firmware": "any"},
    {"label": "BCD (EFI)", "rel": r"EFI\Microsoft\Boot\BCD", "root": "drive",
     "role": "UEFI 启动配置存储", "verify": False, "firmware": "uefi"},
    {"label": "BCD (BIOS)", "rel": r"Boot\BCD", "root": "drive",
     "role": "BIOS 启动配置存储", "verify": False, "firmware": "bios"},
)

# ---------------------------------------------------------------- small helpers


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    number = _as_int(value)
    return bool(number) if number is not None else None


def _b64(data: bytes) -> str:
    return base64.b64encode(bytes(data or b"")).decode("ascii")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = float(len(data))
    value = 0.0
    for count in counts:
        if count:
            p = count / length
            value -= p * math.log2(p)
    return round(value, 4)


_ESP_TYPE_GUID = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"


def _gpt_guid(raw: bytes) -> str:
    if len(raw) < 16:
        return ""
    d1, d2, d3 = struct.unpack_from("<IHH", raw, 0)
    tail = raw[8:16]
    return (f"{d1:08X}-{d2:04X}-{d3:04X}-"
            f"{tail[0]:02X}{tail[1]:02X}-{tail[2]:02X}{tail[3]:02X}{tail[4]:02X}{tail[5]:02X}{tail[6]:02X}{tail[7]:02X}")


def _find_embedded_pe(data: bytes, limit: int = 64 * 1024) -> list[int]:
    scan_len = min(len(data), limit)
    offsets: list[int] = []
    if scan_len < 0x40:
        return offsets
    i = 0
    while i + 0x40 <= scan_len:
        if data[i] == 0x4D and data[i + 1] == 0x5A:
            lfanew = struct.unpack_from("<I", data, i + 0x3C)[0]
            if 0x40 <= lfanew <= 4096:
                pe = i + lfanew
                if pe + 4 <= len(data) and data[pe:pe + 4] == b"PE\0\0":
                    offsets.append(i)
                    if len(offsets) >= 4:
                        break
                    i += 2
                    continue
        i += 1
    return offsets


def _mbr_type_name(part_type: int) -> str:
    return {
        0x00: "empty", 0x01: "FAT12", 0x04: "FAT16", 0x06: "FAT16", 0x0E: "FAT16",
        0x07: "NTFS/exFAT", 0x0B: "FAT32", 0x0C: "FAT32", 0x27: "Windows RE",
        0x82: "Linux swap", 0x83: "Linux", 0xEE: "GPT protective", 0xEF: "EFI System",
        0xFD: "Linux LVM", 0xAF: "HFS+",
    }.get(part_type, f"0x{part_type:02X}")


def _py_anomaly(code: str, severity: str, message: str) -> dict[str, Any]:
    return {"code": code, "severity": severity, "message": message}


def _push_unique(out: list[dict[str, Any]], anomaly: dict[str, Any]) -> None:
    if not any(item.get("code") == anomaly.get("code") for item in out):
        out.append(anomaly)


# ---------------------------------------------------------- Python fallback core


def _py_analyze_mbr(data: bytes, sector_size: int, disk_size: int | None) -> dict[str, Any]:
    report: dict[str, Any] = {
        "present": False, "size": 0, "signature_valid": False, "sha256": "",
        "boot_code_sha256": "", "boot_code_entropy": 0.0, "boot_code_nonzero": 0,
        "disk_signature": "", "embedded_pe": False, "embedded_pe_offsets": [],
        "primary_gpt_protective": False, "hybrid_mbr": False,
        "partitions": [], "anomalies": [],
    }
    if not data:
        return report
    report["present"] = True
    report["size"] = len(data)
    report["sha256"] = _sha256(data)
    head = data[:512]
    report["signature_valid"] = len(head) >= 512 and head[510] == 0x55 and head[511] == 0xAA
    code = data[:440]
    report["boot_code_sha256"] = _sha256(code)
    report["boot_code_nonzero"] = sum(1 for b in code if b != 0)
    report["boot_code_entropy"] = _entropy(code)
    anomalies = report["anomalies"]
    if len(data) < 512:
        _push_unique(anomalies, _py_anomaly(
            "mbr.truncated", "high", f"MBR 数据仅 {len(data)} 字节，不足 512 字节"))
        return report
    if len(data) >= 444:
        report["disk_signature"] = f"0x{struct.unpack_from('<I', data, 440)[0]:08X}"
    pe_offsets = _find_embedded_pe(data)
    if pe_offsets:
        report["embedded_pe"] = True
        report["embedded_pe_offsets"] = pe_offsets
        _push_unique(anomalies, _py_anomaly(
            "mbr.embedded_pe", "high", f"MBR 区域内发现嵌入的 PE 映像（偏移 {pe_offsets[0]}）"))
    all_zero = all(b == 0 for b in head)
    if all_zero:
        _push_unique(anomalies, _py_anomaly(
            "mbr.empty_disk", "medium", "磁盘前 512 字节全为零：未初始化/空盘或引导区被清空"))
    elif not report["signature_valid"]:
        _push_unique(anomalies, _py_anomaly(
            "mbr.invalid_signature", "high",
            "MBR 缺少 0x55AA 引导签名，引导区可能损坏或被非标准引导代码覆盖"))
    if report["signature_valid"]:
        if report["boot_code_nonzero"] == 0:
            _push_unique(anomalies, _py_anomaly(
                "mbr.boot_code_empty", "medium",
                "MBR 引导代码区（前 440 字节）全为零，只剩分区表与引导签名"))
        elif report["boot_code_entropy"] > HIGH_ENTROPY_THRESHOLD and report["boot_code_nonzero"] > 64:
            _push_unique(anomalies, _py_anomaly(
                "mbr.high_entropy_boot_code", "high",
                f"MBR 引导代码熵值 {report['boot_code_entropy']:.2f} 偏高，可能经过加密/压缩或为未知引导器"))

    active = protective = non_protective = 0
    intervals: list[tuple[int, int, int]] = []
    for index in range(4):
        base = 446 + index * 16
        boot_flag = data[base]
        part_type = data[base + 4]
        start_lba, sectors = struct.unpack_from("<II", data, base + 8)
        empty = part_type == 0 and start_lba == 0 and sectors == 0
        bootable = boot_flag == 0x80
        protective_gpt = part_type == 0xEE
        malformed = False
        if boot_flag not in (0x00, 0x80):
            malformed = True
            _push_unique(anomalies, _py_anomaly(
                "mbr.invalid_boot_flag", "high",
                f"分区 {index} 活动标志为 0x{boot_flag:02X}，不是 0x00/0x80"))
        if part_type != 0 and sectors == 0:
            malformed = True
            _push_unique(anomalies, _py_anomaly(
                "mbr.partition_malformed", "medium",
                f"分区 {index} 有类型 0x{part_type:02X} 但扇区数为 0"))
        elif part_type == 0 and (start_lba != 0 or sectors != 0):
            malformed = True
            _push_unique(anomalies, _py_anomaly(
                "mbr.partition_malformed", "medium",
                f"分区 {index} 类型为空但起始/扇区字段非零"))
        elif part_type != 0 and not protective_gpt and start_lba == 0 and sectors != 0:
            malformed = True
            _push_unique(anomalies, _py_anomaly(
                "mbr.partition_malformed", "medium",
                f"分区 {index} 起始 LBA 为 0，覆盖 MBR 自身"))
        if not empty and not protective_gpt and not malformed:
            if disk_size:
                end_bytes = (start_lba + sectors) * sector_size
                if end_bytes > disk_size:
                    _push_unique(anomalies, _py_anomaly(
                        "mbr.partition_out_of_range", "high",
                        f"分区 {index} 超出磁盘末尾（结束于 {end_bytes} 字节，磁盘 {disk_size} 字节）"))
            intervals.append((start_lba, start_lba + sectors, index))
        if not empty and not protective_gpt:
            non_protective += 1
            if bootable:
                active += 1
        if protective_gpt:
            protective += 1
        report["partitions"].append({
            "index": index, "boot_flag": boot_flag, "bootable": bootable,
            "part_type": part_type, "type_name": _mbr_type_name(part_type),
            "start_lba": start_lba, "sectors": sectors, "empty": empty,
            "protective_gpt": protective_gpt, "malformed": malformed,
        })
    intervals.sort(key=lambda item: item[0])
    for prev, nxt in zip(intervals, intervals[1:]):
        if nxt[0] < prev[1]:
            _push_unique(anomalies, _py_anomaly(
                "mbr.partition_overlap", "high",
                f"分区 {prev[2]} 与分区 {nxt[2]} 的 LBA 区间重叠"))
            break
    if active > 1:
        _push_unique(anomalies, _py_anomaly(
            "mbr.multiple_active_partitions", "medium", f"有 {active} 个分区标记为活动分区（0x80）"))
    if protective > 0:
        report["primary_gpt_protective"] = True
        if non_protective > 0:
            report["hybrid_mbr"] = True
            _push_unique(anomalies, _py_anomaly(
                "mbr.hybrid_protective", "medium",
                "保护性 GPT 分区（0xEE）与普通分区并存（Hybrid MBR），需确认是否为可信分区工具创建"))
    return report


def _py_parse_gpt_side(buf: bytes, sector_size: int, disk_size: int | None, role: str) -> dict[str, Any]:
    side: dict[str, Any] = {
        "present": bool(buf), "valid": False, "signature_ok": False,
        "header_crc_ok": False, "entries_crc_ok": None, "entries_checked": False,
        "header": None, "entries": [], "entry_digest": "", "anomalies": [],
    }
    anomalies = side["anomalies"]
    if not buf:
        return side
    ss = sector_size
    if len(buf) < 92:
        _push_unique(anomalies, _py_anomaly(
            f"gpt.{role}_truncated", "high", f"GPT {role} 数据仅 {len(buf)} 字节，不足头部最小长度 92 字节"))
        return side
    if role == "backup":
        if len(buf) >= ss and buf[len(buf) - ss:len(buf) - ss + 8] == b"EFI PART":
            header_off = len(buf) - ss
        elif buf[:8] == b"EFI PART":
            header_off = 0
        else:
            header_off = len(buf) - min(ss, len(buf))
    else:
        header_off = 0
    if header_off + 92 > len(buf) or buf[header_off:header_off + 8] != b"EFI PART":
        _push_unique(anomalies, _py_anomaly(
            f"gpt.{role}_signature_invalid", "high", f"GPT {role} 头部缺少 EFI PART 签名"))
        return side
    side["signature_ok"] = True
    h = buf[header_off:]
    revision, header_size, stored_crc = struct.unpack_from("<III", h, 8)
    if header_size < 92 or header_size > ss or header_size > len(h):
        side["header"] = {"revision": revision, "header_size": header_size}
        _push_unique(anomalies, _py_anomaly(
            "gpt.invalid_header_size", "high",
            f"GPT {role} 头部长度 {header_size} 非法（应为 92..={ss}）"))
        return side
    crc_buf = bytearray(h[:header_size])
    crc_buf[16:20] = b"\0\0\0\0"
    computed_crc = zlib.crc32(bytes(crc_buf)) & 0xFFFFFFFF
    header_crc_ok = computed_crc == stored_crc
    side["header_crc_ok"] = header_crc_ok
    if not header_crc_ok:
        _push_unique(anomalies, _py_anomaly(
            f"gpt.{role}_header_crc_mismatch", "high",
            f"GPT {role} 头部 CRC32 不匹配（存储 0x{stored_crc:08X}，计算 0x{computed_crc:08X}）"))
    current_lba, backup_lba, first_usable, last_usable = struct.unpack_from("<QQQQ", h, 24)
    disk_guid = _gpt_guid(h[56:72])
    entries_lba = struct.unpack_from("<Q", h, 72)[0]
    entry_count, entry_size, entries_crc = struct.unpack_from("<III", h, 80)
    side["header"] = {
        "revision": revision, "header_size": header_size, "current_lba": current_lba,
        "backup_lba": backup_lba, "first_usable": first_usable, "last_usable": last_usable,
        "disk_guid": disk_guid, "entry_count": entry_count, "entry_size": entry_size,
        "entries_crc": entries_crc,
    }
    structural_ok = True
    if revision != 0x00010000:
        _push_unique(anomalies, _py_anomaly(
            "gpt.unusual_revision", "low", f"GPT {role} 修订版本为 0x{revision:08X}（常见为 0x00010000）"))
    if role == "primary" and current_lba != 1:
        structural_ok = False
        _push_unique(anomalies, _py_anomaly(
            "gpt.invalid_current_lba", "high", f"GPT 主头部 CurrentLBA={current_lba}，应为 1"))
    elif role == "backup" and current_lba <= 1:
        structural_ok = False
        _push_unique(anomalies, _py_anomaly(
            "gpt.invalid_current_lba", "high", f"GPT 备份头部 CurrentLBA={current_lba} 非法"))
    if backup_lba == current_lba:
        structural_ok = False
        _push_unique(anomalies, _py_anomaly(
            "gpt.invalid_backup_lba", "high",
            f"GPT {role} 头部 AlternateLBA 与 CurrentLBA 相同（{current_lba}）"))
    if first_usable == 0 or first_usable > last_usable:
        structural_ok = False
        _push_unique(anomalies, _py_anomaly(
            "gpt.invalid_usable_range", "high",
            f"GPT {role} 可用 LBA 范围无效（{first_usable}..={last_usable}）"))
    if disk_size:
        total_sectors = disk_size // ss
        if last_usable >= total_sectors:
            structural_ok = False
            _push_unique(anomalies, _py_anomaly(
                "gpt.usable_range_out_of_disk", "high",
                f"GPT {role} LastUsableLBA={last_usable} 超出磁盘扇区数 {total_sectors}"))
        if role == "primary" and backup_lba >= total_sectors:
            structural_ok = False
            _push_unique(anomalies, _py_anomaly(
                "gpt.backup_lba_out_of_disk", "high",
                f"GPT 主头部 AlternateLBA={backup_lba} 超出磁盘扇区数 {total_sectors}"))
    entry_math_ok = entry_size >= 128 and entry_size <= 4096 and (entry_size & (entry_size - 1)) == 0 \
        and 0 < entry_count <= 4096
    if entry_size < 128 or entry_size > 4096 or (entry_size & (entry_size - 1)) != 0:
        structural_ok = False
        _push_unique(anomalies, _py_anomaly(
            "gpt.invalid_entry_size", "high", f"GPT {role} 分区表项大小 {entry_size} 非法"))
    if entry_count == 0 or entry_count > 4096:
        structural_ok = False
        _push_unique(anomalies, _py_anomaly(
            "gpt.invalid_entry_count", "high", f"GPT {role} 分区表项数量 {entry_count} 非法"))
    if entries_lba == 0:
        structural_ok = False
        _push_unique(anomalies, _py_anomaly(
            "gpt.invalid_entries_lba", "high", f"GPT {role} PartitionEntryLBA 为 0"))
    side["valid"] = bool(side["signature_ok"] and header_crc_ok and structural_ok)
    if not entry_math_ok:
        return side
    entries_total = entry_count * entry_size
    entries_off: int | None = None
    if role == "primary":
        if entries_lba >= 1:
            candidate = (entries_lba - 1) * ss
            if candidate + entries_total <= len(buf):
                entries_off = candidate
    else:
        sectors_read = len(buf) // ss
        if sectors_read and current_lba + 1 >= sectors_read:
            buffer_start_lba = current_lba + 1 - sectors_read
            if entries_lba >= buffer_start_lba:
                candidate = (entries_lba - buffer_start_lba) * ss
                if candidate + entries_total <= len(buf):
                    entries_off = candidate
    if entries_off is not None:
        side["entries_checked"] = True
        entries_bytes = buf[entries_off:entries_off + entries_total]
        computed = zlib.crc32(entries_bytes) & 0xFFFFFFFF
        ok = computed == entries_crc
        side["entries_crc_ok"] = ok
        if not ok:
            side["valid"] = False
            _push_unique(anomalies, _py_anomaly(
                f"gpt.{role}_entries_crc_mismatch", "high",
                f"GPT {role} 分区表 CRC32 不匹配（存储 0x{entries_crc:08X}，计算 0x{computed:08X}）"))
        side["entry_digest"] = _sha256(entries_bytes)
        total_sectors = disk_size // ss if disk_size else None
        intervals: list[tuple[int, int, int]] = []
        for i in range(entry_count):
            base = entries_off + i * entry_size
            if base + 128 > len(buf):
                break
            type_guid = buf[base:base + 16]
            if not any(type_guid):
                continue
            unique_guid = buf[base + 16:base + 32]
            first_lba, last_lba, attributes = struct.unpack_from("<QQQ", buf, base + 32)
            name_len = min(72, max(0, entry_size - 56))
            name_raw = buf[base + 56:base + 56 + name_len]
            chars: list[int] = []
            for pos in range(0, len(name_raw) - 1, 2):
                code = struct.unpack_from("<H", name_raw, pos)[0]
                if code == 0:
                    break
                chars.append(code)
            name = b"".join(struct.pack("<H", c) for c in chars).decode("utf-16le", "replace")
            if first_lba == 0 or last_lba < first_lba:
                _push_unique(anomalies, _py_anomaly(
                    f"gpt.{role}_partition_invalid_range", "high",
                    f"GPT 分区 {i} 的 LBA 范围无效（first={first_lba}, last={last_lba}）"))
            else:
                if first_usable > 0 and (first_lba < first_usable or last_lba > last_usable):
                    _push_unique(anomalies, _py_anomaly(
                        "gpt.partition_out_of_usable_range", "high",
                        f"GPT 分区 {i} 超出可用 LBA 范围 {first_usable}..={last_usable}"))
                if total_sectors is not None and last_lba >= total_sectors:
                    _push_unique(anomalies, _py_anomaly(
                        "gpt.partition_out_of_disk", "high",
                        f"GPT 分区 {i} 超出磁盘末尾（last={last_lba}, 磁盘扇区数={total_sectors}）"))
                intervals.append((first_lba, last_lba, i))
            size_bytes = (last_lba - first_lba + 1) * ss if last_lba >= first_lba else 0
            side["entries"].append({
                "index": i, "type_guid": _gpt_guid(type_guid),
                "unique_guid": _gpt_guid(unique_guid), "first_lba": first_lba,
                "last_lba": last_lba, "attributes": attributes, "name": name,
                "size_bytes": size_bytes,
            })
        intervals.sort(key=lambda item: item[0])
        for prev, nxt in zip(intervals, intervals[1:]):
            if nxt[0] <= prev[1]:
                _push_unique(anomalies, _py_anomaly(
                    "gpt.partition_overlap", "high", f"GPT 分区 {prev[2]} 与分区 {nxt[2]} 重叠"))
                break
    return side


def _py_analyze_gpt(primary: bytes | None, backup: bytes | None, sector_size: int,
                    disk_size: int | None, protective_mbr: bool) -> dict[str, Any]:
    report: dict[str, Any] = {
        "present": False, "checked": False, "valid": False,
        "primary_present": False, "primary_valid": False,
        "backup_present": False, "backup_checked": False, "backup_valid": None,
        "backup_matches": None, "signature_ok": False, "header_crc_ok": False,
        "entries_crc_ok": None, "entries_checked": False, "disk_guid": "",
        "first_usable_lba": 0, "last_usable_lba": 0, "entry_count": 0,
        "entry_size": 0, "partitions": [], "esp_present": False,
        "esp_partitions": [], "anomalies": [],
    }
    primary = primary or b""
    backup = backup or b""
    if not primary and not backup:
        return report
    report.update(present=True, checked=True, primary_present=bool(primary),
                  backup_present=bool(backup), backup_checked=bool(backup))
    p_side = _py_parse_gpt_side(primary, sector_size, disk_size, "primary") if primary else None
    b_side = _py_parse_gpt_side(backup, sector_size, disk_size, "backup") if backup else None
    report["primary_valid"] = bool(p_side and p_side["valid"])
    report["backup_valid"] = b_side["valid"] if b_side else None
    anomalies = report["anomalies"]
    for side in (p_side, b_side):
        if side:
            for anomaly in side["anomalies"]:
                _push_unique(anomalies, anomaly)
    chosen = p_side if (p_side and p_side["valid"]) else (
        b_side if (b_side and b_side["valid"]) else (p_side or b_side))
    if p_side and b_side:
        if p_side["valid"] and b_side["valid"]:
            ph, bh = p_side["header"], b_side["header"]
            matches = (
                ph["disk_guid"] == bh["disk_guid"]
                and ph["first_usable"] == bh["first_usable"]
                and ph["last_usable"] == bh["last_usable"]
                and ph["entry_count"] == bh["entry_count"]
                and ph["entry_size"] == bh["entry_size"]
                and ph["entries_crc"] == bh["entries_crc"]
                and ph["backup_lba"] == bh["current_lba"]
                and bh["backup_lba"] == ph["current_lba"]
            )
            if matches and p_side["entries_checked"] and b_side["entries_checked"]:
                matches = p_side["entry_digest"] == b_side["entry_digest"]
            report["backup_matches"] = matches
            if not matches:
                _push_unique(anomalies, _py_anomaly(
                    "gpt.backup_mismatch", "high",
                    "GPT 主头部/分区表与备份头部/分区表不一致（主备不同步或备份被篡改）"))
        elif p_side["valid"] != b_side["valid"]:
            report["backup_matches"] = False
    if report["primary_present"] and not report["primary_valid"]:
        _push_unique(anomalies, _py_anomaly(
            "gpt.primary_invalid", "high", "GPT 主头部/分区表校验失败，已尝试使用备份表"))
    if report["backup_present"] and report["backup_valid"] is False:
        _push_unique(anomalies, _py_anomaly(
            "gpt.backup_invalid", "high", "GPT 备份头部/分区表校验失败"))
    if chosen:
        h = chosen["header"]
        if h:
            report.update(
                signature_ok=chosen["signature_ok"], header_crc_ok=chosen["header_crc_ok"],
                entries_crc_ok=chosen["entries_crc_ok"],
                entries_checked=chosen["entries_checked"],
                disk_guid=h.get("disk_guid", ""),
                first_usable_lba=h.get("first_usable", 0),
                last_usable_lba=h.get("last_usable", 0),
                entry_count=h.get("entry_count", 0),
                entry_size=h.get("entry_size", 0),
                partitions=list(chosen["entries"]),
            )
            report["esp_partitions"] = [
                p["index"] for p in report["partitions"]
                if str(p.get("type_guid") or "").upper() == _ESP_TYPE_GUID
            ]
            report["esp_present"] = bool(report["esp_partitions"])
    if p_side and b_side:
        report["valid"] = bool(p_side["valid"] and b_side["valid"]
                               and report["backup_matches"] is not False)
    elif p_side:
        report["valid"] = p_side["valid"]
    elif b_side:
        report["valid"] = b_side["valid"]
    if report["valid"] and not protective_mbr:
        _push_unique(anomalies, _py_anomaly(
            "gpt.protective_mbr_missing", "medium", "存在有效 GPT，但 MBR 中没有 0xEE 保护性分区项"))
    if report["valid"] and report["entry_count"] > 0 and not report["partitions"]:
        _push_unique(anomalies, _py_anomaly(
            "gpt.no_partitions", "medium", "GPT 分区表有效但没有任何分区项"))
    return report


def _vbr_code_bytes(data: bytes, filesystem: str) -> bytes:
    end = min(len(data), 510)
    if end == 0:
        return b""
    if filesystem in ("BitLocker", "unknown"):
        return data[:end]
    code_start, code_tail = {
        "NTFS": (11, 84), "FAT32": (11, 90), "FAT12": (11, 62), "FAT16": (11, 62),
        "exFAT": (11, 120), "ReFS": (11, 90),
    }.get(filesystem, (11, 90))
    out = bytearray()
    out.extend(data[:min(code_start, end)])
    if code_tail < end:
        out.extend(data[code_tail:end])
    return bytes(out)


def _py_analyze_vbr(name: str, data: bytes) -> dict[str, Any]:
    report: dict[str, Any] = {
        "name": name, "present": False, "size": 0, "signature_valid": False,
        "jump_valid": False, "filesystem": "empty", "bytes_per_sector": 0,
        "sectors_per_cluster": 0, "total_sectors": 0, "sha256": "",
        "boot_code_entropy": 0.0, "embedded_pe": False, "anomalies": [],
    }
    if not data:
        return report
    report.update(present=True, size=len(data), sha256=_sha256(data))
    anomalies = report["anomalies"]
    if len(data) < 512:
        _push_unique(anomalies, _py_anomaly(
            "vbr.truncated", "high", f"{name} 引导扇区仅 {len(data)} 字节，不足 512 字节"))
        return report
    sector = data[:512]
    report["signature_valid"] = sector[510] == 0x55 and sector[511] == 0xAA
    report["jump_valid"] = sector[0] in (0xEB, 0xE9)
    all_zero = all(b == 0 for b in sector[:510])
    if all_zero:
        _push_unique(anomalies, _py_anomaly(
            "vbr.empty_boot_sector", "high", f"{name} 引导扇区前 510 字节全为零（未格式化或引导区被清空）"))
    else:
        if not report["signature_valid"]:
            _push_unique(anomalies, _py_anomaly(
                "vbr.invalid_signature", "high", f"{name} 引导扇区缺少 0x55AA 签名"))
        if not report["jump_valid"]:
            _push_unique(anomalies, _py_anomaly(
                "vbr.invalid_jump", "high",
                f"{name} 引导扇区起始字节为 0x{sector[0]:02X}，不是有效的跳转指令"))
    oem = sector[3:11]
    if oem == b"NTFS    ":
        fs = "NTFS"
    elif oem == b"EXFAT   ":
        fs = "exFAT"
    elif oem == b"-FVE-FS-":
        fs = "BitLocker"
    elif oem == b"ReFS    ":
        fs = "ReFS"
    elif sector[82:90] == b"FAT32   ":
        fs = "FAT32"
    elif sector[54:62] == b"FAT12   ":
        fs = "FAT12"
    elif sector[54:62] == b"FAT16   ":
        fs = "FAT16"
    elif sector[54:59] == b"FAT  ":
        fs = "FAT"
    else:
        fs = "unknown"
    report["filesystem"] = fs
    if not all_zero:
        if fs == "NTFS":
            bps = struct.unpack_from("<H", sector, 11)[0]
            spc = sector[13]
            report.update(bytes_per_sector=bps, sectors_per_cluster=spc,
                          total_sectors=struct.unpack_from("<Q", sector, 40)[0])
            ok = (512 <= bps <= 4096 and (bps & (bps - 1)) == 0 and spc > 0
                  and (spc & (spc - 1)) == 0 and spc <= 128 and report["total_sectors"] > 0)
            if not ok:
                _push_unique(anomalies, _py_anomaly(
                    "vbr.invalid_bpb", "high",
                    f"{name} NTFS BPB 参数异常（bytes/sector={bps}, sectors/cluster={spc}, reserved={struct.unpack_from('<H', sector, 14)[0]}）"))
        elif fs in ("FAT12", "FAT16", "FAT", "FAT32"):
            bps = struct.unpack_from("<H", sector, 11)[0]
            spc = sector[13]
            reserved = struct.unpack_from("<H", sector, 14)[0]
            fats = sector[16]
            total16 = struct.unpack_from("<H", sector, 19)[0]
            total32 = struct.unpack_from("<I", sector, 32)[0]
            total = total16 if total16 else total32
            report.update(bytes_per_sector=bps, sectors_per_cluster=spc, total_sectors=total)
            ok = (512 <= bps <= 4096 and (bps & (bps - 1)) == 0 and spc > 0
                  and (spc & (spc - 1)) == 0 and spc <= 128 and reserved > 0
                  and fats > 0 and total > 0)
            if not ok:
                _push_unique(anomalies, _py_anomaly(
                    "vbr.invalid_bpb", "high",
                    f"{name} {fs} BPB 参数异常（bytes/sector={bps}, sectors/cluster={spc}, reserved={reserved}, fats={fats}）"))
        elif fs == "exFAT":
            bps_shift, spc_shift = sector[108], sector[109]
            total = struct.unpack_from("<Q", sector, 72)[0]
            report["total_sectors"] = total
            if 9 <= bps_shift <= 12:
                report["bytes_per_sector"] = 1 << bps_shift
            if spc_shift <= 25:
                report["sectors_per_cluster"] = 1 << spc_shift
            if not (9 <= bps_shift <= 12 and spc_shift <= 25 and total > 0):
                _push_unique(anomalies, _py_anomaly(
                    "vbr.invalid_bpb", "high",
                    f"{name} exFAT BPB 参数异常（bps_shift={bps_shift}, spc_shift={spc_shift}）"))
        elif fs in ("BitLocker", "ReFS"):
            pass
        else:
            _push_unique(anomalies, _py_anomaly(
                "vbr.unknown_filesystem", "medium",
                f"{name} 引导扇区文件系统标识未知（{oem.hex()}）"))
    code = _vbr_code_bytes(sector, fs)
    report["boot_code_entropy"] = _entropy(code)
    if (fs != "BitLocker" and report["signature_valid"] and len(code) > 64
            and sum(1 for b in code if b != 0) > 64
            and report["boot_code_entropy"] > HIGH_ENTROPY_THRESHOLD):
        _push_unique(anomalies, _py_anomaly(
            "vbr.high_entropy_boot_code", "high",
            f"{name} 引导代码熵值 {report['boot_code_entropy']:.2f} 偏高，可能被加密/压缩或为未知引导器"))
    pe_offsets = _find_embedded_pe(data)
    if pe_offsets:
        report["embedded_pe"] = True
        _push_unique(anomalies, _py_anomaly(
            "vbr.embedded_pe", "high", f"{name} 引导扇区发现嵌入的 PE 映像（偏移 {pe_offsets[0]}）"))
    return report


def _py_boot_analyze(*, mbr: bytes = b"", gpt_primary: bytes | None = None,
                     gpt_backup: bytes | None = None, vbrs: list[dict[str, Any]] | None = None,
                     sector_size: int = 512, disk_size: int | None = None) -> dict[str, Any]:
    if sector_size not in (512, 1024, 2048, 4096):
        raise ValueError("sector_size 只支持 512/1024/2048/4096")
    mbr_report = _py_analyze_mbr(mbr or b"", sector_size, disk_size)
    gpt_report = _py_analyze_gpt(gpt_primary, gpt_backup, sector_size, disk_size,
                                 mbr_report["primary_gpt_protective"])
    vbr_reports = [_py_analyze_vbr(str((item or {}).get("name") or "volume"),
                                   bytes((item or {}).get("data") or b""))
                   for item in (vbrs or [])]
    anomalies: list[dict[str, Any]] = []
    for anomaly in mbr_report["anomalies"] + gpt_report["anomalies"]:
        _push_unique(anomalies, anomaly)
    for vbr in vbr_reports:
        for anomaly in vbr["anomalies"]:
            _push_unique(anomalies, _py_anomaly(
                anomaly["code"], anomaly["severity"], f"{vbr['name']}：{anomaly['message']}"))
    risk_score = min(100, sum(_ANOMALY_RISK.get(a["severity"], 0) for a in anomalies))
    has_critical = any(a["severity"] == "critical" for a in anomalies)
    verdict = "clean" if not anomalies else (
        "malicious" if has_critical or risk_score >= 60 else "suspicious")
    return {
        "ok": True, "engine": "python-fallback", "schema": BOOT_SCHEMA,
        "sector_size": sector_size, "disk_size": disk_size,
        "mbr": mbr_report, "gpt": gpt_report, "vbrs": vbr_reports,
        "anomalies": anomalies, "anomaly_count": len(anomalies),
        "risk_score": risk_score, "verdict": verdict,
    }


def analyze_boot_buffers(
    *,
    mbr: bytes = b"",
    gpt_primary: bytes | None = None,
    gpt_backup: bytes | None = None,
    vbrs: list[dict[str, Any]] | None = None,
    sector_size: int = 512,
    disk_size: int | None = None,
) -> dict[str, Any]:
    """Analyze supplied boot buffers with Rust (Python fallback on old core/DLL)."""
    if sector_size not in (512, 1024, 2048, 4096):
        raise ValueError("sector_size 只支持 512/1024/2048/4096")
    result = rust_core.boot_analyze(
        mbr=mbr, gpt_primary=gpt_primary, gpt_backup=gpt_backup,
        vbrs=vbrs, sector_size=sector_size, disk_size=disk_size)
    if isinstance(result, dict) and result.get("schema") == BOOT_SCHEMA \
            and result.get("engine") == "rust":
        return result
    return _py_boot_analyze(
        mbr=mbr, gpt_primary=gpt_primary, gpt_backup=gpt_backup,
        vbrs=vbrs, sector_size=sector_size, disk_size=disk_size)


# ------------------------------------------------------------- Windows live I/O


def _windows_kernel32() -> Any:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.SetFilePointerEx.argtypes = [
        ctypes.c_void_p, ctypes.c_int64, ctypes.c_void_p, ctypes.c_uint32,
    ]
    k32.SetFilePointerEx.restype = ctypes.c_int
    k32.ReadFile.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p,
    ]
    k32.ReadFile.restype = ctypes.c_int
    k32.DeviceIoControl.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
        ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p,
    ]
    k32.DeviceIoControl.restype = ctypes.c_int
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    k32.GetLogicalDrives.restype = ctypes.c_uint32
    k32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    k32.GetDriveTypeW.restype = ctypes.c_uint32
    return k32


def _win_read_at(k32: Any, handle: int, offset: int, length: int) -> bytes:
    if length <= 0 or offset < 0:
        return b""
    if not k32.SetFilePointerEx(handle, ctypes.c_int64(offset), None, 0):
        return b""
    chunks: list[bytes] = []
    remaining = length
    chunk_size = min(64 * 1024, max(1, remaining))
    buf = ctypes.create_string_buffer(chunk_size)
    while remaining > 0:
        to_read = min(chunk_size, remaining)
        got = ctypes.c_uint32(0)
        if not k32.ReadFile(handle, buf, to_read, ctypes.byref(got), None) or got.value == 0:
            break
        chunks.append(buf.raw[:got.value])
        remaining -= int(got.value)
        if got.value < to_read:
            break
    return b"".join(chunks)


def _win_open_read(k32: Any, path: str) -> tuple[int | None, int]:
    handle = k32.CreateFileW(path, 0x80000000, 7, None, 3, 0, None)
    invalid = ctypes.c_void_p(-1).value
    if not handle or handle == invalid:
        return None, ctypes.get_last_error()
    return int(handle), 0


def _mbr_has_protective(mbr: bytes) -> bool:
    if len(mbr) < 512:
        return False
    return any(mbr[446 + i * 16 + 4] == 0xEE for i in range(4))


def enumerate_live_boot(max_disks: int = 16) -> dict[str, Any]:
    """Read-only enumeration of physical disks (MBR/GPT) and fixed-volume VBRs."""
    result: dict[str, Any] = {"ok": True, "disks": [], "volumes": [], "notes": [],
                              "available": False}
    if sys.platform != "win32":
        result["notes"].append("非 Windows 平台：跳过物理磁盘读取")
        return result
    try:
        k32 = _windows_kernel32()
    except Exception as exc:  # noqa: BLE001
        result["notes"].append(f"无法加载 kernel32：{type(exc).__name__}: {exc}")
        return result
    denied = False
    for index in range(max(0, int(max_disks))):
        path = rf"\\.\PhysicalDrive{index}"
        handle, err = _win_open_read(k32, path)
        if handle is None:
            if err in (5, 32):
                denied = True
            continue
        try:
            disk_size = 0
            length_buf = ctypes.c_int64(0)
            returned = ctypes.c_uint32(0)
            if k32.DeviceIoControl(handle, 0x0007405C, None, 0,
                                   ctypes.byref(length_buf), 8,
                                   ctypes.byref(returned), None) and returned.value >= 8:
                disk_size = int(length_buf.value)
            geo = ctypes.create_string_buffer(64)
            sector_size = 512
            if k32.DeviceIoControl(handle, 0x000700A0, None, 0, geo, 64,
                                   ctypes.byref(returned), None) and returned.value >= 28:
                bps = struct.unpack_from("<I", geo.raw, 20)[0]
                if bps in (512, 1024, 2048, 4096):
                    sector_size = int(bps)
                geo_size = struct.unpack_from("<q", geo.raw, 24)[0]
                if disk_size <= 0 and geo_size > 0:
                    disk_size = int(geo_size)
            mbr = _win_read_at(k32, handle, 0, min(512, disk_size) if disk_size else 512)
            if len(mbr) < 512:
                continue
            primary = b""
            backup = b""
            if disk_size >= sector_size * 2:
                head = _win_read_at(k32, handle, sector_size, 8)
                if _mbr_has_protective(mbr) or head == b"EFI PART":
                    primary = _win_read_at(
                        k32, handle, sector_size, min(64 * 1024, disk_size - sector_size))
                    tail_len = min(64 * 1024, disk_size)
                    backup = _win_read_at(k32, handle, disk_size - tail_len, tail_len)
            result["disks"].append({
                "index": index, "path": path, "size_bytes": int(disk_size),
                "sector_size": int(sector_size), "mbr": mbr,
                "gpt_primary": primary, "gpt_backup": backup,
            })
            result["available"] = True
        finally:
            k32.CloseHandle(handle)
    if denied:
        result["notes"].append("读取物理磁盘需要管理员权限（部分磁盘返回拒绝访问）")
    if not result["disks"]:
        result["notes"].append("未能读取任何物理磁盘（通常需要以管理员身份运行）")

    mask = int(k32.GetLogicalDrives() or 0)
    vol_denied = False
    for bit in range(26):
        if not (mask & (1 << bit)):
            continue
        letter = chr(ord("A") + bit)
        root = f"{letter}:\\"
        if int(k32.GetDriveTypeW(root) or 0) != 3:
            continue
        handle, err = _win_open_read(k32, f"\\\\.\\{letter}:")
        if handle is None:
            if err in (5, 32):
                vol_denied = True
            continue
        try:
            data = _win_read_at(k32, handle, 0, 512)
            if len(data) == 512:
                result["volumes"].append({"name": f"{letter}:", "data": data})
        finally:
            k32.CloseHandle(handle)
    if vol_denied and not result["volumes"]:
        result["notes"].append("读取卷引导扇区需要管理员权限")
    return result


# --------------------------------------------------------------- live firmware


def _read_reg(path: str, name: str) -> Any:
    if sys.platform != "win32":
        return None
    try:
        import winreg

        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, access) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return value
    except Exception:  # noqa: BLE001
        return None


def _get_firmware_type_code() -> int:
    if sys.platform != "win32":
        return 0
    try:
        fw_type = ctypes.c_int(0)
        fn = ctypes.windll.kernel32.GetFirmwareType
        fn.argtypes = [ctypes.POINTER(ctypes.c_int)]
        fn.restype = ctypes.c_int
        if fn(ctypes.byref(fw_type)):
            return int(fw_type.value)
    except Exception:  # noqa: BLE001
        pass
    value = _as_int(_read_reg(r"SYSTEM\CurrentControlSet\Control", "PEFirmwareType"))
    return int(value) if value in (1, 2) else 0


def collect_firmware_state(system_root: str | None = None) -> dict[str, Any]:
    """Read BIOS/Secure Boot/boot-option/security-feature state (registry only)."""
    bios_keys = ("BIOSVendor", "BIOSVersion", "BIOSReleaseDate", "SystemManufacturer",
                 "SystemProductName", "SystemVersion", "BaseBoardManufacturer", "BIOSMajorRelease",
                 "BIOSMinorRelease")
    bios = {key: _read_reg(r"HARDWARE\DESCRIPTION\System\BIOS", key) for key in bios_keys}
    code = _get_firmware_type_code()
    firmware_type = {1: "bios", 2: "uefi"}.get(code, "unknown")
    secure_raw = _read_reg(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
                           "UEFISecureBootEnabled")
    secure_boot = _as_bool(secure_raw)
    start_options = str(_read_reg(r"SYSTEM\CurrentControlSet\Control", "SystemStartOptions") or "")
    tokens = [token.strip().strip(",") for token in start_options.upper().split()]
    tokens_set = set(tokens)
    testsigning = "TESTSIGNING" in start_options.upper()
    debug_boot = bool(tokens_set & {"DEBUG", "DEBUGPORT"} or
                      any(token.startswith("DEBUGPORT") for token in tokens_set))
    no_integrity = ("NOINTEGRITYCHECKS" in tokens_set
                    or "DISABLE_INTEGRITY_CHECKS" in tokens_set
                    or "DISABLE_INTEGRITY_CHECKS" in start_options.upper())
    vbs_raw = _read_reg(r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
                        "EnableVirtualizationBasedSecurity")
    hvci_raw = _read_reg(
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled")
    lsa_path = r"SYSTEM\CurrentControlSet\Control\Lsa"
    run_as_ppl = _as_int(_read_reg(lsa_path, "RunAsPPL"))
    run_as_ppl_boot = _as_int(_read_reg(lsa_path, "RunAsPPLBoot"))
    identity = {
        "bios_vendor": str(bios.get("BIOSVendor") or ""),
        "bios_version": str(bios.get("BIOSVersion") or ""),
        "bios_release_date": str(bios.get("BIOSReleaseDate") or ""),
        "system_manufacturer": str(bios.get("SystemManufacturer") or ""),
        "system_product": str(bios.get("SystemProductName") or ""),
        "system_version": str(bios.get("SystemVersion") or ""),
        "baseboard_manufacturer": str(bios.get("BaseBoardManufacturer") or ""),
    }
    return {
        "available": sys.platform == "win32" and any(identity.values()),
        "firmware_type": firmware_type,
        "firmware_type_code": code,
        "bios": {key: ("" if value is None else value) for key, value in bios.items()},
        "identity": identity,
        "secure_boot": secure_boot,
        "secure_boot_raw": secure_raw,
        "start_options": start_options,
        "testsigning": bool(testsigning),
        "debug_boot": bool(debug_boot),
        "no_integrity_checks": bool(no_integrity),
        "vbs_enabled": _as_bool(vbs_raw),
        "hvci_enabled": _as_bool(hvci_raw),
        "run_as_ppl": run_as_ppl,
        "run_as_ppl_boot": run_as_ppl_boot,
    }


# -------------------------------------------------------------- boot files check


def _boot_file_path(entry: dict[str, Any], system_root: Path) -> Path:
    if entry.get("root") == "drive":
        return system_root.parent / entry["rel"]
    return system_root / entry["rel"]


def collect_boot_files(system_root: str | None = None, *, verify: bool = True,
                       verifier: Callable[[str], dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    root = Path(system_root or os.environ.get("SystemRoot") or r"C:\Windows")
    out: list[dict[str, Any]] = []
    for entry in BOOT_FILE_CANDIDATES:
        path = _boot_file_path(entry, root)
        try:
            if not path.is_file():
                continue
            stat = path.stat()
        except OSError:
            continue
        sha = rust_core.sha256_file_hex(path)
        if not sha:
            try:
                sha = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                continue
        item: dict[str, Any] = {
            "label": entry["label"], "path": str(path), "role": entry["role"],
            "firmware": entry["firmware"], "size": int(stat.st_size), "sha256": sha,
            "verified": None, "signed": None, "verify_kind": "", "verify_error": "",
        }
        if verify and entry.get("verify"):
            try:
                fn = verifier
                if fn is None:
                    from ..trust.catalog import cached_verify

                    fn = cached_verify
                res = fn(str(path)) or {}
                item["verified"] = bool(res.get("verified"))
                item["signed"] = res.get("kind") in ("embedded", "catalog") or item["verified"]
                item["verify_kind"] = str(res.get("kind") or "")
                if not item["verified"]:
                    item["verify_error"] = str(res.get("error") or "")
            except Exception as exc:  # noqa: BLE001
                item["verified"] = False
                item["verify_error"] = f"{type(exc).__name__}: {exc}"
        out.append(item)
    return out


# ----------------------------------------------------------- finding row helpers


def _row(kind: str, name: str, location: str, value: Any, uri: str) -> dict[str, Any]:
    row = {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind),
        "name": name,
        "target": name,
        "location": str(location or ""),
        "value": "" if value is None else str(value),
        "issues": [],
        "codes": [],
        "reasons": [],
        "advice": "",
        "risk_reason": "",
        "severity": "none",
        "score": 0,
        "risky": False,
        "invalid": False,
        "uri": uri,
    }
    return row


def _mark(row: dict[str, Any], severity: str, issue: str, reason: str,
          advice: str = "") -> dict[str, Any]:
    row["severity"] = severity
    if issue:
        row["issues"].append(issue)
        row["codes"].append(issue)
    if reason and reason not in row["reasons"]:
        row["reasons"].append(reason)
    if severity not in ("none", "low") and not row["risk_reason"]:
        row["risk_reason"] = reason
    if advice:
        row["advice"] = advice
    return row


def _finish_row(row: dict[str, Any]) -> dict[str, Any]:
    severity = str(row.get("severity") or "none")
    row["score"] = SEVERITY_SCORE.get(severity, 0)
    row["risky"] = severity in ("critical", "high", "medium")
    row["invalid"] = severity == "invalid"
    row["risk"] = severity
    row["value"] = str(row.get("value") or "")
    return row


_FIRMWARE_ADVICE = {
    "secure_boot_disabled": "在 BIOS/UEFI 设置中启用 Secure Boot 并确认平台密钥已注册，保存重启后复查。",
    "legacy_bios_mode": "若硬件支持 UEFI，建议切换到 UEFI + Secure Boot 并确认系统盘为 GPT；否则依赖启动区基线监控与内核 BootGuard 写拦截。",
    "testsigning_enabled": "如非驱动开发/测试需要，请关闭测试签名（bcdedit /set testsigning off）并重启后复查。",
    "no_integrity_checks": "移除 NOINTEGRITYCHECKS/DISABLE_INTEGRITY_CHECKS 启动参数并重启，恢复驱动签名强制校验。",
    "kernel_debug_enabled": "如非正在调试内核，请移除 DEBUG/DEBUGPORT 启动参数（bcdedit /debug off）并重启。",
    "vbs_disabled": "在 Windows 安全中心 → 设备安全性 → 内核隔离 中按硬件支持情况启用内存完整性与 VBS。",
    "hvci_disabled": "在 Windows 安全中心 → 设备安全性 → 内核隔离 中启用内存完整性（需 CPU 虚拟化与驱动兼容）。",
    "lsa_ppl_disabled": "在注册表 Lsa 键配置 RunAsPPL（并重启；支持 UEFI 锁定时可评估 RunAsPPLBoot），降低凭据窃取风险。",
    "firmware_mode_unknown": "确认系统固件模式；在 Windows 上以管理员运行 msinfo32 查看“BIOS 模式”。",
}

_ANOMALY_ADVICE = {
    "mbr.invalid_signature": "不要直接用该盘启动；使用可信安装介质/PE 离线取证并备份数据，确认是否被改写后修复引导区。",
    "mbr.truncated": "MBR 数据异常，离线使用扇区镜像复核。",
    "mbr.empty_disk": "确认该磁盘是否未初始化；若非新盘，检查引导区是否被清空。",
    "mbr.boot_code_empty": "MBR 引导代码被清空，可能是引导区擦除工具或恶意程序，建议离线取证并修复。",
    "mbr.high_entropy_boot_code": "高度可疑：引导代码可能被加密/压缩，立即离线取证并保留扇区镜像，使用可信介质修复引导。",
    "mbr.embedded_pe": "高度可疑：引导区发现嵌入 PE 载荷，立即断网离线取证并保留镜像，勿直接重启。",
    "mbr.invalid_boot_flag": "分区活动标志异常，核对分区表是否被改动。",
    "mbr.partition_malformed": "分区表项畸形，可能是分区工具异常或恶意篡改，先保留扇区镜像再修复。",
    "mbr.partition_out_of_range": "分区范围超出磁盘末尾，分区表可能损坏或被篡改，先备份数据。",
    "mbr.partition_overlap": "分区区间重叠，分区表可能损坏或被篡改，使用可信分区工具/备份恢复。",
    "mbr.multiple_active_partitions": "存在多个活动分区，确认是否为多系统配置；否则检查分区表。",
    "mbr.hybrid_protective": "检测到 Hybrid MBR，确认是否为可信分区工具创建；否则修复为纯 GPT/保护性 MBR。",
    "gpt.primary_header_crc_mismatch": "GPT 主头部校验失败，使用安装介质或备份恢复主分区表，先保留磁盘镜像。",
    "gpt.primary_entries_crc_mismatch": "GPT 主分区表校验失败，使用备份 GPT 修复主表。",
    "gpt.backup_header_crc_mismatch": "GPT 备份头部校验失败，使用磁盘工具修复备份表。",
    "gpt.backup_entries_crc_mismatch": "GPT 备份分区表校验失败，使用磁盘工具修复备份表。",
    "gpt.backup_mismatch": "GPT 主/备分区表不一致，可能主表或备份被篡改，先保留镜像并用可信工具修复。",
    "gpt.primary_invalid": "GPT 主头部无效，已尝试使用备份；请保留镜像并修复主 GPT。",
    "gpt.backup_invalid": "GPT 备份头部无效，请保留镜像并修复备份 GPT。",
    "gpt.signature_invalid": "GPT 头部签名无效，可能引导区损坏或非标准结构，离线复核。",
    "gpt.protective_mbr_missing": "GPT 磁盘缺少 0xEE 保护性 MBR 分区项，可能被不兼容工具改写，核对分区表。",
    "gpt.partition_overlap": "GPT 分区区间重叠，分区表可能损坏或被篡改，先保留镜像再修复。",
    "gpt.partition_out_of_usable_range": "GPT 分区超出可用 LBA 范围，分区表异常，先保留镜像。",
    "gpt.partition_out_of_disk": "GPT 分区超出磁盘末尾，分区表异常，先保留镜像。",
    "gpt.no_partitions": "GPT 分区表有效但无分区项，确认磁盘是否被清空/误初始化。",
    "vbr.invalid_signature": "卷引导扇区缺少 0x55AA 签名，可能损坏或被覆盖，离线取证并修复引导扇区。",
    "vbr.invalid_jump": "卷引导扇区起始指令异常，可能被改写；离线复核并修复。",
    "vbr.invalid_bpb": "BPB 参数异常，卷可能损坏或被篡改，先备份数据再修复文件系统引导扇区。",
    "vbr.empty_boot_sector": "卷引导扇区为空，确认卷是否被格式化/擦除；先备份数据。",
    "vbr.unknown_filesystem": "无法识别卷文件系统，确认是否为特殊加密/自定义卷；否则离线取证。",
    "vbr.high_entropy_boot_code": "卷引导代码熵值偏高，可能被加密/压缩；立即离线取证并检查是否被引导区病毒改写。",
    "vbr.embedded_pe": "卷引导扇区发现嵌入 PE 载荷，高度可疑，立即离线取证并保留镜像。",
}


def _anomaly_severity(value: str) -> str:
    return value if value in ("critical", "high", "medium", "low") else "medium"


def _anomaly_rows(scope: str, target_name: str, location: str, uri_prefix: str,
                  anomalies: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for anomaly in anomalies or []:
        code = str(anomaly.get("code") or "unknown")
        severity = _anomaly_severity(str(anomaly.get("severity") or "medium"))
        message = str(anomaly.get("message") or code)
        safe_code = code.replace(".", "_")
        row = _row(scope, target_name, location, code, f"{uri_prefix}/{safe_code}")
        _mark(row, severity, code, message, _ANOMALY_ADVICE.get(code, ""))
        rows.append(row)
    return rows


def _firmware_rows(fw: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    fw_type = str(fw.get("firmware_type") or "unknown")
    secure = _as_bool(fw.get("secure_boot"))
    identity = fw.get("identity") or {}
    vendor = identity.get("bios_vendor") or fw.get("bios", {}).get("BIOSVendor") or ""
    version = identity.get("bios_version") or fw.get("bios", {}).get("BIOSVersion") or ""
    date = identity.get("bios_release_date") or fw.get("bios", {}).get("BIOSReleaseDate") or ""
    fw_value = f"{vendor} {version} ({date})".strip()

    secure_row = _row("firmware_secure_boot", "UEFI Secure Boot", "固件/注册表 SecureBoot\\State",
                      "enabled" if secure else "disabled" if secure is False else "unknown",
                      "boot://firmware/secure_boot")
    if fw_type == "uefi":
        if secure is True:
            _mark(secure_row, "none", "", "UEFI 安全启动已启用")
            secure_row["reasons"].append("启动链由固件校验签名")
        elif secure is False or secure is None:
            _mark(secure_row, "high", "secure_boot_disabled",
                  "UEFI 安全启动未开启（UEFISecureBootEnabled 不是 1），固件不会校验引导器/启动组件签名",
                  _FIRMWARE_ADVICE["secure_boot_disabled"])
        else:
            secure_row["reasons"].append("无法读取安全启动状态")
    elif fw_type == "bios":
        _mark(secure_row, "low", "legacy_bios_mode",
              "系统以传统 BIOS/CSM 模式启动，无法使用 Secure Boot 校验启动链",
              _FIRMWARE_ADVICE["legacy_bios_mode"])
        secure_row["value"] = "legacy-bios"
    else:
        _mark(secure_row, "low", "firmware_mode_unknown",
              "无法确认当前固件启动模式（UEFI/传统 BIOS）",
              _FIRMWARE_ADVICE["firmware_mode_unknown"])
    rows.append(secure_row)

    mode_row = _row("firmware_mode", "固件启动模式与 BIOS 标识", "HARDWARE\\DESCRIPTION\\System\\BIOS",
                    f"{fw_type}: {fw_value}".strip(), "boot://firmware/identity")
    mode_row["reasons"].append(f"固件模式={fw_type}；BIOS={fw_value or '未知'}")
    rows.append(mode_row)

    test_row = _row("firmware_test_signing", "内核测试签名 (TestSigning)",
                    "启动选项 SystemStartOptions", "on" if fw.get("testsigning") else "off",
                    "boot://firmware/testsigning")
    if fw.get("testsigning"):
        _mark(test_row, "high", "testsigning_enabled",
              "启动选项包含 TESTSIGNING：允许加载未签名测试驱动，内核启动链完整性保护被削弱",
              _FIRMWARE_ADVICE["testsigning_enabled"])
    else:
        test_row["reasons"].append("未启用测试签名")
    rows.append(test_row)

    integrity_row = _row("firmware_integrity", "内核完整性检查",
                         "启动选项 SystemStartOptions",
                         "disabled" if fw.get("no_integrity_checks") else "enabled",
                         "boot://firmware/integrity_checks")
    if fw.get("no_integrity_checks"):
        _mark(integrity_row, "high", "no_integrity_checks",
              "启动选项包含 NOINTEGRITYCHECKS/DISABLE_INTEGRITY_CHECKS，驱动签名强制校验被绕过",
              _FIRMWARE_ADVICE["no_integrity_checks"])
    else:
        integrity_row["reasons"].append("未发现绕过驱动签名/完整性检查的启动参数")
    rows.append(integrity_row)

    debug_row = _row("firmware_debug", "内核调试启动",
                     "启动选项 SystemStartOptions", "on" if fw.get("debug_boot") else "off",
                     "boot://firmware/debug_boot")
    if fw.get("debug_boot"):
        _mark(debug_row, "medium", "kernel_debug_enabled",
              "启动选项包含 DEBUG/DEBUGPORT：内核处于可调试状态，高权限工具可借此读取/干预内核",
              _FIRMWARE_ADVICE["kernel_debug_enabled"])
    else:
        debug_row["reasons"].append("未启用内核调试启动")
    rows.append(debug_row)

    vbs = _as_bool(fw.get("vbs_enabled"))
    vbs_row = _row("firmware_vbs", "基于虚拟化的安全 (VBS)", "DeviceGuard\\EnableVirtualizationBasedSecurity",
                   "enabled" if vbs else "disabled" if vbs is False else "unknown",
                   "boot://firmware/vbs")
    if vbs is True:
        vbs_row["reasons"].append("VBS 已启用")
    elif vbs is False:
        _mark(vbs_row, "low", "vbs_disabled", "VBS 未启用，内核隔离能力受限",
              _FIRMWARE_ADVICE["vbs_disabled"])
    else:
        vbs_row["reasons"].append("未读取到 VBS 配置")
    rows.append(vbs_row)

    hvci = _as_bool(fw.get("hvci_enabled"))
    hvci_row = _row("firmware_hvci", "内存完整性 (HVCI)",
                    "DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                    "enabled" if hvci else "disabled" if hvci is False else "unknown",
                    "boot://firmware/hvci")
    if hvci is True:
        hvci_row["reasons"].append("HVCI 已启用")
    elif hvci is False:
        _mark(hvci_row, "low", "hvci_disabled", "HVCI 未启用，内核代码完整性保护较弱",
              _FIRMWARE_ADVICE["hvci_disabled"])
    else:
        hvci_row["reasons"].append("未读取到 HVCI 配置")
    rows.append(hvci_row)

    lsa = _as_int(fw.get("run_as_ppl"))
    lsa_row = _row("firmware_lsa", "LSA 保护 (RunAsPPL)",
                   "Lsa\\RunAsPPL / RunAsPPLBoot",
                   f"RunAsPPL={lsa if lsa is not None else 'unset'}, RunAsPPLBoot={fw.get('run_as_ppl_boot', 'unset')}",
                   "boot://firmware/lsa_ppl")
    if lsa in (1, 2):
        lsa_row["reasons"].append("LSA 保护已配置")
    elif lsa == 0:
        _mark(lsa_row, "low", "lsa_ppl_disabled", "LSA 保护未启用（RunAsPPL=0），LSASS 未以 PPL 运行",
              _FIRMWARE_ADVICE["lsa_ppl_disabled"])
    else:
        lsa_row["reasons"].append("未读取到 RunAsPPL 配置")
    rows.append(lsa_row)
    return rows


def _boot_file_rows(boot_files: list[dict[str, Any]], fw: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    verified_count = 0
    for item in boot_files:
        label = str(item.get("label") or "")
        verified = item.get("verified")
        row = _row("boot_file", f"{item.get('role', '启动链文件')} · {label}",
                   str(item.get("path") or ""), str(item.get("sha256") or ""),
                   f"boot://file/{label.replace(' ', '_').replace('(', '').replace(')', '')}")
        row["role"] = item.get("role", "")
        row["sha256"] = item.get("sha256", "")
        row["size"] = item.get("size", 0)
        if verified is True:
            verified_count += 1
            kind = item.get("verify_kind") or "embedded/catalog"
            _mark(row, "none", "", f"签名校验通过（{kind}），SHA-256 已记录")
        elif verified is False:
            err = item.get("verify_error") or "未通过嵌入式/目录签名校验"
            _mark(row, "critical", "boot_file_signature_invalid",
                  f"启动链文件签名校验失败：{err}",
                  "不要重启进入该系统；使用可信安装介质离线检查，保留该文件样本，并用 SFC/DISM 或可信备份恢复启动链文件。")
        else:
            _mark(row, "none", "", "仅记录文件哈希用于基线监控（BCD/未验签项）")
        rows.append(row)
    fw_type = str(fw.get("firmware_type") or "unknown")
    labels = {str(item.get("label")) for item in boot_files}
    expected_uefi = {"bootmgfw.efi", "winload.efi"}
    expected_bios = {"bootmgr", "winload.exe"}
    if fw_type == "uefi" and boot_files and not (labels & expected_uefi):
        row = _row("boot_files", "UEFI 核心启动链文件", "SystemRoot", "missing", "boot://files/missing")
        _mark(row, "medium", "boot_files_missing",
              "未找到 bootmgfw.efi / winload.efi，无法确认 UEFI 启动链文件完整性",
              "确认 SystemRoot 指向正在运行的系统，并使用可信介质离线检查启动分卷。")
        rows.append(row)
    elif fw_type == "bios" and boot_files and not (labels & expected_bios):
        row = _row("boot_files", "BIOS 核心启动链文件", "SystemRoot", "missing", "boot://files/missing")
        _mark(row, "medium", "boot_files_missing",
              "未找到 bootmgr / winload.exe，无法确认传统 BIOS 启动链文件完整性",
              "确认 SystemRoot 指向正在运行的系统，并使用可信介质离线检查启动分区。")
        rows.append(row)
    return rows


def _disk_rows(disk_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for disk in disk_results:
        index = disk.get("index", 0)
        path = str(disk.get("path") or rf"\\.\PhysicalDrive{index}")
        analysis = disk.get("analysis") or {}
        mbr = analysis.get("mbr") or {}
        gpt = analysis.get("gpt") or {}
        if mbr.get("present"):
            summary = (
                f"签名={'有效' if mbr.get('signature_valid') else '无效'}，"
                f"引导代码熵={mbr.get('boot_code_entropy', 0):.2f}，"
                f"非空分区={sum(1 for p in (mbr.get('partitions') or []) if not p.get('empty'))}"
            )
            row = _row("mbr", f"PhysicalDrive{index} MBR", path, summary,
                       f"boot://disk/{index}/mbr/summary")
            row["sha256"] = mbr.get("sha256", "")
            if mbr.get("anomalies"):
                _mark(row, "none", "", f"MBR 结构摘要：{summary}（发现 {len(mbr['anomalies'])} 项异常，见明细）")
            else:
                _mark(row, "none", "", f"MBR 结构校验通过：{summary}")
            rows.append(row)
            rows.extend(_anomaly_rows(
                "mbr", f"PhysicalDrive{index} MBR", path,
                f"boot://disk/{index}/mbr", mbr.get("anomalies") or []))
        if gpt.get("present"):
            esp_partitions = list(gpt.get("esp_partitions") or [])
            summary = (
                f"valid={bool(gpt.get('valid'))}，分区数={len(gpt.get('partitions') or [])}，"
                f"主备一致={gpt.get('backup_matches')}，ESP={len(esp_partitions)}"
            )
            row = _row("gpt", f"PhysicalDrive{index} GPT", path, summary,
                       f"boot://disk/{index}/gpt/summary")
            row["disk_guid"] = gpt.get("disk_guid", "")
            row["partitions"] = len(gpt.get("partitions") or [])
            row["esp_present"] = bool(gpt.get("esp_present"))
            row["esp_partitions"] = esp_partitions
            _mark(row, "none", "", f"GPT 结构摘要：{summary}")
            rows.append(row)
            rows.extend(_anomaly_rows(
                "gpt", f"PhysicalDrive{index} GPT", path,
                f"boot://disk/{index}/gpt", gpt.get("anomalies") or []))
    return rows


def _volume_rows(volume_reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for report in volume_reports:
        name = str(report.get("name") or "volume")
        summary = (
            f"fs={report.get('filesystem')}，signature={'ok' if report.get('signature_valid') else 'bad'}，"
            f"引导代码熵={report.get('boot_code_entropy', 0):.2f}"
        )
        safe = "".join(ch if ch.isalnum() else "_" for ch in name)
        row = _row("vbr", f"{name} VBR 引导扇区", name, summary,
                   f"boot://volume/{safe}/summary")
        row["sha256"] = report.get("sha256", "")
        if report.get("anomalies"):
            _mark(row, "none", "", f"VBR 摘要：{summary}（发现 {len(report['anomalies'])} 项异常，见明细）")
        else:
            _mark(row, "none", "", f"VBR 结构校验通过：{summary}")
        rows.append(row)
        rows.extend(_anomaly_rows(
            "vbr", f"{name} VBR 引导扇区", name, f"boot://volume/{safe}",
            report.get("anomalies") or []))
    return rows


# --------------------------------------------------------------------- baseline


def _default_paths() -> tuple[Path, Path]:
    root = Path(DATA_DIR) / "security"
    return root / "boot_firmware_baseline.json", root / "boot_firmware_history.json"


def _load_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _settings_snapshot(fw: dict[str, Any]) -> dict[str, Any]:
    return {
        "firmware_type": str(fw.get("firmware_type") or "unknown"),
        "secure_boot": _as_bool(fw.get("secure_boot")),
        "testsigning": bool(fw.get("testsigning")),
        "no_integrity_checks": bool(fw.get("no_integrity_checks")),
        "debug_boot": bool(fw.get("debug_boot")),
        "vbs_enabled": _as_bool(fw.get("vbs_enabled")),
        "hvci_enabled": _as_bool(fw.get("hvci_enabled")),
        "run_as_ppl": _as_int(fw.get("run_as_ppl")),
        "run_as_ppl_boot": _as_int(fw.get("run_as_ppl_boot")),
    }


def _partitions_digest(gpt: dict[str, Any]) -> str:
    parts = []
    for p in gpt.get("partitions") or []:
        parts.append([p.get("index"), p.get("type_guid"), p.get("unique_guid"),
                      p.get("first_lba"), p.get("last_lba"), p.get("attributes"), p.get("name")])
    blob = json.dumps(parts, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def build_snapshot(fw: dict[str, Any], boot_files: list[dict[str, Any]],
                   disk_results: list[dict[str, Any]],
                   volume_reports: list[dict[str, Any]]) -> dict[str, Any]:
    identity = fw.get("identity") if isinstance(fw.get("identity"), dict) else {}
    snapshot = {
        "schema": 1,
        "recorded_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "recorded_ts": time.time(),
        "firmware": {
            "identity": {str(k): str(v or "") for k, v in identity.items()},
            "bios": fw.get("bios") if isinstance(fw.get("bios"), dict) else {},
            "settings": _settings_snapshot(fw),
        },
        "boot_files": {
            str(item.get("label")): {
                "sha256": str(item.get("sha256") or ""), "size": int(item.get("size") or 0),
                "path": str(item.get("path") or ""),
                "verified": item.get("verified"),
            }
            for item in boot_files if item.get("label")
        },
        "disks": {},
        "volumes": {
            str(v.get("name")): {
                "sha256": str(v.get("sha256") or ""), "filesystem": str(v.get("filesystem") or ""),
            }
            for v in volume_reports if v.get("name")
        },
    }
    for disk in disk_results:
        analysis = disk.get("analysis") or {}
        mbr = analysis.get("mbr") or {}
        gpt = analysis.get("gpt") or {}
        if not mbr.get("present"):
            continue
        snapshot["disks"][str(disk.get("index", 0))] = {
            "mbr_sha256": str(mbr.get("sha256") or ""),
            "boot_code_sha256": str(mbr.get("boot_code_sha256") or ""),
            "gpt_present": bool(gpt.get("present")),
            "gpt_valid": bool(gpt.get("valid")),
            "gpt_disk_guid": str(gpt.get("disk_guid") or ""),
            "gpt_partitions_sha256": _partitions_digest(gpt) if gpt.get("present") else "",
            "gpt_esp_present": bool(gpt.get("esp_present")),
            "gpt_esp_partitions": list(gpt.get("esp_partitions") or []),
            "anomaly_codes": sorted({str(a.get("code") or "") for a in (analysis.get("anomalies") or [])}),
        }
    return snapshot


def compare_snapshots(old: dict[str, Any], new: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []

    def add(key: str, category: str, severity: str, code: str, summary: str,
            old_value: Any, new_value: Any, uri: str) -> None:
        changes.append({
            "key": key, "category": category, "severity": severity, "code": code,
            "summary": summary, "old": old_value, "new": new_value, "uri": uri,
        })

    old_fw = old.get("firmware") if isinstance(old.get("firmware"), dict) else {}
    new_fw = new.get("firmware") if isinstance(new.get("firmware"), dict) else {}
    old_id = old_fw.get("identity") if isinstance(old_fw.get("identity"), dict) else {}
    new_id = new_fw.get("identity") if isinstance(new_fw.get("identity"), dict) else {}
    if old_id and new_id and any(old_id.get(k) != new_id.get(k) for k in
                                 ("bios_vendor", "bios_version", "bios_release_date",
                                  "system_manufacturer", "system_product", "system_version")):
        diffs = [f"{k}: {old_id.get(k)!r} -> {new_id.get(k)!r}"
                 for k in ("bios_vendor", "bios_version", "bios_release_date",
                           "system_manufacturer", "system_product", "system_version")
                 if old_id.get(k) != new_id.get(k)]
        add("firmware_identity", "firmware", "high", "firmware_identity_changed",
            "BIOS/主板/整机固件标识发生变化：" + "；".join(diffs),
            old_id, new_id, "boot://baseline/firmware_identity")
    old_set = old_fw.get("settings") if isinstance(old_fw.get("settings"), dict) else {}
    new_set = new_fw.get("settings") if isinstance(new_fw.get("settings"), dict) else {}
    if old_set.get("secure_boot") is not None and new_set.get("secure_boot") is not None \
            and old_set.get("secure_boot") != new_set.get("secure_boot"):
        if old_set.get("secure_boot") is True and new_set.get("secure_boot") is False:
            add("secure_boot", "firmware", "critical", "secure_boot_disabled",
                "Secure Boot 从启用变为关闭，启动链签名校验可能被绕过",
                old_set.get("secure_boot"), new_set.get("secure_boot"), "boot://baseline/secure_boot")
        else:
            add("secure_boot", "firmware", "low", "secure_boot_enabled",
                "Secure Boot 从关闭变为启用", old_set.get("secure_boot"),
                new_set.get("secure_boot"), "boot://baseline/secure_boot")
    for key, label, enable_severity, disable_severity in (
        ("testsigning", "内核测试签名 (TestSigning)", "high", "low"),
        ("no_integrity_checks", "内核完整性检查绕过", "high", "low"),
        ("debug_boot", "内核调试启动", "medium", "low"),
    ):
        ov, nv = bool(old_set.get(key)), bool(new_set.get(key))
        if ov != nv:
            sev = enable_severity if nv else disable_severity
            code = f"{key}_changed"
            summary = f"{label} 状态变更：{('关闭' if ov else '开启')} -> {('关闭' if nv else '开启')}"
            add(key, "firmware", sev, code, summary, ov, nv, f"boot://baseline/{key}")
    for key, label in (("vbs_enabled", "VBS"), ("hvci_enabled", "HVCI")):
        ov, nv = old_set.get(key), new_set.get(key)
        if ov is not None and nv is not None and ov != nv:
            sev = "low" if nv else "medium"
            add(key, "firmware", sev, f"{key}_changed",
                f"{label} 状态变更：{bool(ov)} -> {bool(nv)}", ov, nv, f"boot://baseline/{key}")

    old_files = old.get("boot_files") if isinstance(old.get("boot_files"), dict) else {}
    new_files = new.get("boot_files") if isinstance(new.get("boot_files"), dict) else {}
    for label, info in new_files.items():
        if label not in old_files:
            continue
        old_hash = str((old_files.get(label) or {}).get("sha256") or "")
        new_hash = str((info or {}).get("sha256") or "")
        if old_hash and new_hash and old_hash != new_hash:
            add(f"boot_file:{label}", "boot_file", "high", "boot_file_modified",
                f"启动链文件 {label} 哈希与基线不同（{old_hash[:16]}… -> {new_hash[:16]}…）；"
                "可能是 Windows 更新，也可能是文件被替换",
                old_hash, new_hash, "boot://baseline/boot_file/" + "".join(
                    ch if ch.isalnum() else "_" for ch in str(label)))
    for label in old_files:
        if label not in new_files:
            add(f"boot_file_missing:{label}", "boot_file", "high", "boot_file_missing",
                f"基线中的启动链文件 {label} 已不存在",
                str((old_files.get(label) or {}).get("sha256") or ""), "", "boot://baseline/boot_file/" + "".join(
                    ch if ch.isalnum() else "_" for ch in str(label)))

    old_disks = old.get("disks") if isinstance(old.get("disks"), dict) else {}
    new_disks = new.get("disks") if isinstance(new.get("disks"), dict) else {}
    for index, new_info in new_disks.items():
        if index not in old_disks:
            continue
        old_info = old_disks.get(index) or {}
        if old_info.get("mbr_sha256") and new_info.get("mbr_sha256") != old_info.get("mbr_sha256"):
            add(f"disk:{index}:mbr", "disk", "critical", "mbr_changed",
                f"PhysicalDrive{index} MBR 哈希与基线不同（引导区可能被改写）",
                old_info.get("mbr_sha256"), new_info.get("mbr_sha256"),
                f"boot://baseline/disk/{index}/mbr")
        if old_info.get("gpt_present") or new_info.get("gpt_present"):
            if (old_info.get("gpt_disk_guid") != new_info.get("gpt_disk_guid")
                    or old_info.get("gpt_partitions_sha256") != new_info.get("gpt_partitions_sha256")
                    or old_info.get("gpt_valid") != new_info.get("gpt_valid")):
                add(f"disk:{index}:gpt", "disk", "high", "gpt_changed",
                    f"PhysicalDrive{index} GPT 分区表/磁盘 GUID 与基线不同（可能被分区工具调整或篡改）",
                    {k: old_info.get(k) for k in ("gpt_disk_guid", "gpt_partitions_sha256", "gpt_valid")},
                    {k: new_info.get(k) for k in ("gpt_disk_guid", "gpt_partitions_sha256", "gpt_valid")},
                    f"boot://baseline/disk/{index}/gpt")
            old_esp = old_info.get("gpt_esp_present")
            new_esp = new_info.get("gpt_esp_present")
            if old_esp is True and not new_esp:
                add(f"disk:{index}:esp", "disk", "critical", "gpt_esp_missing",
                    f"PhysicalDrive{index} 基线中存在 EFI 系统分区（ESP），当前 GPT 中已消失；"
                    "即使分区表 CRC 与主备校验均合法，也说明 ESP 分区项被删除或替换。",
                    {"present": True, "partitions": old_info.get("gpt_esp_partitions") or []},
                    {"present": False, "partitions": new_info.get("gpt_esp_partitions") or []},
                    f"boot://baseline/disk/{index}/esp")
    old_vols = old.get("volumes") if isinstance(old.get("volumes"), dict) else {}
    new_vols = new.get("volumes") if isinstance(new.get("volumes"), dict) else {}
    for name, info in new_vols.items():
        if name not in old_vols:
            continue
        old_hash = str((old_vols.get(name) or {}).get("sha256") or "")
        new_hash = str((info or {}).get("sha256") or "")
        if old_hash and new_hash and old_hash != new_hash:
            safe = "".join(ch if ch.isalnum() else "_" for ch in str(name))
            add(f"volume:{name}", "volume", "high", "vbr_changed",
                f"{name} 卷引导扇区（VBR）哈希与基线不同（可能被格式化/系统更新或篡改）",
                old_hash, new_hash, f"boot://baseline/volume/{safe}")
    return changes


def _baseline_change_rows(changes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for change in changes or []:
        severity = str(change.get("severity") or "high")
        code = str(change.get("code") or "baseline_changed")
        row = _row("baseline", str(change.get("key") or code), "启动区基线",
                   code, str(change.get("uri") or "boot://baseline/change"))
        advice = ("如非本人刚执行 BIOS 更新、Windows 更新或分区/引导修复，请立即离线取证并检查启动链；"
                  "确认是可信变更后可重新记录基线（boot-audit --record）。")
        _mark(row, severity, code, str(change.get("summary") or code), advice)
        row["old"] = change.get("old")
        row["new"] = change.get("new")
        row["category"] = change.get("category", "")
        rows.append(row)
    return rows


def _baseline_state_path(path: Path | None = None) -> tuple[Path, Path]:
    default_baseline, default_history = _default_paths()
    return (Path(path) if path is not None else default_baseline,
            default_history if path is None else path.with_name("boot_firmware_history.json"))


def _record_baseline(snapshot: dict[str, Any], baseline_path: Path,
                     history_path: Path, changes: list[dict[str, Any]]) -> dict[str, Any]:
    previous = _load_json(baseline_path)
    initialized = previous is None
    recorded_at = time.strftime("%Y-%m-%d %H:%M:%S")
    payload = dict(snapshot)
    payload["schema"] = 1
    payload["recorded_at"] = recorded_at
    _write_json(baseline_path, payload)
    history = _load_json(history_path) or {}
    entries = history.get("entries") if isinstance(history.get("entries"), list) else []
    if initialized or changes:
        entry = {
            "timestamp": recorded_at,
            "ts": time.time(),
            "initialized": initialized,
            "change_count": len(changes),
            "changes": changes,
            "summary": ("建立初始基线" if initialized
                        else f"检测到 {len(changes)} 项启动区/固件变更"),
        }
        entries.append(entry)
        if len(entries) > MAX_HISTORY:
            entries = entries[-MAX_HISTORY:]
        _write_json(history_path, {"schema": 1, "updated_at": recorded_at, "entries": entries})
    return {
        "present": True, "status": "initialized" if initialized else ("changed" if changes else "unchanged"),
        "initialized": initialized, "changed": bool(changes), "changes": changes,
        "changes_count": len(changes), "recorded": True, "baseline_at": recorded_at,
        "baseline_path": str(baseline_path), "history_count": len(entries),
    }


def boot_history(limit: int = 50, *, history_path: str | Path | None = None,
                 baseline_path: str | Path | None = None) -> dict[str, Any]:
    default_baseline, default_history = _default_paths()
    hpath = Path(history_path) if history_path is not None else default_history
    bpath = Path(baseline_path) if baseline_path is not None else default_baseline
    data = _load_json(hpath) or {}
    entries = data.get("entries") if isinstance(data.get("entries"), list) else []
    baseline = _load_json(bpath) or {}
    items = list(reversed(entries))[:max(0, int(limit))]
    return {"ok": True, "total": len(entries), "items": items,
            "baseline_at": str(baseline.get("recorded_at") or ""),
            "baseline_path": str(bpath), "history_path": str(hpath)}


# ------------------------------------------------------------------- main audit


def _empty_firmware() -> dict[str, Any]:
    return {
        "available": False, "firmware_type": "unknown", "firmware_type_code": 0,
        "bios": {}, "identity": {}, "secure_boot": None, "start_text": "",
        "testsigning": False, "debug_boot": False, "no_integrity_checks": False,
        "vbs_enabled": None, "hvci_enabled": None, "run_as_ppl": None, "run_as_ppl_boot": None,
    }


def audit_boot(
    *,
    system_root: str | None = None,
    disks: list[dict[str, Any]] | None = None,
    volumes: list[dict[str, Any]] | None = None,
    firmware: dict[str, Any] | None = None,
    boot_files: list[dict[str, Any]] | None = None,
    verify_files: bool = True,
    verifier: Callable[[str], dict[str, Any]] | None = None,
    baseline_path: str | Path | None = None,
    history_path: str | Path | None = None,
    record: bool = False,
    limit: int = 200,
    include_clean: bool = False,
) -> dict[str, Any]:
    """Read-only BIOS/UEFI + boot-chain + MBR/GPT/VBR audit with optional baseline."""
    notes: list[str] = []
    fw = firmware if isinstance(firmware, dict) else collect_firmware_state(system_root)
    if not fw.get("available", True):
        notes.append("无法读取 BIOS/安全启动注册表信息（非 Windows 或权限受限）")
    if boot_files is None:
        boot_files = collect_boot_files(system_root, verify=verify_files, verifier=verifier)
    live_info: dict[str, Any] | None = None
    if disks is None or volumes is None:
        live_info = enumerate_live_boot()
        notes.extend(live_info.get("notes") or [])
        if disks is None:
            disks = live_info.get("disks") or []
        if volumes is None:
            volumes = live_info.get("volumes") or []
    disks = list(disks or [])
    volumes = list(volumes or [])

    disk_results: list[dict[str, Any]] = []
    engines: set[str] = set()
    rust_available = rust_core.boot_available()
    for disk in disks:
        index = int(disk.get("index", len(disk_results)))
        path = str(disk.get("path") or rf"\\.\PhysicalDrive{index}")
        try:
            analysis = analyze_boot_buffers(
                mbr=bytes(disk.get("mbr") or b""),
                gpt_primary=bytes(disk.get("gpt_primary") or b"") or None,
                gpt_backup=bytes(disk.get("gpt_backup") or b"") or None,
                sector_size=int(disk.get("sector_size") or 512),
                disk_size=int(disk.get("size_bytes") or 0) or None,
            )
        except Exception as exc:  # noqa: BLE001
            notes.append(f"PhysicalDrive{index} 分析失败：{type(exc).__name__}: {exc}")
            continue
        engines.add(str(analysis.get("engine") or "unknown"))
        disk_results.append({
            "index": index, "path": path, "size_bytes": int(disk.get("size_bytes") or 0),
            "sector_size": int(disk.get("sector_size") or 512),
            "analysis": analysis, "mbr": analysis.get("mbr") or {},
            "gpt": analysis.get("gpt") or {}, "verdict": analysis.get("verdict"),
            "risk_score": analysis.get("risk_score", 0),
        })

    volume_reports: list[dict[str, Any]] = []
    if volumes:
        try:
            vol_analysis = analyze_boot_buffers(vbrs=[
                {"name": str(v.get("name") or "volume"), "data": bytes(v.get("data") or b"")}
                for v in volumes
            ])
            engines.add(str(vol_analysis.get("engine") or "unknown"))
            volume_reports = list(vol_analysis.get("vbrs") or [])
        except Exception as exc:  # noqa: BLE001
            notes.append(f"卷引导扇区分析失败：{type(exc).__name__}: {exc}")

    engine_label = "+".join(sorted(e for e in engines if e)) or ("rust" if rust_available else "unavailable")

    rows: list[dict[str, Any]] = []
    rows.extend(_firmware_rows(fw))
    rows.extend(_boot_file_rows(boot_files, fw))
    rows.extend(_disk_rows(disk_results))
    rows.extend(_volume_rows(volume_reports))

    # ------------------------------------------------------------ baseline diff
    bpath_default, hpath_default = _default_paths()
    bpath = Path(baseline_path) if baseline_path is not None else bpath_default
    hpath = Path(history_path) if history_path is not None else hpath_default
    old_baseline = _load_json(bpath)
    snapshot = build_snapshot(fw, boot_files, disk_results, volume_reports)
    changes = compare_snapshots(old_baseline, snapshot) if old_baseline else []
    baseline_info: dict[str, Any] = {
        "present": old_baseline is not None,
        "recorded": False,
        "status": "changed" if (old_baseline and changes) else ("unchanged" if old_baseline else "not_initialized"),
        "initialized": False,
        "changed": bool(changes),
        "changes": changes,
        "changes_count": len(changes),
        "baseline_at": str((old_baseline or {}).get("recorded_at") or ""),
        "baseline_path": str(bpath),
        "history_path": str(hpath),
        "disks_compared": bool(disk_results) and bool((old_baseline or {}).get("disks")),
    }
    if record:
        try:
            baseline_info.update(_record_baseline(snapshot, bpath, hpath, changes))
        except Exception as exc:  # noqa: BLE001
            notes.append(f"基线写入失败：{type(exc).__name__}: {exc}")
            baseline_info["record_error"] = f"{type(exc).__name__}: {exc}"
    if changes:
        rows.extend(_baseline_change_rows(changes))

    for row in rows:
        _finish_row(row)
    rows.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0),
                               -int(row.get("score") or 0),
                               str(row.get("kind") or ""), str(row.get("name") or "").lower()))
    risky = [row for row in rows if row.get("risky")]
    clean = [row for row in rows if row.get("severity") == "none"]
    invalid = [row for row in rows if row.get("severity") == "invalid"]
    by_severity: dict[str, int] = {}
    for row in rows:
        key = str(row.get("severity") or "none")
        by_severity[key] = by_severity.get(key, 0) + 1
    visible = rows if include_clean else [row for row in rows if row.get("severity") != "none"]
    cap = max(0, int(limit))
    limitations = [
        "用户态无法直接读取/写保护 SPI Flash 或固件 NVRAM；BIOS 保护由固件安全启动配置审计、启动链文件验签/哈希基线与内核 BootGuard 写拦截（R0）共同实现。",
        "物理磁盘原始扇区读取需要管理员权限；普通权限仅巡检固件配置、启动链文件与基线差异。",
        "基线变化可能来自合法 BIOS/Windows 更新、分区调整或恶意篡改，需要结合操作记录人工确认。",
    ]
    return {
        "ok": True,
        "schema": SCHEMA,
        "engine": engine_label,
        "rust_available": bool(rust_available),
        "total": len(rows),
        "items": visible[:cap],
        "truncated": len(visible) > cap,
        "risky_count": len(risky),
        "invalid_count": len(invalid),
        "clean_count": len(clean),
        "by_severity": by_severity,
        "firmware": fw,
        "boot_files": boot_files,
        "disks": disk_results,
        "volumes": volume_reports,
        "baseline": baseline_info,
        "notes": notes,
        "limitations": limitations,
        "note": ("只读巡检查询 BIOS/UEFI 启动配置与启动链文件哈希/签名、物理磁盘 MBR/GPT 与卷 VBR 引导扇区；"
                 "不写物理磁盘、不修改固件/BCD/启动项。启用 BootGuard 写拦截请使用 R0 内核驱动并选择 block 模式。"),
    }
