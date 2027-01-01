#!/usr/bin/env python3
"""只读提取火绒库并转换为 DreamAV 自有本地情报格式。

来源目录（只读）：
- C:/ProgramData/Huorong/Sysdiag   （核心库、规则库、用户规则）
- C:/Program Files/Huorong/Sysdiag/bin （可选，仅登记文件清单）

输出（全部为 DreamAV 自己定义的结构，不复制火绒原始私有库）：
- data/intel/dreamav_intel.sqlite3     统一查询库（指纹/域名/IP/驱动/软件白名单/策略）
- data/intel/dreamav_intel_manifest.json 统计与文件盘点
- data/intel/exports/                  便于人工查看/导出的文本与压缩清单

用法：
    python -m dreamav.intel.huorong_extract
    python -m dreamav.intel.huorong_extract --data-dir "C:/ProgramData/Huorong/Sysdiag" \
        --out-dir data/intel
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import struct
import sys
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

RSA_MODULUS_HEX = (
    "e65de1fb6e735facd838179fd336221050e67667273330190b21288a19b0ea48"
    "eaca752d67f9a08868f46396b704053b032605aebdc93afd3e04cdf6c5b40337"
    "bb3784e4d194745ef64306274db04a7b8bb99820abbda2325438c7bdb094f4c7"
    "383742f7c16b8eecba36d40cc2b2909c398521ca02985b2d0dceec774a2c2699"
)
RSA_MODULUS = int(RSA_MODULUS_HEX, 16)
RSA_EXPONENT = 0x10001

_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.IGNORECASE
)
_FILE_SUFFIXES = {
    "txt", "exe", "dll", "sys", "bin", "dat", "db", "json", "xml", "csv",
    "log", "ini", "cfg", "conf", "zip", "7z", "rar", "cab", "msi", "bat",
    "cmd", "ps1", "vbs", "js", "py", "pyc", "doc", "docx", "xls", "xlsx",
    "pdf", "png", "jpg", "jpeg", "gif", "bmp", "ico", "mp3", "mp4", "avi",
    "dat*", "php", "asp", "aspx", "jsp", "html", "htm",
}


# ---------------------------------------------------------------------------
# VARDYHFS 解密与记录解析
# ---------------------------------------------------------------------------

def decrypt_vardyhfs_bytes(raw: bytes, *, verify_magic: bool = True) -> tuple[bytes, dict[str, Any]]:
    """解密单个火绒 VARDYHFS 库文件，返回 (解压后数据, 头部信息)。"""
    if len(raw) < 192:
        raise ValueError("文件长度不足 192 字节，不是 VARDYHFS")
    if verify_magic and raw[:8] != b"VARDYHFS":
        raise ValueError(f"magic 不匹配: {raw[:8]!r}")
    flags = struct.unpack_from("<I", raw, 20)[0]
    record_count = struct.unpack_from("<I", raw, 24)[0]
    unpack_len = struct.unpack_from("<I", raw, 32)[0]
    content_len = struct.unpack_from("<I", raw, 36)[0]
    sig = int.from_bytes(raw[40:168], "big")
    decoded = pow(sig, RSA_EXPONENT, RSA_MODULUS).to_bytes(128, "big")
    # PKCS#1 v1.5 type 1 填充：00 01 ff ... ff 00 <hash20><xor_key8>...
    if decoded[0] != 0x00 or decoded[1] != 0x01:
        raise ValueError("RSA 签名块填充不符合预期")
    zero_pos = decoded.find(b"\x00", 2)
    if zero_pos < 0:
        raise ValueError("RSA 签名块缺少分隔 0x00")
    tail = decoded[zero_pos + 1:]
    if len(tail) < 28:
        raise ValueError("RSA 签名块尾部长度不足")
    xor_key = tail[20:28]
    if 192 + content_len > len(raw):
        raise ValueError("content_len 超出文件长度")
    ciphertext = raw[192:192 + content_len]
    if not (flags & 0xC0000000):
        # 未压缩分支在磁盘库中未观测到；保守按直接数据返回
        plain = bytes(c ^ xor_key[i & 7] for i, c in enumerate(ciphertext))
    else:
        plain = bytes(c ^ xor_key[i & 7] for i, c in enumerate(ciphertext))
    try:
        unpacked = zlib.decompress(plain)
    except zlib.error as exc:
        raise ValueError(f"zlib 解压失败: {exc}") from exc
    if unpack_len and len(unpacked) != unpack_len:
        raise ValueError(f"解压长度不匹配: {len(unpacked)} != {unpack_len}")
    return unpacked, {
        "flags": flags,
        "record_count": record_count,
        "unpack_len": unpack_len,
        "content_len": content_len,
    }


def decrypt_vardyhfs(path: Path) -> tuple[bytes, dict[str, Any]]:
    return decrypt_vardyhfs_bytes(path.read_bytes())


def iter_records(unpacked: bytes) -> Iterable[tuple[int, int, bytes]]:
    """遍历解压数据中的记录：yield (key, size_flags, payload)。"""
    total = len(unpacked)
    if total < 41:
        return
    off = 41
    while off + 12 <= total:
        key, sf = struct.unpack_from("<QI", unpacked, off)
        if (sf & 0xC0000000) == 0xC0000000:
            size = sf & 0x3FFFFFFF
        else:
            size = sf & 0x03FFFFFF
        if size < 12 or off + size > total:
            break
        yield key, sf, unpacked[off + 12:off + size]
        off += size


def huorong_fingerprint_key12(payload: bytes) -> int:
    """12 字节小指纹记录的 64 位记录键（与火绒 Whitelist:<KEY> 命名一致）。"""
    if len(payload) != 12:
        return 0
    mask = 0xFFFFFFFF
    m = 0x5BD1E995
    size = 12 + len(payload)
    record = b"\x00" * 8 + (0x20000000 | size).to_bytes(4, "little") + payload
    h1 = ((size & 0x3FFFFFF) ^ 0x19870714) & mask
    h2 = 0
    for pos in range(0, len(record), 8):
        lo = int.from_bytes(record[pos:pos + 4], "little")
        hi = int.from_bytes(record[pos + 4:pos + 8], "little")
        h1 = (h1 * m) & mask
        h2 = (h2 * m) & mask
        c = (lo * m) & mask
        c = (((c >> 24) ^ c) * m) & mask
        h1 ^= c
        c = (hi * m) & mask
        c = (((c >> 24) ^ c) * m) & mask
        h2 ^= c
    e = ((h2 >> 18) ^ h1) & mask
    ecx = (e * m) & mask
    e = ((ecx >> 22) ^ h2) & mask
    r8 = (e * m) & mask
    e = ((r8 >> 17) ^ ecx) & mask
    edx = (e * m) & mask
    e = ((edx >> 19) ^ r8) & mask
    ecx = (e * m) & mask
    return ((edx << 32) | ecx) & 0xFFFFFFFFFFFFFFFF


def parse_named_blob(payload: bytes) -> tuple[str, bytes]:
    """解析 RAW/PROP 库中的 ``uint8 name_len + name + \\0 + data`` 记录。"""
    if not payload:
        return "", b""
    nl = payload[0]
    if nl == 0:
        return "", payload[1:]
    end = 1 + nl
    if end > len(payload):
        return "", payload[1:]
    name = payload[1:end].decode("utf-8", "replace")
    data = payload[end:]
    if data.startswith(b"\x00"):
        data = data[1:]
    return name, data


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------

def normalize_domain(value: Any) -> str:
    raw = str(value or "").strip().strip("\"'")
    if not raw:
        return ""
    raw = raw.strip()
    if raw.startswith("*."):
        raw = raw[2:]
    if "://" in raw:
        try:
            raw = urlsplit(raw).hostname or ""
        except ValueError:
            return ""
    raw = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    raw = raw.split("@")[-1]
    if raw.count(":") == 1:
        raw = raw.split(":", 1)[0]
    raw = raw.strip().lower().rstrip(".")
    if not raw or len(raw) > 253 or raw in ("localhost",):
        return ""
    if raw.endswith((".local", ".lan", ".internal", ".localhost", ".home", ".corp", ".example", ".invalid", ".test")):
        return ""
    labels = raw.split(".")
    if len(labels) < 2:
        return ""
    if labels[-1].isdigit() or labels[-1] in _FILE_SUFFIXES:
        return ""
    if not _DOMAIN_RE.match(raw):
        return ""
    return raw


def normalize_ip_entry(value: Any) -> str:
    """从 IP / IP:端口 / 带路径 URL 中提取规范 IP 字符串；不是 IP 返回空。"""
    raw = str(value or "").strip().strip("\"'")
    if not raw:
        return ""
    if "://" in raw:
        try:
            raw = urlsplit(raw).hostname or ""
        except ValueError:
            return ""
    raw = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    raw = raw.split("@")[-1]
    if raw.startswith("[") and "]" in raw:
        raw = raw[1:raw.index("]")]
    elif raw.count(":") == 1 and "." in raw:
        host, maybe_port = raw.rsplit(":", 1)
        if maybe_port.isdigit():
            raw = host
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return ""


def extract_hosts_from_lines(text: str) -> tuple[list[str], list[str]]:
    domains: list[str] = []
    ips: list[str] = []
    seen_d: set[str] = set()
    seen_i: set[str] = set()
    for line in re.split(r"[\r\n;,\s]+", str(text or "")):
        token = line.strip().strip("\"'")
        if not token:
            continue
        if "://" in token:
            try:
                token = urlsplit(token).hostname or token
            except ValueError:
                continue
        # 处理通配/路径/端口
        token = token.lstrip("*.").split("/", 1)[0].split("?", 1)[0]
        dom = normalize_domain(token)
        if dom and dom not in seen_d:
            seen_d.add(dom)
            domains.append(dom)
            continue
        ip = normalize_ip_entry(line)
        if ip and ip not in seen_i:
            seen_i.add(ip)
            ips.append(ip)
    return domains, ips


def extract_domains_from_lines(text: str) -> list[str]:
    return extract_hosts_from_lines(text)[0]


def _json_loads(data: bytes) -> Any:
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return json.loads(data.decode(enc))
        except Exception:
            continue
    return None


def _decode_text(data: bytes) -> str | None:
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return data.decode(enc)
        except Exception:
            continue
    return None


def _json_any(data: bytes) -> Any:
    """解析 JSON，兼容部分记录前导 NUL。"""
    obj = _json_loads(data)
    if obj is None and data.startswith(b"\x00"):
        obj = _json_loads(data.lstrip(b"\x00"))
    return obj


def _basename_any(value: Any) -> str:
    """仅取程序/文件基名，避免把用户个人路径写入导出情报。"""
    text = str(value or "").strip().strip('"').strip()
    if not text or text in ("*", "None", "none"):
        return ""
    normalized = text.replace("/", "\\")
    # 展开形如 %SystemRoot%\System32\foo.exe 的目录部分；只保留最后一段
    piece = normalized.rsplit("\\", 1)[-1].strip().strip('"')
    if ":" in piece:  # 处理未带路径的 NTFS ADS 或盘符残留
        piece = piece.split(":", 1)[0]
    return piece[:120]


def _norm_hips_cls(clsname: Any) -> str:
    text = str(clsname or "").strip().lower()
    for prefix, label in (("file_prot", "file"), ("reg_prot", "registry"),
                          ("proc_prot", "process"), ("risk_prot", "risk")):
        if text.startswith(prefix):
            return label
    return text or "unknown"


class Collector:
    def __init__(self, data_dir: Path, out_dir: Path) -> None:
        self.data_dir = data_dir
        self.out_dir = out_dir
        self.white: dict[tuple[int, int], dict[str, Any]] = {}
        self.black: dict[tuple[int, int], dict[str, Any]] = {}
        self.white_names: dict[int, str] = {}
        self.black_names: dict[int, str] = {}
        self.domains: dict[tuple[str, str], str] = {}          # (domain, category) -> source
        self.url_categories: dict[tuple[str, str], str] = {}
        self.trusted_domains: dict[tuple[str, str], str] = {}   # (domain, source) -> note
        self.ips: dict[tuple[str, str], str] = {}                # (entry, source) -> memo
        self.drivers: dict[str, dict[str, Any]] = {}
        self.software: dict[str, dict[str, Any]] = {}
        self.risk_software: dict[str, dict[str, Any]] = {}
        self.policies: dict[tuple[str, str], str] = {}
        self.user_trust: list[tuple[str, str, str, str]] = []
        self.inventory: dict[str, dict[str, Any]] = {}
        # ---- 2026-12-19：主动防御 / 行为 / 启动项 / 弹窗软件等扩展情报 ----
        self.behavior_rules: dict[str, dict[str, Any]] = {}
        self.autorun_profiles: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.hips_rules: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.hips_user_rules: list[dict[str, Any]] = []
        self.hips_user_auto: dict[tuple[int, int], int] = {}
        self.popup_software: dict[str, dict[str, Any]] = {}
        self.popup_groups: list[dict[str, Any]] = []
        self.download_rules: list[list[str]] = []
        self.clean_categories: dict[str, int] = {}
        self.warnings: list[str] = []
        self.stats: dict[str, int] = {}
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="dreamav_hr_"))

    # ---- inventory ----
    def mark(self, path: Path, status: str, note: str = "") -> None:
        try:
            rel = path.relative_to(self.data_dir).as_posix()
        except ValueError:
            rel = str(path)
        self.inventory[rel] = {
            "size": int(path.stat().st_size),
            "status": status,
            "note": note,
        }

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    # ---- 指纹库 ----
    def collect_fingerprint_group(self, group: str, pattern: str) -> None:
        files = sorted((self.data_dir / "virdb").glob(pattern))
        if not files:
            self.warn(f"未找到 {pattern} 指纹库")
            return
        names_map = self.white_names if group == "white" else self.black_names
        target = self.white if group == "white" else self.black
        raw_records: list[tuple[int, bytes]] = []
        for path in files:
            try:
                unpacked, info = decrypt_vardyhfs(path)
            except Exception as exc:  # noqa: BLE001
                self.mark(path, "parse_error", str(exc)[:180])
                self.warn(f"{path.name}: {exc}")
                continue
            n_small = 0
            n_big = 0
            for key, _sf, payload in iter_records(unpacked):
                if len(payload) in (12, 16):
                    raw_records.append((key, payload))
                    n_small += 1
                else:
                    n_big += 1
                    # 基础库中的大记录是病毒名/软件名列表（NUL 分隔）
                    if len(payload) < 400000:
                        for part in payload.split(b"\x00"):
                            if not part:
                                continue
                            try:
                                name = part.decode("utf-8")
                            except UnicodeDecodeError:
                                continue
                            if name and len(name) < 260:
                                desc = name.strip()
                                if desc:
                                    names_map[zlib.crc32(desc.encode("utf-8")) & 0xFFFFFFFF] = desc
            self.mark(path, "decrypted_fingerprints", f"记录 {info['record_count']}；小记录 {n_small}；大记录 {n_big}")
        for key, payload in raw_records:
            h1 = struct.unpack_from("<I", payload, 0)[0]
            h2 = struct.unpack_from("<Q", payload, 4)[0]
            extra = struct.unpack_from("<I", payload, 12)[0] if len(payload) >= 16 else 0
            if not key and len(payload) == 12:
                try:
                    key = huorong_fingerprint_key12(payload)
                except Exception:
                    key = 0
            key_text = f"{key:016X}" if key else f"{h1:08X}{h2:016X}"
            pair = (h1, h2)
            existing = target.get(pair)
            if existing is not None and existing.get("extra") and not extra:
                continue
            target[pair] = {
                "key": key_text,
                "extra": extra,
                "name": "",
            }
        self.stats[f"{group}_raw_small"] = len(raw_records)

    def finalize_fingerprints(self) -> None:
        for pair, item in self.white.items():
            name = self.white_names.get(int(item.get("extra") or 0), "")
            item["name"] = name or f"Whitelist:{item['key']}"
            kind = name.split(":", 1)[0] if ":" in name else "other"
            # 同时统计软件/进程白名单条目（APP:xxx、Software:...、Program:...）
            if name and name not in self.software:
                self.software[name] = {
                    "kind": kind,
                    "crc32": int(item.get("extra") or 0),
                }
        for pair, item in self.black.items():
            name = self.black_names.get(int(item.get("extra") or 0), "")
            item["name"] = name or f"Trojan/Generic!{item['key']}"

    # ---- RAW 数据库 ----
    def read_raw_db(self, path: Path) -> dict[str, bytes]:
        try:
            unpacked, info = decrypt_vardyhfs(path)
        except Exception as exc:  # noqa: BLE001
            self.mark(path, "parse_error", str(exc)[:180])
            self.warn(f"{path.name}: {exc}")
            return {}
        records: dict[str, bytes] = {}
        count = 0
        for idx, (key, _sf, payload) in enumerate(iter_records(unpacked)):
            name, data = parse_named_blob(payload)
            if not name:
                name = f"#{idx}"
            records[name] = data
            count += 1
        self.mark(path, "decrypted_raw", f"记录 {count}（头声明 {info['record_count']}）")
        return records

    def handle_malurl(self, path: Path) -> None:
        records = self.read_raw_db(path)
        for name, data in records.items():
            if name in ("configure", "i18n") or name.endswith("_uri"):
                continue
            obj = _json_loads(data)
            if not isinstance(obj, list):
                continue
            added = 0
            added_ip = 0
            unparsed: list[str] = []
            for raw in obj:
                dom = normalize_domain(raw)
                if dom:
                    self.domains[(dom, f"huorong_{name}")] = f"huorong:malurl/{name}"
                    added += 1
                    continue
                ip = normalize_ip_entry(raw)
                if ip:
                    self.ips[(ip, f"huorong:malurl/{name}")] = f"恶意网址库 IP（{name}）"
                    added_ip += 1
                    continue
                text = str(raw or "").strip()
                if text:
                    unparsed.append(text[:300])
            self.stats[f"malurl_{name}"] = added
            if added_ip:
                self.stats[f"malurl_ip_{name}"] = added_ip
            if unparsed:
                self.policies[("malurl_raw_patterns", name)] = json.dumps(unparsed, ensure_ascii=False)
        for name, data in records.items():
            if name.endswith("_uri"):
                obj = _json_loads(data)
                if isinstance(obj, list) and obj:
                    self.policies[("malurl_uri", name)] = json.dumps(obj, ensure_ascii=False)
                    self.stats[f"malurl_uri_{name}"] = len(obj)

    def handle_urlcls(self, path: Path) -> None:
        records = self.read_raw_db(path)
        for name, data in records.items():
            if name in ("configure", "i18n"):
                continue
            obj = _json_loads(data)
            if not isinstance(obj, list):
                continue
            if name.endswith("_uri"):
                if obj:
                    self.policies[("urlcls_uri", name)] = json.dumps(obj, ensure_ascii=False)
                continue
            added = 0
            added_ip = 0
            unparsed: list[str] = []
            for raw in obj:
                dom = normalize_domain(raw)
                if dom:
                    self.url_categories[(dom, name)] = "huorong:urlcls"
                    added += 1
                    continue
                ip = normalize_ip_entry(raw)
                if ip:
                    self.ips[(ip, f"huorong:urlcls/{name}")] = f"网址分类库 IP（{name}）"
                    added_ip += 1
                    continue
                text = str(raw or "").strip()
                if text:
                    unparsed.append(text[:300])
            self.stats[f"urlcls_{name}"] = added
            if added_ip:
                self.stats[f"urlcls_ip_{name}"] = added_ip
            if unparsed:
                self.policies[("urlcls_raw_patterns", name)] = json.dumps(unparsed, ensure_ascii=False)

    def handle_blkmod(self, path: Path) -> None:
        records = self.read_raw_db(path)
        data = records.get("black.json") or next((v for k, v in records.items() if k.endswith(".json") and k != "i18n"), b"")
        obj = _json_loads(data) if data else None
        if isinstance(obj, list):
            added = 0
            for item in obj:
                if not isinstance(item, dict):
                    continue
                sha = str(item.get("sha256") or "").strip().lower()
                if not sha:
                    sha = hashlib.sha256(json.dumps(item, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
                if sha in self.drivers:
                    continue
                self.drivers[sha] = {
                    "sha256": sha,
                    "filename": str(item.get("originfilename") or ""),
                    "filedesc": str(item.get("filedesc") or ""),
                    "signature": str(item.get("signature") or ""),
                    "desc": str(item.get("desc") or ""),
                    "version": item.get("version") if isinstance(item.get("version"), list) else [],
                }
                added += 1
            self.stats["blocked_drivers"] = added

    def handle_tlswlst(self, path: Path) -> None:
        records = self.read_raw_db(path)
        for name, data in records.items():
            obj = _json_loads(data)
            if obj is None:
                continue
            if name == "trust_hostname.json" and isinstance(obj, list):
                for raw in obj:
                    dom = normalize_domain(raw)
                    if dom:
                        self.trusted_domains[(dom, "huorong:trust_hostname")] = ""
            elif name == "tls_wlst.json" and isinstance(obj, list):
                self.policies[("tls_wlst", "tls_wlst")] = json.dumps(obj, ensure_ascii=False)
                for item in obj:
                    if isinstance(item, dict):
                        dom = normalize_domain(str(item.get("domain") or "").lstrip("*."))
                        if dom:
                            note = str(item.get("subject") or "")[:120]
                            self.trusted_domains[(dom, "huorong:tls_wlst")] = note
            else:
                self.policies[("tlswlst", name)] = json.dumps(obj, ensure_ascii=False)

    def handle_wlst(self, path: Path) -> None:
        records = self.read_raw_db(path)
        for name, data in records.items():
            obj = _json_loads(data)
            if obj is not None:
                self.policies[("wlst", name)] = json.dumps(obj, ensure_ascii=False)
            else:
                text = _decode_text(data)
                self.policies[("wlst", name)] = text if text is not None else data.hex()

    def handle_ipflt(self, path: Path) -> None:
        records = self.read_raw_db(path)
        for name, data in records.items():
            self.policies[("ipflt", name)] = json.dumps(
                {"size": len(data), "hex": data.hex()}, ensure_ascii=False
            )
            self.stats["ipflt_rules"] = self.stats.get("ipflt_rules", 0) + 1

    def handle_generic_raw_db(self, path: Path) -> None:
        records = self.read_raw_db(path)
        stem = path.stem
        for name, data in records.items():
            obj = _json_loads(data)
            if obj is not None:
                self.policies[(f"db:{stem}", name)] = json.dumps(obj, ensure_ascii=False)
            else:
                text = _decode_text(data)
                self.policies[(f"db:{stem}", name)] = (
                    text if (text is not None and len(text) <= 20000) else data.hex()[:40000]
                )

    # ---- SQLite 用户库（复制临时目录后只读） ----
    def _sqlite_copy(self, rel: str) -> Path | None:
        src = self.data_dir / rel
        if not src.is_file():
            return None
        dst = self.tmp_dir / (rel.replace("/", "_").replace("\\", "_"))
        try:
            shutil.copy2(src, dst)
            return dst
        except OSError as exc:
            self.warn(f"复制 {rel} 失败: {exc}")
            return None

    def _open_sqlite(self, src: Path) -> sqlite3.Connection | None:
        try:
            con = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
            return con
        except sqlite3.Error as exc:
            self.warn(f"打开 {src.name} 失败: {exc}")
            return None

    @staticmethod
    def _table_exists(con: sqlite3.Connection, table: str) -> bool:
        row = con.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
        return bool(row)

    def handle_user_db(self, path: Path) -> None:
        dst = self._sqlite_copy("user.db")
        if dst is None:
            return
        con = self._open_sqlite(dst)
        if con is None:
            return
        try:
            tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            notes: list[str] = []
            # 1) 用户自定义恶意网址规则
            if self._table_exists(con, "MalUrlUser_60"):
                n = 0
                for row in con.execute("SELECT name, rules FROM MalUrlUser_60"):
                    rule_name = str(row[0] or "user_malurl")
                    rules = str(row[1] or "")
                    if rules.strip():
                        self.policies[("user_malurl", rule_name[:120])] = rules
                    doms, ips = extract_hosts_from_lines(rules)
                    for dom in doms:
                        self.domains[(dom, "huorong_user_malurl")] = f"huorong:user/{rule_name[:60]}"
                        n += 1
                    for ip in ips:
                        self.ips[(ip, "huorong:user_malurl")] = f"用户恶意网址规则（{rule_name[:60]}）"
                    self.stats["user_malurl_ips"] = len(ips)
                notes.append(f"MalUrlUser_60 域名 {n} / IP {self.stats.get('user_malurl_ips', 0)}")
                self.stats["user_malurl_domains"] = n
            # 2) HTTPS 可信任主机
            if self._table_exists(con, "HTTPSTrustHost_60"):
                n = 0
                for row in con.execute("SELECT hostname FROM HTTPSTrustHost_60"):
                    dom = normalize_domain(row[0])
                    if dom:
                        self.trusted_domains[(dom, "huorong:HTTPSTrustHost")] = ""
                        n += 1
                notes.append(f"HTTPSTrustHost_60 {n}")
                self.stats["user_https_trust"] = n
            # 3) 风险软件（保留 RiskSoftware_60 的每一条记录；只导出程序基名，不导出个人路径/命令行）
            if self._table_exists(con, "RiskSoftware_60"):
                n = 0
                for row in con.execute(
                    "SELECT id, clsname, name, procname, recname FROM RiskSoftware_60 ORDER BY id"
                ):
                    rid, clsname, name, procname, recname = (str(x or "") for x in row)
                    if not name and not recname:
                        continue
                    target = _basename_any(procname)
                    entry_key = f"huorong:rsk:{rid or n}"
                    self.risk_software[entry_key] = {
                        "entry_key": entry_key,
                        "id": rid[:24],
                        "name": (name or target or recname)[:120],
                        "clsname": (clsname or "RSK")[:40],
                        "recname": recname[:160],
                        "target": target[:120],
                        "source": "huorong:RiskSoftware_60",
                    }
                    n += 1
                notes.append(f"RiskSoftware_60 {n} 条（保留全部记录，仅脱敏基名）")
                self.stats["risk_software_rows"] = n
            # 4) HIPS 用户/系统规则摘要、启动项管理等扩展库分别由独立 handler 解析
            if self._table_exists(con, "appport_60"):
                rows = con.execute("SELECT * FROM appport_60 LIMIT 200").fetchall()
                cols = [d[0] for d in con.execute("SELECT * FROM appport_60 LIMIT 1").description]
                self.policies[("user_appport", "appport_60")] = json.dumps(
                    [dict(zip(cols, [str(x) for x in r])) for r in rows], ensure_ascii=False
                )
            self.mark(path, "sqlite_processed", "；".join(notes) or f"表 {len(tables)}")
        except sqlite3.Error as exc:
            self.mark(path, "parse_error", str(exc)[:180])
            self.warn(f"user.db: {exc}")
        finally:
            con.close()

    def handle_ipproto(self, path: Path) -> None:
        dst = self._sqlite_copy("ipproto.db")
        if dst is None:
            return
        con = self._open_sqlite(dst)
        if con is None:
            return
        try:
            n = 0
            if self._table_exists(con, "IPFltBlackList_60"):
                for row in con.execute("SELECT raddr, memo FROM IPFltBlackList_60"):
                    entry = str(row[0] or "").strip()
                    memo = str(row[1] or "").strip()
                    if entry:
                        self.ips[(entry[:120], "huorong:ipproto")] = memo[:400]
                        n += 1
            proto = 0
            if self._table_exists(con, "IPFltProto_60"):
                rows = con.execute("SELECT * FROM IPFltProto_60").fetchall()
                proto = len(rows)
                cols = [d[0] for d in con.execute("SELECT * FROM IPFltProto_60 LIMIT 1").description]
                self.policies[("ipproto_rules", "IPFltProto_60")] = json.dumps(
                    [dict(zip(cols, [str(x) for x in r])) for r in rows], ensure_ascii=False
                )
            self.stats["ip_blacklist"] = n
            self.stats["ipproto_rules"] = proto
            self.mark(path, "sqlite_processed", f"IP 黑名单 {n}；协议规则 {proto}")
        except sqlite3.Error as exc:
            self.mark(path, "parse_error", str(exc)[:180])
            self.warn(f"ipproto.db: {exc}")
        finally:
            con.close()

    def handle_wlfile(self, path: Path) -> None:
        dst = self._sqlite_copy("wlfile.db")
        if dst is None:
            return
        con = self._open_sqlite(dst)
        if con is None:
            return
        try:
            n = 0
            if self._table_exists(con, "TrustRegion_60"):
                cols = [d[0] for d in con.execute("SELECT * FROM TrustRegion_60 LIMIT 1").description]
                for row in con.execute("SELECT * FROM TrustRegion_60"):
                    rec = dict(zip(cols, [str(x or "") for x in row]))
                    fn = rec.get("fn", "")
                    if not fn:
                        continue
                    self.user_trust.append((fn[:500], rec.get("hash", "")[:128],
                                            rec.get("type", "")[:40], rec.get("memo", "")[:240]))
                    n += 1
            self.stats["user_trust"] = n
            self.mark(path, "sqlite_processed", f"信任区 {n}")
        except sqlite3.Error as exc:
            self.mark(path, "parse_error", str(exc)[:180])
            self.warn(f"wlfile.db: {exc}")
        finally:
            con.close()

    def handle_hrfw(self, path: Path) -> None:
        dst = self._sqlite_copy("hrfw.db")
        if dst is None:
            self.mark(path, "inventory_only", "用户网络控制表；未导入自动化策略")
            return
        con = self._open_sqlite(dst)
        if con is None:
            return
        try:
            n = 0
            if self._table_exists(con, "AppNetCtrl_60"):
                rows = con.execute("SELECT * FROM AppNetCtrl_60").fetchall()
                cols = [d[0] for d in con.execute("SELECT * FROM AppNetCtrl_60 LIMIT 1").description]
                n = len(rows)
                self.policies[("hrfw_user", "AppNetCtrl_60")] = json.dumps(
                    [dict(zip(cols, [str(x or "")[:500] for x in r])) for r in rows[:300]],
                    ensure_ascii=False,
                )
            self.mark(path, "sqlite_processed", f"AppNetCtrl_60 {n}")
        except sqlite3.Error as exc:
            self.mark(path, "parse_error", str(exc)[:180])
            self.warn(f"hrfw.db: {exc}")
        finally:
            con.close()

    # ---- 扩展 RAW 库：行为规则 / 启动项画像 / 弹窗 PUP / 下载规则 / 清理目录 ----
    def handle_behavior_db(self, path: Path) -> None:
        records = self.read_raw_db(path)
        total = 0
        for _name, data in records.items():
            obj = _json_any(data)
            if not isinstance(obj, list):
                continue
            for item in obj:
                if not isinstance(item, dict):
                    continue
                rule_name = str(item.get("name") or "").strip()
                if not rule_name:
                    continue
                body = rule_name[4:] if rule_name.startswith("ADV:") else rule_name
                family = body.split("/", 1)[0].strip() or "Other"
                subfamily = body.split("/", 1)[1].split(".", 1)[0] if "/" in body else family
                policies = item.get("policies") if isinstance(item.get("policies"), list) else []
                exceptions = item.get("polexcp") if isinstance(item.get("polexcp"), list) else []
                self.behavior_rules[rule_name[:180]] = {
                    "name": rule_name[:180],
                    "category": family[:80],
                    "subfamily": subfamily[:100],
                    "threshold": int(item.get("threshold") or 0),
                    "policy_count": len(policies),
                    "exception_count": len(exceptions),
                    "has_control": 1 if item.get("control") else 0,
                    "has_timeout": 1 if item.get("timeout") else 0,
                }
                total += 1
        self.stats["behavior_rules"] = len(self.behavior_rules)
        self.mark(path, "behavior_rules_parsed", f"行为规则 {len(self.behavior_rules)} 条（原始项 {total}）")

    def handle_autoruns_db(self, path: Path) -> None:
        records = self.read_raw_db(path)
        i18n = _json_any(records.get("i18n", b"{}")) or {}
        zh = i18n.get("zh-CN") if isinstance(i18n, dict) else {}
        if not isinstance(zh, dict):
            zh = {}
        n = 0
        for kind in ("services", "startup", "taskscheduler"):
            items = _json_any(records.get(kind, b"[]"))
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                name_pattern = str(item.get("name") or "").strip()
                path_pattern = str(item.get("path") or "").strip()
                if not name_pattern and not path_pattern:
                    continue
                desc_key = str(item.get("description") or "").strip()
                desc = str(zh.get(desc_key) or desc_key)
                key = (kind, name_pattern[:260], path_pattern[:260])
                self.autorun_profiles[key] = {
                    "kind": kind,
                    "name_pattern": name_pattern[:260],
                    "path_pattern": path_pattern[:260],
                    "suggest": 1 if int(item.get("suggest") or 0) else 0,
                    "description": desc[:400],
                    "image": str(item.get("image") or "")[:160],
                }
                n += 1
        self.stats["autorun_profiles"] = len(self.autorun_profiles)
        self.mark(path, "autorun_profiles_parsed", f"启动项画像 {len(self.autorun_profiles)} 条")

    def handle_popblk_db(self, path: Path) -> None:
        records = self.read_raw_db(path)
        i18n = _json_any(records.get("i18n", b"{}")) or {}
        zh = i18n.get("zh-CN") if isinstance(i18n, dict) else {}
        if not isinstance(zh, dict):
            zh = {}
        items = _json_any(records.get("popblk", b"[]"))
        n = 0
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                if not name:
                    continue
                display_key = str(item.get("display_name") or "").strip()
                display = str(zh.get(display_key) or display_key or name)
                windows = item.get("windows") if isinstance(item.get("windows"), list) else []
                self.popup_software[name[:120]] = {
                    "name": name[:120],
                    "display_name": display[:160],
                    "window_count": len(windows),
                    "source": "huorong:popblk",
                }
                entry_key = f"huorong:popup:{name}"[:120]
                self.risk_software[entry_key] = {
                    "entry_key": entry_key,
                    "id": "",
                    "name": name[:120],
                    "clsname": "POPUP",
                    "recname": display[:160],
                    "target": "",
                    "source": "huorong:popblk",
                }
                n += 1
        self.stats["popup_software"] = len(self.popup_software)
        self.mark(path, "popup_software_parsed", f"弹窗/PUP 软件规则 {n} 条")

    def handle_download_db(self, path: Path) -> None:
        records = self.read_raw_db(path)
        seen: set[tuple[str, str]] = set()
        total = 0
        for _name, data in records.items():
            obj = _json_any(data)
            if not isinstance(obj, list):
                continue
            for item in obj:
                if not isinstance(item, dict):
                    continue
                proc = _basename_any(item.get("proc"))
                ext = str(item.get("ext") or "").strip().lower()
                if not proc or not ext or (proc, ext) in seen:
                    continue
                seen.add((proc, ext))
                self.download_rules.append([proc, ext])
                total += 1
        self.stats["download_rules"] = len(self.download_rules)
        self.mark(path, "download_rules_parsed", f"下载临时文件规则 {total} 条")

    def handle_sysclean_db(self, path: Path) -> None:
        records = self.read_raw_db(path)
        for name, data in records.items():
            obj = _json_any(data)
            if isinstance(obj, list):
                self.clean_categories[name[:60]] = len(obj)
        self.stats["clean_categories"] = len(self.clean_categories)
        self.mark(path, "clean_catalog_parsed",
                  f"清理目录 {len(self.clean_categories)} 类 / {sum(self.clean_categories.values())} 项")

    # ---- 扩展 SQLite：HIPS 规则与弹窗用户分组 ----
    def handle_hips_db(self, path: Path) -> None:
        dst = self._sqlite_copy("hips.db")
        if dst is None:
            return
        con = self._open_sqlite(dst)
        if con is None:
            return
        try:
            if self._table_exists(con, "HipsSysCfg_60"):
                for clsname, recname, power, tm in con.execute(
                    "SELECT clsname, recname, power, tm FROM HipsSysCfg_60"
                ):
                    c = _norm_hips_cls(clsname)
                    r = str(recname or "").strip()[:180]
                    if not r:
                        continue
                    self.hips_rules[("system_cfg", c, r)] = {
                        "source": "system_cfg", "category": c, "recname": r,
                        "target": "", "power": int(power or 0), "tm": int(tm or 0),
                    }
            if self._table_exists(con, "HipsSysAuto_60"):
                for _id, procname, clsname, recname, power, tm in con.execute(
                    "SELECT id, procname, clsname, recname, power, tm FROM HipsSysAuto_60"
                ):
                    c = _norm_hips_cls(clsname)
                    r = str(recname or "").strip()[:180]
                    if not r:
                        continue
                    self.hips_rules[("system_auto", c, r + "|" + _basename_any(procname))] = {
                        "source": "system_auto", "category": c, "recname": r,
                        "target": _basename_any(procname), "power": int(power or 0),
                        "tm": int(tm or 0),
                    }
            self.stats["hips_system_rules"] = len(self.hips_rules)
            if self._table_exists(con, "HipsUser_60"):
                for rid, recname, power, tm, pols in con.execute(
                    "SELECT id, recname, power, tm, pols FROM HipsUser_60 ORDER BY id"
                ):
                    _label = str(recname or "").strip()
                    if not _label:
                        continue
                    try:
                        arr = json.loads(str(pols or "[]"))
                    except Exception:
                        arr = []
                    actions = sorted({int(x.get("action_type") or 0) for x in arr
                                      if isinstance(x, dict)}) if isinstance(arr, list) else []
                    self.hips_user_rules.append({
                        "id": int(rid or 0), "label": _label[:100],
                        "power": int(power or 0), "tm": int(tm or 0),
                        "action_count": len(arr) if isinstance(arr, list) else 0,
                        "action_types": ",".join(str(a) for a in actions[:12]),
                    })
                self.stats["hips_user_rules"] = len(self.hips_user_rules)
            if self._table_exists(con, "HipsUserAuto_60"):
                for mt, at, c in con.execute(
                    "SELECT mt, at, COUNT(*) FROM HipsUserAuto_60 GROUP BY mt, at"
                ):
                    self.hips_user_auto[(int(mt or 0), int(at or 0))] = int(c or 0)
                self.stats["hips_user_auto_rows"] = sum(self.hips_user_auto.values())
            self.mark(path, "sqlite_processed",
                      f"系统 HIPS {len(self.hips_rules)} / 用户规则 {len(self.hips_user_rules)} / "
                      f"自动放行 {self.stats.get('hips_user_auto_rows', 0)}")
        except sqlite3.Error as exc:
            self.mark(path, "parse_error", str(exc)[:180])
            self.warn(f"hips.db: {exc}")
        finally:
            con.close()

    def handle_popblkuser_db(self, path: Path) -> None:
        dst = self._sqlite_copy("popblkuser.db")
        if dst is None:
            return
        con = self._open_sqlite(dst)
        if con is None:
            return
        try:
            counts: dict[str, int] = {}
            if self._table_exists(con, "BlockItem"):
                for gname, c in con.execute("SELECT gname, COUNT(*) FROM BlockItem GROUP BY gname"):
                    counts[str(gname or "")] = int(c or 0)
            if self._table_exists(con, "BlockGroup"):
                for gname, enable, data in con.execute("SELECT gname, enable, data FROM BlockGroup"):
                    try:
                        obj = json.loads(str(data or "{}"))
                    except Exception:
                        obj = {}
                    windows = obj.get("windows") if isinstance(obj, dict) else []
                    self.popup_groups.append({
                        "gname": str(gname or "")[:120],
                        "enabled": int(enable or 0),
                        "item_count": counts.get(str(gname or ""), 0),
                        "window_count": len(windows) if isinstance(windows, list) else 0,
                    })
            self.stats["popup_groups"] = len(self.popup_groups)
            self.mark(path, "sqlite_processed", f"弹窗用户分组 {len(self.popup_groups)} 个")
        except sqlite3.Error as exc:
            self.mark(path, "parse_error", str(exc)[:180])
            self.warn(f"popblkuser.db: {exc}")
        finally:
            con.close()

    # ---- 总流程 ----
    def run(self) -> None:
        if not self.data_dir.is_dir():
            raise SystemExit(f"火绒数据目录不存在: {self.data_dir}")
        # 1. 核心指纹黑白库
        self.collect_fingerprint_group("white", "hwl*.db")
        self.collect_fingerprint_group("black", "troj*.db")
        self.finalize_fingerprints()
        # 2. RAW 规则库
        handlers = {
            "db/malurl.db": self.handle_malurl,
            "db/urlcls.db": self.handle_urlcls,
            "db/blkmod.db": self.handle_blkmod,
            "db/tlswlst.db": self.handle_tlswlst,
            "db/wlst.db": self.handle_wlst,
            "db/ipflt.db": self.handle_ipflt,
            "db/popblk.db": self.handle_popblk_db,
            "db/download.db": self.handle_download_db,
            "db/webres.db": self.handle_generic_raw_db,
            "db/behav.db": self.handle_behavior_db,
            "db/autoruns.db": self.handle_autoruns_db,
            "db/leakrepair.db": self.handle_generic_raw_db,
            "db/sysclean.db": self.handle_sysclean_db,
        }
        for rel, fn in handlers.items():
            path = self.data_dir / rel
            if path.is_file():
                fn(path)
        # 其它 RAW 库也登记并尽量保留原始记录内容（不遗漏）
        db_dir = self.data_dir / "db"
        if db_dir.is_dir():
            for path in sorted(db_dir.glob("*.db")):
                rel = path.relative_to(self.data_dir).as_posix()
                if rel in handlers or rel in self.inventory:
                    continue
                try:
                    head = path.read_bytes()[:8]
                except OSError:
                    self.mark(path, "read_error")
                    continue
                if head == b"VARDYHFS":
                    self.handle_generic_raw_db(path)
                else:
                    self.mark(path, "inventory_only", f"magic={head.hex()}；非 VARDYHFS")
        # 3. SQLite 用户库
        for name, fn in (
            ("user.db", self.handle_user_db),
            ("ipproto.db", self.handle_ipproto),
            ("wlfile.db", self.handle_wlfile),
            ("hrfw.db", self.handle_hrfw),
            ("hips.db", self.handle_hips_db),
            ("popblkuser.db", self.handle_popblkuser_db),
        ):
            if (self.data_dir / name).is_file():
                fn(self.data_dir / name)
        # 4. 其余文件全部登记（inventory_only / unsupported）
        processed_rel = set(self.inventory)
        for path in sorted(self.data_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(self.data_dir).as_posix()
            if rel in processed_rel:
                continue
            try:
                head = path.read_bytes()[:8] if path.stat().st_size >= 8 else path.read_bytes()
            except OSError:
                self.mark(path, "read_error")
                continue
            if rel == "virdb/crithash.db" or head == b"HREG":
                self.mark(path, "unsupported_format", "magic HREG；关键哈希库，格式未解析，未导入")
            elif rel == "virdb/ml.db" or head == b"HRML":
                self.mark(path, "unsupported_format", "magic HRML；机器学习模型库，未导入")
            elif head == b"VARDYHFS":
                self.mark(path, "inventory_only", "VARDYHFS 库；尚未映射到 DreamAV 表")
            elif rel.startswith("virdb/"):
                self.mark(path, "inventory_only", "特征/属性库（PROP/PSET 记录）；未导入指纹黑白名单")
            elif rel.startswith("scenter/"):
                self.mark(path, "inventory_only", "扫描缓存/中心库；仅统计参考")
            elif rel in ("QuarantineEx.db",):
                self.mark(path, "skipped_private", "隔离区样本索引含个人路径，不导出")
            elif rel.endswith(".db"):
                self.mark(path, "inventory_only", "SQLite 用户库；未映射到自动查杀逻辑")
            else:
                self.mark(path, "inventory_only", "已登记")

    def cleanup(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)


def _write_exports(collector: Collector, export_dir: Path) -> list[str]:
    export_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    def write_text(name: str, header: str, lines: Iterable[str]) -> None:
        path = export_dir / name
        body = "\n".join(lines)
        path.write_text(header + body + ("\n" if body else ""), encoding="utf-8")
        written.append(name)

    dom_lines = [
        f"{dom}\t{cat}\t{src}"
        for (dom, cat), src in sorted(collector.domains.items(), key=lambda kv: (kv[0][0], kv[0][1]))
    ]
    write_text(
        "dreamav_blacklist_domains.tsv",
        "# DreamAV intel export: malicious domains / URL rules\n# columns: domain\\tcategory\\tsource\n",
        dom_lines,
    )
    trust_lines = [
        f"{dom}\t{src}\t{note}"
        for (dom, src), note in sorted(collector.trusted_domains.items(), key=lambda kv: (kv[0][0], kv[0][1]))
    ]
    write_text(
        "dreamav_trusted_domains.tsv",
        "# DreamAV intel export: trusted domains\n# columns: domain\\tsource\\tnote\n",
        trust_lines,
    )
    ip_lines = [
        f"{entry}\t{memo}\t{src}"
        for (entry, src), memo in sorted(collector.ips.items(), key=lambda kv: kv[0][0])
    ]
    write_text(
        "dreamav_ip_blacklist.tsv",
        "# DreamAV intel export: IP blacklist\n# columns: entry\\tmemo\\tsource\n",
        ip_lines,
    )
    soft_lines = [
        f"{name}\t{meta.get('kind', '')}"
        for name, meta in sorted(collector.software.items())
    ]
    write_text(
        "dreamav_software_whitelist.tsv",
        "# DreamAV intel export: software / process whitelist tokens\n# columns: name\\tkind\n",
        soft_lines,
    )
    drivers = sorted(collector.drivers.values(), key=lambda d: (d.get("filename", ""), d.get("sha256", "")))
    (export_dir / "dreamav_blocked_drivers.json").write_text(
        json.dumps({"version": 1, "source": "huorong:blkmod", "count": len(drivers), "items": drivers},
                   ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8",
    )
    written.append("dreamav_blocked_drivers.json")
    # 扩展情报导出（DreamAV 自有 TSV 格式；已脱敏，不含个人路径）
    risk_lines = [
        "\t".join([item.get("entry_key", ""), item.get("clsname", ""), item.get("name", ""),
                   item.get("target", ""), item.get("recname", ""), item.get("source", "")])
        for item in sorted(collector.risk_software.values(),
                           key=lambda x: (str(x.get("clsname", "")), str(x.get("name", "")),
                                          str(x.get("entry_key", ""))))
    ]
    write_text(
        "dreamav_risk_software.tsv",
        "# DreamAV intel export: risk / PUP software\n"
        "# columns: entry_key\\tclsname\\tname\\ttarget_basename\\trecname\\tsource\n",
        risk_lines,
    )
    behavior_lines = [
        "\t".join([item["name"], item["category"], item["subfamily"], str(item["threshold"]),
                   str(item["policy_count"]), str(item["exception_count"]),
                   str(item["has_control"]), str(item["has_timeout"])])
        for item in sorted(collector.behavior_rules.values(), key=lambda x: x["name"])
    ]
    write_text(
        "dreamav_behavior_rules.tsv",
        "# DreamAV intel export: active-defense behavior rule catalog\n"
        "# columns: name\\tfamily\\tsubfamily\\tthreshold\\tpolicy_count\\texception_count\\thas_control\\thas_timeout\n",
        behavior_lines,
    )
    autorun_lines = [
        "\t".join([item["kind"], item["name_pattern"], item["path_pattern"],
                   str(item["suggest"]), item["description"].replace("\t", " ").replace("\n", " ")])
        for item in sorted(collector.autorun_profiles.values(),
                           key=lambda x: (x["kind"], x["name_pattern"], x["path_pattern"]))
    ]
    write_text(
        "dreamav_autorun_profiles.tsv",
        "# DreamAV intel export: autostart profile catalog\n"
        "# columns: kind\\tname_pattern\\tpath_pattern\\tsuggest_disable\\tdescription\n",
        autorun_lines,
    )
    hips_lines = [
        "\t".join([item["source"], item["category"], item["recname"], item.get("target", ""),
                   str(item.get("power", 0)), str(item.get("tm", 0))])
        for item in sorted(collector.hips_rules.values(),
                           key=lambda x: (x["source"], x["category"], x["recname"], x.get("target", "")))
    ]
    write_text(
        "dreamav_hips_rules.tsv",
        "# DreamAV intel export: HIPS protection baseline catalog (sanitized)\n"
        "# columns: source\\tcategory\\trecname\\ttarget_basename\\tpower\\ttm\n",
        hips_lines,
    )
    write_text(
        "dreamav_download_rules.tsv",
        "# DreamAV intel export: in-progress download temp suffix rules\n"
        "# columns: process\\textension\n",
        [f"{proc}\t{ext}" for proc, ext in collector.download_rules],
    )
    # 指纹压缩清单（DreamAV 自有 TSV.GZ 格式）
    for kind, mapping in (("white", collector.white), ("black", collector.black)):
        fname = f"dreamav_{kind}_fingerprints.tsv.gz"
        path = export_dir / fname
        with gzip.open(path, "wt", encoding="utf-8", compresslevel=6) as fh:
            fh.write("# DreamAV fingerprint pack v1\n")
            fh.write("# h1_hex\th2_hex\tkey\tdetection_name\n")
            for (h1, h2), item in sorted(mapping.items()):
                fh.write(f"{h1:08x}\t{h2:016x}\t{item['key']}\t{item['name']}\n")
        written.append(fname)
    return written


def _write_sqlite(collector: Collector, out_dir: Path) -> Path:
    db_path = out_dir / "dreamav_intel.sqlite3"
    tmp = out_dir / "dreamav_intel.sqlite3.tmp"
    if tmp.exists():
        tmp.unlink()
    con = sqlite3.connect(str(tmp))
    try:
        con.execute("PRAGMA journal_mode=OFF")
        con.execute("PRAGMA synchronous=OFF")
        con.execute("PRAGMA temp_store=MEMORY")
        con.executescript(
            """
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE fingerprints (
                kind TEXT NOT NULL, key TEXT NOT NULL,
                h1 INTEGER NOT NULL, h2 TEXT NOT NULL,
                extra INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL,
                PRIMARY KEY (kind, h1, h2)
            );
            CREATE TABLE domains (
                domain TEXT NOT NULL, category TEXT NOT NULL, source TEXT NOT NULL,
                PRIMARY KEY (domain, category)
            );
            CREATE TABLE url_categories (
                domain TEXT NOT NULL, category TEXT NOT NULL, source TEXT NOT NULL,
                PRIMARY KEY (domain, category)
            );
            CREATE TABLE trusted_domains (
                domain TEXT NOT NULL, source TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (domain, source)
            );
            CREATE TABLE ips (
                entry TEXT NOT NULL, memo TEXT NOT NULL DEFAULT '', source TEXT NOT NULL,
                PRIMARY KEY (entry, source)
            );
            CREATE TABLE drivers (
                sha256 TEXT PRIMARY KEY, filename TEXT, filedesc TEXT,
                signature TEXT, desc TEXT, raw TEXT
            );
            CREATE TABLE software_whitelist (
                name TEXT PRIMARY KEY, kind TEXT NOT NULL, crc32 INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE risk_software (
                entry_key TEXT PRIMARY KEY,
                id TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL,
                clsname TEXT NOT NULL DEFAULT '',
                recname TEXT NOT NULL DEFAULT '',
                target TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE behavior_rules (
                name TEXT PRIMARY KEY,
                category TEXT NOT NULL DEFAULT '',
                subfamily TEXT NOT NULL DEFAULT '',
                threshold INTEGER NOT NULL DEFAULT 0,
                policy_count INTEGER NOT NULL DEFAULT 0,
                exception_count INTEGER NOT NULL DEFAULT 0,
                has_control INTEGER NOT NULL DEFAULT 0,
                has_timeout INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE autorun_profiles (
                kind TEXT NOT NULL,
                name_pattern TEXT NOT NULL,
                path_pattern TEXT NOT NULL,
                suggest INTEGER NOT NULL DEFAULT 0,
                description TEXT NOT NULL DEFAULT '',
                image TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (kind, name_pattern, path_pattern)
            );
            CREATE TABLE hips_rules (
                source TEXT NOT NULL,
                category TEXT NOT NULL,
                recname TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                power INTEGER NOT NULL DEFAULT 0,
                tm INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (source, category, recname, target)
            );
            CREATE TABLE hips_user_rules (
                id INTEGER PRIMARY KEY,
                label TEXT NOT NULL,
                power INTEGER NOT NULL DEFAULT 0,
                tm INTEGER NOT NULL DEFAULT 0,
                action_count INTEGER NOT NULL DEFAULT 0,
                action_types TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE hips_user_auto (
                mt INTEGER NOT NULL, at INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (mt, at)
            );
            CREATE TABLE popup_groups (
                gname TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 0,
                item_count INTEGER NOT NULL DEFAULT 0,
                window_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE download_rules (
                proc TEXT NOT NULL, ext TEXT NOT NULL,
                PRIMARY KEY (proc, ext)
            );
            CREATE TABLE clean_catalog (
                category TEXT PRIMARY KEY, item_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE policies (
                kind TEXT NOT NULL, name TEXT NOT NULL, payload TEXT NOT NULL,
                PRIMARY KEY (kind, name)
            );
            CREATE TABLE user_trust (
                path TEXT NOT NULL, hash TEXT NOT NULL DEFAULT '',
                type TEXT NOT NULL DEFAULT '', memo TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE file_inventory (
                path TEXT PRIMARY KEY, size INTEGER NOT NULL,
                status TEXT NOT NULL, note TEXT NOT NULL DEFAULT ''
            );
            """
        )
        # fingerprints
        fp_rows = []
        for kind, mapping in (("white", collector.white), ("black", collector.black)):
            for (h1, h2), item in mapping.items():
                fp_rows.append((kind, item["key"], int(h1), f"{int(h2):016x}",
                                int(item.get("extra") or 0), item["name"]))
        con.executemany("INSERT OR REPLACE INTO fingerprints VALUES (?,?,?,?,?,?)", fp_rows)
        con.executemany(
            "INSERT OR REPLACE INTO domains VALUES (?,?,?)",
            [(d, c, s) for (d, c), s in collector.domains.items()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO url_categories VALUES (?,?,?)",
            [(d, c, s) for (d, c), s in collector.url_categories.items()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO trusted_domains VALUES (?,?,?)",
            [(d, s, n) for (d, s), n in collector.trusted_domains.items()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO ips VALUES (?,?,?)",
            [(e, m, s) for (e, s), m in collector.ips.items()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO drivers VALUES (?,?,?,?,?,?)",
            [(item["sha256"], item["filename"], item["filedesc"], item["signature"],
              item["desc"], json.dumps(item, ensure_ascii=False))
             for item in collector.drivers.values()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO software_whitelist VALUES (?,?,?)",
            [(name, meta.get("kind", ""), int(meta.get("crc32") or 0))
             for name, meta in collector.software.items()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO risk_software VALUES (?,?,?,?,?,?,?)",
            [(key, meta.get("id", ""), meta.get("name", ""), meta.get("clsname", ""),
              meta.get("recname", ""), meta.get("target", ""), meta.get("source", ""))
             for key, meta in collector.risk_software.items()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO behavior_rules VALUES (?,?,?,?,?,?,?,?)",
            [(item["name"], item["category"], item["subfamily"], int(item["threshold"]),
              int(item["policy_count"]), int(item["exception_count"]),
              int(item["has_control"]), int(item["has_timeout"]))
             for item in collector.behavior_rules.values()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO autorun_profiles VALUES (?,?,?,?,?,?)",
            [(item["kind"], item["name_pattern"], item["path_pattern"], int(item["suggest"]),
              item["description"], item["image"])
             for item in collector.autorun_profiles.values()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO hips_rules VALUES (?,?,?,?,?,?)",
            [(item["source"], item["category"], item["recname"], item.get("target", ""),
              int(item.get("power", 0)), int(item.get("tm", 0)))
             for item in collector.hips_rules.values()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO hips_user_rules VALUES (?,?,?,?,?,?)",
            [(item["id"], item["label"], int(item["power"]), int(item["tm"]),
              int(item["action_count"]), item["action_types"])
             for item in collector.hips_user_rules],
        )
        con.executemany(
            "INSERT OR REPLACE INTO hips_user_auto VALUES (?,?,?)",
            [(mt, at, c) for (mt, at), c in collector.hips_user_auto.items()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO popup_groups VALUES (?,?,?,?)",
            [(g["gname"], int(g["enabled"]), int(g["item_count"]), int(g["window_count"]))
             for g in collector.popup_groups],
        )
        con.executemany(
            "INSERT OR REPLACE INTO download_rules VALUES (?,?)",
            [(proc, ext) for proc, ext in collector.download_rules],
        )
        con.executemany(
            "INSERT OR REPLACE INTO clean_catalog VALUES (?,?)",
            [(cat, count) for cat, count in collector.clean_categories.items()],
        )
        con.executemany(
            "INSERT OR REPLACE INTO policies VALUES (?,?,?)",
            [(k, n, p) for (k, n), p in collector.policies.items()],
        )
        con.executemany(
            "INSERT INTO user_trust VALUES (?,?,?,?)", collector.user_trust
        )
        con.executemany(
            "INSERT OR REPLACE INTO file_inventory VALUES (?,?,?,?)",
            [(rel, info.get("size", 0), info.get("status", ""), info.get("note", ""))
             for rel, info in sorted(collector.inventory.items())],
        )
        # domains/url_categories/trusted_domains 的复合主键都以 domain 开头，
        # SQLite 自动主键索引已能覆盖等值/前缀查询，不再重复建单列 domain 索引。
        con.execute("CREATE INDEX idx_risk_name ON risk_software(name)")
        con.execute("CREATE INDEX idx_risk_class ON risk_software(clsname)")
        con.execute("CREATE INDEX idx_behavior_category ON behavior_rules(category)")
        con.execute("CREATE INDEX idx_autorun_kind ON autorun_profiles(kind)")
        con.execute("CREATE INDEX idx_hips_category ON hips_rules(category)")
        con.commit()
    finally:
        con.close()
    os.replace(tmp, db_path)
    return db_path


def run_extract(data_dir: Path, out_dir: Path, *, log=print) -> dict[str, Any]:
    data_dir = Path(data_dir)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    collector = Collector(data_dir, out_dir)
    started = time.time()
    try:
        collector.run()
        export_dir = out_dir / "exports"
        exports = _write_exports(collector, export_dir)
        db_path = _write_sqlite(collector, out_dir)
    finally:
        collector.cleanup()
    status_counts: dict[str, int] = {}
    for info in collector.inventory.values():
        st = str(info.get("status") or "unknown")
        status_counts[st] = status_counts.get(st, 0) + 1
    counts = {
        "white_fingerprints": len(collector.white),
        "black_fingerprints": len(collector.black),
        "malicious_domains": len({d for d, _ in collector.domains}),
        "malicious_domain_rows": len(collector.domains),
        "url_category_rows": len(collector.url_categories),
        "trusted_domains": len({d for d, _ in collector.trusted_domains}),
        "ips": len({e for e, _ in collector.ips}),
        "blocked_drivers": len(collector.drivers),
        "software_whitelist": len(collector.software),
        "risk_software": len(collector.risk_software),
        "risk_software_rsk": sum(1 for m in collector.risk_software.values()
                                  if str(m.get("clsname")) != "POPUP"),
        "risk_software_popup": len(collector.popup_software),
        "behavior_rules": len(collector.behavior_rules),
        "autorun_profiles": len(collector.autorun_profiles),
        "hips_system_rules": len(collector.hips_rules),
        "hips_user_rules": len(collector.hips_user_rules),
        "hips_user_auto_rows": sum(collector.hips_user_auto.values()),
        "popup_groups": len(collector.popup_groups),
        "download_rules": len(collector.download_rules),
        "clean_categories": len(collector.clean_categories),
        "policies": len(collector.policies),
        "user_trust": len(collector.user_trust),
        "inventory_files": len(collector.inventory),
    }
    manifest = {
        "schema_version": 2,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_sec": round(time.time() - started, 2),
        "source": "huorong-readonly-converted",
        "source_dir": str(data_dir),
        "db_file": db_path.name,
        "db_sha256": hashlib.sha256(db_path.read_bytes()).hexdigest(),
        "counts": counts,
        "stats": dict(sorted(collector.stats.items())),
        "inventory": {
            "total": len(collector.inventory),
            "by_status": status_counts,
        },
        "exports": exports,
        "warnings": collector.warnings[:80],
        "note": (
            "DreamAV 自有本地情报格式：火绒原始私有库仅做只读取证式解析，"
            "不复制原始库；指纹名与 h1/h2 语义来自逆向分析，"
            "当前非 PE 数据流特征可直接匹配，PE 专用规范化哈希暂未纳入。"
        ),
    }
    manifest_path = out_dir / "dreamav_intel_manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    manifest["db_path"] = str(db_path)
    manifest["manifest_path"] = str(manifest_path)
    log(f"DreamAV 情报库生成完成: {db_path}")
    log(f"  白名单指纹 {counts['white_fingerprints']} / 黑名单指纹 {counts['black_fingerprints']}")
    log(f"  恶意域名 {counts['malicious_domains']} / 可信域名 {counts['trusted_domains']} / IP {counts['ips']}")
    log(f"  驱动黑名单 {counts['blocked_drivers']} / 软件白名单 {counts['software_whitelist']} / 风险软件 {counts['risk_software']}")
    log(f"  盘点文件 {counts['inventory_files']} / 状态 {status_counts}")
    return manifest


def main(argv: list[str] | None = None) -> int:
    default_data = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Huorong" / "Sysdiag"
    default_out = Path(__file__).resolve().parents[2] / "data" / "intel"
    parser = argparse.ArgumentParser(description="提取火绒库并转换为 DreamAV 自有情报格式（只读源目录）")
    parser.add_argument("--data-dir", default=str(default_data), help="火绒数据目录（只读）")
    parser.add_argument("--out-dir", default=str(default_out), help="DreamAV 情报输出目录")
    args = parser.parse_args(argv)
    manifest = run_extract(Path(args.data_dir), Path(args.out_dir))
    print(json.dumps(manifest["counts"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())