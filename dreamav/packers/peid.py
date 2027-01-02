"""PEiD 签名库：解析与匹配。

PEiD 的 userdb.txt 是事实标准格式：

    [名称]
    signature = 60 E8 00 ?? 00 00 ...
    ep_only = true

``ep_only = true`` 表示只在程序入口点处匹配（绝大多数壳签名都是这样），
``false`` 表示在文件任意位置匹配。

为什么要有索引：库里 5000+ 条签名，若逐条对全文件做通配匹配是
``5000 × 文件大小 × 签名长度``，几 MB 的样本要跑几十秒。按「签名首字节」
建倒排索引后，每个文件偏移只需要查一次表。

V8 进一步：``PeidMatcher.scan``（全文件签名）是本机 PE 扫描的最大瓶颈。
旧实现要遍历前 N 字节的**每一个偏移**，每个偏移再试几十条首字节通配签名
（纯 Python 循环），128KB 文件实测 240ms、最慢 5.8s。现在改成：

1. 只对「非入口点」签名（``ep_only=false``）建一个 ``pyahocorasick`` 自动机；
   每条签名取「最长的连续精确字节子串」作为锚点（anchor），一次扫过数据就能
   拿到所有可能命中的 (偏移, 签名) 候选；
2. 候选偏移再走原逻辑做完整掩码验证（``_verify_plan``，精确段用 C 级
   ``bytes ==`` 比较），并且**严格按旧实现的顺序**（偏移升序；同偏移先
   「首字节精确桶」后「首字节通配列表」）产出命中、仍在上限 8 条时提前返回；
3. 锚点候选过多时回退到旧的逐偏移实现（``_scan_legacy``），宁慢不变；
4. 签名解析 + 桶/自动机构建按 db 文件 (mtime, size) 做进程内缓存，worker
   启动时不再重复解析 5591 条签名；解析后的签名表还会按 db 身份、名称过滤器
   和结构版本写入定长二进制派生缓存（非 pickle，CRC 校验，损坏自动回退重解析），
   新进程可跳过 userdb 文本解析与分词。
5. ``len(data) < 4096`` 直接短路（这么小的文件放不下壳 stub）。

一致性证据见 ``tools/test_peid_parity.py`` 与 ``docs/V8_PEID_PERF.md``：
新旧实现对每个文件逐字段（name/offset/ep_only + 顺序）完全一致。
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import tempfile
import threading
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from ..config import RULES_DIR

try:  # 多模式锚点索引；缺失时整条链路自动回退到旧实现（慢但一致）
    import ahocorasick  # type: ignore[import-untyped]
except Exception:  # pragma: no cover - 依赖缺失时的安全回退
    ahocorasick = None  # type: ignore[assignment]

DEFAULT_DB = RULES_DIR / "peid" / "userdb.txt"

# 只关心「打包器/保护器」，忽略编译器指纹
PACKER_NAME_PATTERN = re.compile(
    r"upx|aspack|asprotect|aspr|themida|winlicense|vmprotect|vmp|enigma|mpress|pecompact|"
    r"petite|fsg|nspack|npack|armadillo|obsidium|packman|pex|pelock|mew|neolite|"
    r"yoda|morphine|kkrunchy|tElock|telock|svkp|sdprotector|winupack|upack|crypt|packed|protect|"
    r"silent|pklite|exestealth|shrink|compress|obfus|molebox|thinstall|boxed",
    re.IGNORECASE,
)

_SECTION_RE = re.compile(r"^\[(.+?)\]\s*$")
_SIG_RE = re.compile(r"^signature\s*=\s*(.+?)\s*$", re.IGNORECASE)
_EP_RE = re.compile(r"^ep_only\s*=\s*(\w+)\s*$", re.IGNORECASE)

# scan() 的硬上限：命中这么多条就停止（旧实现同样是 8，见 _scan_legacy）
_SCAN_HIT_LIMIT = 8
# 小于该长度的文件不可能包含壳 stub（读盘/PE 特征阶段已过滤，这里是二次护栏）
MIN_SCAN_BYTES = 4096
# 候选偏移超过该数量说明锚点区分度不够（异常样本/自定义签名），回退旧实现
_SCAN_CANDIDATE_CAP = 100_000
# SAMS 批量搜索首次容量；超出时按 total 重试，超过该上限则回退 AC 精确路径
_SAMS_FIRST_CAPACITY = 256
_SAMS_RETRY_CAP = 65_536
# 进程内缓存条目上限（正常只有一个 db 文件 × 一个 name_filter）
_INDEX_CACHE_MAX = 8


@dataclass
class PackerSignature:
    name: str
    pattern: bytes
    mask: bytes          # 0xFF = 精确匹配，0x00 = 通配
    ep_only: bool
    length: int


@dataclass
class PackerHit:
    name: str
    offset: int
    ep_only: bool

    def to_dict(self) -> dict:
        return {"name": self.name, "offset": self.offset, "ep_only": self.ep_only}


@dataclass(frozen=True)
class _SigPlan:
    """签名的验证计划：连续精确字节段 + 逐字节掩码检查。

    与旧的逐字节循环语义完全一致：先按 0xFF 连续段整段比较，再逐个检查
    通配（含半字节通配）位置。
    """

    length: int
    runs: tuple[tuple[int, int, bytes], ...]      # (start, end, 期望字节)
    wilds: tuple[tuple[int, int, int], ...]       # (index, mask, pattern)


class _PeidBackends:
    """场景化懒加载后端：EP 匹配只查签名表，触发全文件 scan 时才建 SAMS/AC。

    SAMS 与 AC 自动机构建都需要几十毫秒且常驻内存；生产上绝大多数 PE 只调用
    ``match_at``（入口点），旧实现却在索引构建时把两者都建好。这里把构建推迟到
    第一次 ``scan``，并用锁保证多线程只构建一次；SAMS 失败/截断时再懒建 AC
    作为精确回退。
    """

    def __init__(self, signatures: tuple[PackerSignature, ...],
                 anchors: dict[bytes, list[tuple[int, int, int, int]]],
                 always_scan: tuple[int, ...]) -> None:
        self.signatures = signatures
        self.anchors = anchors
        self.always_scan = frozenset(always_scan)
        self._lock = threading.Lock()
        self._sams_built = False
        self._sams_closed = False
        self._sams_generation = -1
        self._sams: object | None = None
        self._sams_sigs: tuple[int, ...] = ()
        self._automaton_built = False
        self._automaton: object | None = None

    def sams(self) -> object | None:
        with self._lock:
            if self._sams_closed:
                return None
            sams_mod = None
            generation = -1
            available = False
            try:
                from ..scan import sams as sams_mod

                generation = sams_mod.backend_generation()
                available = sams_mod.available()
            except Exception:  # noqa: BLE001 - 原生后端不可用
                pass
            if self._sams_built and self._sams_generation == generation:
                return self._sams
            if self._sams is not None:
                try:
                    self._sams.close()
                except Exception:  # noqa: BLE001
                    pass
                self._sams = None
                self._sams_sigs = ()
            self._sams_built = True
            self._sams_generation = generation
            if not available or sams_mod is None:
                return None
            try:
                patterns: list[tuple[int, bytes, bytes]] = []
                for sig_idx, sig in enumerate(self.signatures):
                    if sig.ep_only or sig_idx in self.always_scan:
                        continue
                    patterns.append((sig_idx, sig.pattern, sig.mask))
                if patterns:
                    self._sams = sams_mod.MaskedMatcher(patterns)
                    self._sams_sigs = tuple(item[0] for item in patterns)
            except Exception:  # noqa: BLE001 - 原生后端失败一律回退
                self._sams = None
                self._sams_sigs = ()
            return self._sams

    @property
    def sams_sigs(self) -> tuple[int, ...]:
        return self._sams_sigs

    def automaton(self) -> object | None:
        with self._lock:
            if not self._automaton_built:
                self._automaton_built = True
                if self.anchors and ahocorasick is not None:
                    try:
                        automaton = ahocorasick.Automaton()
                        # KEY_STRING 只接受 str：latin-1 解码是 1:1 字节映射，命中下标仍是字节偏移
                        for anchor_bytes, payload in self.anchors.items():
                            automaton.add_word(anchor_bytes.decode("latin-1"), tuple(payload))
                        automaton.make_automaton()
                        self._automaton = automaton
                    except Exception:  # pragma: no cover - 自动机构建失败就回退
                        self._automaton = None
            return self._automaton

    def close(self) -> None:
        with self._lock:
            self._sams_closed = True
            if self._sams is not None:
                try:
                    self._sams.close()
                except Exception:  # noqa: BLE001
                    pass
                self._sams = None
                self._sams_sigs = ()


@dataclass(frozen=True)
class _PeidIndex:
    """一个 (db, name_filter) 对应的不可变索引，可被多个实例/线程共享。"""

    signatures: tuple[PackerSignature, ...]
    plans: tuple[_SigPlan, ...]

    # 兼容旧属性（旧实现/外部可能按这些名字取用）
    by_first_byte: dict[int, tuple[PackerSignature, ...]]
    wildcard_first: tuple[PackerSignature, ...]

    # match_at：入口点签名（ep_only=true），保持「通配列表 → 精确桶」的旧顺序
    ep_wildcard_first: tuple[tuple[PackerSignature, _SigPlan], ...]
    ep_by_first_byte: dict[int, tuple[tuple[PackerSignature, _SigPlan], ...]]

    # scan：非入口点签名的锚点索引与懒加载原生后端
    anchor_sigs: int               # 进入自动机的签名数（>0 且 automaton=None 说明依赖缺失）
    max_scan_sig_len: int
    # 低熵锚点（整段都是同一个字节，如 12 个 0x00）：这类锚点在零填充里会
    # 重叠命中成千上万次，进自动机会把候选表撑爆，改用正则一次 C 扫描定位。
    regex_anchors: tuple[tuple[int, int, re.Pattern[bytes]], ...]  # (sig_idx, bucket, pattern)
    always_scan: tuple[int, ...]   # 全是通配字节的签名：任何偏移都能匹配
    backend: _PeidBackends

    @property
    def automaton(self) -> object | None:
        return self.backend.automaton()

    @property
    def sams(self) -> object | None:
        return self.backend.sams()

    @property
    def sams_sigs(self) -> tuple[int, ...]:
        return self.backend.sams_sigs


_SINGLE_HEX_TOKEN = re.compile(r"(?<!\S)([0-9A-Fa-f?])(?!\S)")
_MASK_HEX_TRANS = str.maketrans({
    **{ch: "F" for ch in "0123456789abcdefABCDEF"},
    "?": "0",
})


def _parse_tokens(text: str) -> tuple[bytes, bytes] | None:
    """把 "60 E8 ?? 00" 解析成 (字节, 掩码)。支持 `?` 半字节通配。

    旧实现逐 token 调 int(...,16)/append，PEiD 库 2905 条签名约 40 万 token，
    冷启动要 ~230ms。这里先做 O(n) 的 token 长度校验，再交给 C 实现的
    bytes.fromhex 解码字节与掩码（掩码高/低半字节分别映射成 F/0），实测约快 4×，
    对合法/非法 token 的返回值与旧实现逐项一致。
    """
    parts = text.split()
    if not parts or max(map(len, parts)) > 2:
        return None
    if min(map(len, parts)) == 1:
        text = _SINGLE_HEX_TOKEN.sub(r"\1\1", text)
        compact = "".join(text.split())
    else:
        compact = "".join(parts)
    try:
        if "?" in compact:
            pattern = bytes.fromhex(compact.replace("?", "0"))
            mask = bytes.fromhex(compact.translate(_MASK_HEX_TRANS))
        else:
            pattern = bytes.fromhex(compact)
            mask = b"\xff" * len(pattern)
    except ValueError:
        return None
    if not pattern:
        return None
    return pattern, mask


_PACKER_NAME_TOKENS = tuple(
    sorted({part.lower() for part in PACKER_NAME_PATTERN.pattern.split("|") if part})
)
# 低大小写正则匹配比逐 token 子串循环更适合扫描数千条签名名；仅用于纯 ASCII
# 名称（非 ASCII 仍回退原 IGNORECASE 正则，保持与原筛选完全一致）。
_PACKER_NAME_LOWER_RE = re.compile("|".join(re.escape(tok) for tok in _PACKER_NAME_TOKENS))


def _signature_name_selected(name_filter: re.Pattern[str] | None, name: str) -> bool:
    if name_filter is None:
        return True
    if name_filter is PACKER_NAME_PATTERN and name.isascii():
        return _PACKER_NAME_LOWER_RE.search(name.lower()) is not None
    return bool(name_filter.search(name))


def load_signatures(
    db_path: Path | str = DEFAULT_DB,
    *,
    name_filter: re.Pattern[str] | None = None,
) -> list[PackerSignature]:
    """解析 PEiD userdb。

    ``name_filter`` 可选：在解析 token 前先按签名名过滤，避免为最终不会
    使用的签名做 hex/掩码解码（完整库 5591 条中约一半与壳识别无关）；
    过滤结果与先全量解析再筛选逐项一致。
    """
    path = Path(db_path)
    if not path.exists():
        return []

    signatures: list[PackerSignature] = []
    name: str | None = None
    signature_text: str | None = None
    ep_only = True

    def flush() -> None:
        nonlocal name, signature_text, ep_only
        if name and signature_text and _signature_name_selected(name_filter, name):
            parsed = _parse_tokens(signature_text)
            if parsed:
                pattern, mask = parsed
                signatures.append(PackerSignature(name, pattern, mask, ep_only, len(pattern)))
        name = signature_text = None
        ep_only = True

    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line[0] == ";":
            continue
        # userdb.txt 是固定三键格式：[名称] / signature = / ep_only =。
        # 逐行用字符串切分替代 3 次正则 match，5591 条签名冷解析约快 1.8×；
        # 非 ASCII 的 ep_only 取值仍回退原正则，保证与旧实现逐项一致。
        if line[0] == "[" and line[-1] == "]" and len(line) > 2:
            flush()
            name = line[1:-1].strip()
            continue
        eq = line.find("=")
        if eq <= 0:
            continue
        key = line[:eq].strip().lower()
        if key == "signature":
            value = line[eq + 1 :].strip()
            if value:
                signature_text = value
            continue
        if key == "ep_only":
            value = line[eq + 1 :].strip()
            if value and value.isascii() and all(ch.isalnum() or ch == "_" for ch in value):
                ep_only = value.lower() in ("true", "1", "yes")
            else:
                ep = _EP_RE.match(line)
                if ep:
                    ep_only = ep.group(1).lower() in ("true", "1", "yes")
            continue
    flush()
    return signatures


def entry_point_offset(data: bytes) -> int | None:
    """PE 入口点的**文件偏移**（不是 RVA）。签名里的 ep_only 都是在文件偏移处比对的。"""
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            return None
        num_sections = int.from_bytes(data[e_lfanew + 6 : e_lfanew + 8], "little")
        opt_size = int.from_bytes(data[e_lfanew + 20 : e_lfanew + 22], "little")
        opt_off = e_lfanew + 24
        if opt_off + opt_size > len(data):
            return None
        entry_rva = int.from_bytes(data[opt_off + 16 : opt_off + 20], "little")
        size_of_headers = int.from_bytes(data[opt_off + 60 : opt_off + 64], "little")
        if entry_rva == 0:
            return None

        section_off = opt_off + opt_size
        for i in range(min(num_sections, 96)):
            entry = section_off + i * 40
            if entry + 40 > len(data):
                break
            vsize = int.from_bytes(data[entry + 8 : entry + 12], "little")
            vaddr = int.from_bytes(data[entry + 12 : entry + 16], "little")
            raw_size = int.from_bytes(data[entry + 16 : entry + 20], "little")
            raw_ptr = int.from_bytes(data[entry + 20 : entry + 24], "little")
            if vaddr <= entry_rva < vaddr + max(vsize, raw_size):
                offset = raw_ptr + (entry_rva - vaddr)
                return offset if 0 <= offset < len(data) else None
        if entry_rva < size_of_headers and entry_rva < len(data):
            return entry_rva
        return None
    except (IndexError, ValueError):
        return None


# --------------------------------------------------------------------------- 索引构建 / 缓存
_SIG_CACHE: dict[tuple, tuple[PackerSignature, ...]] = {}
_INDEX_CACHE: dict[tuple, _PeidIndex] = {}
_CACHE_LOCK = threading.Lock()

# 解析后的签名表跨进程派生缓存（不是 pickle：只按固定结构解析，损坏即回退重解析）。
# 旧版每个新进程都要重新读 userdb.txt、分词并过滤 2904 条签名，约 70-120ms。
_SIG_CACHE_SCHEMA = 1
_SIG_CACHE_MAGIC = b"DREAMAV_PEIDX\x00\x01\x00"
_SIG_CACHE_HEADER = struct.Struct("<16sIIQII")
_SIG_CACHE_RECORD = struct.Struct("<IIIB")
_SIG_CACHE_MAX_BYTES = 64 * 1024 * 1024
_SIG_CACHE_MAX_COUNT = 1_000_000
_SIG_CACHE_MAX_NAME = 4096
_SIG_CACHE_MAX_PATTERN = 65_536
# b"\x01" 标记通配位，b"\x00" 标记 0xFF 精确位（给 _build_plan 的 C 级查找用）
_WILDCARD_FLAG_TABLE = bytes(0 if value == 0xFF else 1 for value in range(256))
_WILDCARD_FLAG = b"\x01"


def _sig_cache_path(
    cache_dir: Path | str,
    identity: tuple[str, int, int],
    filter_key: tuple[str, int] | None,
) -> Path:
    digest = hashlib.blake2b(digest_size=16)
    digest.update(f"peid-cache-v{_SIG_CACHE_SCHEMA}\0".encode("ascii"))
    digest.update(str(identity[0]).encode("utf-8", "surrogatepass"))
    digest.update(b"\0")
    digest.update(f"{int(identity[1])}:{int(identity[2])}".encode("ascii"))
    digest.update(b"\0")
    if filter_key is None:
        digest.update(b"filter:none\0")
    else:
        digest.update(b"filter:")
        digest.update(str(filter_key[0]).encode("utf-8", "surrogatepass"))
        digest.update(b"\0")
        digest.update(str(int(filter_key[1])).encode("ascii"))
        digest.update(b"\0")
    return Path(cache_dir) / f"peid-{digest.hexdigest()}.bin"


def _decode_sig_cache(raw: bytes) -> tuple[PackerSignature, ...] | None:
    header_size = _SIG_CACHE_HEADER.size
    if len(raw) < header_size:
        return None
    try:
        magic, schema, count, payload_len, crc, reserved = (
            _SIG_CACHE_HEADER.unpack_from(raw, 0)
        )
    except struct.error:
        return None
    if (
        magic != _SIG_CACHE_MAGIC
        or schema != _SIG_CACHE_SCHEMA
        or reserved != 0
        or count > _SIG_CACHE_MAX_COUNT
        or payload_len != len(raw) - header_size
    ):
        return None
    payload = memoryview(raw)[header_size:]
    if (zlib.crc32(payload) & 0xFFFFFFFF) != crc:
        return None
    signatures: list[PackerSignature] = []
    offset = 0
    total = len(payload)
    record_size = _SIG_CACHE_RECORD.size
    try:
        for _ in range(int(count)):
            if offset + record_size > total:
                return None
            name_len, pattern_len, mask_len, ep_only = _SIG_CACHE_RECORD.unpack_from(
                payload, offset
            )
            offset += record_size
            if (
                pattern_len == 0
                or pattern_len != mask_len
                or ep_only not in (0, 1)
                or name_len > _SIG_CACHE_MAX_NAME
                or pattern_len > _SIG_CACHE_MAX_PATTERN
                or offset + name_len + pattern_len + mask_len > total
            ):
                return None
            name = bytes(payload[offset : offset + name_len]).decode(
                "utf-8", "surrogatepass"
            )
            offset += name_len
            pattern = bytes(payload[offset : offset + pattern_len])
            offset += pattern_len
            mask = bytes(payload[offset : offset + mask_len])
            offset += mask_len
            signatures.append(
                PackerSignature(name, pattern, mask, bool(ep_only), int(pattern_len))
            )
    except (struct.error, UnicodeError, ValueError):
        return None
    if offset != total:
        return None
    return tuple(signatures)


def _encode_sig_cache(signatures: tuple[PackerSignature, ...]) -> bytes | None:
    payload = bytearray()
    for sig in signatures:
        name = sig.name.encode("utf-8", "surrogatepass")
        pattern = bytes(sig.pattern)
        mask = bytes(sig.mask)
        if (
            not pattern
            or len(pattern) != len(mask)
            or len(name) > _SIG_CACHE_MAX_NAME
            or len(pattern) > _SIG_CACHE_MAX_PATTERN
        ):
            return None
        payload.extend(
            _SIG_CACHE_RECORD.pack(
                len(name), len(pattern), len(mask), 1 if sig.ep_only else 0
            )
        )
        payload.extend(name)
        payload.extend(pattern)
        payload.extend(mask)
    header = _SIG_CACHE_HEADER.pack(
        _SIG_CACHE_MAGIC,
        _SIG_CACHE_SCHEMA,
        len(signatures),
        len(payload),
        zlib.crc32(payload) & 0xFFFFFFFF,
        0,
    )
    return bytes(header) + payload


def _load_sig_disk_cache(
    cache_path: Path,
) -> tuple[PackerSignature, ...] | None:
    try:
        if cache_path.stat().st_size > _SIG_CACHE_MAX_BYTES:
            return None
        raw = cache_path.read_bytes()
    except OSError:
        return None
    return _decode_sig_cache(raw)


def _store_sig_disk_cache(
    cache_path: Path, signatures: tuple[PackerSignature, ...],
) -> None:
    data = _encode_sig_cache(signatures)
    if data is None:
        return
    tmp_path = ""
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(
            prefix=cache_path.name + ".", suffix=".tmp",
            dir=str(cache_path.parent),
        )
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_path, cache_path)
        tmp_path = ""
    except OSError:
        pass
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _build_plan(sig: PackerSignature) -> _SigPlan:
    """拆出连续精确段与通配位；用 bytes.find 跳过精确段，减少逐字节 Python 循环。"""
    mask = sig.mask
    pattern = sig.pattern
    flags = mask.translate(_WILDCARD_FLAG_TABLE)
    runs: list[tuple[int, int, bytes]] = []
    wilds: list[tuple[int, int, int]] = []
    pos = 0
    mask_len = len(mask)
    while pos < mask_len:
        wild = flags.find(_WILDCARD_FLAG, pos)
        if wild < 0:
            if pos < sig.length:
                runs.append((pos, sig.length, pattern[pos:]))
            break
        if wild > pos:
            runs.append((pos, wild, pattern[pos:wild]))
        wilds.append((wild, mask[wild], pattern[wild]))
        pos = wild + 1
    return _SigPlan(sig.length, tuple(runs), tuple(wilds))


def _compile_scan_regex(sig: PackerSignature) -> re.Pattern[bytes]:
    """低熵签名的整条正则（lookahead → 允许重叠），语义与逐字节掩码比较一致。"""
    parts: list[bytes] = []
    for value, mk in zip(sig.pattern, sig.mask):
        allowed = bytes(b for b in range(256) if (b & mk) == (value & mk))
        if len(allowed) == 256:
            parts.append(b"(?s:.)")
        elif len(allowed) == 1:
            parts.append(re.escape(allowed))
        else:
            parts.append(b"[" + b"".join(re.escape(bytes((b,))) for b in allowed) + b"]")
    return re.compile(b"(?=" + b"".join(parts) + b")", re.DOTALL)


def _build_index(signatures: tuple[PackerSignature, ...]) -> _PeidIndex:
    plans = tuple(_build_plan(sig) for sig in signatures)

    by_first_byte: dict[int, list[PackerSignature]] = {}
    wildcard_first: list[PackerSignature] = []
    ep_wildcard_first: list[tuple[PackerSignature, _SigPlan]] = []
    ep_by_first_byte: dict[int, list[tuple[PackerSignature, _SigPlan]]] = {}
    max_scan_len = 0
    anchors: dict[bytes, list[tuple[int, int, int, int]]] = {}  # anchor -> [(sig_idx, anchor_pos, anchor_len, bucket)]
    regex_anchors: list[tuple[int, int, re.Pattern[bytes]]] = []
    always_scan: list[int] = []

    for idx, sig in enumerate(signatures):
        plan = plans[idx]
        if sig.mask[0] == 0xFF:
            by_first_byte.setdefault(sig.pattern[0], []).append(sig)
        else:
            wildcard_first.append(sig)
        if sig.ep_only:
            pair = (sig, plan)
            if sig.mask[0] == 0xFF:
                ep_by_first_byte.setdefault(sig.pattern[0], []).append(pair)
            else:
                ep_wildcard_first.append(pair)
            continue

        # ---- 非入口点签名：挑一段最「稀有」的连续精确字节段做锚点 ----
        max_scan_len = max(max_scan_len, sig.length)
        if not plan.runs:
            always_scan.append(idx)
            continue
        bucket = 0 if sig.mask[0] == 0xFF else 1
        # 优先字节种类多的（区分度高），同分取更长的
        anchor_start, anchor_end, anchor_bytes = max(
            plan.runs, key=lambda r: (len(set(r[2])), r[1] - r[0])
        )
        if len(set(anchor_bytes)) >= 2:
            anchors.setdefault(anchor_bytes, []).append(
                (idx, anchor_start, len(anchor_bytes), bucket)
            )
        else:
            regex_anchors.append((idx, bucket, _compile_scan_regex(sig)))

    return _PeidIndex(
        signatures=signatures,
        plans=plans,
        by_first_byte={k: tuple(v) for k, v in by_first_byte.items()},
        wildcard_first=tuple(wildcard_first),
        ep_wildcard_first=tuple(ep_wildcard_first),
        ep_by_first_byte={k: tuple(v) for k, v in ep_by_first_byte.items()},
        anchor_sigs=sum(len(v) for v in anchors.values()),
        max_scan_sig_len=max_scan_len,
        regex_anchors=tuple(regex_anchors),
        always_scan=tuple(always_scan),
        backend=_PeidBackends(signatures, anchors, tuple(always_scan)),
    )


def _db_identity(path: Path) -> tuple[str, int, int]:
    try:
        st = path.stat()
        return (str(path.resolve()), int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return (str(path), 0, -1)


def _sams_backend_generation() -> int:
    try:
        from ..scan import sams as sams_mod

        return int(sams_mod.backend_generation())
    except Exception:  # noqa: BLE001
        return 0


def _cached_index(
    db_path: Path | str,
    name_filter: re.Pattern[str] | None,
    *,
    cache_dir: Path | str | None = None,
) -> _PeidIndex:
    """db 文件 (mtime, size) + SAMS 后端代数的进程内缓存：切换 DLL 后缓存失效。

    传入 ``cache_dir`` 时，解析后的签名表还会按 db 身份/过滤器/结构版本写入
    紧凑二进制派生缓存；跨进程命中可跳过 userdb 文本解析与分词。
    """
    path = Path(db_path)
    identity = _db_identity(path)
    filter_key = (
        (name_filter.pattern, int(name_filter.flags))
        if name_filter is not None else None
    )
    key = (
        identity,
        filter_key,
        _sams_backend_generation(),
    )
    with _CACHE_LOCK:
        cached = _INDEX_CACHE.get(key)
    if cached is not None:
        return cached

    sig_key = (identity, filter_key)
    with _CACHE_LOCK:
        selected = _SIG_CACHE.get(sig_key)
    if selected is None:
        disk_path = (
            _sig_cache_path(cache_dir, identity, filter_key)
            if cache_dir is not None else None
        )
        loaded = _load_sig_disk_cache(disk_path) if disk_path is not None else None
        if loaded is not None:
            selected = loaded
        else:
            parsed = tuple(load_signatures(path, name_filter=name_filter))
            selected = parsed
            if disk_path is not None:
                _store_sig_disk_cache(disk_path, selected)
        with _CACHE_LOCK:
            if len(_SIG_CACHE) >= _INDEX_CACHE_MAX and sig_key not in _SIG_CACHE:
                _SIG_CACHE.pop(next(iter(_SIG_CACHE)), None)
            _SIG_CACHE[sig_key] = selected
    index = _build_index(selected)
    with _CACHE_LOCK:
        # 并发构建时后写覆盖前者，内容等价；顺手做容量裁剪
        if len(_INDEX_CACHE) >= _INDEX_CACHE_MAX and key not in _INDEX_CACHE:
            _INDEX_CACHE.pop(next(iter(_INDEX_CACHE)), None)
        _INDEX_CACHE[key] = index
    return index


def clear_index_cache() -> None:
    """测试/热更新用：清空进程内签名索引缓存。"""
    with _CACHE_LOCK:
        removed = list(_INDEX_CACHE.values())
        _INDEX_CACHE.clear()
        _SIG_CACHE.clear()
    for index in removed:
        try:
            index.backend.close()
        except Exception:  # noqa: BLE001
            pass


class PeidMatcher:

    def __init__(
        self,
        signatures: list[PackerSignature] | None = None,
        db_path: Path | str = DEFAULT_DB,
        name_filter: re.Pattern[str] | None = None,
        *,
        preload: Sequence[tuple[str, bytes, bytes, bool]] | None = None,
        cache_dir: Path | str | None = None,
    ) -> None:
        if signatures is None and preload is not None:
            # 父进程已经解析过 userdb；worker 直接重建不可变索引，省掉
            # 重复读盘/分词/名称筛选（多进程全盘扫描每个 worker 启动都要付）。
            loaded = tuple(
                PackerSignature(str(name), bytes(pattern), bytes(mask),
                                bool(ep_only), len(pattern))
                for name, pattern, mask, ep_only in preload
            )
            index = _build_index(loaded)
        elif signatures is None:
            # 绝大多数场景（engine / vmunpack / 测试）都从 db 构造：走进程内缓存
            index = _cached_index(db_path, name_filter, cache_dir=cache_dir)
        else:
            # 自定义签名列表不进缓存（调用方可能持有可变对象）
            selected = (
                tuple(s for s in signatures if name_filter.search(s.name))
                if name_filter is not None
                else tuple(signatures)
            )
            index = _build_index(selected)
        self._index = index
        self.signatures = list(index.signatures)
        # 兼容旧实现的属性形态（_scan_legacy 依赖这两个结构）
        self._by_first_byte: dict[int, list[PackerSignature]] = {
            k: list(v) for k, v in index.by_first_byte.items()
        }
        self._wildcard_first: list[PackerSignature] = list(index.wildcard_first)

    @property
    def count(self) -> int:
        return len(self.signatures)

    def export_preload(self) -> list[tuple[str, bytes, bytes, bool]]:
        """导出签名表供扫描 worker 直接建索引，避免子进程重读 userdb。"""
        return [
            (sig.name, sig.pattern, sig.mask, bool(sig.ep_only))
            for sig in self._index.signatures
        ]

    # ------------------------------------------------------------------ 验证
    @staticmethod
    def _matches(data: bytes, offset: int, sig: PackerSignature) -> bool:
        """旧实现的逐字节掩码比较（保留给外部/兼容调用）。"""
        end = offset + sig.length
        if end > len(data):
            return False
        chunk = data[offset:end]
        for i in range(sig.length):
            if (chunk[i] & sig.mask[i]) != (sig.pattern[i] & sig.mask[i]):
                return False
        return True

    @staticmethod
    def _verify_plan(data: bytes, offset: int, plan: _SigPlan) -> bool:
        """与 ``_matches`` 逐字节等价，但连续精确段交给 C 级 bytes 比较。"""
        if offset + plan.length > len(data):
            return False
        for run_start, run_end, expected in plan.runs:
            if data[offset + run_start : offset + run_end] != expected:
                return False
        for i, mask, pattern in plan.wilds:
            if (data[offset + i] & mask) != (pattern & mask):
                return False
        return True

    def match_at(self, data: bytes, offset: int) -> list[PackerHit]:
        """在指定偏移匹配所有「入口点签名」。"""
        hits: list[PackerHit] = []
        if offset < 0 or offset >= len(data):
            return hits
        index = self._index
        # 旧顺序：先「首字节通配」列表，再「首字节精确」桶
        candidates: list[tuple[PackerSignature, _SigPlan]] = list(index.ep_wildcard_first)
        candidates.extend(index.ep_by_first_byte.get(data[offset], ()))
        for sig, plan in candidates:
            if self._verify_plan(data, offset, plan):
                hits.append(PackerHit(sig.name, offset, True))
        return hits

    # ------------------------------------------------------------------ 全文件扫描
    def scan(self, data: bytes, limit: int = 512 * 1024) -> list[PackerHit]:
        """在文件前 ``limit`` 字节内搜索「非入口点」签名（ep_only=false）。

        语义与旧实现逐项一致（顺序、name、offset、ep_only、8 条上限）。
        ``len(data) < 4096`` 直接返回空；锚点索引不可用/候选异常时自动回退
        旧的逐偏移实现 ``_scan_legacy``。
        """
        if len(data) < MIN_SCAN_BYTES:
            return []
        index = self._index
        if index.max_scan_sig_len <= 0:
            return []
        sams = index.sams
        if sams is not None and index.sams_sigs:
            try:
                return self._scan_sams(data, limit, index)
            except Exception:  # noqa: BLE001 - 原生后端异常一律回退，不能影响扫描
                pass
        if index.anchor_sigs and index.automaton is None:
            # 自动机依赖缺失或构建失败：全走旧实现，保证结果一致
            return self._scan_legacy(data, limit)
        return self._scan_indexed(data, limit, index)

    def _scan_indexed(self, data: bytes, limit: int, index: _PeidIndex) -> list[PackerHit]:
        """锚点索引版 scan：候选偏移 + 低熵 find 定位 + 全通配签名，最后按旧顺序合并。"""
        end = min(len(data), limit)
        if end <= 0:
            return []
        # 签名可能跨过 limit：旧实现按 min(len(data), limit) 决定起点上限，
        # 但整条签名允许延伸到 limit 之后，所以锚点窗口要多扫 max_sig_len-1 字节。
        window_end = min(len(data), end + index.max_scan_sig_len - 1)

        ranked: list[tuple[int, int, int]] = []  # (offset, bucket, sig_idx)

        # ---- A 类：区分度足够高的锚点，走 Aho-Corasick 一次扫出候选偏移 ----
        automaton = index.automaton
        if automaton is not None:
            candidates: dict[int, dict[int, tuple[int, int]]] = {}
            try:
                # KEY_STRING 自动机按 str 匹配；latin-1 是 1:1 字节映射，下标即字节偏移
                window = data[:window_end].decode("latin-1")
                for match_end, payload in automaton.iter(window):
                    for sig_idx, anchor_pos, anchor_len, bucket in payload:
                        # match_end 是锚点最后一个字节的下标，不是锚点起点
                        start = match_end - anchor_pos - anchor_len + 1
                        if 0 <= start < end:
                            slot = candidates.get(start)
                            if slot is None:
                                candidates[start] = {sig_idx: (bucket, sig_idx)}
                            elif sig_idx not in slot:
                                slot[sig_idx] = (bucket, sig_idx)
                            if len(candidates) > _SCAN_CANDIDATE_CAP:
                                return self._scan_legacy(data, limit)
            except Exception:  # pragma: no cover - 运行期异常一律回退到稳的旧实现
                return self._scan_legacy(data, limit)
            a_hits = 0
            for start in sorted(candidates):
                for bucket, sig_idx in sorted(candidates[start].values()):
                    if self._verify_plan(data, start, index.plans[sig_idx]):
                        ranked.append((start, bucket, sig_idx))
                        a_hits += 1
                        if a_hits >= _SCAN_HIT_LIMIT:
                            break
                if a_hits >= _SCAN_HIT_LIMIT:
                    break

        # ---- B 类：低熵锚点（如整段同一个字节）用整条正则做 C 级定位 ----
        if index.regex_anchors:
            window = data[:window_end]
            for sig_idx, bucket, rx in index.regex_anchors:
                found = 0
                for match in rx.finditer(window):
                    start = match.start()
                    if start >= end:
                        break
                    if self._verify_plan(data, start, index.plans[sig_idx]):
                        ranked.append((start, bucket, sig_idx))
                        found += 1
                        if found >= _SCAN_HIT_LIMIT:
                            break

        # ---- 全通配签名在任意偏移都能命中：旧实现会一直扫到凑满 8 条 ----
        for sig_idx in index.always_scan:
            plan = index.plans[sig_idx]
            bucket = 0 if index.signatures[sig_idx].mask[0] == 0xFF else 1
            for start in range(min(end, _SCAN_HIT_LIMIT)):
                if start + plan.length <= len(data):
                    ranked.append((start, bucket, sig_idx))

        if not ranked:
            return []
        # 旧实现的命中顺序：偏移升序；同偏移先「首字节精确桶」后「首字节通配列表」
        ranked.sort()
        return [
            PackerHit(index.signatures[sig_idx].name, start, False)
            for start, _bucket, sig_idx in ranked[:_SCAN_HIT_LIMIT]
        ]

    def _scan_sams(self, data: bytes, limit: int, index: _PeidIndex) -> list[PackerHit]:
        """Anvil-SAMS 掩码后端：命中即已验证，只需排序/截断到旧语义。

        ``AnvilSamsSearch`` 在命中数超过 capacity 时只返回前 capacity 条并给出
        total。若直接按截断结果排序，重复命中较多的加壳/对抗样本可能丢掉更早
        偏移的命中，破坏与 AC 路径的逐项一致。这里先按 total 精确重搜一次，
        total 过大则抛异常回退到 AC/锚点路径，绝不在截断结果上做判定。
        """
        end = min(len(data), limit)
        if end <= 0:
            return []
        window_end = min(len(data), end + index.max_scan_sig_len - 1)
        window = data[:window_end]
        capacity = max(128, _SCAN_HIT_LIMIT * 32, _SAMS_FIRST_CAPACITY)
        matches, total = index.sams.search(window, capacity=capacity)
        if total > len(matches):
            if total > _SAMS_RETRY_CAP:
                raise RuntimeError(f"SAMS 命中数 {total} 超过精确重搜上限")
            matches, total = index.sams.search(window, capacity=total)
            if total > len(matches):
                raise RuntimeError(f"SAMS 重搜仍截断: total={total} got={len(matches)}")
        ranked: list[tuple[int, int, int]] = []
        sig_count = len(index.signatures)
        for sig_idx, start in matches:
            if not 0 <= sig_idx < sig_count:
                raise RuntimeError(f"SAMS 返回非法 pattern_id {sig_idx}")
            if start < 0 or start >= end:
                continue
            bucket = 0 if index.signatures[sig_idx].mask[0] == 0xFF else 1
            ranked.append((start, bucket, sig_idx))
        # 全通配签名在任意偏移都命中：旧实现只取前 8 个偏移，这里保持一致
        for sig_idx in index.always_scan:
            plan = index.plans[sig_idx]
            bucket = 0 if index.signatures[sig_idx].mask[0] == 0xFF else 1
            for start in range(min(end, _SCAN_HIT_LIMIT)):
                if start + plan.length <= len(data):
                    ranked.append((start, bucket, sig_idx))
        if not ranked:
            return []
        ranked.sort()
        hits: list[PackerHit] = []
        seen: set[tuple[int, int]] = set()
        for start, _bucket, sig_idx in ranked:
            key = (start, sig_idx)
            if key in seen:
                continue
            seen.add(key)
            hits.append(PackerHit(index.signatures[sig_idx].name, start, False))
            if len(hits) >= _SCAN_HIT_LIMIT:
                break
        return hits

    def _scan_legacy(self, data: bytes, limit: int = 512 * 1024) -> list[PackerHit]:
        """V8 优化前的逐偏移实现（参考实现 + 锚点退化时的安全回退）。

        顺序保证：偏移升序；同一偏移先「首字节精确桶」再「首字节通配列表」。
        """
        hits: list[PackerHit] = []
        end = min(len(data), limit)
        for offset in range(end):
            candidates = self._wildcard_first
            extra = self._by_first_byte.get(data[offset])
            if extra:
                for sig in extra:
                    if not sig.ep_only and self._matches(data, offset, sig):
                        hits.append(PackerHit(sig.name, offset, False))
                        if len(hits) >= _SCAN_HIT_LIMIT:
                            return hits
            for sig in candidates:
                if not sig.ep_only and self._matches(data, offset, sig):
                    hits.append(PackerHit(sig.name, offset, False))
                    if len(hits) >= _SCAN_HIT_LIMIT:
                        return hits
        return hits
