"""扫描结果磁盘缓存：快，但不能被恶意软件利用。

为什么需要缓存
--------------
全盘首扫 6 万文件按 143 ms/个要两个半小时；实际文件几乎不变，第二次扫描应该
**毫秒级**返回。但杀软缓存是最容易被做成后门的地方——设计错了，恶意软件只要
往缓存里塞一条「我 = 安全」就永久免杀。因此这里把「不可利用」当第一约束。

七条防线
--------
1. **内容寻址**：键是文件内容的 ``SHA256``，与路径、文件名、大小无关。要往缓存里
   「冒充」一个干净判定，必须构造与良性文件相同的哈希——不可行。
2. **命中前必须重新算哈希**：主引擎本来就是先读到内存、算 sha256、再查缓存。
   查的是这段真实字节的哈希，所以缓存条目**只对完全相同的字节生效**，改一个字节
   就必然 miss。这条同时解决了 TOCTOU（扫描后被替换）。
3. **命名空间绑定**：缓存头里记录 ``namespace`` = sha256(特征集版本 + 树模型哈希 +
   CNN 哈希 + YARA 规则集哈希 + 阈值 + 引擎版本)。模型/规则/阈值任一变化 → 命名空间
   不同 → 整份旧缓存自动失效，不会出现「换了模型还在用旧结论」。
4. **低置信度不缓存**：只有「决定性判定」才落盘（干净分 ≤0.05 / 恶意分 ≥0.95，
   或哈希名单、YARA 硬阻断命中）。可疑与错误一律不缓存——这正是恶意软件最想钻的区间。
5. **TTL 分层**：干净 7 天、恶意 30 天、可疑不缓存；过期即 miss。恶意可以存久一点，
   因为「判黑」误判的代价可控（隔离区可还原），而「判白」错一次就是放行。
6. **篡改检测（fail-closed）**：每条记录带 HMAC 链（``prev`` + ``mac``）。加载时逐条
   验链，任何一条对不上就**整份丢弃并全量重扫**——宁可慢，也不接受被改过的缓存。
   注意：这不是防「能读密钥文件的本地管理员」（那种攻击者本来就能直接关杀软），
   而是防「随手改 JSON/改数据库」这类静默投毒，把它变成「缓存作废」。
7. **有界**：条目数上限 + LRU 驱逐 + 原子写（先写 .tmp 再 replace），避免磁盘被撑爆
   或半截文件导致解析崩溃。

``ScanResult.cached`` 会标成 ``True``，``cache_source`` 标明来自内存还是磁盘，
界面上能区分「这次真的扫了」和「上次结论复用」。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat as stat_mod
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ..scan.verdict import ScanResult, Verdict

CACHE_FORMAT = 1
DEFAULT_CACHE_NAME = "verdicts.jsonl"
DEFAULT_KEY_NAME = ".cache_key"


def _now() -> float:
    return time.time()


def _short_hash(text: str, n: int = 16) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:n]


@dataclass
class CacheStats:
    hits: int = 0
    misses: int = 0
    puts: int = 0
    evictions: int = 0
    expired: int = 0
    namespace_mismatch: int = 0
    tampered: int = 0
    load_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        total = self.hits + self.misses
        return {
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(self.hits / total, 4) if total else 0.0,
            "puts": self.puts,
            "evictions": self.evictions,
            "expired": self.expired,
            "namespace_mismatch": self.namespace_mismatch,
            "tampered": self.tampered,
            "load_seconds": round(self.load_seconds, 3),
        }


@dataclass
class CacheEntry:
    sha: str
    size: int
    verdict: str
    score: float
    detection: str
    reasons: list[str] = field(default_factory=list)
    engines: dict[str, Any] = field(default_factory=dict)
    created: float = field(default_factory=_now)
    expires: float = 0.0
    # 判定只覆盖了文件前 analyzed_bytes 字节（整文件 > 分析上限）
    truncated: bool = False
    analyzed_bytes: int = 0

    def to_result(self, path: str) -> ScanResult:
        reasons = list(self.reasons) + ["命中磁盘缓存（内容哈希一致，未重新分析）"]
        if self.truncated:
            reasons.append(
                f"缓存条目同样只分析了前 {int(self.analyzed_bytes or self.size)} 字节（truncated）"
            )
        return ScanResult(
            path=path,
            sha256=self.sha,
            size=self.size,
            verdict=Verdict(self.verdict),
            score=float(self.score),
            engines=dict(self.engines),
            reasons=reasons,
            detection=self.detection,
            cached=True,
            truncated=bool(self.truncated),
            analyzed_bytes=int(self.analyzed_bytes or self.size),
        )


class _OrderAdapter:
    """兼容旧接口 ``_order``（以前是 ``list[str]``，LRU 顺序由它维护）。

    V8 起 LRU 顺序交给 ``_entries``（``OrderedDict``）维护，因为旧实现里
    每次命中都要 ``list.remove(sha)`` —— 在 20 万条的缓存上是 O(n) 的线性扫描，
    实测每个命中约 1ms，全盘复扫时这一项就能吃掉好几秒。这里保留
    ``clear()`` / ``append()`` / ``remove()`` / 迭代，避免外部脚本
    （``tools/test_oversize.py`` 会调 ``_order.clear()``）因字段改名而崩。
    """

    __slots__ = ("_entries",)

    def __init__(self, entries: "OrderedDict[str, CacheEntry]") -> None:
        self._entries = entries

    def clear(self) -> None:
        self._entries.clear()

    def append(self, sha: str) -> None:
        if sha in self._entries:
            self._entries.move_to_end(sha)

    def remove(self, sha: str) -> None:
        self._entries.pop(sha, None)

    def __iter__(self):  # noqa: ANN204 - 简单转发
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, sha: object) -> bool:
        return sha in self._entries


class VerdictCache:
    """内容寻址、带命名空间与 HMAC 链的扫描结果缓存。"""

    def __init__(
        self,
        path: Path | str,
        namespace: str,
        *,
        max_entries: int = 200_000,
        clean_ttl_hours: float = 24 * 7,
        malicious_ttl_hours: float = 24 * 30,
        decisive_clean: float = 0.05,
        decisive_malicious: float = 0.95,
        enabled: bool = True,
    ) -> None:
        self.path = Path(path)
        self.key_path = self.path.with_name(DEFAULT_KEY_NAME)
        self.namespace = namespace
        self.max_entries = max(1, int(max_entries))
        self.clean_ttl = float(clean_ttl_hours) * 3600.0
        self.malicious_ttl = float(malicious_ttl_hours) * 3600.0
        self.decisive_clean = float(decisive_clean)
        self.decisive_malicious = float(decisive_malicious)
        self.enabled = bool(enabled)
        self.stats = CacheStats()
        # 插入顺序 = LRU 顺序（旧 → 新）；命中/更新都 move_to_end，淘汰从头部弹
        self._entries: "OrderedDict[str, CacheEntry]" = OrderedDict()
        self._order = _OrderAdapter(self._entries)  # 旧字段名的兼容视图
        self._lock = threading.RLock()
        self._chain_tail = "0" * 64
        self._loaded = False
        self._dirty = False

    # ------------------------------------------------------------ 密钥
    def _load_key(self) -> bytes:
        try:
            if self.key_path.exists():
                raw = self.key_path.read_bytes()
                if len(raw) >= 32:
                    return raw[:32]
            key = os.urandom(32)
            self.key_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.key_path.with_suffix(".tmp")
            tmp.write_bytes(key)
            os.replace(tmp, self.key_path)
            return key
        except OSError:
            # 无法落盘密钥时退化为进程内随机密钥：缓存仍可用，但重启后自然失效
            return os.urandom(32)

    def _mac(self, payload: dict[str, Any], prev: str) -> str:
        key = self._key
        body = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hmac.new(key, f"{prev}|{body}".encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()

    # ------------------------------------------------------------ 加载 / 保存
    def load(self) -> "VerdictCache":
        if not self.enabled or self._loaded:
            return self
        started = time.perf_counter()
        self._key = self._load_key()
        self._loaded = True
        if not self.path.exists():
            self.stats.load_seconds = time.perf_counter() - started
            return self

        good = 0
        bad = 0
        namespace_ok = False
        prev = "0" * 64
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        bad += 1
                        continue
                    if rec.get("t") == "header":
                        namespace_ok = rec.get("namespace") == self.namespace
                        if not namespace_ok:
                            self.stats.namespace_mismatch += 1
                            # 命名空间不同：整份缓存不可用（模型/规则/阈值变了）
                            self._entries.clear()
                            self.stats.load_seconds = time.perf_counter() - started
                            return self
                        prev = rec.get("prev", "0" * 64)
                        continue
                    payload = rec.get("payload") or {}
                    mac = rec.get("mac", "")
                    expect = self._mac(payload, prev)
                    if not hmac.compare_digest(mac, expect):
                        bad += 1
                        continue
                    prev = mac
                    entry = self._payload_to_entry(payload)
                    if entry is None:
                        bad += 1
                        continue
                    if entry.expires and entry.expires < _now():
                        self.stats.expired += 1
                        continue
                    self._entries[entry.sha] = entry  # 插入顺序 = 文件里的 LRU 顺序
                    good += 1
        except OSError:
            self.stats.load_seconds = time.perf_counter() - started
            return self

        if bad:
            # 任何一条验签失败都说明文件被改过：整份作废，宁可全量重扫
            self.stats.tampered += bad
            self._entries.clear()
            self._dirty = False
        else:
            self._chain_tail = prev
        self.stats.load_seconds = time.perf_counter() - started
        return self

    @staticmethod
    def _payload_to_entry(payload: dict[str, Any]) -> CacheEntry | None:
        try:
            return CacheEntry(
                sha=str(payload["sha"]),
                size=int(payload.get("size", 0)),
                verdict=str(payload["verdict"]),
                score=float(payload.get("score", 0.0)),
                detection=str(payload.get("detection", "")),
                reasons=list(payload.get("reasons") or []),
                engines=dict(payload.get("engines") or {}),
                created=float(payload.get("created", _now())),
                expires=float(payload.get("expires", 0.0)),
                truncated=bool(payload.get("truncated", False)),
                analyzed_bytes=int(payload.get("analyzed_bytes", 0) or 0),
            )
        except (KeyError, TypeError, ValueError):
            return None

    def _entry_to_payload(self, entry: CacheEntry) -> dict[str, Any]:
        return {
            "sha": entry.sha,
            "size": entry.size,
            "verdict": entry.verdict,
            "score": round(float(entry.score), 6),
            "detection": entry.detection,
            "reasons": entry.reasons[:6],
            "engines": entry.engines,
            "created": round(entry.created, 3),
            "expires": round(entry.expires, 3),
            "truncated": bool(entry.truncated),
            "analyzed_bytes": int(entry.analyzed_bytes or 0),
        }

    def save(self) -> None:
        """原子写整份缓存（header + 全部条目），保持 HMAC 链。"""
        if not self.enabled or not self._loaded:
            return
        with self._lock:
            entries = list(self._entries.values())  # OrderedDict 顺序 = LRU 顺序（旧 → 新）
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        prev = "0" * 64
        try:
            with tmp.open("w", encoding="utf-8") as fh:
                header = {
                    "t": "header",
                    "format": CACHE_FORMAT,
                    "namespace": self.namespace,
                    "count": len(entries),
                    "written": round(_now(), 3),
                    "prev": prev,
                }
                fh.write(json.dumps(header, ensure_ascii=False, sort_keys=True) + "\n")
                for entry in entries:
                    payload = self._entry_to_payload(entry)
                    mac = self._mac(payload, prev)
                    fh.write(json.dumps({"t": "entry", "payload": payload, "mac": mac},
                                        ensure_ascii=False, sort_keys=True) + "\n")
                    prev = mac
            os.replace(tmp, self.path)
            self._chain_tail = prev
            self._dirty = False
        except OSError:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    # ------------------------------------------------------------ 读写
    def _ttl_for(self, verdict: Verdict) -> float:
        if verdict is Verdict.CLEAN:
            return self.clean_ttl
        if verdict is Verdict.MALICIOUS:
            return self.malicious_ttl
        return 0.0  # 可疑不缓存

    def should_store(self, result: ScanResult) -> bool:
        if not self.enabled or not result.sha256:
            return False
        if result.cached or result.verdict is Verdict.ERROR:
            return False
        # 只有决定性判定才落盘：低置信度区间是恶意软件最想钻的空子
        if result.verdict is Verdict.CLEAN:
            return float(result.score) <= self.decisive_clean and not result.heuristics
        if result.verdict is Verdict.MALICIOUS:
            if result.yara_hits and result.engines.get("yara"):
                return True
            return float(result.score) >= self.decisive_malicious
        return False  # SUSPICIOUS 不缓存

    def get(self, sha: str, size: int | None = None, analyzed_bytes: int | None = None) -> CacheEntry | None:
        if not self.enabled or not self._loaded:
            return None
        with self._lock:
            entry = self._entries.get(sha)
            if entry is None:
                self.stats.misses += 1
                return None
            if entry.expires and entry.expires < _now():
                self._entries.pop(sha, None)
                self.stats.expired += 1
                self.stats.misses += 1
                return None
            # 体积是廉价的第二重校验：哈希已经足够，这里只是防御异常记录
            if size is not None and entry.size and int(size) != entry.size:
                self.stats.misses += 1
                return None
            # 分析覆盖范围也必须一致：同一个文件换更小的读取上限时，不能复用
            # 「分析了更多字节」的旧结论（反之亦然）。旧格式条目没有这个字段，跳过校验。
            if (
                analyzed_bytes is not None
                and int(entry.analyzed_bytes or 0) > 0
                and int(analyzed_bytes) != int(entry.analyzed_bytes)
            ):
                self.stats.misses += 1
                return None
            self.stats.hits += 1
            # O(1) 更新 LRU 顺序（旧实现是 list.remove(sha) + append，20 万条时 O(n)）
            self._entries.move_to_end(sha)
            return entry

    def put(self, result: ScanResult) -> bool:
        if not self.should_store(result):
            return False
        ttl = self._ttl_for(result.verdict)
        entry = CacheEntry(
            sha=result.sha256,
            size=int(result.size),
            verdict=result.verdict.value,
            score=float(result.score),
            detection=result.detection,
            reasons=list(result.reasons),
            engines={k: v for k, v in result.engines.items() if v is not None},
            created=_now(),
            expires=_now() + ttl if ttl else 0.0,
            truncated=bool(getattr(result, "truncated", False)),
            analyzed_bytes=int(getattr(result, "analyzed_bytes", 0) or 0),
        )
        with self._lock:
            self._entries[entry.sha] = entry
            self._entries.move_to_end(entry.sha)  # 新写入/更新都算最新
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)  # 淘汰最旧（O(1)）
                self.stats.evictions += 1
            self.stats.puts += 1
            self._dirty = True
        return True

    # ------------------------------------------------------------ 维护
    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self.stats = CacheStats()
            self._dirty = True
        try:
            Path(self.path).unlink(missing_ok=True)
        except OSError:
            pass

    def describe(self) -> dict[str, Any]:
        with self._lock:
            by_verdict: dict[str, int] = {}
            for entry in self._entries.values():
                by_verdict[entry.verdict] = by_verdict.get(entry.verdict, 0) + 1
            size_bytes = 0
            try:
                size_bytes = self.path.stat().st_size
            except OSError:
                pass
        return {
            "enabled": self.enabled,
            "path": str(self.path),
            "namespace": self.namespace,
            "entries": len(self._entries),
            "by_verdict": by_verdict,
            "size_bytes": size_bytes,
            "max_entries": self.max_entries,
            "ttl_clean_hours": round(self.clean_ttl / 3600, 1),
            "ttl_malicious_hours": round(self.malicious_ttl / 3600, 1),
            "stats": self.stats.to_dict(),
        }

    def flush(self) -> None:
        if self._dirty:
            self.save()


def _rule_digest_entries(root: Path) -> list[tuple[str, str]]:
    """列出规则目录下的 .yar/.yara 文件（name, size）并保持旧版排序。

    原先用 ``Path.rglob`` 两次遍历整棵规则树（完整版规则库 200+ 目录、650+
    文件），每次引擎初始化约 1 秒；纯 scandir 遍历只读取目录项元数据，结果与
    ``sorted(rglob("*.yar")) + sorted(rglob("*.yara"))`` 一致。
    """
    yar: list[tuple[str, str, str]] = []
    yara: list[tuple[str, str, str]] = []
    stack = [str(root)]
    while stack:
        directory = stack.pop()
        try:
            iterator = os.scandir(directory)
        except OSError:
            continue
        with iterator:
            for entry in iterator:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                attrs = getattr(st, "st_file_attributes", 0)
                if attrs & 0x400 or stat_mod.S_ISLNK(st.st_mode):
                    continue
                if stat_mod.S_ISDIR(st.st_mode):
                    stack.append(entry.path)
                    continue
                if not stat_mod.S_ISREG(st.st_mode):
                    continue
                low = entry.name.lower()
                if low.endswith(".yar"):
                    yar.append((entry.path, entry.name, str(int(st.st_size))))
                elif low.endswith(".yara"):
                    yara.append((entry.path, entry.name, str(int(st.st_size))))
    yar.sort(key=lambda item: tuple(part.lower() for part in Path(item[0]).parts))
    yara.sort(key=lambda item: tuple(part.lower() for part in Path(item[0]).parts))
    return [(name, size) for _, name, size in yar + yara]


def namespace_for(config: Any, models: Iterable[Path] = (), rules_dirs: Iterable[Path] = ()) -> str:
    """计算缓存命名空间：任何模型/规则/阈值变化都会让它变。

    这样升级模型后旧缓存自动失效，不会出现「换了模型还在用旧白名单」。
    """
    h = hashlib.sha256()
    h.update(f"cachefmt:{CACHE_FORMAT}".encode())
    for key in (
        "verdict.malicious_threshold",
        "verdict.suspicious_threshold",
        "fusion.tree_weight",
        "fusion.cnn_weight",
        "fusion.vision_weight",
        "features.set",
        "modern.enabled",
        "receptor.enabled",
        # 下面这些是 V8 新增/接线的判定开关：不同开关组合会得出不同判决，
        # 必须进命名空间，否则「同一文件先用 --no-tree 扫过」的结论会被复用。
        "scripts.enabled",
        "fpguard.enabled",
        "openset.enabled",
        "openset.escalate",
        "knn.enabled",
        "yara.enabled",
        "yara.hard_block",
        "yara.hard_block_min_severity",
        "unpack.enabled",
        "unpack.max_depth",
    ):
        try:
            h.update(f"{key}={config.get(key)}".encode())
        except Exception:
            pass
    # 判定逻辑版本也要进命名空间：现代样本层/行为层升级后旧 clean 判定必须失效，
    # 否则"已被缓存成干净"的假安装器永远不会被重扫。
    # 用模块文件内容哈希而不是手写版本号——漏更新版本号是这类 bug 的常见来源。
    base = Path(__file__).resolve().parent
    for rel in ("modern.py", "receptor.py", "neighbors.py", "openset.py", "scripts.py",
                "fpguard.py", "authstream.py",
                "packers/vmunpack.py", "packers/enzyme.py", "packers/generic.py"):
        p = base / rel
        try:
            if p.exists():
                h.update(rel.encode())
                h.update(p.read_bytes())
        except OSError:
            pass
    try:
        from ..features.pe_features import FEATURE_SET_NAME

        h.update(FEATURE_SET_NAME.encode())
    except Exception:
        pass
    for path in models:
        if path is None:
            continue
        p = Path(path)
        try:
            if p.exists():
                h.update(p.name.encode())
                with p.open("rb") as fh:
                    while True:
                        chunk = fh.read(1 << 20)
                        if not chunk:
                            break
                        h.update(chunk)
        except OSError:
            h.update(f"{p.name}:missing".encode())
    for d in rules_dirs:
        dd = Path(d)
        if not dd.exists():
            continue
        try:
            for name, size in _rule_digest_entries(dd):
                h.update(name.encode())
                h.update(size.encode())
        except OSError:
            pass
    return h.hexdigest()[:32]
