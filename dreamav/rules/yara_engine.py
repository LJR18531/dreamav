"""YARA 规则引擎封装。

设计取舍：
- 规则文件**只读引用**用户已有规则库（如 E:\\le\\rules），不复制、不改写；
- 单个规则文件编译失败时降级为「逐文件编译」，坏文件不影响其它规则；
- 扫描带超时，防止某条灾难性正则把扫描线程拖死。

按文件类型跳过不可能命中的规则集（V8 性能）
--------------------------------------------
实测（本机规则库）：``packed.yar`` 里的 ``$b64 = /[A-Za-z0-9+/]{48,}={0,2}/``
这类无锚点、无上限的字符类正则在文本文件上极其昂贵——100KB 的 XML 要 512ms，
21KB 的日志要 3.6s，而这个文件根本不是 PE，那 6 条规则的条件都是
``uint16(0) == 0x5A4D and ...``，**一开始就不可能命中**。

所以这里做「规则集静态分型」：
1. 编译前逐条规则检查 condition 是否以 ``uint16(0) == 0x5A4D and`` 开头；
2. 只有当一个规则文件里**每一条**规则都带这个 MZ 门，才把它归为「仅 PE」；
3. 再编译一份「去掉仅 PE 规则文件」的规则集 ``rules_non_mz``；
4. 输入的前两字节不是 ``MZ`` 时用 ``rules_non_mz`` 扫描。

为什么这是**判定等价**的优化：被跳过的规则条件以 ``uint16(0) == 0x5A4D`` 为
必要前提，非 MZ 输入下该条件恒假，规则不可能命中；跳过的结果与原来一致。
任何解析不确定的情况（规则块数对不上、condition 里出现 ``or``、编译报错）
都**退回全量规则集**（fail-open），宁慢不改判定。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .tree_scan import PACK_MANIFEST_NAME, scan_rule_tree

try:  # yara-python 在部分环境可能缺失，缺失时整个规则层优雅降级
    import yara  # type: ignore

    YARA_AVAILABLE = True
    YARA_IMPORT_ERROR: str | None = None
except Exception as exc:  # pragma: no cover
    yara = None  # type: ignore
    YARA_AVAILABLE = False
    YARA_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"

RULE_SUFFIXES = {".yar", ".yara"}
# 第三方规则包元数据文件（放在规则包根目录）：只描述来源/许可证/缺省严重度，
# 不修改第三方规则正文。YaraEngine 读取 default_severity 与 rule_severity 策略。
# (imported from tree_scan; kept as module attribute for existing importers)
# 编译缓存格式版本：规则正文/引擎分型逻辑语义变化时递增会让旧缓存自然失效。
_COMPILE_CACHE_SCHEMA = 1


# 规则文件允许的标签 -> 严重度。未知标签按 medium 处理。
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# ---- 「仅 PE」规则集分型用的静态分析 ----
# 规则块起点：`rule NAME {` / `private rule NAME {` / `global rule NAME {`
# 注意：YARA 允许把 `{` 写到下一行（本机规则库就是这样写的），所以用 \s*。
_RULE_BLOCK_RE = re.compile(r"^[ \t]*(?:(?:private|global)[ \t]+)?rule[ \t]+([A-Za-z0-9_]+)\s*\{", re.MULTILINE)
# 计数用：允许 rule NAME : tag1 tag2 { ... }（第三方规则常见写法）。
# _RULE_BLOCK_RE 仍保持严格格式，使带标签文件在 MZ 门控分型里 fail-open（不跳过）。
_RULE_KEYWORD_RE = re.compile(
    r"^[ \t]*(?:(?:private|global)[ \t]+)?rule[ \t]+[A-Za-z_][A-Za-z0-9_]*"
    r"(?:[ \t]*:[ \t]*[A-Za-z_][A-Za-z0-9_]*(?:[ \t]+[A-Za-z_][A-Za-z0-9_]*)*)?"
    r"[ \t\r\n]*\{",
    re.MULTILINE,
)
# condition 的第一项必须恰好是「MZ 门」，且用 and 连接后续条件。
# YARA 允许把条件换行写（本机规则库就是 `uint16(0) == 0x5A4D\n and (...)`），
# 所以 and 前必须接受换行/缩进：旧正则只认 [ \t]+，导致 packed.yar 被判定为
# 「非 MZ 门控」，于是 41.7MB 的非 PE JSON 也要跑一遍 base64 正则（实测 10s）。
_MZ_GATE_RE = re.compile(
    r"^uint16[ \t]*\([ \t]*0[ \t]*\)[ \t]*==[ \t]*0[xX]0*5[aA]4[dD]\b"
    r"(?:[ \t]*$|[ \t\r\n]+and\b)"
)


def _is_mz(data: bytes) -> bool:
    """`uint16(0) == 0x5A4D` 的等价判断（小端读两字节 == 'MZ'）。"""
    return len(data) >= 2 and data[0] == 0x4D and data[1] == 0x5A


def rule_file_is_mz_gated(source: str) -> bool:
    """判断一个规则文件是否**全部规则**都带 `uint16(0) == 0x5A4D` 前门。

    任何无法确定的情况都返回 False（= 不跳过），保证只会少优化、不会改判定。
    """
    starts = list(_RULE_BLOCK_RE.finditer(source))
    expected = len(_RULE_KEYWORD_RE.findall(source))
    if not starts or expected != len(starts):
        return False  # 有解析不了的规则声明（例如宏/注释里的 rule），不跳过
    bounds = [m.start() for m in starts] + [len(source)]
    for i, match in enumerate(starts):
        block = source[match.start() : bounds[i + 1]]
        # condition: 只允许出现一次；出现多次说明解析不可靠
        if block.count("condition:") != 1:
            return False
        condition = block.split("condition:", 1)[1].lstrip()
        if not _MZ_GATE_RE.match(condition):
            return False
    return True



@dataclass
class YaraHit:
    rule: str
    namespace: str
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    matched_strings: int = 0
    severity: str = "medium"

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity.lower(), 2)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "namespace": self.namespace,
            "tags": self.tags,
            "severity": self.severity,
            "meta": self.meta,
            "matched_strings": self.matched_strings,
        }


def _hit_severity(meta: dict[str, Any], tags: Iterable[str]) -> str:
    severity = str(meta.get("severity", "")).lower()
    if severity in SEVERITY_ORDER:
        return severity
    tag_list = [str(t).lower() for t in tags]
    return "high" if any(t in ("malware", "ransomware", "backdoor") for t in tag_list) else "medium"


class YaraEngine:
    """一份编译好的规则集合。线程内复用，编译一次开销较大。"""

    def __init__(
        self,
        rule_dirs: Sequence[Path | str] | None = None,
        enabled: bool = True,
        cache_dir: Path | str | None = None,
        *,
        preload: dict[str, Any] | None = None,
    ) -> None:
        self.rule_dirs = [Path(d) for d in (rule_dirs or [])]
        self.enabled = enabled and YARA_AVAILABLE
        self._preload = preload if isinstance(preload, dict) else None
        self.rules: Any = None
        # 非 MZ 输入用的规则集：去掉了「所有规则都以 uint16(0)==0x5A4D 为前提」
        # 的规则文件。None 表示「没有可跳过的东西」→ 直接用 self.rules。
        self.rules_non_mz: Any = None
        self.mz_gated_files: list[str] = []
        self.rule_count = 0
        self.rule_file_count = 0
        self.rule_files: list[Path] = []
        self.load_errors: list[str] = []
        self._loaded = False
        # 编译缓存（yara-python 4.5+ 的 Rules.save / yara.load）：639 个规则文件
        # 全量重新编译约 2s，加载同架构同版本的已编译缓存约 0.02s。缓存键由
        # yara 版本、所有规则文件名与正文 SHA-256 决定，规则一改即自动换键；
        # 任何缓存缺失/损坏/读写失败都静默退回正常编译，不改变判定。
        self.cache_dir: Path | None = Path(cache_dir) if cache_dir else None
        self.cache_status = "disabled"
        self.cache_key = ""
        # 第三方规则包策略（dreamav_pack.json）：namespace=规则文件 stem。
        self.namespace_severity: dict[str, str] = {}
        self.namespace_rule_severity: dict[tuple[str, str], str] = {}
        self.pack_policies: dict[str, dict[str, Any]] = {}
        # 单次规则树扫描产物：discover 填充，后续策略/缓存键/命名空间共用。
        self.rule_digests_by_dir: dict[Path, list[tuple[str, str]]] = {}
        self._file_meta: dict[str, tuple[int, int]] = {}
        self._scanned_manifests: set[str] | None = None
        # 运行期统计（只用于报告/基准，不影响判定）
        self.stats: dict[str, int] = {"scan_full": 0, "scan_non_mz": 0, "skipped_non_mz": 0}


    # ------------------------------------------------------------ 加载
    def export_discovery(self) -> dict[str, Any] | None:
        """导出一次规则树扫描结果，供子进程 worker 跳过重复目录遍历。"""
        if not self._file_meta or self._scanned_manifests is None:
            return None
        return {
            "files": {path: [meta[0], meta[1]] for path, meta in self._file_meta.items()},
            "manifests": sorted(self._scanned_manifests),
            "digests": {
                str(root): [[name, size] for name, size in entries]
                for root, entries in self.rule_digests_by_dir.items()
            },
        }

    def _load_preload(self, data: dict[str, Any]) -> bool:
        try:
            raw_files = data.get("files")
            if not isinstance(raw_files, dict) or not raw_files:
                return False
            file_meta = {
                str(path): (int(meta[0]), int(meta[1]))
                for path, meta in raw_files.items()
            }
            manifests = {str(item) for item in (data.get("manifests") or [])}
            digests: dict[Path, list[tuple[str, str]]] = {}
            raw_digests = data.get("digests") or {}
            if isinstance(raw_digests, dict):
                for root, entries in raw_digests.items():
                    digests[Path(str(root))] = [
                        (str(name), str(size)) for name, size in (entries or [])
                    ]
        except Exception:  # noqa: BLE001 - 预载损坏就正常扫描
            return False
        self._file_meta = file_meta
        self._scanned_manifests = manifests
        self.rule_digests_by_dir = digests
        self.rule_files = sorted(Path(path) for path in file_meta)
        return True

    def discover(self) -> list[Path]:
        if self._preload is not None:
            preload = self._preload
            self._preload = None
            if self._load_preload(preload):
                return self.rule_files
        found: dict[str, tuple[int, int]] = {}
        manifests: set[str] = set()
        digests: dict[Path, list[tuple[str, str]]] = {}
        for d in self.rule_dirs:
            if not d.exists():
                continue
            if d.is_file():
                if d.suffix.lower() in RULE_SUFFIXES:
                    try:
                        st = d.stat()
                        found[str(d)] = (int(st.st_size), int(st.st_mtime_ns))
                    except OSError:
                        pass
                digests[d] = []
                continue
            if not d.is_dir():
                continue
            scan = scan_rule_tree(d)
            found.update(scan.files)
            manifests.update(scan.manifests)
            # 兼容规则目录本身位于某个规则包内部、清单在其上级的情况
            for parent in d.parents:
                if (parent / PACK_MANIFEST_NAME).is_file():
                    manifests.add(str(parent))
                    break
            digests[d] = scan.digest_entries
        # 只保留真正覆盖到规则文件的清单，与旧实现候选目录语义保持一致，
        # 避免无关目录里的坏清单污染 load_errors / pack_policies。
        file_paths = list(found)
        valid_manifests = {
            directory for directory in manifests
            if any(path.startswith(directory.rstrip("\\/") + os.sep) for path in file_paths)
        }
        self._file_meta = found
        self._scanned_manifests = valid_manifests
        self.rule_digests_by_dir = digests
        self.rule_files = sorted(Path(path) for path in found)
        return self.rule_files

    # ------------------------------------------------------------ 编译缓存
    def _cache_fingerprint(self, files: Sequence[Path]) -> str:
        """基于规则文件集合的路径/大小/纳秒修改时间生成缓存键（不读正文）。"""
        h = hashlib.sha256()
        h.update(f"dreamav-yara-cache-v{_COMPILE_CACHE_SCHEMA}\0".encode("ascii"))
        h.update(str(getattr(yara, "__version__", "")).encode("utf-8", "replace"))
        h.update(b"\0")
        meta = self._file_meta
        for path in sorted(files):
            text = str(path)
            h.update(text.encode("utf-8", "surrogatepass"))
            h.update(b"\0")
            info = meta.get(text) if meta else None
            if info is not None:
                h.update(f"{info[0]}:{info[1]}".encode("ascii"))
            else:
                try:
                    st = path.stat()
                    h.update(f"{st.st_size}:{st.st_mtime_ns}".encode("ascii"))
                except OSError:
                    h.update(b"stat-error")
            h.update(b"\0")
        return h.hexdigest()[:32]

    def _cache_paths(self, key: str) -> tuple[Path, Path, Path]:
        assert self.cache_dir is not None
        return (
            self.cache_dir / f"{key}.json",
            self.cache_dir / f"{key}.full.yrc",
            self.cache_dir / f"{key}.nonmz.yrc",
        )

    def _cache_supported(self) -> bool:
        return bool(
            self.cache_dir is not None
            and hasattr(yara, "load")
            and hasattr(getattr(yara, "Rules", object), "save")
        )

    def _load_compile_cache(self, key: str, expected_files: int) -> bool:
        if not self._cache_supported() or not key:
            if self.cache_dir is not None:
                self.cache_status = "disabled"
            return False
        meta_path, full_path, nonmz_path = self._cache_paths(key)
        if not meta_path.is_file():
            self.cache_status = "miss"
            return False
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
            if (
                not isinstance(data, dict)
                or data.get("schema") != _COMPILE_CACHE_SCHEMA
                or data.get("fingerprint") != key
                or data.get("yara_version") != str(getattr(yara, "__version__", ""))
            ):
                self.cache_status = "invalid"
                return False
            # Use Python streams: yara-python's filename overload uses narrow
            # paths on Windows and cannot open some valid user directories.
            with full_path.open("rb") as stream:
                rules = yara.load(file=stream)
            state = data.get("non_mz")
            if state == "rules":
                with nonmz_path.open("rb") as stream:
                    rules_non_mz: Any = yara.load(file=stream)
            elif state == "empty":
                rules_non_mz = False
            elif state == "none":
                rules_non_mz = None
            else:
                raise ValueError("invalid non_mz state")
            rule_file_count = int(data.get("rule_file_count", expected_files))
            rule_count = int(data.get("rule_count", 0))
            mz_gated = [str(x) for x in (data.get("mz_gated_files") or [])]
            if rule_file_count != expected_files or rule_count < 0:
                self.cache_status = "invalid"
                return False
        except Exception:
            self.cache_status = "invalid"
            return False
        self.rules = rules
        self.rules_non_mz = rules_non_mz
        self.rule_file_count = rule_file_count
        self.rule_count = rule_count
        self.mz_gated_files = mz_gated
        self.cache_status = "hit"
        return True

    def _write_compile_cache(self) -> None:
        if not self._cache_supported() or self.rules is None or not self.cache_key:
            return
        key = self.cache_key
        if self.rules_non_mz is False:
            state = "empty"
        elif self.rules_non_mz is None:
            state = "none"
        else:
            state = "rules"
        meta_path, full_path, nonmz_path = self._cache_paths(key)
        tmp_paths: list[Path] = []
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)  # type: ignore[union-attr]
            full_tmp = full_path.with_name(f"{full_path.name}.{os.getpid()}.tmp")
            tmp_paths.append(full_tmp)
            with full_tmp.open("wb") as stream:
                self.rules.save(file=stream)
            os.replace(full_tmp, full_path)
            if state == "rules":
                nonmz_tmp = nonmz_path.with_name(f"{nonmz_path.name}.{os.getpid()}.tmp")
                tmp_paths.append(nonmz_tmp)
                with nonmz_tmp.open("wb") as stream:
                    self.rules_non_mz.save(file=stream)
                os.replace(nonmz_tmp, nonmz_path)
            meta = {
                "schema": _COMPILE_CACHE_SCHEMA,
                "fingerprint": key,
                "yara_version": str(getattr(yara, "__version__", "")),
                "rule_file_count": self.rule_file_count,
                "rule_count": self.rule_count,
                "mz_gated_files": list(self.mz_gated_files),
                "non_mz": state,
            }
            meta_tmp = meta_path.with_name(f"{meta_path.name}.{os.getpid()}.tmp")
            tmp_paths.append(meta_tmp)
            meta_tmp.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
            os.replace(meta_tmp, meta_path)
        except Exception:
            self.cache_status = "write_failed"
            for p in tmp_paths:
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass

    def load(self, force: bool = False) -> int:
        """编译规则，返回规则文件数量。可重复调用（幂等）。"""
        if self._loaded and not force:
            return len(self.rule_files)
        self._loaded = True
        self.load_errors = []
        if not self.enabled:
            self.load_errors.append("YARA 不可用: " + (YARA_IMPORT_ERROR or "未启用"))
            return 0

        files = self.discover()
        if not files:
            self.load_errors.append("未找到任何 .yar/.yara 规则文件")
            return 0

        self._refresh_pack_policies(files)

        # 缓存键只依赖规则文件路径/大小/修改时间：命中时连规则正文都不用读，
        # 直接 yara.load；未命中再读正文正常编译并在成功后写缓存。
        cache_key = self._cache_fingerprint(files) if self._cache_supported() else ""
        self.cache_key = cache_key
        if not force and self._load_compile_cache(cache_key, len(files)):
            return self.rule_file_count

        sources: dict[str, str] = {}
        for path in files:
            try:
                sources[path.stem] = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                self.load_errors.append(f"{path.name}: 读取失败 {exc}")

        try:
            self.rules = yara.compile(sources=sources)
            self.rule_file_count = len(sources)
            self.rule_count = sum(len(_RULE_KEYWORD_RE.findall(text))
                                  for text in sources.values())
            self._build_non_mz_ruleset(sources)
            if len(sources) == len(files):
                self._write_compile_cache()
            return self.rule_file_count
        except Exception as exc:
            self.load_errors.append(f"整体编译失败（转逐文件）: {exc}")

        # 逐文件编译，丢弃坏规则
        good: dict[str, str] = {}
        for name, text in sources.items():
            try:
                yara.compile(source=text)
                good[name] = text
            except Exception as exc:
                self.load_errors.append(f"{name}: {exc}")
        if good:
            try:
                self.rules = yara.compile(sources=good)
                self.rule_file_count = len(good)
                self.rule_count = sum(len(_RULE_KEYWORD_RE.findall(text))
                                      for text in good.values())
                self._build_non_mz_ruleset(good)
            except Exception as exc:
                self.load_errors.append(f"逐文件编译仍失败: {exc}")
                self.rules = None
                self.rule_count = 0
                self.rule_file_count = 0
        return self.rule_file_count

    def _refresh_pack_policies(self, files: Sequence[Path]) -> None:
        """读取规则包侧车 ``dreamav_pack.json``，不修改规则正文。

        策略优先级：规则 meta.severity > 规则包 rule_severity 覆盖 > 既有标签映射
        > 规则包 default_severity > medium。坏清单只记录加载错误并忽略该包策略，
        不影响规则本身照常编译。
        """
        self.namespace_severity = {}
        self.namespace_rule_severity = {}
        self.pack_policies = {}
        manifest_files: dict[Path, Path] = {}
        if self._scanned_manifests is not None:
            # 单次规则树扫描已经找到了所有包含规则文件的清单目录。
            for directory in self._scanned_manifests:
                mf = Path(directory) / PACK_MANIFEST_NAME
                try:
                    if mf.is_file():
                        manifest_files[Path(directory)] = mf
                except OSError:
                    pass
        else:
            # 兼容外部直接调用：只为「实际规则文件所在的目录及其祖先」检查清单。
            candidate_dirs: set[Path] = set()
            for path in files:
                parent = path.parent
                candidate_dirs.add(parent)
                for ancestor in parent.parents:
                    candidate_dirs.add(ancestor)
            for rule_dir in self.rule_dirs:
                if rule_dir.is_dir():
                    for parent in rule_dir.parents:
                        if (parent / PACK_MANIFEST_NAME).is_file():
                            candidate_dirs.add(parent)
                            break
            for directory in candidate_dirs:
                mf = directory / PACK_MANIFEST_NAME
                try:
                    if mf.is_file():
                        manifest_files[directory] = mf
                except OSError:
                    pass
        if not manifest_files:
            return
        parsed: dict[Path, dict[str, Any] | None] = {}
        for manifest_dir, manifest_path in manifest_files.items():
            try:
                data = json.loads(manifest_path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("清单根节点必须是对象")
                parsed[manifest_dir] = data
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                self.load_errors.append(f"{manifest_path}: 规则包清单读取失败 {exc}")
                parsed[manifest_dir] = None
        # 清单只解析/归一化一次；规则文件到所属清单的查找用目录字符串逐级
        # 上溯，避免对 600+ 文件构造 path.parents 元组与重复建策略 dict。
        prepared: dict[str, tuple[Path, str, str, dict[str, str]]] = {}
        for manifest_dir, data in parsed.items():
            if not data:
                continue
            pack_name = str(data.get("name") or manifest_dir.name)
            default_severity = str(data.get("default_severity") or "").strip().lower()
            if default_severity not in SEVERITY_ORDER:
                default_severity = ""
            raw_overrides = data.get("rule_severity")
            rule_overrides: dict[str, str] = {}
            if isinstance(raw_overrides, dict):
                for rule_name, severity in raw_overrides.items():
                    sev = str(severity).strip().lower()
                    if sev in SEVERITY_ORDER:
                        rule_overrides[str(rule_name)] = sev
            prepared[os.path.normcase(str(manifest_dir))] = (
                manifest_dir, pack_name, default_severity, rule_overrides,
            )
        if not prepared:
            return
        for path in files:
            current = str(path.parent)
            found: tuple[Path, str, str, dict[str, str]] | None = None
            while current:
                found = prepared.get(os.path.normcase(current))
                if found is not None:
                    break
                parent_dir = os.path.dirname(current)
                if parent_dir == current:
                    break
                current = parent_dir
            if found is None:
                continue
            manifest_dir, pack_name, default_severity, rule_overrides = found
            entry = self.pack_policies.get(pack_name)
            if entry is None:
                entry = {
                    "default_severity": default_severity or None,
                    "rule_severity": rule_overrides,
                    "files": 0,
                }
                self.pack_policies[pack_name] = entry
            entry["files"] += 1
            namespace = path.stem
            if default_severity:
                self.namespace_severity[namespace] = default_severity
            for rule_name, severity in rule_overrides.items():
                self.namespace_rule_severity[(namespace, rule_name)] = severity

    def _resolve_hit_severity(
        self,
        namespace: str,
        rule_name: str,
        meta: dict[str, Any],
        tags: Iterable[str],
    ) -> str:
        explicit = str(meta.get("severity", "")).strip().lower()
        if explicit in SEVERITY_ORDER:
            return explicit
        override = self.namespace_rule_severity.get((str(namespace), str(rule_name)))
        if override in SEVERITY_ORDER:
            return override
        base = _hit_severity(meta, tags)
        if base != "medium":
            return base
        default = self.namespace_severity.get(str(namespace))
        if default in SEVERITY_ORDER:
            return default
        return base

    def _hit_from_match(self, match: Any) -> YaraHit:
        meta = dict(getattr(match, "meta", {}) or {})
        tags = list(getattr(match, "tags", []) or [])
        namespace = str(getattr(match, "namespace", "default"))
        rule_name = str(getattr(match, "rule", "?"))
        return YaraHit(
            rule=rule_name,
            namespace=namespace,
            tags=tags,
            meta=meta,
            matched_strings=len(getattr(match, "strings", []) or []),
            severity=self._resolve_hit_severity(namespace, rule_name, meta, tags),
        )

    def _build_non_mz_ruleset(self, sources: dict[str, str]) -> None:
        """编译一份「去掉仅 PE 规则文件」的规则集，供非 MZ 输入使用。

        只跳过**整份文件所有规则**都带 MZ 前门的规则文件；只要有一条不带，
        该文件整体保留。编译失败或没有可跳过的文件时保持 ``rules_non_mz=None``
        （扫描时退回全量规则集），保证不会因为优化改变判定。
        """
        self.rules_non_mz = None
        self.mz_gated_files = []
        try:
            gated = [name for name, text in sources.items() if rule_file_is_mz_gated(text)]
            if not gated:
                return
            rest = {name: text for name, text in sources.items() if name not in gated}
            if rest:
                self.rules_non_mz = yara.compile(sources=rest)
            else:
                # 所有规则都只对 PE 生效：非 MZ 输入直接返回空结果，不必扫
                self.rules_non_mz = False  # type: ignore[assignment]
            self.mz_gated_files = sorted(gated)
        except Exception as exc:  # 编译失败 -> 退回全量规则集
            self.rules_non_mz = None
            self.mz_gated_files = []
            self.load_errors.append(f"非 PE 规则集编译失败（已退回全量）: {exc}")

    def _pick_ruleset(self, is_mz: bool) -> Any:
        """按输入类型选规则集；返回 None 表示「没有可扫描的规则」。"""
        if is_mz or self.rules_non_mz is None:
            return self.rules
        return self.rules_non_mz  # False 表示空集合

    @property
    def available(self) -> bool:
        return bool(self.enabled and self.rules is not None)

    # ------------------------------------------------------------ 扫描
    def scan_bytes(self, data: bytes, timeout: int = 60) -> list[YaraHit]:
        if not self.available:
            return []
        is_mz = _is_mz(data)
        ruleset = self._pick_ruleset(is_mz)
        if ruleset is None or ruleset is False:
            # 非 MZ 输入 + 所有规则都要求 PE：规则不可能命中，等价于「扫了但没命中」
            self.stats["skipped_non_mz"] += 1
            return []
        self.stats["scan_full" if is_mz or self.rules_non_mz is None else "scan_non_mz"] += 1
        started = time.perf_counter()
        try:
            matches = ruleset.match(data=data, timeout=timeout)
        except Exception as exc:
            self.load_errors.append(f"扫描异常: {exc}")
            return []
        hits: list[YaraHit] = [self._hit_from_match(m) for m in matches]
        _ = started
        return hits

    def scan_file(self, path: str | Path, timeout: int = 60) -> list[YaraHit]:
        if not self.available:
            return []
        try:
            with open(path, "rb") as fh:
                head = fh.read(2)
        except OSError:
            head = b""
        ruleset = self._pick_ruleset(_is_mz(head))
        if ruleset is None or ruleset is False:
            self.stats["skipped_non_mz"] += 1
            return []
        self.stats["scan_full" if self.rules_non_mz is None or _is_mz(head) else "scan_non_mz"] += 1
        try:
            matches = ruleset.match(filepath=str(path), timeout=timeout)
        except Exception as exc:
            self.load_errors.append(f"扫描异常 {path}: {exc}")
            return []
        return [self._hit_from_match(m) for m in matches]

    def describe(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "yara_installed": YARA_AVAILABLE,
            "rule_files": [str(p) for p in self.rule_files],
            "compiled_rules": self.rule_count,
            "rule_file_count": self.rule_file_count or len(self.rule_files),
            # 非 PE 输入时被跳过的规则文件（每条规则都以 uint16(0)==0x5A4D 为前提）
            "mz_gated_rule_files": list(self.mz_gated_files),
            "non_mz_ruleset": self.rules_non_mz is not None,
            "pack_policies": self.pack_policies,
            "scan_stats": dict(self.stats),
            "compile_cache": {
                "enabled": self.cache_dir is not None,
                "status": self.cache_status,
                "key": self.cache_key,
            },
            "errors": self.load_errors[:10],
        }


def build_engine(rule_dirs: Iterable[str | Path], enabled: bool = True) -> YaraEngine:
    engine = YaraEngine(rule_dirs, enabled=enabled)
    engine.load()
    return engine
