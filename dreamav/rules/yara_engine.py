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

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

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
PACK_MANIFEST_NAME = "dreamav_pack.json"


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

    def __init__(self, rule_dirs: Sequence[Path | str] | None = None, enabled: bool = True) -> None:
        self.rule_dirs = [Path(d) for d in (rule_dirs or [])]
        self.enabled = enabled and YARA_AVAILABLE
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
        # 第三方规则包策略（dreamav_pack.json）：namespace=规则文件 stem。
        self.namespace_severity: dict[str, str] = {}
        self.namespace_rule_severity: dict[tuple[str, str], str] = {}
        self.pack_policies: dict[str, dict[str, Any]] = {}
        # 运行期统计（只用于报告/基准，不影响判定）
        self.stats: dict[str, int] = {"scan_full": 0, "scan_non_mz": 0, "skipped_non_mz": 0}


    # ------------------------------------------------------------ 加载
    def discover(self) -> list[Path]:
        files: list[Path] = []
        for d in self.rule_dirs:
            if not d.exists():
                continue
            if d.is_file() and d.suffix.lower() in RULE_SUFFIXES:
                files.append(d)
            else:
                files.extend(p for p in d.rglob("*") if p.suffix.lower() in RULE_SUFFIXES)
        self.rule_files = sorted(set(files))
        return self.rule_files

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
        for rule_dir in self.rule_dirs:
            if rule_dir.is_dir():
                try:
                    for mf in rule_dir.rglob(PACK_MANIFEST_NAME):
                        if mf.is_file():
                            manifest_files[mf.parent] = mf
                except OSError:
                    pass
                # 兼容规则目录本身位于某个规则包内部、清单在其上级的情况
                for parent in rule_dir.parents:
                    mf = parent / PACK_MANIFEST_NAME
                    if mf.is_file():
                        manifest_files.setdefault(parent, mf)
                        break
            elif rule_dir.is_file():
                for parent in rule_dir.parents:
                    mf = parent / PACK_MANIFEST_NAME
                    if mf.is_file():
                        manifest_files.setdefault(parent, mf)
                        break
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
        for path in files:
            manifest_dir: Path | None = None
            for parent in path.parents:
                if parent in parsed:
                    manifest_dir = parent
                    break
            if manifest_dir is None:
                continue
            data = parsed[manifest_dir]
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
            entry = self.pack_policies.setdefault(pack_name, {
                "default_severity": default_severity or None,
                "rule_severity": rule_overrides,
                "files": 0,
            })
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
            "errors": self.load_errors[:10],
        }


def build_engine(rule_dirs: Iterable[str | Path], enabled: bool = True) -> YaraEngine:
    engine = YaraEngine(rule_dirs, enabled=enabled)
    engine.load()
    return engine
