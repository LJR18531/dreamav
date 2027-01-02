"""YARA 规则静态审计/优化检查。

只读分析，不修改规则文件。重点抓：
- 编译失败（坏规则会拖垮整包，YaraEngine 会降级逐文件但仍有成本）；
- 跨文件重名规则（命名空间/命中归属不清晰）；
- 缺少 severity/description（报告与严重度映射会退化）；
- 定义了但条件未引用的字符串（对 `N of them` / `any of ($prefix*)` 不做误报）；
- 开放上界正则/超宽字符串（非 PE 输入上的性能陷阱）；
- 规则文件是否全部带 MZ 门（仅提示，便于利用现有非 MZ 快速路径）。

这不是规则质量评分；它只报告可验证的结构问题，避免用「优化」之名改判定。
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

RULE_BLOCK_RE = re.compile(
    r"^[ \t]*(?:(?:private|global)[ \t]+)?rule[ \t]+([A-Za-z0-9_]+)(?:[ \t]*:[ \t]*([^{]+))?\s*\{",
    re.MULTILINE,
)
OPEN_QUANTIFIER_RE = re.compile(r"\{\s*\d+\s*,\s*\}")
VALID_SEVERITY = {"critical", "high", "medium", "low", "info"}
RULE_SUFFIXES = {".yar", ".yara"}


def discover_rule_files(dirs: Iterable[Path | str] | Path | str | None = None,
                        default_dirs: Iterable[Path | str] | Path | str | None = None) -> list[Path]:
    selected = dirs if dirs is not None else default_dirs
    if selected is None:
        selected = []
    elif isinstance(selected, (str, Path)):
        selected = [selected]
    roots = [Path(item) for item in selected]
    files: list[Path] = []
    for root in roots:
        if root.is_file() and root.suffix.lower() in RULE_SUFFIXES:
            files.append(root)
        elif root.is_dir():
            files.extend(path for path in root.rglob("*")
                         if path.is_file() and path.suffix.lower() in RULE_SUFFIXES)
    return sorted(set(files))


def _unreferenced_strings(block: str) -> list[str]:
    """找出定义了但条件里完全没引用的字符串标识。

    ``any of them`` / ``all of them`` / ``N of them`` 会天然引用所有字符串，
    不做误报；编译失败或没有 strings 段时直接返回空。YARA 的 ``$a*`` 通配、
    ``#a`` 计数和 ``@a`` 偏移都算引用。
    """
    lower = block.lower()
    if "strings:" not in lower or "condition:" not in lower:
        return []
    strings_part, condition = block.split("strings:", 1)[1].split("condition:", 1)
    if re.search(r"\b(?:any|all|\d+)\s+of\s+them\b", condition, re.IGNORECASE):
        return []
    # `any of ($prefix*)` 会引用所有匹配的字符串，静态无法逐条判断，按全引用处理。
    if re.search(r"\b(?:any|all|\d+)\s+of\s*\(\s*\$[A-Za-z0-9_]+\s*\*", condition,
                 re.IGNORECASE):
        return []
    identifiers = re.findall(r"^[ \t]*\$([A-Za-z0-9_]+)[ \t]*=", strings_part, re.MULTILINE)
    missing: list[str] = []
    for identifier in identifiers:
        if re.search(rf"[$#@!][ \t]*{re.escape(identifier)}\b", condition):
            continue
        if re.search(rf"\$[ \t]*{re.escape(identifier)}\*", condition):
            continue
        missing.append(identifier)
    return missing


def _split_rule_blocks(source: str) -> list[tuple[str, str, str]]:
    starts = list(RULE_BLOCK_RE.finditer(source))
    blocks: list[tuple[str, str, str]] = []
    for index, match in enumerate(starts):
        end = starts[index + 1].start() if index + 1 < len(starts) else len(source)
        blocks.append((match.group(1), (match.group(2) or "").strip(), source[match.end():end]))
    return blocks


def audit_file(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"path": str(path), "rules": 0, "issues": [],
                              "compile_ok": None, "mz_gated": False}
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        result["issues"].append({"severity": "error", "rule": "", "message": f"读取失败：{exc}"})
        return result
    blocks = _split_rule_blocks(source)
    result["rules"] = len(blocks)
    result["mz_gated"] = all(
        re.search(r"condition:\s*uint16\s*\(\s*0\s*\)\s*==\s*0[xX]0*5[aA]4[dD]\b",
                  block, re.IGNORECASE | re.DOTALL) is not None
        for _, _, block in blocks) if blocks else False
    for name, tags, block in blocks:
        if "severity" not in block.lower():
            result["issues"].append({"severity": "warning", "rule": name,
                                     "message": "缺少 severity 元数据，报告只能按默认 medium"})
        if "description" not in block.lower():
            result["issues"].append({"severity": "warning", "rule": name,
                                     "message": "缺少 description 元数据"})
        for severity in VALID_SEVERITY:
            if re.search(rf"severity\s*=\s*\"{severity}\"", block, re.IGNORECASE):
                break
        else:
            if "severity" in block.lower():
                result["issues"].append({"severity": "warning", "rule": name,
                                         "message": "severity 不是 critical/high/medium/low/info"})
        if OPEN_QUANTIFIER_RE.search(block):
            result["issues"].append({"severity": "warning", "rule": name,
                                     "message": "包含开放上界正则量词 {N,}，大文本上可能很慢"})
        missing_strings = _unreferenced_strings(block)
        if missing_strings:
            result["issues"].append({
                "severity": "warning", "rule": name,
                "message": "字符串未被条件引用：" + ", ".join(f"${item}" for item in missing_strings[:10]),
            })
        if re.search(r"(?i)condition:\s*(?:true|any of them)\s*$", block):
            result["issues"].append({"severity": "warning", "rule": name,
                                     "message": "条件恒真或 any of them，需确认是否过宽"})
    try:
        import yara  # type: ignore

        yara.compile(source=source)
        result["compile_ok"] = True
    except Exception as exc:  # noqa: BLE001
        result["compile_ok"] = False
        result["issues"].append({"severity": "error", "rule": "",
                                 "message": f"编译失败：{exc}"})
    return result


def audit(dirs: Iterable[Path | str] | Path | str | None = None, *,
          default_dirs: Iterable[Path | str] | Path | str | None = None) -> dict[str, Any]:
    files = discover_rule_files(dirs, default_dirs)
    per_file = [audit_file(path) for path in files]
    names: Counter[str] = Counter()
    for item in per_file:
        try:
            source = Path(item["path"]).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in RULE_BLOCK_RE.finditer(source):
            names[match.group(1)] += 1
    issues = [issue for item in per_file for issue in item["issues"]]
    for name, count in names.items():
        if count > 1:
            issues.append({"severity": "warning", "rule": name,
                           "message": f"跨文件重名 {count} 次"})
    errors = sum(1 for item in issues if item["severity"] == "error")
    warnings = sum(1 for item in issues if item["severity"] == "warning")
    return {
        "ok": errors == 0,
        "files": len(files),
        "rules": sum(item["rules"] for item in per_file),
        "errors": errors,
        "warnings": warnings,
        "mz_gated_files": sum(1 for item in per_file if item["mz_gated"]),
        "issues": issues[:500],
        "file_reports": per_file,
    }
