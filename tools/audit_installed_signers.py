"""审计本机已安装程序的 Authenticode 签名主体（只读，不修改名单/配置）。

用途：扫描 ``C:\\Program Files`` 与 ``C:\\Program Files (x86)`` 下的 .exe/.dll，
用 ``dreamav.scan.authstream.verify_authenticode_file`` 验证嵌入签名摘要，再用
``dreamav.scan.trusted_signers`` 的 ``subject_organizations`` / ``publisher_match``
判断证书主体是否已在 ``TRUSTED_ORGS`` 名单内，产出「名单外主体 + 出现次数 + 示例
路径」的可复核清单。确认可信后由人工把**完整组织名**加进
``scan.extra_trusted_publishers`` 或 ``dreamav/scan/trusted_signers.py`` 的
``TRUSTED_ORGS``；本脚本不会自动改任何名单。

口径与限制（重要）：
- ``verify_authenticode_file`` 只校验「嵌入摘要与证书里的摘要一致」，**不做证书链 /
  吊销 / 时间戳校验**；``status == "ok"`` 不等于发布者可信，本审计也不据此放行文件。
- catalog 签名（大量系统文件 PE 里没有嵌入证书）在本层会报 ``unsigned``，本脚本不
  额外做 catalog 校验；因此 ``unsigned`` 数量偏高是预期行为。
- 只读：不执行样本、不写系统；只读文件头并按需流式读取计算摘要，结果只写可选 JSON。
- 跳过符号链接 / reparse point（避免重复扫描与目录环）、超过 ``--max-mb`` 的大文件，
  并按 normcase(abspath) 去重；目录/文件权限错误只记数，不中断审计。

用法：
  python tools/audit_installed_signers.py
  python tools/audit_installed_signers.py --limit 300
  python tools/audit_installed_signers.py --limit 0 --json-out data/reports/installed_signers.json
  python tools/audit_installed_signers.py --root "D:\\App" --limit 500
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import stat
import sys
import time
import unicodedata
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.scan.authstream import verify_authenticode_file  # noqa: E402
from dreamav.scan.trusted_signers import (  # noqa: E402
    TRUSTED_ORGS,
    cache_stats,
    publisher_match,
    subject_organizations,
)

DEFAULT_LIMIT = 1200
DEFAULT_MAX_MB = 300.0
DEFAULT_JSON = "data/reports/installed_signers.json"
EXTS = (".exe", ".dll")
MAX_ORG_PATHS = 200


# ---------------------------------------------------------------- 输出/编码
def configure_stdio() -> None:
    """Windows 控制台默认可能不是 UTF-8；主体里有中文，不能让打印打断审计。"""
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass


# ---------------------------------------------------------------- 扫描根目录
def default_roots() -> list[str]:
    """默认 C:\\Program Files 与 C:\\Program Files (x86)（环境变量优先）。"""
    values: list[str] = []
    for env in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        value = os.environ.get(env)
        if value:
            values.append(value)
    if not values:
        values = [r"C:\Program Files", r"C:\Program Files (x86)"]
    roots: list[str] = []
    seen: set[str] = set()
    for value in values:
        if not value or not os.path.isdir(value):
            continue
        resolved = os.path.abspath(value)
        key = os.path.normcase(resolved)
        if key in seen:
            continue
        seen.add(key)
        roots.append(resolved)
    return roots


def enumerate_candidates(
    roots: list[str],
    max_bytes: int | None,
    stats: dict[str, Any],
) -> list[tuple[str, int]]:
    """广度优先枚举 .exe/.dll；跳过链接/reparse/超大文件，去重，权限错误只记数。"""
    seen: set[str] = set()
    candidates: list[tuple[str, int]] = []
    stack: list[str] = []
    for root in roots:
        if os.path.isdir(root):
            stack.append(root)
        else:
            stats["roots_missing"] += 1
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    while stack:
        directory = stack.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            stats["symlink_skipped"] += 1
                            continue
                        info = entry.stat(follow_symlinks=False)
                        if getattr(info, "st_file_attributes", 0) & reparse_flag:
                            stats["reparse_skipped"] += 1
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            stack.append(entry.path)
                            continue
                        if not entry.name.lower().endswith(EXTS):
                            continue
                        if max_bytes is not None and info.st_size > max_bytes:
                            stats["oversize_skipped"] += 1
                            continue
                        path = os.path.abspath(entry.path)
                        key = os.path.normcase(path)
                        if key in seen:
                            stats["duplicate_paths"] += 1
                            continue
                        seen.add(key)
                        candidates.append((path, int(info.st_size)))
                    except OSError:
                        stats["stat_errors"] += 1
        except PermissionError:
            stats["dir_denied"] += 1
            if len(stats["denied_examples"]) < 8:
                stats["denied_examples"].append(directory)
        except OSError:
            stats["dir_errors"] += 1
    candidates.sort(key=lambda item: os.path.normcase(item[0]))
    stats["candidate_files"] = len(candidates)
    stats["candidate_bytes"] = sum(size for _path, size in candidates)
    return candidates


def select_sample(
    candidates: list[tuple[str, int]],
    limit: int,
) -> tuple[list[tuple[str, int]], str, int]:
    """limit<=0 或候选不足时全量；否则等距抽样，避免只扫到某个字母开头的目录。"""
    if limit <= 0 or len(candidates) <= limit:
        return list(candidates), "all", 1
    stride = max(1, len(candidates) // limit)
    sampled = candidates[::stride][:limit]
    return sampled, f"even-stride({stride})", stride


# ---------------------------------------------------------------- 主体分类
# 只用于审计归并/过滤；与 trusted_signers._normalize 的等值口径保持一致（去重音/标点/大小写）。
def normalize_key(value: str) -> str:
    text = unicodedata.normalize("NFKD", str(value or "")).casefold()
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    return re.sub(r"[^0-9a-z\u4e00-\u9fff]+", "", text)


_ASCII_ORG_MARKERS = (
    "inc", "incorporated", "corp", "corporation", "ltd", "limited", "llc", "l.l.c",
    "gmbh", "co", "company", "s.a", "sa", "ag", "oy", "ab", "as", "bv", "b.v", "nv",
    "n.v", "pty", "plc", "srl", "s.r.l", "sro", "s.r.o", "kft", "kk", "spa", "s.p.a",
    "foundation", "technologies", "technology", "software", "systems", "system",
    "solutions", "solution", "group", "holdings", "holding", "labs", "lab", "studio",
    "studios", "networks", "network", "communications", "communication", "electronics",
    "electronic", "electric", "education", "educational", "services", "service",
    "industries", "industrial", "enterprises", "enterprise", "international", "global",
    "digital", "media", "interactive", "games", "game", "entertainment",
    "semiconductor", "microelectronics", "information", "data", "cloud", "security",
    "secure", "safety", "research", "institute", "university", "college", "school",
    "bank", "insurance", "health", "medical", "pharma", "trading", "commerce",
    "commercial", "supply", "logistics", "transport", "technik", "systemtechnik",
)
_CJK_ORG_MARKERS = (
    "科技", "技术", "网络", "信息", "电子", "软件", "集团", "公司", "有限", "股份",
    "控股", "实业", "商贸", "工贸", "教育", "文化", "传媒", "医疗", "医药", "银行",
    "保险", "研究院", "研究所", "大学", "学院", "中心", "工作室", "实验室", "通讯",
    "通信", "数码", "智能", "机器人", "半导体", "微电子", "电子商务", "信息技术",
)

_PLACEHOLDER_NORMALIZED = {
    normalize_key(value)
    for value in (
        "", "unknown", "未知", "未知发布者", "未知主体", "未签名", "unsigned",
        "unparsable", "n/a", "na", "none", "null", "nil", "无", "暂无", "未提供",
        "未列出", "未解析", "no organization affiliation", "no organization",
        "organization", "individual developer", "open source developer",
        "your company", "your company name", "company", "localhost", "administrator",
        "user", "windows user", "test", "test certificate", "self-signed", "自签名",
        "subject not parsed", "主体解析不出来", "（主体解析不出来）", "issuer",
        "publisher", "发布者", "发布者未知", "not available", "not applicable",
        "empty", "author", "developer", "unknown publisher",
    )
} - {""}

_NON_PERSONAL_EXCEPTIONS = {
    # 形似人名的厂商/品牌（等值比较，避免把 "Hewlett Packard" 误当个人签名）。
    normalize_key("Hewlett Packard"),
    normalize_key("Hewlett-Packard"),
    normalize_key("Packard"),
    normalize_key("Blackmagic Design"),
    normalize_key("Blue Iris"),
    normalize_key("MuseScore"),
    normalize_key("FreeFileSync"),
}


def has_org_marker(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    low = text.casefold()
    for marker in _ASCII_ORG_MARKERS:
        pattern = r"(?<![a-z])" + re.escape(marker) + r"(?![a-z])"
        if re.search(pattern, low):
            return True
    return any(marker in text for marker in _CJK_ORG_MARKERS)


def is_placeholder(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return True
    key = normalize_key(text)
    if not key:
        return True
    if key in _PLACEHOLDER_NORMALIZED:
        return True
    # 机器名/临时证书主体，例如 DESKTOP-ABC123、WIN-7XXXX。
    if re.fullmatch(r"(?i)(desktop|win|pc|laptop|server)-[a-z0-9]{4,}", text.strip()):
        return True
    return False


def is_personal_name(value: str) -> bool:
    """明显个人签名：两三个大写开头的人名、单个小写用户名、域名身份、2-4 个汉字。

    这是审计用的保守启发式（宁可漏掉也不误删厂商）；误判可在
    ``_NON_PERSONAL_EXCEPTIONS`` 里补白名单。个人签名不在名单内时会被过滤，
    但仍写进 JSON 的 ``filtered`` 段供人工复核。
    """
    text = str(value or "").strip().strip('"').strip()
    if not text:
        return False
    if normalize_key(text) in _NON_PERSONAL_EXCEPTIONS:
        return False
    if has_org_marker(text):
        return False
    # 邮箱身份
    if re.fullmatch(r"[^@\s]+@[^@\s]+", text):
        return True
    cjk = [ch for ch in text if "\u4e00" <= ch <= "\u9fff"]
    latin = [ch for ch in text if ch.isascii() and ch.isalpha()]
    if cjk and not latin:
        return 2 <= len(cjk) <= 4
    if any(ch.isdigit() for ch in text):
        # 带数字/下划线的单 token 更像用户名；公司名里的数字通常带空格/后缀。
        return " " not in text and bool(re.search(r"[0-9_]", text))
    tokens = [token for token in re.split(r"\s+", text) if token]
    if len(tokens) == 1:
        token = tokens[0]
        if "." in token and re.fullmatch(r"[A-Za-z0-9.\-]+", token):
            return True  # 域名身份（个人/自签常见）
        if re.fullmatch(r"[A-Za-z]+", token):
            return token.islower() and len(token) <= 8
        return False
    if not 2 <= len(tokens) <= 3:
        return False
    token_pattern = re.compile(r"[^\W\d_][\w'’.·\-]*", re.UNICODE)
    if not all(token_pattern.fullmatch(token) for token in tokens):
        return False
    return all(token[0].isupper() for token in tokens)


def classify_org(value: str) -> str:
    """返回 ``org`` / ``personal`` / ``placeholder``。"""
    text = str(value or "").strip()
    if is_placeholder(text):
        return "placeholder"
    if is_personal_name(text):
        return "personal"
    return "org"


def choose_attribution(values: list[str]) -> tuple[str, str, list[str]]:
    """优先用真正的公司主体；没有公司时退回个人/占位符，并把其余候选作为 alternates。"""
    cleaned: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if text and text not in cleaned:
            cleaned.append(text)
    for expected in ("org", "personal", "placeholder"):
        for value in cleaned:
            if classify_org(value) == expected:
                return value, expected, [item for item in cleaned if item != value]
    return "", "placeholder", []


# ---------------------------------------------------------------- 统计桶
class OrgBucket:
    """一个签名主体（按规范化键归并）的计数、原始写法与示例路径。"""

    __slots__ = ("value", "key", "reason", "count", "variants", "paths")

    def __init__(self, value: str, key: str, reason: str = "") -> None:
        self.value = value
        self.key = key
        self.reason = reason
        self.count = 0
        self.variants: Counter[str] = Counter()
        self.paths: list[str] = []

    def add(self, value: str, path: str) -> None:
        self.count += 1
        self.variants[value] += 1
        if len(self.paths) < MAX_ORG_PATHS:
            self.paths.append(path)

    def to_dict(self, *, include_paths: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "organization": self.value,
            "normalized": self.key,
            "count": self.count,
            "variants": dict(self.variants.most_common()),
            "examples": self.paths[:3],
        }
        if include_paths:
            payload["paths"] = list(self.paths)
            payload["paths_truncated"] = self.count > len(self.paths)
        return payload


def bucket_add(
    buckets: dict[str, OrgBucket],
    key: str,
    value: str,
    path: str,
    *,
    reason: str = "",
) -> OrgBucket:
    bucket = buckets.get(key)
    if bucket is None:
        bucket = OrgBucket(value, key, reason)
        buckets[key] = bucket
    bucket.add(value, path)
    return bucket


def sorted_buckets(buckets: dict[str, OrgBucket]) -> list[OrgBucket]:
    return sorted(buckets.values(), key=lambda item: (-item.count, item.key))


# ---------------------------------------------------------------- 主流程
def main() -> int:
    configure_stdio()
    parser = argparse.ArgumentParser(description="只读审计本机已安装程序的签名主体")
    parser.add_argument("--root", action="append", default=None,
                        help="扫描根目录，可重复；默认 Program Files 与 Program Files (x86)")
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT,
                        help=f"最多检查多少个文件；0 表示全量（默认 {DEFAULT_LIMIT}）")
    parser.add_argument("--max-mb", type=float, default=DEFAULT_MAX_MB,
                        help=f"单个文件大小上限（MB，默认 {DEFAULT_MAX_MB:g}）")
    parser.add_argument("--json-out", default=DEFAULT_JSON,
                        help=f"JSON 输出路径（相对仓库根目录；默认 {DEFAULT_JSON}）")
    parser.add_argument("--top", type=int, default=30, help="控制台展示前多少个名单外主体")
    parser.add_argument("--progress-every", type=int, default=0,
                        help="每 N 个文件打印一次进度；0=自动")
    args = parser.parse_args()

    roots = args.root or default_roots()
    if not roots:
        print("没有可扫描的目录（Program Files 不存在？可用 --root 指定）")
        return 2
    max_bytes = int(args.max_mb * 1024 * 1024) if args.max_mb and args.max_mb > 0 else None
    limit = max(0, int(args.limit))
    top = max(1, int(args.top))

    print("DreamAV 已安装软件签名主体审计（只读）")
    print(f"  扫描根目录: {', '.join(roots)}")
    limit_text = "全量" if limit == 0 else f"{limit} 个文件"
    print(f"  文件上限: {limit_text}；单文件上限: "
          f"{args.max_mb:g} MB；扩展名: {', '.join(EXTS)}")

    enum_started = time.perf_counter()
    enum_stats: dict[str, Any] = {
        "symlink_skipped": 0,
        "reparse_skipped": 0,
        "oversize_skipped": 0,
        "duplicate_paths": 0,
        "stat_errors": 0,
        "dir_denied": 0,
        "dir_errors": 0,
        "roots_missing": 0,
        "denied_examples": [],
    }
    candidates = enumerate_candidates(roots, max_bytes, enum_stats)
    enum_seconds = time.perf_counter() - enum_started
    print(f"  枚举完成: 候选 {len(candidates):,} 个文件"
          f"（{enum_seconds:.1f}s；跳过 链接 {enum_stats['symlink_skipped']} / "
          f"reparse {enum_stats['reparse_skipped']} / 超大 {enum_stats['oversize_skipped']} / "
          f"重复 {enum_stats['duplicate_paths']}；拒绝目录 {enum_stats['dir_denied']}）")
    if enum_stats["denied_examples"]:
        print(f"  无法读取的目录（权限）: {enum_stats['denied_examples']}")
    if enum_stats["dir_errors"]:
        print(f"  读取失败的目录（非权限）: {enum_stats['dir_errors']} 个")
    if not candidates:
        print("没有找到 .exe/.dll 候选文件")
        return 2

    sample, mode, stride = select_sample(candidates, limit)
    if mode == "all":
        print(f"  扫描范围: 全部 {len(sample):,} 个文件")
    else:
        print(f"  扫描范围: 等距抽样 {len(sample):,} 个文件 / 候选 {len(candidates):,}"
              f"（step={stride}）")

    statuses: Counter[str] = Counter()
    listed: dict[str, OrgBucket] = {}
    unlisted: dict[str, OrgBucket] = {}
    filtered: dict[str, OrgBucket] = {}
    filtered_reason_files: Counter[str] = Counter()
    mismatches: list[dict[str, Any]] = []
    unparsable: list[dict[str, Any]] = []
    unsigned_examples: list[str] = []
    read_errors: list[dict[str, Any]] = []
    listed_files = unlisted_files = filtered_files = 0

    progress_every = args.progress_every or (500 if len(sample) >= 2000 else 50)
    started = time.perf_counter()
    for index, (path, _size) in enumerate(sample, start=1):
        if index == 1 or index % progress_every == 0:
            elapsed = time.perf_counter() - started
            rate = index / elapsed if elapsed > 0 else 0.0
            remaining = (len(sample) - index) / rate if rate > 0 else 0.0
            print(f"  ... {index}/{len(sample)}（{index * 100 // max(1, len(sample))}%，"
                  f"已用 {elapsed:.0f}s，预计剩余 {remaining:.0f}s；"
                  f"名单外 {unlisted_files} 文件 / 过滤 {filtered_files}）", flush=True)
        try:
            info = verify_authenticode_file(path)
        except PermissionError as exc:
            statuses["read-denied"] += 1
            if len(read_errors) < 10:
                read_errors.append({"path": path, "error": f"PermissionError: {exc}"})
            continue
        except OSError as exc:
            statuses["read-error"] += 1
            if len(read_errors) < 10:
                read_errors.append({"path": path, "error": f"OSError: {exc}"})
            continue
        except Exception as exc:  # noqa: BLE001 - 审计不能因单文件解析异常中断
            statuses["parse-error"] += 1
            if len(read_errors) < 10:
                read_errors.append({"path": path, "error": f"{type(exc).__name__}: {exc}"})
            continue

        status = str(getattr(info, "status", "") or "unknown")
        statuses[status] += 1
        subject = str(getattr(info, "signer_subject", "") or "")
        if status == "mismatch":
            # 摘要与证书不一致：签名后被改过，单独列出，不计入任何签名主体。
            mismatches.append({
                "path": path,
                "subject": subject,
                "signer_precision": str(getattr(info, "signer_precision", "") or ""),
                "error": str(getattr(info, "error", "") or ""),
            })
            continue
        if status != "ok":
            if status == "unparsable" and len(unparsable) < 50:
                unparsable.append({
                    "path": path,
                    "error": str(getattr(info, "error", "") or ""),
                })
            elif status == "unsigned" and len(unsigned_examples) < 5:
                unsigned_examples.append(path)
            continue

        orgs = subject_organizations(subject)
        if not orgs:
            fallback = str(getattr(info, "signer_org", "") or getattr(info, "signer", "") or "")
            if fallback.strip():
                orgs = [fallback.strip()]
        hit = publisher_match(subject)
        if hit:
            listed_files += 1
            key = normalize_key(hit) or hit.casefold()
            bucket_add(listed, key, hit, path)
            continue

        attribution, kind, alternates = choose_attribution(orgs)
        if kind == "org":
            unlisted_files += 1
            key = normalize_key(attribution) or attribution.casefold()
            bucket_add(unlisted, key, attribution, path)
            continue
        filtered_files += 1
        reason = "personal-name" if kind == "personal" else "placeholder"
        display = attribution or "（无主体）"
        key = normalize_key(display) or "missing-subject"
        filtered_reason_files[reason] += 1
        bucket = bucket_add(filtered, key, display, path, reason=reason)
        if alternates:
            bucket.variants.update(alternates)

    elapsed_scan = time.perf_counter() - started
    checked = len(sample)
    signed_ok = statuses.get("ok", 0)
    listed_sorted = sorted_buckets(listed)
    unlisted_sorted = sorted_buckets(unlisted)
    filtered_sorted = sorted_buckets(filtered)

    # 当前名单规模：entries=法律后缀展开后的条目数，base=基础主体数。
    try:
        signer_stats = cache_stats()
        entries = int(signer_stats.get("organizations", len(TRUSTED_ORGS)))
        base_orgs = int(signer_stats.get("base_organizations", 0))
    except Exception:  # noqa: BLE001 - 统计失败不影响审计输出
        entries = len(TRUSTED_ORGS)
        base_orgs = 0
    normalized_unique = len({normalize_key(item) for item in TRUSTED_ORGS if normalize_key(item)})

    status_dict = {key: statuses[key] for key in sorted(statuses)}
    payload: dict[str, Any] = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "tool": "tools/audit_installed_signers.py",
        "read_only": True,
        "host": {
            "platform": platform.platform(),
            "windows_build": getattr(sys.getwindowsversion(), "build", None)
            if hasattr(sys, "getwindowsversion") else None,
            "python": sys.version.split()[0],
        },
        "roots": roots,
        "filters": {
            "extensions": list(EXTS),
            "max_file_bytes": max_bytes,
            "max_file_mb": args.max_mb if max_bytes is not None else None,
            "skip_symlinks": True,
            "skip_reparse_points": True,
            "dedupe_paths": True,
        },
        "scan": {
            "limit": limit,
            "mode": mode,
            "stride": stride,
            "candidates": len(candidates),
            "checked": checked,
            "enumeration_seconds": round(enum_seconds, 1),
            "scan_seconds": round(elapsed_scan, 1),
            "extrapolation_factor": round(len(candidates) / checked, 3) if checked else 0.0,
        },
        "trusted_signers": {
            "source": "dreamav.scan.trusted_signers.TRUSTED_ORGS",
            "entries": entries,
            "base_organizations": base_orgs,
            "normalized_unique": normalized_unique,
        },
        "statuses": status_dict,
        "counts": {
            "checked": checked,
            "signature_ok": signed_ok,
            "signature_coverage_pct": round(signed_ok * 100.0 / checked, 2) if checked else 0.0,
            "listed_files": listed_files,
            "unlisted_files": unlisted_files,
            "filtered_files": filtered_files,
            "listed_organizations": len(listed_sorted),
            "unlisted_organizations": len(unlisted_sorted),
            "filtered_organizations": len(filtered_sorted),
            "mismatch_files": len(mismatches),
            "unparsable_files": statuses.get("unparsable", 0),
            "unsigned_files": statuses.get("unsigned", 0),
            "read_error_files": statuses.get("read-error", 0) + statuses.get("read-denied", 0),
        },
        "filtered_reasons": dict(filtered_reason_files.most_common()),
        "listed": [bucket.to_dict() for bucket in listed_sorted],
        "unlisted": [bucket.to_dict(include_paths=True) for bucket in unlisted_sorted],
        "filtered": [
            {
                "value": bucket.value,
                "normalized": bucket.key,
                "reason": bucket.reason,
                "count": bucket.count,
                "alternates": [item for item in bucket.variants if item != bucket.value],
                "examples": bucket.paths[:3],
                "paths": bucket.paths,
            }
            for bucket in filtered_sorted
        ],
        "mismatch": mismatches,
        "unparsable": {
            "count": statuses.get("unparsable", 0),
            "items": unparsable,
        },
        "unsigned": {
            "count": statuses.get("unsigned", 0),
            "examples": unsigned_examples,
        },
        "read_errors": {
            "count": len(read_errors),
            "items": read_errors,
        },
        "enumeration": {
            "symlink_skipped": enum_stats["symlink_skipped"],
            "reparse_skipped": enum_stats["reparse_skipped"],
            "oversize_skipped": enum_stats["oversize_skipped"],
            "duplicate_paths": enum_stats["duplicate_paths"],
            "stat_errors": enum_stats["stat_errors"],
            "dir_denied": enum_stats["dir_denied"],
            "dir_errors": enum_stats["dir_errors"],
            "denied_dir_examples": enum_stats["denied_examples"],
            "candidate_files": len(candidates),
            "candidate_bytes": enum_stats["candidate_bytes"],
        },
        "notes": [
            "verify_authenticode_file 只验证嵌入摘要与证书一致，不校验证书链/吊销/时间戳；"
            "status=ok 不代表发布者可信。",
            "catalog 签名的文件（PE 里没有嵌入证书）在本层报 unsigned，本审计不额外做 catalog 校验。",
            "名单内/外按 TRUSTED_ORGS 完整组织名等值匹配（publisher_match），不做子串匹配。",
            "个人/占位符主体已从 unlisted 剔除，但仍保留在 filtered 段供人工复核。",
            "路径去重按 normcase(abspath)；符号链接与 reparse point 跳过；权限错误只记数。",
        ],
    }

    if args.json_out:
        out = Path(args.json_out)
        if not out.is_absolute():
            out = ROOT / out
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nJSON 已写入 {out}")
    else:
        out = None

    print()
    print(f"检查 {checked} 个文件：签名有效 {signed_ok}，未签名 {statuses.get('unsigned', 0)}，"
          f"不可解析 {statuses.get('unparsable', 0)}，摘要不匹配 {len(mismatches)}，"
          f"读取失败 {statuses.get('read-error', 0) + statuses.get('read-denied', 0)}")
    print(f"名单命中 {len(listed_sorted)} 个主体 / {listed_files} 个文件；"
          f"名单外 {len(unlisted_sorted)} 个主体 / {unlisted_files} 个文件；"
          f"过滤非公司主体 {len(filtered_sorted)} 个 / {filtered_files} 个文件")
    print(f"当前 trusted_signers：{entries} 条（基础主体 {base_orgs}，规范化 {normalized_unique}）")

    if mismatches:
        print("\n[警告] 摘要与证书不一致（签名后被改过）的文件：")
        for item in mismatches[:10]:
            print(f"  {item['path']}")
            print(f"    subject: {item['subject']}")

    print(f"\n名单外主体（按文件数排序，前 {top}）：")
    if not unlisted_sorted:
        print("  （无）")
    for bucket in unlisted_sorted[:top]:
        print(f"  {bucket.count:4d}  {bucket.value}")
        variants = [item for item in bucket.variants if item != bucket.value]
        if variants:
            print(f"        其他写法: {', '.join(variants[:3])}")
        if bucket.paths:
            print(f"        例: {bucket.paths[0]}")

    if filtered_sorted:
        print("\n已过滤的非公司/占位符主体（前 10，保留在 JSON filtered 段）：")
        for bucket in filtered_sorted[:10]:
            print(f"  [{bucket.reason}] {bucket.count:3d}  {bucket.value}")
            if bucket.paths:
                print(f"        例: {bucket.paths[0]}")

    if out is not None:
        print(f"\n复核入口：{out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
