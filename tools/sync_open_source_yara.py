"""同步/校验 DreamAV 第三方开源 YARA 规则包（白名单 + 许可证闸门 + 哈希清单）。

为什么需要这个工具
------------------
DreamAV 的 ``YaraEngine`` 会扫描 ``data/rules``（含 ``data/rules/oss``）与
``data/rules_external``。网上 YARA 仓库许可证差异很大（GPL/DRL/Elastic/无证），
不能直接整包拷进产品；本工具只允许显式列入 ``PACK_SPECS`` 的宽松许可来源
（MIT / BSD-2-Clause / BSD-3-Clause / Apache-2.0），并执行：

1. 固定提交号（commit pin），不随上游分支漂移；
2. 校验上游许可证文本包含对应授权条款标记，原样复制到规则包目录（保留版权声明）；
3. 逐文件 + 包内合并编译校验，坏规则/缺省规则直接失败，不落盘半成品；
4. 支持按路径白名单（include_paths / include_globs）只取指定子目录或具名规则，
   例如只取仓库的 production/yara、只取 malware 目录，避免 generic/INFO/TTP 噪声；
5. 检查规则文件 stem 与本地规则/其它包冲突（YaraEngine 以文件 stem 作为 namespace，
   重名会静默覆盖，所以这里必须硬失败）；
6. 原样复制规则正文（不修改第三方规则），另写 ``dreamav_pack.json`` 侧车清单记录
   来源 URL、commit、许可证 SHA256、逐文件 SHA256、排除文件及原因、路径选择、
   缺省严重度策略；
7. 所有包先在临时目录构建并做跨包合并编译，通过后原子替换，失败不破坏已有安装；
8. ``--prune`` 才清理不在白名单内的旧包目录，``--check`` 只读复核已安装内容。

默认安装目录：``data/rules/oss``（随打包脚本进入发布包，部署时作为程序自带规则更新；
用户自己的规则仍放 ``data/rules_external`` / ``E:\\le\\rules``，部署时保留）。

用法（项目根目录）::

    .venv\\Scripts\\python.exe tools\\sync_open_source_yara.py --sync
    .venv\\Scripts\\python.exe tools\\sync_open_source_yara.py --check
    .venv\\Scripts\\python.exe tools\\sync_open_source_yara.py --sync --prune
    # 离线/测试：--source-dir mit_reversinglabs=D:\\cache\\reversinglabs-yara-rules
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DEST = ROOT / "data" / "rules" / "oss"
DEFAULT_CONFLICT_DIRS = (
    ROOT / "data" / "rules",
    ROOT / "data" / "rules_external",
    Path(r"E:\le\rules"),
)
RULE_SUFFIXES = {".yar", ".yara"}
PACK_MANIFEST_NAME = "dreamav_pack.json"
LICENSE_NAME = "LICENSE"
SEVERITIES = {"critical", "high", "medium", "low", "info"}
MAX_RULE_FILE_BYTES = 2_000_000
MAX_PACK_FILES = 2_000
MAX_PACK_BYTES = 20_000_000

# 许可白名单：只收录 MIT 且经过规则编译/良性文件冒烟验证的来源。
# 排除记录（2026-12-31 调研）：
# - Yara-Rules/rules：GPL-2.0，不并入宽松许可产品；
# - Neo23x0/signature-base：Detection Rule License 1.1（非 OSI 开源）；
# - elastic/protections-artifacts：Elastic License 2.0（source-available）；
# - StrangerealIntel/DailyIOC、anyrun/YARA：无许可证；
# - airbnb/binaryalert：Apache-2.0 但当前有 5 个文件引用 yara-python 4.5.4
#   不支持的 MachO 模块/未定义规则，且 hacktools 规则误报风险偏高，暂不纳入；
# - intezer/yara-rules：MIT，但与上述两包合编时 startup 增耗约 3.5s（RussianAPT.yar
#   单文件编译 ~8s 已剔除，剩余 32 条仍使合并编译明显变慢），性价比不足，暂不默认接入。
PACK_SPECS: tuple[dict[str, Any], ...] = (
    {
        "name": "mit_reversinglabs",
        "title": "ReversingLabs YARA Rules",
        "repo_url": "https://github.com/reversinglabs/reversinglabs-yara-rules.git",
        "repo_url_human": "https://github.com/reversinglabs/reversinglabs-yara-rules",
        "commit": "e0a0be54aa1e11ccfd6854e4f19e9476f328fd84",
        "license_spdx": "MIT",
        "license_markers": ("Permission is hereby granted, free of charge", "THE SOFTWARE IS PROVIDED"),
        "rule_root": "yara",
        "default_severity": "high",
        # certificate/blocklist.yara 是 931 条证书黑名单（category=INFO，非恶意文件
        # 规则，且可能命中合法签名文件/证书），不适合混入默认文件扫描硬阻断。
        "exclude_paths": ("certificate/blocklist.yara",),
        # PUA/INFO/TOOL 规则内容并非恶意软件，硬阻断容易伤及正常工具，降级为 medium。
        "downgrade_meta": {
            "category": ("INFO", "TOOL"),
            "tc_detection_type": ("PUA",),
        },
    },
    {
        "name": "mit_bartblaze",
        "title": "bartblaze Yara-rules",
        "repo_url": "https://github.com/bartblaze/Yara-rules.git",
        "repo_url_human": "https://github.com/bartblaze/Yara-rules",
        "commit": "f7ef33949d1dba0c35bbf52ca45aa9ce3ddb6f72",
        "license_spdx": "MIT",
        "license_markers": ("Permission is hereby granted, free of charge", "THE SOFTWARE IS PROVIDED"),
        "rule_root": "rules",
        # 含通用启发式与 hacktools 规则，默认仅作 medium 证据，不单独硬阻断。
        "default_severity": "medium",
        # 全量 30,157 白样本复验发现以下 4 条规则在良性文件上误命中，显式排除：
        # - Avaddon 以 5 个常见 JSON 字段名即可命中普通 PE（命中 12 条白样本）；
        # - Extract_MachineKey_SharePoint（TOOL/Webshell）命中 9 条白样本；
        # - DotNet_Reactor / PyInstaller 是 INFO 打包器识别规则（各命中 2 条白样本）。
        "exclude_paths": (
            "ransomware/Avaddon.yar",
            "hacktools/Extract_MachineKey_SharePoint.yar",
            "generic/DotNet_Reactor.yar",
            "generic/PyInstaller.yar",
        ),
        "exclude_reasons": {
            "ransomware/Avaddon.yar": "全量白样本误命中 12 条：5 个常见 JSON 字段名组合过宽",
            "hacktools/Extract_MachineKey_SharePoint.yar": "全量白样本误命中 9 条：TOOL/Webshell 规则噪声高",
            "generic/DotNet_Reactor.yar": "全量白样本误命中 2 条：INFO 打包器识别不是恶意判定",
            "generic/PyInstaller.yar": "全量白样本误命中 2 条：INFO 打包器识别不是恶意判定",
        },
        "downgrade_meta": {},
    },
    {
        "name": "bsd2_mandiant",
        "title": "Mandiant Red Team Tool Countermeasures YARA",
        "repo_url": "https://github.com/mandiant/red_team_tool_countermeasures.git",
        "repo_url_human": "https://github.com/mandiant/red_team_tool_countermeasures",
        "commit": "3561b71724dbfa3e2bb78106aaa2d7f8b892c43b",
        "license_spdx": "BSD-2-Clause",
        "license_file": "LICENSE.txt",
        "license_markers": (
            "Redistributions of source code must retain the above copyright notice",
            "Redistributions in binary form must reproduce the above copyright notice",
            "THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS",
        ),
        "rule_root": "rules",
        # 只取各家族 production/yara 的成品规则；supplemental 为实验/狩猎规则，不纳入默认扫描。
        "include_globs": ("*/production/yara/*.yar",),
        "default_severity": "medium",
        "exclude_paths": (),
        "downgrade_meta": {},
    },
    {
        "name": "mit_100days2025",
        "title": "100DaysofYARA 2025 精选恶意家族规则",
        "repo_url": "https://github.com/100DaysofYARA/2025.git",
        "repo_url_human": "https://github.com/100DaysofYARA/2025",
        "commit": "85e4334287f0befc9ad46b99a716be1b8e4759aa",
        "license_spdx": "MIT",
        "license_markers": ("Permission is hereby granted, free of charge", "THE SOFTWARE IS PROVIDED"),
        "rule_root": ".",
        # 只取明确具名恶意家族/Webshell 规则；排除 ProgramLanguage、INFO、SUSP、TTP 与缺少
        # condition 或依赖未启用模块的损坏文件（24 个文件中仅 10 个入选）。
        # Day_20_qbit_stealer.yara 不纳入：其中 HUNT_QBIT_STEALER_DEV 用 any of 匹配
        # 4 个短 dev 标识（如 N1k7/CrabCat），全量白样本误命中 4 条。
        "include_paths": (
            "albertzsigovits/day0_ToxicEyeRAT.yar",
            "albertzsigovits/day1_CruLoader.yar",
            "denice/agenda_ransomware.yara",
            "glesnewich/MAL_SugarWraith_Loader.yar",
            "intelcorgi/Day_53_Coyote_Banking_Trojan.yara",
            "tenbite/CL0P_MOVEit_Webshell_CVE_2023_34362.yar",
            "tenbite/Joomla_ CVE-2023-23752_exploit_detection.yar",
            "tenbite/webc2_greencat_malware.yar",
            "tenbite/webshell_alfa_obfuscated_php.yara",
            "cioaonk/ROOT_SUTERUSU.yar",
        ),
        "default_severity": "medium",
        "exclude_paths": (),
        "downgrade_meta": {},
    },
    {
        "name": "apache2_airbnb",
        "title": "Airbnb BinaryAlert Public Malware Rules",
        "repo_url": "https://github.com/airbnb/binaryalert.git",
        "repo_url_human": "https://github.com/airbnb/binaryalert",
        "commit": "f979bcfc295a0ab4daa810ee224d4e96c3d45174",
        "license_spdx": "Apache-2.0",
        "license_file": "LICENSE",
        "license_markers": (
            "Apache License",
            "Version 2.0, January 2004",
            "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION",
        ),
        "rule_root": "rules/public/malware",
        # 只取 public/malware（不取 hacktool）；两条 macOS 规则依赖 yara-python 4.5.4 未启用的
        # MachO 模块，无法编译，显式排除。
        "exclude_paths": (
            "macos/malware_macos_apt_sofacy_xagent.yara",
            "macos/malware_macos_proton_rat_generic.yara",
        ),
        "default_severity": "medium",
        "downgrade_meta": {},
    },
    {
        "name": "mit_godaddy",
        "title": "GoDaddy YARA Rules（具名恶意家族子集）",
        "repo_url": "https://github.com/godaddy/yara-rules.git",
        "repo_url_human": "https://github.com/godaddy/yara-rules",
        "commit": "08995c96ae01485c25dc55f912033eb1b2237231",
        "license_spdx": "MIT",
        "license_file": "LICENSE.md",
        "license_markers": ("Permission is hereby granted, free of charge", "THE SOFTWARE IS PROVIDED"),
        "rule_root": ".",
        # 只取具名恶意家族规则；不取 packers/（正常加壳软件会命中）、features/、utility/
        # 与 example/template，且排除依赖旧版 YARA 宏（IsPeFile 等）或 include 无法单独编译的文件。
        "include_paths": (
            "alphacrypt.yara",
            "appraisel.yara",
            "granite_coroner.yara",
            "l_exe.yara",
            "mimikatz.yara",
            "regin.yara",
            "turla.yara",
            "wiper.yara",
        ),
        "default_severity": "medium",
        "exclude_paths": (),
        "downgrade_meta": {},
    },
    {
        "name": "mit_stairwell",
        "title": "Stairwell Threat Research — WhisperGate",
        "repo_url": "https://github.com/stairwell-inc/threat-research.git",
        "repo_url_human": "https://github.com/stairwell-inc/threat-research",
        "commit": "e5d0aa858575768619c824ace1f512c241874980",
        "license_spdx": "MIT",
        "license_markers": ("Permission is hereby granted, free of charge", "THE SOFTWARE IS PROVIDED"),
        "rule_root": "whispergate",
        # cerebro-string-mutations 里的 Methodology_* 通用样本规则只用于方法演示，不进默认扫描。
        "include_paths": ("WhiteBlackCrypt.yara",),
        "default_severity": "medium",
        "exclude_paths": (),
        "downgrade_meta": {},
    },
    {
        "name": "bsd3_tenable",
        "title": "Tenable YARA Rules（Malware / Webshell）",
        "repo_url": "https://github.com/tenable/yara-rules.git",
        "repo_url_human": "https://github.com/tenable/yara-rules",
        "commit": "e7e0a8947c3a798ee2f2b44f0c1b6fd0f8a0daba",
        "license_spdx": "BSD-3-Clause",
        "license_file": "LICENSE.md",
        "license_markers": (
            "Redistributions of source code must retain the above copyright notice",
            "Redistributions in binary form must reproduce the above copyright notice",
            "Neither the name of",
            "THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS",
        ),
        "rule_root": ".",
        # generic/elf_format.yar 面向任意 ELF 的结构异常/通用特征，噪声大，不纳入默认文件扫描。
        "exclude_paths": ("generic/elf_format.yar",),
        "default_severity": "medium",
        "downgrade_meta": {},
    },
    {
        "name": "mit_telekom_icedid",
        "title": "Telekom Security Malware Analysis — IcedID",
        "repo_url": "https://github.com/telekom-security/malware_analysis.git",
        "repo_url_human": "https://github.com/telekom-security/malware_analysis",
        "commit": "755efb66586f53fea34926f78a8d2054a8e8e74b",
        "license_spdx": "MIT",
        # 该仓库仅 icedid/ 子目录带明确 MIT LICENSE；其余家族许可不明，不纳入。
        "license_file": "icedid/LICENSE",
        "license_markers": ("Permission is hereby granted, free of charge", "THE SOFTWARE IS PROVIDED"),
        "rule_root": "icedid",
        "include_paths": ("icedid_20210507.yar",),
        "default_severity": "medium",
        "exclude_paths": (),
        "downgrade_meta": {},
    },
)

_RULE_HEADER_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:private|global)[ \t]+)?rule[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b[^{]*\{"
)
_META_BLOCK_RE = re.compile(r"(?is)\bmeta\s*:\s*(.*?)(?:\bstrings\s*:|\bcondition\s*:|\Z)")
_META_STRING_RE = re.compile(r'(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"')


class SyncError(RuntimeError):
    """规则同步/校验失败。"""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _rule_files(path: Path) -> list[Path]:
    if not path.is_dir():
        return []
    return sorted(
        p for p in path.rglob("*")
        if p.is_file() and p.suffix.lower() in RULE_SUFFIXES
    )


def _extract_rules(text: str) -> list[tuple[str, dict[str, str]]]:
    """返回 [(规则名, meta 字符串键值)]。仅用于导出降级覆盖策略，不用于判定。"""
    matches = list(_RULE_HEADER_RE.finditer(text))
    out: list[tuple[str, dict[str, str]]] = []
    for idx, match in enumerate(matches):
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        block = text[match.start():end]
        meta_match = _META_BLOCK_RE.search(block)
        meta: dict[str, str] = {}
        if meta_match:
            for key, value in _META_STRING_RE.findall(meta_match.group(1)):
                meta.setdefault(key, value)
        out.append((match.group(1), meta))
    return out


def check_license(license_text: str, spec: dict[str, Any]) -> None:
    markers = [str(m) for m in spec.get("license_markers") or ()]
    if not markers:
        raise SyncError(f"{spec.get('name')}: 未配置许可证校验标记")
    missing = [m for m in markers if m not in license_text]
    if missing:
        raise SyncError(
            f"{spec.get('name')}: LICENSE 缺少 {spec.get('license_spdx')} 授权条款标记 {missing!r}"
        )


def _resolve_source(spec: dict[str, Any], override: Path | None, work_parent: Path) -> tuple[Path, str]:
    """返回 (本地源码目录, 实际 commit)。"""
    if override is not None:
        if not override.is_dir():
            raise SyncError(f"{spec['name']}: 本地源码目录不存在: {override}")
        commit = str(spec["commit"])
        if (override / ".git").exists():
            try:
                out = subprocess.run(
                    ["git", "-C", str(override), "rev-parse", "HEAD"],
                    check=True, capture_output=True, text=True, timeout=30,
                )
                commit = out.stdout.strip() or commit
            except Exception:
                pass
        return override, commit
    target = work_parent / f"src_{spec['name']}"
    url = str(spec["repo_url"])
    commit = str(spec["commit"])
    try:
        subprocess.run(
            ["git", "clone", "--quiet", "--no-checkout", "--depth", "1", url, str(target)],
            check=True, capture_output=True, text=True, timeout=180,
        )
        probe = subprocess.run(
            ["git", "-C", str(target), "cat-file", "-e", f"{commit}^{{commit}}"],
            capture_output=True, text=True, timeout=30,
        )
        if probe.returncode != 0:
            # 上游默认分支已前进时，尝试按固定 commit 浅取；失败则明确报错。
            subprocess.run(
                ["git", "-C", str(target), "fetch", "--quiet", "--depth", "1", "origin", commit],
                check=True, capture_output=True, text=True, timeout=180,
            )
        subprocess.run(
            ["git", "-C", str(target), "checkout", "--quiet", "--detach", commit],
            check=True, capture_output=True, text=True, timeout=60,
        )
        head = subprocess.run(
            ["git", "-C", str(target), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True, timeout=30,
        ).stdout.strip()
        if head != commit:
            raise SyncError(f"{spec['name']}: checkout 后 HEAD={head} 与固定 commit={commit} 不一致")
        return target, commit
    except SyncError:
        raise
    except Exception as exc:
        raise SyncError(f"{spec['name']}: 拉取上游仓库失败: {exc}") from exc


def build_pack_stage(spec: dict[str, Any], source_dir: Path, stage_dir: Path) -> dict[str, Any]:
    """校验并构建单个规则包到 stage_dir，返回 manifest（同时写入 stage_dir）。"""
    try:
        import yara  # type: ignore
    except Exception as exc:  # pragma: no cover
        raise SyncError(f"yara-python 不可用: {exc}") from exc

    name = str(spec["name"])
    license_rel = str(spec.get("license_file") or LICENSE_NAME)
    license_path = source_dir / license_rel
    if not license_path.is_file():
        raise SyncError(f"{name}: 上游缺少 {license_rel} 文件")
    license_bytes = license_path.read_bytes()
    try:
        license_text = license_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SyncError(f"{name}: {license_rel} 不是 UTF-8 文本: {exc}") from exc
    check_license(license_text, spec)

    rule_root = source_dir / str(spec.get("rule_root") or ".")
    if not rule_root.is_dir():
        raise SyncError(f"{name}: 规则根目录不存在: {rule_root}")
    excludes = {str(p).replace("\\", "/") for p in spec.get("exclude_paths") or ()}
    exclude_reasons = {
        str(k).replace("\\", "/"): str(v)
        for k, v in (spec.get("exclude_reasons") or {}).items()
    }
    include_paths = {str(p).replace("\\", "/") for p in spec.get("include_paths") or ()}
    include_globs = tuple(str(p).replace("\\", "/") for p in spec.get("include_globs") or ())
    candidates = _rule_files(rule_root)
    if len(candidates) > MAX_PACK_FILES:
        raise SyncError(f"{name}: 规则文件数 {len(candidates)} 超过上限 {MAX_PACK_FILES}")

    default_severity = str(spec.get("default_severity") or "medium").lower()
    if default_severity not in SEVERITIES:
        raise SyncError(f"{name}: 非法 default_severity={default_severity}")
    downgrade_meta = spec.get("downgrade_meta") or {}

    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)
    (stage_dir / LICENSE_NAME).write_bytes(license_bytes)

    files_manifest: list[dict[str, Any]] = []
    excluded: list[dict[str, str]] = []
    rule_severity: dict[str, str] = {}
    rule_names_seen: list[str] = []
    staged_sources: dict[str, str] = {}
    total_bytes = 0
    total_rules = 0
    resolved_root = rule_root.resolve()
    has_include_filter = bool(include_paths or include_globs)
    matched_include_paths: set[str] = set()
    matched_include_globs: set[str] = set()

    for path in candidates:
        rel = path.resolve().relative_to(resolved_root).as_posix()
        if rel in excludes:
            excluded.append({
                "path": rel,
                "reason": exclude_reasons.get(rel, "白名单显式排除（不适合默认文件扫描）"),
            })
            continue
        if has_include_filter:
            hit_exact = rel in include_paths
            hit_globs = [pat for pat in include_globs if fnmatch.fnmatchcase(rel, pat)]
            if not (hit_exact or hit_globs):
                continue
            if hit_exact:
                matched_include_paths.add(rel)
            matched_include_globs.update(hit_globs)
        raw = path.read_bytes()
        if len(raw) > MAX_RULE_FILE_BYTES:
            raise SyncError(f"{name}: 规则文件过大 {rel} ({len(raw)} bytes)")
        total_bytes += len(raw)
        if total_bytes > MAX_PACK_BYTES:
            raise SyncError(f"{name}: 规则包总字节数超过上限 {MAX_PACK_BYTES}")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SyncError(f"{name}: {rel} 不是 UTF-8 文本: {exc}") from exc
        try:
            yara.compile(source=text)
        except Exception as exc:
            raise SyncError(f"{name}: {rel} 单独编译失败: {exc}") from exc

        parsed_rules = _extract_rules(text)
        if not parsed_rules:
            raise SyncError(f"{name}: {rel} 未解析到任何 rule")
        for rule_name, meta in parsed_rules:
            rule_names_seen.append(rule_name)
            for meta_key, values in downgrade_meta.items():
                actual = str(meta.get(meta_key, ""))
                if actual and actual.lower() in {str(v).lower() for v in values}:
                    if default_severity != "medium":
                        rule_severity[rule_name] = "medium"
        total_rules += len(parsed_rules)

        out_path = stage_dir / rel
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(raw)
        digest = sha256_bytes(raw)
        staged_sources[rel] = text
        files_manifest.append({
            "path": rel,
            "bytes": len(raw),
            "sha256": digest,
            "rules": len(parsed_rules),
        })

    missing_paths = sorted(include_paths - matched_include_paths)
    if missing_paths:
        raise SyncError(f"{name}: include_paths 中的文件不存在或未通过选择: {missing_paths[:4]}")
    missing_globs = sorted(set(include_globs) - matched_include_globs)
    if missing_globs:
        raise SyncError(f"{name}: include_globs 未匹配到任何规则文件: {missing_globs}")
    if not files_manifest:
        raise SyncError(f"{name}: 没有可导入的规则文件")
    try:
        yara.compile(sources=staged_sources)
    except Exception as exc:
        raise SyncError(f"{name}: 包内合并编译失败: {exc}") from exc

    manifest = {
        "schema": 1,
        "name": name,
        "title": str(spec.get("title") or name),
        "source_url": str(spec.get("repo_url_human") or spec.get("repo_url") or ""),
        "source_commit": str(spec.get("commit") or ""),
        "license": str(spec.get("license_spdx") or ""),
        "license_file": LICENSE_NAME,
        "source_license_file": license_rel,
        "license_sha256": sha256_bytes(license_bytes),
        "selection": {
            "include_paths": sorted(include_paths),
            "include_globs": list(include_globs),
        },
        "default_severity": default_severity,
        "rule_severity": dict(sorted(rule_severity.items())),
        "rules": total_rules,
        "rule_files": len(files_manifest),
        "total_bytes": total_bytes,
        "excluded": excluded,
        "files": files_manifest,
        "generated_by": "tools/sync_open_source_yara.py",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    (stage_dir / PACK_MANIFEST_NAME).write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def _existing_rule_stems(conflict_dirs: tuple[Path, ...], dest_root: Path) -> dict[str, str]:
    """收集已有规则文件 stem -> 路径；排除待替换的 dest_root 内部。"""
    dest_resolved = dest_root.resolve()
    managed_roots = {dest_resolved}
    default_resolved = DEFAULT_DEST.resolve()
    managed_roots.add(default_resolved)
    stems: dict[str, str] = {}
    for directory in conflict_dirs:
        if not directory.exists():
            continue
        for path in _rule_files(directory):
            resolved = path.resolve()
            if any(resolved == root or root in resolved.parents for root in managed_roots):
                continue
            # 同步过程在 dest_root 同级创建的临时 staging 目录也属于本次构建，
            # 不能误判为“现有外部规则冲突”。
            if any(part.startswith(".dreamav_oss_sync_") for part in path.parts):
                continue
            stems.setdefault(path.stem, str(path))
    return stems


def _replace_dir(staged: Path, target: Path) -> None:
    """用 staged 原子替换 target；失败时尽量恢复旧目录。"""
    target.parent.mkdir(parents=True, exist_ok=True)
    backup: Path | None = None
    if target.exists():
        backup = target.with_name(f".{target.name}.old-{os.getpid()}")
        if backup.exists():
            shutil.rmtree(backup)
        os.replace(target, backup)
    try:
        os.replace(staged, target)
    except Exception:
        if backup is not None and backup.exists() and not target.exists():
            os.replace(backup, target)
        raise
    if backup is not None and backup.exists():
        shutil.rmtree(backup, ignore_errors=True)


def sync_all(
    dest_root: Path = DEFAULT_DEST,
    source_dirs: dict[str, Path] | None = None,
    conflict_dirs: tuple[Path, ...] = DEFAULT_CONFLICT_DIRS,
    prune: bool = False,
) -> dict[str, Any]:
    try:
        import yara  # type: ignore
    except Exception as exc:  # pragma: no cover
        raise SyncError(f"yara-python 不可用: {exc}") from exc

    source_dirs = source_dirs or {}
    dest_root = dest_root.resolve()
    dest_root.parent.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix=".dreamav_oss_sync_", dir=str(dest_root.parent)) as tmp_raw:
        tmp_root = Path(tmp_raw)
        stage_root = tmp_root / "stage"
        stage_root.mkdir()
        src_root = tmp_root / "sources"
        src_root.mkdir()

        staged_manifests: dict[str, dict[str, Any]] = {}
        stage_files: dict[str, str] = {}
        global_rule_names: dict[str, str] = {}
        duplicate_rule_names: list[str] = []
        for spec in PACK_SPECS:
            name = spec["name"]
            override = source_dirs.get(name)
            source_dir, actual_commit = _resolve_source(spec, override, src_root)
            # manifest 记录实际 commit（--source-dir 本地测试时可能是实际 git HEAD）
            effective_spec = dict(spec)
            effective_spec["commit"] = actual_commit
            stage_pack = stage_root / name
            manifest = build_pack_stage(effective_spec, source_dir, stage_pack)
            staged_manifests[name] = manifest
            for item in manifest["files"]:
                rel = item["path"]
                stem = Path(rel).stem
                if stem in stage_files:
                    raise SyncError(f"规则文件 stem 冲突: {stem} ({stage_files[stem]} 与 {name}/{rel})")
                stage_files[stem] = f"{name}/{rel}"
                text = (stage_pack / rel).read_text(encoding="utf-8", errors="replace")
                for rule_name, _meta in _extract_rules(text):
                    if rule_name in global_rule_names and global_rule_names[rule_name] != name:
                        duplicate_rule_names.append(rule_name)
                    else:
                        global_rule_names[rule_name] = name

        existing = _existing_rule_stems(conflict_dirs, dest_root)
        conflicts = [
            f"{stem}: 已存在 {existing[stem]} / 新包 {stage_files[stem]}"
            for stem in sorted(set(existing) & set(stage_files))
        ]
        if conflicts:
            raise SyncError("规则文件 stem 与现有规则冲突（会覆盖 namespace）: " + "; ".join(conflicts[:6]))

        # 跨包合并编译（namespace 用唯一 stem）验证最终引擎能加载。
        combined_sources: dict[str, str] = {}
        for pack_name in staged_manifests:
            pack_dir = stage_root / pack_name
            for path in _rule_files(pack_dir):
                combined_sources[path.stem] = path.read_text(encoding="utf-8", errors="replace")
        try:
            yara.compile(sources=combined_sources)
        except Exception as exc:
            raise SyncError(f"跨包合并编译失败: {exc}") from exc

        # 全部校验通过后才提交安装
        dest_root.mkdir(parents=True, exist_ok=True)
        old_names = sorted(p.name for p in dest_root.iterdir() if p.is_dir())
        for spec in PACK_SPECS:
            name = spec["name"]
            _replace_dir(stage_root / name, dest_root / name)

        pruned: list[str] = []
        if prune:
            allowed = {spec["name"] for spec in PACK_SPECS}
            for name in old_names:
                if name in allowed:
                    continue
                victim = dest_root / name
                # 只清理 dreamav_oss 根目录下一层的旧包目录
                shutil.rmtree(victim, ignore_errors=True)
                pruned.append(name)

        index = {
            "schema": 1,
            "generator": "tools/sync_open_source_yara.py",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "rules": sum(m["rules"] for m in staged_manifests.values()),
            "rule_files": sum(m["rule_files"] for m in staged_manifests.values()),
            "total_bytes": sum(m["total_bytes"] for m in staged_manifests.values()),
            "duplicate_rule_names": sorted(set(duplicate_rule_names)),
            "packs": {
                name: {
                    "source_url": m["source_url"],
                    "source_commit": m["source_commit"],
                    "license": m["license"],
                    "license_sha256": m["license_sha256"],
                    "rules": m["rules"],
                    "rule_files": m["rule_files"],
                    "total_bytes": m["total_bytes"],
                    "default_severity": m["default_severity"],
                    "rule_severity": m["rule_severity"],
                    "excluded": m["excluded"],
                }
                for name, m in staged_manifests.items()
            },
        }
        index_tmp = dest_root / f".index.json.tmp-{os.getpid()}"
        index_tmp.write_text(json.dumps(index, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(index_tmp, dest_root / "index.json")

    return {
        "dest": str(dest_root),
        "packs": staged_manifests,
        "index": index,
        "pruned": pruned,
        "elapsed_seconds": round(time.perf_counter() - started, 2),
    }


def check_installed(dest_root: Path = DEFAULT_DEST) -> dict[str, Any]:
    """只读校验已安装规则包：清单、哈希、许可证、规则文件集合与合并编译。"""
    try:
        import yara  # type: ignore
    except Exception as exc:  # pragma: no cover
        raise SyncError(f"yara-python 不可用: {exc}") from exc

    dest_root = dest_root.resolve()
    errors: list[str] = []
    packs: dict[str, dict[str, Any]] = {}
    combined_sources: dict[str, str] = {}
    seen_stems: dict[str, str] = {}
    for spec in PACK_SPECS:
        name = spec["name"]
        pack_dir = dest_root / name
        manifest_path = pack_dir / PACK_MANIFEST_NAME
        if not manifest_path.is_file():
            errors.append(f"{name}: 缺少 {PACK_MANIFEST_NAME}")
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{name}: 清单读取失败: {exc}")
            continue
        if manifest.get("name") != name:
            errors.append(f"{name}: 清单 name={manifest.get('name')!r} 不匹配")
        if manifest.get("license") != spec.get("license_spdx"):
            errors.append(f"{name}: 许可证字段不匹配")
        if manifest.get("default_severity") != spec.get("default_severity"):
            errors.append(f"{name}: default_severity 与白名单策略不一致")
        if spec.get("commit") and manifest.get("source_commit") != spec.get("commit"):
            errors.append(
                f"{name}: source_commit={manifest.get('source_commit')} 与固定 commit 不一致"
            )
        license_path = pack_dir / LICENSE_NAME
        if not license_path.is_file():
            errors.append(f"{name}: 缺少 {LICENSE_NAME}")
        elif sha256_bytes(license_path.read_bytes()) != manifest.get("license_sha256"):
            errors.append(f"{name}: {LICENSE_NAME} SHA256 不匹配")
        else:
            try:
                check_license(license_path.read_text(encoding="utf-8"), spec)
            except SyncError as exc:
                errors.append(str(exc))
        listed: dict[str, dict[str, Any]] = {}
        for item in manifest.get("files") or []:
            rel = str(item.get("path") or "")
            listed[rel] = item
            path = pack_dir / rel
            if not path.is_file():
                errors.append(f"{name}: 缺少规则文件 {rel}")
                continue
            raw = path.read_bytes()
            if len(raw) != int(item.get("bytes") or -1):
                errors.append(f"{name}: {rel} 大小不匹配")
            if sha256_bytes(raw) != item.get("sha256"):
                errors.append(f"{name}: {rel} SHA256 不匹配")
            stem = Path(rel).stem
            if stem in seen_stems:
                errors.append(f"规则文件 stem 冲突: {stem} ({seen_stems[stem]} / {name}/{rel})")
            seen_stems[stem] = f"{name}/{rel}"
            combined_sources[stem] = raw.decode("utf-8", errors="replace")
        actual_rules = {
            p.relative_to(pack_dir).as_posix()
            for p in _rule_files(pack_dir)
        }
        extra = sorted(actual_rules - set(listed))
        if extra:
            errors.append(f"{name}: 存在未登记规则文件 {extra[:3]}")
        packs[name] = {
            "rules": manifest.get("rules", 0),
            "rule_files": manifest.get("rule_files", 0),
            "total_bytes": manifest.get("total_bytes", 0),
            "default_severity": manifest.get("default_severity"),
            "rule_severity": manifest.get("rule_severity") or {},
        }
    if not errors and combined_sources:
        try:
            yara.compile(sources=combined_sources)
        except Exception as exc:
            errors.append(f"跨包合并编译失败: {exc}")
    return {"ok": not errors, "errors": errors, "packs": packs, "files": len(combined_sources)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="同步/校验 DreamAV 开源 YARA 规则包")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--sync", action="store_true", help="拉取固定提交并安装规则包（默认）")
    group.add_argument("--check", action="store_true", help="只读校验已安装规则包")
    parser.add_argument("--dest", default=str(DEFAULT_DEST), help="安装目录（默认 data/rules/oss）")
    parser.add_argument("--prune", action="store_true", help="同步成功后清理不在白名单内的旧包目录")
    parser.add_argument(
        "--source-dir", action="append", default=[], metavar="NAME=PATH",
        help="使用本地源码目录代替 git 克隆（可重复）",
    )
    args = parser.parse_args(argv)
    dest = Path(args.dest)

    try:
        if args.check:
            result = check_installed(dest)
            if result["ok"]:
                print(
                    f"[ok] {len(result['packs'])} 个规则包 / {result['files']} 个文件校验通过: {dest}"
                )
                for name, info in result["packs"].items():
                    print(
                        f"  - {name}: {info['rules']} rules / {info['rule_files']} files / "
                        f"{info['total_bytes'] / 1024:.1f} KB / default={info['default_severity']}"
                    )
                return 0
            for err in result["errors"]:
                print(f"[error] {err}", file=sys.stderr)
            return 1

        overrides: dict[str, Path] = {}
        for entry in args.source_dir:
            if "=" not in entry:
                raise SyncError(f"--source-dir 格式应为 NAME=PATH: {entry}")
            key, value = entry.split("=", 1)
            overrides[key.strip()] = Path(value.strip())
        result = sync_all(dest, source_dirs=overrides, prune=args.prune)
        for name, manifest in result["packs"].items():
            excl = manifest.get("excluded") or []
            print(
                f"[+] {name}: {manifest['rules']} rules / {manifest['rule_files']} files / "
                f"{manifest['total_bytes'] / 1024:.1f} KB / default={manifest['default_severity']} "
                f"/ commit={manifest['source_commit'][:12]}"
                + (f" / excluded={len(excl)}" if excl else "")
            )
            for item in excl:
                print(f"    排除 {item['path']}: {item['reason']}")
        index = result["index"]
        print(
            f"已安装到 {result['dest']}: {len(result['packs'])} packs / "
            f"{index['rules']} rules / {index['rule_files']} files / "
            f"{index['total_bytes'] / 1024:.1f} KB，合并编译通过，耗时 {result['elapsed_seconds']:.2f}s"
        )
        if result["pruned"]:
            print("已清理旧包: " + ", ".join(result["pruned"]))
        if index.get("duplicate_rule_names"):
            print(f"提示：跨包重名规则 {len(index['duplicate_rule_names'])} 个（不同 namespace，可编译）")
        return 0
    except SyncError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
