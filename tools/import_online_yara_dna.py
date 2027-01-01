"""从公开开源 YARA 规则仓库提取「字面量 DNA 种子」并合并进 data/cobra/dna.json。

背景：
- 现有 DNA 家族库来自本地训练集（真实样本字节片段，sample_coverage >= 0.30）。
- 公开 YARA 规则通常只有少量字符串/hex 片段，无法满足整样本 30% 覆盖；
  因此这里只取规则中 >=12 字节的**无通配符字面量**，按 12 字节滚动哈希 + 1/16
  抽样得到 DNA 片段，以 `kind="seed"` 标记为「种子家族」。
- 种子家族在 DNADatabase.match 中使用独立误报控制：仍要求 hits >= 4 且
  family_coverage >= 0.12，但不要求 sample_coverage >= 0.30（稀疏字面量不可能
  占满整个文件）；命中仍只作家族关联证据，最高抬到 Suspicious。
- 所有片段都经过白样本背景过滤（默认 1300 个 test/white：原 300 个 + 另 1000 个
  校准白样本），并且每家族至少 4 个片段才收录。

用法（项目根目录）：
    .venv\\Scripts\\python.exe tools\\import_online_yara_dna.py --rules-root <解压目录>
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav.cobra.dna import WINDOW, extract_dna_fragments, dna_default_path

_BASE = 131
_MASK64 = (1 << 64) - 1
_POW = pow(_BASE, WINDOW - 1, 1 << 64)

SOURCE_META = {
    "GCTI": {
        "url": "https://github.com/chronicle/GCTI",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Google Cloud Threat Intelligence (GCTI)",
    },
    "CitizenLab": {
        "url": "https://github.com/citizenlab/malware-signatures",
        "license": "CC BY 4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "author": "Citizen Lab",
    },
    "ESET": {
        "url": "https://github.com/eset/malware-ioc",
        "license": "BSD-2-Clause",
        "license_url": "https://opensource.org/licenses/bsd-license.php",
        "author": "ESET Research",
    },
    "Sivolko": {
        "url": "https://github.com/sivolko/comprehensive-yara-rules",
        "license": "MIT (repository README)",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "sivolko",
    },
    "SignatureBase": {
        "url": "https://github.com/Neo23x0/signature-base",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/Neo23x0/signature-base/blob/master/LICENSE",
        "author": "Neo23x0 and signature-base contributors",
    },
    "Bartblaze": {
        "url": "https://github.com/bartblaze/Yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Bart (bartblaze)",
    },
    "Intezer": {
        "url": "https://github.com/intezer/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Intezer Labs",
    },
    "ReversingLabs": {
        "url": "https://github.com/reversinglabs/reversinglabs-yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "ReversingLabs",
    },
    "Trellix": {
        "url": "https://github.com/advanced-threat-research/Yara-Rules",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Trellix Advanced Threat Research",
    },
    "GoDaddy": {
        "url": "https://github.com/godaddy/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "GoDaddy Operating Company, LLC",
    },
    "Tenable": {
        "url": "https://github.com/tenable/yara-rules",
        "license": "BSD-3-Clause",
        "license_url": "https://opensource.org/licenses/BSD-3-Clause",
        "author": "Tenable Network Security, Inc.",
    },
    "Stairwell": {
        "url": "https://github.com/stairwell-inc/threat-research",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Stairwell",
    },
    "InQuest": {
        "url": "https://github.com/InQuest/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "InQuest Labs",
    },
    "100DaysYARA": {
        "url": "https://github.com/100DaysofYARA/2024",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "100DaysofYARA contributors",
    },
    "Brandefense": {
        "url": "https://github.com/BRANDEFENSE/IoC",
        "license": "CC BY 4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "author": "Brandefense",
    },
    "Mandiant": {
        "url": "https://github.com/mandiant/red_team_tool_countermeasures",
        "license": "BSD-2-Clause",
        "license_url": "https://opensource.org/licenses/bsd-license.php",
        "author": "Mandiant",
    },
    "Airbnb": {
        "url": "https://github.com/airbnb/binaryalert",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Airbnb",
    },
    "100DaysYARA2025": {
        "url": "https://github.com/100DaysofYARA/2025",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "100DaysofYARA contributors",
    },
    "Telekom": {
        "url": "https://github.com/telekom-security/malware_analysis",
        "license": "MIT (icedid subdirectory)",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Deutsche Telekom Security GmbH",
    },
    "Marjoriefort": {
        "url": "https://github.com/Marjoriefort/fresh-yara-rules",
        "license": "BSD-3-Clause",
        "license_url": "https://opensource.org/licenses/BSD-3-Clause",
        "author": "Marjoriefort",
    },
    "jeFF0Falltrades": {
        "url": "https://github.com/jeFF0Falltrades/YARA-Signatures",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/jeFF0Falltrades/YARA-Signatures/blob/master/LICENSE.md",
        "author": "jeFF0Falltrades",
    },
    "Ditekshen": {
        "url": "https://github.com/ditekshen/detection",
        "license": "BSD-2-Clause",
        "license_url": "https://opensource.org/licenses/bsd-license.php",
        "author": "ditekSHen",
    },
    "f0wl": {
        "url": "https://github.com/f0wl/yara_rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Marius Genheimer (f0wl)",
    },
    "jipegit": {
        "url": "https://github.com/jipegit/yara-rules-public",
        "license": "CC BY 4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "author": "jipegit",
    },
    "Volexity": {
        "url": "https://github.com/volexity/threat-intel",
        "license": "BSD-2-Clause",
        "license_url": "https://opensource.org/licenses/bsd-license.php",
        "author": "Volexity, Inc.",
    },
    "Rapid7": {
        "url": "https://github.com/Rapid7/Rapid7-Labs",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Rapid7 Labs",
    },
    "CyberDefenses": {
        "url": "https://github.com/CyberDefenses/CDI_yara",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "CyberDefenses, Inc.",
    },
    "EpicFury": {
        "url": "https://github.com/paolocostanzo/operation-epic-fury-rules",
        "license": "MIT (repository README)",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Paolo Costanzo",
    },
    "Saluca": {
        "url": "https://github.com/saluca-labs/borrowed-trust-detections",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Cristian Ruvalcaba and the Saluca Agentic AI Research Team",
    },
    "k3rnelcallz": {
        "url": "https://github.com/k3rnelcallz/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Pratik Gurav (k3rnelcallz)",
    },
    "Dragon": {
        "url": "https://github.com/frknaykc/Dragon-ThreatResearchHQ",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "NaxoziwuS (Dragon Threat Intelligence)",
    },
    "Blade": {
        "url": "https://github.com/blade391off/YARA-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Timofiy (blade391off)",
    },
    "AlbertZ": {
        "url": "https://github.com/albertzsigovits/malware-yara",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Albert Zsigovits (albertzsigovits)",
    },
    "GoogleThreat": {
        "url": "https://github.com/google/threat-team",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Google Threat Intelligence Group (GTIG) / Mandiant",
    },
    "ThreatLabz": {
        "url": "https://github.com/ThreatLabz/iocs",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Zscaler ThreatLabz",
    },
    "HoneypotFind": {
        "url": "https://github.com/ryzetv7505/HoneypotFind",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "ryzetv7505 (Astrodevx)",
    },
    "BlueHammer": {
        "url": "https://github.com/technoherder/BlueHammerFix",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Nightmare-Eclipse / technoherder",
    },
}

# AlbertZ malware/ 中只收录具名恶意家族规则；以下文件主动跳过：
# - botnet_gafgyt / botnet_mirai：HTTP/通用协议字符串 + ELF 门控，DNA 字面量过于泛化；
# - linux_shdownloader：Linux shell 下载器通用命令串；
# - infostealer_redline：内容为杀软注册表键/命令行参数（日志/环境指纹），不是家族代码特征；
# - trojan_fakepdf：仅 hash 条件、无字符串字面量。
ALBERTZ_FAMILIES = {
    "backdoor_shamanic": "Shamanic",
    "crypter_titancrypt": "TitanCrypt",
    "loader_cruloader": "CRULoader",
    "msil_tinydownloader": "TinyDownloader",
    "ransomware_blackbasta": "BlackBasta",
    "ransomware_blackcocaine": "BlackCocaine",
    "ransomware_cl0p": "Cl0p",
    "ransomware_darkbit": "DarkBit",
    "ransomware_esxiargs": "Esxiargs",
    "ransomware_kangaroo": "Kangaroo",
    "ransomware_royal": "Royal",
    "rat_rokrat": "RokRAT",
    "rat_toxiceye": "ToxicEye",
}

# Zscaler ThreatLabz IOCs（MIT）：按工具/恶意家族目录聚合。
THREATLABZ_FAMILIES = {
    "ares": "Ares",
    "bruteratel": "BruteRatel",
    "dreambus": "Dreambus",
}

# HoneypotFind（MIT）：仅取经片段门槛评估后足以独立成家的 Linux/IoT 具名家族规则；
# 通用脚本/单条采集规则与不足 4 片段的家族不纳入，避免把行为命令当家族 DNA。
HONEYPOTFIND_FAMILIES = {
    "Redis_Linux_Rust_Worm_Unpacked": "RustRedisSSHWorm",
    "Rust_SSH_Redis_Worm_Unpacked": "RustRedisSSHWorm",
    "Mirai_Custom_ChaCha20_Wowowcow_ARM7": "MiraiWowowcow",
    "Hiroshima_Mirai_Unpacked": "HiroshimaMirai",
    "Hiroshima_UPX_Packed_ARM": "HiroshimaMirai",
    "Mirai_ARM7_Unstripped_StdHex_MixAmp": "HiroshimaMirai",
}

SIGNATUREBASE_PREFIXES = {"apt", "crime", "mal", "spy", "seaspy", "cn"}
# gen_ 前缀整体属通用启发式，这里只白名单收录明确对应具体工具/家族的规则
SIGNATUREBASE_EXTRA_GEN = {
    "gen_cobaltstrike", "gen_cobaltstrike_by_avast", "gen_gcti_cobaltstrike",
    "gen_gcti_sliver", "gen_crime_bitpaymer", "gen_crimson_rat", "gen_hawkeye",
    "gen_chaos_payload", "gen_cactustorch", "gen_floxif", "gen_empire",
    "gen_impacket_tools", "gen_kerberoast", "gen_invoke_mimikatz",
    "gen_invoke_psimage", "gen_b374k_extra", "gen_sharpcat", "gen_shikataganai",
    "gen_solarwinds_credential_stealer", "gen_tscookie_rat", "gen_xtreme_rat",
    "gen_ysoserial_payloads", "gen_tempracer", "gen_autocad_lsp_malware",
    "gen_wmi_implant",
}
# 通用/工具/活动汇总型规则容易在良性管理脚本上误报，或并非单一恶意家族，不纳入种子家族
SIGNATUREBASE_SKIP_PARTS = (
    "pentestset_tools", "pentestset_webshells", "pentestset_scripts",
    "crime_unknown", "crime_win_pe", "phish", "cert", "supply_chain",
    "wipers", "modbus", "codecov", "fake_document", "document_software",
    "cryp_rat", "ransom_esxi", "linux-linux", "react2shell",
)
# 个别来源的自动派生规则如果只有少数独立字面量，很容易被通用编译器/运行库字符串碰撞；
# 这些来源要求更高的单家族最少片段数（仍受 --min-fragments 下限约束）。
ORIGIN_MIN_FRAGMENTS = {
    "Marjoriefort": 10,
}
# 双用途/合法管理工具（并非单一恶意家族）不纳入种子家族，避免误报合法软件。
ORIGIN_SKIP_FAMILIES = {
    "Marjoriefort": {"connectwise"},
}


def _hash_windows(data: bytes) -> set[str]:
    """返回 12 字节窗口哈希中低 4 位为 0 的 16 位十六进制片段（与 dna.py 抽样一致）。"""
    out: set[str] = set()
    n = len(data)
    if n < WINDOW:
        return out
    h = 0
    for i in range(WINDOW - 1):
        h = (h * _BASE + data[i]) & _MASK64
    for i in range(WINDOW - 1, n):
        h = (h * _BASE + data[i]) & _MASK64
        if (h & 0x0F) == 0:
            out.add(f"{h:016x}")
        if i + 1 < n:
            h = (h - data[i - WINDOW + 1] * _POW) & _MASK64
    return out


def _unescape_yara(s: str) -> bytes:
    out = bytearray()
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch != "\\":
            out.extend(ch.encode("utf-8", "ignore"))
            i += 1
            continue
        i += 1
        if i >= n:
            break
        c = s[i]
        i += 1
        if c == "x" and i + 2 <= n:
            try:
                out.append(int(s[i:i + 2], 16))
                i += 2
            except ValueError:
                pass
        elif c == "n":
            out.append(10)
        elif c == "r":
            out.append(13)
        elif c == "t":
            out.append(9)
        elif c == "0":
            out.append(0)
        elif c == "\\":
            out.append(92)
        elif c == '"':
            out.append(34)
        elif c in "01234567":
            j = i - 1
            oct_s = c
            while j + 1 < n and len(oct_s) < 3 and s[j + 1] in "01234567":
                j += 1
                oct_s += s[j]
            i = j + 1
            out.append(int(oct_s, 8) & 0xFF)
        else:
            out.extend(c.encode("utf-8", "ignore"))
    return bytes(out)


def _extract_hex_runs(block: str) -> list[bytes]:
    block = re.sub(r"//[^\n\r]*", " ", block)
    block = re.sub(r"/\*.*?\*/", " ", block, flags=re.S)
    runs: list[bytes] = []
    cur = bytearray()

    def flush() -> None:
        nonlocal cur
        if len(cur) >= WINDOW:
            runs.append(bytes(cur))
        cur = bytearray()

    for tok in block.split():
        if re.fullmatch(r"[0-9A-Fa-f]{2}", tok):
            cur.append(int(tok, 16))
        elif re.fullmatch(r"[0-9A-Fa-f]+", tok) and len(tok) % 2 == 0:
            # YARA hex 字面量允许省略字节间空格（如 { 4d5a9000... }），按字节拆开，
            # 否则整段会被当成单个非字节 token 丢弃。
            for j in range(0, len(tok), 2):
                cur.append(int(tok[j:j + 2], 16))
        else:
            flush()
    flush()
    return runs


def _is_generic_pe_stub(raw: bytes) -> bool:
    """过滤所有 PE 通用的 DOS 头/存根字节，避免成为跨家族 DNA 噪声。"""
    if raw.startswith(b"MZ"):
        return True
    if raw.startswith(b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21"):
        return True
    return b"This program cannot be run in DOS mode." in raw


def _extract_literal_patterns(text: str) -> list[bytes]:
    """从 YARA 规则文本提取可用于精确 12 字节片段匹配的无通配符字面量。"""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    patterns: list[bytes] = []
    for m in re.finditer(r"(?is)\bstrings\s*:(.*?)\bcondition\s*:", text):
        sec = m.group(1)
        sec = re.sub(r"(?m)^\s*//.*$", "", sec)
        for mm in re.finditer(
            r'(\$[A-Za-z0-9_@#]*)\s*=\s*("(?:[^"\\]|\\.)*"|\{[^}]*\})',
            sec,
            flags=re.S,
        ):
            val = mm.group(2)
            tail_end = sec.find("\n", mm.end())
            tail = sec[mm.end(): tail_end if tail_end != -1 else len(sec)].lower()
            if val.startswith('"'):
                if any(w in tail for w in ("nocase", "xor", "base64", "regex")):
                    continue
                raw = _unescape_yara(val[1:-1])
                if not raw or _is_generic_pe_stub(raw):
                    continue
                # 不抽取 UTF-16LE（wide）字面量：宽字符窗口在良性 PE 资源的
                # 版本信息/UI 字符串里非常常见，且 DNA 提取只抽样前 64KB 容易漏过滤。
                if "wide" in tail and "ascii" not in tail:
                    continue
                if len(raw) >= WINDOW:
                    patterns.append(raw)
            else:
                patterns.extend(
                    r for r in _extract_hex_runs(val[1:-1]) if not _is_generic_pe_stub(r)
                )
    return patterns


def _extract_authors(text: str) -> set[str]:
    return {m.group(1).strip() for m in re.finditer(r'(?im)^\s*author\s*=\s*"([^"]+)"', text)}


def _rule_files(path: Path) -> list[Path]:
    return [p for p in sorted(path.rglob("*")) if p.is_file() and p.suffix.lower() in (".yar", ".yara")]


def _iter_rule_blocks(text: str):
    """按顶层 rule 声明拆分一个文件中的多条规则，返回 (规则名, 规则文本)。"""
    starts = list(re.finditer(r"(?m)^\s*(?:private\s+)?rule\s+([A-Za-z0-9_]+)(?:\s*:[^\r\n]*)?\s*\{", text))
    for i, m in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
        yield m.group(1), text[m.start():end]


def _add_rule_text(
    groups: dict[str, dict],
    family: str,
    origin: str,
    text: str,
    rel_name: str,
) -> None:
    tokens: set[str] = set()
    for raw in _extract_literal_patterns(text):
        # 每个独立字面量最多贡献 1 个 DNA 片段：避免同一段长字符串的 4 个重叠窗口
        # 被当成 4 份独立证据（如 HNetGetFirewallSettingsPage 这类通用 API 名误报）。
        # 这样 hits >= 4 实际意味着至少命中 4 条不同字面量，更接近 YARA 多字符串语义。
        hs = _hash_windows(raw)
        if hs:
            tokens.add(min(hs))
    if not tokens:
        return
    item = groups.setdefault(family, {
        "origin": origin, "files": set(), "authors": set(), "tokens": set(),
    })
    item["tokens"] |= tokens
    item["files"].add(rel_name)
    item["authors"] |= _extract_authors(text)


def _add_rule(
    groups: dict[str, dict],
    family: str,
    origin: str,
    rule_file: Path,
    rel_name: str,
) -> None:
    try:
        text = rule_file.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return
    _add_rule_text(groups, family, origin, text, rel_name)


def _child_dir(parent: Path) -> Path | None:
    dirs = [p for p in sorted(parent.iterdir()) if p.is_dir()] if parent.is_dir() else []
    return dirs[0] if dirs else None


def _repo_base(parent: Path) -> Path | None:
    """直接 git clone 时仓库内容在 parent 下；解压归档时通常多套一层目录。"""
    if not parent.is_dir():
        return None
    if (parent / ".git").exists():
        return parent
    return _child_dir(parent)


def collect_rule_groups(rules_root: Path) -> dict[str, dict]:
    groups: dict[str, dict] = {}
    # GCTI
    gcti_parent = rules_root / "GCTI"
    gcti_base = _child_dir(gcti_parent)
    if gcti_base is not None:
        yara_dir = gcti_base / "YARA"
        if not yara_dir.is_dir():
            yara_dir = gcti_base
        for p in _rule_files(yara_dir):
            rel = p.relative_to(yara_dir)
            fam = rel.parts[0] if len(rel.parts) > 1 else p.stem
            _add_rule(groups, f"GCTI.{fam}", "GCTI", p, f"YARA/{rel.as_posix()}")
    # CitizenLab
    cl_parent = rules_root / "citizenlab"
    cl_base = _child_dir(cl_parent)
    if cl_base is not None:
        fam_dir = next(iter(cl_base.rglob("malware-families")), None)
        if fam_dir is not None and fam_dir.is_dir():
            for p in sorted(fam_dir.glob("*.yara")):
                _add_rule(groups, f"CitizenLab.{p.stem}", "CitizenLab", p,
                          p.relative_to(cl_base).as_posix())
    # ESET
    eset_parent = rules_root / "eset"
    eset_base = _child_dir(eset_parent)
    if eset_base is not None:
        for p in _rule_files(eset_base):
            rel = p.relative_to(eset_base)
            if len(rel.parts) < 2:
                continue
            fam = rel.parts[0]
            _add_rule(groups, f"ESET.{fam}", "ESET", p, rel.as_posix())
    # Sivolko（跳过 cloud / utils）
    siv_parent = rules_root / "sivolko"
    siv_base = _child_dir(siv_parent)
    if siv_base is not None:
        for p in _rule_files(siv_base):
            rel = p.relative_to(siv_base)
            if rel.parts and rel.parts[0] in ("cloud", "utils", "exploits", "packers"):
                continue
            fam = "Sivolko." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "Sivolko", p, rel.as_posix())
    # SignatureBase（仅选家族/APT/犯罪软件/间谍软件目录，跳过通用启发式）
    sb_parent = rules_root / "signaturebase"
    sb_base = _child_dir(sb_parent)
    if sb_base is not None:
        yara_dir = sb_base / "yara"
        if yara_dir.is_dir():
            for p in _rule_files(yara_dir):
                pref = p.stem.split("_")[0].lower()
                low = p.stem.lower()
                if pref == "gen":
                    if low not in SIGNATUREBASE_EXTRA_GEN:
                        continue
                elif pref not in SIGNATUREBASE_PREFIXES:
                    continue
                if any(part in low for part in SIGNATUREBASE_SKIP_PARTS):
                    continue
                fam = "SignatureBase." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "SignatureBase", p, p.name)
    # Bartblaze（MIT）：只取 APT / crimeware / ransomware 家族规则，跳过 generic / hacktools
    bb_parent = rules_root / "bartblaze"
    bb_base = _child_dir(bb_parent)
    if bb_base is not None:
        rules_dir = bb_base / "rules"
        if rules_dir.is_dir():
            for p in _rule_files(rules_dir):
                rel = p.relative_to(rules_dir)
                if not rel.parts or rel.parts[0] not in ("APT", "crimeware", "ransomware"):
                    continue
                fam = "Bartblaze." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "Bartblaze", p, f"rules/{rel.as_posix()}")
    # Intezer（MIT）：根目录每个规则文件对应一个家族/APT 组
    in_parent = rules_root / "intezer"
    in_base = _child_dir(in_parent)
    if in_base is not None:
        for p in _rule_files(in_base):
            rel = p.relative_to(in_base)
            fam = "Intezer." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "Intezer", p, rel.as_posix())
    # ReversingLabs（MIT）：按家族分目录，排除证书/潜在 unwanted/漏洞检测规则
    rl_parent = rules_root / "reversinglabs"
    rl_base = _repo_base(rl_parent)
    if rl_base is not None:
        yara_dir = rl_base / "yara"
        if yara_dir.is_dir():
            for p in _rule_files(yara_dir):
                rel = p.relative_to(yara_dir)
                top = rel.parts[0] if len(rel.parts) > 1 else ""
                if top in ("certificate", "pua", "exploit"):
                    continue
                fam = "ReversingLabs." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "ReversingLabs", p, f"yara/{rel.as_posix()}")
    # Trellix Advanced Threat Research（Apache-2.0）：APT/恶意软件/勒索/窃密/挖矿
    tr_parent = rules_root / "trellix_atr"
    tr_base = _repo_base(tr_parent)
    if tr_base is not None:
        for p in _rule_files(tr_base):
            rel = p.relative_to(tr_base)
            if not rel.parts or rel.parts[0] not in ("APT", "malware", "miners", "ransomware", "stealer"):
                continue
            fam = "Trellix." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "Trellix", p, rel.as_posix())
    # GoDaddy（MIT）：仅根目录家族规则；跳过模板/示例/测试与通用目录
    gd_parent = rules_root / "godaddy"
    gd_base = _repo_base(gd_parent)
    if gd_base is not None:
        skip_gd = {"master", "template", "example", "scrtest"}
        for p in sorted(gd_base.iterdir()):
            if not p.is_file() or p.suffix.lower() not in (".yar", ".yara"):
                continue
            if p.stem.lower() in skip_gd:
                continue
            fam = "GoDaddy." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "GoDaddy", p, p.name)
    # Tenable（BSD-3-Clause）：仅恶意软件与具名 webshell 家族，跳过通用规则
    tn_parent = rules_root / "tenable"
    tn_base = _repo_base(tn_parent)
    if tn_base is not None:
        for sub in ("malware", "webshells"):
            d = tn_base / sub
            if not d.is_dir():
                continue
            for p in _rule_files(d):
                if sub == "webshells" and p.stem.lower() in ("generic_jsp", "obfuscated_php"):
                    continue
                fam = "Tenable." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "Tenable", p, f"{sub}/{p.name}")
    # Stairwell（MIT）：仅具名家族 whispergate 目录；跳过字符串变异方法学样本规则
    sw_parent = rules_root / "stairwell"
    sw_base = _repo_base(sw_parent)
    if sw_base is not None:
        d = sw_base / "whispergate"
        if d.is_dir():
            for p in _rule_files(d):
                fam = "Stairwell." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "Stairwell", p, f"whispergate/{p.name}")
    # InQuest（MIT）：只取根目录具名恶意家族 .rule；文档/漏洞/启发式规则不纳入
    iq_parent = rules_root / "inquest"
    iq_base = _repo_base(iq_parent)
    if iq_base is not None:
        for p in sorted(iq_base.glob("*.rule")):
            if p.stem.lower() not in ("agenttesla", "clamav_emotet_string_aggregrate"):
                continue
            fam = "InQuest." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "InQuest", p, p.name)
    # 100DaysofYARA 2024（MIT）：只取名称为 MAL_/APT_/CRIME_/SI_APT_/SI_MAL_ 的家族/APT 规则
    dy_parent = rules_root / "100days2024"
    dy_base = _repo_base(dy_parent)
    if dy_base is not None:
        for p in _rule_files(dy_base):
            name = p.stem.lower()
            if not name.startswith(("mal_", "apt_", "crime_", "si_apt_", "si_mal_")):
                continue
            if name == "mal_debug_str" or "generic" in name:
                continue
            fam = "100DaysYARA." + re.sub(r"[-_]+", ".", p.stem)
            rel = p.relative_to(dy_base)
            _add_rule(groups, fam, "100DaysYARA", p, rel.as_posix())
    # Brandefense（CC BY 4.0）：文本文件中内嵌的具名家族 YARA 段
    bf_parent = rules_root / "brandefense"
    bf_base = _repo_base(bf_parent)
    if bf_base is not None:
        for p in sorted(bf_base.iterdir()):
            if not p.is_file() or p.name.lower() in ("readme.md", "license"):
                continue
            if p.suffix.lower() in (".md", ".png", ".jpg", ".pdf"):
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if not re.search(r"(?is)\bstrings\s*:.*?\bcondition\s*:", text):
                continue
            clean = re.sub(r"[^A-Za-z0-9]+", ".", p.stem).strip(".")
            if not clean:
                continue
            fam = "Brandefense." + clean
            _add_rule(groups, fam, "Brandefense", p, p.name)
    # Mandiant（BSD-2-Clause）：仅 production/yara 生产规则，按家族目录聚合同家族多条规则
    md_parent = rules_root / "mandiant_rtc"
    md_base = _repo_base(md_parent)
    if md_base is not None:
        rules_dir = md_base / "rules"
        if rules_dir.is_dir():
            for p in _rule_files(rules_dir):
                rel = p.relative_to(rules_dir)
                if len(rel.parts) < 4 or rel.parts[1] != "production" or rel.parts[2] != "yara":
                    continue
                fam = "Mandiant." + re.sub(r"[-_]+", ".", rel.parts[0])
                _add_rule(groups, fam, "Mandiant", p, rel.as_posix())
    # Airbnb binaryalert（Apache-2.0）：仅 public/malware，按家族合并 moonlightmaze / whitebear 多条规则
    ab_parent = rules_root / "airbnb_binaryalert"
    ab_base = _repo_base(ab_parent)
    if ab_base is not None:
        mal_dir = ab_base / "rules" / "public" / "malware"
        if mal_dir.is_dir():
            for p in _rule_files(mal_dir):
                core = re.sub(r"^malware_(?:macos|multi|windows)_", "", p.stem, flags=re.I)
                low = core.lower()
                if "moonlightmaze" in low:
                    key = "moonlightmaze"
                elif "whitebear" in low:
                    key = "apt_whitebear"
                else:
                    key = re.sub(r"[-_]+", ".", core)
                fam = "Airbnb." + key
                rel = p.relative_to(mal_dir)
                _add_rule(groups, fam, "Airbnb", p, rel.as_posix())
    # 100DaysofYARA 2025（MIT）：MAL_/APT_ 前缀以及明确具名家族文件
    dy25_parent = rules_root / "100days2025"
    dy25_base = _repo_base(dy25_parent)
    if dy25_base is not None:
        allow25 = {
            "day0_toxiceyerat", "day1_cruloader", "info_3am_ransom", "root_suterusu",
            "agenda_ransomware", "day_20_qbit_stealer", "day_53_coyote_banking_trojan",
            "cl0p_moveit_webshell_cve_2023_34362", "webc2_greencat_malware",
        }
        for p in _rule_files(dy25_base):
            name = p.stem.lower()
            if not (name.startswith(("mal_", "apt_")) or name in allow25):
                continue
            fam = "100DaysYARA2025." + re.sub(r"[-_]+", ".", p.stem)
            rel = p.relative_to(dy25_base)
            _add_rule(groups, fam, "100DaysYARA2025", p, rel.as_posix())
    # Telekom Security（icedid 子目录 MIT）：仅具名 IcedID 规则
    tk_parent = rules_root / "telekom_icedid"
    tk_base = _repo_base(tk_parent)
    if tk_base is not None:
        p = tk_base / "icedid" / "icedid_20210507.yar"
        if p.is_file():
            _add_rule(groups, "Telekom.icedid", "Telekom", p, "icedid/icedid_20210507.yar")
    # Marjoriefort fresh-yara-rules（BSD-3-Clause）：仅取 meta.famille 明确为非 unknown 的规则，
    # 按 famille 聚合多条（含 ForgeAuto 样本派生规则），跳过 Sample_Unique/Unknown/无 famille 规则。
    fr_parent = rules_root / "fresh_yara"
    fr_base = _repo_base(fr_parent)
    if fr_base is not None:
        fr_rules = fr_base / "rules"
        if fr_rules.is_dir():
            for p in _rule_files(fr_rules):
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                m = re.search(r'(?im)^\s*famille\s*=\s*"([^"]+)"', text)
                if not m:
                    continue
                fam_name = m.group(1).strip()
                skip_names = ORIGIN_SKIP_FAMILIES.get("Marjoriefort", set())
                if not fam_name or fam_name.lower() in ("unknown", "generic") or fam_name.lower() in skip_names:
                    continue
                clean = re.sub(r"[^A-Za-z0-9]+", ".", fam_name).strip(".")
                if not clean:
                    continue
                fam = "Marjoriefort." + clean
                _add_rule(groups, fam, "Marjoriefort", p, p.relative_to(fr_base).as_posix())
    # jeFF0Falltrades YARA-Signatures（DRL 1.1）：APT 与具名恶意家族规则，跳过通用 Behavioral 规则
    jf_parent = rules_root / "jeff_yara"
    jf_base = _repo_base(jf_parent)
    if jf_base is not None:
        for sub in ("APT", "Broadbased"):
            d = jf_base / sub
            if not d.is_dir():
                continue
            for p in _rule_files(d):
                fam = "jeFF0Falltrades." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "jeFF0Falltrades", p, f"{sub}/{p.name}")
    # Ditekshen detection（BSD-2-Clause）：只取 malware.yar 中逐条具名恶意家族规则，
    # 跳过证书/工具/RMM/可疑指标等 hunting 规则文件。
    dt_parent = rules_root / "ditekshen"
    dt_base = _repo_base(dt_parent)
    if dt_base is not None:
        dt_file = dt_base / "yara" / "malware.yar"
        if dt_file.is_file():
            try:
                dt_text = dt_file.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                dt_text = ""
            for rule_name, block in _iter_rule_blocks(dt_text):
                if "generic" in rule_name.lower():
                    continue
                clean_name = re.sub(r"^MALWARE_", "", rule_name)
                fam = "Ditekshen." + re.sub(r"[-_]+", ".", clean_name)
                _add_rule_text(groups, fam, "Ditekshen", block, "yara/malware.yar")
    # f0wl yara_rules（MIT）：具名恶意家族规则；跳过通用 ESXi 命令与 UAC 技术规则
    fw_parent = rules_root / "f0wl_yara"
    fw_base = _repo_base(fw_parent)
    if fw_base is not None:
        for p in _rule_files(fw_base):
            rel = p.relative_to(fw_base).as_posix()
            if p.stem.lower() in ("esxi_commands_ransomware", "icmluautil_uacme_m41"):
                continue
            fam = "f0wl." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "f0wl", p, rel)
    # jipegit yara-rules-public（CC BY 4.0）：只取 Banker / RAT 具名家族，跳过文档/加壳器通用规则
    jp_parent = rules_root / "jipegit"
    jp_base = _repo_base(jp_parent)
    if jp_base is not None:
        for sub in ("Banker", "RAT"):
            d = jp_base / sub
            if not d.is_dir():
                continue
            for p in _rule_files(d):
                fam = "jipegit." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "jipegit", p, f"{sub}/{p.name}")
    # Volexity threat-intel（BSD-2-Clause）：逐条取 apt_/malware_ 具名家族与 APT 规则，
    # 跳过 webshell/exploit/susp/hacktool/informational 等通用或狩猎规则。
    vl_parent = rules_root / "volexity"
    vl_base = _repo_base(vl_parent)
    if vl_base is not None:
        for p in _rule_files(vl_base):
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            rel = p.relative_to(vl_base).as_posix()
            for rule_name, block in _iter_rule_blocks(text):
                low = rule_name.lower()
                if not low.startswith(("apt_", "malware_")):
                    continue
                if low.startswith(("apt_webshell_", "apt_exploit_")):
                    continue
                clean_name = re.sub(r"^(?:apt_malware_|apt_|malware_)", "", rule_name)
                fam = "Volexity." + re.sub(r"[-_]+", ".", clean_name)
                _add_rule_text(groups, fam, "Volexity", block, rel)
    # Rapid7-Labs（MIT）：只取 Yara 根目录的具名恶意家族规则；100DaysOfYara_2024 子目录
    # 已由 100DaysYARA 来源覆盖不重复导入；跳过 ClickFix 网页/脚本规则。
    r7_parent = rules_root / "rapid7_labs"
    r7_base = _repo_base(r7_parent)
    if r7_base is not None:
        yara_dir = r7_base / "Yara"
        if yara_dir.is_dir():
            for p in sorted(yara_dir.iterdir()):
                if not p.is_file() or p.suffix.lower() not in (".yar", ".yara"):
                    continue
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                for rule_name, block in _iter_rule_blocks(text):
                    low = rule_name.lower()
                    if low.startswith(("clickfix_", "hunt_")):
                        continue
                    if low.startswith("webworm_ntmonitor"):
                        fam = "Rapid7.Webworm.NtMonitor"
                    else:
                        fam = "Rapid7." + re.sub(r"[-_]+", ".", rule_name)
                    _add_rule_text(groups, fam, "Rapid7", block, f"Yara/{p.name}")
    # CyberDefenses CDI_yara（MIT）：3 条具名 dropper / trojan / webshell 规则
    cd_parent = rules_root / "cyberdefenses_cdi"
    cd_base = _repo_base(cd_parent)
    if cd_base is not None:
        for p in _rule_files(cd_base):
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            rel = p.relative_to(cd_base).as_posix()
            for rule_name, block in _iter_rule_blocks(text):
                fam = "CyberDefenses." + re.sub(r"[-_]+", ".", rule_name)
                _add_rule_text(groups, fam, "CyberDefenses", block, rel)
    # Operation Epic Fury（README 声明 MIT）：3 条 2026 伊朗关联 APT 具名规则
    ef_parent = rules_root / "epic_fury"
    ef_base = _repo_base(ef_parent)
    if ef_base is not None:
        yara_dir = ef_base / "yara"
        if yara_dir.is_dir():
            for p in _rule_files(yara_dir):
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                for rule_name, block in _iter_rule_blocks(text):
                    fam = "EpicFury." + re.sub(r"[-_]+", ".", rule_name)
                    _add_rule_text(groups, fam, "EpicFury", block, f"yara/{p.name}")
    # Saluca Labs borrowed-trust-detections（Apache-2.0）：按三个 2026 活动聚合成
    # BoryptGrab / FDMTP / LummaVPN 家族，跳过纯哈希、C2 域名与网页投递规则。
    sl_parent = rules_root / "saluca_labs"
    sl_base = _repo_base(sl_parent)
    if sl_base is not None:
        yp = sl_base / "detections" / "yara" / "borrowed-trust.yar"
        if yp.is_file():
            try:
                text = yp.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                low = rule_name.lower()
                if "known_hashes" in low or "delivery_page" in low or "c2_domains" in low:
                    continue
                if rule_name.startswith("BoryptGrab_"):
                    fam = "Saluca.BoryptGrab"
                elif rule_name.startswith("QuickFox_"):
                    fam = "Saluca.FDMTP"
                elif rule_name.startswith("LummaVPN_"):
                    fam = "Saluca.LummaVPN"
                else:
                    continue
                _add_rule_text(groups, fam, "Saluca", block, "detections/yara/borrowed-trust.yar")
    # k3rnelcallz yara-rules（MIT）：只取 linux/ 与 win/ 下的具名家族规则；
    # office/scripts 目录多为通用文档/脚本检测器或短通用串，跳过以免稀释 DNA 证据。
    k3_parent = rules_root / "k3rnelcallz"
    k3_base = _repo_base(k3_parent)
    if k3_base is not None:
        for sub in ("linux", "win"):
            d = k3_base / sub
            if not d.is_dir():
                continue
            for p in _rule_files(d):
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                rel = f"{sub}/{p.name}"
                for rule_name, block in _iter_rule_blocks(text):
                    fam = "k3rnelcallz." + re.sub(r"[-_]+", ".", p.stem)
                    _add_rule_text(groups, fam, "k3rnelcallz", block, rel)
    # Dragon ThreatResearchHQ（MIT）：按目录聚合为 APT / 恶意家族 / C2 / 勒索家族，
    # 跳过 Detection-Rules 下的通用 Office/XOR 检测器。
    dg_parent = rules_root / "dragon_threat"
    dg_base = _repo_base(dg_parent)
    if dg_base is not None:
        for p in _rule_files(dg_base):
            rel = p.relative_to(dg_base).as_posix()
            if rel.startswith("Detection-Rules/"):
                continue
            parts = [x for x in rel.split("/")[:-1] if x.lower() not in ("yara", "yar")]
            if not parts:
                continue
            fam = "Dragon." + re.sub(r"[-_]+", ".", ".".join(parts))
            fam = re.sub(r"[^A-Za-z0-9.]+", ".", fam).strip(".")
            _add_rule(groups, fam, "Dragon", p, rel)
    # blade391off YARA-rules（MIT）：按杀软分类目录/家族归并；Stealers 与 Ransomware
    # 子目录下同一家族的 Deep/Production/Triage 规则合并为一个家族，其余保留文件级家族名。
    bl_parent = rules_root / "blade391off"
    bl_base = _repo_base(bl_parent)
    if bl_base is not None:
        for p in _rule_files(bl_base):
            if p.name.lower() == "index.yar":
                continue
            rel = p.relative_to(bl_base).as_posix()
            parts = rel.split("/")[:-1]
            stem = p.stem
            stem_l = stem.lower()
            if (parts and parts[0] == "Generic") or stem_l in (
                "default_trojan", "generic_loader", "generic_malware", "ransomware_gen",
            ):
                continue
            if stem.upper().startswith("CVE-"):
                stem = stem[4:]
                stem_l = stem.lower()
            if parts and parts[0] in ("Stealers", "Ransomware") and len(parts) >= 2:
                last_l = parts[-1].lower()
                if stem_l in ("deep", "production", "triage") or last_l in stem_l:
                    fam_parts = parts
                else:
                    fam_parts = parts + [stem]
            else:
                fam_parts = parts + [stem]
            fam = "Blade." + re.sub(r"[^A-Za-z0-9.]+", ".", ".".join(fam_parts)).strip(".")
            _add_rule(groups, fam, "Blade", p, rel)
    # albertzsigovits/malware-yara（MIT）：仅 malware/ 下具名 Windows 恶意家族，
    # 通用网络串/杀软指纹/纯哈希规则不纳入 DNA 种子。
    az_base = _repo_base(rules_root / "albertzsigovits")
    az_dir = (az_base / "malware") if az_base is not None else None
    if az_dir is not None and az_dir.is_dir():
        for p in _rule_files(az_dir):
            fam_name = ALBERTZ_FAMILIES.get(p.stem.lower())
            if not fam_name:
                continue
            _add_rule(groups, f"AlbertZ.{fam_name}", "AlbertZ", p,
                      p.relative_to(az_base).as_posix())
    # google/threat-team（Apache-2.0）：Google TAG / GTIG / Mandiant 的具名 APT 与
    # 恶意软件家族规则；按规则名映射家族，跳过无法归属到家族的规则。
    gt_base = _repo_base(rules_root / "google_threat")
    if gt_base is not None:
        for p in _rule_files(gt_base):
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            rel = p.relative_to(gt_base).as_posix()
            for rule_name, block in _iter_rule_blocks(text):
                low = rule_name.lower()
                if "spica" in low:
                    fam = "SPICA"
                elif "lostkeys" in low:
                    fam = "LOSTKEYS"
                elif "toughprogress" in low:
                    fam = "TOUGHPROGRESS"
                elif "plusdrop" in low:
                    fam = "PLUSDROP"
                elif "brickstorm" in low:
                    fam = "BRICKSTORM"
                elif "goldvein" in low:
                    fam = "GOLDVEIN"
                elif "sagegift" in low:
                    fam = "SAGEGIFT"
                elif "sageleaf" in low:
                    fam = "SAGELEAF"
                elif "sagewave" in low:
                    fam = "SAGEWAVE"
                else:
                    continue
                _add_rule_text(groups, f"GoogleThreat.{fam}", "GoogleThreat", block, rel)
    # Zscaler ThreatLabz IOCs（MIT）：仅 ares / bruteratel / dreambus 三个具名
    # 恶意工具/家族目录，其余 IOC 文件（哈希/域名/YARA 之外内容）自动忽略。
    tl_base = _repo_base(rules_root / "threatlabz")
    if tl_base is not None:
        for p in _rule_files(tl_base):
            rel = p.relative_to(tl_base).as_posix()
            rel_low = rel.lower()
            fam_name = next((fam for d, fam in THREATLABZ_FAMILIES.items()
                             if f"/{d}/" in f"/{rel_low}/" or rel_low.startswith(d + "/")), None)
            if not fam_name:
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for rule_name, block in _iter_rule_blocks(text):
                _add_rule_text(groups, f"ThreatLabz.{fam_name}", "ThreatLabz", block, rel)
    # HoneypotFind（MIT）：仅按规则名白名单聚合 3 个具名 Linux/IoT 家族；
    # 其余 34 条泛化脚本/探测规则与片段不足 4 的家族跳过。
    hp_parent = rules_root / "honeypotfind"
    hp_base = _repo_base(hp_parent)
    if hp_base is not None:
        hp_yara = hp_base / "yara"
        if hp_yara.is_dir():
            for p in _rule_files(hp_yara):
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                rel = p.relative_to(hp_base).as_posix()
                for rule_name, block in _iter_rule_blocks(text):
                    fam_name = HONEYPOTFIND_FAMILIES.get(rule_name)
                    if not fam_name:
                        continue
                    _add_rule_text(groups, f"HoneypotFind.{fam_name}", "HoneypotFind", block, rel)
    # BlueHammerFix（MIT）：仅收录精确 PoC 规则 BlueHammer_Exact（4 条高特异性字面量）；
    # 3 条 Variant 规则依赖通用 Windows API/注册表名或不足 4 片段，跳过。
    bh_parent = rules_root / "bluehammer"
    bh_base = _repo_base(bh_parent)
    if bh_base is not None:
        bh_yara = bh_base / "detection_rules" / "yara" / "bluehammer.yar"
        if bh_yara.is_file():
            try:
                text = bh_yara.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            rel = bh_yara.relative_to(bh_base).as_posix()
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name == "BlueHammer_Exact":
                    _add_rule_text(groups, "BlueHammer.DefenderLPE", "BlueHammer", block, rel)
    return groups


def collect_background(white_root: Path, limit: int, seed: int) -> set[str]:
    files: list[Path] = []
    if not white_root.is_dir():
        return set()
    for dp, _dn, fn in os.walk(white_root):
        for name in fn:
            files.append(Path(dp) / name)
    files.sort()
    random.Random(seed).shuffle(files)
    bg: set[str] = set()
    for p in files[:limit]:
        try:
            bg.update(extract_dna_fragments(p.read_bytes()))
        except Exception:
            continue
    return bg


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules-root", required=True, help="解压后的在线 YARA 仓库根目录")
    ap.add_argument("--dna", default=str(dna_default_path()), help="目标 dna.json")
    ap.add_argument("--white", default=str(ROOT / "data/dataset/test/white"))
    ap.add_argument("--background", type=int, default=1300)
    ap.add_argument("--background-seed", type=int, default=7)
    ap.add_argument("--min-fragments", type=int, default=4)
    ap.add_argument("--cap", type=int, default=2048)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    started = time.perf_counter()
    rules_root = Path(args.rules_root)
    groups = collect_rule_groups(rules_root)
    t_rules = time.perf_counter()
    bg = collect_background(Path(args.white), args.background, args.background_seed)
    t_bg = time.perf_counter()
    print(f"规则家族 {len(groups)}，原始候选片段 {sum(len(g['tokens']) for g in groups.values())}，"
          f"规则解析 {t_rules - started:.1f}s，背景过滤 {len(bg)} 片段 {t_bg - t_rules:.1f}s")

    now = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())
    seed_families: dict[str, dict] = {}
    per_origin: dict[str, dict[str, int]] = defaultdict(lambda: {"families": 0, "fragments": 0})
    dropped = 0
    for fam, item in sorted(groups.items()):
        origin = item["origin"]
        kept = sorted(t for t in item["tokens"] if t not in bg)[: args.cap]
        min_required = max(args.min_fragments, int(ORIGIN_MIN_FRAGMENTS.get(origin, args.min_fragments)))
        if len(kept) < min_required:
            dropped += 1
            continue
        meta = SOURCE_META.get(origin, {})
        files = sorted(item["files"])
        authors = sorted(item["authors"])
        note = (
            f"在线公开 YARA 规则字面量 DNA 种子（{origin} / {meta.get('license', '')}；"
            f"{len(files)} 个规则文件，{len(kept)} 个片段；仅作家族关联证据）"
        )[:240]
        seed_families[fam] = {
            "note": note,
            "fragments": kept,
            "samples": [],
            "kind": "seed",
            "origin": origin,
            "source_url": meta.get("url", ""),
            "license": meta.get("license", ""),
            "license_url": meta.get("license_url", ""),
            "authors": authors[:20],
            "rule_files": files[:32],
            "created_at": now,
            "updated_at": now,
        }
        per_origin[origin]["families"] += 1
        per_origin[origin]["fragments"] += len(kept)

    for origin, row in sorted(per_origin.items()):
        print(f"  {origin}: 收录 {row['families']} 家族 / {row['fragments']} 片段")
    print(f"  >=4 个片段家族 {len(seed_families)}，因片段不足丢弃 {dropped}，"
          f"种子片段合计 {sum(len(v['fragments']) for v in seed_families.values())}")

    dna_path = Path(args.dna)
    raw: dict = {}
    if dna_path.is_file():
        raw = json.loads(dna_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raw = {}
    fams = raw.get("families") if isinstance(raw.get("families"), dict) else {}
    old_seed = [name for name, meta in fams.items() if isinstance(meta, dict) and meta.get("kind") == "seed"]
    kept_fams = {name: meta for name, meta in fams.items()
                 if isinstance(meta, dict) and meta.get("kind") != "seed"}
    skipped_collision = 0
    for fam, meta in seed_families.items():
        if fam in kept_fams:
            skipped_collision += 1
            continue
        kept_fams[fam] = meta
    if old_seed:
        print(f"  替换旧在线种子家族 {len(old_seed)} 个；与本地家族重名跳过 {skipped_collision} 个")
    if args.dry_run:
        print("dry-run：未写入", dna_path)
        return 0
    raw["version"] = 1
    raw["updated_at"] = now
    raw["generator"] = "tools/import_online_yara_dna.py"
    raw["families"] = dict(sorted(kept_fams.items(), key=lambda kv: kv[0].lower()))
    raw.setdefault("removed_builtin", [])
    policy = raw.get("policy") if isinstance(raw.get("policy"), dict) else {}
    policy.update({
        "online_yara_min_fragments": args.min_fragments,
        "online_yara_background_white_files": args.background,
        "online_yara_seed_min_hits": 4,
        "online_yara_seed_min_family_coverage": 0.12,
    })
    raw["policy"] = policy
    tmp = dna_path.with_name(f".{dna_path.name}.tmp-{os.getpid()}")
    tmp.write_text(json.dumps(raw, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, dna_path)
    print(f"已写入 {dna_path}: 总家族 {len(kept_fams)} / 总片段 {sum(len(m.get('fragments') or []) for m in kept_fams.values())}，"
          f"耗时 {time.perf_counter() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
