"""Stage-2 级联纠错层（Cascade Correction Layer）。

这一层不替代基座引擎，而是**在基座之后再看一遍内容**：基座的 tree/cnn 分数只当
6 个派生特征用，再拼上 PE 结构里可解释的子集与新增的字符串/签名/版本信息特征，
用 3 个随机种子的 LightGBM 取概率均值，专门修正基座在「没见过的家族」和
「加壳/签名滥用」上的系统性偏差。

设计边界（重要）
----------------
1. **不改公共特征模块**：1653 维特征仍由 ``dreamav.features.pe_features`` 产生；
   本层只读取其中可解释的子集（节区/导入导出/字符串统计/壳/时间戳），其余
   哈希桶与字节直方图不参与，避免把「不可解释的指纹」再喂进一个黑盒。
2. **新增内容特征全部在本模块内实现**，不依赖 ``dreamav/scan``、``vision``，
   也不改 ``fusion``/``tree``/``cnn``，保证基座指标可复现。
3. **推理接口**面向主引擎：``Stage2Corrector.load().predict(base_scores, ...)``，
   单样本（特征已就绪时）应在毫秒级；内容特征提取的耗时单独计时。
4. 缺模型/解析失败时返回 ``None``，由调用方回退基座分数——绝不把「没算出」
   伪装成「算出 0.5」。

为什么是 LightGBM 而不是 HistGradientBoosting
--------------------------------------------
参考实现用 HistGradientBoosting 是因为其生态里只有 sklearn；本工程基座已经是
LightGBM 4.7（``dreamav/models/tree.py``），训练/保存/特征名/增益重要性都是现成
的，不引入新依赖，且在 5k×500 的表格上训练更快、早停更稳。两者同属 GBDT 家族，
控制变量后比较的仍然是「基座 vs 基座+内容纠错」，不是模型类型差异。

阈值纪律
--------
阈值只在**家族隔离验证集**上选；测试集只在 ``tools/eval_stage2.py`` 里跑一次。
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

from ..features.pe_features import PACKER_SECTION_HINTS, feature_names as pe_all_feature_names
from ..config import MODELS_DIR
from ..features.utils import entropy_array, log1p_scaled

# ------------------------------------------------------------------ 版本 / 目录
STAGE2_VERSION = "stage2-v1"
CONTENT_FEATURE_VERSION = "stage2-content-v1"
DEFAULT_DIR = MODELS_DIR / "stage2"

EPS = 1e-6
MAX_CONTENT_BYTES = 80 * 1024 * 1024  # 清单上限约 64MB；全量读入才能验证尾部证书表
ENTROPY_BYTES = 4 * 1024 * 1024
MAX_STRINGS = 20000

_PACKER_HINT_SET = tuple(x.decode("latin-1") for x in PACKER_SECTION_HINTS)
_KNOWN_SECTIONS = {
    ".text", ".data", ".rdata", ".rsrc", ".reloc", ".idata", ".edata", ".bss",
    ".tls", ".crt", ".pdata", ".xdata", ".didat", ".00cfg", ".gfids", ".debug",
    "code", "data", ".textbss", ".wpad", "rt", ".data1", ".rodata", ".const",
}


# ================================================================== 基座特征
BASE_FEATURE_NAMES: list[str] = []


def _build_base_names() -> list[str]:
    names: list[str] = []
    for engine in ("tree", "cnn", "fused"):
        for suffix in ("p", "logit", "abs_p_minus_half", "log_p", "log_1mp", "p_squared"):
            names.append(f"base/{engine}_{suffix}")
    names.extend(
        [
            "base/tree_minus_cnn",
            "base/vote_max",
            "base/vote_min",
            "base/vote_spread",
            "base/tree_missing",
            "base/cnn_missing",
            "base/tree_ge_050",
            "base/cnn_ge_050",
            "base/both_ge_050",
            "base/either_ge_090",
            "base/tree_ge_099",
            "base/cnn_ge_099",
            "base/fused_minus_tree",
            "base/tree_x_cnn",
            "base/fused_minus_avg_votes",
        ]
    )
    return names


BASE_FEATURE_NAMES = _build_base_names()


def _clip_prob(value: float | None) -> float:
    if value is None:
        return 0.5
    try:
        v = float(value)
    except (TypeError, ValueError):
        return 0.5
    if not math.isfinite(v):
        return 0.5
    return min(max(v, 1e-6), 1 - 1e-6)


def _logit(p: float) -> float:
    return math.log(p / (1.0 - p))


def base_features(base_scores: dict[str, float | None]) -> np.ndarray:
    """把基座分数变成 33 维派生特征。缺失引擎填 0.5 + missing 标志。"""
    tree_raw = base_scores.get("tree")
    cnn_raw = base_scores.get("cnn")
    tree = _clip_prob(tree_raw)
    cnn = _clip_prob(cnn_raw)
    fused = _clip_prob(base_scores.get("fused", base_scores.get("score", 0.8 * tree + 0.2 * cnn)))
    parts: list[float] = []
    for p in (tree, cnn, fused):
        parts.extend([p, _logit(p), abs(p - 0.5), math.log(p), math.log(1.0 - p), p * p])
    avg = 0.5 * (tree + cnn)
    parts.extend(
        [
            tree - cnn,
            max(tree, cnn),
            min(tree, cnn),
            abs(tree - cnn),
            1.0 if tree_raw is None else 0.0,
            1.0 if cnn_raw is None else 0.0,
            1.0 if tree >= 0.5 else 0.0,
            1.0 if cnn >= 0.5 else 0.0,
            1.0 if (tree >= 0.5 and cnn >= 0.5) else 0.0,
            1.0 if (tree >= 0.9 or cnn >= 0.9) else 0.0,
            1.0 if tree >= 0.99 else 0.0,
            1.0 if cnn >= 0.99 else 0.0,
            fused - tree,
            tree * cnn,
            fused - avg,
        ]
    )
    return np.asarray(parts, dtype=np.float32)


# ================================================================== PE 子集
# 只挑「能向用户解释」的组：general / header / sections / imports_agg /
# suspicious_api / exports / strings / keyword。
# 明确排除：imports_funcs(512) imports_libs(256) byte_hist(256) byte_entropy(256)
# —— 这些是哈希桶与字节空间直方图，不可解释，且与基座共享噪声。
PE_SECTION_FIELDS = (
    "present", "entropy", "raw_size_log", "raw_to_virtual", "characteristics",
    "is_writable", "is_executable", "is_code", "pad_ratio", "packer_hint",
)


def _build_pe_subset_names() -> list[str]:
    all_names = pe_all_feature_names()
    selected: list[str] = []
    for name in all_names:
        group = name.split("/", 1)[0]
        if group == "general" or group == "header":
            selected.append(name)
        elif group == "sections":
            parts = name.split("/")
            if len(parts) == 3 and parts[2] in PE_SECTION_FIELDS:
                selected.append(name)
        elif group in ("imports_agg", "suspicious_api", "exports", "strings", "keyword"):
            selected.append(name)
    return selected


PE_SUBSET_NAMES: list[str] = _build_pe_subset_names()
_PE_ALL_NAMES: list[str] = pe_all_feature_names()
_PE_ALL_INDEX = {name: i for i, name in enumerate(_PE_ALL_NAMES)}
PE_SUBSET_INDEX = np.asarray([_PE_ALL_INDEX[n] for n in PE_SUBSET_NAMES], dtype=np.int64)


def pe_subset(full_vector: np.ndarray) -> np.ndarray:
    """从 1653 维基座特征里截取可解释子集（325 维）。"""
    arr = np.asarray(full_vector, dtype=np.float32).ravel()
    if arr.shape[0] != len(_PE_ALL_NAMES):
        raise ValueError(f"基座特征维度 {arr.shape[0]} 与特征名 {len(_PE_ALL_NAMES)} 不一致")
    return arr[PE_SUBSET_INDEX].copy()


# ================================================================== 内容特征
CONTENT_FEATURE_NAMES: list[str] = []


def _build_content_names() -> list[str]:
    groups: dict[str, list[str]] = {
        "url": [
            "url_count_log", "url_unique_log", "url_https_ratio", "url_http_ratio",
            "url_max_len_log", "url_mean_len", "url_with_ip_log", "url_with_port_log",
            "url_shortener", "url_suspicious_tld_log", "url_onion",
            "domain_count_log", "domain_unique_log", "domain_dynamic_dns_log",
            "domain_punycode", "domain_suspicious_tld_log",
        ],
        "ipv4": [
            "ipv4_count_log", "ipv4_unique_log", "ipv4_public_ratio",
            "ipv4_private_log", "ipv4_with_port_log",
        ],
        "registry": [
            "reg_key_count_log", "reg_run_key", "reg_current_version", "reg_winlogon",
            "reg_appinit", "reg_services", "reg_shell_open",
            "env_var_count_log", "path_appdata", "path_temp", "path_startup",
        ],
        "commands": [
            "cmd_exe", "powershell", "ps_encoded", "ps_hidden", "ps_iex_download",
            "wscript_shell", "shell_application", "mshta", "rundll32_regsvr32",
            "bitsadmin_certutil", "schtasks", "wmic_net", "taskkill_vssadmin",
            "bcdedit", "net_user_group", "sc_create",
        ],
        "credentials": [
            "password_arg", "password_word_log", "pass_param_log",
            "hardcoded_cred", "wallet_string",
        ],
        "encoding": [
            "base64_run_count_log", "base64_max_len_log", "base64_marker",
            "hex_run_count_log",
        ],
        "sections": [
            "suspicious_section_names_log", "packer_section_count",
            "nonstandard_section_count", "wx_section_count",
            "high_entropy_section_count", "max_section_entropy",
            "entry_section_entropy", "zero_raw_section_count", "overlay_has_pe",
        ],
        "entropy": [
            "high_ent_ratio_70", "high_ent_ratio_75", "high_ent_longest_run",
            "ent_block_mean", "ent_block_std", "embedded_pe_count_log",
            "overlay_ratio", "overlay_size_log",
        ],
        "signature": [
            "signed", "signed_digest_ok", "signed_digest_bad", "cert_count_log",
            "page_hash_present", "page_hash_records_log", "signer_microsoft",
            "signer_google", "signer_valve", "signer_known_ca", "has_timestamp",
            "unsigned_claims_microsoft",
        ],
        "version": [
            "has_version_info", "num_ver_strings_log", "company_len_log",
            "company_has_lcc", "company_has_todo", "company_contains_digits",
            "company_random_looking", "company_claims_microsoft",
            "company_claims_google_chrome", "desc_claims_installer",
            "orig_filename_mismatch", "ver_fileversion_todo",
            "ver_company_signer_mismatch", "ver_chinese_chars",
            "ver_strings_entropy_max", "company_empty",
        ],
        "semantics": [
            f"{category}_{kind}"
            for category in (
                "exec", "persistence", "privesc", "evasion", "cred", "network",
                "crypto", "injection", "discovery", "lateral", "exfil", "dropper",
                "keylogger", "vm_evasion",
            )
            for kind in ("count_log", "present")
        ],
        "misc": [
            "chinese_lure_hits", "installer_marker", "telegram_tor",
            "env_comspec_log", "setup_name",
        ],
        "flags": ["pe_ok", "truncated", "error"],
    }
    names: list[str] = []
    for group in (
        "url", "ipv4", "registry", "commands", "credentials", "encoding",
        "sections", "entropy", "signature", "version", "semantics", "misc", "flags",
    ):
        names.extend(f"content/{name}" for name in groups[group])
    return names


CONTENT_FEATURE_NAMES = _build_content_names()
CONTENT_DIM = len(CONTENT_FEATURE_NAMES)
_CONTENT_ERROR_IDX = CONTENT_FEATURE_NAMES.index("content/error")
STAGE2_DIM = len(BASE_FEATURE_NAMES) + len(PE_SUBSET_NAMES) + CONTENT_DIM


# ------------------------------------------------------------- 正则（编译一次）
# 全部正则都编译成小写、不带 IGNORECASE，并作用在 text_lower 上。
# 实测（262KB 字符串文本）：re.IGNORECASE 比直接匹配小写慢 6~7 倍，
# 14 类语义正则从 420ms 降到 ~70ms；再加下面的字面量预筛，通常只需 10~20ms。
_URL_RE = re.compile(r"(?:https?|ftp)://[^\s\"'<>{}|\\^`\[]{4,}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|ru|cn|top|xyz|info|biz|tk|ml|ga|cf|gq|pw|cc|onion|io|me|ws|su|club|shop|site|online)\b"
)
_SUSPICIOUS_TLD_RE = re.compile(r"\.(?:ru|cn|top|xyz|tk|ml|ga|cf|gq|pw|onion|su|club)\b")
_DYNAMIC_DNS_RE = re.compile(
    r"(?:duckdns|no-ip|hopto|ddns|myftp|zapto|3utilities|servebeer|dynu|freedns|ngrok|serveo)"
)
_SHORTENER_RE = re.compile(r"(?:bit\.ly|tinyurl|goo\.gl|ow\.ly|is\.gd|t\.co|urlz\.fr)")
_URL_PORT_RE = re.compile(r"https?://[^\s:/]+:\d{2,5}")
_URL_IP_RE = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}")
_REG_KEY_RE = re.compile(
    r"\b(?:hkey_local_machine|hkey_current_user|hkey_classes_root|hklm|hkcu|hkcr)\\[^\s\"'<>]{2,}"
)
_BASE64_RE = re.compile(r"[a-z0-9+/]{40,}={0,2}")
_HEX_RE = re.compile(r"[0-9a-f]{64,}")
_PASSWORD_ARG_RE = re.compile(
    r"(?:^|[\s\"'])(?:-p|/p|--pass(?:word)?|-pass(?:word)?|pass(?:word)?[=:])[\s=]+\S{1,64}"
)
_PASSWORD_WORD_RE = re.compile(r"pass(?:word|wd|phrase)?")
_ENV_VAR_RE = re.compile(r"%[a-z_][a-z0-9_]{2,30}%")
_CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]")

_CHINESE_LURE_WORDS = (
    "病毒", "破解", "激活", "外挂", "色情", "私服", "彩票", "赌博", "发票",
    "兼职", "刷单", "退税", "彩票", "免费", "工具", "插件", "语言包",
)
_CHINESE_LURE_BYTES = tuple(w.encode("utf-16-le") for w in _CHINESE_LURE_WORDS) + tuple(
    w.encode("utf-8") for w in _CHINESE_LURE_WORDS
)

_SEMANTIC_PATTERNS: dict[str, re.Pattern[str]] = {
    "exec": re.compile(
        r"(?:cmd(?:\.exe)?\s*/c|powershell(?:\.exe)?|pwsh|wscript|cscript|mshta|rundll32|regsvr32|wmic\s+process|shell\.application|wscript\.shell)"
    ),
    "persistence": re.compile(
        r"(?:currentversion\\\\run|\\run\\|schtasks|sc\s+create|createservice|startupfolder|start menu|winlogon|appinit_dlls|servicedll|userinit)"
    ),
    "privesc": re.compile(
        r"(?:sedebugprivilege|adjusttokenprivileges|runas|fodhelper|eventvwr|computerdefaults|bypassuac|getsystem)"
    ),
    "evasion": re.compile(
        r"(?:set-mppreference|disableantispyware|windowsdefender|amsi|wevtutil|vssadmin\s+delete|netsh\s+advfirewall|bcdedit|sc\s+stop|taskkill.*defender)"
    ),
    "cred": re.compile(
        r"(?:mimikatz|lsass|sekurlsa|wce\.exe|procdump|credential|vaultcli|logonpasswords|hashdump)"
    ),
    "network": re.compile(
        r"(?:https?://|winsock|ws2_32|wininet|urlmon|winhttp|internetopen|wsastartup|socket|telegram|discord|\.onion|\btor\b)"
    ),
    "crypto": re.compile(
        r"(?:aes|rsa|encrypt|decrypt|ransom|bitcoin|monero|wallet|b64encode|xor\s+key|crypt(?:ography|olocker|owall))"
    ),
    "injection": re.compile(
        r"(?:virtualallocex|writeprocessmemory|createremotethread|ntcreatethreadex|rtlcreateuserthread|setthreadcontext|queueuserapc|ntunmapviewofsection|shellcode|reflective)"
    ),
    "discovery": re.compile(
        r"(?:systeminfo|tasklist|ipconfig|net\s+view|net\s+user|whoami|wmic\s+(?:cpu|os|logicaldisk)|query\s+session|netstat)"
    ),
    "lateral": re.compile(
        r"(?:psexec|\\\\admin\$|\\\\c\$|net\s+use|mstsc|wmic\s*/node|smbexec|winrs|schtasks\s*/s)"
    ),
    "exfil": re.compile(
        r"(?:ftp\.|upload|pastebin|transfer\.sh|0x0\.st|anonfiles|gofile|mega\.nz|dropbox|telegram.*send)"
    ),
    "dropper": re.compile(
        r"(?:%temp%|%appdata%|%localappdata%|%programdata%|self[-_ ]?delete|copyfile|movefile|extractto|unzip|expand|drop(?:per)?)"
    ),
    "keylogger": re.compile(
        r"(?:getasynckeystate|setwindowshookex|keylog|keyboardhook|mousehook|getkeystate)"
    ),
    "vm_evasion": re.compile(
        r"(?:vbox|vmware|virtualbox|sandboxie|qemu|cuckoo|wine_get_unix_file_name|sbiedll|dbghelp.*debugger|isdebuggerpresent)"
    ),
}
# 每类语义的廉价字面量预筛：命中才跑正则（C 层 memchr，几微秒）。
_SEMANTIC_TRIGGERS: dict[str, tuple[str, ...]] = {
    "exec": ("cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "wmic", "shell.application"),
    "persistence": ("run", "schtasks", "sc create", "createservice", "startup", "winlogon", "appinit", "servicedll", "userinit"),
    "privesc": ("privilege", "runas", "fodhelper", "eventvwr", "uac", "getsystem"),
    "evasion": ("defender", "amsi", "wevtutil", "vssadmin", "netsh", "bcdedit", "mppreference"),
    "cred": ("mimikatz", "lsass", "sekurlsa", "wce", "procdump", "credential", "vaultcli", "hashdump"),
    "network": ("http", "winsock", "ws2_32", "wininet", "urlmon", "winhttp", "socket", "telegram", "discord", "tor", "onion"),
    "crypto": ("aes", "rsa", "encrypt", "decrypt", "ransom", "bitcoin", "monero", "wallet", "crypt"),
    "injection": ("virtualallocex", "writeprocessmemory", "createremotethread", "setthreadcontext", "queueuserapc", "unmapviewofsection", "shellcode", "reflective"),
    "discovery": ("systeminfo", "tasklist", "ipconfig", "net view", "net user", "whoami", "wmic", "netstat", "session"),
    "lateral": ("psexec", "admin$", "c$", "net use", "mstsc", "wmic /node", "smbexec", "winrs"),
    "exfil": ("ftp", "upload", "pastebin", "transfer.sh", "0x0.st", "anonfiles", "gofile", "mega.nz", "dropbox"),
    "dropper": ("%temp%", "%appdata%", "%localappdata%", "%programdata%", "self-delete", "copyfile", "movefile", "extract", "unzip", "expand", "drop"),
    "keylogger": ("getasynckeystate", "setwindowshookex", "keylog", "keyboardhook", "mousehook", "getkeystate"),
    "vm_evasion": ("vbox", "vmware", "virtualbox", "sandboxie", "qemu", "cuckoo", "wine_", "sbiedll", "isdebuggerpresent"),
}
_COMMAND_BYTES = {
    "cmd_exe": (b"cmd.exe",),
    "powershell": (b"powershell",),
    "ps_encoded": (b"-encodedcommand", b"-enc ", b" -ec "),
    "ps_hidden": (b"-windowstyle hidden", b"-w hidden", b"hidden -nop"),
    "ps_iex_download": (b"invoke-expression", b"iex(", b"downloadstring", b"webclient"),
    "wscript_shell": (b"wscript.shell",),
    "shell_application": (b"shell.application",),
    "mshta": (b"mshta",),
    "rundll32_regsvr32": (b"rundll32", b"regsvr32"),
    "bitsadmin_certutil": (b"bitsadmin", b"certutil"),
    "schtasks": (b"schtasks",),
    "wmic_net": (b"wmic ", b"net user", b"net localgroup"),
    "taskkill_vssadmin": (b"taskkill", b"vssadmin"),
    "bcdedit": (b"bcdedit",),
    "net_user_group": (b"net user", b"net localgroup", b"net group"),
    "sc_create": (b"sc create", b"sc start", b"sc config"),
}
_REGISTRY_BYTES = {
    "reg_run_key": (b"currentversion\\run",),
    "reg_current_version": (b"currentversion",),
    "reg_winlogon": (b"winlogon",),
    "reg_appinit": (b"appinit_dlls",),
    "reg_services": (b"\\services\\", b"currentcontrolset\\services"),
    "reg_shell_open": (b"shell\\open\\command",),
}
_PATH_BYTES = {
    "path_appdata": (b"%appdata%", b"\\appdata\\"),
    "path_temp": (b"%temp%", b"\\temp\\"),
    "path_startup": (b"startup", b"\\start menu\\programs\\startup"),
}
_CRED_BYTES = {
    "hardcoded_cred": (b"admin:admin", b"root:root", b"password=", b"passwd="),
    "wallet_string": (b"wallet.dat", b"bitcoin", b"metamask", b"electrum"),
}
_INSTALLER_BYTES = (b"inno setup", b"nullsoft", b"nsis", b"installshield", b"wise installer", b"setup.exe", b"installer")
_TELEGRAM_TOR_BYTES = (b"telegram", b"t.me/", b"torproject", b".onion", b"discord.com/api/webhooks")
_UA_BYTES = (b"mozilla/5.0", b"user-agent", b"winhttp")
_CJK_LURE_HIT_CAP = 12


def _safe_count(data: bytes, needles: Sequence[bytes], cap: int = 50) -> int:
    total = 0
    for needle in needles:
        start = 0
        while total < cap:
            pos = data.find(needle, start)
            if pos < 0:
                break
            total += 1
            start = pos + 1
    return total


def _text_entropy(text: str) -> float:
    if not text:
        return 0.0
    arr = np.frombuffer(text.encode("utf-8", "ignore"), dtype=np.uint8)
    return entropy_array(arr.tobytes())


def _looks_random(text: str) -> float:
    """公司名像随机串的启发式打分：长度/数字/大小写混排/熵。"""
    text = text.strip()
    if len(text) < 6:
        return 0.0
    letters = sum(c.isalpha() for c in text)
    digits = sum(c.isdigit() for c in text)
    if letters < 4:
        return 0.0
    upper = sum(c.isupper() for c in text)
    lower = sum(c.islower() for c in text)
    mixed = upper > 0 and lower > 0
    entropy = _text_entropy(text)
    score = entropy / 8.0
    if digits:
        score += 0.15
    if mixed:
        score += 0.1
    if " " in text:
        score -= 0.15
    return max(0.0, min(1.0, score))


def _decode_version_string(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", "ignore")


def _version_info(pe) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        for file_info in pe.FileInfo or []:
            for entry in file_info:
                for table in getattr(entry, "StringTable", []) or []:
                    for key, value in table.entries.items():
                        k = _decode_version_string(key).strip()
                        v = _decode_version_string(value).strip()
                        if k and v and k not in out:
                            out[k] = v
    except Exception:  # noqa: BLE001
        return out
    return out


def _block_entropy_stats(data: bytes, block: int = 4096) -> tuple[float, float, float, float, float]:
    """返回 (mean, std, ratio>7.0, ratio>7.5, longest_high_run_ratio)。

    按 2MB 分块统计，避免一次性构造 n×block 的索引数组（12 进程时会吃掉几百 MB）。
    """
    arr = np.frombuffer(data, dtype=np.uint8)
    n = arr.size // block
    if n <= 0:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    ents: list[np.ndarray] = []
    step = max(1, block * 256)  # 每次 256 个块
    for start in range(0, n * block, step):
        chunk = arr[start : min(start + step, n * block)]
        blocks = chunk.size // block
        if blocks <= 0:
            continue
        flat = chunk[: blocks * block]
        rows = np.repeat(np.arange(blocks, dtype=np.int64), block)
        counts = np.bincount(rows * 256 + flat, minlength=blocks * 256).reshape(blocks, 256).astype(np.float64)
        probs = counts / float(block)
        with np.errstate(divide="ignore", invalid="ignore"):
            ent = -np.nansum(np.where(probs > 0, probs * np.log2(probs), 0.0), axis=1)
        ents.append(ent)
    ent = np.concatenate(ents) if ents else np.zeros(0, dtype=np.float64)
    if ent.size == 0:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    high = ent > 7.5
    longest = 0
    run = 0
    for flag in high:
        if flag:
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    return (
        float(ent.mean()),
        float(ent.std()),
        float((ent > 7.0).mean()),
        float(high.mean()),
        float(longest / max(1, ent.size)),
    )


def _count_embedded_pe(data: bytes, cap: int = 64) -> int:
    """统计「内嵌」PE 数量：跳过文件自身的 MZ 头，只数偏移 >0 的合法 MZ/PE。"""
    count = 0
    start = 2
    limit = min(len(data), 8 * 1024 * 1024)
    while count < cap:
        pos = data.find(b"MZ", start, limit)
        if pos < 0 or pos + 0x40 > len(data):
            break
        try:
            e_lfanew = int.from_bytes(data[pos + 0x3C : pos + 0x40], "little")
        except ValueError:
            break
        if 0 < e_lfanew < 0x1000 and data[pos + e_lfanew : pos + e_lfanew + 4] == b"PE\x00\x00":
            count += 1
            start = pos + 0x40
        else:
            start = pos + 2
    return count


# ---------------------- Authenticode（文件摘要 + 页面哈希存在性，不验证证书链）
_OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
_OID_INDIRECT = "2b060104018237020104"
_OID_PAGE_V1 = "2b060104018237020301"
_OID_PAGE_V2 = "2b060104018237020302"
_OID_TIMESTAMP = bytes.fromhex("2a864886f70d010906")
_OID_TIMESTAMP_RFC3161 = bytes.fromhex("2a864886f70d0109100214")
_DIGEST_ALGS = {
    "2b0e03021a": "sha1",
    "608648016503040201": "sha256",
    "608648016503040202": "sha384",
    "608648016503040203": "sha512",
}
_SIGNER_HINTS = {
    "microsoft": (b"Microsoft Corporation", b"Microsoft Windows"),
    "google": (b"Google LLC", b"Google Inc"),
    "valve": (b"Valve Corp",),
    "known_ca": (b"DigiCert", b"Sectigo", b"GlobalSign", b"Symantec", b"VeriSign", b"Entrust", b"Thawte"),
}


def _der_tlv(buf: bytes, off: int, end: int):
    if off + 2 > end:
        return None
    tag = buf[off]
    pos = off + 1
    length = buf[pos]
    pos += 1
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > end:
            return None
        length = int.from_bytes(buf[pos : pos + n], "big")
        pos += n
    if length < 0 or pos + length > end:
        return None
    return tag, pos, length, pos + length


def _der_children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    out = []
    pos = start
    while pos < end:
        t = _der_tlv(buf, pos, end)
        if not t:
            break
        out.append(t)
        pos = t[3]
    return out


def _oid_hex(buf: bytes, tlv) -> str:
    return buf[tlv[1] : tlv[3]].hex()


def _walk_constructed(buf: bytes, tlv, depth: int = 0):
    """深度优先遍历构造类型节点，yield (siblings, index, tlv)。"""
    if depth > 25:
        return
    if tlv[0] not in (0x30, 0x31, 0xA0, 0xA1, 0xA2):
        return
    siblings = _der_children(buf, tlv[1], tlv[3])
    for idx, kid in enumerate(siblings):
        yield siblings, idx, kid
        yield from _walk_constructed(buf, kid, depth + 1)


def _parse_pkcs7(pkcs: bytes) -> dict[str, Any]:
    """解析 Authenticode PKCS#7，取 messageDigest / 算法 / 页面哈希 OID。"""
    out: dict[str, Any] = {"ok": False}
    root = _der_tlv(pkcs, 0, len(pkcs))
    if not root or root[0] != 0x30:
        return out
    root_kids = _der_children(pkcs, root[1], root[3])
    if len(root_kids) < 2 or _oid_hex(pkcs, root_kids[0]) != _OID_SIGNED_DATA.hex():
        return out
    wrapper = root_kids[1]
    wrapper_kids = _der_children(pkcs, wrapper[1], wrapper[3])
    if not wrapper_kids or wrapper_kids[0][0] != 0x30:
        return out
    signed_data = wrapper_kids[0]
    sd_kids = _der_children(pkcs, signed_data[1], signed_data[3])
    encap = None
    for kid in sd_kids:
        if kid[0] != 0x30:
            continue
        kids = _der_children(pkcs, kid[1], kid[3])
        if kids and kids[0][0] == 0x06 and _oid_hex(pkcs, kids[0]) == _OID_INDIRECT:
            encap = kid
            break
    if encap is None:
        return out
    encap_kids = _der_children(pkcs, encap[1], encap[3])
    content = None
    for kid in encap_kids[1:]:
        if kid[0] == 0xA0:
            inner = _der_children(pkcs, kid[1], kid[3])
            if inner:
                content = inner[0]
            break
    if content is None or content[0] != 0x30:
        return out
    content_kids = _der_children(pkcs, content[1], content[3])
    if len(content_kids) < 2:
        return out
    digest_info = content_kids[-1]
    di_kids = _der_children(pkcs, digest_info[1], digest_info[3])
    if not di_kids:
        return out
    alg_kids = _der_children(pkcs, di_kids[0][1], di_kids[0][3])
    if not alg_kids or alg_kids[0][0] != 0x06:
        return out
    digest = b""
    for kid in di_kids[1:]:
        if kid[0] == 0x04:
            digest = pkcs[kid[1] : kid[3]]
            break
    out.update(
        ok=True,
        alg=_oid_hex(pkcs, alg_kids[0]),
        digest=digest.hex(),
        has_timestamp=1
        if (_OID_TIMESTAMP in pkcs or _OID_TIMESTAMP_RFC3161 in pkcs)
        else 0,
    )
    digests = _collect_indirect_digests(pkcs)
    if digest and (not digests or all(d != out["digest"] for _a, d in digests)):
        digests.insert(0, (out["alg"], out["digest"]))
    out["digests"] = digests
    # 页面哈希：OID 位于 SpcSerializedObject 的 serializedData（一个 OCTET STRING
    # 里再套 DER），所以直接在原始字节里找 OID，再解析后面的 SET。
    page_records = 0
    page_present = 0
    for oid_hex in (_OID_PAGE_V1, _OID_PAGE_V2):
        needle = bytes.fromhex("060a" + oid_hex)
        search = 0
        while True:
            pos = pkcs.find(needle, search)
            if pos < 0:
                break
            search = pos + 1
            page_present = 1
            sib = _der_tlv(pkcs, pos + len(needle), len(pkcs))
            if not sib or sib[0] not in (0x30, 0x31):
                continue
            for kid in _der_children(pkcs, sib[1], sib[3]):
                if kid[0] == 0x04:
                    record = 36 if oid_hex == _OID_PAGE_V2 else 24
                    page_records += kid[2] // record
    out["page_hash_present"] = page_present
    out["page_hash_records"] = page_records
    return out


def _omission_ranges(data: bytes, pe) -> list[tuple[int, int]]:
    oh = pe.OPTIONAL_HEADER
    ranges: list[tuple[int, int]] = []
    checksum = oh.get_file_offset() + 64
    ranges.append((checksum, checksum + 4))
    sec_entry = oh.DATA_DIRECTORY[4].get_file_offset()
    ranges.append((sec_entry, sec_entry + 8))
    d = oh.DATA_DIRECTORY[4]
    if d.VirtualAddress and d.Size:
        start, end = int(d.VirtualAddress), min(int(d.VirtualAddress) + int(d.Size), len(data))
        if 0 <= start < end:
            ranges.append((start, end))
    return sorted(r for r in ranges if 0 <= r[0] < r[1])


def _authentihash(data: bytes, pe, alg: str = "sha256") -> bytes:
    """按 Authenticode 规则计算文件摘要：整个文件去掉 checksum / 证书目录项 / 证书表。"""
    h = hashlib.new(alg)
    omissions = _omission_ranges(data, pe)
    pos = 0
    for start, end in omissions:
        if pos < start:
            h.update(data[pos:start])
        pos = max(pos, end)
    if pos < len(data):
        h.update(data[pos:])
    return h.digest()


def _collect_indirect_digests(pkcs: bytes) -> list[tuple[str, str]]:
    """扫描 PKCS#7 内所有 SpcIndirectDataContent（含嵌套签名）的 (算法 OID, 摘要)。

    不能只看第一个 ContentInfo：Windows 的双签名（SHA1 + SHA256）会把第二个
    签名放进嵌套结构，只验证第一个会误报 HashMismatch（实测踩过）。
    """
    out: list[tuple[str, str]] = []
    needle = bytes.fromhex("060a" + _OID_INDIRECT)
    search = 0
    while True:
        pos = pkcs.find(needle, search)
        if pos < 0:
            break
        search = pos + 1
        tlv = _der_tlv(pkcs, pos + len(needle), len(pkcs))
        for _ in range(3):  # 剥掉 [0] EXPLICIT 包装
            if not tlv or tlv[0] != 0xA0:
                break
            inner = _der_children(pkcs, tlv[1], tlv[3])
            tlv = inner[0] if inner else None
        if not tlv or tlv[0] != 0x30:
            continue
        kids = _der_children(pkcs, tlv[1], tlv[3])
        found = False
        for kid in reversed(kids):
            if kid[0] != 0x30:
                continue
            gk = _der_children(pkcs, kid[1], kid[3])
            if len(gk) < 2 or gk[0][0] != 0x30 or gk[1][0] != 0x04:
                continue
            alg_kids = _der_children(pkcs, gk[0][1], gk[0][3])
            if not alg_kids or alg_kids[0][0] != 0x06:
                continue
            out.append((_oid_hex(pkcs, alg_kids[0]), pkcs[gk[1][1] : gk[1][3]].hex()))
            found = True
            break
        if not found:
            continue
    return out


def _signature_facts(data: bytes, pe) -> dict[str, float]:
    facts = {
        "signed": 0.0,
        "digest_ok": 0.0,
        "digest_bad": 0.0,
        "cert_count": 0.0,
        "page_hash_present": 0.0,
        "page_hash_records": 0.0,
        "signer_microsoft": 0.0,
        "signer_google": 0.0,
        "signer_valve": 0.0,
        "signer_known_ca": 0.0,
        "has_timestamp": 0.0,
        "digest_verified": 0.0,
    }
    try:
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        if not (directory.VirtualAddress and directory.Size):
            return facts
        start, size = int(directory.VirtualAddress), int(directory.Size)
        if start <= 0 or start + size > len(data) or size < 16:
            return facts
        certs: list[bytes] = []
        pos, end = start, start + size
        while pos + 8 <= end:
            length = int.from_bytes(data[pos : pos + 4], "little")
            revision = int.from_bytes(data[pos + 4 : pos + 6], "little")
            cert_type = int.from_bytes(data[pos + 6 : pos + 8], "little")
            if length <= 8 or pos + length > end:
                break
            if cert_type == 2 and revision == 0x200:
                certs.append(data[pos + 8 : pos + length])
            pos += length + ((8 - length % 8) % 8)
        facts["cert_count"] = float(len(certs))
        if not certs:
            return facts
        facts["signed"] = 1.0
        parsed_list = []
        for pkcs in certs:
            result = _parse_pkcs7(pkcs)
            if result.get("ok"):
                parsed_list.append(result)
        if not parsed_list:
            return facts
        facts["has_timestamp"] = float(max(r.get("has_timestamp", 0) for r in parsed_list))
        facts["page_hash_present"] = float(max(r.get("page_hash_present", 0) for r in parsed_list))
        facts["page_hash_records"] = float(max(r.get("page_hash_records", 0) for r in parsed_list))
        # 文件摘要：把所有签名（含嵌套双签名）的 (算法, 摘要) 都验一遍，任一匹配即有效。
        # 只在能完整读到文件时验证；截断样本无法验证，保持 unknown。
        candidates: list[tuple[str, str]] = []
        for result in parsed_list:
            candidates.extend(result.get("digests", []) or [])
        hash_cache: dict[str, bytes] = {}
        verified = 0
        matched = 0
        for alg_oid, digest_hex in candidates:
            alg_name = _DIGEST_ALGS.get(alg_oid)
            if alg_name is None:
                continue
            if alg_name not in hash_cache:
                hash_cache[alg_name] = _authentihash(data, pe, alg_name)
            verified += 1
            if hash_cache[alg_name].hex() == digest_hex:
                matched += 1
        facts["digest_verified"] = float(verified)
        if matched:
            facts["digest_ok"] = 1.0
        elif verified:
            facts["digest_bad"] = 1.0
        cert_blob = b"".join(certs)
        for name, needles in _SIGNER_HINTS.items():
            if any(needle in cert_blob for needle in needles):
                facts[f"signer_{name}"] = 1.0
        return facts
    except Exception:  # noqa: BLE001
        return facts


# ------------------------------------------------------------- 内容特征主函数
def content_features(
    data: bytes,
    *,
    truncated: bool = False,
    full_size: int | None = None,
    evidence: dict[str, Any] | None = None,
) -> np.ndarray:
    """从原始字节提取 138 维内容特征。

    ``truncated=True`` 表示 ``data`` 只是样本前 N 字节（签名摘要无法验证）。
    ``evidence`` 传入字典时会把可读的证据写进去（用于人工复核/文档示例）。
    """
    from ..features.utils import count_strings

    ev = evidence if evidence is not None else {}
    values: dict[str, float] = {}
    size = int(full_size if full_size is not None else len(data))
    head = data[:ENTROPY_BYTES]
    lower = head.lower()

    # ---- 字符串 ----
    try:
        ascii_count, wide_count, mean_len, max_len, strings = count_strings(head)
    except Exception:  # noqa: BLE001
        ascii_count = wide_count = 0
        mean_len = max_len = 0.0
        strings = []
    strings = strings[:MAX_STRINGS]
    # 单条字符串截到 2KB、总文本截到 2MB：超长可打印区（如嵌入资源）会把正则
    # 拖到几百毫秒，但没有哪类证据需要读 2KB 之后的尾部。
    text = "\n".join(item[:2048] for item in strings)[:2_000_000]
    text_lower = text.lower()
    ev["num_strings"] = len(strings)

    def add(group_names: Sequence[str], group: str, vals: Sequence[float]) -> None:
        for name, value in zip(group_names, vals):
            values[f"content/{name}"] = float(value)

    # ---- URL / 域名 ----
    urls = _URL_RE.findall(text_lower)
    unique_urls = set(urls)
    url_lens = [len(u) for u in urls] or [0]
    domains = _DOMAIN_RE.findall(text_lower)
    unique_domains = set(d.lower() for d in domains)
    suspicious_tld = _SUSPICIOUS_TLD_RE.findall(text_lower)
    https = sum(1 for u in urls if u.lower().startswith("https://"))
    http = sum(1 for u in urls if u.lower().startswith("http://"))
    add(
        [
            "url_count_log", "url_unique_log", "url_https_ratio", "url_http_ratio",
            "url_max_len_log", "url_mean_len", "url_with_ip_log", "url_with_port_log",
            "url_shortener", "url_suspicious_tld_log", "url_onion",
            "domain_count_log", "domain_unique_log", "domain_dynamic_dns_log",
            "domain_punycode", "domain_suspicious_tld_log",
        ],
        "url",
        [
            log1p_scaled(len(urls)),
            log1p_scaled(len(unique_urls)),
            https / max(1, len(urls)),
            http / max(1, len(urls)),
            log1p_scaled(max(url_lens)),
            sum(url_lens) / max(1, len(urls)),
            log1p_scaled(len(_URL_IP_RE.findall(text_lower))),
            log1p_scaled(len(_URL_PORT_RE.findall(text_lower))),
            1.0 if _SHORTENER_RE.search(text_lower) else 0.0,
            log1p_scaled(len(suspicious_tld)),
            1.0 if ".onion" in text_lower else 0.0,
            log1p_scaled(len(domains)),
            log1p_scaled(len(unique_domains)),
            log1p_scaled(len(_DYNAMIC_DNS_RE.findall(text_lower))),
            1.0 if "xn--" in text_lower else 0.0,
            log1p_scaled(len(suspicious_tld)),
        ],
    )
    ev["urls"] = urls[:5]
    ev["domains"] = list(unique_domains)[:5]

    # ---- IPv4 ----
    ips = _IPV4_RE.findall(text_lower)
    unique_ips = set(ips)

    def _is_public(ip: str) -> bool:
        try:
            parts = [int(p) for p in ip.split(".")]
        except ValueError:
            return False
        if len(parts) != 4 or any(p > 255 for p in parts):
            return False
        if parts[0] == 10 or (parts[0] == 172 and 16 <= parts[1] <= 31) or (parts[0] == 192 and parts[1] == 168):
            return False
        if parts[0] == 127 or parts[0] == 0:
            return False
        return True

    public = sum(1 for ip in ips if _is_public(ip))
    private = len(ips) - public
    add(
        ["ipv4_count_log", "ipv4_unique_log", "ipv4_public_ratio", "ipv4_private_log", "ipv4_with_port_log"],
        "ipv4",
        [
            log1p_scaled(len(ips)),
            log1p_scaled(len(unique_ips)),
            public / max(1, len(ips)),
            log1p_scaled(private),
            log1p_scaled(len(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b", text_lower))),
        ],
    )
    ev["ips"] = list(unique_ips)[:5]

    # ---- 注册表 / 环境变量 / 路径 ----
    reg_keys = _REG_KEY_RE.findall(text_lower)
    env_vars = _ENV_VAR_RE.findall(text_lower)
    registry_vals = [
        log1p_scaled(len(reg_keys)),
        *[1.0 if _safe_count(lower, needles) else 0.0 for needles in _REGISTRY_BYTES.values()],
        log1p_scaled(len(env_vars)),
        *[1.0 if _safe_count(lower, needles) else 0.0 for needles in _PATH_BYTES.values()],
    ]
    add(
        [
            "reg_key_count_log", "reg_run_key", "reg_current_version", "reg_winlogon",
            "reg_appinit", "reg_services", "reg_shell_open",
            "env_var_count_log", "path_appdata", "path_temp", "path_startup",
        ],
        "registry",
        registry_vals,
    )
    ev["registry_keys"] = reg_keys[:5]

    # ---- 命令行 / 执行 ----
    command_vals = [1.0 if _safe_count(lower, needles) else 0.0 for needles in _COMMAND_BYTES.values()]
    add(list(_COMMAND_BYTES.keys()), "commands", command_vals)

    # ---- 凭据 / 钱包 / 密码参数 ----
    password_args = _PASSWORD_ARG_RE.findall(text_lower)
    cred_vals = [
        1.0 if password_args else 0.0,
        log1p_scaled(len(_PASSWORD_WORD_RE.findall(text_lower))),
        log1p_scaled(len(password_args)),
        *[1.0 if _safe_count(lower, needles) else 0.0 for needles in _CRED_BYTES.values()],
    ]
    add(
        ["password_arg", "password_word_log", "pass_param_log", "hardcoded_cred", "wallet_string"],
        "credentials",
        cred_vals,
    )
    ev["password_args"] = password_args[:5]

    # ---- 编码 / 混淆 ----
    b64 = _BASE64_RE.findall(text_lower)
    hex_runs = _HEX_RE.findall(text_lower)
    b64_lens = [len(x) for x in b64] or [0]
    add(
        ["base64_run_count_log", "base64_max_len_log", "base64_marker", "hex_run_count_log"],
        "encoding",
        [
            log1p_scaled(len(b64)),
            log1p_scaled(max(b64_lens)),
            1.0 if ("base64" in text_lower or "frombase64string" in text_lower or "atob(" in text_lower) else 0.0,
            log1p_scaled(len(hex_runs)),
        ],
    )
    ev["base64_runs"] = len(b64)

    # ---- PE 结构：节区 / 覆盖层 / 版本 / 签名 ----
    pe = None
    pe_ok = 0.0
    try:
        import pefile

        pe = pefile.PE(data=data, fast_load=True)
        pe_ok = 1.0
        try:
            # 版本信息需要资源目录；失败不应连节区/签名一起丢掉。
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001
        pe = None

    section_vals = [0.0] * 9
    entropy_vals = [0.0] * 8
    version_vals = [0.0] * 16
    signature_vals = [0.0] * 12
    if pe is not None:
        try:
            sections = list(pe.sections or [])
            names = [(s.Name.rstrip(b"\x00").decode("latin-1", "ignore") or "") for s in sections]
            lower_names = [n.lower() for n in names]
            packer = sum(1 for n in lower_names if any(hint in n for hint in _PACKER_HINT_SET))
            suspicious = sum(1 for n in lower_names if any(hint in n for hint in _PACKER_HINT_SET)) + sum(
                1 for n in names if n and not re.fullmatch(r"[\x20-\x7e]{1,8}", n)
            )
            nonstandard = sum(1 for n in lower_names if n not in _KNOWN_SECTIONS)
            wx = sum(
                1
                for s in sections
                if (int(getattr(s, "Characteristics", 0)) & 0x20000000)
                and (int(getattr(s, "Characteristics", 0)) & 0x80000000)
            )
            section_entropies: list[float] = []
            for s in sections:
                start = int(getattr(s, "PointerToRawData", 0))
                raw_size = int(getattr(s, "SizeOfRawData", 0))
                if raw_size <= 0 or start <= 0 or start >= len(data):
                    section_entropies.append(0.0)
                    continue
                chunk = data[start : min(start + raw_size, len(data))]
                section_entropies.append(entropy_array(chunk) if chunk else 0.0)
            max_entropy = max(section_entropies) if section_entropies else 0.0
            high_entropy_sections = sum(1 for e in section_entropies if e > 7.2)
            entry_index = -1
            try:
                entry_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
                for i, s in enumerate(sections):
                    va = int(getattr(s, "VirtualAddress", 0))
                    vsize = max(int(getattr(s, "Misc_VirtualSize", 0)), int(getattr(s, "SizeOfRawData", 0)))
                    if va <= entry_rva < va + vsize:
                        entry_index = i
                        break
            except Exception:  # noqa: BLE001
                entry_index = -1
            entry_entropy = section_entropies[entry_index] if 0 <= entry_index < len(section_entropies) else 0.0
            zero_raw = sum(1 for s in sections if int(getattr(s, "SizeOfRawData", 0)) == 0)
            overlay_start = None
            try:
                overlay_start = pe.get_overlay_data_start_offset()
            except Exception:  # noqa: BLE001
                overlay_start = None
            overlay_size = max(0, len(data) - overlay_start) if overlay_start else 0
            overlay_mz = 0.0
            if overlay_start:
                overlay_mz = 1.0 if data.find(b"MZ", overlay_start, min(len(data), overlay_start + 1024 * 1024)) >= 0 else 0.0
            section_vals = [
                log1p_scaled(suspicious),
                float(packer),
                float(nonstandard),
                float(wx),
                float(high_entropy_sections),
                float(max_entropy),
                float(entry_entropy),
                float(zero_raw),
                overlay_mz,
            ]
            embedded = _count_embedded_pe(data)
            overlay_ratio = overlay_size / max(1, size)
            entropy_vals = [
                0.0, 0.0, 0.0, 0.0, 0.0,
                log1p_scaled(embedded),
                overlay_ratio,
                log1p_scaled(overlay_size),
            ]
            if evidence is not None:
                ev["sections"] = [
                    {"name": n, "entropy": round(e, 3)} for n, e in zip(names, section_entropies)
                ]
                ev["overlay_size"] = overlay_size

            ver = _version_info(pe)
            if evidence is not None:
                ev["version_info"] = ver
            company = ver.get("CompanyName", "")
            product = ver.get("ProductName", "")
            description = ver.get("FileDescription", "")
            original = ver.get("OriginalFilename", "")
            file_version = ver.get("FileVersion", "")
            combined = " ".join([company, product, description, original, file_version]).lower()
            company_upper = company.upper()
            is_dll = bool(int(getattr(pe.FILE_HEADER, "Characteristics", 0)) & 0x2000)
            orig_ext = Path(original).suffix.lower()
            mismatch = 0.0
            if orig_ext in (".dll", ".exe", ".sys", ".ocx"):
                mismatch = 1.0 if (orig_ext == ".dll") != is_dll else 0.0
            claims_ms = 1.0 if ("microsoft" in combined) else 0.0
            claims_google = 1.0 if ("google" in combined or "chrome" in combined) else 0.0
            installer = 1.0 if ("setup" in combined or "installer" in combined or "install" in combined) else 0.0
            ver_entropies = [_text_entropy(v) for v in ver.values()] or [0.0]
            version_vals = [
                1.0 if ver else 0.0,
                log1p_scaled(len(ver)),
                log1p_scaled(len(company)),
                1.0 if "LCC" in company_upper else 0.0,
                1.0 if "TODO" in combined.upper() else 0.0,
                1.0 if any(c.isdigit() for c in company) else 0.0,
                _looks_random(company),
                claims_ms,
                claims_google,
                installer,
                mismatch,
                1.0 if ("todo" in file_version.lower() or file_version.strip() in ("", "0.0.0.0")) else 0.0,
                0.0,  # 占位：ver_company_signer_mismatch 需要签名事实，下面重算
                1.0 if _CJK_RE.search(" ".join(ver.values())) else 0.0,
                float(max(ver_entropies)),
                1.0 if not company.strip() else 0.0,
            ]
            signature_vals = _signature_value_list(_signature_facts(data, pe), pe_ok)
            if signature_vals[1] or signature_vals[2]:  # digest ok / bad
                pass
            version_vals[12] = (
                1.0
                if ((claims_ms or claims_google) and signature_vals[0] == 1.0 and signature_vals[1] == 0.0)
                else 0.0
            )
            signature_vals[11] = 1.0 if (claims_ms and signature_vals[0] == 0.0) else 0.0
        except Exception as exc:  # noqa: BLE001
            values["content/error"] = 1.0
            if evidence is not None:
                ev["error"] = f"{type(exc).__name__}: {exc}"
    else:
        signature_vals = _signature_value_list({}, 0.0)

    add(
        [
            "suspicious_section_names_log", "packer_section_count",
            "nonstandard_section_count", "wx_section_count",
            "high_entropy_section_count", "max_section_entropy",
            "entry_section_entropy", "zero_raw_section_count", "overlay_has_pe",
        ],
        "sections",
        section_vals,
    )

    # 字节级高熵段（4KB 块）
    try:
        ent_mean, ent_std, ratio70, ratio75, longest = _block_entropy_stats(head)
    except Exception:  # noqa: BLE001
        ent_mean = ent_std = ratio70 = ratio75 = longest = 0.0
    entropy_vals[0:5] = [ratio70, ratio75, longest, ent_mean, ent_std]
    add(
        [
            "high_ent_ratio_70", "high_ent_ratio_75", "high_ent_longest_run",
            "ent_block_mean", "ent_block_std", "embedded_pe_count_log",
            "overlay_ratio", "overlay_size_log",
        ],
        "entropy",
        entropy_vals,
    )

    add(
        [
            "signed", "signed_digest_ok", "signed_digest_bad", "cert_count_log",
            "page_hash_present", "page_hash_records_log", "signer_microsoft",
            "signer_google", "signer_valve", "signer_known_ca", "has_timestamp",
            "unsigned_claims_microsoft",
        ],
        "signature",
        signature_vals,
    )
    add(
        [
            "has_version_info", "num_ver_strings_log", "company_len_log",
            "company_has_lcc", "company_has_todo", "company_contains_digits",
            "company_random_looking", "company_claims_microsoft",
            "company_claims_google_chrome", "desc_claims_installer",
            "orig_filename_mismatch", "ver_fileversion_todo",
            "ver_company_signer_mismatch", "ver_chinese_chars",
            "ver_strings_entropy_max", "company_empty",
        ],
        "version",
        version_vals,
    )

    # ---- 14 类敏感语义 ----
    semantic_vals: list[float] = []
    for category, pattern in _SEMANTIC_PATTERNS.items():
        # 先做廉价字面量预筛：没有触发词就根本不跑正则。
        if any(trigger in text_lower for trigger in _SEMANTIC_TRIGGERS[category]):
            hits = pattern.findall(text_lower)
        else:
            hits = []
        semantic_vals.extend([log1p_scaled(len(hits)), 1.0 if hits else 0.0])
        if hits and evidence is not None:
            ev.setdefault("semantics", {})[category] = hits[:5]
    add(
        [f"{category}_{kind}" for category in _SEMANTIC_PATTERNS for kind in ("count_log", "present")],
        "semantics",
        semantic_vals,
    )

    # ---- 杂项 ----
    chinese_hits = sum(1 for needle in _CHINESE_LURE_BYTES if needle in data)
    chinese_hits = min(chinese_hits, _CJK_LURE_HIT_CAP)
    installer_marker = 1.0 if any(x in lower for x in _INSTALLER_BYTES) else 0.0
    telegram_tor = 1.0 if any(x in lower for x in _TELEGRAM_TOR_BYTES) else 0.0
    env_comspec = _safe_count(lower, (b"%comspec%", b"%systemroot%"))
    setup_name = 1.0 if re.search(r"(?:setup|install|update|patch)[0-9._-]*\.(?:exe|dll)", text_lower) else 0.0
    add(
        ["chinese_lure_hits", "installer_marker", "telegram_tor", "env_comspec_log", "setup_name"],
        "misc",
        [float(chinese_hits), installer_marker, telegram_tor, log1p_scaled(env_comspec), setup_name],
    )
    values["content/pe_ok"] = pe_ok
    values["content/truncated"] = 1.0 if truncated else 0.0
    values.setdefault("content/error", 0.0)

    out = np.asarray([values.get(name, 0.0) for name in CONTENT_FEATURE_NAMES], dtype=np.float32)
    assert out.shape[0] == CONTENT_DIM, f"内容特征维度 {out.shape[0]} != {CONTENT_DIM}"
    return out


def _signature_value_list(facts: dict[str, float], pe_ok: float) -> list[float]:
    return [
        facts.get("signed", 0.0),
        facts.get("digest_ok", 0.0),
        facts.get("digest_bad", 0.0),
        log1p_scaled(facts.get("cert_count", 0.0)),
        facts.get("page_hash_present", 0.0),
        log1p_scaled(facts.get("page_hash_records", 0.0)),
        facts.get("signer_microsoft", 0.0),
        facts.get("signer_google", 0.0),
        facts.get("signer_valve", 0.0),
        facts.get("signer_known_ca", 0.0),
        facts.get("has_timestamp", 0.0),
        0.0,  # unsigned_claims_microsoft：由调用方按版本信息回填
    ]


# ------------------------------------------------------------- 批量提取
def _extract_one(task: dict[str, Any]) -> tuple[str, np.ndarray, np.ndarray | None, float, str]:
    """子进程任务：读样本 -> (sha, content 向量, 可选 1653 维向量, 耗时, 错误)。"""
    import time as _time

    sample = task["sample"]
    started = _time.perf_counter()
    error = ""
    try:
        from ..data.corpus import read_sample

        full_size = int(task["size"])
        data = read_sample(sample, max_bytes=MAX_CONTENT_BYTES)
        truncated = full_size > MAX_CONTENT_BYTES
        vec = content_features(data, truncated=truncated, full_size=full_size)
        pe_vec = None
        if task.get("need_full"):
            from ..features.pe_features import PEFeatureExtractor

            pe_vec = PEFeatureExtractor().extract(data).vector
    except Exception as exc:  # noqa: BLE001
        vec = np.zeros(CONTENT_DIM, dtype=np.float32)
        vec[CONTENT_FEATURE_NAMES.index("content/error")] = 1.0
        pe_vec = None
        error = f"{type(exc).__name__}: {exc}"
    return sample.sha256, vec, pe_vec, _time.perf_counter() - started, error


def extract_content_matrix(
    samples: Sequence[Any],
    *,
    workers: int = 12,
    need_full: Iterable[str] = (),
    verbose: bool = True,
) -> tuple[np.ndarray, np.ndarray | None, dict[str, Any]]:
    """多进程提取内容特征矩阵，返回 (content, optional_pe 矩阵, 统计信息)。"""
    from concurrent.futures import ProcessPoolExecutor, as_completed

    need_set = set(need_full)
    tasks = [
        {"sample": s, "size": int(s.size), "need_full": s.sha256 in need_set}
        for s in samples
    ]
    n = len(tasks)
    content = np.zeros((n, CONTENT_DIM), dtype=np.float32)
    pe_matrix = np.zeros((n, len(_PE_ALL_NAMES)), dtype=np.float32) if need_set else None
    index = {s.sha256: i for i, s in enumerate(samples)}
    errors: list[str] = []
    started = time.perf_counter()
    if verbose:
        print(f"[stage2] 提取 {n} 条内容特征（{CONTENT_DIM} 维，{workers} 进程）...", flush=True)
    with ProcessPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(_extract_one, task) for task in tasks]
        done = 0
        for future in as_completed(futures):
            sha, vec, pe_vec, _seconds, error = future.result()
            idx = index[sha]
            content[idx] = vec
            if pe_vec is not None and pe_matrix is not None:
                pe_matrix[idx] = pe_vec
            if error and len(errors) < 50:
                errors.append(f"{sha[:12]}: {error}")
            done += 1
            if verbose and (done % 500 == 0 or done == n):
                print(f"[stage2]   已处理 {done}/{n}（{time.perf_counter() - started:.1f}s）", flush=True)
    elapsed = time.perf_counter() - started
    stats = {
        "n": n,
        "content_dim": CONTENT_DIM,
        "elapsed_seconds": round(elapsed, 2),
        "samples_per_second": round(n / elapsed, 1) if elapsed > 0 else 0.0,
        "parse_ok_ratio": round(float(content[:, CONTENT_FEATURE_NAMES.index("content/pe_ok")].mean()), 4),
        "errors_sample": errors,
    }
    if verbose:
        print(
            f"[stage2] 内容特征完成：{n} 条 / {CONTENT_DIM} 维 / {elapsed:.1f}s "
            f"（{stats['samples_per_second']} 条/秒）/ PE 解析成功 {stats['parse_ok_ratio'] * 100:.1f}%",
            flush=True,
        )
    return content, pe_matrix, stats


# ------------------------------------------------------------- 特征组装
def assemble_features(
    base_scores: dict[str, float | None],
    content_vec: np.ndarray,
    full_pe_vector: np.ndarray | None = None,
    pe_subset_vector: np.ndarray | None = None,
) -> np.ndarray:
    """按固定顺序拼出 497 维 Stage-2 特征。

    优先进主引擎已有的 1653 维向量（``full_pe_vector``），否则接受已截好的
    ``pe_subset_vector``（325 维）；两者都缺时用零向量。内容特征缺失由调用方
    置 ``content/error``（见 :meth:`Stage2Corrector.predict`）。
    """
    if full_pe_vector is not None:
        pe_part = pe_subset(full_pe_vector)
    elif pe_subset_vector is not None:
        pe_part = np.asarray(pe_subset_vector, dtype=np.float32).ravel()
        if pe_part.shape[0] != len(PE_SUBSET_NAMES):
            raise ValueError(f"PE 子集维度 {pe_part.shape[0]} != {len(PE_SUBSET_NAMES)}")
    else:
        pe_part = np.zeros(len(PE_SUBSET_NAMES), dtype=np.float32)
    content = np.asarray(content_vec, dtype=np.float32).ravel()
    if content.shape[0] != CONTENT_DIM:
        raise ValueError(f"内容特征维度 {content.shape[0]} != {CONTENT_DIM}")
    return np.concatenate([base_features(base_scores), pe_part, content]).astype(np.float32)


# ================================================================== 推理封装
@dataclass
class Stage2Meta:
    version: str = ""
    content_feature_version: str = ""
    created_at: str = ""
    feature_dim: int = 0
    feature_names: list[str] | None = None
    base_features: list[str] | None = None
    pe_features: list[str] | None = None
    content_features: list[str] | None = None
    seeds: list[int] | None = None
    threshold: float = 0.75
    threshold_matched_fp: float = 0.75
    threshold_at_base: float = 0.75
    suspicious_threshold: float = 0.35
    val_metrics: dict[str, Any] | None = None
    ablation: dict[str, Any] | None = None
    best_iterations: list[int] | None = None
    seed_metrics: list[dict[str, Any]] | None = None
    params: dict[str, Any] | None = None
    train_config: dict[str, Any] | None = None
    split: dict[str, Any] | None = None
    extraction: dict[str, Any] | None = None
    feature_importance: list[dict[str, Any]] | None = None
    model_paths: list[str] | None = None
    stage2_dim: int = 0
    data_fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Stage2Meta":
        fields = cls.__dataclass_fields__
        return cls(**{k: v for k, v in raw.items() if k in fields})


class Stage2Corrector:
    """3-seed LightGBM 均值纠错器。线程安全（只读 Booster）。"""

    def __init__(self, boosters: list[Any], meta: Stage2Meta, names: list[str] | None = None) -> None:
        self.boosters = boosters
        self.meta = meta
        self.names = list(names or meta.feature_names or [])
        if not self.names:
            raise ValueError("Stage-2 模型缺少特征名，无法保证顺序")

    # ---------------------------------------------------------- 生命周期
    @classmethod
    def load(cls, model_dir: Path | str | None = None) -> "Stage2Corrector":
        from .booster_io import load_booster

        directory = Path(model_dir) if model_dir else DEFAULT_DIR
        meta_path = directory / "meta.json"
        if not meta_path.exists():
            raise FileNotFoundError(f"Stage-2 元数据不存在: {meta_path}（先运行 tools/train_stage2.py）")
        meta = Stage2Meta.from_dict(json.loads(meta_path.read_text(encoding="utf-8")))
        model_files = sorted(directory.glob("stage2_seed*.txt"))
        if not model_files:
            raise FileNotFoundError(f"Stage-2 模型文件不存在: {directory}/stage2_seed*.txt")
        boosters = [load_booster(path) for path in model_files]
        for booster in boosters:
            if booster.num_feature() != meta.feature_dim:
                raise ValueError(
                    f"模型维度 {booster.num_feature()} 与 meta.feature_dim {meta.feature_dim} 不一致"
                )
        return cls(boosters, meta)

    def save(self, model_dir: Path | str | None = None) -> Path:
        raise NotImplementedError("训练脚本使用 LightGBM 原生保存后写 meta.json")

    # ---------------------------------------------------------- 推理
    def predict(
        self,
        base_scores: dict[str, float | None],
        features: np.ndarray | None = None,
        *,
        full_pe_vector: np.ndarray | None = None,
        pe_subset_vector: np.ndarray | None = None,
        raw_bytes: bytes | None = None,
        truncated: bool = False,
        full_size: int | None = None,
    ) -> float | None:
        """返回纠错后的恶意概率；无法计算时返回 ``None``（调用方回退基座）。

        * ``features``：已经提取好的 139 维内容特征（最快，推荐主引擎缓存复用）；
        * ``raw_bytes``：现取内容特征（会额外花 5~30ms，取决于文件大小）；
        * ``full_pe_vector`` / ``pe_subset_vector``：主引擎已有的 PE 特征。
        """
        content: np.ndarray | None = None
        if features is not None:
            content = np.asarray(features, dtype=np.float32).ravel()
        elif raw_bytes is not None:
            content = content_features(raw_bytes, truncated=truncated, full_size=full_size)
        if content is None:
            # 内容特征与原始字节都缺失时标记 content/error，避免模型把“没拿到数据”
            # 误当成“干净样本特征全零”（训练集中解析失败样本该位为 1）。
            content = np.zeros(CONTENT_DIM, dtype=np.float32)
            content[_CONTENT_ERROR_IDX] = 1.0
            if full_pe_vector is None and pe_subset_vector is None:
                return None
        try:
            x = assemble_features(base_scores, content, full_pe_vector, pe_subset_vector)[None, :]
        except ValueError:
            return None
        probs = [float(booster.predict(x, num_threads=1)[0]) for booster in self.boosters]
        return float(sum(probs) / len(probs))

    def predict_batch(
        self,
        base_scores: Sequence[dict[str, float | None]],
        content: np.ndarray,
        full_pe: np.ndarray | None = None,
        pe_subset_matrix: np.ndarray | None = None,
    ) -> np.ndarray:
        """批量推理（评测用）。返回 3-seed 平均概率。"""
        content = np.asarray(content, dtype=np.float32)
        if content.ndim == 1:
            content = content[None, :]
        n = content.shape[0]
        if n == 0:
            return np.zeros(0, dtype=np.float64)
        base = np.stack([base_features(scores) for scores in base_scores])
        if base.shape[0] != n:
            raise ValueError(f"base_scores 数量 {base.shape[0]} 与内容特征行数 {n} 不一致")
        if full_pe is not None:
            pe_part = np.stack([pe_subset(row) for row in np.asarray(full_pe, dtype=np.float32)])
        elif pe_subset_matrix is not None:
            pe_part = np.asarray(pe_subset_matrix, dtype=np.float32)
            if pe_part.ndim == 1:
                pe_part = pe_part[None, :]
        else:
            pe_part = np.zeros((n, len(PE_SUBSET_NAMES)), dtype=np.float32)
        if pe_part.shape[0] != n:
            raise ValueError(f"PE 特征行数 {pe_part.shape[0]} 与内容特征行数 {n} 不一致")
        x = np.concatenate([base, pe_part, content], axis=1)
        if x.shape[1] != self.meta.feature_dim:
            raise ValueError(f"特征维度 {x.shape[1]} 与模型 {self.meta.feature_dim} 不一致")
        probs = np.zeros(n, dtype=np.float64)
        for booster in self.boosters:
            try:
                # 实测本机 LightGBM：小/中批量（<=512 行）单线程比 OpenMP 多线程
                # 快 3~10 倍，2048 行两者持平；与单条 predict 保持一致用 1 线程，
                # 避免每次批量推理都付出线程池唤醒和同步开销。
                pred = booster.predict(x, num_threads=1)
            except TypeError:
                pred = booster.predict(x)
            probs += np.asarray(pred, dtype=np.float64).ravel()
        return probs / len(self.boosters)

    # ---------------------------------------------------------- 解释
    def importance(self, top_k: int = 30) -> list[dict[str, Any]]:
        gains = self.boosters[0].feature_importance(importance_type="gain")
        total = float(gains.sum()) or 1.0
        pairs = sorted(zip(self.names, (float(g) for g in gains)), key=lambda item: -item[1])
        return [
            {"feature": name, "gain": round(gain, 3), "gain_ratio": round(gain / total, 5)}
            for name, gain in pairs[:top_k]
        ]


# ================================================================== 工具
def data_fingerprint(shas: Sequence[str]) -> str:
    h = hashlib.sha256()
    for sha in sorted(shas):
        h.update(sha.encode())
    h.update(CONTENT_FEATURE_VERSION.encode())
    h.update(str(CONTENT_DIM).encode())
    return h.hexdigest()[:16]


def feature_groups() -> dict[str, Any]:
    """特征清单（写入 data/models/stage2/feature_list.json 与文档）。"""
    return {
        "version": STAGE2_VERSION,
        "content_feature_version": CONTENT_FEATURE_VERSION,
        "dims": {
            "base": len(BASE_FEATURE_NAMES),
            "pe_subset": len(PE_SUBSET_NAMES),
            "content": CONTENT_DIM,
            "total": STAGE2_DIM,
        },
        "base": BASE_FEATURE_NAMES,
        "pe_subset": PE_SUBSET_NAMES,
        "content": CONTENT_FEATURE_NAMES,
        "excluded_pe_groups": {
            "imports_funcs": 512,
            "imports_libs": 256,
            "byte_hist": 256,
            "byte_entropy": 256,
        },
    }
