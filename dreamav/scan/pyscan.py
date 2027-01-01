"""安装包内层「非 PE 代码」静态检查：Python 字节码（pyc / PYZ）、脚本、配置文本。

为什么需要它：PyInstaller 型恶意样本（AsyncRAT-Python、CoinMiner、RAT/Stealer 等）
真正的逻辑在 ``PYZ.pyz`` / ``*.pyc`` / 启动脚本里，PE 内层通常是干净的解释器与
依赖库。只扫内层 PE 会把这些样本漏掉（实测 8 个 MalwareBazaar PyInstaller 样本里
5 个被判 clean）。这里做的是**高信号静态启发式**，不是语义执行：

* 只读字节，不 ``marshal.loads`` 不可信代码对象、不执行任何 Python；
* PYZ 按官方格式解析（``PYZ\\0`` + pyc magic + TOC 偏移，TOC 是 marshal 的
  ``(name, (flag, pos, len))`` 列表），逐个模块 zlib 解压后抽字符串；
* 规则分三档：高信号字符串（凭据/钱包/键盘/注入/加密勒索/远控）、高信号模块
  （pynput/pyautogui/pyperclip/wmi/browser_cookie3…）、加固特征（PyArmor）；
* 白样本里常见的 ``clipboard``/``screenshot``/``ImageGrab``/``GetAsyncKeyState``/
  ``decrypt``/``appdata`` 故意**不**算高信号——实测这些在正常办公/录屏应用里大量
  出现（NEWclock 白包全中），算进去会把白安装包误报。

输出 ``ScriptScanResult``：``verdict`` 为 malicious / suspicious / clean / skip，
并带命中证据（字符串、模块、是否加固），供引擎汇总。
"""
from __future__ import annotations

import re
import struct
import threading
import zlib
from dataclasses import dataclass, field
from typing import Any

PRINTABLE = re.compile(rb"[ -~]{5,}")
PYZ_MAGIC = b"PYZ\x00"
PYC_CODE_PREFIX = b"\xe3"  # marshal TYPE_CODE

# 高信号字符串：只收录「正常软件极少原生出现」的行为标记。
HIGH_STRINGS: tuple[bytes, ...] = (
    b"login data", b"cookies.sqlite", b"local state", b"wallet.dat",
    b"browser_cookie3", b"stratum+tcp", b"xmrig", b"monero", b"minerd",
    b"-encodedcommand", b"frombase64string", b"invoke-webrequest", b"downloadstring",
    b"setwindowshookex", b"lsass", b"sekurlsa", b"mimikatz", b"amsi",
    b"virtualalloc", b"createremotethread", b"writeprocessmemory",
    b"discord.com/api/webhooks", b"api.telegram.org",
    b"schtasks /create", b"your files", b"ransom", b"exfil", b"stealer",
    b"cobaltstrike", b"meterpreter", b"asyncrat", b"njrat", b"quasarrat",
)
# JS/HTA/WSF 专用高信号：正常 JS 打包产物不会同时出现这些「Windows 脚本宿主 +
# ActiveX + 下载/执行链」组合（单看 eval/fromCharCode 会误伤 React/Vite bundle）。
JS_HIGH_STRINGS: tuple[bytes, ...] = (
    b"wscript.shell", b"wscript.createobject", b"wscript.network",
    b"msxml2.xmlhttp", b"microsoft.xmlhttp", b"adodb.stream", b"shell.application",
    b"scripting.filesystemobject",
    b"eval(function(", b"fromcharcode", b"powershell", b"-encodedcommand",
    b"cmd.exe /c", b"mshta", b"certutil -urlcache", b"schtasks /create",
    b"regsvr32", b"rundll32", b"vssadmin delete", b"bcdedit", b"wevtutil cl",
    b"child_process", b"spawn(",
)
# 浏览器 polyfill 会 new ActiveXObject("htmlfile")；只有这些 ProgID 才代表
# Windows 脚本宿主/文件系统能力。
JS_WSH_MARKERS: tuple[bytes, ...] = (
    b"wscript.shell", b"wscript.createobject", b"wscript.network",
    b"shell.application", b"scripting.filesystemobject", b"adodb.stream",
)
JS_NODE_MARKERS: tuple[bytes, ...] = (b"child_process", b"cmd.exe /c", b"spawn(")
JS_SUFFIXES = {".js", ".jse", ".hta", ".wsf"}
# 单独出现即可疑的高特异标记；fromcharcode / eval(function( 这类在正常 JS bundle 里
# 很常见（React/Vite 产物），只能作为辅助证据，不能单独定罪。
JS_SINGLE_SUSPICIOUS = frozenset({
    "wscript.shell", "wscript.createobject", "wscript.network", "msxml2.xmlhttp",
    "microsoft.xmlhttp", "adodb.stream", "shell.application",
    "scripting.filesystemobject", "powershell", "-encodedcommand",
    "certutil -urlcache", "schtasks /create", "mshta", "regsvr32", "rundll32",
    "vssadmin delete", "bcdedit", "wevtutil cl", "child_process",
})
# 高信号模块（PYZ 顶层模块名）：正常生产力应用很少同时/单独打包这些。
HIGH_MODULES: frozenset[str] = frozenset({
    "pynput", "pyautogui", "pyperclip", "pygetwindow", "browser_cookie3",
    "wmi", "win32clipboard", "keyboard", "mss", "discord_webhook",
    "telegram", "telegram_send", "socketio", "pyWinhook",
})
# PyArmor / 自研加固启动器：不直接定罪，但属于「看不清内容」的可疑信号。
# 只认这两个高特异性名字（去掉 PyInstaller 的 0001_ 序号前缀后比较），
# 不用通用 "launcher"/"loader" 以免误伤正常引导脚本。
PROTECTED_LAUNCHERS = {"protected_launcher", "obfc"}
PROTECT_STRINGS: tuple[bytes, ...] = (b"pyarmor", b"pytransform", b"__pyarmor__", b"pyarmor_runtime")
SCRIPT_SUFFIXES = {
    ".py", ".pyc", ".pyz", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe",
    ".js", ".jse", ".hta", ".wsf", ".sh", ".pl", ".rb",
}
MAX_SCAN_BYTES = 128 * 1024 * 1024
MAX_TEXT_CHARS = 2_000_000
MAX_PYZ_MODULES = 5000
# 安装包里的数据/配置文件：字符串里出现 invoke-webrequest 等词很常见
# （WiX custom action XML、配置文件示例），不能按脚本链定罪。
_DATA_SUFFIXES = (
    ".xml", ".xsd", ".xsl", ".xslt", ".wxs", ".wxi", ".config", ".json",
    ".ini", ".inf", ".txt", ".csv", ".md", ".yaml", ".yml", ".resx",
    ".manifest", ".properties", ".toml",
)


def _entry_stem(name: str) -> str:
    """取条目基名并去掉 PyInstaller 的 0001_ 前缀，用于加固启动器识别。"""
    base = name.rsplit(":", 1)[-1].replace("\\", "/").rsplit("/", 1)[-1].lower()
    return re.sub(r"^\d+_", "", base)


@dataclass
class ScriptScanResult:
    attempted: bool = False
    kind: str = ""            # pyz / pyc / script / text / binary
    verdict: str = "skip"     # malicious / suspicious / clean / skip
    score: float = 0.0
    protected: bool = False
    high_strings: list[str] = field(default_factory=list)
    high_modules: list[str] = field(default_factory=list)
    js_strings: list[str] = field(default_factory=list)
    modules_seen: int = 0
    code_bytes: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "verdict": self.verdict,
            "score": round(float(self.score), 4),
            "protected": bool(self.protected),
            "high_strings": self.high_strings[:12],
            "high_modules": self.high_modules[:12],
            "js_strings": self.js_strings[:12],
            "modules_seen": self.modules_seen,
            "code_bytes": self.code_bytes,
            "notes": self.notes[:6],
        }


def _strings(blob: bytes, limit: int = MAX_TEXT_CHARS) -> bytes:
    """抽可打印字符串（ASCII 与 UTF-16LE），拼成小写文本用于规则匹配。"""
    parts: list[bytes] = []
    size = 0
    for match in PRINTABLE.finditer(blob):
        parts.append(match.group().lower())
        size += len(match.group())
        if size >= limit:
            break
    if size < limit and b"\x00" in blob:
        for match in re.finditer(rb"(?:[ -~]\x00){6,}", blob):
            parts.append(match.group().decode("utf-16-le", "ignore").lower().encode("utf-8", "ignore"))
            size += len(match.group())
            if size >= limit:
                break
    return b"\n".join(parts)


def _finish(result: ScriptScanResult) -> ScriptScanResult:
    strings = len(result.high_strings)
    modules = len(result.high_modules)
    if modules >= 2 or strings >= 3 or (strings >= 2 and modules >= 1):
        result.verdict = "malicious"
        result.score = 0.94
    elif strings >= 1 or modules >= 1:
        result.verdict = "suspicious"
        result.score = 0.5
    elif result.protected:
        result.verdict = "suspicious"
        result.score = 0.45
        result.notes.append("Python 载荷被 PyArmor/加固启动器保护，静态看不清逻辑")
    else:
        result.verdict = "clean"
        result.score = 0.0
    return result


# 内层脚本/PYZ 模块可能成百上千：HIGH_STRINGS/JS_HIGH_STRINGS 的边界正则逐条
# re.search 每次都会重复构造 pattern。Anvil-SAMS 字面量后端一次扫描拿到全部候选，
# 再用两条字节边界判断复现 `(?<![a-z0-9])marker(?![a-z0-9])` 语义。
_SAMS_MARKER_LOCK = threading.Lock()
_SAMS_MARKER_CACHE: dict[tuple[int, tuple[bytes, ...]], Any] = {}
_SAMS_MARKER_CAPACITY = 2048
_SAMS_MARKER_RETRY_CAP = 65536


def _sams_boundary_matches(markers: tuple[bytes, ...], text: bytes) -> list[str] | None:
    """SAMS 一次匹配 + 边界校验；返回按 markers 原顺序排列的命中字符串。

    返回 None 表示应回退旧正则循环（SAMS 不可用、异常、命中被容量截断）。
    """
    try:
        from . import sams as sams_mod

        if not sams_mod.available():
            return None
        generation = sams_mod.backend_generation()
        key = (generation, markers)
        matcher = _SAMS_MARKER_CACHE.get(key)
        if matcher is None:
            with _SAMS_MARKER_LOCK:
                matcher = _SAMS_MARKER_CACHE.get(key)
                if matcher is None:
                    patterns = [(idx, marker) for idx, marker in enumerate(markers)]
                    matcher = sams_mod.LiteralMatcher(patterns)
                    _SAMS_MARKER_CACHE[key] = matcher
        matches, total = matcher.search(text, capacity=_SAMS_MARKER_CAPACITY)
        if total > len(matches):
            if total > _SAMS_MARKER_RETRY_CAP:
                return None
            matches, total = matcher.search(text, capacity=total)
            if total > len(matches):
                return None
        hit_ids: set[int] = set()
        n = len(text)
        count = len(markers)
        for pid, start in matches:
            if not 0 <= pid < count:
                return None
            end = start + len(markers[pid])
            if start > 0:
                before = text[start - 1]
                if 48 <= before <= 57 or 97 <= before <= 122:
                    continue
            if end < n:
                after = text[end]
                if 48 <= after <= 57 or 97 <= after <= 122:
                    continue
            hit_ids.add(pid)
        return [marker.decode("latin1", "replace") for idx, marker in enumerate(markers)
                if idx in hit_ids]
    except Exception:  # noqa: BLE001 - 原生后端失败不影响旧路径
        return None


def _apply_js(result: ScriptScanResult, text: bytes) -> None:
    """JS/HTA/WSF 专用组合信号：Windows 脚本宿主 + ActiveX + 下载/执行链。"""
    matched = _sams_boundary_matches(JS_HIGH_STRINGS, text)
    if matched is not None:
        for shown in matched:
            if shown not in result.js_strings:
                result.js_strings.append(shown)
        return
    for marker in JS_HIGH_STRINGS:
        pattern = (rb"(?<![a-z0-9])" + re.escape(marker) + rb"(?![a-z0-9])")
        if re.search(pattern, text):
            shown = marker.decode("latin1", "replace")
            if shown not in result.js_strings:
                result.js_strings.append(shown)


def _finish_js(result: ScriptScanResult) -> ScriptScanResult:
    js = len(result.js_strings)
    other = len(result.high_strings)
    single = any(marker in JS_SINGLE_SUSPICIOUS for marker in result.js_strings)
    if js >= 3 or (js >= 2 and other >= 1) or other >= 3:
        result.verdict = "malicious"
        result.score = 0.9
    elif js >= 2 or (js >= 1 and single) or other >= 1:
        result.verdict = "suspicious"
        result.score = 0.5
    elif result.protected:
        result.verdict = "suspicious"
        result.score = 0.45
        result.notes.append("脚本被加固保护，静态看不清逻辑")
    else:
        result.verdict = "clean"
        result.score = 0.0
    return result


def _apply_strings(result: ScriptScanResult, text: bytes) -> None:
    matched = _sams_boundary_matches(HIGH_STRINGS, text)
    if matched is not None:
        for shown in matched:
            if shown not in result.high_strings:
                result.high_strings.append(shown)
    else:
        for marker in HIGH_STRINGS:
            # 边界匹配：避免 "amsi" 命中 certifi 的 cacert.pem base64 里（实测误报）
            pattern = (rb"(?<![a-z0-9])" + re.escape(marker) + rb"(?![a-z0-9])")
            if re.search(pattern, text):
                shown = marker.decode("latin1", "replace")
                if shown not in result.high_strings:
                    result.high_strings.append(shown)
    if not result.protected:
        result.protected = any(marker in text for marker in PROTECT_STRINGS)


def _discover_modules(result: ScriptScanResult, names: list[str]) -> None:
    tops = {name.split(".", 1)[0] for name in names}
    for module in sorted(tops):
        if module in HIGH_MODULES and module not in result.high_modules:
            result.high_modules.append(module)


def _scan_pyz(blob: bytes, result: ScriptScanResult) -> None:
    result.kind = "pyz"
    if len(blob) < 16 or not blob.startswith(PYZ_MAGIC):
        result.notes.append("PYZ 头不匹配")
        return
    try:
        _magic, _pyc_magic, toc_off = struct.unpack("!4sII", blob[:12])
        import marshal

        toc = marshal.loads(blob[toc_off:])
    except Exception as exc:  # noqa: BLE001 - 加固/损坏的 PYZ 如实跳过
        result.notes.append(f"PYZ TOC 解析失败: {type(exc).__name__}")
        return
    if not isinstance(toc, (list, tuple)):
        result.notes.append("PYZ TOC 类型异常")
        return
    result.modules_seen = len(toc)
    names = [str(item[0]) for item in toc if isinstance(item, (list, tuple)) and item]
    _discover_modules(result, names)
    total = 0
    for item in toc[:MAX_PYZ_MODULES]:
        try:
            _name, meta = item
            flag, pos, length = int(meta[0]), int(meta[1]), int(meta[2])
            if length <= 0 or total > MAX_SCAN_BYTES:
                continue
            raw = blob[pos : pos + length]
            chunk = zlib.decompress(raw) if flag else raw
            total += len(chunk)
            _apply_strings(result, _strings(chunk))
        except Exception:  # noqa: BLE001 - 单个模块坏点不影响整体
            continue
    result.code_bytes = total
    result.attempted = True


def scan_script_blob(data: bytes, name: str = "") -> ScriptScanResult:
    """扫一个「非 PE」的内层条目：PYZ / pyc(marshal) / 脚本文本 / 其他数据。"""
    result = ScriptScanResult()
    if not data:
        return result
    if len(data) > MAX_SCAN_BYTES:
        result.notes.append(f"超过单条扫描上限 {MAX_SCAN_BYTES:,} 字节，未扫")
        return result
    stem = _entry_stem(name)
    name_protected = stem in PROTECTED_LAUNCHERS
    if name_protected:
        result.protected = True
        result.notes.append(f"加固启动器名称: {stem}")
    lowered = name.lower()
    suffix = ""
    for candidate in SCRIPT_SUFFIXES:
        if lowered.endswith(candidate):
            suffix = candidate
            break

    if data.startswith(PYZ_MAGIC):
        _scan_pyz(data, result)
        return _finish(result)
    is_marshal = data.startswith(PYC_CODE_PREFIX) or suffix in (".pyc", ".pyz")
    if is_marshal:
        result.kind = "pyc"
        result.attempted = True
        result.code_bytes = len(data)
        _apply_strings(result, _strings(data))
        return _finish(result)

    # 数据/配置文件不做脚本字符串定罪（WiX 的 powershell.xml 里出现
    # invoke-webrequest 是正常的自定义动作，实测会让正常 MSI 被抬成可疑）。
    if stem.endswith(_DATA_SUFFIXES):
        result.kind = "data"
        result.attempted = True
        result.code_bytes = len(data)
        result.notes.append("数据/配置文件，不做脚本规则判定")
        return _finish(result)

    text = data[:65536]
    printable = sum(1 for byte in text if 9 <= byte <= 13 or 32 <= byte <= 126) / max(1, len(text))
    if suffix in {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
                  ".hta", ".wsf", ".sh", ".pl", ".rb", ".py"} or printable > 0.92:
        result.kind = "script" if suffix else "text"
        result.attempted = True
        try:
            decoded = data.decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            decoded = data.decode("latin-1", "ignore")
        lowered = decoded.lower().encode("utf-8", "ignore")
        _apply_strings(result, lowered)
        result.code_bytes = len(data)
        if suffix in JS_SUFFIXES:
            _apply_js(result, lowered)
            browser_like = not any(m in lowered for m in JS_WSH_MARKERS) and not any(
                m in lowered for m in JS_NODE_MARKERS
            )
            if browser_like:
                # 浏览器 bundle / 扩展：没有 WSH/Node 执行能力，不能凭字符串
                # 里的 powershell/fromCharCode 判恶意。
                result.kind = "browser_js"
                result.js_strings = []
                result.high_strings = []
                result.notes.append("浏览器 JS（无 WSH/Node 执行能力），不按脚本宿主规则判定")
            return _finish_js(result)
        return _finish(result)

    result.kind = "binary"
    if name_protected:
        # 加固启动器的数据本身可能是密文，仍要给出「看不清内容」的可疑信号
        result.attempted = True
        result.kind = "protected"
        return _finish(result)
    return result
