"""DreamAV 脚本扫描的 Python 同语义回退实现（懒加载）。

仅在 Rust 核心不可用、旧版核心缺少直通符号，或 cp936/latin-1 等少数输入
需要 Python 专属解码时加载；正常 Rust 直通路径不会导入本模块，从而省去
40+ 正则编译与 1600+ 行规则代码的解析开销。
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, replace
from typing import Any

from .scripts import (
    ScriptResult,
    _EXT_KIND,
    _MAX_BASE64_BLOBS,
    _MAX_BASE64_DECODE_BYTES,
    _intent_for_text,
    _looks_like_binary_magic,
    _merge_script_intent,
    _script_result_from_evidence,
    _signal,
)


_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_NON_PRINTABLE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufffd]")
_WHITESPACE = " \t\r\n"


def _printable_ratio(text: str, limit: int = 65536) -> float:
    """用正则统计不可打印字符比例（比逐字符 Python 循环快一个量级）。"""
    sample = text[:limit]
    if not sample:
        return 0.0
    # 先按 UTF-8 可编码性粗筛：无法编码的孤立代理项按坏字符计。
    bad = len(_NON_PRINTABLE_RE.findall(sample))
    return 1.0 - bad / len(sample)


def _text_likeness(text: str) -> bool:
    """解码后的文本是否像脚本源码（而不是把二进制误当文本）。"""
    if not text or not text.strip():
        return False
    sample = text[:65536]
    controls = len(_CONTROL_CHARS_RE.findall(sample))
    if controls / len(sample) > 0.02:
        return False
    if _printable_ratio(sample) < 0.90:
        return False
    return True


def _looks_like_markup(text: str) -> bool:
    """CSS/HTML/SVG 资源不是脚本代码。

    真实误报：`effect` 的 `httpApiSwagger.js` 尾部其实是 Swagger UI 的 CSS，
    里面有大量 `@media`、`font-family:`、`url(data:image/svg...)`，却因为扩展名
    是 .js 被脚本启发式当成 PowerShell/动态执行，打了 0.66。这里按内容拒识，
    而不是按路径/包名加白。
    """
    head = text[:4096].lstrip().lower()
    if head.startswith(("<!doctype", "<html", "<svg", "<?xml", "<style")):
        return True
    sample = text[:200000].lower()
    css = (
        sample.count("@media")
        + sample.count("font-family:")
        + sample.count("border-radius:")
        + sample.count("background-color:")
    )
    js = (
        sample.count("function")
        + sample.count("=>")
        + sample.count("module.exports")
        + sample.count("require(")
        + sample.count("import ")
        + sample.count("export ")
    )
    return css >= 8 and css >= js * 2


def _decode_utf16(data: bytes) -> tuple[str, str] | None:
    head = data[:8192]
    even_nul = head[0::2].count(0)
    odd_nul = head[1::2].count(0)
    pair = len(head) // 2 or 1
    if odd_nul / pair >= 0.20 and odd_nul >= even_nul * 3:
        return data.decode("utf-16-le", errors="replace"), "utf-16-le"
    if even_nul / pair >= 0.20 and even_nul >= odd_nul * 3:
        return data.decode("utf-16-be", errors="replace"), "utf-16-be"
    # 非 ASCII 比例较高时 NUL 分布不明显：两种都试，取更像文本的
    best: tuple[str, str] | None = None
    for encoding in ("utf-16-le", "utf-16-be"):
        try:
            text = data.decode(encoding, errors="replace")
        except Exception:
            continue
        if _text_likeness(text) and (best is None or _printable_ratio(text) > _printable_ratio(best[0])):
            best = (text, encoding)
    return best


def decode_script_bytes(data: bytes) -> tuple[str | None, str]:
    """把脚本字节解码成文本；返回 ``(text, encoding)``，失败为 ``(None, "")``。"""
    if not data:
        return None, ""
    magic = _looks_like_binary_magic(data)
    if magic:
        return None, magic
    if data.startswith(b"\xef\xbb\xbf"):
        text = data.decode("utf-8", errors="replace")
        if _text_likeness(text):
            return text, "utf-8-sig"
        return None, ""
    if data.startswith(b"\xff\xfe"):
        text = data.decode("utf-16-le", errors="replace")
        return (text, "utf-16-le") if _text_likeness(text) else (None, "")
    if data.startswith(b"\xfe\xff"):
        text = data.decode("utf-16-be", errors="replace")
        return (text, "utf-16-be") if _text_likeness(text) else (None, "")
    nul = data[:8192].count(0)
    if nul >= max(4, len(data[:8192]) // 8):
        result = _decode_utf16(data)
        if result is not None and _text_likeness(result[0]):
            return result
        return None, ""
    for encoding in ("utf-8", "cp936"):
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        if _text_likeness(text):
            return text, encoding
    # 最后才退回 latin-1：必须非常像文本才接受，否则视为二进制
    text = data.decode("latin-1", errors="replace")
    if _text_likeness(text):
        return text, "latin-1"
    return None, ""


# ---------------------------------------------------------------------------
# 分析上下文与工具
# ---------------------------------------------------------------------------

_ASSIGN_LINE_RE = re.compile(
    r"^\s*(?:set\s+|setlocal\s+|dim\s+|const\s+|let\s+|var\s+|my\s+)?"
    r"[A-Za-z_][A-Za-z0-9_.]*\s*=\s*",
)
_ASSIGN_NAME_RE = re.compile(
    r"^\s*(?:set\s+|setlocal\s+|dim\s+|const\s+|let\s+|var\s+|my\s+)?"
    r"([A-Za-z_][A-Za-z0-9_]*)"
)
# 这些是正常脚本里极常见的短变量名；计算「随机变量名」占比时排除。
_COMMON_VARS = frozenset({
    "i", "j", "k", "n", "x", "y", "s", "p", "f", "v", "a", "b", "c", "d", "e",
    "file", "files", "folder", "path", "name", "value", "result", "count",
    "index", "item", "items", "args", "params", "temp", "tmp", "dir", "list",
    "text", "line", "lines", "data", "output", "input", "error", "status",
    "shell", "fso", "obj", "object", "key", "reg", "url", "cmd", "run",
})
_CONCAT_LINE_RE = re.compile(r"(?:\s&\s|\s\+\s)[\"']?[A-Za-z_]")
_URL_RE = re.compile(r"(?:https?|ftp)://[^\s\"'<>]+", re.IGNORECASE)


@dataclass
class _Ctx:
    text: str
    low: str
    rule: str  # 把长 Base64 块替换成占位符后的 lower 文本（命令类规则用）
    compact: str
    kind: str
    line_count: int
    b64_blobs: list[str]
    decoded_texts: list[str]
    depth: int = 0

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()

    def has(self, *needles: str) -> bool:
        return all(needle in self.low for needle in needles)

    def any(self, *needles: str) -> bool:
        return any(needle in self.low for needle in needles)


_CONCAT_FRAG_RE = re.compile(
    r"""(?:"([^"\r\n]{1,1024})"|'([^'\r\n]{1,1024})')"""
    r"""[ \t]*(?:\+|&)[ \t]*"""
    r"""(?:"([^"\r\n]{1,1024})"|'([^'\r\n]{1,1024})')"""
)


def _merge_concat_fragments(text: str) -> str:
    """把 ``"Dow" + "nloadString"`` / ``'Amsi' & 'InitFailed'`` 合并成连续文本。

    只合并同一行内由 ``+`` 或 ``&`` 连接的字符串字面量，最多 8 轮（覆盖多段
    拆分）；不改变普通字符串，也不跨行，避免把无关文本拼在一起。关键字规则
    在合并后的副本上匹配，原始文本仍保留给混淆统计/行级统计使用。
    """
    if len(text) < 8 or ("+" not in text and "&" not in text):
        return text
    if '"' not in text and "'" not in text:
        return text
    for _ in range(8):
        merged, count = _CONCAT_FRAG_RE.subn(
            lambda m: '"' + (m.group(1) or m.group(2) or "")
            + (m.group(3) or m.group(4) or "") + '"',
            text,
        )
        if not count:
            break
        text = merged
    return text


def _normalize(low: str, kind: str, *, merge_concat: bool = True) -> str:
    """去掉 BAT 的 ^、PowerShell 反引号和零宽字符，并合并字符串拼接片段。

    关键字规则使用合并后的 compact 副本，原始文本仍用于混淆/行级统计。
    """
    out = low.replace("\u200b", "").replace("\ufeff", "").replace("\u00ad", "")
    if kind in ("bat",):
        out = out.replace("^", "")
    if kind in ("ps1",):
        # PowerShell 反引号后换行是续行符：先并成同一逻辑行，再清掉剩余反引号，
        # 这样行级判断（如 Defender/防火墙注册表篡改）对跨行命令同样有效。
        out = out.replace("`\r\n", " ").replace("`\n", " ")
        out = out.replace("`", "")
    if merge_concat:
        out = _merge_concat_fragments(out)
    return out


def _line_around(text: str, start: int, end: int) -> str:
    """返回匹配所在的一行（用于要求写操作与参数值处在同一逻辑行）。"""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    return text[line_start:line_end]


_LONG_B64_RE = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")
_DIGIT_RE = re.compile(r"\d")


def _mask_long_base64(text: str) -> str:
    """把长 Base64 块替换成 ``<b64>``。

    命令类规则不需要扫描几百 KB 的随机 Base64 文本（既慢又容易因字节巧合
    误命中）；Base64 本身由专门的 ``obf_base64_*`` 规则解码后判断。替换后
    GoldenEye 这类「Base64 套娃」脚本的规则扫描文本从 ~374KB 降到 ~40KB。
    """
    return _LONG_B64_RE.sub(" <b64> ", text)


def _find_base64_blobs(text: str) -> list[str]:
    """在**保留大小写**的原文里找长 Base64 块（Base64 大小写敏感）。"""
    if len(text) < 160:
        return []
    # 长 Base64 至少是单行 160+ 字符；先看最长行，避免每份长脚本都跑一遍
    # 全量正则（词沙拉脚本通常每行只有几十个字符）。
    longest_line = 0
    for line in text.splitlines():
        length = len(line)
        if length > longest_line:
            longest_line = length
            if longest_line >= 160:
                break
    if longest_line < 160:
        return []
    return re.findall(r"[A-Za-z0-9+/]{160,}={0,2}", text)


def _decode_base64(blob: str) -> bytes:
    padding = "=" * (-len(blob) % 4)
    try:
        return base64.b64decode(blob + padding, validate=False)
    except (binascii.Error, ValueError):
        return b""


def _payload_text(blob: str) -> str:
    """尝试把 base64 块解码成可读文本（PS 编码命令是 UTF-16LE，也兼容 UTF-16BE）。"""
    raw = _decode_base64(blob)
    if not raw or len(raw) > _MAX_BASE64_DECODE_BYTES:
        return ""
    if raw.count(0) / len(raw) > 0.10:
        # 恶意载荷可能使用 UTF-16BE；两种顺序都试，按 ASCII 可读字符数选择，
        # 避免把 BE 内容按 LE 解成 CJK 乱码后丢失关键字。
        best = ""
        best_score = -1
        for encoding in ("utf-16-le", "utf-16-be"):
            candidate = raw.decode(encoding, errors="replace")
            if not _text_likeness(candidate):
                continue
            score = sum(
                1 for ch in candidate
                if ch.isascii() and (ch.isprintable() or ch in "\r\n\t")
            )
            if score > best_score:
                best, best_score = candidate, score
        return best
    for encoding in ("utf-8", "cp936", "latin-1"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if _text_likeness(text):
            return text
    return ""


def _has_script_payload_tokens(text: str) -> bool:
    low = text.lower()
    tokens = (
        "createobject", "powershell", "invoke-expression", "iex(", "iex ",
        "wscript", "cscript", "shell.application", "downloadstring", "downloadfile",
        "adodb.stream", "frombase64string", "execute(", "eval(", "regwrite",
        "reg.write",
        "currentversion\\run", "schtasks", "certutil", "bitsadmin",
    )
    return any(token in low for token in tokens)


def _queue_decoded_text(ctx: _Ctx, payload: str) -> None:
    """把解码出的内嵌脚本加入待分析列表（最多 2 段、去重、忽略空串）。"""
    if not payload or len(ctx.decoded_texts) >= 2:
        return
    if payload in ctx.decoded_texts:
        return
    ctx.decoded_texts.append(payload)


def _count(pattern: re.Pattern[str], text: str) -> int:
    return sum(1 for _ in pattern.finditer(text))


def _randomish_var(name: str) -> bool:
    """变量名是否像「随机词 + 随机大小写/数字后缀」的机器生成名。"""
    lowered = name.lower()
    if len(name) < 6 or lowered in _COMMON_VARS:
        return False
    core = name.replace("_", "").replace(".", "")
    if not core.isalpha():  # 数字/特殊字符混入
        return True
    if name != lowered:  # 随机大小写
        return True
    return len(name) >= 10


def _line_stats(ctx: _Ctx) -> dict[str, Any]:
    """计算模糊化统计量；只在大文本且疑似拼装时调用。

    用字符串切分而不是逐行正则：VBS 词沙拉动辄几千行，per-line `re.match`
    是这里最大的性能陷阱。行数上限 3000，足以区分词沙拉和正常脚本。
    """
    text = ctx.text
    lines = [line for line in text.splitlines() if line.strip()]
    n = len(lines)
    if n > 3000:
        lines = lines[:3000]
        n = 3000
    if n < 60:
        return {"lines": n, "assign": 0.0, "concat": 0.0,
                "assigned": 0.0, "random_assigned": 0.0}
    assign = 0
    concat = 0
    assigned_names: list[str] = []
    for line in lines:
        stripped = line.strip()
        if " & " in stripped or " + " in stripped:
            concat += 1
        eq = stripped.find("=")
        if eq <= 0:
            continue
        head = stripped[:eq].strip()
        if not head or head[0] in "\"'(":
            continue
        name = head.split()[-1]
        if not name or not name.replace(".", "_").isidentifier():
            continue
        assigned_names.append(name.rsplit(".", 1)[-1])
        assign += 1
    distinct = set(assigned_names)
    random_assigned = sum(1 for name in distinct if _randomish_var(name))
    return {
        "lines": n,
        "assign": assign / n,
        "concat": concat / n,
        "assigned": len(distinct),
        "random_assigned": random_assigned,
    }


# ---------------------------------------------------------------------------
# 规则实现
# ---------------------------------------------------------------------------

def _collect_obfuscation(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low

    # ---- Base64 ----
    blobs = ctx.b64_blobs
    if blobs:
        total = sum(len(blob) for blob in blobs)
        longest = max(len(blob) for blob in blobs)
        if longest >= 1500 or (len(blobs) >= 2 and total >= 2000):
            hits.append(_signal("obf_base64_long", f"{len(blobs)} 块 / 共 {total} 字符"))
        decoded_pe = False
        decoded_script = False
        for blob in blobs[:_MAX_BASE64_BLOBS]:
            raw = _decode_base64(blob)
            if not raw:
                continue
            if raw[:2] == b"MZ":
                decoded_pe = True
                break
            payload = _payload_text(blob)
            if payload and payload is not ctx.text and _has_script_payload_tokens(payload):
                decoded_script = True
                _queue_decoded_text(ctx, payload)
        if decoded_pe:
            hits.append(_signal("obf_base64_pe", "解码后以 MZ 开头"))
        if decoded_script:
            hits.append(_signal("obf_base64_script"))

    # ---- Chr() / fromCharCode ----
    chr_count = 0
    if "chr" in ctx.rule or "char" in ctx.rule:
        chr_count = _nontrivial_chr_count(ctx.rule)
    if chr_count >= 20:
        hits.append(_signal("obf_chr_build", f"{chr_count} 次非常规字符码拼接"))

    # ---- 赋值/拼接/随机变量统计 ----
    stats = None
    if len(low) >= 2000 and ("=" in low or "dim " in low):
        stats = _line_stats(ctx)
        if stats["lines"] >= 150 and stats["assign"] >= 0.55 and stats["assigned"] >= 80:
            hits.append(_signal(
                "obf_assignment_swarm",
                f"{int(stats['lines'])} 行中 {stats['assign']:.0%} 为赋值行、{int(stats['assigned'])} 个变量",
            ))
        # VBS/批处理正常脚本也大量使用 " & " 连接提示文本/变量（微软自带
        # 脚本约 12%~14% 的行），10% 阈值会把正常脚本判成混淆；提高到 22%
        # 才符合「整脚本词沙拉式拼接」的形态。
        if stats["lines"] >= 150 and stats["concat"] >= 0.22:
            hits.append(_signal("obf_string_concat", f"{stats['concat']:.0%} 的行含字符串拼接"))
        if (stats["lines"] >= 150 and stats["assign"] >= 0.70
                and stats["assigned"] >= 80
                and stats["random_assigned"] / max(stats["assigned"], 1) >= 0.60):
            hits.append(_signal(
                "obf_var_random",
                f"{int(stats['random_assigned'])}/{int(stats['assigned'])} 个赋值变量名呈随机特征",
            ))
    if not any(hit["id"] == "obf_string_concat" for hit in hits) and ("\"" in ctx.rule or "'" in ctx.rule):
        concat_count = len(re.findall(r"[\"'][^\"'\n]{1,80}[\"']\s*(?:\+|&)\s*[\"']", ctx.rule))
        # 大脚本里十几处 "a" & "b" 属于正常写法（Office/调试工具自带脚本
        # 100KB 量级各有 16~30 处）；要求拼接密度足够高，或小脚本里成片拼接。
        dense_concat = (
            concat_count >= 20 and concat_count * 4000 >= len(ctx.rule)
        )
        small_concat = (
            concat_count >= 8 and ctx.kind in ("vbs", "js") and len(ctx.rule) <= 8000
        )
        if dense_concat or small_concat:
            hits.append(_signal("obf_string_concat", f"{concat_count} 处字符串拼接"))

    # ---- 动态执行 ----
    dynamic_exec = False
    if any(token in ctx.rule for token in (
        "eval", "execute", "executeglobal", "iex", "invoke-expression", "scriptblock",
    )):
        dynamic_exec = re.search(
            r"\b(?:eval\s*\(|execute\s*\(|executeglobal\s*\(|\biex\b|invoke-expression)|"
            r"\[\s*scriptblock\s*\]\s*::\s*create\s*\(",
            ctx.rule,
        ) is not None
    constructed = bool(blobs) or chr_count >= 8 or any(
        hit["id"] in ("obf_assignment_swarm", "obf_string_concat", "obf_var_random",
                      "obf_noise_padding")
        for hit in hits
    )
    if dynamic_exec and constructed:
        hits.append(_signal("obf_dynamic_exec"))
    if re.search(
        r"\b(?:eval|execute|executeglobal|settimeout|setinterval|(?:new\s+)?function)\s*\(\s*"
        r"(?:window\.)?(?:atob|unescape|decodeuricomponent)\s*\(",
        ctx.rule,
    ):
        hits.append(_signal("obf_eval_decode"))
    if dynamic_exec and blobs and sum(len(blob) for blob in blobs) >= 10000:
        hits.append(_signal("obf_nested_b64_eval", f"共 {sum(len(blob) for blob in blobs)} 字符 Base64"))
    # javascript-obfuscator / obfuscator.io：大量 _0x 标识符 + 字符串表轮转。
    if len(re.findall(r"_0x[0-9a-fA-F]{4,}", ctx.text)) >= 20 and (
        "while(!![])" in ctx.rule or "while (!![])" in ctx.rule or "parseint(" in ctx.rule
    ):
        hits.append(_signal("js_obfuscator_io"))
    # 噪声填充混淆：!@@@@! / ____|$|____ / ~#*@*#~ 这类重复分隔符把字符串
    # 真实内容拆散；VBS 的 CreateObject(Replace(...)) 是同一手法的对象名版本。
    noise_markers = ("!@@@@!", "____|$|____", "~#*@*#~")
    if any(ctx.text.count(marker) >= 20 for marker in noise_markers):
        hits.append(_signal("obf_noise_padding"))
        # 噪声填充 + eval：拆散后的字符串最终仍交给 eval 执行。
        if "eval(" in ctx.low and not any(hit["id"] == "obf_dynamic_exec" for hit in hits):
            hits.append(_signal("obf_dynamic_exec"))
    if re.search(r"createobject\s*\(\s*replace\s*\(", ctx.rule) and ".run" in ctx.rule:
        hits.append(_signal("vbs_obf_createobject"))
    if len(re.findall(r"[0-9a-fA-F]{2000,}", ctx.text)) >= 1:
        hits.append(_signal("obf_hex_blob"))

    # ---- BAT 转义 / hex ----
    if ctx.kind == "bat" and "^" in low:
        caret = len(re.findall(r"\^[a-z]", low))
        if caret >= 8:
            hits.append(_signal("obf_caret_escape", f"{caret} 处 ^ 转义"))
    if "\\x" in low:
        hex_count = len(re.findall(r"\\x[0-9a-f]{2}", low))
        if hex_count >= 16:
            hits.append(_signal("obf_hex_escapes", f"{hex_count} 处 \\x 转义"))
    return hits


def _collect_watchdog(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if "goto" not in low or ":" not in low:
        return hits
    labels = re.findall(r"(?m)^\s*:([A-Za-z0-9_.-]{2,})", low)
    if labels and "goto" in low:
        jump_targets = set(re.findall(r"\bgoto\s+([A-Za-z0-9_.-]+)", low))
        if jump_targets & set(labels):
            wait = re.search(r"\b(?:timeout\s+/t\s+\d+|ping\s+(?:-n\s+\d+\s+)?(?:localhost|127\.0\.0\.1)|choice\s+/t)\b", low)
            if wait:
                hits.append(_signal("watchdog_loop"))
    if ("tasklist" in low and ("findstr" in low or "find " in low)
            and re.search(r"(?:pid\s+eq|errorlevel|/fi\s+)", low)):
        hits.append(_signal("watchdog_process_poll"))
    watchdog_context = any(
        hit["id"] in ("watchdog_loop", "watchdog_process_poll") for hit in hits
    )
    if watchdog_context and ("sc start" in low or "sc create" in low or "sc config" in low
                             or "sc.exe" in low or "net start" in low):
        if re.search(r"\bsc(?:\.exe)?\s+(?:start|create|config)\b", low) or re.search(r"\bnet\s+start\b", low):
            hits.append(_signal("watchdog_service_restart"))
    return hits


def _scheduled_payload_suspicious(window: str) -> bool:
    """计划任务动作窗口里是否具备可疑执行目标与隐藏/编码/落地/远程特征。"""
    if re.search(
        r"(?:%temp%|%tmp%|%appdata%|%localappdata%|users\\+public|\\+appdata\\+|/tmp/|"
        r"\$env:(?:temp|tmp|appdata|localappdata|programdata))"
        r"[^\s\"']*\.(?:exe|dll|scr|ps1|vbs|js|hta|bat|cmd)\b",
        window,
    ):
        return True
    if re.search(r"\.hta\b", window):
        return True
    target = re.search(
        r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|mshta(?:\.exe)?|wscript(?:\.exe)?|"
        r"cscript(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|regsvr32(?:\.exe)?|"
        r"rundll32(?:\.exe)?)\b",
        window,
    )
    if not target:
        return False
    risk = re.search(
        r"(?:^|\s)-w(?:indowstyle)?\s+(?:hidden|h)\b|"
        r"-nop(?:rofile)?\b|-executionpolicy\s+bypass\b|-ep\s+bypass\b|"
        r"\biex\b|invoke-expression|downloadstring|downloadfile|frombase64",
        window,
    )
    if risk or _PS_ENCODED_SWITCH_RE.search(window):
        return True
    if re.search(r"\b(?:mshta|regsvr32|certutil|bitsadmin)\b", window) and "http" in window:
        return True
    return False


def _collect_scheduled_tasks(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if "schtasks" in low:
        if re.search(r"/create\b", low):
            hits.append(_signal("schtasks_create"))
        if re.search(
            r"/ru\s+[\"']?(?:system|nt\s+authority\\+system)\b|/rl\s+[\"']?highest\b|"
            r"-user\s+[\"']?(?:system|nt\s+authority\\+system)\b|-runlevel\s+highest",
            low,
        ):
            hits.append(_signal("schtasks_system"))
        for match in re.finditer(r"/tr\s+", low):
            tail = low[match.end(): match.end() + 360].split("\n", 1)[0]
            tail = re.split(r"\s/(?:ru|rl|sc|mo|tn|tr|st|ri|du|z|f|it|ec)\b", tail, maxsplit=1)[0]
            if _scheduled_payload_suspicious(tail):
                hits.append(_signal("schtasks_payload"))
                break
    if "register-scheduledtask" in low:
        if re.search(r"register-scheduledtask\b", low):
            hits.append(_signal("schtasks_create"))
        if re.search(r"-(?:user|runlevel)\s+[\"']?(?:system|nt\s+authority\\+system|highest)", low):
            hits.append(_signal("schtasks_system"))
    if "new-scheduledtaskaction" in low or "register-scheduledtask" in low:
        for match in re.finditer(r"(?:new-scheduledtaskaction|register-scheduledtask)\b", low):
            tail = low[match.start(): match.start() + 400].split("\n", 1)[0]
            if _scheduled_payload_suspicious(tail):
                hits.append(_signal("schtasks_payload"))
                break
    return hits


_PS_ENCODED_SWITCH = (
    r"(?:-encodedcommand|-encodedcomman|-encodedcomma|-encodedcomm|-encodedcom|-encodedco|"
    r"-encodedc|-encoded|-encode|-encod|-enco|-enc|-en|-ec|-e)"
)
_PS_ENCODED_SWITCH_RE = re.compile(rf"(?:^|\s){_PS_ENCODED_SWITCH}\b", re.IGNORECASE)
_PS_ENCODED_CMD_RE = re.compile(
    rf"(?:^|\s){_PS_ENCODED_SWITCH}\b[\s:]+[\"']?([A-Za-z0-9+/=]{{40,}})",
    re.IGNORECASE,
)
_PS_ENCODED_VAR_RE = re.compile(
    rf"(?:^|\s){_PS_ENCODED_SWITCH}\b[\s:]+[\"']?\$([A-Za-z_][A-Za-z0-9_]{{0,40}})",
    re.IGNORECASE,
)
_PS_DOWNLOAD_ALIAS_RE = re.compile(r"(?:^|[\s;|&(])(?:iwr|irm)(?:[\s;|&)(]|$)")
_PS_DOWNLOAD_SHELL_ALIAS_RE = re.compile(r"(?:^|[\s;|&(])(?:curl|wget)(?:[\s;|&)]|$)")
_B64_VAR_REF_RE = re.compile(r"""^\s*\(?\s*["']?\$?([a-z_][a-z0-9_]{1,40})\b""", re.IGNORECASE)


def _base64_variable_reference(window: str) -> str | None:
    match = _B64_VAR_REF_RE.match(window)
    return match.group(1) if match else None


def _variable_base64_assignments(text: str, var_name: str) -> list[str]:
    """查找 `$var = "..."` / `var = "..."` 的 Base64 字面量赋值（最多 2 处）。"""
    pattern = re.compile(
        rf"(?:^|[\s;])(?:set\s+|dim\s+)?\$?{re.escape(var_name)}\s*=\s*[\"']?"
        rf"([A-Za-z0-9+/=]{{40,}})",
        re.IGNORECASE,
    )
    return [match.group(1) for match in list(pattern.finditer(text))[:2]]


def _mppreference_disables(window: str) -> bool:
    """Set/Add-MpPreference 窗口是否真的关闭防护或添加排除项。

    `-DisableRealtimeMonitoring $false` / `0` 是重新开启防护，旧实现只看参数名
    会误报修复脚本；只有非 false/0 的 disable 参数才算关闭。
    """
    if re.search(r"-exclusion(?:path|process|extension|ipaddress)?\b", window):
        return True
    if re.search(
        r"-mapsreporting\s+[\"']?(?:disabled|0)\b|"
        r"-submitsamplesconsent\s+[\"']?(?:neversend|2)\b|"
        r"-puaprotection\s+[\"']?(?:disabled|0)\b",
        window,
    ):
        return True
    for match in re.finditer(
        r"-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|"
        r"blockatfirstseen|archivescanning|emailscanning|removabledrivescanning|scanningnetworkfiles)\b",
        window,
    ):
        tail = window[match.end():match.end() + 24]
        if not re.match(r"[\s:=]*[\"']?\$?(?:false|0)\b", tail):
            return True
    return False


def _collect_powershell(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    download_primitives = (
        "downloadstring", "downloadfile", "downloaddata", "invoke-webrequest",
        "invoke-restmethod", "start-bitstransfer", "net.webclient", "httpclient",
    )
    url = _URL_RE.search(ctx.low) if "http" in ctx.low else None
    has_download = any(token in low for token in download_primitives) or bool(
        _PS_DOWNLOAD_ALIAS_RE.search(low)
    ) or (ctx.kind == "ps1" and bool(_PS_DOWNLOAD_SHELL_ALIAS_RE.search(low)))
    if has_download and url:
        hits.append(_signal("ps_download", url.group(0)[:60]))
    if ("iex" in low or "invoke-expression" in low) and re.search(
        r"\b(?:iex|invoke-expression)\b", low
    ):
        hits.append(_signal("ps_iex"))
    if re.search(
        r"(?:\s-w(?:indowstyle)?\s+(?:hidden|h)\b|-nop\b|-noprofile\b|"
        r"-executionpolicy\s+bypass\b|-ep\s+bypass\b)",
        low,
    ):
        hits.append(_signal("ps_hidden"))
    merged_text = (
        _merge_concat_fragments(ctx.text)
        if ("frombase64string" in low or "-e" in low)
        else ""
    )
    if "frombase64string" in low:
        hits.append(_signal("ps_frombase64"))
        for decoded in _base64_arguments(merged_text, "frombase64string"):
            _queue_decoded_text(ctx, decoded)
    if "reflection.assembly" in low and re.search(r"\[reflection\.assembly\]::(?:load|loadfrom|loadwithpartialname)", low):
        hits.append(_signal("ps_assembly_load"))
    if "amsi" in low:
        if "amsiinitfailed" in low or "amsiutils" in low:
            hits.append(_signal("ps_amsi_bypass"))
        elif re.search(
            r"amsi(?:context|session|scanbuffer|opensession|initialize|uninitialize|notify|\.dll)",
            low,
        ) and re.search(
            r"\b(?:getfield|setvalue|bindingflags|nonpublic|virtualprotect|writeprocessmemory|"
            r"getprocaddress|loadlibrary|dllimport|memorystream|reflection\.emit|marshal)\b",
            low,
        ):
            hits.append(_signal("ps_amsi_bypass"))
    if "languagemode" in low and re.search(
        r"languagemode\s*=\s*[\"']?full(?:language)?\b|"
        r"languagemode\s*\]?\s*::\s*full(?:language)?\b",
        low,
    ):
        hits.append(_signal("ps_language_mode_bypass"))
    if not any(hit["id"] == "ps_amsi_bypass" for hit in hits):
        # 反射式 AMSI 绕过常故意不出现 "amsi" 字面量：用 [Ref].Assembly.GetTypes()
        # + NonPublic/GetFields + Context/iUtils 组合识别。
        if re.search(
            r"\[\s*ref(?:lection\.assembly)?\s*\]\s*[\.:]{1,2}\s*(?:assembly\s*\.\s*)?gettypes\s*\(",
            low,
        ) and re.search(r"\bgetfields\b", low) and re.search(r"\bnonpublic\b|\bbindingflags\b", low) and re.search(
            r"\bcontext\b|\biutils\b", low
        ):
            hits.append(_signal("ps_amsi_bypass"))
    if "mppreference" in low:
        for match in re.finditer(r"(?:set|add)-mppreference\b", low):
            window = low[match.start(): match.start() + 400]
            if _mppreference_disables(window):
                hits.append(_signal("ps_defender_exclusion"))
                break
    if "add-type" in low:
        hits.append(_signal("ps_add_type"))
        if url and has_download:
            hits.append(_signal("ps_inline_csharp_download", url.group(0)[:60]))
    if "marshal" in low:
        has_memory = re.search(r"virtualalloc|allochglobal|writeprocessmemory|ntallocatevirtualmemory", low)
        has_copy = re.search(r"marshal[^\r\n]{0,24}\bcopy\b", low)
        has_exec = re.search(r"createthread|createremotethread|getdelegateforfunctionpointer|callwindowproc|queueuserapc|ntcreatethread", low)
        has_pointer = re.search(r"ptrtostring(?:bstr|ansi|auto)?|securestringtobstr", low)
        # 必须存在线程/委托等执行原语，单纯的 Marshal 内存互操作与 SecureString 转换不判。
        if has_exec and (has_memory or has_copy or has_pointer):
            hits.append(_signal("ps_marshal_shellcode"))
    if _process_injection_code(low):
        hits.append(_signal("ps_process_injection"))
    # -EncodedCommand：接受 PowerShell 实际支持的全部前缀简写（-e/-en/-ec/-enc/
    # -encoded...）；合并拼接片段后逐条解码（最多 4 条、排队 2 段），避免第一条
    # 是良性编码命令时漏掉后面的恶意命令。Base64 大小写敏感，必须在保留大小写
    # 的合并原文上匹配；先用小写文本做门控。
    if "-e" in low:
        seen = 0
        for match in _PS_ENCODED_CMD_RE.finditer(merged_text):
            if seen == 0:
                hits.append(_signal("ps_encoded_command", f"{len(match.group(1))} 字符"))
            _queue_decoded_text(ctx, _payload_text(match.group(1)))
            seen += 1
            if seen >= 4:
                break
        if seen < 4:
            for match in _PS_ENCODED_VAR_RE.finditer(merged_text):
                var_name = match.group(1)
                for blob in _variable_base64_assignments(merged_text, var_name):
                    if seen == 0:
                        hits.append(_signal("ps_encoded_command", f"变量 ${var_name}"))
                    _queue_decoded_text(ctx, _payload_text(blob))
                    seen += 1
                    if seen >= 4:
                        break
                if seen >= 4:
                    break
    return hits


def _base64_arguments(text: str, anchor: str) -> list[str]:
    """在 anchor（如 frombase64string）之后的窗口里提取 Base64 并解码成文本。

    先合并同一行 ``"..." + "..."`` / ``'...' & '...'`` 字符串片段，避免把
    Base64 参数拆成多段后绕过解码检测；最多检查 4 处 anchor、收集 2 段载荷。
    实参是变量时还要回溯 `$var = "..."` 赋值，覆盖 `$b=...; FromBase64String($b)`。
    """
    payloads: list[str] = []
    for index, match in enumerate(re.finditer(re.escape(anchor), text, re.IGNORECASE)):
        if index >= 4 or len(payloads) >= 2:
            break
        window = text[match.end():match.end() + 4096]
        found = re.search(r"[A-Za-z0-9+/]{40,}={0,2}", window)
        blobs: list[str]
        if found:
            blobs = [found.group(0)]
        else:
            var_name = _base64_variable_reference(window)
            if not var_name:
                continue
            blobs = _variable_base64_assignments(text, var_name)
        for blob in blobs:
            if len(payloads) >= 2:
                break
            payload = _payload_text(blob)
            if payload and payload not in payloads:
                payloads.append(payload)
    return payloads


_CHR_CALL_RE = re.compile(r"\bchrw?\s*\(\s*([^)\r\n]{1,60})\)", re.IGNORECASE)
_FROMCHAR_RE = re.compile(r"string\.fromcharcode\s*\(\s*([^)\r\n]{1,80})\)", re.IGNORECASE)
_PS_CHAR_CAST_RE = re.compile(
    r"\[\s*char\s*\]\s*(0x[0-9a-f]{1,4}|\d{1,5})\b", re.IGNORECASE
)
_TRIVIAL_CHR_ARGS = frozenset({"9", "10", "13", "32", "34", "39"})


def _is_trivial_char_code(arg: str) -> bool:
    try:
        code = int(arg, 16) if arg.lower().startswith("0x") else int(arg, 10)
    except ValueError:
        return False
    return code in (9, 10, 13, 32, 34, 39)


def _nontrivial_chr_count(text: str) -> int:
    """统计"非常规字符码"：排除 Chr(10)/Chr(13)/Chr(34)/Chr(39) 这类引号/换行。

    合法脚本（如微软 ADPlus.vbs）大量用 Chr(34)/Chr(10) 拼日志；真正靠
    Chr()/ChrW()/[char] 还原字符串的恶意脚本则遍布各种码点。仅统计非常规码，
    避免误报。
    """
    count = 0
    for match in _CHR_CALL_RE.finditer(text):
        arg = match.group(1).strip().lower()
        if not arg:
            continue
        if arg.isdigit() and arg in _TRIVIAL_CHR_ARGS:
            continue
        if arg in ("vbcr", "vblf", "vbcrlf", "vbnewline", "vbtab", "vbquote", "vbnullchar"):
            continue
        count += 1
    for match in _FROMCHAR_RE.finditer(text):
        args = [part.strip() for part in match.group(1).split(",") if part.strip()]
        if any(part.isdigit() and part in _TRIVIAL_CHR_ARGS for part in args) and len(args) <= 2:
            continue
        count += 1
    for match in _PS_CHAR_CAST_RE.finditer(text):
        if not _is_trivial_char_code(match.group(1)):
            count += 1
    return count


def _collect_downloaders(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    url = _URL_RE.search(low) if "http" in low else None
    url_text = url.group(0) if url else ""
    if "certutil" in low:
        if re.search(r"-urlcache\b|-verifyctl\b", low) and url_text:
            hits.append(_signal("certutil_download", url_text[:60]))
        elif re.search(r"-decode\b|-decodehex\b", low):
            hits.append(_signal("lolbin_certutil_decode"))
    if "bitsadmin" in low and re.search(r"/transfer\b", low) and url_text:
        hits.append(_signal("bitsadmin_download", url_text[:60]))
    if _BITS_NOTIFY_RE.search(low):
        hits.append(_signal("bitsadmin_notify_exec"))
    if "mshta" in low and (url_text or re.search(r"\.hta\b|vbscript:|javascript:", low)):
        hits.append(_signal("mshta_remote"))
    if "regsvr32" in low and (re.search(r"/i:https?://", low) or "scrobj.dll" in low):
        hits.append(_signal("regsvr32_remote"))
    if "msiexec" in low and url_text and re.search(r"/i\s+[\"']?https?://", low):
        hits.append(_signal("msi_remote", url_text[:60]))
    if "rundll32" in low and re.search(
        r"\brundll32(?:\.exe)?\b[^\n]{0,160}(?:javascript\s*:|vbscript\s*:|mshtml|runhtmlapplication|shellexec_rundll|shell32\.dll,\s*shellexec)",
        low,
    ):
        hits.append(_signal("rundll32_script_host"))
    if _WMIC_XSL_RE.search(low):
        hits.append(_signal("lolbin_wmic_xsl"))

    http_object = re.search(
        r"(?:msxml2?\.xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest)", low
    )
    if http_object and re.search(r"\.(?:open|send)\b\s*(?:\(|[\"'])", low):
        hits.append(_signal("http_object"))

    if "adodb.stream" in low and ("savetofile" in low or "write" in low):
        if re.search(r"savetofile|\bwrite\b", low) and re.search(
            r"%temp%|%tmp%|%appdata%|%localappdata%|%programdata%|users\\public|"
            r"appdata\\local|programdata|\\temp\\|/tmp/|\.exe\b|\.dll\b|\.scr\b|"
            r"\.vbs\b|\.js\b|\.bat\b",
            low,
        ):
            hits.append(_signal("stream_save"))

    # 「用户可写目录」必须是命令附近的真实路径，而不是文件任意位置出现过
    # `%TEMP%`/`.exe`（合法帮助脚本的注释里有大量示例路径，跨全文配对会误报）。
    user_writable_pattern = (
        r"%temp%|%tmp%|%appdata%|%localappdata%|%programdata%|users\\public|"
        r"appdata\\local|\\programdata\\|gettemp(?:path|folder)|"
        r"getspecialfolder\s*\(\s*2\s*\)|\$env:(?:temp|tmp|appdata|localappdata|programdata)"
    )
    user_writable = re.search(user_writable_pattern, low)
    if url_text and user_writable:
        for match in _URL_RE.finditer(low):
            window = low[max(0, match.start() - 160):match.end() + 240]
            if re.search(user_writable_pattern, window) and re.search(
                r"\.open\s*\(|\.send\s*\(|savetofile|\bwrite\b|certutil|bitsadmin|curl|wget|invoke-webrequest|download",
                window,
            ):
                hits.append(_signal("download_exec_temp"))
                break

    exec_re = re.compile(
        r"(?:shell\.run|start-process|\.run\s*\(|cmd(?:\.exe)?\s*/c\s+start|start\s+/min|%comspec%)"
    )
    interpreter_names = {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
        "conhost.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe",
    }
    if user_writable:
        for match in exec_re.finditer(low):
            # 只在同一条逻辑命令行内配对“执行原语 + 用户可写目标”，避免相邻
            # 无关行（如 UAC 提权脚本里前面生成的 %temp%\getadmin.vbs 和后面的
            # Start-Process -Verb RunAs）跨行拼出误报。
            window = _line_around(low, match.start(), match.end())
            if not re.search(user_writable_pattern, window):
                continue
            targets = [
                token for token in re.findall(r"[\w.\-]+\.(?:exe|vbs|js|bat|hta|ps1|vbe|jse|wsf|cmd|scr)\b", window)
                if token not in interpreter_names
            ]
            if targets:
                hits.append(_signal("execute_user_temp", targets[0]))
                break

    # 真正的隐藏执行：WshShell.Run(..., 0) / -WindowStyle Hidden / -w hidden /
    # start /min|/b。不能再把任意位置的 "/b" 或 "start-process" 拼成隐藏执行
    # （否则 `exit /b` + `Start-Process -Verb RunAs` 的常见提权脚本会误报）。
    hidden_exec = (
        bool(re.search(r"\.[ \t]*run\b[^\r\n]{0,300}?,[ \t]*0\b", low))
        or bool(re.search(r"-windowstyle[ \t]+(?:hidden|h)\b|[ \t]-w[ \t]+(?:hidden|h)\b", low))
        or bool(re.search(r"\bstart[ \t]+(?:\"[^\"]*\"[ \t]+)?/(?:min|b)\b", low))
    )
    if hidden_exec:
        hits.append(_signal("hidden_execution"))
    return hits


_WINLOGON_PATH_RE = re.compile(r"currentversion[\\/]+winlogon\b")
_WINLOGON_VALUE_RE = re.compile(
    r"/v\s+[\"']?(?:shell|userinit|taskman|notify)\b|"
    r"-name\s+[\"']?(?:shell|userinit|taskman|notify)\b|"
    r"[\"'](?:shell|userinit|taskman|notify)[\"']\s*[,=]|"
    r"\b(?:shell|userinit|taskman)\s*="
)
_APPINIT_RE = re.compile(r"\bappinit_dlls\b")
_IFEO_PATH_RE = re.compile(r"image file execution options\b")
_IFEO_DEBUGGER_RE = re.compile(
    r"/v\s+[\"']?debugger\b|-name\s+[\"']?debugger\b|"
    r"[\"']debugger[\"']\s*[,=]|\bdebugger\s*="
)
_REG_WRITE_RE = re.compile(r"\breg(?:\.exe)?\s+(?:add|delete)\b|reg\.?write\b|(?:set|new)-itemproperty\b")
_REG_SETVALUE_RE = re.compile(r"\.setvalue\s*\(")
_EXPLORER_RUN_RE = re.compile(r"(?:policies[\\/]+)?explorer[\\/]+run\b")
_COM_CLSID_RE = re.compile(r"classes[\\/]+(?:wow6432node[\\/]+)?clsid[\\/]+")
_COM_SERVER_KEY_RE = re.compile(r"(?:inprocserver32|localserver32)\b")
_COM_WRITE_RE = re.compile(
    r"\breg(?:\.exe)?\s+add\b|reg\.?write\b|(?:set|new)-itemproperty\b|"
    r"\bset-item\b|\.setvalue\s*\("
)
_COM_SUSPICIOUS_TARGET_RE = re.compile(
    r"%temp%|%tmp%|users[\\/]+public|/tmp/|[\\/]temp[\\/]|"
    r"appdata[\\/]+local[\\/]+temp|downloads[\\/]+|scrobj\.dll|\.sct\b|"
    r"jscript\.dll|vbscript\.dll|powershell(?:\.exe)?|wscript(?:\.exe)?|"
    r"cscript(?:\.exe)?|mshta(?:\.exe)?|cmd(?:\.exe)?\b"
)
_BITS_NOTIFY_RE = re.compile(
    r"\bbitsadmin(?:\.exe)?\b[^\n]{0,260}/setnotifycmdline\b"
)
_DESKTOP_PATH_RE = re.compile(r"control panel\\+desktop\b")
_SCRNSAVE_RE = re.compile(r"\bscrnsave\.exe\b")
_RDP_DENY_RE = re.compile(r"\bfdenytsconnections\b")
_RDP_FIREWALL_OPEN_RE = re.compile(
    r"""\bnetsh\b[^\n]{0,160}\b(?:advfirewall\s+firewall\s+)?(?:add|set)\s+rule\b[^\n]{0,220}(?:3389|remote desktop)|"""
    r"""netsh\b[^\n]{0,180}\bfirewall\b[^\n]{0,120}\b(?:add|set)\b[^\n]{0,160}3389|"""
    r"""(?:enable|new)-netfirewallrule\b[^\n]{0,180}(?:remote desktop|3389)"""
)
_ACCESSIBILITY_TARGET_RE = re.compile(
    r"\b(?:sethc|osk|utilman|magnify|narrator|displayswitch)\.exe\b"
)
_ACCESSIBILITY_SOURCE_RE = re.compile(r"\b(?:cmd|powershell|pwsh|explorer)(?:\.exe)?\b")
_ACCESSIBILITY_COPY_ACTION_RE = re.compile(
    r"\b(?:copy|xcopy|copy-item|copyfile)\b|\.copy\b|file\s*\]?\s*::\s*copy\b"
)
_UAC_VALUE_RE = re.compile(
    r"\b(?:enablelua|consentpromptbehavioradmin|promptonsecuredesktop)\b"
)
_UAC_PATH_RE = re.compile(r"policies[\\/]+system\b")
_LSA_PPL_RE = re.compile(r"\brunasppl(?:boot)?\b")
_LSA_PATH_RE = re.compile(r"control[\\/]+lsa\b")
_PS_LOG_PATH_RE = re.compile(
    r"powershell[\\/]+(?:scriptblocklogging|modulelogging|transcription)\b"
)
_PS_LOG_VALUE_RE = re.compile(
    r"\benable(?:scriptblock(?:invocation)?logging|modulelogging|"
    r"transcripting|transcription|logging)\b"
)
_MPCMD_DEF_REMOVE_RE = re.compile(
    r"\bmpcmdrun(?:\.exe)?\b[^\n]{0,140}-removedefinitions\b"
)
_GPP_CPASSWORD_RE = re.compile(r"\bcpassword\b")
_GPP_TARGET_RE = re.compile(
    r"sysvol|groups\.xml|get-gpppassword|gpppassword|gpp\.py"
)
_WMIC_XSL_RE = re.compile(
    r"""\bwmic(?:\.exe)?\b[^\n]{0,220}/format:(?:["']?https?://[^\n"']*|"""
    r"""["'][^"\r\n]+\.xsl\b|[^\s"']+\.xsl\b)"""
)
_INJECTION_PRIMITIVES = (
    "openprocess",
    "virtualallocex",
    "writeprocessmemory",
    "createremotethread",
    "rtlcreateuserthread",
    "ntcreatethread",
    "queueuserapc",
    "setthreadcontext",
    "ntmapviewofsection",
    "ntunmapviewofsection",
    "ntallocatevirtualmemory",
    "ntwritevirtualmemory",
    "ntprotectvirtualmemory",
)


def _accessibility_backdoor(low: str) -> bool:
    """复制 cmd/powershell/explorer 覆盖辅助功能程序（粘滞键后门）。"""
    if not _ACCESSIBILITY_TARGET_RE.search(low):
        return False
    for match in _ACCESSIBILITY_TARGET_RE.finditer(low):
        window = low[max(0, match.start() - 260): match.end() + 260]
        if _ACCESSIBILITY_COPY_ACTION_RE.search(window) and _ACCESSIBILITY_SOURCE_RE.search(window):
            return True
    return False


def _uac_registry_disable(low: str) -> bool:
    """写 UAC 策略注册表并置零（EnableLUA/ConsentPromptBehaviorAdmin 等）。"""
    if not _POLICY_WRITE_RE.search(low):
        return False
    for match in _UAC_VALUE_RE.finditer(low):
        window = low[max(0, match.start() - 240): match.end() + 240]
        if (
            _UAC_PATH_RE.search(window)
            and _POLICY_WRITE_RE.search(window)
            and _VALUE_ZERO_RE.search(window)
        ):
            return True
    return False


def _lsa_ppl_disable(low: str) -> bool:
    """写 LSA 注册表关闭 RunAsPPL/RunAsPPLBoot 保护。"""
    if not _LSA_PPL_RE.search(low) or not _LSA_PATH_RE.search(low):
        return False
    for match in _LSA_PPL_RE.finditer(low):
        window = low[max(0, match.start() - 240): match.end() + 240]
        if (
            _LSA_PATH_RE.search(window)
            and (_POLICY_WRITE_RE.search(window) or _REG_SETVALUE_RE.search(window))
            and _VALUE_ZERO_RE.search(window)
        ):
            return True
    return False


def _powershell_logging_disable(low: str) -> bool:
    """写 PowerShell 日志策略注册表并把记录开关置零。"""
    if not _PS_LOG_VALUE_RE.search(low) or not _PS_LOG_PATH_RE.search(low):
        return False
    for match in _PS_LOG_VALUE_RE.finditer(low):
        window = low[max(0, match.start() - 220): match.end() + 220]
        if (
            _PS_LOG_PATH_RE.search(window)
            and (_POLICY_WRITE_RE.search(window) or _REG_SETVALUE_RE.search(window))
            and _VALUE_ZERO_RE.search(window)
        ):
            return True
    return False


def _process_injection_code(low: str) -> bool:
    """脚本内联代码同时出现 3 个以上进程注入 Win32/NT 原语。"""
    found = 0
    for token in _INJECTION_PRIMITIVES:
        if token in low:
            found += 1
            if found >= 3:
                return True
    return False


def _explorer_run_persistence(low: str) -> bool:
    if not _EXPLORER_RUN_RE.search(low):
        return False
    for match in _EXPLORER_RUN_RE.finditer(low):
        window = low[max(0, match.start() - 220): match.end() + 220]
        if _REG_WRITE_RE.search(window) or _REG_SETVALUE_RE.search(window):
            return True
    return False


def _com_hijack(low: str) -> bool:
    if not _COM_CLSID_RE.search(low) or not _COM_SERVER_KEY_RE.search(low):
        return False
    for match in _COM_CLSID_RE.finditer(low):
        window = low[max(0, match.start() - 300): match.end() + 420]
        if (
            _COM_SERVER_KEY_RE.search(window)
            and _COM_WRITE_RE.search(window)
            and _COM_SUSPICIOUS_TARGET_RE.search(window)
        ):
            return True
    return False


def _screensaver_persistence(low: str) -> bool:
    if not _SCRNSAVE_RE.search(low) or not _DESKTOP_PATH_RE.search(low):
        return False
    for match in _DESKTOP_PATH_RE.finditer(low):
        window = low[max(0, match.start() - 260): match.end() + 260]
        if _SCRNSAVE_RE.search(window) and (
            _REG_WRITE_RE.search(window) or _REG_SETVALUE_RE.search(window)
        ):
            return True
    return False


def _rdp_enable(low: str) -> bool:
    if not _RDP_DENY_RE.search(low) or not _RDP_FIREWALL_OPEN_RE.search(low):
        return False
    for match in _RDP_DENY_RE.finditer(low):
        window = low[max(0, match.start() - 240): match.end() + 240]
        if _VALUE_ZERO_RE.search(window) and (
            _REG_WRITE_RE.search(window) or _REG_SETVALUE_RE.search(window)
        ):
            return True
    return False


def _registry_hijack(low: str) -> bool:
    """Winlogon Shell/Userinit、AppInit_DLLs、IFEO Debugger 写入劫持。

    要求「完整注册表路径/值名 + 写操作」在邻近窗口内同时成立；只读查询或
    仅提到 Winlogon/IFEO 不命中，避免巡检脚本误报。
    """
    if not _REG_WRITE_RE.search(low):
        return False
    for match in _WINLOGON_PATH_RE.finditer(low):
        window = low[max(0, match.start() - 260): match.end() + 260]
        if _REG_WRITE_RE.search(window) and _WINLOGON_VALUE_RE.search(window):
            return True
    for match in _APPINIT_RE.finditer(low):
        window = low[max(0, match.start() - 260): match.end() + 260]
        if _REG_WRITE_RE.search(window):
            return True
    for match in _IFEO_PATH_RE.finditer(low):
        window = low[max(0, match.start() - 300): match.end() + 300]
        if _REG_WRITE_RE.search(window) and _IFEO_DEBUGGER_RE.search(window):
            return True
    return False


def _wmi_event_persistence(low: str) -> bool:
    if "register-wmievent" in low:
        return True
    has_class = any(
        token in low
        for token in (
            "__eventfilter", "commandlineeventconsumer",
            "activescripteventconsumer", "__filtertoconsumerbinding",
        )
    )
    return has_class and bool(_WMI_PERSIST_ACTION_RE.search(low))


_OFFICE_STARTUP_PATH_RE = re.compile(
    r"\bxlstart\b|microsoft[\\/]+word[\\/]+startup\b|microsoft[\\/]+outlook[\\/]+vba"
)
_STARTUP_ACTION_RE = re.compile(
    r"\b(?:copy|xcopy|move|createobject|\.copy\s|copyfile|\.lnk|"
    r"set-content|out-file|add-content)\b"
)


def _office_startup_persistence(low: str) -> bool:
    for match in _OFFICE_STARTUP_PATH_RE.finditer(low):
        line = _line_around(low, match.start(), match.end())
        if _STARTUP_ACTION_RE.search(line) or any(
            tok in line for tok in ("saveas", "outfile", "robocopy")
        ):
            return True
    return False


def _installutil_uac_bypass(low: str) -> bool:
    if "installutil" not in low:
        return False
    for match in re.finditer(r"\binstallutil(?:\.exe)?\b", low):
        line = _line_around(low, match.start(), match.end())
        if (
            re.search(r"[/-]logtoconsole=false\b", line)
            and "logtoconsole=true" not in line
            and re.search(r"(?:^|\s)[/-]u(?:\s|$)", line)
        ):
            return True
    return False


def _shortcut_lnk_persistence(low: str) -> bool:
    """脚本用 CreateShortcut + Save 生成指向脚本宿主/编码参数/临时目录的快捷方式。"""
    if "createshortcut" not in low:
        return False
    for match in re.finditer(r"createshortcut", low):
        window = low[max(0, match.start() - 1200): match.end() + 1200]
        if not re.search(r"\.save\s*(?:\(\s*\))?", window):
            continue
        if re.search(
            r"(?:targetpath|target)\s*[:=][^\r\n]{0,220}?(?:powershell|pwsh|cmd(?:\.exe)?|"
            r"mshta|wscript|cscript|rundll32|regsvr32|https?://|%temp%|%tmp%|%appdata%|"
            r"%localappdata%|users\\+public|\\+temp\\+|\\+programdata\\+|"
            r"\$env:(?:temp|tmp|appdata|localappdata|programdata|public))",
            window,
        ):
            return True
        if re.search(
            r"(?:arguments|args)\s*[:=][^\r\n]{0,260}?(?:-enc|-encodedcommand|-w(?:indowstyle)?\s+hidden|"
            r"-nop\b|-ep\s+bypass|frombase64|downloadstring|iex\b|https?://|vssadmin|"
            r"bcdedit|schtasks|mshta|regsvr32|rundll32)",
            window,
        ):
            return True
    return False


def _collect_persistence(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    run_key = None
    if "currentversion" in low:
        run_key = re.search(r"currentversion\\+(?:run|runonce)\b", low)
    writes_registry = bool(
        re.search(
            r"\breg(?:\.exe)?\s+(?:add|delete)\b|reg\.?write\b|(?:set|new)-itemproperty",
            low,
        )
    )
    if run_key and writes_registry:
        hits.append(_signal("persist_run_key"))
        # Run 键的值经常先赋给变量、再写注册表；同时看键前后 320 字符窗口，
        # 不再只看键之后的片段而漏掉变量赋值在前的写法。
        tail = low[max(0, run_key.start() - 320): run_key.end() + 320]
        tail_suspicious = re.search(
            r"%temp%|%tmp%|%appdata%|%localappdata%|users\\public|programdata|"
            r"https?://|wscript|cscript|mshta|powershell|\.vbs\b|\.js\b|\.hta\b|\.bat\b",
            tail,
        )
        # Run 键的值经常是变量（vbsPath/exePath），字面量在函数外几百字符处。
        # 退一步：全文出现用户可写目录 + 脚本扩展名 + 复制/写文件动作，也算
        # 指向脚本的自启动（真实恶意样本的常见写法）。
        full_text_script_target = (
            re.search(
                r"%temp%|%tmp%|%appdata%|%localappdata%|users\\public|programdata|"
                r"getspecialfolders?\s*\(\s*(?:1|2)\s*\)|getspecialfolder",
                low,
            )
            and re.search(r"\.vbs\b|\.js\b|\.hta\b|\.bat\b", low)
            and re.search(r"copyfile|\.copy\s|\.write\b|savetofile|createfile|createfolder", low)
        )
        if tail_suspicious or full_text_script_target:
            hits.append(_signal("persist_run_key_suspicious"))

    startup = None
    if "startup" in low:
        startup = re.search(
            r"start menu\\+programs\\+startup|shell:startup|specialfolders?\s*\(\s*[\"']startup|"
            r"getfolderpath\s*\(\s*[\"']startup",
            low,
        )
    if startup and any(tok in low for tok in (
        "copy", "xcopy", "move", ".lnk", "set-content", "out-file", "add-content",
    )):
        if re.search(
            r"\b(?:copy|xcopy|move|createobject|\.copy\s|copyfile|\.lnk|"
            r"set-content|out-file|add-content)\b",
            low,
        ):
            hits.append(_signal("persist_startup_copy"))
            if re.search(r"attrib\s+\+h\b|attributes\s*=.*\bor\s+2|\+h\b", low):
                hits.append(_signal("persist_startup_hidden"))
    if _shortcut_lnk_persistence(low):
        hits.append(_signal("persist_shortcut_lnk"))

    if re.search(r"\bsc(?:\.exe)?\s+create\b|new-service\b", low) and re.search(
        r"binpath|binarypathname", low
    ):
        if re.search(
            r"%temp%|%appdata%|users\\public|programdata|https?://|powershell|wscript|"
            r"cmd\.exe|\.vbs\b|\.js\b|\.bat\b|"
            r"\$env:(?:temp|tmp|appdata|localappdata|programdata|userprofile|public)",
            low,
        ):
            hits.append(_signal("persist_service_create"))

    if _wmi_event_persistence(low):
        hits.append(_signal("persist_wmi_event"))
    if _registry_hijack(low):
        hits.append(_signal("persist_registry_hijack"))
    if _accessibility_backdoor(low):
        hits.append(_signal("persist_accessibility_backdoor"))
    if _explorer_run_persistence(low):
        hits.append(_signal("persist_explorer_run"))
    if _com_hijack(low):
        hits.append(_signal("persist_com_hijack"))
    if _screensaver_persistence(low):
        hits.append(_signal("persist_screensaver"))
    if _office_startup_persistence(low):
        hits.append(_signal("persist_office_startup"))
    return hits


_SYSTEM_DELETE_TARGET_RE = re.compile(
    r"(?:"
    r"[a-z]:\\+windows\\+(?:system32|syswow64|drivers)(?=[\\\s\"';&|),]|$)"
    r"|(?:%systemroot%|%windir%|\$env:(?:systemroot|windir))\\+(?:system32|syswow64|drivers)(?=[\\\s\"';&|),]|$)"
    r"|[a-z]:\\+(?:windows|users)(?:\\\*?)?(?=[\s\"';&|),]|$)"
    r"|(?:%systemroot%|%windir%|\$env:(?:systemroot|windir))(?:\\\*?)?(?=[\s\"';&|),]|$)"
    r")"
)
_WIPE_DELETE_TARGET_RE = re.compile(
    r"(?:"
    r"[a-z]:\\+(?:\*(?=[\s\"';&|),]|$)|(?=[\s\"';&|),]|$))"
    r"|[a-z]:\\+(?:program files(?: \(x86\))?|programdata|users)(?:\\\*?)?(?=[\s\"';&|),]|$)"
    r"|(?:%systemdrive%|\$env:systemdrive)(?:\\\*?)?(?=[\s\"';&|),]|$)"
    r"|(?:%userprofile%|%programfiles%|%programdata%|\$env:(?:userprofile|programfiles|programdata)|%home%|\$home)(?:\\\*?)?(?=[\s\"';&|),]|$)"
    r"|" + _SYSTEM_DELETE_TARGET_RE.pattern + r")"
)


def _collect_destructive(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if ("vssadmin" in low or "shadowcopy" in low) and "delete" in low:
        if re.search(
            r"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete|win32_shadowcopy",
            low,
        ):
            hits.append(_signal("destroy_shadow_copies"))
    if "bcdedit" in low:
        if re.search(
            r"\bbcdedit(?:\.exe)?\b[^\n]{0,200}(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)\b",
            low,
        ):
            hits.append(_signal("destroy_boot_config"))
    if ("format " in low or "format.com" in low or "diskpart" in low
            or "cipher" in low or "wbadmin" in low):
        diskpart_clean = bool(
            "diskpart" in low and re.search(
                r"\bselect\s+(?:disk|volume)\b[\s\S]{0,200}\bclean\b|"
                r"\bclean\b[\s\S]{0,160}\bselect\s+(?:disk|volume)\b",
                low,
            )
        )
        if diskpart_clean or re.search(
            r"\bformat(?:\.com)?\s+[a-z]:|cipher(?:\.exe)?\s+/w|"
            r"wbadmin(?:\.exe)?\s+delete\s+(?:catalog|series|systemstate)",
            low,
        ):
            hits.append(_signal("destroy_disk_format"))
    if any(tok in low for tok in ("deletefolder", "remove-item", "rmdir", "rd ", "rd/", "del ", "erase ")):
        system_hit = False
        mass_hit = False
        for match in re.finditer(r"\b(?:deletefolder|remove-item|rmdir|rd|del|erase)\b", low):
            cmd = match.group(0)
            segment = low[match.start(): match.start() + 220]
            segment = re.split(r"[;&|\r\n]", segment, maxsplit=1)[0]
            if cmd in ("del", "erase", "rd", "rmdir"):
                if not re.search(r"/[a-z]*s[a-z]*\b", segment):
                    continue
            elif cmd == "remove-item" and "-recurse" not in segment:
                continue
            if _SYSTEM_DELETE_TARGET_RE.search(segment):
                system_hit = True
            if _WIPE_DELETE_TARGET_RE.search(segment):
                mass_hit = True
            if system_hit and mass_hit:
                break
        if system_hit:
            hits.append(_signal("destroy_system_folder"))
        if mass_hit:
            hits.append(_signal("destroy_mass_delete"))
    if "user" in low:
        if re.search(r"\bnet(?:1)?(?:\.exe)?\s+user\s+[^\s\"']+\s+(?:[^\n]*\s)?/add\b|new-localuser\b", low):
            hits.append(_signal("account_add"))
        if re.search(r"\bnet(?:1)?(?:\.exe)?\s+user\s+[^\s\"']+\s+(?![/\s])[^\s\"']+", low) and not re.search(
            r"\bnet(?:1)?(?:\.exe)?\s+user\s+[^\s\"']+\s+/", low
        ):
            hits.append(_signal("account_password_set"))
    if ("localgroup" in low or "add-localgroupmember" in low):
        if re.search(
            r"\bnet(?:1)?(?:\.exe)?\s+localgroup\s+(?:administrators?|administradores)\s+[^\n]*?/add\b|"
            r"\badd-localgroupmember\b[^\n]{0,160}(?:administrators?|administradores|-sid\s+[\"']?s-1-5-32-544\b)",
            low,
        ):
            hits.append(_signal("account_privilege_add"))
    return hits


_DEFENDER_REG_WRITE_RE = re.compile(
    r"\breg(?:\.exe)?\s+add\b|reg\.?write\b|(?:set|new)-itemproperty\b"
)
_DEFENDER_EXCLUSION_RE = re.compile(r"windows defender\\+exclusions\b")
_DEFENDER_FEATURE_RE = re.compile(
    r"disable(?:antispyware|antivirus|realtimemonitoring|behaviormonitoring|ioavprotection|"
    r"scriptscanning|archivescanning|emailscanning|removabledrivescanning|blockatfirstseen)"
)
_DEFENDER_ZERO_FEATURE_RE = re.compile(
    r"(?:spynetreporting|mapsreporting|tamperprotection)\b"
)
_DEFENDER_CONSENT_RE = re.compile(r"submitsamplesconsent\b")
_ENABLE_FIREWALL_RE = re.compile(r"enablefirewall\b")
_POLICY_WRITE_RE = re.compile(r"reg(?:\.exe)?\s+add|reg\.?write\b|(?:set|new)-itemproperty\b")
_VALUE_ON_RE = re.compile(
    r"(?:/d\s+[\"']?(?:1|0x0*1)\b|-value\s+[\"']?\$?(?:true|1)\b|"
    r"(?:=|,)\s*[\"']?(?:1|true|\$true)\b|dword:0*1\b)"
)
_VALUE_ZERO_RE = re.compile(
    r"(?:/d\s+[\"']?(?:0|0x0+|disabled)\b|-value\s+[\"']?\$?(?:false|0|disabled)\b|"
    r"(?:=|,)\s*[\"']?(?:0|false|\$false|disabled)\b|dword:0+\b)"
)
_VALUE_CONSENT_RE = re.compile(
    r"(?:/d\s+[\"']?2\b|-value\s+[\"']?2\b|(?:=|,)\s*[\"']?2\b|dword:0*2\b)"
)


def _defender_registry_tamper(low: str) -> bool:
    """注册表写入是否在关闭 Defender 防护/云保护/样本提交或添加排除项。

    只认「写操作 + Defender 路径/参数 + 危险值」三重组合：把
    DisableAntiSpyware 写回 0/$false 或只是查询 Exclusions 不会命中。
    """
    if "windows defender" not in low or not _DEFENDER_REG_WRITE_RE.search(low):
        return False
    for match in _DEFENDER_EXCLUSION_RE.finditer(low):
        line = _line_around(low, match.start(), match.end())
        if _DEFENDER_REG_WRITE_RE.search(line):
            return True
    checks = (
        (_DEFENDER_FEATURE_RE, _VALUE_ON_RE),
        (_DEFENDER_ZERO_FEATURE_RE, _VALUE_ZERO_RE),
        (_DEFENDER_CONSENT_RE, _VALUE_CONSENT_RE),
    )
    for feature_re, value_re in checks:
        for match in feature_re.finditer(low):
            line = _line_around(low, match.start(), match.end())
            if _DEFENDER_REG_WRITE_RE.search(line) and value_re.search(line):
                return True
    return False


def _firewall_registry_disable(low: str) -> bool:
    if "enablefirewall" not in low or not _POLICY_WRITE_RE.search(low):
        return False
    for match in _ENABLE_FIREWALL_RE.finditer(low):
        line = _line_around(low, match.start(), match.end())
        if _POLICY_WRITE_RE.search(line) and _VALUE_ZERO_RE.search(line):
            return True
    return False


_CRED_COMSVCS_RE = re.compile(r"\bcomsvcs(?:\.dll)?\b[^\n]{0,80}\bminidump\b")
_CRED_PROCDUMP_RE = re.compile(
    r"\bprocdump(?:64)?(?:\.exe)?\b[^\n]{0,120}\blsass(?:\.exe)?\b"
)
_CRED_REG_SAVE_RE = re.compile(
    r"\breg(?:\.exe)?\s+save\s+(?:hklm\\+)?(?:sam|system|security)\b"
)
_CRED_NTDSUTIL_RE = re.compile(
    r"\bntdsutil(?:\.exe)?\b[\s\S]{0,160}\b(?:ac\s+i\s+ntds|ifm)\b"
)
_CRED_MIMIKATZ_RE = re.compile(r"\b(?:mimikatz|sekurlsa|invoke-mimikatz)\b")
_CRED_ESENTUTL_RE = re.compile(r"\besentutl(?:\.exe)?\b[^\n]{0,160}\bntds\.dit\b")
_CRED_BROWSER_FILE_RE = re.compile(
    r"login data\b|web data\b|logins\.json\b|key4\.db\b|cookies\.sqlite\b|"
    r"(?:google\\+chrome|microsoft\\+edge|bravesoftware|opera software|mozilla\\+firefox|"
    r"user data|profiles)[^\n]{0,80}\bcookies\b"
)
_CRED_BROWSER_ACTION_RE = re.compile(
    r"\b(?:copy|xcopy|copy-item|copyfile|compress-archive|makecab|7za?|rar)(?:\.exe)?\b|"
    r"\.copy\b|file\s*\]?\s*::\s*copy\b"
)
_CRED_BROWSER_DEST_RE = re.compile(
    r"%temp%|%tmp%|users[\\/]+public|programdata|/tmp/|[\\/]temp[\\/]|"
    r"\$env:(?:temp|tmp|public|programdata)|uploadfile|-infile\b|"
    r"invoke-webrequest|invoke-restmethod|webclient|https?://|\.zip\b|\.rar\b|\.7z\b"
)
_CRED_WIFI_DUMP_RE = re.compile(
    r"\bnetsh(?:\.exe)?\s+wlan\s+show\s+profiles?\b[^\n]{0,200}\bkey\s*=\s*clear\b"
)
_CRED_MINIDUMP_WRITE_RE = re.compile(r"\bminidumpwritedump\b")
_CRED_SSH_PATH_RE = re.compile(r"\.ssh\b")
_CRED_SSH_KEY_RE = re.compile(r"id_(?:rsa|ed25519|ecdsa|dsa)\b")
_STOP_CRITICAL_RE = re.compile(
    r"\bstop-process\b[^\n]{0,100}(?:-name\s+)?[\"']?(winlogon|lsass|csrss|smss|wininit)\b"
)
_WMI_PERSIST_ACTION_RE = re.compile(
    r"\bspawninstance_?|\bput_|set-wmiinstance|set-ciminstance|new-ciminstance|"
    r"register-cimindicationevent|invoke-cimmethod|\bmofcomp(?:\.exe)?\b|"
    r"\bwmic(?:\.exe)?\b[^\n]{0,200}\bcreate\b"
)


def _browser_credential_steal(low: str) -> bool:
    if not _CRED_BROWSER_FILE_RE.search(low):
        return False
    for match in _CRED_BROWSER_FILE_RE.finditer(low):
        window = low[max(0, match.start() - 300): match.end() + 300]
        if _CRED_BROWSER_ACTION_RE.search(window) and _CRED_BROWSER_DEST_RE.search(window):
            return True
    return False


def _lsass_minidump_api(low: str) -> bool:
    if "lsass" not in low or not _CRED_MINIDUMP_WRITE_RE.search(low):
        return False
    for match in _CRED_MINIDUMP_WRITE_RE.finditer(low):
        window = low[max(0, match.start() - 600): match.end() + 600]
        if "lsass" in window:
            return True
    return False


def _ssh_private_key_steal(low: str) -> bool:
    if not _CRED_SSH_PATH_RE.search(low) or not _CRED_SSH_KEY_RE.search(low):
        return False
    for match in _CRED_SSH_KEY_RE.finditer(low):
        if low[match.end():].startswith(".pub"):
            continue
        window = low[max(0, match.start() - 300): match.end() + 300]
        if (
            _CRED_SSH_PATH_RE.search(window)
            and _CRED_BROWSER_ACTION_RE.search(window)
            and _CRED_BROWSER_DEST_RE.search(window)
        ):
            return True
    return False


def _gpp_cpassword_extract(low: str) -> bool:
    if not _GPP_CPASSWORD_RE.search(low) or not _GPP_TARGET_RE.search(low):
        return False
    for match in _GPP_CPASSWORD_RE.finditer(low):
        window = low[max(0, match.start() - 600): match.end() + 600]
        if _GPP_TARGET_RE.search(window):
            return True
    return False


def _collect_credentials(ctx: _Ctx) -> list[dict[str, Any]]:
    """LSASS 内存转储、注册表 hive 导出、NTDS 提取与 Mimikatz 关键字。"""
    low = ctx.low
    has_cred_gate = (
        "lsass" in low or "comsvcs" in low or "procdump" in low
        or "mimikatz" in low or "sekurlsa" in low or "ntdsutil" in low
        or "esentutl" in low or "minidumpwritedump" in low
        or ("reg" in low and "save" in low)
    )
    if not has_cred_gate and not (
        "login data" in low or "logins.json" in low or "key4.db" in low
        or "cookies" in low or "wlan" in low
    ) and not _CRED_SSH_PATH_RE.search(low) and not _GPP_CPASSWORD_RE.search(low):
        return []
    hits: list[dict[str, Any]] = []
    if has_cred_gate and (
        _CRED_COMSVCS_RE.search(low)
        or _CRED_PROCDUMP_RE.search(low)
        or _CRED_REG_SAVE_RE.search(low)
        or _CRED_NTDSUTIL_RE.search(low)
        or _CRED_MIMIKATZ_RE.search(low)
        or _CRED_ESENTUTL_RE.search(low)
        or _lsass_minidump_api(low)
    ):
        hits.append(_signal("credential_dump"))
    if _browser_credential_steal(low):
        hits.append(_signal("credential_browser_steal"))
    if _ssh_private_key_steal(low):
        hits.append(_signal("credential_ssh_key_steal"))
    if _gpp_cpassword_extract(low):
        hits.append(_signal("credential_gpp_cpassword"))
    if _CRED_WIFI_DUMP_RE.search(low):
        hits.append(_signal("credential_wifi_dump"))
    return hits


def _collect_defense_evasion(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    av_service_names = (
        r"windefend|windows defender|sense|securityhealthservice|wdnissvc|wuauserv|sharedaccess|mpssvc|"
        r"mcafee|mcshield|avast|avastsvc|avgsvc|avp|kaspersky|ekrn|eset|nod32|symantec|"
        r"ccsvchst|avguard|360rp|360sd|360safe|360tray|zhudongfangyu|qqpcmgr"
    )
    if re.search(
        rf"\b(?:net|sc(?:\.exe)?)\s+(?:stop|delete)\s+[\"']?(?:{av_service_names})\b|"
        rf"\bsc(?:\.exe)?\s+config\s+[\"']?(?:{av_service_names})\b[^\n]{{0,80}}\bstart=\s*disabled\b|"
        rf"\bstop-service\b[^\n]{{0,120}}\b(?:{av_service_names})\b|"
        rf"\bset-service\b[^\n]{{0,120}}\b(?:{av_service_names})\b[^\n]{{0,120}}-startuptype\s+disabled\b|"
        rf"\bset-service\b[^\n]{{0,120}}-startuptype\s+disabled\b[^\n]{{0,120}}\b(?:{av_service_names})\b|"
        rf"\bstop-process\b[^\n]{{0,100}}\b(?:msmpeng|msascui|avp|ekrn|ccsvchst|avguard|360tray|"
        rf"qqpcmgr|zhudongfangyu|avastsvc|avgsvc|mcshield)\b",
        low,
    ):
        hits.append(_signal("defense_av_disable"))
    elif "taskkill" in low and re.search(
        r"\b(?:msmpeng|msascui|avp|ekrn|ccsvchst|avguard|360tray|qqpcmgr|zhudongfangyu|"
        r"avastsvc|avgsvc|mcshield)\.exe\b",
        low,
    ):
        hits.append(_signal("defense_av_disable"))

    if ("reg delete" in low or "regdelete" in low) and "currentversion" in low:
        if re.search(r"reg(?:\.exe)?\s+delete\b|regdelete\b", low) and re.search(
            r"currentversion\\+run(?:once)?\b", low
        ) and re.search(
            r"avp|norton|navw|kaspersky|mcafee|panda|trend|nod32|eset|symantec|zonealarm|truevector|security",
            low,
        ):
            hits.append(_signal("defense_av_registry_delete"))

    if "netsh" in low:
        if re.search(
            r"\bnetsh\s+(?:advfirewall\s+set\s+[^\n]{0,80}\bstate\s+off\b|"
            r"(?:advfirewall\s+)?firewall\s+set\s+[^\n]{0,120}\b(?:off|disable)\b)",
            low,
        ):
            hits.append(_signal("defense_firewall_disable"))
    if "set-netfirewallprofile" in low and re.search(r"-enabled[\s:]+[\"']?\$?false\b", low):
        hits.append(_signal("defense_firewall_disable"))
    if _firewall_registry_disable(low):
        hits.append(_signal("defense_firewall_disable"))
    if _defender_registry_tamper(low):
        hits.append(_signal("defense_defender_registry"))
    if _uac_registry_disable(low):
        hits.append(_signal("defense_uac_registry_disable"))
    if _lsa_ppl_disable(low):
        hits.append(_signal("defense_lsa_ppl_disable"))
    if _powershell_logging_disable(low):
        hits.append(_signal("defense_powershell_logging_disable"))
    if _MPCMD_DEF_REMOVE_RE.search(low):
        hits.append(_signal("defense_defender_definitions_remove"))

    if ("disabletaskmgr" in low or "disableregistrytools" in low or "disablecmd" in low
            or "nofolderoptions" in low or "hidefileext" in low or "norun" in low
            or "nodriveautorun" in low):
        if re.search(
            r"disabletaskmgr|disableregistrytools|disablecmd|nofolderoptions|hidefileext|norun\b|nodriveautorun",
            low,
        ) and re.search(r"reg(?:\.exe)?\s+add|reg\.?write\b|(?:set|new)-itemproperty", low):
            hits.append(_signal("defense_policy_sabotage"))

    if ("wevtutil" in low or "clear-eventlog" in low) and re.search(
        r"wevtutil(?:\.exe)?\s+cl\b|clear-eventlog\b", low
    ):
        hits.append(_signal("defense_wevtutil_clear"))
    if ("eventlog" in low or "wevtutil" in low) and re.search(
        r"""\b(?:net|sc(?:\.exe)?)\s+(?:stop|delete)\s+["']?eventlog\b|"""
        r"""\bsc(?:\.exe)?\s+config\s+["']?eventlog\b[^\n]{0,80}\bstart=\s*disabled\b|"""
        r"\bstop-service\b[^\n]{0,120}\beventlog\b|"
        r"\bset-service\b[^\n]{0,120}\beventlog\b[^\n]{0,120}-startuptype\s+disabled\b|"
        r"\bset-service\b[^\n]{0,120}-startuptype\s+disabled\b[^\n]{0,120}\beventlog\b|"
        r"\bwevtutil(?:\.exe)?\s+sl\b[^\n]{0,160}\b"
        r"(?:eventlog|application|system|security|setup|forwardedevents)\b"
        r"[^\n]{0,100}/(?:e|enabled):false\b",
        low,
    ):
        hits.append(_signal("defense_eventlog_disable"))
    if _rdp_enable(low):
        hits.append(_signal("defense_rdp_enable"))

    if "taskkill" in low:
        critical = re.findall(
            r"taskkill[^\n]{0,80}/im\s+[\"']?(services|winlogon|svchost|csrss|lsass|smss|wininit)\.exe",
            low,
        )
        core = re.findall(
            r"taskkill[^\n]{0,80}/im\s+[\"']?(winlogon|lsass|csrss|smss|wininit)\.exe",
            low,
        )
        if core:
            hits.append(_signal("defense_process_kill_critical", f"{len(set(core))} 个核心系统进程"))
        elif len(set(critical)) >= 2:
            hits.append(_signal("defense_process_kill_critical", f"{len(set(critical))} 个系统进程"))

    if "stop-process" in low:
        match = _STOP_CRITICAL_RE.search(low)
        if match:
            hits.append(_signal("defense_process_kill_critical", f"Stop-Process {match.group(1)}"))

    if ("attrib" in low or "setfileattr" in low) and re.search(
        r"attrib\s+\+h\b|attributes\s*=.*\bor\s+2\b|setfileattr", low
    ):
        hits.append(_signal("hidden_files_attr"))
    return hits


def _collect_worm(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if "outlook.application" in low:
        if re.search(r"mapi|addresslists|addressentries", low) and re.search(
            r"\.send\b|createitem", low
        ):
            hits.append(_signal("email_worm_outlook"))
    has_self_ref_tokens = (
        "scriptfullname" in low or "scriptname" in low or "%0" in low
        or "myinvocation" in low
    )
    self_ref = re.search(
        r"wscript\.scriptfullname|wscript\.scriptname|%0\b|\$myinvocation\.mycommand|scriptname\b",
        low,
    ) if has_self_ref_tokens else None
    has_copy_tokens = (
        ".copy" in low or "filecopy" in low or "copyfile" in low
        or "readall" in low or "getfile" in low
    )
    copy_self = re.search(
        r"\.copy\s|filecopy|copyfile|readall|opentextfile\s*\(\s*wscript|getfile\s*\(\s*wscript",
        low,
    ) if has_copy_tokens else None
    infect = re.search(
        r"opentextfile[\s\S]{0,220}(?:,\s*2\b|forwriting|write)|createfile|\.write\b|writeline",
        low,
    ) if ("opentextfile" in low or "createfile" in low or "write" in low) else None
    ext_filter = None
    if self_ref is not None or copy_self is not None:
        ext_filter = re.search(
            r"\.vbs\b|\.vbe\b|\.js\b|\.jse\b|\.hta\b|\.jpg\b|\.jpeg\b|\.mp3\b|\.doc\b", low
        )
    # 真正的自复制要能证明「复制的源就是自己」，而不是任意 Copy 调用。
    copy_self_evidence = re.search(
        r"(?:\.copy\s*[^\n]{0,120}(?:scriptfullname|%0\b)|"
        r"(?:filecopy|copyfile)\s+[^\n]{0,160}(?:scriptfullname|%0\b)|"
        r"open(?:text)?file\s*\(\s*(?:wscript\.)?scriptfullname|"
        r"getfile\s*\(\s*(?:wscript\.)?scriptfullname)",
        low,
    )
    script_ext_write = re.search(
        r"(?:createfile|createtextfile|open(?:text)?file|\.write\b|savetofile)"
        r"[\s\S]{0,220}\.(?:vbs|vbe|js|jse|bat|cmd|exe|hta|scr)\b",
        low,
    )
    if self_ref and copy_self_evidence and (infect or ext_filter or script_ext_write):
        hits.append(_signal("worm_self_replication"))
    if (".drives" in low or "drivetype" in low or "get-psdrive" in low or "driveletter" in low):
        # 必须证明「磁盘枚举循环体内」确实在复制/写入自身或 AutoRun/可执行
        # 载荷。原全局拼装会被 Office 激活脚本里查找 slui.exe/mofcomp.exe
        # 的 For Each Drv In objFSO.Drives 循环加上别处的 ReadAll 误触发。
        drive_enum = re.search(
            r"for\s+each\s+\w+\s+in\s+[^\r\n]{0,120}\.drives|"
            r"for\s*\(\s*[^\r\n)]{0,80}\.drives|"
            r"\bdrivetype\b|get-psdrive",
            low,
        )
        if drive_enum is not None:
            window = low[drive_enum.start(): drive_enum.start() + 2000]
            drive_write = re.search(
                r"copyfile\b|\.copy\s|createtextfile\b|"
                r"open(?:text)?file[^\r\n]{0,140}(?:forwriting|,\s*2\b)|"
                r"copy-item\b|set-content\b|out-file\b|writeall|\bwrite\s*\(",
                window,
            )
            spread_target = re.search(
                r"scriptfullname|scriptname|%0\b|\$myinvocation|pscommandpath|"
                r"autorun\.inf|driveletter\s*&\s*[\"']\\|\.rootfolder|"
                r"[a-z]\s*:\s*\\+[^\r\n]{0,80}\.(?:vbs|vbe|js|jse|bat|cmd|exe|scr)\b",
                window,
            )
            if drive_write and spread_target:
                hits.append(_signal("worm_drive_spread"))
    if ("opentextfile" in low or "openfile" in low) and (self_ref or copy_self_evidence):
        if re.search(
            r"open(?:text)?file[\s\S]{0,260}(?:,\s*2\b|forwriting)[\s\S]{0,260}(?:write|savetofile)",
            low,
        ):
            hits.append(_signal("worm_file_infection"))
    if "script.ini" in low and "mirc" in low and re.search(r"dcc\s+send|/dcc", low):
        hits.append(_signal("worm_mirc_spread"))
    if "autorun.inf" in low and re.search(r"\[autorun\]|shellexecute", low):
        hits.append(_signal("worm_autorun_inf"))
    if "classes\\" in low or "shell\\open" in low or "hkcr" in low or "hkey_classes_root" in low:
        assoc_match = re.search(
            r"(?:classes\\+|hkcr:(?:[\\/]+)?|hkcr\\+|registry::hkey_classes_root\\+)"
            r"(?:txtfile|hlpfile|regfile|chmfile|chm\.file|exefile|batfile|inifile|"
            r"cmdfile|vbsfile|jsfile|jsefile|wsffile)",
            low,
        )
        if assoc_match and re.search(r"shell\\+open\\+command", low) and re.search(
            r"reg\.?write\b|reg(?:\.exe)?\s+add|(?:set|new)-itemproperty", low
        ):
            script_class = re.search(
                r"vbsfile|jsfile|jsefile|wsffile", assoc_match.group(0)
            )
            if script_class:
                # vbs/js 自身的 open 命令本来就是脚本宿主，安装/修复工具
                # （如 Debugging Tools 的 adplus_old.vbs）把它写回系统
                # CScript/WScript 属于正常动作；只有写命令的值被改成
                # powershell、远程/用户目录路径等异常目标才算劫持。
                line = _line_around(low, assoc_match.start(), assoc_match.end())
                suspicious_value = re.search(
                    r"powershell|pwsh|mshta|rundll32|regsvr32|cmd(?:\.exe)?\b|"
                    r"https?://|%temp%|%tmp%|%appdata%|appdata|users\\|programdata|"
                    r"\\\\[^\s\"']*\.(?:exe|vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|scr)\b",
                    line,
                )
                if not suspicious_value:
                    assoc_match = None
            if assoc_match:
                hits.append(_signal("file_association_hijack"))

    if ctx.kind in ("bat",) and "echo" in low:
        # 只统计「echo 出来的内容本身就有下一阶段恶意行为」的脚本生成行。
        # 大量合法安装器也会 echo >> temp.vbs 刷新环境变量；不要求内容特征
        # 会把它们全打成可疑。
        writes = 0
        for match in re.finditer(
            r"\becho\b[^\r\n]{0,220}>>?\s*[\"']?[^\s\"']+\.(?:bat|vbs|js|ps1|reg|hta)\b",
            low,
        ):
            line = match.group(0)
            if re.search(
                r"\btasklist\b|\bsc\s+(?:start|create|delete)\b|\breg(?:\.exe)?\s+add\b|"
                r"\bnet\s+(?:stop|user|localgroup)\b|\bvssadmin\b|\bbcdedit\b|"
                r"\bcertutil\b|\bbitsadmin\b|\bpowershell\b|\bmshta\b|"
                r"\bstart\s+[\w\"]|\bdel\s+/|\brd\s+/s|\brundll32\b|\bregsvr32\b|"
                r"wscript\.exe|cscript\.exe",
                line,
            ):
                writes += 1
        if writes >= 2:
            hits.append(_signal("script_writes_script", f"{writes} 处"))
    return hits


_BROWSER_POPUP_RE = re.compile(r"window\.open\s*\(|(?:^|[^.\w])openwindow\s*\(")
_BROWSER_LOOP_RE = re.compile(
    r"(?:for|while)\s*\([^)\r\n]{0,200}\)\s*\{?[^}]{0,400}"
    r"(?:window\.open\s*\(|(?:^|[^.\w])openwindow\s*\()"
)
_BROWSER_KEYBOARD_RE = re.compile(
    r"(?:keycode|which|key)\s*=+\s*[\"']?(?:18|115|17|46)[\"']?"
    r"[^\r\n]{0,160}(?:return\s+false|preventdefault\s*\(|keycode\s*=\s*0\b)"
    r"|(?:return\s+false|preventdefault\s*\()[^\r\n]{0,160}"
    r"(?:keycode|which|key)\s*=+\s*[\"']?(?:18|115|17|46)[\"']?"
)
_BROWSER_FAVORITE_RE = re.compile(
    r"window\.external\s*\.\s*addfavorite\b|\bexternal\s*\.\s*addfavorite\s*\("
)


def _collect_browser(ctx: _Ctx) -> list[dict[str, Any]]:
    """浏览器页面/扩展 JS 的恶作剧特征（单独成组，用于区分浏览器 JS 与 WSH JS）。"""
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if "window.open" not in low and "openwindow" not in low:
        return hits
    positions = [m.start() for m in _BROWSER_POPUP_RE.finditer(low)]
    popups = len(positions)
    if popups < 1:
        return hits
    # 弹窗风暴必须表现为「同一小段代码里密集打开 4 个以上窗口」或循环里
    # window.open；大型 SPA/Office/Adobe bundle 全文零散出现几次
    # window.open，或 minified 代码里相邻的多个设置页打开函数，不算风暴。
    dense = any(
        positions[index + 3] - positions[index] <= 1500
        for index in range(max(0, popups - 3))
    )
    loop = bool(_BROWSER_LOOP_RE.search(low))
    if not (dense or loop):
        return hits
    # 收藏夹 API 本身（external.AddFavorite）才计数，图标名 AddFavorite
    # 之类普通标识符不算。
    favorite = bool(_BROWSER_FAVORITE_RE.search(low))
    # 必须实际拦截关闭键（Alt+F4/Ctrl/Delete 等）并阻止默认动作，普通
    # onkeydown/keyCode 比较（菜单、快捷键、Esc 处理）不算。
    keyboard = bool(_BROWSER_KEYBOARD_RE.search(low))
    # onunload 也要和弹窗调用在同一小段代码里（典型恶作剧：离开时重新
    # 弹窗），不能拿大 bundle 里任意 beforeunload 监听拼凑组合。
    onunload = bool(re.search(
        r"(?:onunload|onbeforeunload|addeventlistener\s*\(\s*['\"](?:unload|beforeunload)['\"])"
        r"[^\r\n]{0,400}(?:window\.open\s*\(|(?:^|[^.\w])openwindow\s*\()",
        low,
    ))
    if favorite or keyboard or onunload:
        hits.append(_signal("browser_prank", f"window.open/openWindow x{popups}"))
    hits.append(_signal("browser_popup_storm", f"window.open/openWindow x{popups}"))
    if keyboard:
        hits.append(_signal("browser_key_intercept"))
    if favorite:
        hits.append(_signal("browser_favorite"))
    return hits


_WSH_LOCAL_RES = {
    "wscript": re.compile(r"wscript\s*(?:\.|\.exe\b)"),
    "cscript": re.compile(r"cscript\.exe\b"),
    "wshshell": re.compile(r"\bwshshell\b"),
    # 浏览器兼容层也会 new ActiveXObject("htmlfile")（Swagger UI 等），
    # 这不是 WSH；只有危险 ProgID 才算 WSH 标记。
    "activexobject": re.compile(
        r"new\s+activexobject\s*\(\s*[\"'](?:wscript\.shell|wscript\.network|"
        r"scripting\.filesystemobject|shell\.application|adodb\.stream|msxml2\.xmlhttp)"
    ),
    "createobject": re.compile(
        r"createobject\s*\(\s*[\"'](?:wscript\.shell|wscript\.network|"
        r"scripting\.filesystemobject|shell\.application|adodb\.stream)"
    ),
    "shell.application": re.compile(r"shell\.application\s*[.)]"),
}


def _has_wsh_markers(low: str) -> bool:
    """是否有 Windows Script Host / ActiveX 痕迹（区分浏览器 JS 与 WSH JS）。

    必须用词边界/带引号的 ProgID：浏览器 bundle 里 "allowscriptlevelchange"
    （含 wscript）和 `x.createobject(a,b)` 这类方法调用会把朴素子串判断打穿。
    2MB 的压缩 JS 上直接跑大正则要 80~100ms；这里先用 C 级 `find` 定位
    token，只在 token 附近 ±64 字符窗口里跑小正则。
    """
    for token, pattern in _WSH_LOCAL_RES.items():
        index = low.find(token)
        attempts = 0
        while index >= 0 and attempts < 8:
            window = low[max(0, index - 12):index + 64]
            if pattern.search(window):
                return True
            attempts += 1
            index = low.find(token, index + len(token))
    return False


def _collect_misc(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if any(tok in low for tok in ("fodhelper", "computerdefaults", "sdclt", "eventvwr")):
        for match in re.finditer(r"\b(?:fodhelper|computerdefaults|sdclt|eventvwr)(?:\.exe)?\b", low):
            window = low[max(0, match.start() - 500): match.end() + 500]
            if re.search(r"hkc?u\\+software\\+classes|hkcr:[\\/]", window) and re.search(
                r"ms-settings|mscfile|\\+shell\\+open\\+command|delegateexecute",
                window,
            ):
                hits.append(_signal("uac_bypass_fodhelper"))
                break
    if _installutil_uac_bypass(low):
        hits.append(_signal("uac_bypass_installutil"))
    if ("vmware" in low or "virtualbox" in low or "qemu" in low
            or "hyper-v" in low or "vbox" in low):
        if re.search(r"win32_computersystem|manufacturer|model", low):
            hits.append(_signal("vm_detect"))
    if "debugger" in low or "isdebuggerpresent" in low:
        if re.search(r"isdebuggerpresent|checkremotedebuggerpresent", low):
            hits.append(_signal("anti_debug"))
    if "runas" in low and re.search(r"runas\b|verb\s+runas|shell\.execute", low) and re.search(
        r"scriptfullname|%0\b|\.exe\b|\.vbs\b", low
    ):
        hits.append(_signal("elevation_request"))
    return hits


_VBS_SHELL_PAYLOAD_RE = re.compile(
    r"https?://|\\\\|powershell|pwsh|wscript|cscript|mshta|regsvr32|rundll32|"
    r"cmd(?:\.exe)?\b|(?:%temp%|%tmp%|appdata|users\\public|\\temp\\)[^\r\n>]*"
    r"\.(?:exe|vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|scr)\b|"
    r"\s-(?:enc|encodedcommand)\b|frombase64|base64|"
    r"chr\s*\(|vssadmin|bcdedit|schtasks|wmic|taskkill|certutil|bitsadmin|"
    r"net(?:1)?(?:\.exe)?\s+(?:user|stop|share|localgroup)|"
    r"sc(?:\.exe)?\s+(?:create|delete|stop|config)|"
    r"del\s+/[a-z]|format\s+[a-z]:"
)
_VBS_IE_SUSPICIOUS_RE = re.compile(
    r"https?://|\\\\|javascript:|vbscript:|executescript|"
    r"\bvisible\s*=\s*(?:0|false|\$false)\b|"
    r"\.silent\s*=\s*(?:true|-1|\$true)\b"
)
# 变量赋值的 RHS 解析只认强载荷特征，刻意不含裸 "cmd"、普通 "cmd /c"
# 调用或 chr(34) 引号拼接：Debugging Tools 的 adplus_old.vbs 会构造
# "cmd /c tlist.exe ..." / cdb 命令再 .Run，解析变量后不能把它误判；
# powershell、vssadmin、schtasks、远程 URL、临时目录脚本等强特征才计入。
_VBS_RUN_STRONG_RE = re.compile(
    r"https?://|\\\\|powershell|pwsh|wscript|cscript|mshta|regsvr32|rundll32|"
    r"(?:%temp%|%tmp%|appdata|users\\public|\\temp\\)[^\r\n>]*"
    r"\.(?:exe|vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|scr)\b|"
    r"\s-(?:enc|encodedcommand)\b|frombase64|base64|"
    r"vssadmin|bcdedit|schtasks|wmic|taskkill|certutil|bitsadmin|"
    r"net(?:1)?(?:\.exe)?\s+(?:user|stop|share|localgroup)|"
    r"sc(?:\.exe)?\s+(?:create|delete|stop|config)|"
    r"del\s+/[a-z]|format\s+[a-z]:"
)
_VBS_RUN_ARG_RE = re.compile(r"\.(?:run|exec)\s*\(?\s*([a-z_][a-z0-9_.]*)")


def _vbs_assignment_rhs(low: str, line_start: int, var: str) -> str | None:
    """在 .Run/.Exec 调用前最近的赋值行里解析简单变量 RHS。

    只处理 ``var = ...`` / ``Set var = ...`` 的单行赋值，找不到返回 None。
    """
    prefix = low[max(0, line_start - 1600): line_start]
    for raw_line in reversed(prefix.splitlines()):
        line = raw_line.strip()
        if not line or line.startswith("'") or line.startswith("//"):
            continue
        for kw in ("set ", "var ", "let ", "const "):
            if line.startswith(kw):
                line = line[len(kw):].lstrip()
                break
        eq = line.find("=")
        if eq <= 0:
            continue
        if line[:eq].strip() == var:
            return line[eq + 1:].strip()
    return None


def _collect_vbs(ctx: _Ctx) -> list[dict[str, Any]]:
    """VBS/JS 宿主的执行链：WScript.Shell/GetObject + .Run/.Exec、IE 自动化。"""
    hits: list[dict[str, Any]] = []
    # 这些规则只适用于能执行 VBScript/JScript 的宿主格式。PowerShell 的
    # 帮助注释、.ps1 里的 COM 调用不应套用 VBS 正则（OSPP.PS1 曾被
    # 注释里的 ". Run the /dstatus" 和 Show-IePopUp 误判）。
    if ctx.kind not in ("vbs", "js", "wsf", "hta"):
        return hits
    low = ctx.low
    shell = bool(re.search(
        r"(?:createobject|getobject)\s*\(\s*[\"']?(?:wscript\.shell|shell\.application)|"
        r"\bwscript\.shell\b|\bshell\.application\b",
        low,
    ))
    if shell:
        # 方法名与点之间不允许空白：否则 "foo. Run the option" 这样的
        # 帮助文本/注释会被当成 .Run 调用。且只在该调用所在逻辑行内
        # 出现可疑载荷时计入，正常 WshShell.Exec("slui.exe ...") 不报。
        for match in re.finditer(r"\.(?:run|exec)\b", low):
            line_start = low.rfind("\n", 0, match.start()) + 1
            line_end = low.find("\n", match.end())
            if line_end < 0:
                line_end = len(low)
            rel = match.start() - line_start
            line = low[line_start:line_end]
            window = line[max(0, rel - 120): rel + 420]
            if _VBS_SHELL_PAYLOAD_RE.search(window):
                hits.append(_signal("vbs_shell_run"))
                break
            # 变量构造的命令（psCmd = "powershell ..."; sh.Run psCmd, 0）
            # 在同变量赋值行里找强载荷；adplus 的 "cmd /k " 不命中。
            arg_match = _VBS_RUN_ARG_RE.match(line[rel: rel + 240])
            if arg_match:
                rhs = _vbs_assignment_rhs(low, line_start, arg_match.group(1))
                if rhs and _VBS_RUN_STRONG_RE.search(rhs):
                    hits.append(_signal("vbs_shell_run"))
                    break
    if "internetexplorer.application" in low:
        if re.search(r"\.document\.(?:documentelement|body|write)", low):
            hits.append(_signal("vbs_ie_auto"))
        else:
            for match in re.finditer(r"\.navigate\b", low):
                window = low[max(0, match.start() - 120): match.end() + 260]
                # 本地帮助/说明弹窗（OSPP 的 showIePopUp：.Navigate strPath、
                # .Visible = 1）不是下载执行；只有远程地址、隐藏窗口或
                # 注入内容才算 IE 自动化载荷。
                if _VBS_IE_SUSPICIOUS_RE.search(window):
                    hits.append(_signal("vbs_ie_auto"))
                    break
    elif re.search(r"shell\.application", low) and re.search(r"\.shellexecute\b", low):
        # Shell.Application.ShellExecute 常用于标准 UAC 自提权（runas 启动自身），
        # 不能一概按 IE 自动化下载/执行告警；仅当其目标是远程地址、脚本宿主、
        # 系统命令行/编码载荷或临时目录中的可执行/脚本时才计入。
        for match in re.finditer(r"\.shellexecute\b", low):
            tail = low[match.start(): match.start() + 320]
            cut = len(tail)
            for sep in ("\n", ">"):
                pos = tail.find(sep)
                if pos >= 0:
                    cut = min(cut, pos)
            if _VBS_SHELL_PAYLOAD_RE.search(tail[:cut]):
                hits.append(_signal("vbs_ie_auto"))
                break
    return hits


def _collect_shell(ctx: _Ctx) -> list[dict[str, Any]]:
    """Linux shell dropper：wget/curl 下载后 chmod/管道/解释器执行。"""
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if not (low.lstrip().startswith("#!") or "wget " in low or "curl " in low):
        return hits
    if re.search(r"\b(?:wget|curl)\b", low) and _URL_RE.search(low):
        if re.search(
            r"chmod\s+[+0-7]*[xX]|chmod\s+777|\|\s*(?:(?:ba|da|a|z)?sh|python\d*|perl|ruby|node|php)\b|"
            r"\b(?:sh|bash|dash|ash|zsh|python\d*|perl|ruby|node|php)\s+/(?:tmp|var/tmp|dev/shm)/\S+|"
            r"(?:&&|;)\s*/(?:tmp|var/tmp|dev/shm)/\S+|"
            r"(?:&&|;)\s*(?:ba|da|a|z)?sh\s+[^\s;&|]+|"
            r"(?:&&|;)\s*\./\S+",
            low,
        ):
            hits.append(_signal("shell_remote_pipe"))
    if ("masscan" in low and re.search(
            r"masscan\b[^\n]*(?:--range|--ports|--max-rate)|\./masscan\b", low)
            and re.search(r"\b(?:brute(?:-?force)?|banner|hydra|medusa|patator|sshpass|found\.ssh)\b",
                          low)
            and re.search(r"\b(?:ssh|22|banner|brute|found\.ssh)\b", low)):
        hits.append(_signal("shell_masscan_bruteforce"))
    return hits


def _reverse_shell_activity(low: str) -> bool:
    """交互式反弹 Shell：.NET TcpClient/GetStream、原始 Socket、/dev/tcp 或 nc/socat exec。"""
    if "tcpclient" in low:
        if re.search(r"\.(?:getstream|connect(?:async)?)\s*\(", low):
            exec_cmd = re.search(
                r"\b(?:iex|invoke-expression|cmd(?:\.exe)?\s*/c|powershell(?:\.exe)?|pwsh(?:\.exe)?|"
                r"/bin/(?:ba)?sh|bash\s+-i|sh\s+-i)\b",
                low,
            )
            io = re.search(
                r"\.(?:read|readline|readtoend|write|writeline)\w*\s*\(|streamreader|streamwriter",
                low,
            )
            if exec_cmd or (io and any(tok in low for tok in ("while", "$true", "for (", "for("))):
                return True
    if "system.net.sockets.socket" in low or "net.sockets.socket" in low:
        if re.search(r"\.connect(?:async)?\s*\(", low) and re.search(
            r"\.(?:send|receive)\w*\s*\(", low
        ):
            return True
    if "/dev/tcp/" in low or "/dev/udp/" in low:
        if re.search(
            r"(?:>&|0>&1|/bin/(?:ba)?sh|bash\s+-i|\bsh\s+-i\b|\bnc\b|ncat|socat)", low
        ):
            return True
    if re.search(
        r"\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s(?:-e|--exec)\s+(?:/bin/)?(?:ba?sh|cmd(?:\.exe)?)\b",
        low,
    ):
        return True
    if re.search(
        r"\bsocat\b[^\n]{0,200}\bexec:(?:/bin/)?(?:ba?sh|cmd(?:\.exe)?)\b",
        low,
    ):
        return True
    if (
        "socket.socket(" in low
        and re.search(r"\.connect\s*\(\s*\(\s*['\"][^'\"]+['\"]\s*,\s*\d+", low)
        and re.search(r"(?:dup2|subprocess|/bin/(?:ba)?sh|cmd\.exe|os\.system)", low)
    ):
        return True
    return False


def _spyware_keylogger(low: str) -> bool:
    if "getasynckeystate" in low:
        if re.search(r"\b(?:while|for)\s*\(|\btimer\b|wscript\.sleep|start-sleep", low):
            return True
    if "setwindowshookex" in low and re.search(r"wh_keyboard|keyboard|0x1\b|\b13\b", low):
        if re.search(r"getmessage|peekmessage|while|timer|callnexthookex", low):
            return True
    return False


def _spyware_screen_capture(low: str) -> bool:
    if "copyfromscreen" in low:
        if ("bitmap" in low or "system.drawing" in low) and re.search(
            r"\.save\s*\(|memorystream|tobase64|upload|\.write\s*\(", low
        ):
            return True
    if ("bitblt" in low or "printwindow" in low) and "createcompatiblebitmap" in low:
        if "bitmap" in low or "save" in low or "getdibits" in low:
            return True
    return False


def _collect_remote_spyware(ctx: _Ctx) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    low = ctx.low
    if _reverse_shell_activity(low):
        hits.append(_signal("reverse_shell"))
    if _spyware_keylogger(low):
        hits.append(_signal("spyware_keylogger"))
    if _spyware_screen_capture(low):
        hits.append(_signal("spyware_screen_capture"))
    return hits


def _collect_signals(ctx: _Ctx) -> list[dict[str, Any]]:
    # 命令/持久化/破坏性规则只看「去 Base64」的文本：既避免随机 Base64
    # 字符造成关键字巧合，也把大脚本的扫描长度降一个量级。混淆规则仍用
    # 原文（要统计 Base64/Chr/拼接）。
    #
    # 浏览器 JS（扩展/Electron/网页 bundle）和 WSH JS 共用 .js 扩展名，但
    # 前者没有 WScript/ActiveX 能力。实测浏览器 bundle 里的 eval/fromCharCode
    # /XMLHTTP 字符串会把 PowerShell/持久化规则打成误报（360se6 扩展、
    # pdf.js 等 8/700）。所以纯浏览器 JS 只跑浏览器恶作剧规则；真 WSH JS
    # （出现 WScript/ActiveXObject/CreateObject）仍走完整规则集。
    browser_only = ctx.kind == "js" and not _has_wsh_markers(ctx.low)
    rule_ctx = replace(ctx, low=ctx.compact)
    if browser_only:
        dispatch: list[tuple[Any, _Ctx]] = [(_collect_browser, rule_ctx)]
    else:
        dispatch = [
            (_collect_watchdog, rule_ctx),
            (_collect_scheduled_tasks, rule_ctx),
            (_collect_powershell, rule_ctx),
            (_collect_downloaders, rule_ctx),
            (_collect_persistence, rule_ctx),
            (_collect_destructive, rule_ctx),
            (_collect_credentials, rule_ctx),
            (_collect_defense_evasion, rule_ctx),
            (_collect_worm, rule_ctx),
            (_collect_vbs, rule_ctx),
            (_collect_shell, rule_ctx),
            (_collect_remote_spyware, rule_ctx),
            (_collect_obfuscation, ctx),
            (_collect_misc, rule_ctx),
            (_collect_browser, rule_ctx),
        ]
    cols: list[list[dict[str, Any]]] = []
    for collect, arg in dispatch:
        try:
            cols.append(collect(arg))
        except Exception:
            # 单条规则组异常不能连带丢弃其他组已命中的证据。
            continue
    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    for group in cols:
        for hit in group:
            if hit["id"] in seen:
                continue
            seen.add(hit["id"])
            merged.append(hit)
    return merged


def guess_kind(text: str, suffix: str) -> str:
    suffix = suffix.lower()
    if suffix in _EXT_KIND:
        return _EXT_KIND[suffix]
    low = text[:4096].lower()
    if "<html" in low or "<script" in low:
        return "hta"
    if "@echo off" in low or "goto " in low or "tasklist" in low:
        return "bat"
    if "param(" in low or "$" in low and "get-" in low:
        return "ps1"
    if "createobject(" in low or "wscript." in low or "dim " in low:
        return "vbs"
    return "script"


def _looks_like_script_text(text: str) -> bool:
    """无扩展名时的内容闸门：只放过确实像脚本的文本。

    协议层偶尔只传 file_name 或被内部标签覆盖，导致 .py/.jar 文本以空 suffix
    进入脚本链；BAT 看门狗规则会误命中 Python 里的 ``sc start``/``tasklist``。
    这里要求首段出现 shebang/BAT/WSH/PowerShell 标记，避免把普通源码当脚本。
    """
    head = text.lstrip("\ufeff \t\r\n")[:4096].lower()
    if not head:
        return False
    markers = (
        "#!", "@echo", "rem ", "setlocal", "goto ", "call ", ":loop",
        "powershell", "pwsh", "cmd /", "cscript", "wscript", "mshta",
        "createobject", "getobject", "activexobject", "shell.application",
        "document.write", "unescape(", "<script", "on error resume next",
        "add-type", "runtime.interopservices", "frombase64string", "downloadstring",
        "eval(", "wget ", "curl ", "chmod ", "cd /tmp", "var ",
        "!@@@@!", "____|$|____", "reg add", "reg delete",
    )
    return any(marker in head for marker in markers)


def _analyze_python_text(text: str, kind: str, *, truncated: bool = False, filename: str = "") -> ScriptResult:
    """Python 规则实现（Rust 核心不可用时自动回退）。"""
    low = text.lower()
    # 浏览器 JS 只跑浏览器恶作剧规则：不必扫描几 MB 的 bundle 找 Base64，
    # 也不需要「去 Base64 的命令文本」。这同时把大 .js 的分析成本降下来。
    browser_only = kind == "js" and not _has_wsh_markers(low)
    b64_blobs = [] if browser_only else _find_base64_blobs(text)
    # 没有长 Base64 时不必再做一次全量替换（省下约 1~2ms/大文件）。
    rule = low if (browser_only or not b64_blobs) else _mask_long_base64(text).lower()
    compact = _normalize(rule, kind, merge_concat=not browser_only)
    ctx = _Ctx(
        text=text,
        low=low,
        rule=rule,
        compact=compact,
        kind=kind,
        line_count=text.count("\n") + 1,
        b64_blobs=b64_blobs,
        decoded_texts=[],
    )
    evidence = _collect_signals(ctx)

    # 第一层载荷：-EncodedCommand / FromBase64String / 内嵌脚本解码后再跑一次
    # （只做一层，且最多 2 段，防止解码炸弹/递归）。命中证据沿用原规则 ID，
    # 理由里注明「来自解码载荷」。
    if ctx.decoded_texts:
        for payload in ctx.decoded_texts[:2]:
            try:
                sub_kind = guess_kind(payload, "")
                if sub_kind == "script":
                    sub_kind = "ps1"
                sub_low = payload.lower()
                sub_rule = _mask_long_base64(payload).lower()
                sub_ctx = _Ctx(
                    text=payload,
                    low=sub_low,
                    rule=sub_rule,
                    compact=_normalize(sub_rule, sub_kind),
                    kind=sub_kind,
                    line_count=payload.count("\n") + 1,
                    b64_blobs=_find_base64_blobs(payload),
                    decoded_texts=[],
                    depth=1,
                )
                for item in _collect_signals(sub_ctx):
                    clone = dict(item)
                    clone["decoded"] = True
                    clone["reason"] = item["reason"] + "（来自解码后的内嵌载荷）"
                    evidence.append(clone)
            except Exception:
                continue

    result = _script_result_from_evidence(evidence, kind, truncated=truncated)
    intent = _intent_for_text(text, kind, filename)
    return _merge_script_intent(result, intent) if intent is not None else result
