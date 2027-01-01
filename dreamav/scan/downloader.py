"""下载器型安装包的静态行为线索（补「内层全清白 → 判 clean」的口子）。

背景
----
安装包完整拆开后内层 PE/脚本都干净时，§6.7 会把外壳结构分丢掉、判 clean。
但还有一类恶意安装包：**内层本来就只有一个下载器 stub**，恶意载荷在安装时从网络
拉取，静态拆包永远看不到。这里用「下载 API + 可疑 URL 形态 + 落地路径 + 执行链」
的组合给一个**保守的升级信号**，不是单独凭 URL 定罪。

设计约束（用户要求：规则要好，不能误报一大堆）
------------------------------------------------
1. 只在「安装包已完整拆开、内层全清白」后调用，普通 EXE 不受影响；
2. 有**有效签名**的安装包直接跳过（签名只证明完整性，但足以压掉绝大多数正规
   更新器/安装器）；
3. 只有**直接载荷 URL**（.exe/.dll/.msi/.zip/.7z/.ps1/.bat/.vbs 结尾）、
   **IP 字面量 URL** 或**可疑 TLD URL** 才计分；纯官网/更新域名不计分；
4. 命中只升到 ``suspicious``（不直接 malicious，避免把正规下载器打死）；
5. 证据按条列出，便于人工复核。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

__all__ = ["DownloaderHint", "evaluate_downloader"]

_URL_RE = re.compile(rb"https?://[A-Za-z0-9][^\s\"'<>\x00\\\x7f]{5,200}", re.IGNORECASE)
_PRINTABLE = re.compile(rb"[ -~]{5,}")

_DOWNLOAD_APIS = (
    b"urldownloadtofile", b"internetopenurl", b"winhttpopen", b"winhttpreaddata",
    b"urlmon", b"bitsadmin", b"start-bitstransfer", b"certutil -urlcache",
    b"certutil -decode", b"mshta ", b"ixmldomdocument2",
)
_EXEC_CHAIN = (
    b"powershell", b"-encodedcommand", b"-enc ", b"cmd.exe /c", b"wscript",
    b"rundll32", b"regsvr32", b"schtasks /create", b"shell.application",
    b"win32_process", b"createprocess", b"start-process",
)
_LANDING = (
    b"%appdata%", b"%localappdata%", b"%temp%", b"\\appdata\\local\\temp",
    b"\\startup\\", b"\\users\\public\\", b"\\programdata\\",
)
_PAYLOAD_EXT = (b".exe", b".dll", b".msi", b".zip", b".7z", b".rar", b".ps1",
                b".bat", b".vbs", b".js", b".hta", b".scr", b".msix")
_SUSPICIOUS_TLDS = (
    b".top", b".xyz", b".cyou", b".icu", b".click", b".rest", b".shop",
    b".live", b".work", b".support", b".buzz", b".monster", b".sbs",
    b".tk", b".ml", b".ga", b".cf", b".gq",
)
_BENIGN_DOMAINS = (
    b"microsoft.com", b"windowsupdate.com", b"windows.com", b"msftconnecttest.com",
    b"github.com", b"githubusercontent.com", b"google.com", b"gstatic.com",
    b"mozilla.org", b"mozilla.net", b"apple.com", b"adobe.com",
    b"steampowered.com", b"steamstatic.com", b"steamcontent.com",
    b"discord.com", b"discordapp.com", b"slack.com", b"zoom.us",
    b"tencent.com", b"qq.com", b"weixin.qq.com", b"baidu.com", b"aliyun.com",
    b"alipay.com", b"jd.com", b"huorong.cn", b"360.cn", b"2345.com",
    b"python.org", b"nodejs.org", b"jetbrains.com", b"visualstudio.com",
    b"cloudflare.com", b"akamai.net", b"akamaized.net", b"amazonaws.com",
)
_IP_URL_RE = re.compile(rb"^https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|$)", re.IGNORECASE)
_DOWNLOADER_MARKERS = _DOWNLOAD_APIS + _EXEC_CHAIN + _LANDING + _BENIGN_DOMAINS
_DOWNLOADER_API_END = len(_DOWNLOAD_APIS)
_DOWNLOADER_EXEC_END = _DOWNLOADER_API_END + len(_EXEC_CHAIN)
_DOWNLOADER_LANDING_END = _DOWNLOADER_EXEC_END + len(_LANDING)
_DOWNLOADER_SAMS_CAPACITY = 512
_DOWNLOADER_SAMS_RETRY_CAP = 65536


def _downloader_marker_hits(text: bytes) -> tuple[bool, int, list[str], bool] | None:
    """Anvil-SAMS 一次扫完下载 API/执行链/落地路径/白域名；失败返回 None 走旧路径。"""
    try:
        from . import sams as sams_mod

        matcher = sams_mod.cached_literal_matcher(_DOWNLOADER_MARKERS)
        if matcher is None:
            return None
        matches, total = matcher.search(text, capacity=_DOWNLOADER_SAMS_CAPACITY)
        if total > len(matches):
            if total > _DOWNLOADER_SAMS_RETRY_CAP:
                return None
            matches, total = matcher.search(text, capacity=total)
            if total > len(matches):
                return None
        hit_ids: set[int] = set()
        for pid, _pos in matches:
            if not 0 <= pid < len(_DOWNLOADER_MARKERS):
                return None
            hit_ids.add(pid)
        has_api = any(idx in hit_ids for idx in range(_DOWNLOADER_API_END))
        has_exec = sum(
            1 for idx in range(_DOWNLOADER_API_END, _DOWNLOADER_EXEC_END) if idx in hit_ids
        )
        landing = [
            _LANDING[idx - _DOWNLOADER_EXEC_END].decode("latin1")
            for idx in range(_DOWNLOADER_EXEC_END, _DOWNLOADER_LANDING_END)
            if idx in hit_ids
        ]
        benign_domain = any(
            idx in hit_ids for idx in range(_DOWNLOADER_LANDING_END, len(_DOWNLOADER_MARKERS))
        )
        return has_api, has_exec, landing, benign_domain
    except Exception:  # noqa: BLE001 - 原生后端异常回退旧路径
        return None


@dataclass
class DownloaderHint:
    hit: bool = False
    score: int = 0
    level: str = "none"           # none / suspicious
    signals: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)

    def reason(self) -> str:
        if not self.hit:
            return ""
        return ("下载器型安装包行为线索（完整拆包后内层清白，但外壳存在网络拉取特征："
                + "；".join(self.signals[:6]) + "）→ 升为可疑，建议人工复核")


def _strings_lower(data: bytes, limit: int = 4 << 20) -> bytes:
    sample = data[:limit]
    parts = [m.group().lower() for m in _PRINTABLE.finditer(sample)]
    # UTF-16LE 常见于 Windows 安装器；纯 ASCII/ANSI 数据没有 NUL 字节，直接跳过
    # 整段正则扫描（4MB 文本实测可省约 60ms，且不可能命中需要每字节交替 \x00 的模式）。
    if b"\x00" in sample:
        for m in re.finditer(rb"(?:[ -~]\x00){6,}", sample):
            parts.append(m.group().decode("utf-16-le", "ignore").lower().encode("utf-8", "ignore"))
    return b"\n".join(parts)


def _classify_urls(text: bytes) -> tuple[list[bytes], list[str]]:
    urls: list[bytes] = []
    seen: set[bytes] = set()
    for m in _URL_RE.finditer(text):
        u = m.group().rstrip(b".,;)\"'")
        if len(u) > 200 or u in seen:
            continue
        seen.add(u)
        urls.append(u)
        if len(urls) >= 200:
            break
    return urls, [u.decode("latin-1", "replace") for u in urls[:12]]


def evaluate_downloader(
    data: bytes,
    *,
    signed_ok: bool = False,
    trusted_publisher: bool = False,
    version_info: dict[str, Any] | None = None,
) -> DownloaderHint:
    """对安装包外壳字节做保守评估；命中只返回 ``level="suspicious"``。"""
    hint = DownloaderHint()
    if not data:
        return hint
    # 有效签名的安装器不走这条规则（正规更新器/下载器绝大多数有签名）
    if signed_ok or trusted_publisher:
        return hint
    vi = version_info or {}
    company = str(vi.get("CompanyName") or "").lower()
    if any(name in company for name in ("microsoft", "google", "mozilla", "apple",
                                        "tencent", "alibaba", "jetbrains", "python")):
        return hint

    text = _strings_lower(data)
    if not text:
        return hint
    urls, shown = _classify_urls(text)
    if not urls:
        return hint

    payload_urls = [u for u in urls if u.lower().split(b"?", 1)[0].endswith(_PAYLOAD_EXT)]
    ip_urls = [u for u in urls if _IP_URL_RE.match(u)]
    susp_tld_urls = [u for u in urls
                     if any(t in u.lower().split(b"/", 3)[-1] for t in _SUSPICIOUS_TLDS)]
    marker_hits = _downloader_marker_hits(text)
    if marker_hits is None:
        has_api = any(k in text for k in _DOWNLOAD_APIS)
        has_exec = sum(1 for k in _EXEC_CHAIN if k in text)
        landing = [k.decode("latin1") for k in _LANDING if k in text]
        benign_domain = any(d in u.lower() for u in urls for d in _BENIGN_DOMAINS)
    else:
        has_api, has_exec, landing, benign_domain = marker_hits

    signals: list[str] = []
    score = 0
    if has_api:
        signals.append("包含下载 API（URLDownloadToFile/WinHTTP/BITS 等）")
        score += 1
    if payload_urls:
        signals.append(f"直接载荷 URL {len(payload_urls)} 个（.exe/.dll/.zip 等）")
        score += 2
    if ip_urls:
        signals.append(f"IP 字面量 URL {len(ip_urls)} 个")
        score += 2
    if susp_tld_urls:
        signals.append("可疑 TLD 域名（.top/.xyz/.cyou 等）")
        score += 1
    if landing:
        signals.append("落地路径指向 " + "、".join(landing[:2]))
        score += 1
    if has_exec >= 2:
        signals.append(f"执行链特征 {has_exec} 个（powershell/cmd/rundll32 等）")
        score += 1
    if not benign_domain:
        signals.append("未命中正规厂商更新域名")
        score += 1

    # 保守门槛：必须有「直接载荷 / IP URL / 可疑 TLD」之一，且下载链 ≥ 4 分
    concrete = bool(payload_urls or ip_urls or susp_tld_urls)
    if concrete and score >= 4 and (has_api or has_exec):
        hint.hit = True
        hint.level = "suspicious"
        hint.score = score
        hint.signals = signals
        hint.urls = shown
    return hint
