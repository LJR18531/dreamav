"""DreamAV 安全体验中心：场景免打扰、通知聚合、恶意网址分类与精细化处置、
隐私权限规则、邮件附件防护、右键菜单管理。

所有能力均为 DreamAV 原创实现，不依赖第三方安全软件组件；不修改浏览器或
聊天软件本体，只提供统一决策与可解释记录。
"""

from __future__ import annotations

import copy
import fnmatch
import hashlib
import io
import json
import os
import re
import tarfile
import threading
import time
import uuid
import zipfile
from collections.abc import Callable
from email import policy as email_policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

# ---------------------------------------------------------------- 场景识别

GAME_APPS = {
    "steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe", "wegame.exe",
    "leagueclient.exe", "leagueclientux.exe", "league of legends.exe",
    "valorant.exe", "valorant-win64-shipping.exe", "cs2.exe", "dota2.exe",
    "overwatch.exe", "battle.net.exe", "riotclientservices.exe",
    "genshinimpact.exe", "yuanshen.exe", "starrail.exe", "zenlesszonezero.exe",
    "minecraft.exe", "hmcl.exe", "pubg.exe", "tslgame.exe", "naraka.exe",
    "x6game.exe", "eldenring.exe", "gta5.exe", "r5.exe", "fivem.exe",
    "wow.exe", "wowclassic.exe", "ffxiv_dx11.exe", "destiny2.exe",
    "apex_legends.exe", "r5apex.exe", "wildrift.exe", "lol.exe",
}
OFFICE_APPS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "msaccess.exe", "onenote.exe",
    "outlook.exe", "wps.exe", "et.exe", "wpp.exe", "wpsoffice.exe",
    "feishu.exe", "lark.exe", "dingtalk.exe", "wecom.exe", "wxwork.exe",
    "notepad.exe", "code.exe", "acrobat.exe", "acrord32.exe",
}
# 专用会议客户端：只要在前台即可判定为会议。
MEETING_DEDICATED_APPS = {
    "teams.exe", "ms-teams.exe", "zoom.exe", "tencentmeeting.exe",
    "wemeetapp.exe", "webexmta.exe",
}
# 协作/办公聊天客户端：只有在窗口标题显示正在会议/通话时才判定为会议，
# 平时前台办公聊天只算办公场景，避免“打开飞书/钉钉就被免打扰”。
COLLAB_APPS = {
    "dingtalk.exe", "feishu.exe", "lark.exe", "wecom.exe", "wxwork.exe",
    "skype.exe",
}
MEETING_APPS = MEETING_DEDICATED_APPS | COLLAB_APPS
MEETING_TITLE_RE = re.compile(
    r"(视频会议|语音会议|会议中|正在开会|电话会议|多人通话|语音通话|视频通话|"
    r"正在通话|通话中|屏幕共享|正在共享|webinar|zoom meeting|teams meeting|"
    r"(?:google meet|meet).{0,24}(?:会议|通话|加入|joining|in call)|"
    r"in a call|on a call|screen shar)",
    re.IGNORECASE,
)
GAME_LAUNCHER_TITLE_RE = re.compile(r"(store|library|好友|社区|商城|商店|游戏库|launcher)", re.IGNORECASE)

SCENARIO_LABELS = {
    "default": "日常模式",
    "game": "游戏模式",
    "office": "办公模式",
    "meeting": "会议模式",
}

SCENARIO_POLICIES = {
    "default": {"dnd": False, "soft_dnd": False, "suppress": []},
    "game": {"dnd": True, "soft_dnd": False, "suppress": ["info", "low", "medium", "promo"]},
    "office": {"dnd": False, "soft_dnd": True, "suppress": ["info", "promo"]},
    "meeting": {"dnd": True, "soft_dnd": False, "suppress": ["info", "low", "medium", "promo"]},
}

# ---------------------------------------------------------------- 网址分类

URL_CATEGORIES: dict[str, dict[str, Any]] = {
    "remote_control": {"label": "远控", "risk": 85, "keywords": (
        "sunlogin", "oray", "todesk", "anydesk", "teamviewer", "rustdesk",
        "ngrok", "frp", "ddns", "iplogger", "grabify", "logmein", "remotepc",
    )},
    "credential_theft": {"label": "盗号", "risk": 90, "keywords": (
        "steamcomunnity", "steamcommunlty", "steamcommunlty", "steam-login",
        "steamlogin", "qq-login", "wechat-login", "weixin-login",
        "epicgames-login", "genshin-login", "game-login", "account-login",
        "passport-login", "cookie-steal", "session-steal", "token-login",
    )},
    "phishing": {"label": "钓鱼", "risk": 80, "keywords": (
        "secure-login", "verify-account", "account-verify", "signin-verify",
        "password-reset", "wallet-connect", "metamask-verify", "paypal-secure",
        "apple-id-verify", "microsoft-auth", "bank-verify", "update-payment",
    )},
    "impersonation": {"label": "仿冒", "risk": 78, "keywords": (
        "icloud-support", "taobao-vip", "alipay-safe", "icbc-safe", "gov-cn",
        "jd-refund", "wechat-safe", "qq-safe", "baidu-safe", "douyin-safe",
    )},
    "ransomware": {"label": "勒索", "risk": 92, "keywords": (
        "ransom", "decrypt-files", "file-locker", "crypto-locker", "unlock-files",
    )},
    "fraud": {"label": "诈骗", "risk": 72, "keywords": (
        "free-gift", "prize-claim", "lottery-win", "refund-center", "job-offer",
        "part-time", "high-return", "usdt-invest", "customer-service-refund",
        "rebate-center",
    )},
    "gambling": {"label": "赌博", "risk": 55, "keywords": (
        "casino", "gambling", "bet365", "sportsbet", "lottery", "baccarat",
    )},
    "adult": {"label": "不良内容", "risk": 45, "keywords": (
        "porn", "xxx", "adult-video", "sexy", "av-star",
    )},
    "malware_delivery": {"label": "恶意下载", "risk": 88, "keywords": ()},
}

BRAND_DOMAINS = {
    "steamcommunity.com": "Steam", "steampowered.com": "Steam", "qq.com": "QQ",
    "weixin.qq.com": "微信", "wechat.com": "微信", "taobao.com": "淘宝",
    "tmall.com": "天猫", "alipay.com": "支付宝", "jd.com": "京东",
    "pinduoduo.com": "拼多多", "163.com": "网易", "baidu.com": "百度",
    "microsoft.com": "Microsoft", "apple.com": "Apple", "google.com": "Google",
    "icbc.com.cn": "工商银行", "ccb.com": "建设银行", "abchina.com": "农业银行",
    "gov.cn": "政府网站", "douyin.com": "抖音", "bilibili.com": "哔哩哔哩",
}
BROWSER_PROCESSES = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "360se.exe", "360chrome.exe", "qqbrowser.exe", "sogouexplorer.exe",
    "iexplore.exe", "vivaldi.exe", "arc.exe", "librewolf.exe", "waterfox.exe",
}
EMBEDDED_BROWSER_PROCESSES = {
    "steamwebhelper.exe", "steam.exe", "qq.exe", "tim.exe", "weixin.exe",
    "wechat.exe", "wechatappex.exe", "feishu.exe", "lark.exe", "dingtalk.exe",
    "telegram.exe", "discord.exe", "yy.exe", "kook.exe",
}
MALICIOUS_URL_SUFFIXES = (
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".msi", ".vbs", ".vbe",
    ".js", ".jse", ".ps1", ".hta", ".wsf", ".lnk", ".iso", ".img", ".apk",
)


def _host_of(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        return host
    except ValueError:
        return ""


def _edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _domain_matches_rule(host: str, rule: str) -> bool:
    rule = str(rule or "").strip().lower().lstrip(".")
    if not rule:
        return False
    if rule.startswith("*."):
        suffix = rule[2:]
        return host == suffix or host.endswith("." + suffix)
    if "*" in rule:
        return fnmatch.fnmatchcase(host, rule)
    return host == rule or host.endswith("." + rule)


# ---------------------------------------------------------------- 隐私设备

PRIVACY_DEVICES = {
    "camera": "摄像头",
    "microphone": "麦克风",
    "location": "位置信息",
    "screen": "屏幕录制/截屏",
    "clipboard": "剪贴板",
    "notifications": "系统通知读取",
    "cookies": "浏览器 Cookies",
    "chat_data": "聊天工具缓存",
}
PRIVACY_ACTIONS = {"allow": "允许", "ask": "询问", "block": "拦截", "notify": "仅提示并记录"}
HIGH_SENSITIVE_DEVICES = {"camera", "microphone", "location", "screen", "clipboard", "cookies", "chat_data"}

# ---------------------------------------------------------------- 邮件附件

MAIL_CLIENTS = [
    {"id": "outlook_classic", "name": "Outlook Classic", "processes": ["outlook.exe"],
     "paths": [r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"]},
    {"id": "outlook_pwa", "name": "Outlook PWA", "processes": ["msedge.exe", "chrome.exe"], "paths": []},
    {"id": "thunderbird", "name": "Mozilla Thunderbird", "processes": ["thunderbird.exe"],
     "paths": [r"C:\Program Files\Mozilla Thunderbird\thunderbird.exe"]},
    {"id": "netease_mailmaster", "name": "网易邮箱大师", "processes": ["mailmaster.exe"],
     "paths": [r"C:\Program Files (x86)\NetEase\MailMaster\mailmaster.exe"]},
    {"id": "foxmail", "name": "Foxmail", "processes": ["foxmail.exe"],
     "paths": [r"C:\Program Files (x86)\Foxmail\Foxmail.exe", r"C:\Program Files\Foxmail\Foxmail.exe"]},
]
DANGEROUS_ATTACHMENT_EXTS = {
    ".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".url", ".reg",
    ".msi", ".msp", ".cpl", ".jar", ".iso", ".img", ".vhd", ".vhdx", ".apk",
}
MACRO_OFFICE_EXTS = {".docm", ".xlsm", ".pptm", ".xlam", ".xlsb", ".dotm"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab"}
OOXML_EXTS = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotx", ".xltx", ".potx"}
_SCAN_EXECUTABLE_EXTS = {
    ".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".url", ".reg",
    ".msi", ".msp", ".cpl", ".jar", ".iso", ".img", ".vhd", ".vhdx", ".apk",
    ".docm", ".xlsm", ".pptm", ".xlam", ".xlsb", ".dotm",
}
# 邮件附件内嵌压缩包的递归检查上限（防压缩炸弹与性能退化）。
MAX_ARCHIVE_ENTRIES = 200
MAX_ARCHIVE_ENTRY_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_DEPTH = 2
MAX_ARCHIVE_SCANNER_CALLS = 40
MAX_ARCHIVE_SCANNER_BYTES = 4 * 1024 * 1024


def _archive_finding(path: str, verdict: str, score: int, reason: str,
                     flags: list[str]) -> dict[str, Any]:
    return {"path": path, "verdict": verdict, "risk_score": int(score),
            "reasons": [reason], "flags": list(flags)}


def _scan_embedded_payload(name: str, data: bytes, scanner: Callable[..., Any] | None,
                           *, depth: int, budget: dict[str, int],
                           trail: str) -> list[dict[str, Any]]:
    """检查压缩包内的单个条目，必要时递归进入嵌套压缩包。"""
    findings: list[dict[str, Any]] = []
    safe_name = str(name or "entry").replace("\\", "/")
    base = Path(safe_name).name.lower()
    ext = Path(base).suffix
    if base.endswith("vbaproject.bin"):
        findings.append(_archive_finding(
            trail, "suspicious", 80, "压缩包/Office 文档包含 VBA 宏工程 (vbaProject.bin)",
            ["vba_project", "macro_enabled"]))
    if ext in DANGEROUS_ATTACHMENT_EXTS:
        findings.append(_archive_finding(
            trail, "malicious", 88, f"压缩包内含高危可执行/脚本文件: {safe_name}",
            ["archive_contains_executable"]))
    elif ext in MACRO_OFFICE_EXTS:
        findings.append(_archive_finding(
            trail, "suspicious", 75, f"压缩包内含启用宏的 Office 文档: {safe_name}",
            ["macro_enabled"]))
    if base.count(".") >= 2 and ext in _SCAN_EXECUTABLE_EXTS:
        findings.append(_archive_finding(
            trail, "malicious", 90, f"压缩包内含双扩展名伪装文件: {safe_name}",
            ["double_extension"]))
    if data[:2] == b"MZ":
        findings.append(_archive_finding(
            trail, "malicious", 92, f"压缩包内含 PE 可执行文件: {safe_name}",
            ["archive_contains_executable", "pe_binary"]))
    is_zip = data[:4] in (b"PK\x03\x04", b"PK\x05\x06")
    is_tar = (len(data) > 262 and data[257:262] == b"ustar") or ext in {".tar", ".tgz"}
    if is_zip:
        if depth < MAX_ARCHIVE_DEPTH:
            findings.extend(_scan_archive_container(
                safe_name, data, scanner, depth=depth + 1, budget=budget, trail=trail))
        else:
            findings.append(_archive_finding(
                trail, "suspicious", 62,
                f"嵌套压缩包层级超过 {MAX_ARCHIVE_DEPTH} 层上限，未继续展开: {safe_name}",
                ["archive_depth_limit"]))
    elif is_tar and ext in ARCHIVE_EXTS:
        if depth < MAX_ARCHIVE_DEPTH:
            findings.extend(_scan_tar_container(
                safe_name, data, scanner, depth=depth + 1, budget=budget, trail=trail))
        else:
            findings.append(_archive_finding(
                trail, "suspicious", 62,
                f"嵌套压缩包层级超过 {MAX_ARCHIVE_DEPTH} 层上限，未继续展开: {safe_name}",
                ["archive_depth_limit"]))
    elif ext in ARCHIVE_EXTS and not findings:
        findings.append(_archive_finding(
            trail, "suspicious", 55,
            f"压缩包格式暂无法解析或已损坏，无法检查内部内容: {safe_name}",
            ["archive_unreadable"]))
    # 对无法仅凭扩展名/文件头判定的条目做有限次内容扫描（避免拖慢大邮件）。
    if (scanner is not None and not any(f["verdict"] == "malicious" for f in findings)
            and len(data) <= MAX_ARCHIVE_SCANNER_BYTES
            and budget.get("scans", 0) < MAX_ARCHIVE_SCANNER_CALLS
            and ext not in {".xml", ".rels", ""}):
        budget["scans"] = budget.get("scans", 0) + 1
        try:
            result = scanner(data, safe_name)
        except Exception:  # noqa: BLE001
            findings.append(_archive_finding(
                trail, "suspicious", 45, f"压缩包条目扫描异常: {safe_name}",
                ["archive_scanner_error"]))
        else:
            if result is not None:
                v = getattr(result, "verdict", result.get("verdict")
                            if isinstance(result, dict) else "")
                v = str(getattr(v, "value", v) or "").lower()
                try:
                    engine_score = float(getattr(result, "score", 0) or
                                         (result.get("score", 0) if isinstance(result, dict) else 0))
                except (TypeError, ValueError):
                    engine_score = 0.0
                if "malicious" in v:
                    findings.append(_archive_finding(
                        trail, "malicious", max(90, int(engine_score * 100)),
                        f"本地扫描引擎判定压缩包条目为恶意: {safe_name}",
                        ["archive_contains_executable"]))
                elif "suspicious" in v:
                    findings.append(_archive_finding(
                        trail, "suspicious", max(65, int(engine_score * 100)),
                        f"本地扫描引擎判定压缩包条目为可疑: {safe_name}",
                        ["archive_entry_suspicious"]))
    return findings


def _scan_archive_container(name: str, data: bytes, scanner: Callable[..., Any] | None,
                            *, depth: int, budget: dict[str, int],
                            trail: str) -> list[dict[str, Any]]:
    """递归检查 ZIP（含 OOXML）条目；返回带条目路径的发现列表。"""
    findings: list[dict[str, Any]] = []
    label = trail or (Path(name).name or "archive.zip")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                findings.append(_archive_finding(
                    label, "suspicious", 64,
                    f"压缩包条目数超过 {MAX_ARCHIVE_ENTRIES} 上限（仅检查前 {MAX_ARCHIVE_ENTRIES} 项）",
                    ["archive_entry_limit"]))
            declared_total = sum(max(0, int(info.file_size or 0)) for info in infos[:MAX_ARCHIVE_ENTRIES])
            if declared_total > MAX_ARCHIVE_TOTAL_BYTES:
                findings.append(_archive_finding(
                    label, "suspicious", 68,
                    "压缩包解压后总大小超过 128 MB 上限（疑似压缩炸弹）",
                    ["archive_bomb_guard"]))
            for info in infos[:MAX_ARCHIVE_ENTRIES]:
                if info.is_dir():
                    continue
                entry_name = str(info.filename or "").replace("\\", "/")
                entry_trail = f"{label}!{entry_name}" if trail else entry_name
                norm = entry_name.strip()
                parts = [p for p in norm.split("/") if p not in ("", ".")]
                if (norm.startswith("/") or re.match(r"^[A-Za-z]:", norm)
                        or ".." in parts or any(ord(ch) < 0x20 for ch in norm)):
                    findings.append(_archive_finding(
                        entry_trail, "suspicious", 72,
                        f"压缩包条目包含越界/异常路径: {entry_name[:160]}",
                        ["archive_path_traversal"]))
                    continue
                if int(info.flag_bits or 0) & 0x1:
                    findings.append(_archive_finding(
                        entry_trail, "suspicious", 70,
                        f"压缩包条目已加密，无法检查内容: {entry_name[:160]}",
                        ["archive_encrypted"]))
                    continue
                if int(info.file_size or 0) > MAX_ARCHIVE_ENTRY_BYTES:
                    findings.append(_archive_finding(
                        entry_trail, "suspicious", 63,
                        f"压缩包条目超过 32 MB 检查上限: {entry_name[:160]}",
                        ["archive_entry_too_large"]))
                    continue
                if budget.get("entries", 0) >= MAX_ARCHIVE_ENTRIES * (MAX_ARCHIVE_DEPTH + 1):
                    findings.append(_archive_finding(
                        label, "suspicious", 64, "压缩包展开条目总数超过检查预算",
                        ["archive_entry_limit"]))
                    break
                if budget.get("bytes", 0) + int(info.file_size or 0) > MAX_ARCHIVE_TOTAL_BYTES:
                    findings.append(_archive_finding(
                        label, "suspicious", 68, "压缩包累计读取字节超过 128 MB 检查上限（疑似压缩炸弹）",
                        ["archive_bomb_guard"]))
                    break
                try:
                    with zf.open(info) as handle:
                        raw = handle.read(MAX_ARCHIVE_ENTRY_BYTES + 1)
                except (zipfile.BadZipFile, RuntimeError, OSError, ValueError):
                    findings.append(_archive_finding(
                        entry_trail, "suspicious", 60,
                        f"压缩包条目无法读取（结构异常或加密）: {entry_name[:160]}",
                        ["archive_unreadable"]))
                    continue
                if len(raw) > MAX_ARCHIVE_ENTRY_BYTES:
                    findings.append(_archive_finding(
                        entry_trail, "suspicious", 63,
                        f"压缩包条目解压后超过 32 MB 检查上限: {entry_name[:160]}",
                        ["archive_entry_too_large"]))
                    continue
                budget["entries"] = budget.get("entries", 0) + 1
                budget["bytes"] = budget.get("bytes", 0) + len(raw)
                findings.extend(_scan_embedded_payload(
                    entry_name, raw, scanner, depth=depth, budget=budget, trail=entry_trail))
    except (zipfile.BadZipFile, OSError, ValueError):
        findings.append(_archive_finding(
            label, "suspicious", 60, "压缩包结构异常或已损坏，无法检查内容",
            ["archive_unreadable"]))
    return findings


def _scan_tar_container(name: str, data: bytes, scanner: Callable[..., Any] | None,
                        *, depth: int, budget: dict[str, int],
                        trail: str) -> list[dict[str, Any]]:
    """递归检查 TAR（含 .tar.gz）条目。"""
    findings: list[dict[str, Any]] = []
    label = trail or (Path(name).name or "archive.tar")
    count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for member in tf:
                count += 1
                if count > MAX_ARCHIVE_ENTRIES:
                    findings.append(_archive_finding(
                        label, "suspicious", 64,
                        f"压缩包条目数超过 {MAX_ARCHIVE_ENTRIES} 上限（仅检查前 {MAX_ARCHIVE_ENTRIES} 项）",
                        ["archive_entry_limit"]))
                    break
                if not member.isfile():
                    if member.issym() or member.islnk():
                        findings.append(_archive_finding(
                            f"{label}!{member.name}", "suspicious", 66,
                            f"压缩包包含符号链接/硬链接条目: {member.name[:160]}",
                            ["archive_symbolic_link"]))
                    continue
                entry_name = str(member.name or "").replace("\\", "/")
                entry_trail = f"{label}!{entry_name}" if trail else entry_name
                parts = [p for p in entry_name.strip().split("/") if p not in ("", ".")]
                if (entry_name.strip().startswith("/") or re.match(r"^[A-Za-z]:", entry_name.strip())
                        or ".." in parts):
                    findings.append(_archive_finding(
                        entry_trail, "suspicious", 72,
                        f"压缩包条目包含越界/异常路径: {entry_name[:160]}",
                        ["archive_path_traversal"]))
                    continue
                if int(member.size or 0) > MAX_ARCHIVE_ENTRY_BYTES:
                    findings.append(_archive_finding(
                        entry_trail, "suspicious", 63,
                        f"压缩包条目超过 32 MB 检查上限: {entry_name[:160]}",
                        ["archive_entry_too_large"]))
                    continue
                if budget.get("bytes", 0) + int(member.size or 0) > MAX_ARCHIVE_TOTAL_BYTES:
                    findings.append(_archive_finding(
                        label, "suspicious", 68, "压缩包累计读取字节超过 128 MB 检查上限（疑似压缩炸弹）",
                        ["archive_bomb_guard"]))
                    break
                handle = tf.extractfile(member)
                if handle is None:
                    continue
                try:
                    raw = handle.read(MAX_ARCHIVE_ENTRY_BYTES + 1)
                finally:
                    handle.close()
                if len(raw) > MAX_ARCHIVE_ENTRY_BYTES:
                    findings.append(_archive_finding(
                        entry_trail, "suspicious", 63,
                        f"压缩包条目解压后超过 32 MB 检查上限: {entry_name[:160]}",
                        ["archive_entry_too_large"]))
                    continue
                budget["entries"] = budget.get("entries", 0) + 1
                budget["bytes"] = budget.get("bytes", 0) + len(raw)
                findings.extend(_scan_embedded_payload(
                    entry_name, raw, scanner, depth=depth, budget=budget, trail=entry_trail))
    except (tarfile.TarError, OSError, ValueError):
        findings.append(_archive_finding(
            label, "suspicious", 60, "压缩包结构异常或已损坏，无法检查内容",
            ["archive_unreadable"]))
    return findings


def _would_be_archive(name: str, data: bytes) -> bool:
    ext = Path(str(name or "")).suffix.lower()
    return ext in ARCHIVE_EXTS or data[:4] in (b"PK\x03\x04", b"PK\x05\x06") or (
        len(data) > 262 and data[257:262] == b"ustar")


# ---------------------------------------------------------------- 体验中心

class ExperienceCenter:
    """场景免打扰 / 通知 / 网址 / 隐私 / 邮件 / 右键管理统一状态机。"""

    def __init__(self, path: str | os.PathLike[str], *,
                 clock: Callable[[], float] | None = None) -> None:
        self.path = Path(path)
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._state = self._load()
        self._url_events: list[dict[str, Any]] = []
        self._privacy_events: list[dict[str, Any]] = []
        self._last_foreground: dict[str, Any] = {}
        self._scenario_pending: dict[str, Any] | None = None
        self._desktop_notifier: Callable[..., Any] | None = None
        self._mail_watch_stop: threading.Event | None = None
        self._mail_watch_thread: threading.Thread | None = None
        self._mail_watch_seen: dict[str, tuple[int, int]] = {}
        self._mail_watch_last_scan = 0.0
        self._mail_watch_baseline_at = 0.0
        self._mail_watch_scanned = 0
        self._mail_watch_last_error = ""
        self._outlook_live: Any = None
        self._mail_quarantine: Any = None

    def set_desktop_notifier(self, notifier: Callable[..., Any] | None) -> None:
        """设置系统桌面通知回调（签名 ``(title, body, severity)``）。

        默认不设置，避免纯逻辑测试触发真实系统通知；GUI/Guard 启动时注入
        ``windows_toast.send_async`` 后，未被免打扰规则抑制的通知会进入 Windows 操作中心。
        """
        self._desktop_notifier = notifier

    def _notify_desktop(self, title: str, body: str, severity: str) -> None:
        notifier = self._desktop_notifier
        if notifier is None:
            return
        try:
            notifier(title, body, severity)
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------ 持久化
    def _defaults(self) -> dict[str, Any]:
        return {
            "config": {
                "scenario_detection_enabled": True,
                "scenario_confirm_polls": 2,
                "auto_dnd": True,
                "manual_dnd": False,
                "muted_scenarios": ["game", "meeting"],
                "custom_game_apps": [],
                "custom_office_apps": [],
                "custom_meeting_apps": [],
                "muted_apps": [],
                "suppressed_categories": ["update", "promo"],
                "collapse_duplicates": True,
                "collapse_window_s": 90.0,
                "desktop_notifications": True,
                "desktop_critical_only": False,
                "url_whitelist": [],
                "privacy_rules": [],
                "privacy_default_action": "ask",
                "mail_watch_enabled": False,
                "mail_watch_dirs": [],
                "mail_watch_interval": 5.0,
                "outlook_live_enabled": False,
                "mail_quarantine_enabled": True,
            },
            "scenario": {"name": "default", "confidence": 0.0, "evidence": [],
                         "detected_at": 0.0, "fullscreen": False},
            "scenario_history": [],
            "notifications": [],
            "stats": {"notifications_total": 0, "notifications_collapsed": 0,
                      "notifications_suppressed": 0, "url_events": 0,
                      "url_blocked": 0, "privacy_events": 0, "mail_scans": 0,
                      "mail_attachments": 0, "mail_quarantined": 0},
            "mail_history": [],
        }

    def _load(self) -> dict[str, Any]:
        base = self._defaults()
        try:
            if self.path.exists():
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    cfg = raw.get("config") if isinstance(raw.get("config"), dict) else {}
                    for key, value in base["config"].items():
                        if key not in cfg:
                            continue
                        if isinstance(value, bool):
                            base["config"][key] = bool(cfg[key])
                        elif isinstance(value, list):
                            if isinstance(cfg[key], list):
                                base["config"][key] = copy.deepcopy(cfg[key][:500])
                        elif isinstance(value, (int, float)):
                            try:
                                base["config"][key] = type(value)(cfg[key])
                            except (TypeError, ValueError):
                                pass
                        else:
                            base["config"][key] = cfg[key]
                    if isinstance(raw.get("scenario"), dict):
                        base["scenario"].update(raw["scenario"])
                    for key in ("scenario_history", "notifications"):
                        if isinstance(raw.get(key), list):
                            base[key] = copy.deepcopy(raw[key][-300:])
                    for key in ("stats",):
                        if isinstance(raw.get(key), dict):
                            base[key].update({k: int(v) for k, v in raw[key].items()
                                              if isinstance(v, (int, float))})
                    if isinstance(raw.get("mail_history"), list):
                        base["mail_history"] = copy.deepcopy(raw["mail_history"][-50:])
        except (OSError, ValueError, TypeError):
            pass
        return base

    def _save_locked(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(self._state, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass

    # ------------------------------------------------------------ 场景识别
    @staticmethod
    def _app_entries(processes: Any) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if processes is None:
            return out
        if isinstance(processes, (str, dict)):
            processes = [processes]
        for item in processes:
            if isinstance(item, str):
                out.append({"name": Path(item).name, "path": item, "title": "", "pid": 0})
            elif isinstance(item, dict):
                path = str(item.get("path") or item.get("process_path") or "")
                name = str(item.get("name") or item.get("process_name") or Path(path).name)
                out.append({"name": name, "path": path or name,
                            "title": str(item.get("title") or ""),
                            "pid": int(item.get("pid") or 0)})
        return out

    def _match_any_app(self, name: str, builtins: set[str],
                       custom: list[str]) -> bool:
        low = str(name or "").casefold()
        if low in builtins:
            return True
        for pat in custom or []:
            p = str(pat or "").strip().casefold()
            if not p:
                continue
            if "*" in p or "?" in p:
                if fnmatch.fnmatchcase(low, p):
                    return True
            elif low == p or p in low:
                return True
        return False

    def _classify_processes_locked(self, entries: list[dict[str, Any]],
                                   fullscreen: bool | None) -> dict[str, Any]:
        cfg = self._state["config"]
        evidence: list[str] = []
        scenario = "default"
        confidence = 0.0
        fg_entries = [item for item in entries if item.get("foreground")]
        # 系统自动识别时只信前台窗口；手工传入进程列表且没有前台标记时才看全部候选。
        candidates = fg_entries if fg_entries else list(entries)

        def _title_of(item: dict[str, Any]) -> str:
            return str(item.get("title") or "").strip()

        def _result() -> dict[str, Any]:
            return {"name": scenario, "label": SCENARIO_LABELS.get(scenario, scenario),
                    "confidence": confidence, "evidence": evidence,
                    "fullscreen": bool(fullscreen)}

        for idx, item in enumerate(candidates):
            name = str(item.get("name") or Path(str(item.get("path") or "")).name)
            title = _title_of(item)
            # 1. 专用会议客户端（Teams/Zoom/腾讯会议等）在前台即可确认会议。
            if self._match_any_app(name, MEETING_DEDICATED_APPS, cfg["custom_meeting_apps"]):
                scenario = "meeting"
                confidence = 0.96 if idx == 0 else 0.85
                if title and MEETING_TITLE_RE.search(title):
                    confidence = min(0.99, confidence + 0.03)
                evidence.append(f"会议应用: {name}" + (f"（{title[:40]}）" if title else ""))
                return _result()
            # 2. 窗口标题明确处于会议/通话：浏览器网页会议、飞书/钉钉会议窗口等。
            if title and MEETING_TITLE_RE.search(title):
                scenario = "meeting"
                confidence = 0.9 if fg_entries else 0.72
                evidence.append(f"会议窗口标题: {name} · {title[:48]}")
                return _result()
            # 3. 游戏前台（游戏平台商店/库页面不按游戏处理，避免挂机启动器触发免打扰）。
            if self._match_any_app(name, GAME_APPS, cfg["custom_game_apps"]):
                if name.casefold() in {"steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe",
                                       "wegame.exe", "battle.net.exe", "riotclientservices.exe",
                                       "hmcl.exe"} and title and GAME_LAUNCHER_TITLE_RE.search(title):
                    evidence.append(f"游戏平台前台（未进入游戏）: {name}")
                    continue
                scenario = "game"
                confidence = 0.92 if idx == 0 else 0.78
                if fullscreen:
                    confidence = min(0.98, confidence + 0.04)
                evidence.append(f"游戏应用: {name}" + (f"（{title[:40]}）" if title else ""))
                return _result()
            # 4. 办公/协作应用（飞书、钉钉、企业微信等未在会议标题时按办公处理）。
            if (self._match_any_app(name, OFFICE_APPS, cfg["custom_office_apps"])
                    or self._match_any_app(name, COLLAB_APPS, cfg["custom_office_apps"])):
                scenario = "office"
                confidence = 0.86 if idx == 0 else 0.68
                evidence.append(f"办公应用: {name}" + (f"（{title[:40]}）" if title else ""))
                return _result()
            # 5. 自定义会议应用也允许按办公列表兜底判断。
            if self._match_any_app(name, MEETING_APPS, cfg["custom_office_apps"]):
                scenario = "office"
                confidence = 0.82 if idx == 0 else 0.65
                evidence.append(f"办公/协作应用: {name}")
                return _result()
        if scenario == "default" and fullscreen is True and entries:
            fg = candidates[0] if candidates else {}
            fg_name = str(fg.get("name") or "")
            if fg_name.casefold() in BROWSER_PROCESSES:
                confidence = 0.25
                evidence.append(f"浏览器全屏（视频/演示，不直接切换免打扰）: {fg_name}")
            else:
                confidence = 0.35
                evidence.append(f"前台窗口处于全屏但无法确认场景: {fg_name or '未知程序'}")
        return _result()

    def _system_foreground(self) -> dict[str, Any]:
        """读取当前前台窗口进程与是否全屏（Windows，失败返回空）。"""
        if os.name != "nt":
            return {"entries": [], "fullscreen": False, "foreground": ""}
        try:
            import ctypes
            from ctypes import wintypes
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            hwnd = user32.GetForegroundWindow()
            if not hwnd:
                return {"entries": [], "fullscreen": False, "foreground": ""}
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            length = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(max(1, length + 1))
            user32.GetWindowTextW(hwnd, buf, max(1, length + 1))
            path = ""
            if pid.value:
                from .unlocker import _process_image
                path = _process_image(int(pid.value))
            name = Path(path).name if path else f"pid-{int(pid.value)}"
            rect = wintypes.RECT()
            fullscreen = False
            if user32.GetWindowRect(hwnd, ctypes.byref(rect)):
                sw = user32.GetSystemMetrics(0)
                sh = user32.GetSystemMetrics(1)
                fullscreen = bool(sw > 0 and sh > 0
                                  and rect.left <= 0 and rect.top <= 0
                                  and rect.right >= sw and rect.bottom >= sh)
            return {"entries": [{"name": name, "path": path or name,
                                 "title": buf.value, "pid": int(pid.value),
                                 "foreground": True}],
                    "fullscreen": fullscreen, "foreground": name,
                    "title": buf.value, "pid": int(pid.value)}
        except Exception:
            return {"entries": [], "fullscreen": False, "foreground": "", "title": ""}

    def detect_scenario(self, processes: Any = None, foreground: Any = None,
                        fullscreen: bool | None = None, *,
                        window_title: str | None = None,
                        auto: bool = False) -> dict[str, Any]:
        """识别当前场景并计算免打扰策略。

        ``auto=False``（手工检测/API 点击）立即提交结果；``auto=True`` 由 Guard 后台
        自动轮询调用，连续 ``scenario_confirm_polls`` 次识别到同一新场景才切换，
        避免 Alt-Tab 瞬间误切免打扰。
        """
        with self._lock:
            cfg = self._state["config"]
            if not cfg.get("scenario_detection_enabled", True):
                return self._scenario_payload_locked("default", 0.0, ["场景识别已关闭"], False,
                                                     source="disabled")
            entries: list[dict[str, Any]] = []
            source = "provided"
            sys_title = ""
            if foreground is not None:
                fg = self._app_entries(foreground)
                for item in fg:
                    item["foreground"] = True
                entries.extend(fg)
            if processes is not None:
                entries.extend(self._app_entries(processes))
            if foreground is None and processes is None:
                source = "system"
                sysinfo = self._system_foreground()
                self._last_foreground = sysinfo
                sys_title = str(sysinfo.get("title") or "")
                entries = self._app_entries(sysinfo.get("entries"))
                for item in entries:
                    item["foreground"] = True
                if fullscreen is None:
                    fullscreen = bool(sysinfo.get("fullscreen"))
            if window_title is not None and entries:
                for item in entries:
                    if item.get("foreground") or foreground is not None:
                        item["title"] = str(window_title)
                        break
            # 去重（同名进程只保留第一条；前台条目排在最前）
            deduped: list[dict[str, Any]] = []
            seen: set[str] = set()
            for item in entries:
                key = (str(item.get("name") or "") + "|" + str(item.get("path") or "")).casefold()
                if key in seen:
                    continue
                seen.add(key)
                deduped.append(item)
            detected = self._classify_processes_locked(deduped, fullscreen)
            name = detected["name"]
            prev = str(self._state["scenario"].get("name") or "default")
            now = self._clock()
            fg_name = str((deduped[0].get("name") if deduped else "") or "")
            fg_title = str((deduped[0].get("title") if deduped else "") or sys_title)
            confirm_polls = max(1, min(10, int(cfg.get("scenario_confirm_polls") or 2)))
            if auto and name != prev:
                pending = self._scenario_pending
                if isinstance(pending, dict) and pending.get("name") == name:
                    pending["count"] = int(pending.get("count") or 0) + 1
                    pending["evidence"] = list(detected["evidence"])
                else:
                    pending = {"name": name, "count": 1, "since": now,
                               "evidence": list(detected["evidence"])}
                self._scenario_pending = pending
                if int(pending["count"]) < confirm_polls:
                    active = self._state["scenario"]
                    active_name = str(active.get("name") or "default")
                    out = self._scenario_payload_locked(
                        active_name, float(active.get("confidence") or 0.0),
                        list(active.get("evidence") or []), bool(active.get("fullscreen")),
                        source="auto_pending", foreground=fg_name,
                        foreground_title=str(active.get("foreground_title") or ""))
                    out.update({
                        "changed": False,
                        "candidate": name,
                        "candidate_label": SCENARIO_LABELS.get(name, name),
                        "candidate_confidence": round(float(detected["confidence"]), 2),
                        "candidate_evidence": list(detected["evidence"]),
                        "pending_count": int(pending["count"]),
                        "pending_required": confirm_polls,
                        "pending_seconds": round(max(0.0, now - float(pending.get("since") or now)), 2),
                    })
                    return out
                self._scenario_pending = None
            elif auto:
                self._scenario_pending = None
            else:
                self._scenario_pending = None
            payload = self._scenario_payload_locked(
                name, detected["confidence"], detected["evidence"], bool(detected["fullscreen"]),
                source=source, foreground=fg_name, foreground_title=fg_title)
            changed = name != prev
            payload["changed"] = changed
            payload["candidate"] = ""
            payload["pending_count"] = 0
            payload["pending_required"] = confirm_polls
            sc = self._state["scenario"]
            sc["foreground"] = fg_name
            sc["foreground_title"] = fg_title
            sc["last_checked_at"] = now
            if changed or not sc.get("detected_at"):
                self._state["scenario"] = {
                    "name": name, "confidence": payload["confidence"],
                    "evidence": list(detected["evidence"]), "detected_at": now,
                    "fullscreen": bool(detected["fullscreen"]),
                    "foreground": fg_name, "foreground_title": fg_title,
                    "last_checked_at": now,
                }
                hist = self._state.setdefault("scenario_history", [])
                hist.append({"scenario": name, "ts": now, "evidence": detected["evidence"][:4],
                             "foreground": fg_name, "title": fg_title[:80]})
                self._state["scenario_history"] = hist[-50:]
                self._save_locked()
            return payload

    def _scenario_payload_locked(self, name: str, confidence: float, evidence: list[str],
                                 fullscreen: bool, *, source: str = "provided",
                                 foreground: str = "", foreground_title: str = "") -> dict[str, Any]:
        cfg = self._state["config"]
        policy = SCENARIO_POLICIES.get(name, SCENARIO_POLICIES["default"])
        auto_dnd = bool(cfg.get("auto_dnd") and name in (cfg.get("muted_scenarios") or []))
        manual = bool(cfg.get("manual_dnd"))
        dnd = manual or auto_dnd
        soft_dnd = bool(policy.get("soft_dnd") and cfg.get("auto_dnd"))
        suppress = list(policy.get("suppress") or []) if (auto_dnd or soft_dnd) else []
        if manual:
            suppress = ["info", "low", "medium", "promo"]
        return {
            "ok": True,
            "scenario": name,
            "label": SCENARIO_LABELS.get(name, name),
            "confidence": round(float(confidence), 2),
            "evidence": list(evidence),
            "fullscreen": bool(fullscreen),
            "foreground": foreground,
            "foreground_title": foreground_title[:200],
            "source": source,
            "detection_enabled": bool(cfg.get("scenario_detection_enabled", True)),
            "confirm_polls": max(1, min(10, int(cfg.get("scenario_confirm_polls") or 2))),
            "auto_dnd_enabled": bool(cfg.get("auto_dnd")),
            "auto_dnd": auto_dnd,
            "soft_dnd": soft_dnd,
            "manual_dnd": manual,
            "dnd": dnd,
            "suppress_severities": suppress,
            "critical_bypass": True,
            "protection_note": "场景免打扰只调整通知展示，不关闭任何实时防护、主动防御或拦截能力。",
            "configured_game_apps": list(cfg.get("custom_game_apps") or []),
            "configured_office_apps": list(cfg.get("custom_office_apps") or []),
            "configured_meeting_apps": list(cfg.get("custom_meeting_apps") or []),
            "muted_scenarios": list(cfg.get("muted_scenarios") or []),
        }

    def scenario_status(self) -> dict[str, Any]:
        with self._lock:
            sc = self._state["scenario"]
            payload = self._scenario_payload_locked(
                str(sc.get("name") or "default"), float(sc.get("confidence") or 0.0),
                list(sc.get("evidence") or []), bool(sc.get("fullscreen")), source="cached",
                foreground=str(sc.get("foreground") or ""),
                foreground_title=str(sc.get("foreground_title") or ""))
            payload["detected_at"] = float(sc.get("detected_at") or 0.0)
            payload["last_checked_at"] = float(sc.get("last_checked_at") or 0.0)
            payload["history"] = copy.deepcopy(self._state.get("scenario_history") or [])[-12:]
            payload["manual_dnd"] = bool(self._state["config"].get("manual_dnd"))
            pending = self._scenario_pending
            payload["pending"] = ({"scenario": pending.get("name"), "count": int(pending.get("count") or 0),
                                   "since": float(pending.get("since") or 0.0)}
                                  if isinstance(pending, dict) and pending.get("name") else None)
            return payload

    def configure_scenario(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        patch = patch if isinstance(patch, dict) else {}
        with self._lock:
            cfg = self._state["config"]
            for key in ("scenario_detection_enabled", "auto_dnd", "manual_dnd"):
                if key in patch:
                    cfg[key] = bool(patch[key])
            if "muted_scenarios" in patch:
                raw = patch.get("muted_scenarios")
                if not isinstance(raw, (list, tuple)):
                    return {"ok": False, "error": "muted_scenarios 必须是数组"}
                valid = [s for s in ("game", "office", "meeting") if s in raw]
                cfg["muted_scenarios"] = valid
            if "scenario_confirm_polls" in patch:
                try:
                    cfg["scenario_confirm_polls"] = max(1, min(10, int(patch["scenario_confirm_polls"])))
                except (TypeError, ValueError):
                    return {"ok": False, "error": "scenario_confirm_polls 必须是 1-10 的整数"}
            self._scenario_pending = None
            for key in ("custom_game_apps", "custom_office_apps", "custom_meeting_apps"):
                if key in patch:
                    raw = patch[key]
                    if not isinstance(raw, (list, tuple)):
                        return {"ok": False, "error": f"{key} 必须是数组"}
                    cleaned: list[str] = []
                    for item in raw[:200]:
                        text = str(item or "").strip()[:160]
                        if text and text not in cleaned:
                            cleaned.append(text)
                    cfg[key] = cleaned
            self._save_locked()
            if not cfg.get("scenario_detection_enabled", True):
                self._state["scenario"] = {
                    "name": "default", "confidence": 0.0,
                    "evidence": ["场景识别已关闭"], "detected_at": self._clock(),
                    "fullscreen": False,
                }
                self._save_locked()
                return self._scenario_payload_locked(
                    "default", 0.0, ["场景识别已关闭"], False, source="disabled")
            return self.scenario_status()

    # ------------------------------------------------------------ 通知中心
    def should_notify(self, severity: str = "info", *, app: str = "",
                      category: str = "", critical: bool = False) -> dict[str, Any]:
        sev = str(severity or "info").casefold()
        cat = str(category or "").casefold()
        app_name = Path(str(app or "")).name.casefold()
        with self._lock:
            cfg = self._state["config"]
            ifcritical = bool(critical or sev in ("critical", "fatal", "block"))
            if ifcritical:
                return {"notify": True, "reason": "critical_bypass"}
            if app_name and app_name in [str(x).casefold() for x in cfg.get("muted_apps") or []]:
                return {"notify": False, "reason": "muted_app"}
            if cat and cat in [str(x).casefold() for x in cfg.get("suppressed_categories") or []]:
                return {"notify": False, "reason": "suppressed_category"}
            if cfg.get("manual_dnd"):
                return {"notify": False, "reason": "manual_dnd"}
            scenario = str(self._state["scenario"].get("name") or "default")
            policy = SCENARIO_POLICIES.get(scenario, SCENARIO_POLICIES["default"])
            active = bool(cfg.get("auto_dnd") and scenario in (cfg.get("muted_scenarios") or []))
            soft = bool(policy.get("soft_dnd") and cfg.get("auto_dnd"))
            if (active or soft) and sev in (policy.get("suppress") or []):
                return {"notify": False, "reason": f"scenario_{scenario}_dnd"}
            return {"notify": True, "reason": "allowed"}

    def push_notification(self, title: str, body: str = "", *, severity: str = "info",
                          app: str = "", category: str = "", group_key: str = "",
                          critical: bool = False) -> dict[str, Any]:
        title = str(title or "").strip()[:160] or "安全通知"
        body = str(body or "").strip()[:1000]
        sev = str(severity or "info").casefold()
        if sev not in ("info", "low", "medium", "high", "critical", "promo"):
            sev = "info"
        now = self._clock()
        decision = self.should_notify(sev, app=app, category=category, critical=critical)
        with self._lock:
            cfg = self._state["config"]
            items: list[dict[str, Any]] = self._state.setdefault("notifications", [])
            stats = self._state.setdefault("stats", {})
            stats["notifications_total"] = int(stats.get("notifications_total", 0)) + 1
            group = str(group_key or "").strip()[:200]
            if group and cfg.get("collapse_duplicates", True):
                window = max(1.0, float(cfg.get("collapse_window_s") or 90.0))
                for item in reversed(items):
                    if item.get("group_key") == group and not item.get("dismissed"):
                        last = float(item.get("last_ts") or item.get("ts") or 0.0)
                        if now - last <= window:
                            item["count"] = int(item.get("count") or 1) + 1
                            item["last_ts"] = now
                            item["body"] = body or str(item.get("body") or "")
                            item["severity"] = sev
                            item["suppressed"] = not decision["notify"]
                            item["reason"] = decision["reason"]
                            stats["notifications_collapsed"] = int(stats.get("notifications_collapsed", 0)) + 1
                            self._save_locked()
                            return {"ok": True, "collapsed": True,
                                    "notification": copy.deepcopy(item),
                                    "notify": decision["notify"],
                                    "reason": decision["reason"]}
            notification = {
                "id": "ntf_" + uuid.uuid4().hex[:12],
                "title": title, "body": body, "severity": sev, "app": str(app or "")[:120],
                "category": str(category or "")[:60], "group_key": group,
                "ts": now, "last_ts": now, "count": 1,
                "read": False, "dismissed": False,
                "suppressed": not decision["notify"],
                "reason": decision["reason"],
            }
            if not decision["notify"]:
                stats["notifications_suppressed"] = int(stats.get("notifications_suppressed", 0)) + 1
            items.append(notification)
            if len(items) > 200:
                del items[:-200]
            self._save_locked()
            result = {"ok": True, "collapsed": False,
                      "notification": copy.deepcopy(notification),
                      "notify": decision["notify"],
                      "reason": decision["reason"]}
            desktop_allowed = bool(cfg.get("desktop_notifications", True)) and (
                not bool(cfg.get("desktop_critical_only", False))
                or sev in ("high", "critical") or bool(critical))
        if decision["notify"] and desktop_allowed:
            self._notify_desktop(title, body or title, sev)
        return result

    def notifications(self, limit: int = 50, *, include_suppressed: bool = False) -> dict[str, Any]:
        with self._lock:
            items = [x for x in self._state.get("notifications", [])
                     if not x.get("dismissed") and (include_suppressed or not x.get("suppressed"))]
            items.sort(key=lambda x: -float(x.get("last_ts") or x.get("ts") or 0))
            lim = max(1, min(int(limit or 50), 200))
            stats = copy.deepcopy(self._state.get("stats") or {})
            return {"ok": True, "items": copy.deepcopy(items[:lim]),
                    "total": len(items), "stats": stats,
                    "config": copy.deepcopy(self._state.get("config") or {}),
                    "visible": sum(1 for x in items if not x.get("suppressed")),
                    "suppressed": sum(1 for x in items if x.get("suppressed"))}

    def dismiss_notification(self, notification_id: str) -> dict[str, Any]:
        with self._lock:
            for item in self._state.get("notifications", []):
                if item.get("id") == str(notification_id or ""):
                    item["dismissed"] = True
                    self._save_locked()
                    return {"ok": True, "dismissed": notification_id}
            return {"ok": False, "error": "通知不存在"}

    def clear_notifications(self) -> dict[str, Any]:
        with self._lock:
            count = len(self._state.get("notifications") or [])
            self._state["notifications"] = []
            self._save_locked()
            return {"ok": True, "cleared": count}

    def configure_notifications(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        patch = patch if isinstance(patch, dict) else {}
        with self._lock:
            cfg = self._state["config"]
            for key in ("muted_apps", "suppressed_categories"):
                if key in patch:
                    raw = patch[key]
                    if not isinstance(raw, (list, tuple)):
                        return {"ok": False, "error": f"{key} 必须是数组"}
                    cleaned: list[str] = []
                    for item in raw[:200]:
                        text = str(item or "").strip()[:120]
                        if text and text not in cleaned:
                            cleaned.append(text)
                    cfg[key] = cleaned
            if "collapse_duplicates" in patch:
                cfg["collapse_duplicates"] = bool(patch.get("collapse_duplicates"))
            for key in ("desktop_notifications", "desktop_critical_only"):
                if key in patch:
                    cfg[key] = bool(patch.get(key))
            if "collapse_window_s" in patch:
                try:
                    val = float(patch.get("collapse_window_s"))
                except (TypeError, ValueError):
                    return {"ok": False, "error": "聚合时间窗口必须是数字"}
                cfg["collapse_window_s"] = max(1.0, min(val, 3600.0))
            self._save_locked()
            return self.notifications(include_suppressed=True)

    # ------------------------------------------------------------ 网址分类/处置
    def _classify_url_locked(self, url: str) -> dict[str, Any]:
        raw = str(url or "").strip()
        host = _host_of(raw)
        if not host:
            return {"url": raw, "domain": "", "category": "invalid",
                    "category_label": "无效地址", "malicious": False, "risk_score": 0,
                    "reasons": ["无法解析域名"], "whitelisted": False}
        cfg = self._state["config"]
        for rule in cfg.get("url_whitelist") or []:
            if _domain_matches_rule(host, rule):
                return {"url": raw, "domain": host, "category": "whitelisted",
                        "category_label": "白名单", "malicious": False, "risk_score": 0,
                        "reasons": [f"匹配白名单规则: {rule}"], "whitelisted": True}
        reasons: list[str] = []
        category = "safe"
        score = 0
        # 1) 仿冒/近似域名检测
        labels = host.split(".")
        if host.startswith("xn--") or ".xn--" in host:
            category, score = "impersonation", 82
            reasons.append("Punycode 国际化域名，可能用于视觉仿冒")
        else:
            registrable = ".".join(labels[-3:]) if len(labels) >= 3 else ".".join(labels[-2:])
            registrable2 = ".".join(labels[-2:]) if len(labels) >= 2 else host
            for brand_domain, brand in BRAND_DOMAINS.items():
                if _domain_matches_rule(host, brand_domain):
                    continue
                brand_core = brand_domain.split(".")[0]
                if brand_core in host and not host.endswith(brand_domain):
                    category, score = "impersonation", 84
                    reasons.append(f"域名包含品牌词「{brand}」但不是官方域名")
                    break
                # 相似拼写（只在同 TLD 且长度接近时判断）
                for candidate in (registrable, registrable2):
                    if len(candidate) <= len(brand_domain) + 2:
                        dist = _edit_distance(candidate, brand_domain)
                        if 0 < dist <= 2 and candidate.split(".")[-1] == brand_domain.split(".")[-1]:
                            category, score = "impersonation", max(score, 80)
                            reasons.append(f"域名与「{brand_domain}」仅相差 {dist} 个字符")
                            break
                if category == "impersonation" and score >= 80:
                    break
        # 2) 关键词分类
        haystack = host + unquote(str(urlparse("http://" + raw.split("://", 1)[-1]).path or "")).lower()
        for key, meta in URL_CATEGORIES.items():
            for kw in meta["keywords"]:
                if kw in haystack:
                    if category in ("safe",) or meta["risk"] > score:
                        category, score = key, int(meta["risk"])
                    reasons.append(f"命中{meta['label']}特征: {kw}")
                    break
        # 3) 可执行/脚本下载
        path = urlparse("http://" + raw.split("://", 1)[-1]).path.lower()
        if path.endswith(MALICIOUS_URL_SUFFIXES):
            if category == "safe" or URL_CATEGORIES["malware_delivery"]["risk"] > score:
                category = "malware_delivery"
            score = max(score, 86)
            reasons.append("链接直接指向可执行文件或脚本下载")
        malicious = category != "safe" and (score >= 45 or category in URL_CATEGORIES)
        label = URL_CATEGORIES.get(category, {}).get("label", "安全")
        return {"url": raw, "domain": host, "category": category if malicious else "safe",
                "category_label": label if malicious else "安全", "malicious": malicious,
                "risk_score": min(100, int(score)), "reasons": reasons[:8],
                "whitelisted": False}

    def classify_url(self, url: str) -> dict[str, Any]:
        with self._lock:
            result = self._classify_url_locked(url)
            result["ok"] = True
            return result

    def url_whitelist(self) -> list[str]:
        with self._lock:
            return list(self._state["config"].get("url_whitelist") or [])

    def add_url_whitelist(self, rule: str) -> dict[str, Any]:
        text = str(rule or "").strip().lower()
        if text.startswith("http://") or text.startswith("https://"):
            text = _host_of(text)
        text = text.strip().rstrip(".")
        if not text or len(text) > 253 or any(ch.isspace() for ch in text):
            return {"ok": False, "error": "白名单规则格式无效（示例：*.dp.cleanip.io 或 example.com）"}
        with self._lock:
            cfg = self._state["config"]
            rules = cfg.setdefault("url_whitelist", [])
            if text in rules:
                return {"ok": True, "added": False, "whitelist": list(rules)}
            rules.append(text)
            cfg["url_whitelist"] = rules[-500:]
            self._save_locked()
            return {"ok": True, "added": True, "whitelist": list(cfg["url_whitelist"])}

    def remove_url_whitelist(self, rule: str) -> dict[str, Any]:
        text = str(rule or "").strip().lower()
        with self._lock:
            rules = self._state["config"].setdefault("url_whitelist", [])
            if text not in rules:
                return {"ok": False, "error": "白名单规则不存在"}
            rules.remove(text)
            self._save_locked()
            return {"ok": True, "whitelist": list(rules)}

    def handle_url_event(self, url: str, *, process_name: str = "",
                         is_browser: bool | None = None,
                         user_initiated: bool | None = None) -> dict[str, Any]:
        """对网址访问做场景化处置：用户主动浏览 -> 页面拦截页；后台软件调用 -> 静默记录+聚合引导。"""
        proc = Path(str(process_name or "").strip().strip('"')).name
        low = proc.casefold()
        if is_browser is not None:
            browser = bool(is_browser)
        else:
            # 专用浏览器默认视为用户主动浏览；QQ/微信/Steam 等内嵌浏览器仅在
            # 调用方标明 is_browser=True 或 user_initiated=True 时按页面拦截，
            # 否则按后台软件调用做静默聚合引导，避免误弹整页。
            browser = (low in BROWSER_PROCESSES
                       or (low in EMBEDDED_BROWSER_PROCESSES and user_initiated is True))
        if user_initiated is None:
            user_initiated = browser
        with self._lock:
            classified = self._classify_url_locked(url)
            stats = self._state.setdefault("stats", {})
            stats["url_events"] = int(stats.get("url_events", 0)) + 1
            now = self._clock()
            event = {
                "id": "ue_" + uuid.uuid4().hex[:10],
                "ts": now, "url": classified.get("url", ""),
                "domain": classified.get("domain", ""), "process": proc,
                "category": classified.get("category", "safe"),
                "category_label": classified.get("category_label", "安全"),
                "malicious": bool(classified.get("malicious")),
                "is_browser": browser, "user_initiated": bool(user_initiated),
                "action": "allow", "presentation": "none",
            }
            if not classified.get("malicious") or classified.get("whitelisted"):
                self._url_events.append(event)
                self._url_events = self._url_events[-200:]
                self._save_locked()
                return {**classified, "ok": True, "event": event, "action": "allow",
                        "presentation": "none", "popup": False}
            stats["url_blocked"] = int(stats.get("url_blocked", 0)) + 1
            domain = classified.get("domain", "")
            category_label = classified.get("category_label", "恶意")
            notification = None
            if browser and user_initiated:
                # 用户在浏览器/内嵌浏览器主动打开：返回拦截页内容，由浏览器/界面直接展示
                action = "browser_page_block"
                presentation = "page"
                safe_domain = domain.replace("<", "&lt;").replace(">", "&gt;")
                html = (
                    "<!doctype html><meta charset='utf-8'><title>DreamAV 已拦截</title>"
                    "<body style='font-family:system-ui;background:#111;color:#eee;padding:40px'>"
                    f"<h1>已拦截{category_label}网址</h1><p>域名：{safe_domain}</p>"
                    f"<p>类别：{category_label} · 风险分：{classified.get('risk_score')}</p>"
                    "<p>如确认网站安全，可在 DreamAV「恶意网址库」中添加白名单规则。</p></body>"
                )
                message = f"已拦截{category_label}网址 {domain}"
                popup = False
            else:
                # 后台软件/输入法/游戏平台调用恶意域名：不刷弹窗，按 应用+域名 聚合记录并引导扫描/上报
                action = "silent_block_and_guidance"
                presentation = "aggregated_guidance"
                group_key = f"url-guard:{low or 'unknown'}:{domain}"
                app_label = proc or "未知程序"
                notification = self.push_notification(
                    f"「{app_label}」正在访问{category_label}网址",
                    f"已静默拦截 {domain}。该程序本体可能被篡改或捆绑，建议在 DreamAV 中对该程序进行一次安全扫描，或上报样本给平台分析。",
                    severity="medium", app=proc, category="url_guard",
                    group_key=group_key, critical=False)
                message = f"已阻止后台程序 {app_label} 访问 {domain}，并已聚合提醒"
                popup = False
            event.update({"action": action, "presentation": presentation,
                          "message": message, "category_label": category_label})
            self._url_events.append(event)
            self._url_events = self._url_events[-200:]
            self._save_locked()
            return {
                **classified, "ok": True, "event": event, "action": action,
                "presentation": presentation, "interstitial_html": html if presentation == "page" else "",
                "message": message, "popup": popup, "notification": notification,
            }

    def url_events(self, limit: int = 50) -> dict[str, Any]:
        with self._lock:
            return {"ok": True, "events": copy.deepcopy(self._url_events[-max(1, min(limit, 200)):][::-1]),
                    "stats": copy.deepcopy(self._state.get("stats") or {})}

    # ------------------------------------------------------------ 隐私权限
    def _privacy_rule_match_locked(self, device: str, process: str) -> dict[str, Any] | None:
        proc_low = (str(process or "").strip().strip('"') or "").casefold()
        proc_name = Path(proc_low).name if proc_low else ""
        rules = self._state["config"].get("privacy_rules") or []
        for rule in reversed(rules):
            if str(rule.get("device") or "") != device:
                continue
            pattern = str(rule.get("process") or "*").strip().casefold()
            if not pattern or pattern == "*":
                return rule
            if fnmatch.fnmatchcase(proc_low, pattern) or fnmatch.fnmatchcase(proc_name, pattern):
                return rule
        return None

    def check_privacy(self, device: str, process_path: str = "", *, signed: bool = False,
                      record: bool = True) -> dict[str, Any]:
        dev = str(device or "").strip().lower()
        if dev not in PRIVACY_DEVICES:
            return {"ok": False, "error": f"不支持的隐私设备类型: {device}"}
        with self._lock:
            cfg = self._state["config"]
            rule = self._privacy_rule_match_locked(dev, process_path)
            proc_name = Path(str(process_path or "").strip().strip('"')).name.casefold()
            if rule is not None:
                action = str(rule.get("action") or "ask")
                reason = f"命中自定义规则（{rule.get('note') or '隐私权限'}）"
            elif dev in ("cookies", "chat_data") and proc_name in BROWSER_PROCESSES:
                action, reason = "allow", "浏览器访问自身会话数据"
            elif signed and dev not in HIGH_SENSITIVE_DEVICES:
                action, reason = "allow", "已签名程序且非高敏感权限"
            else:
                action = str(cfg.get("privacy_default_action") or "ask")
                reason = "默认隐私策略"
            result = {
                "ok": True, "device": dev, "device_label": PRIVACY_DEVICES[dev],
                "process": str(process_path or ""), "action": action,
                "action_label": PRIVACY_ACTIONS.get(action, action),
                "reason": reason, "unsigned": not bool(signed),
                "rule": copy.deepcopy(rule) if rule else None,
            }
            if record:
                stats = self._state.setdefault("stats", {})
                stats["privacy_events"] = int(stats.get("privacy_events", 0)) + 1
                self._privacy_events.append({
                    "ts": self._clock(), "device": dev, "process": str(process_path or ""),
                    "action": action, "reason": reason,
                })
                self._privacy_events = self._privacy_events[-200:]
                self._save_locked()
            return result

    def set_privacy_rule(self, device: str, process: str, action: str,
                         note: str = "") -> dict[str, Any]:
        dev = str(device or "").strip().lower()
        act = str(action or "").strip().lower()
        if dev not in PRIVACY_DEVICES:
            return {"ok": False, "error": f"不支持的隐私设备类型: {device}"}
        if act not in PRIVACY_ACTIONS:
            return {"ok": False, "error": "动作仅支持 allow/ask/block/notify"}
        proc = str(process or "*").strip()[:400] or "*"
        with self._lock:
            rules = self._state["config"].setdefault("privacy_rules", [])
            updated = None
            for rule in rules:
                if str(rule.get("device") or "") == dev and \
                        str(rule.get("process") or "").casefold() == proc.casefold():
                    rule.update({"action": act, "note": str(note or "")[:120],
                                 "updated_at": self._clock()})
                    updated = rule
                    break
            if updated is None:
                updated = {"id": "prv_" + uuid.uuid4().hex[:10], "device": dev,
                           "process": proc, "action": act,
                           "note": str(note or "")[:120], "updated_at": self._clock()}
                rules.append(updated)
            self._state["config"]["privacy_rules"] = rules[-500:]
            self._save_locked()
            return {"ok": True, "rule": copy.deepcopy(updated), "rules": copy.deepcopy(rules)}

    def remove_privacy_rule(self, rule_id: str = "", device: str = "",
                            process: str = "") -> dict[str, Any]:
        with self._lock:
            rules = self._state["config"].setdefault("privacy_rules", [])
            removed = 0
            kept: list[dict[str, Any]] = []
            for rule in rules:
                match = (rule_id and rule.get("id") == rule_id) or (
                    not rule_id and rule.get("device") == device
                    and str(rule.get("process") or "").casefold() == str(process or "*").strip().casefold())
                if match and removed < 1:
                    removed += 1
                    continue
                kept.append(rule)
            self._state["config"]["privacy_rules"] = kept
            if removed:
                self._save_locked()
            return {"ok": removed > 0, "removed": removed,
                    "error": "" if removed else "规则不存在", "rules": copy.deepcopy(kept)}

    def privacy_status(self) -> dict[str, Any]:
        with self._lock:
            rules = self._state["config"].get("privacy_rules") or []
            counts: dict[str, int] = {}
            for rule in rules:
                dev = str(rule.get("device") or "")
                counts[dev] = counts.get(dev, 0) + 1
            return {
                "ok": True,
                "devices": [{"id": k, "label": v} for k, v in PRIVACY_DEVICES.items()],
                "actions": [{"id": k, "label": v} for k, v in PRIVACY_ACTIONS.items()],
                "default_action": self._state["config"].get("privacy_default_action", "ask"),
                "rules": copy.deepcopy(rules), "rule_counts": counts,
                "recent_events": copy.deepcopy(self._privacy_events[-30:][::-1]),
                "stats": {"privacy_events": int((self._state.get("stats") or {}).get("privacy_events", 0))},
            }

    # ------------------------------------------------------------ 邮件附件
    def mail_clients(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for client in MAIL_CLIENTS:
            detected = False
            for path in client.get("paths") or []:
                if Path(path).exists():
                    detected = True
                    break
            out.append({**client, "detected": detected})
        return out

    @staticmethod
    def _attachment_verdict(name: str, data: bytes,
                            scanner: Callable[..., Any] | None) -> dict[str, Any]:
        ext = Path(name).suffix.lower()
        reasons: list[str] = []
        flags: list[str] = []
        score = 0
        verdict = "clean"
        if ext in DANGEROUS_ATTACHMENT_EXTS:
            flags.append("dangerous_extension")
            reasons.append(f"高危附件扩展名: {ext or '无扩展名'}")
            score = max(score, 85)
            verdict = "malicious"
        if ext in MACRO_OFFICE_EXTS:
            flags.append("macro_enabled")
            reasons.append("启用宏的 Office 文档")
            score = max(score, 72)
            verdict = "suspicious"
        nested_findings: list[dict[str, Any]] = []
        if ext in ARCHIVE_EXTS:
            flags.append("archive")
        if _would_be_archive(name, data):
            budget = {"entries": 0, "bytes": 0, "scans": 0}
            if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                nested_findings = _scan_archive_container(
                    name, data, scanner, depth=0, budget=budget, trail="")
            elif ext in {".tar", ".tgz", ".gz"} or (
                    len(data) > 262 and data[257:262] == b"ustar"):
                nested_findings = _scan_tar_container(
                    name, data, scanner, depth=0, budget=budget, trail="")
            elif ext in ARCHIVE_EXTS:
                nested_findings = [_archive_finding(
                    Path(name).name or "archive", "suspicious", 55,
                    "压缩包格式暂无法解析或已损坏，无法检查内部内容",
                    ["archive_unreadable"])]
            if nested_findings:
                for finding in nested_findings:
                    for flag in finding.get("flags") or []:
                        if flag not in flags:
                            flags.append(flag)
                    for reason in finding.get("reasons") or []:
                        if reason not in reasons:
                            reasons.append(reason)
                worst = max(nested_findings,
                            key=lambda item: (item.get("verdict") == "malicious",
                                              int(item.get("risk_score") or 0)))
                if worst.get("verdict") == "malicious":
                    verdict = "malicious"
                    score = max(score, int(worst.get("risk_score") or 85))
                elif verdict == "clean":
                    verdict = "suspicious"
                    score = max(score, int(worst.get("risk_score") or 60))
                else:
                    score = max(score, int(worst.get("risk_score") or 0))
            elif ext in ARCHIVE_EXTS or ext in OOXML_EXTS:
                reasons.append("压缩包/Office 文档已递归检查内部条目，未发现高风险内容")
                if ext in OOXML_EXTS and "archive" not in flags:
                    flags.append("archive")
        base = Path(name).name
        if base.count(".") >= 2 and Path(base).suffix.lower() in {
                ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".lnk", ".pif"}:
            flags.append("double_extension")
            reasons.append("双扩展名伪装附件")
            score = max(score, 90)
            verdict = "malicious"
        if data[:2] == b"MZ":
            flags.append("pe_binary")
            reasons.append("附件为 PE 可执行文件（MZ 头）")
            score = max(score, 88)
            verdict = "malicious"
        scanner_result = None
        if scanner is not None:
            try:
                scanner_result = scanner(data, name)
            except Exception as exc:  # noqa: BLE001
                reasons.append(f"扫描引擎异常: {type(exc).__name__}")
                if verdict == "clean":
                    verdict = "suspicious"
                    score = max(score, 40)
            else:
                if scanner_result is not None:
                    v = getattr(scanner_result, "verdict", scanner_result.get("verdict")
                                if isinstance(scanner_result, dict) else "")
                    v = str(getattr(v, "value", v) or "").lower()
                    try:
                        engine_score = float(getattr(scanner_result, "score", 0) or
                                             (scanner_result.get("score", 0) if isinstance(scanner_result, dict) else 0))
                    except (TypeError, ValueError):
                        engine_score = 0.0
                    if "malicious" in v:
                        verdict = "malicious"
                        score = max(score, 90, int(engine_score * 100))
                        reasons.append("本地扫描引擎判定为恶意")
                    elif "suspicious" in v:
                        if verdict == "clean":
                            verdict = "suspicious"
                        score = max(score, 65, int(engine_score * 100))
                        reasons.append("本地扫描引擎判定为可疑")
        if not reasons:
            reasons.append("未发现高风险特征")
        result = {"verdict": verdict, "risk_score": min(100, int(score)),
                  "reasons": reasons[:10], "flags": flags}
        if nested_findings:
            result["nested_findings"] = nested_findings[:20]
        return result

    def scan_eml(self, path: str, *, scanner: Callable[..., Any] | None = None) -> dict[str, Any]:
        """解析 .eml 并扫描附件；返回可疑链接、附件裁决与总体结论。"""
        raw_path = Path(str(path or "").strip().strip('"'))
        if not raw_path.exists() or not raw_path.is_file():
            return {"ok": False, "error": f"邮件文件不存在: {path}"}
        try:
            size = raw_path.stat().st_size
        except OSError as exc:
            return {"ok": False, "error": f"读取失败: {exc}"}
        if size > 100 * 1024 * 1024:
            return {"ok": False, "error": "邮件文件超过 100 MB 上限"}
        try:
            msg = BytesParser(policy=email_policy.default).parsebytes(raw_path.read_bytes())
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"邮件格式解析失败: {type(exc).__name__}"}
        subject = str(msg.get("subject") or "")
        from_addr = str(msg.get("from") or "")
        incoming: list[dict[str, Any]] = []
        texts: list[str] = []
        for part in msg.walk():
            if part.is_multipart():
                continue
            filename = part.get_filename()
            ctype = str(part.get_content_type() or "")
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            if filename or part.get_content_disposition() == "attachment":
                name = str(filename or f"attachment-{len(incoming) + 1}.bin")
                incoming.append({"name": name, "data": payload, "content_type": ctype})
            elif ctype in ("text/plain", "text/html"):
                texts.append(payload.decode("utf-8", "ignore")[:2_000_000])
        return self._scan_mail_parts(raw_path=raw_path, subject=subject, from_addr=from_addr,
                                     incoming=incoming, texts=texts, scanner=scanner, fmt="eml")

    def scan_msg(self, path: str, *, scanner: Callable[..., Any] | None = None) -> dict[str, Any]:
        """解析 Outlook .msg（OLE 复合文档）并扫描附件与钓鱼链接。"""
        raw_path = Path(str(path or "").strip().strip('"'))
        if not raw_path.exists() or not raw_path.is_file():
            return {"ok": False, "error": f"邮件文件不存在: {path}"}
        try:
            size = raw_path.stat().st_size
        except OSError as exc:
            return {"ok": False, "error": f"读取失败: {exc}"}
        if size > 100 * 1024 * 1024:
            return {"ok": False, "error": "邮件文件超过 100 MB 上限"}
        from .outlook_msg import MsgParseError, parse_msg
        try:
            parsed = parse_msg(str(raw_path))
        except MsgParseError as exc:
            return {"ok": False, "error": f"Outlook .msg 解析失败: {exc}"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"Outlook .msg 解析失败: {type(exc).__name__}"}
        texts = [t for t in (parsed.get("body") or "", parsed.get("html") or "") if t]
        return self._scan_mail_parts(
            raw_path=raw_path, subject=str(parsed.get("subject") or ""),
            from_addr=str(parsed.get("from") or ""),
            incoming=list(parsed.get("attachments") or []), texts=texts,
            scanner=scanner, fmt="msg")

    def scan_mail_file(self, path: str, *, scanner: Callable[..., Any] | None = None) -> dict[str, Any]:
        """按扩展名分派 .eml / .msg 邮件扫描；其他文件返回明确错误。"""
        suffix = Path(str(path or "").strip().strip('"')).suffix.lower()
        if suffix == ".msg":
            return self.scan_msg(path, scanner=scanner)
        if suffix == ".eml":
            return self.scan_eml(path, scanner=scanner)
        return {"ok": False, "error": f"不支持的邮件文件类型: {suffix or '无扩展名'}（支持 .eml/.msg）"}

    def _mail_quarantine_store(self) -> Any:
        """懒加载邮件附件隔离区（位于 experience.json 同级的 mail_quarantine 目录）。"""
        with self._lock:
            if self._mail_quarantine is None:
                from .mail_quarantine import MailAttachmentQuarantine
                self._mail_quarantine = MailAttachmentQuarantine(
                    self.path.parent / "mail_quarantine", clock=self._clock)
            return self._mail_quarantine

    def mail_quarantine_status(self, limit: int | None = 100) -> dict[str, Any]:
        with self._lock:
            enabled = bool(self._state["config"].get("mail_quarantine_enabled", True))
        try:
            status = self._mail_quarantine_store().status(limit=limit)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"读取邮件附件隔离区失败: {type(exc).__name__}",
                    "enabled": enabled, "count": 0, "total_bytes": 0,
                    "max_entries": 0, "max_total_bytes": 0, "entries": []}
        status["enabled"] = enabled
        return status

    def configure_mail_quarantine(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        patch = patch if isinstance(patch, dict) else {}
        if "enabled" not in patch:
            return {"ok": False, "error": "缺少 enabled 参数"}
        with self._lock:
            self._state["config"]["mail_quarantine_enabled"] = bool(patch["enabled"])
            self._save_locked()
        return self.mail_quarantine_status()

    def mail_quarantine_restore(self, entry_id: str, dest_dir: str) -> dict[str, Any]:
        from .mail_quarantine import MailQuarantineError
        try:
            return self._mail_quarantine_store().restore(str(entry_id or ""), str(dest_dir or ""))
        except (MailQuarantineError, OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"恢复邮件附件失败: {type(exc).__name__}: {exc}"}

    def mail_quarantine_delete(self, entry_id: str) -> dict[str, Any]:
        from .mail_quarantine import MailQuarantineError
        try:
            return self._mail_quarantine_store().delete(str(entry_id or ""))
        except (MailQuarantineError, OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"删除邮件隔离条目失败: {type(exc).__name__}: {exc}"}

    def mail_quarantine_clear(self) -> dict[str, Any]:
        try:
            return self._mail_quarantine_store().clear()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"清空邮件隔离区失败: {type(exc).__name__}: {exc}"}

    def _scan_mail_parts(self, *, raw_path: Path, subject: str, from_addr: str,
                         incoming: list[dict[str, Any]], texts: list[str],
                         scanner: Callable[..., Any] | None, fmt: str) -> dict[str, Any]:
        """对已解析的邮件部件执行统一的附件裁决、链接分类、统计与历史记录。"""
        attachments: list[dict[str, Any]] = []
        phishing_links: list[dict[str, Any]] = []
        seen_links: set[str] = set()
        with self._lock:
            quarantine_enabled = bool(self._state["config"].get("mail_quarantine_enabled", True))
        newly_quarantined = 0
        for item in incoming:
            name = str(item.get("name") or f"attachment-{len(attachments) + 1}.bin")
            payload = item.get("data")
            ctype = str(item.get("content_type") or "")
            skipped = str(item.get("skipped") or "")
            if not isinstance(payload, (bytes, bytearray)):
                if not skipped:
                    skipped = "embedded_or_empty"
                attachments.append({
                    "name": name, "size": int(item.get("size") or 0), "sha256": "",
                    "content_type": ctype, "verdict": "skipped", "risk_score": 0,
                    "reasons": ["附件未提供可扫描字节（内嵌邮件/为空/超过上限）"],
                    "flags": [], "skipped": skipped, "quarantined": False,
                })
                continue
            payload = bytes(payload)
            verdict = self._attachment_verdict(name, payload, scanner)
            entry: dict[str, Any] = {
                "name": name, "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "content_type": ctype, **verdict, "quarantined": False,
            }
            if verdict.get("verdict") in ("malicious", "suspicious"):
                if quarantine_enabled:
                    try:
                        stored = self._mail_quarantine_store().add(
                            name=name, data=payload, verdict=str(verdict.get("verdict")),
                            risk_score=float(verdict.get("risk_score") or 0),
                            reasons=list(verdict.get("reasons") or []),
                            flags=list(verdict.get("flags") or []),
                            source=str(fmt or "mail"), source_path=str(raw_path),
                            subject=subject, from_addr=from_addr,
                            nested_findings=list(verdict.get("nested_findings") or []))
                        entry["quarantined"] = True
                        entry["quarantine_id"] = stored.get("id", "")
                        if stored.get("duplicate"):
                            entry["quarantine_duplicate"] = True
                        else:
                            newly_quarantined += 1
                    except Exception as exc:  # noqa: BLE001
                        entry["quarantine_error"] = str(exc)[:300]
            attachments.append(entry)
        for text in texts:
            for match in re.findall(r"https?://[^\s<>'\"\)\]]+", str(text or "")):
                link = match.rstrip(".,;，。；")
                if link in seen_links:
                    continue
                seen_links.add(link)
                classified = self.classify_url(link)
                if classified.get("malicious"):
                    phishing_links.append({
                        "url": link, "domain": classified.get("domain", ""),
                        "category": classified.get("category", ""),
                        "category_label": classified.get("category_label", ""),
                        "risk_score": classified.get("risk_score", 0),
                    })
        malicious_count = sum(1 for a in attachments if a["verdict"] == "malicious")
        suspicious_count = sum(1 for a in attachments if a["verdict"] == "suspicious")
        quarantined_count = sum(1 for a in attachments if a.get("quarantined"))
        verdict = "malicious" if malicious_count or phishing_links else (
            "suspicious" if suspicious_count else "clean")
        with self._lock:
            stats = self._state.setdefault("stats", {})
            stats["mail_scans"] = int(stats.get("mail_scans", 0)) + 1
            stats["mail_attachments"] = int(stats.get("mail_attachments", 0)) + len(attachments)
            stats["mail_quarantined"] = int(stats.get("mail_quarantined", 0)) + newly_quarantined
            result = {
                "ok": True, "path": str(raw_path), "subject": subject,
                "from": from_addr, "format": fmt, "attachments": attachments,
                "attachment_count": len(attachments),
                "malicious_count": malicious_count,
                "suspicious_count": suspicious_count,
                "quarantined_count": quarantined_count,
                "quarantine_enabled": quarantine_enabled,
                "phishing_links": phishing_links[:20],
                "phishing_link_count": len(phishing_links),
                "verdict": verdict, "scanned_at": self._clock(),
                "clients": self.mail_clients(),
            }
            hist = self._state.setdefault("mail_history", [])
            hist.append({"path": str(raw_path), "subject": subject, "format": fmt,
                         "verdict": verdict, "attachments": len(attachments),
                         "quarantined": quarantined_count,
                         "phishing_links": len(phishing_links), "ts": result["scanned_at"]})
            self._state["mail_history"] = hist[-50:]
            self._save_locked()
            return result

    def _notify_mail_result(self, result: dict[str, Any], *, app: str, group_key: str) -> None:
        """邮件裁决达到恶意/可疑时推送通知（失败不影响监听）。"""
        verdict = str(result.get("verdict") or "clean") if result.get("ok") else ""
        if verdict not in ("malicious", "suspicious"):
            return
        subject = str(result.get("subject") or "（无主题）")
        sender = str(result.get("from") or "")
        names = "、".join(str(a.get("name") or "") for a in (result.get("attachments") or [])
                          if a.get("verdict") in ("malicious", "suspicious"))[:120]
        body = f"主题：{subject[:80]}"
        if sender:
            body += f"；发件人：{sender[:80]}"
        body += (f"；判决：{verdict}；恶意附件 {result.get('malicious_count', 0)} 个，"
                 f"可疑附件 {result.get('suspicious_count', 0)} 个，"
                 f"钓鱼链接 {result.get('phishing_link_count', 0)} 个")
        if names:
            body += f"；{names}"
        if int(result.get("quarantined_count") or 0) > 0:
            body += f"；已隔离 {int(result.get('quarantined_count') or 0)} 个附件"
        try:
            self.push_notification(
                "邮件附件威胁" if verdict == "malicious" else "邮件附件可疑",
                body, severity="critical" if verdict == "malicious" else "high",
                app=app, category="mail", group_key=group_key,
                critical=verdict == "malicious")
        except Exception:  # noqa: BLE001
            pass

    def _handle_outlook_live_mail(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Outlook COM 新邮件事件回调：统一裁决附件/链接并记录历史与通知。"""
        result = self._scan_mail_parts(
            raw_path=Path("outlook://inbox"),
            subject=str(payload.get("subject") or ""),
            from_addr=str(payload.get("from") or ""),
            incoming=list(payload.get("attachments") or []),
            texts=[str(t) for t in (payload.get("texts") or []) if t],
            scanner=None, fmt="outlook_com")
        self._notify_mail_result(result, app="outlook_live",
                                 group_key=f"outlook:{int(result.get('scanned_at') or 0)}")
        return result

    def outlook_live_status(self) -> dict[str, Any]:
        """Outlook COM 实时事件监听状态（不自动启动 COM，避免意外拉起 Outlook）。"""
        with self._lock:
            enabled = bool(self._state["config"].get("outlook_live_enabled"))
            monitor = self._outlook_live
        if monitor is None:
            from .outlook_live import outlook_com_available
            available, reason = outlook_com_available()
            status = {"available": bool(available), "reason": reason, "running": False,
                      "mode": "outlook_com_events", "started_at": 0.0, "last_event_at": 0.0,
                      "received": 0, "scanned_attachments": 0, "last_verdict": "",
                      "last_error": ""}
        else:
            status = monitor.status()
        status["enabled"] = enabled
        status["note"] = ("通过 Outlook COM Inbox.Items.ItemAdd 事件实时接收新邮件并扫描附件/链接；"
                          "需安装并运行经典版 Outlook。")
        return status

    def mail_status(self) -> dict[str, Any]:
        with self._lock:
            stats = self._state.get("stats") or {}
            return {"ok": True, "clients": self.mail_clients(),
                    "supported_extensions": sorted(DANGEROUS_ATTACHMENT_EXTS),
                    "supported_formats": [".eml", ".msg"],
                    "history": copy.deepcopy((self._state.get("mail_history") or [])[-10:][::-1]),
                    "stats": {"mail_scans": int(stats.get("mail_scans", 0)),
                              "mail_attachments": int(stats.get("mail_attachments", 0)),
                              "mail_quarantined": int(stats.get("mail_quarantined", 0))},
                    "quarantine_enabled": bool(self._state["config"].get(
                        "mail_quarantine_enabled", True))}

    # ------------------------------------------------------ 邮件实时目录监听
    @staticmethod
    def _auto_mail_watch_dirs() -> list[str]:
        """自动发现常见邮件客户端的本地邮件/附件目录（仅返回真实存在的目录）。"""
        env = os.environ
        candidates: list[str] = []
        local = env.get("LOCALAPPDATA")
        if local:
            candidates.append(os.path.join(local, r"Microsoft\Windows\INetCache\Content.Outlook"))
        appdata = env.get("APPDATA")
        if appdata:
            candidates.append(os.path.join(appdata, "Foxmail"))
            candidates.append(os.path.join(appdata, "Foxmail", "Storage"))
            candidates.append(os.path.join(appdata, r"Thunderbird\Profiles"))
        for env_key in ("ProgramFiles(x86)", "ProgramFiles"):
            base = env.get(env_key)
            if base:
                candidates.append(os.path.join(base, "Foxmail", "Storage"))
        out: list[str] = []
        for raw in candidates:
            try:
                path = os.path.abspath(os.path.normpath(raw))
            except OSError:
                continue
            if os.path.isdir(path) and path not in out:
                out.append(path)
        return out

    def _mail_watch_effective_dirs_locked(self) -> list[str]:
        configured = [str(p) for p in (self._state["config"].get("mail_watch_dirs") or [])
                      if str(p).strip()]
        return configured if configured else self._auto_mail_watch_dirs()

    @staticmethod
    def _mail_watch_collect(dirs: list[str], limit: int = 2000) -> list[tuple[str, tuple[int, int]]]:
        found: list[tuple[str, tuple[int, int]]] = []
        for root_dir in dirs:
            if not os.path.isdir(root_dir):
                continue
            base_depth = root_dir.rstrip("\\/").count(os.sep)
            for cur, subdirs, files in os.walk(root_dir):
                if cur.count(os.sep) - base_depth >= 6:
                    subdirs[:] = []
                    continue
                for name in files:
                    if not name.lower().endswith((".eml", ".msg")):
                        continue
                    full = os.path.join(cur, name)
                    try:
                        info = os.stat(full)
                    except OSError:
                        continue
                    found.append((full, (int(info.st_mtime_ns), int(info.st_size))))
                    if len(found) >= limit:
                        return found
        return found

    def _mail_watch_set_error(self, exc: BaseException) -> None:
        with self._lock:
            self._mail_watch_last_error = f"{type(exc).__name__}: {exc}"[:300]

    def _mail_watch_loop(self, stop: threading.Event) -> None:
        try:
            self._mail_watch_poll(baseline=True)
        except Exception as exc:  # noqa: BLE001 - 监听线程不能因单次异常退出
            self._mail_watch_set_error(exc)
        while not stop.is_set():
            with self._lock:
                interval = max(1.0, min(300.0, float(
                    self._state["config"].get("mail_watch_interval") or 5.0)))
            if stop.wait(interval):
                break
            try:
                self._mail_watch_poll(baseline=False)
            except Exception as exc:  # noqa: BLE001
                self._mail_watch_set_error(exc)

    def _mail_watch_poll(self, *, baseline: bool = False, include_existing: bool = False,
                         limit: int = 25) -> dict[str, Any]:
        with self._lock:
            dirs = self._mail_watch_effective_dirs_locked()
        files = self._mail_watch_collect(dirs)
        now_keys = {os.path.normcase(os.path.abspath(path)) for path, _ in files}
        if baseline:
            with self._lock:
                for path, sig in files:
                    self._mail_watch_seen[os.path.normcase(os.path.abspath(path))] = sig
                self._mail_watch_baseline_at = self._clock()
                self._mail_watch_last_error = ""
            return {"ok": True, "scanned": 0, "results": [], "remaining": 0,
                    "pending": 0, "dirs": dirs, "baseline": True}
        pending: list[tuple[str, tuple[int, int]]] = []
        for path, sig in files:
            key = os.path.normcase(os.path.abspath(path))
            with self._lock:
                prev = self._mail_watch_seen.get(key)
            if not include_existing and prev == sig:
                continue
            pending.append((path, sig))
        pending.sort(key=lambda item: (item[1][0], item[0].lower()))
        batch = pending[:max(1, limit)]
        results: list[dict[str, Any]] = []
        for path, sig in batch:
            key = os.path.normcase(os.path.abspath(path))
            result = self.scan_mail_file(path)
            with self._lock:
                self._mail_watch_seen[key] = sig
                self._mail_watch_scanned += 1
                self._mail_watch_last_scan = self._clock()
                if not result.get("ok"):
                    self._mail_watch_last_error = str(result.get("error") or "邮件解析失败")[:300]
            results.append(result)
            self._notify_mail_result(result, app="mail_watch", group_key=f"mail:{key}")
        if len(self._mail_watch_seen) > 2000:
            with self._lock:
                for key in list(self._mail_watch_seen):
                    if key not in now_keys:
                        self._mail_watch_seen.pop(key, None)
        summary = [{
            "ok": bool(res.get("ok")), "path": res.get("path", ""),
            "format": res.get("format", ""),
            "subject": res.get("subject", ""), "from": res.get("from", ""),
            "verdict": res.get("verdict", ""),
            "malicious_count": int(res.get("malicious_count", 0) or 0),
            "suspicious_count": int(res.get("suspicious_count", 0) or 0),
            "quarantined_count": int(res.get("quarantined_count", 0) or 0),
            "phishing_link_count": int(res.get("phishing_link_count", 0) or 0),
            "attachment_count": int(res.get("attachment_count", 0) or 0),
            "error": res.get("error", ""),
        } for res in results]
        return {"ok": True, "scanned": len(results), "results": summary,
                "remaining": max(0, len(pending) - len(batch)),
                "pending": len(pending), "dirs": dirs, "baseline": False}

    def _start_mail_watch(self) -> bool:
        thread_to_start: threading.Thread | None = None
        start_outlook = False
        with self._lock:
            cfg = self._state["config"]
            if not cfg.get("mail_watch_enabled"):
                return False
            dirs = self._mail_watch_effective_dirs_locked()
            outlook_enabled = bool(cfg.get("outlook_live_enabled"))
            existing_alive = bool(
                self._mail_watch_thread is not None and self._mail_watch_thread.is_alive()
                and self._mail_watch_stop is not None and not self._mail_watch_stop.is_set())
            if not existing_alive:
                if not dirs and not outlook_enabled:
                    self._mail_watch_last_error = "未配置监控目录，且未启用 Outlook 实时监听"
                    return False
                if dirs:
                    self._mail_watch_seen.clear()
                    self._mail_watch_last_error = ""
                    stop = threading.Event()
                    thread = threading.Thread(target=self._mail_watch_loop, args=(stop,),
                                              name="DreamAV-MailWatch", daemon=True)
                    self._mail_watch_stop = stop
                    self._mail_watch_thread = thread
                    thread_to_start = thread
            if outlook_enabled:
                if self._outlook_live is None:
                    from .outlook_live import OutlookLiveMonitor
                    self._outlook_live = OutlookLiveMonitor(on_mail=self._handle_outlook_live_mail)
                start_outlook = True
        if thread_to_start is not None:
            thread_to_start.start()
        if start_outlook and self._outlook_live is not None:
            self._outlook_live.start()
        return True

    def _stop_mail_watch(self) -> None:
        with self._lock:
            stop = self._mail_watch_stop
            thread = self._mail_watch_thread
            self._mail_watch_stop = None
            self._mail_watch_thread = None
            monitor = self._outlook_live
        if stop is not None:
            stop.set()
        if (thread is not None and thread.is_alive()
                and thread is not threading.current_thread()):
            thread.join(timeout=2.0)
        if monitor is not None:
            try:
                monitor.stop()
            except Exception:  # noqa: BLE001
                pass

    def configure_mail_watch(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        """配置目录级 .eml/.msg 监听与可选 Outlook COM 实时事件监听。"""
        patch = patch if isinstance(patch, dict) else {}
        with self._lock:
            cfg = self._state["config"]
            enabled = bool(cfg.get("mail_watch_enabled")) if "enabled" not in patch else bool(patch["enabled"])
            outlook_enabled = (bool(cfg.get("outlook_live_enabled")) if "outlook_live" not in patch
                               else bool(patch["outlook_live"]))
            try:
                interval = float(cfg.get("mail_watch_interval") or 5.0)
            except (TypeError, ValueError):
                interval = 5.0
            dirs_cfg = [str(p) for p in (cfg.get("mail_watch_dirs") or []) if str(p).strip()]
            if "interval" in patch:
                try:
                    interval = float(patch["interval"])
                except (TypeError, ValueError):
                    return {"ok": False, "error": "interval 必须是 1-300 秒的数字"}
                if not 1.0 <= interval <= 300.0:
                    return {"ok": False, "error": "interval 必须在 1-300 秒之间"}
            if "dirs" in patch:
                raw_dirs = patch["dirs"]
                if isinstance(raw_dirs, str):
                    raw_dirs = re.split(r"[\r\n;；]+", raw_dirs)
                if not isinstance(raw_dirs, (list, tuple)):
                    return {"ok": False, "error": "dirs 必须是目录数组或换行分隔的文本"}
                cleaned: list[str] = []
                for raw in raw_dirs[:32]:
                    text = str(raw or "").strip().strip('"')
                    if not text:
                        continue
                    path = os.path.abspath(os.path.expandvars(os.path.expanduser(text)))
                    if not os.path.isdir(path):
                        return {"ok": False, "error": f"监控目录不存在: {path}"}
                    if path not in cleaned:
                        cleaned.append(path)
                dirs_cfg = cleaned
            effective = dirs_cfg or self._auto_mail_watch_dirs()
            if enabled and not effective:
                if not outlook_enabled:
                    return {
                        "ok": False,
                        "error": "未发现 Outlook/Foxmail/Thunderbird 邮件目录，请先填写一个存在的自定义目录",
                    }
                from .outlook_live import outlook_com_available
                com_ok, com_reason = outlook_com_available()
                if not com_ok:
                    return {
                        "ok": False,
                        "error": f"未配置监控目录，且 Outlook COM 实时监听不可用：{com_reason}",
                    }
            cfg["mail_watch_enabled"] = enabled
            cfg["mail_watch_interval"] = interval
            cfg["mail_watch_dirs"] = dirs_cfg
            cfg["outlook_live_enabled"] = outlook_enabled
            self._save_locked()
        self._stop_mail_watch()
        if enabled:
            self._start_mail_watch()
        return self.mail_watch_status()

    def mail_watch_scan_once(self, include_existing: bool = False) -> dict[str, Any]:
        """手动扫描一次监控目录；默认只扫描新增或已变化的 .eml/.msg 文件。"""
        result = self._mail_watch_poll(baseline=False, include_existing=bool(include_existing), limit=50)
        with self._lock:
            dirs = self._mail_watch_effective_dirs_locked()
            if not dirs:
                result["hint"] = "未配置监控目录，且未检测到 Outlook/Foxmail/Thunderbird 默认目录"
            return result

    def mail_watch_status(self, *, resume: bool = False) -> dict[str, Any]:
        if resume:
            with self._lock:
                should = bool(self._state["config"].get("mail_watch_enabled"))
            if should:
                self._start_mail_watch()
        outlook_status = self.outlook_live_status()
        with self._lock:
            cfg = self._state["config"]
            auto_dirs = self._auto_mail_watch_dirs()
            configured = list(cfg.get("mail_watch_dirs") or [])
            effective = configured if configured else auto_dirs
            thread = self._mail_watch_thread
            dir_running = bool(thread is not None and thread.is_alive()
                               and self._mail_watch_stop is not None
                               and not self._mail_watch_stop.is_set())
            return {
                "ok": True,
                "enabled": bool(cfg.get("mail_watch_enabled")),
                "running": bool(dir_running or outlook_status.get("running")),
                "dir_watch_running": dir_running,
                "configured_dirs": configured,
                "auto_dirs": auto_dirs,
                "dirs": effective,
                "interval_s": float(cfg.get("mail_watch_interval") or 5.0),
                "scanned": int(self._mail_watch_scanned),
                "seen_files": len(self._mail_watch_seen),
                "last_scan_at": float(self._mail_watch_last_scan),
                "baseline_at": float(self._mail_watch_baseline_at),
                "last_error": self._mail_watch_last_error,
                "file_types": [".eml", ".msg"],
                "outlook_live_enabled": bool(cfg.get("outlook_live_enabled")),
                "outlook_live": outlook_status,
                "quarantine_enabled": bool(cfg.get("mail_quarantine_enabled", True)),
                "note": ("目录级 .eml/.msg 文件监听 + 可选 Outlook COM 实时事件监听："
                         "轮询或接收新增/变更邮件并扫描附件与钓鱼链接；"
                         "恶意/可疑附件可按开关自动隔离；"
                         "不解析 PST/OST 邮箱数据库，不修改或删除邮件。"),
            }

    def stop_mail_watch(self) -> dict[str, Any]:
        with self._lock:
            self._state["config"]["mail_watch_enabled"] = False
            self._save_locked()
        self._stop_mail_watch()
        return self.mail_watch_status()

    # ------------------------------------------------------------ 右键管理
    def scan_rightclick(self) -> dict[str, Any]:
        if os.name != "nt":
            return {"ok": False, "error": "右键菜单管理仅支持 Windows", "items": []}
        try:
            import winreg
        except ImportError:
            return {"ok": False, "error": "当前环境缺少 winreg", "items": []}
        blocked_key = r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked"
        blocked: dict[str, str] = {}
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, blocked_key) as key:
                index = 0
                while True:
                    try:
                        name, value, _kind = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    index += 1
                    if name:
                        blocked[name.strip("{}-").upper()] = str(value or "")
        except OSError:
            pass
        locations = [
            (winreg.HKEY_CURRENT_USER, r"Software\Classes\*\shellex\ContextMenuHandlers", "user", "所有文件"),
            (winreg.HKEY_CURRENT_USER, r"Software\Classes\Directory\shellex\ContextMenuHandlers", "user", "文件夹"),
            (winreg.HKEY_CURRENT_USER, r"Software\Classes\Directory\Background\shellex\ContextMenuHandlers", "user", "文件夹背景"),
            (winreg.HKEY_CURRENT_USER, r"Software\Classes\Folder\shellex\ContextMenuHandlers", "user", "目录"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Classes\*\shellex\ContextMenuHandlers", "machine", "所有文件"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Classes\Directory\shellex\ContextMenuHandlers", "machine", "文件夹"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Classes\Directory\Background\shellex\ContextMenuHandlers", "machine", "文件夹背景"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Classes\Folder\shellex\ContextMenuHandlers", "machine", "目录"),
        ]
        items: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for root, subkey, scope, label in locations:
            try:
                with winreg.OpenKey(root, subkey) as key:
                    count = winreg.QueryInfoKey(key)[0]
                    for idx in range(count):
                        try:
                            handler_name = winreg.EnumKey(key, idx)
                        except OSError:
                            continue
                        try:
                            with winreg.OpenKey(key, handler_name) as hkey:
                                clsid, _ = winreg.QueryValueEx(hkey, "")
                        except OSError:
                            clsid = ""
                        clsid = str(clsid or "").strip()
                        if not clsid:
                            continue
                        clsid_norm = clsid.upper()
                        dedupe = (subkey.casefold(), clsid_norm)
                        if dedupe in seen:
                            continue
                        seen.add(dedupe)
                        display = handler_name
                        try:
                            with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT,
                                                rf"CLSID\{clsid_norm}") as ckey:
                                name_val, _ = winreg.QueryValueEx(ckey, "")
                                if str(name_val or "").strip():
                                    display = str(name_val).strip()
                        except OSError:
                            pass
                        blocked_bare = clsid_norm.strip("{}")
                        items.append({
                            "key": f"{subkey}\\{handler_name}",
                            "handler": handler_name,
                            "clsid": clsid_norm,
                            "name": display,
                            "scope": scope,
                            "location": label,
                            "disabled": blocked_bare in blocked or clsid_norm in blocked,
                            "toggled_by_dreamav": blocked_bare in blocked or clsid_norm in blocked,
                            "note": "通过当前用户 Shell Extensions\\Blocked 策略禁用（非破坏性，可随时恢复）",
                        })
            except OSError:
                continue
        items.sort(key=lambda x: (x["disabled"], x["name"].casefold()))
        return {"ok": True, "items": items, "total": len(items),
                "disabled": sum(1 for x in items if x["disabled"]),
                "win11_note": "Win11 外层 XAML 右键由系统统一管理；在系统设置中禁用的项不会出现在可用列表/Blocked 中，DreamAV 不重复启用。"}

    def toggle_rightclick(self, clsid: str, disabled: bool, name: str = "") -> dict[str, Any]:
        if os.name != "nt":
            return {"ok": False, "error": "右键菜单管理仅支持 Windows"}
        import winreg
        raw = str(clsid or "").strip().upper()
        if not re.fullmatch(r"\{?[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}?", raw):
            return {"ok": False, "error": "CLSID 格式无效"}
        normalized = raw if raw.startswith("{") else "{" + raw + "}"
        blocked_key = r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked"
        try:
            key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, blocked_key, 0,
                                     winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE)
        except OSError as exc:
            return {"ok": False, "error": f"无法写入用户级右键配置: {exc}"}
        try:
            if disabled:
                winreg.SetValueEx(key, normalized, 0, winreg.REG_SZ,
                                  str(name or "Disabled by DreamAV")[:200])
            else:
                try:
                    winreg.DeleteValue(key, normalized)
                except FileNotFoundError:
                    pass
        except OSError as exc:
            return {"ok": False, "error": f"更新右键配置失败: {exc}"}
        finally:
            winreg.CloseKey(key)
        return {"ok": True, "clsid": normalized, "disabled": bool(disabled),
                "message": "已禁用（可恢复）" if disabled else "已恢复显示"}