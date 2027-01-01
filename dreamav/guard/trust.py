"""调用方信任判定：按**文件身份**判断，而不是按所在目录。

为什么需要这个模块
------------------
R3 关联处置原先对 ``%SystemRoot%`` 下的调用方一律只告警。于是攻击者只要把
自己的样本复制进 ``C:\\Windows\\System32``，就能让「远程分配 + 写入 + APC」
这条链保持「只告警、不处置」——路径信任等于没有信任。

判定顺序
--------
1. 用户可写目录（AppData/Temp/Downloads/Public/ProgramData、Windows\\Temp 等）
   的未签名/签名无效程序 → 不可信；
2. ``%SystemRoot%`` 内的程序：必须通过 catalog 或嵌入式 Authenticode 校验，
   校验失败即为**冒牌系统程序**（impostor），按普通恶意调用方处置，不再豁免；
3. 系统目录内签名有效、但 PE 版本资源声明的 ``OriginalFileName`` 与磁盘文件名
   不一致，且声明的原文件确实存在于 System32/SysWOW64 → 视为「改名伪装」；
   这是「把 rundll32.exe 复制成 svch0st.exe 放进 System32」这类手法的关键信号；
4. 签名有效且位于系统目录 → ``system``（只告警，避免误杀 csrss/services 等）；
5. 签名有效但不在系统目录 → ``publisher``（已签名第三方软件，只告警）；
6. 其余 → ``untrusted``，在 ``mode=protect`` 且显式配置挂起/结束时处置。

这样「复制进系统目录」既不会自动获得信任，也会在进程启动时被单独标记。
所有判定按 ``(路径, 大小, 修改时间)`` 缓存，重复事件不做重复签名校验。
"""

from __future__ import annotations

import os
import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from .context import (
    TRUST_E_NOSIGNATURE,
    TRUST_E_SUBJECT_FORM_UNKNOWN,
    is_user_writable,
    verify_embedded,
)

__all__ = [
    "CallerTrust",
    "LEVEL_SYSTEM",
    "LEVEL_PUBLISHER",
    "LEVEL_UNTRUSTED",
    "LEVEL_UNKNOWN",
    "evaluate",
    "is_under_windows",
    "peek",
    "system_root",
    "trust_report",
]

LEVEL_SYSTEM = "system"
LEVEL_PUBLISHER = "publisher"
LEVEL_UNTRUSTED = "untrusted"
LEVEL_UNKNOWN = "unknown"

_LEVEL_LABELS = {
    LEVEL_SYSTEM: "系统映像",
    LEVEL_PUBLISHER: "已签名第三方",
    LEVEL_UNTRUSTED: "不可信",
    LEVEL_UNKNOWN: "未知",
}

# 系统目录里允许普通用户写入的子目录：出现在这里的可执行文件一律不可信。
_WINDOWS_WRITABLE = (
    "temp",
    "tasks",
    "softwaredistribution",
    "syswow64\\tasks",
    "system32\\tasks",
    "system32\\spool\\drivers\\color",
)

MAX_CACHE = 4096
MAX_VERSION_BYTES = 32 * 1024 * 1024

_CACHE: "OrderedDict[tuple[str, int, int], CallerTrust]" = OrderedDict()
_CACHE_LOCK = threading.Lock()


# ---------------------------------------------------------------- 路径
def system_root() -> str:
    return os.path.normcase(os.path.abspath(
        os.environ.get("SystemRoot") or r"C:\Windows"))


def _norm(path: str | os.PathLike[str]) -> str:
    text = os.path.normcase(os.path.abspath(os.path.expandvars(str(path or ""))))
    if text.startswith("\\\\?\\"):
        text = text[4:]
    return text


def is_under_windows(path: str | os.PathLike[str]) -> bool:
    """是否位于 ``%SystemRoot%`` 之下（含 System32/SysWOW64/WinSxS）。"""
    text = _norm(path)
    if not text:
        return False
    root = system_root()
    return text == root or text.startswith(root + os.sep)


def _writable_windows_dir(path: str) -> bool:
    text = _norm(path)
    root = system_root()
    if not text.startswith(root + os.sep):
        return False
    relative = text[len(root) + 1:]
    return any(relative == item or relative.startswith(item + os.sep)
               for item in _WINDOWS_WRITABLE)


# ---------------------------------------------------------------- 判定对象
@dataclass(frozen=True)
class CallerTrust:
    path: str
    level: str = LEVEL_UNKNOWN
    reason: str = ""
    signature: str = "unknown"      # embedded|catalog|unsigned|invalid|unknown
    publisher: str = ""
    in_windows: bool = False
    user_writable: bool = False
    impostor: bool = False
    renamed_from: str = ""
    error: str = ""

    @property
    def trusted(self) -> bool:
        return self.level in (LEVEL_SYSTEM, LEVEL_PUBLISHER)

    @property
    def may_dispose(self) -> bool:
        """只有明确不可信的调用方才允许自动挂起/结束。"""
        return self.level == LEVEL_UNTRUSTED

    @property
    def label(self) -> str:
        return _LEVEL_LABELS.get(self.level, self.level)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "level": self.level,
            "label": self.label,
            "reason": self.reason,
            "signature": self.signature,
            "publisher": self.publisher,
            "in_windows": self.in_windows,
            "user_writable": self.user_writable,
            "impostor": self.impostor,
            "renamed_from": self.renamed_from,
            "may_dispose": self.may_dispose,
            "error": self.error,
        }


# ---------------------------------------------------------------- 签名
def _embedded_subject(path: str) -> str:
    try:
        from ..scan.authstream import verify_authenticode_file

        info = verify_authenticode_file(path)
        if str(getattr(info, "status", "")) == "ok":
            return str(getattr(info, "signer_subject", "") or "")
    except Exception:  # noqa: BLE001 - 取主体失败不影响「签名有效」这个结论
        pass
    return ""


def _signature_state(path: str, in_windows: bool) -> tuple[str, str, str]:
    """返回 ``(签名类型, 签名主体, 错误)``；类型为 embedded/catalog/unsigned/invalid。"""
    try:
        rc = int(verify_embedded(path))
    except Exception as exc:  # noqa: BLE001 - 校验异常按未知处理，不放行自动处置
        return "unknown", "", f"{type(exc).__name__}: {exc}"
    if rc == 0:
        return "embedded", _embedded_subject(path), ""
    if rc in (TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN):
        # Windows catalog 可能签名系统目录与驱动文件；不能只看 PE 证书表。
        try:
            from ..trust.catalog import verify_catalog
            cat = verify_catalog(path)
            if cat.get("verified"):
                return "catalog", "Windows catalog", ""
        except Exception:  # noqa: BLE001 - catalog 校验失败继续按原逻辑降级
            pass
        if in_windows:
            try:
                from ..scan.trusted_signers import catalog_trusted

                if catalog_trusted(path):
                    return "catalog", "Windows catalog", ""
            except Exception:  # noqa: BLE001 - catalog 校验失败按未签名处理
                pass
        return "unsigned", "", ""
    return "invalid", "", f"0x{rc & 0xFFFFFFFF:08X}"


# ---------------------------------------------------------------- 改名伪装
def _declared_original_name(path: str) -> str:
    try:
        size = os.path.getsize(path)
        if size <= 0 or size > MAX_VERSION_BYTES:
            return ""
        from ..scan.modern import extract_version_info, parse_pe_layout

        with open(path, "rb") as handle:
            data = handle.read()
        layout = parse_pe_layout(data)
        if layout is None:
            return ""
        info = extract_version_info(data, layout)
        for key in ("OriginalFilename", "OriginalFileName"):
            value = str(info.get(key) or "").strip()
            if value:
                return value
    except Exception:  # noqa: BLE001 - 版本资源不可读不算异常
        pass
    return ""


def _declared_twin_exists(declared: str) -> bool:
    """声明的原文件是否真的存在于系统目录（用于区分「改名」和「正常异名」）。"""
    root = system_root()
    name = os.path.basename(str(declared or ""))
    if not name:
        return False
    for candidate in (os.path.join(root, "System32", name),
                      os.path.join(root, "SysWOW64", name),
                      os.path.join(root, name)):
        if os.path.isfile(candidate):
            return True
    return False


# ---------------------------------------------------------------- 公共入口
def evaluate(path: str | os.PathLike[str]) -> CallerTrust:
    """判定一个**正在运行的映像**是否可信；结果按文件身份缓存。"""
    text = _norm(path)
    if not text:
        return CallerTrust(path="", level=LEVEL_UNTRUSTED, reason="调用方路径为空")
    try:
        info = os.stat(text)
    except OSError as exc:
        return CallerTrust(path=text, level=LEVEL_UNKNOWN,
                           reason=f"无法读取调用方映像（{exc.__class__.__name__}）",
                           error=str(exc))
    key = (text, int(info.st_size), int(getattr(info, "st_mtime_ns", 0)))
    with _CACHE_LOCK:
        cached = _CACHE.get(key)
    if cached is not None:
        return cached

    in_windows = is_under_windows(text)
    writable = is_user_writable(text) or _writable_windows_dir(text)
    try:
        signature, publisher, sig_error = _signature_state(text, in_windows)
    except Exception as exc:  # noqa: BLE001 - 签名校验意外异常：不放行处置
        signature, publisher, sig_error = "unknown", "", f"{type(exc).__name__}: {exc}"

    renamed_from = ""
    if in_windows and signature in ("embedded", "catalog"):
        declared = _declared_original_name(text)
        if declared and os.path.normcase(os.path.basename(declared)) != \
                os.path.normcase(os.path.basename(text)) and _declared_twin_exists(declared):
            renamed_from = declared

    impostor = False
    reason = ""
    if in_windows and (writable or signature in ("unsigned", "invalid")):
        impostor = True
        if writable:
            reason = "系统目录内可写路径"
        elif signature == "invalid":
            reason = "系统目录文件签名损坏/不受信任"
        else:
            reason = "系统目录文件未通过签名校验"
    elif in_windows and renamed_from:
        impostor = True
        reason = f"系统目录文件改名伪装（版本资源声明为 {renamed_from}）"

    if signature in ("unsigned", "invalid"):
        level = LEVEL_UNTRUSTED
        reason = reason or ("签名损坏/不受信任" if signature == "invalid" else "未签名")
    elif impostor:
        level = LEVEL_UNTRUSTED
    elif signature == "catalog":
        level = LEVEL_SYSTEM if in_windows else LEVEL_PUBLISHER
        reason = "系统目录 + catalog 签名" if in_windows else "catalog 签名"
    elif signature == "embedded":
        microsoft = "microsoft" in publisher.lower()
        if in_windows and microsoft:
            level = LEVEL_SYSTEM
            reason = "系统目录 + Microsoft 嵌入式签名"
        else:
            level = LEVEL_PUBLISHER
            reason = f"有效签名（{publisher or '未识别主体'}）"
            if in_windows:
                reason += "；系统目录但非 Microsoft 签名"
    else:
        level = LEVEL_UNKNOWN
        reason = "签名状态未知" + (f"：{sig_error}" if sig_error else "")
    if in_windows and writable:
        level = LEVEL_UNTRUSTED
        reason = reason or "系统目录内可写路径"

    trust = CallerTrust(
        path=text, level=level, reason=reason, signature=signature,
        publisher=publisher, in_windows=in_windows, user_writable=writable,
        impostor=impostor, renamed_from=renamed_from, error=sig_error,
    )
    with _CACHE_LOCK:
        _CACHE[key] = trust
        while len(_CACHE) > MAX_CACHE:
            _CACHE.popitem(last=False)
    return trust


def peek(path: str | os.PathLike[str]) -> CallerTrust | None:
    """只读内存缓存的信任结论；未命中返回 None，不在调用线程做签名/哈希 I/O。

    供 Guard 的进程事件回调使用：回调里做 WinVerifyTrust 或整文件哈希会阻塞
    进程监控；后台线程用 ``evaluate`` 预热缓存，后续事件再从 ``peek`` 命中。
    """
    text = _norm(path)
    if not text:
        return None
    try:
        info = os.stat(text)
    except OSError:
        return None
    key = (text, int(info.st_size), int(getattr(info, "st_mtime_ns", 0)))
    with _CACHE_LOCK:
        return _CACHE.get(key)


def trust_report(path: str | os.PathLike[str]) -> dict[str, Any]:
    """诊断入口：返回一次完整判定（绕过缓存，用于 CLI/GUI 展示）。"""
    text = _norm(path)
    if not text:
        return {"path": "", "error": "路径为空"}
    with _CACHE_LOCK:
        keys = [key for key in _CACHE if key[0] == text]
        for key in keys:
            _CACHE.pop(key, None)
    return evaluate(text).to_dict()
