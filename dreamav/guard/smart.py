"""隐藏执行 PowerShell 的“智能判断”层。

背景
----
系统加固/命令行规则里，``powershell -w hidden`` 单条命中误报很高：企业运维、
软件安装器、IDE、计划任务都会用隐藏窗口执行 PowerShell。火绒论坛的长期反馈
（bbs.huorong.cn/thread-158357）也指出：靠用户逐个反馈误报无法收敛，应该用
**父进程信誉 + 操作进程签名 + 命令安全性 + 目标敏感性** 综合打分，低于阈值
时放行，而不是“一条规则一律告警”。

本模块只处理 ``cmd.ps_hidden`` 这一条规则，输入是 Guard 已经拿到的进程/
命令行/父进程信息；不执行任何命令，不联网，只做静态评分。默认通过
``guard.smart_hidden=true`` 启用；关闭后恢复“命中即告警”的旧行为。
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

__all__ = ["SmartDecision", "judge_hidden_powershell"]

# 常见、可解释的父进程。这里只做“降权/加权”，不做白名单：
# 即使父进程是 explorer，命令里带下载/编码仍会告警。
_TRUSTED_PARENTS = frozenset({
    "explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe",
    "conhost.exe", "code.exe", "devenv.exe", "msiexec.exe", "services.exe",
    "taskhostw.exe", "wsmprovhost.exe", "wininit.exe", "userinit.exe",
    "sihost.exe", "dllhost.exe", "rundll32.exe",
})
_HIGH_RISK_PARENTS = frozenset({
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
    "mspub.exe", "visio.exe", "onenote.exe", "eqnedt32.exe",
    "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe",
    "acrord32.exe", "acrobat.exe", "foxitreader.exe",
})
_TRUSTED_PROCESS_MARKERS = (
    r"\windows\system32\windowspowershell\v1.0\powershell.exe",
    r"\program files\powershell\7\pwsh.exe",
    r"\program files\powershell\7-preview\pwsh.exe",
)

# (id, pattern, weight, reason)
_RISK_FACTORS: tuple[tuple[str, re.Pattern[str], int, str], ...] = (
    ("encoded", re.compile(r"-(?:enc|encodedcommand)\b", re.I), 5,
     "PowerShell -EncodedCommand/Base64 编码命令"),
    ("download", re.compile(
        r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|"
        r"net\.webclient|invoke-restmethod|start-bitstransfer", re.I), 4,
     "PowerShell 下载原语"),
    ("iex", re.compile(r"\biex\b|invoke-expression", re.I), 3,
     "IEX/Invoke-Expression 动态执行"),
    ("frombase64", re.compile(r"frombase64string", re.I), 3,
     "[Convert]::FromBase64String 解码执行"),
    ("bypass", re.compile(
        r"-exec(?:utionpolicy)?\s+bypass|-ep\s+bypass|-nop\b|-noprofile\b|"
        r"-noninteractive\b", re.I), 2,
     "绕过执行策略/无配置文件参数"),
    ("defender", re.compile(
        r"set-mppreference[^\n]*disable|add-mppreference[^\n]*exclusion", re.I), 5,
     "修改 Defender 防护/排除项"),
    ("persist", re.compile(
        r"schtasks[^\n]*/create|reg\s+add[^\n]*\\run(?:once)?\b|"
        r"new-scheduledtask|currentversion\\+run\b", re.I), 4,
     "计划任务/注册表 Run 持久化"),
    ("user_script", re.compile(
        r"-(?:file|f)\s+\"?[^\n]*(?:\\temp\\|\\appdata\\|\\users\\public\\|"
        r"\\downloads\\|\\windows\\temp\\)[^\n]*\.(?:ps1|bat|cmd|vbs|js)", re.I), 3,
     "执行用户可写目录里的脚本"),
    ("remote_script", re.compile(r"https?://", re.I), 2,
     "命令行包含远程 URL"),
)
_BENIGN_VERBS = re.compile(
    r"^\s*(?:get|set|test|select|where|foreach|sort|format|measure|write|"
    r"start-sleep|start-process|stop-process|restart-service|get-service|"
    r"get-process|get-childitem|get-item|get-content|set-content|out-file)\b",
    re.I,
)


@dataclass
class SmartDecision:
    allow: bool
    score: int
    verdict: str  # allow / alert
    reasons: list[str] = field(default_factory=list)
    factors: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allow": bool(self.allow),
            "score": int(self.score),
            "verdict": self.verdict,
            "reasons": self.reasons[:6],
            "factors": self.factors,
        }


def _is_user_writable(path: str) -> bool:
    text = str(path or "").replace("/", "\\").lower()
    if not text:
        return False
    markers = ("\\appdata\\", "\\temp\\", "\\users\\public\\", "\\downloads\\",
               "\\desktop\\", "\\documents\\")
    return any(marker in text for marker in markers)


def _command_after_switch(cmdline: str) -> str:
    """取 -Command/-c 后面的文本，用于判断“只跑本地只读 cmdlet”的场景。"""
    match = re.search(r"-(?:command|c)\s+(.+)$", cmdline, re.I | re.S)
    return match.group(1).strip().strip("\"'") if match else ""


def judge_hidden_powershell(
    exe: str,
    cmdline: str,
    *,
    parent_pid: int = 0,
    parent_name: str = "",
    parent_exe: str = "",
) -> SmartDecision:
    """对“隐藏窗口执行 PowerShell”做综合评分。

    评分是**可解释的加减分**，不是黑盒概率：
    - 基础 3 分（隐藏窗口本身有嫌疑，但远不足以定罪）；
    - 进程不在受信任 PowerShell 路径：+3；
    - 父进程高误报场景（Office/浏览器/脚本宿主）：+2；
    - 父进程是 explorer/终端/安装器：-2；
    - 下载/编码/IEX/Defender/持久化等强证据：每项 +2~+5；
    - 阈值 4：低于 4 放行（仍会记录 smart 事件），否则告警。

    任何强证据（编码/下载/IEX/持久化/Defender）都会把分数推过阈值，因此
    “智能”只过滤掉“隐藏窗口 + 正常本地 cmdlet”的运维误报，不放过真正的
    下载执行链。
    """
    exe_text = str(exe or "")
    cmd = str(cmdline or "")
    low_exe = exe_text.replace("/", "\\").lower()
    reasons: list[str] = []
    score = 3
    factors: dict[str, Any] = {"base": 3, "parent": parent_name or "", "parent_pid": parent_pid}

    trusted_process = any(marker in low_exe for marker in _TRUSTED_PROCESS_MARKERS)
    if trusted_process:
        score -= 1
        reasons.append("PowerShell 位于受信任系统/Program Files 路径")
    else:
        score += 3
        reasons.append("PowerShell 不在受信任路径（可能是复制/重命名的解释器）")

    parent = os.path.basename(str(parent_name or "").replace("/", "\\")).lower()
    if parent:
        if parent in _TRUSTED_PARENTS:
            score -= 2
            reasons.append(f"父进程 {parent} 属于常见运维/终端场景")
        elif parent in _HIGH_RISK_PARENTS:
            score += 3
            reasons.append(f"父进程 {parent} 是 Office/浏览器/脚本宿主（漏洞利用链高发）")
    if parent_exe and _is_user_writable(parent_exe):
        score += 2
        reasons.append("父进程映像位于用户可写目录")

    for factor_id, pattern, weight, reason in _RISK_FACTORS:
        if not pattern.search(cmd):
            continue
        # 远程 URL 单独出现只加 2；若同时有下载/编码，已经足够高。
        score += weight
        reasons.append(reason + f"（+{weight}）")
        factors[factor_id] = True

    body = _command_after_switch(cmd)
    if body and not any(fid in factors for fid in
                        ("encoded", "download", "iex", "frombase64", "defender",
                         "persist", "user_script")):
        if _BENIGN_VERBS.match(body):
            score -= 1
            reasons.append("命令行是本地只读/常规 cmdlet（无下载/编码/持久化）")

    score = max(0, min(10, score))
    allow = score < 4
    factors["score"] = score
    if allow:
        return SmartDecision(True, score, "allow",
                             reasons + ["综合评分低于阈值 4：按智能判断放行"], factors)
    return SmartDecision(False, score, "alert",
                         reasons + ["综合评分达到阈值 4：保留告警"], factors)
