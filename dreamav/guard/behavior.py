"""R3 进程父子链行为规则。

这是**用户态事后检测**：进程已经创建后才能看到它，规则只比较父/子映像名，
不证明命令行内容或真实意图。默认 ``behavior_action="alert"``；只有显式设为
``suspend``/``terminate`` 且 Guard 处于 ``protect`` 模式时才处置子进程。
"""

from __future__ import annotations

import ntpath
from collections.abc import Iterable
from dataclasses import dataclass


def _base(name: str) -> str:
    text = str(name or "").strip().strip('"')
    if not text:
        return ""
    return ntpath.basename(text).lower()


SHELLS = (
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "wmic.exe", "curl.exe", "forfiles.exe", "pcalua.exe", "installutil.exe",
    "msbuild.exe", "regasm.exe", "regsvcs.exe",
)
OFFICE = (
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
    "mspub.exe", "visio.exe", "onenote.exe", "eqnedt32.exe",
)
BROWSERS = (
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe",
    "opera.exe", "360se.exe", "360chrome.exe", "qqbrowser.exe",
)
ARCHIVES = (
    "winrar.exe", "7zfm.exe", "7zg.exe", "bandizip.exe", "winzip32.exe",
    "peazip.exe", "haozip.exe",
)
READERS = (
    "acrord32.exe", "acrobat.exe", "foxitreader.exe", "foxitpdfreader.exe",
    "sumatrapdf.exe", "nitroreader.exe",
)
INSTALLERS = ("msiexec.exe", "setup.exe", "install.exe", "unins000.exe")
USER_WRITABLE = ("\\appdata\\", "\\temp\\", "\\users\\public\\", "\\downloads\\")
SCRIPT_HOSTS = ("wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
SYSTEM_HOSTS = ("services.exe", "svchost.exe", "wmiprvse.exe", "taskhostw.exe", "dllhost.exe")


@dataclass(frozen=True)
class ProcessBehaviorRule:
    id: str
    label: str
    parents: tuple[str, ...]
    children: tuple[str, ...]
    severity: str = "high"
    category: str = "攻击链"
    note: str = ""
    child_paths: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id, "label": self.label, "parents": list(self.parents),
            "children": list(self.children), "severity": self.severity,
            "category": self.category, "note": self.note,
            "child_paths": list(self.child_paths),
        }


BEHAVIOR_RULES: tuple[ProcessBehaviorRule, ...] = (
    ProcessBehaviorRule(
        "behavior.office_shell", "Office 进程启动命令行/脚本宿主",
        OFFICE, SHELLS, severity="critical",
        note="宏/漏洞利用常见链路；Office 加载项也可能启动外部程序，只告警或按显式配置处置。",
    ),
    ProcessBehaviorRule(
        "behavior.browser_shell", "浏览器进程启动命令行/脚本宿主",
        BROWSERS, SHELLS, severity="high",
        note="浏览器漏洞/下载器常见链路；开发调试也可能从浏览器拉起本地 shell。",
    ),
    ProcessBehaviorRule(
        "behavior.archive_shell", "压缩工具启动命令行/脚本宿主",
        ARCHIVES, SHELLS, severity="high",
        note="压缩包内恶意脚本通过解压器拉起子进程；正常安装器也可能这样做。",
    ),
    ProcessBehaviorRule(
        "behavior.script_host_shell", "脚本宿主二次拉起 shell",
        SCRIPT_HOSTS, SHELLS, severity="high",
        note="wscript/mshta/rundll32 等再拉起 PowerShell/cmd，常被用于分层加载；只告警。",
    ),
    ProcessBehaviorRule(
        "behavior.system_host_shell", "系统宿主进程拉起 shell/LOLBin",
        SYSTEM_HOSTS, SHELLS, severity="high",
        note="svchost/services/WMI 等拉起交互式 shell 很罕见，常见于横向或持久化；企业运维任务可能合法。",
    ),
    ProcessBehaviorRule(
        "behavior.lsass_shell", "LSASS 拉起 shell/LOLBin",
        ("lsass.exe",), SHELLS, severity="critical",
        note="LSASS 不应拉起 shell；出现即高信号，但不排除极端调试/兼容场景。",
    ),
    ProcessBehaviorRule(
        "behavior.winlogon_shell", "Winlogon 拉起 shell/LOLBin",
        ("winlogon.exe",), SHELLS, severity="critical",
        note="Winlogon 子进程异常；部分登录辅助软件可能注入/拉起组件。",
    ),
    ProcessBehaviorRule(
        "behavior.reader_shell", "PDF/文档阅读器拉起命令行/脚本宿主",
        READERS, SHELLS, severity="critical",
        category="漏洞利用链",
        note="阅读器漏洞常以 PDF 为入口拉起 PowerShell/mshta/certutil；只告警。",
    ),
    ProcessBehaviorRule(
        "behavior.installer_shell", "安装器拉起命令行/脚本宿主",
        INSTALLERS, SHELLS, severity="medium",
        category="可疑安装链",
        note="安装器启动脚本/命令行较常见，单独只给中置信；结合下载/编码命令再升级。",
    ),
    ProcessBehaviorRule(
        "behavior.userdir_child", "Office/浏览器/阅读器从用户可写目录拉起程序",
        OFFICE + BROWSERS + READERS + INSTALLERS, (), severity="high",
        category="漏洞利用链",
        note="父进程从 AppData/Temp/Public/Downloads 启动子程序，常见于漏洞利用/侧载；"
             "安装器和更新器也可能使用，只告警。",
        child_paths=USER_WRITABLE,
    ),
)


def match_process_behaviors(parent_name: str, child_name: str,
                            rules: Iterable[ProcessBehaviorRule] | None = None,
                            child_path: str = "") -> list[ProcessBehaviorRule]:
    """返回所有命中的父子链规则（稳定顺序，去重）。

    ``child_path`` 用于路径型规则；未提供时路径规则不命中，避免只凭进程名误报。
    """
    parent = _base(parent_name)
    child = _base(child_name)
    if not parent or not child:
        return []
    raw_path = str(child_path or "").strip().strip('"')
    child_norm = ntpath.normcase(ntpath.normpath(raw_path)) if raw_path and _base(raw_path) == child else ""
    found: list[ProcessBehaviorRule] = []
    seen: set[str] = set()
    for rule in rules if rules is not None else BEHAVIOR_RULES:
        if parent not in rule.parents:
            continue
        if rule.children and child not in rule.children:
            continue
        if rule.child_paths:
            if not child_norm:
                continue
            if not any(marker in child_norm for marker in rule.child_paths):
                continue
        if rule.id not in seen:
            seen.add(rule.id)
            found.append(rule)
    return found
