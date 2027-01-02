"""HVM 行为沙盒：行为轨迹模式识别与同源判定引擎。

背景与定位
----------
本模块把「指令级沙盒」跑出来的**有序行为轨迹**（``Emulator.behavior_events``）
归一化成规范行为 token，再按声明式的行为特征（HVM 行为规则）做**有序阶段匹配**，
识别多条 API/行为组合而成的恶意行为链，并给出 ``HVM:<TYPE>/<Name>.gen`` 形式的
检测名；对只命中部分骨架的轨迹，再计算与家族骨架的**同源相似度**（LCS 覆盖率），
作为家族归属的旁证。

设计参考（公开资料，非代码复用）
--------------------------------
火绒公开介绍其 Cobra 引擎的 HVM（虚拟化 / 行为沙盒）时描述了三点做法：
1. 样本在「指令沙盘」里运行，由样本自己的解密/脱壳代码把行为释放出来；
2. 行为沙盒记录**有序行为序列**，用启发式算法刻画恶意性；
3. 通过动态行为序列的**同源性**做「同一认定」（例如 TrojanDownloader/Upatre 的
   两个变体关键数据完全不同，但行为序列同源 → 同一个 HVM 检测名）。

本文件按这三点自行实现：token 词表、有序阶段匹配、同源相似度全部为本项目原创，
不包含任何第三方代码、规则表或私有字符串；行为数据只来自本项目自己的模拟器。

判定口径
--------
- 规则分 ``malicious`` / ``suspicious`` 两档；只有**全部阶段按顺序命中**才算命中；
- 单条规则给出 ``confidence``（0~1），多条命中取最大；
- 只有 ``malicious`` 且 ``confidence >= 0.85`` 才允许调用方把样本抬为「恶意」；
- ``suspicious`` 档只提示复核，不改变判定；
- 没有命中任何规则时返回 ``verdict="clean"``（注意：这**不代表样本清白**，
  只代表在这段模拟预算内没有观察到可归类的行为链）。
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

__all__ = [
    "HVM_PREFIX",
    "HVM_RULES",
    "HvmRule",
    "Stage",
    "analyze",
    "match_rule",
    "rule_by_id",
    "tokenize",
]

HVM_PREFIX = "HVM:"

# 可执行/脚本扩展名：写入即视为「落地可执行文件」
EXEC_EXTS = (
    ".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1",
    ".vbs", ".vbe", ".js", ".jse", ".hta", ".msi", ".lnk", ".wsf",
)

SYSTEM_DIR_MARKERS = ("\\windows\\", "\\system32\\", "\\syswow64\\")

# 命令行里标志「隐蔽/绕过」的 PowerShell 参数写法（归一化后的小写文本）
_PS_HIDDEN_RE = re.compile(r"(?:^|\s)(?:-w|/w)\s+hidden\b|windowstyle\s+hidden|-\s*windowstyle\s+hidden|\s-hidden\b")
_PS_BYPASS_RE = re.compile(r"executionpolicy\s+(?:bypass|unrestricted|remotesigned)|\s-(?:ep|exec|executionpolicy)\s+bypass")
_PS_ENCODED_RE = re.compile(r"(?:^|\s)-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{24,}")
_PS_DOWNLOAD_RE = re.compile(
    r"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|"
    r"start-bitstransfer|invoke-expression|\biex\b|http://|https://"
)
_CMD_SELF_DELETE_RE = re.compile(r"(?:^|[\s/])del\s+(?:/[a-z]\s+)*[\"']?[^|&<>]+?\.(?:exe|dll|scr|com|bat|cmd|vbs|js)\b")
_RUNDLL32_RE = re.compile(r"rundll32(?:\.exe)?\b")
_REGSVR32_RE = re.compile(r"regsvr32(?:\.exe)?\b")
_MSHTA_RE = re.compile(r"mshta(?:\.exe)?\b")
_LOLBIN_RE = re.compile(r"\b(?:certutil|bitsadmin|installutil|regasm|regscasm|msbuild|presentationhost|forfiles|pcalua|wscript|cscript|mshta)\b")
_SCHTASKS_RE = re.compile(r"\bschtasks\b")
_WMIC_RE = re.compile(r"\bwmic\b")
_SHADOW_DELETE_RE = re.compile(r"\bvssadmin\b[^\n]*delete\s+shadows|\bwmic\b[^\n]*shadowcopy\s+delete|\bwbadmin\b[^\n]*delete")
_LOG_CLEAR_RE = re.compile(r"\bwevtutil\b[^\n]*\bcl\b|\bwevtutil\b[^\n]*clear-log")

# 剪贴板里的加密货币地址（剪贴板劫持木马的特征）
_CRYPTO_ADDR_RE = re.compile(
    r"(?:^|\s)(bc1[a-z0-9]{20,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|"
    r"0x[a-fA-F0-9]{40}|T[1-9A-HJ-NP-Za-km-z]{33})\s*$"
)

_REG_RUN_MARKERS = (
    "\\currentversion\\run", "\\currentversion\\runonce",
    "\\currentversion\\runservices", "\\currentversion\\policies\\explorer\\run",
)
_REG_DEFENDER_MARKERS = (
    "\\windows defender", "disableantispyware", "disablerealtimemonitoring",
)
_REG_IFEO_MARKERS = ("image file execution options",)
_REG_SERVICE_MARKERS = ("\\system\\currentcontrolset\\services\\", "\\controlset\\services\\")
_REG_BROWSER_MARKERS = (
    "\\browser helper objects\\", "\\shell\\open\\command",
    "\\currentversion\\explorer\\shell folders\\startup",
)
_REG_WINLOGON_MARKERS = ("\\currentversion\\winlogon\\",)
_REG_PERSIST_MARKERS = _REG_RUN_MARKERS + _REG_SERVICE_MARKERS + _REG_BROWSER_MARKERS + _REG_WINLOGON_MARKERS

# 行为结论阈值：HVM 规则 confidence ≥ 此值且 severity=malicious 才判「恶意」。
MALICIOUS_CONFIDENCE = 0.85


@dataclass(frozen=True)
class Stage:
    """规则的一个阶段：命中 ``tokens`` 中任意一个 token 即算该阶段完成。"""

    tokens: tuple[str, ...]
    label: str = ""


@dataclass(frozen=True)
class HvmRule:
    rule_id: str
    detection: str
    family: str
    severity: str                 # "malicious" | "suspicious"
    confidence: float
    summary: str
    stages: tuple[Stage, ...]
    skeleton: tuple[str, ...] = ()  # 同源骨架（可为空，缺省取各阶段首 token）


# ---------------------------------------------------------------------------
# 行为规则库（有序阶段 + 同源骨架）
# ---------------------------------------------------------------------------

HVM_RULES: tuple[HvmRule, ...] = (
    # 自我复制到系统目录/系统文件名 → 运行（火绒公开演示的典型 MalBehav 行为）
    HvmRule(
        rule_id="hvm_selfcopy_system_exec",
        detection="HVM:Trojan/MalBehav.gen!C",
        family="MalBehav",
        severity="malicious",
        confidence=0.92,
        summary="把自身（或释放体）复制/写入系统目录并执行，属典型寄生式木马行为",
        stages=(
            Stage(("file.write.system_exec", "file.copy.system_exec"), "写入/复制可执行文件到系统目录"),
            Stage(("proc.exec",), "启动子进程/执行程序"),
        ),
        skeleton=("file.system_exec", "proc.exec", "proc.exec.self_delete"),
    ),
    # 写落地可执行文件 → 运行（释放器）
    HvmRule(
        rule_id="hvm_dropper_write_exec",
        detection="HVM:TrojanDropper/Generic.gen",
        family="TrojanDropper",
        severity="malicious",
        confidence=0.86,
        summary="释放可执行文件（PE/脚本）到磁盘并启动执行",
        stages=(
            Stage(("file.write.pe", "file.write.exec"), "写入可执行文件"),
            Stage(("proc.exec",), "执行释放体"),
        ),
        skeleton=("file.write.exec", "proc.exec"),
    ),
    # 隐蔽 PowerShell（隐藏窗口/编码命令/绕过执行策略）
    HvmRule(
        rule_id="hvm_powershell_stealth",
        detection="HVM:TrojanDownloader/PS.gen",
        family="PSDownloader",
        severity="malicious",
        confidence=0.88,
        summary="以隐藏窗口/编码命令/绕过执行策略方式启动 PowerShell",
        stages=(
            Stage(("proc.exec.ps.stealth", "proc.exec.ps.encoded", "proc.exec.ps.hidden"), "隐蔽 PowerShell 启动"),
        ),
        skeleton=("proc.exec.ps.hidden", "proc.exec.ps.bypass", "proc.exec.ps.download"),
    ),
    # 从 URL 下载后执行
    HvmRule(
        rule_id="hvm_download_exec",
        detection="HVM:TrojanDownloader/Generic.gen",
        family="Downloader",
        severity="malicious",
        confidence=0.86,
        summary="运行期访问远程 URL 后落地可执行载荷并执行",
        stages=(
            Stage(("net.url", "proc.exec.ps.remote"), "访问远程 URL"),
            Stage(("file.write.pe", "file.write.exec"), "落地可执行载荷"),
            Stage(("proc.exec",), "执行程序"),
        ),
        skeleton=("net.url", "file.write.exec", "proc.exec"),
    ),
    # rundll32/regsvr32 以非常规路径（非系统目录）执行 DLL
    HvmRule(
        rule_id="hvm_rundll32_nonsystem",
        detection="HVM:Trojan/MalBehav.gen!B",
        family="MalBehav",
        severity="malicious",
        confidence=0.85,
        summary="rundll32/regsvr32 从非系统目录加载并执行模块",
        stages=(
            Stage(("proc.exec.rundll32.nonsystem", "proc.exec.regsvr32.nonsystem"), "非常规路径 rundll32/regsvr32"),
        ),
        skeleton=("proc.exec.rundll32",),
    ),
    # 自删除（cmd /c del <自身>）
    HvmRule(
        rule_id="hvm_self_delete",
        detection="HVM:Trojan/MalBehav.gen!S",
        family="MalBehav",
        severity="malicious",
        confidence=0.85,
        summary="运行期通过命令行删除自身文件（自删除痕迹）",
        stages=(
            Stage(("proc.exec.self_delete",), "命令行删除可执行文件"),
        ),
        skeleton=("proc.exec", "proc.exec.self_delete"),
    ),
    # 注册表 Run 键自启动 + 落地/执行
    HvmRule(
        rule_id="hvm_run_key_persist",
        detection="HVM:Trojan/MalBehav.gen!P",
        family="MalBehav",
        severity="malicious",
        confidence=0.86,
        summary="写入 CurrentVersion\\Run 自启动键，且存在可执行载荷落地/执行",
        stages=(
            Stage(("reg.persist.run",), "写入 Run/RunOnce 自启动项"),
            Stage(("file.write.exec", "file.write.pe", "proc.exec"), "落地或执行载荷"),
        ),
        skeleton=("reg.persist.run", "file.write.exec", "proc.exec"),
    ),
    # 远程进程注入（写入目标进程 + 远程线程/上下文）
    HvmRule(
        rule_id="hvm_remote_inject",
        detection="HVM:Trojan/Injector.gen",
        family="Injector",
        severity="malicious",
        confidence=0.90,
        summary="向其它进程写入内存并创建远程线程/改写线程上下文（进程注入）",
        stages=(
            Stage(("inject.write",), "写入其它进程内存"),
            Stage(("inject.execute",), "在目标进程创建远程执行"),
        ),
        skeleton=("inject.write", "inject.execute"),
    ),
    # 剪贴板劫持：写入加密货币钱包地址
    HvmRule(
        rule_id="hvm_clipboard_crypto",
        detection="HVM:Trojan/Clipper.gen",
        family="Clipper",
        severity="malicious",
        confidence=0.92,
        summary="向剪贴板写入加密货币钱包地址（剪贴板劫持/替换收款地址）",
        stages=(
            Stage(("clipboard.crypto_addr",), "剪贴板写入钱包地址"),
        ),
        skeleton=("clipboard.crypto_addr",),
    ),
    # 删除卷影副本（勒索软件前置动作）
    HvmRule(
        rule_id="hvm_shadow_delete",
        detection="HVM:Ransom/ShadowDelete.gen",
        family="Ransom",
        severity="malicious",
        confidence=0.90,
        summary="调用 vssadmin/wmic 删除卷影副本（勒索软件常见前置动作）",
        stages=(
            Stage(("proc.exec.shadow_delete",), "删除卷影副本"),
        ),
        skeleton=("proc.exec.shadow_delete",),
    ),
    # 关闭 Windows Defender 防护
    HvmRule(
        rule_id="hvm_defender_disable",
        detection="HVM:Trojan/DefenseEvasion.gen",
        family="DefenseEvasion",
        severity="malicious",
        confidence=0.86,
        summary="修改注册表关闭 Windows Defender 实时防护/防间谍开关",
        stages=(
            Stage(("defense.defender_disable",), "关闭 Defender 防护"),
        ),
        skeleton=("defense.defender_disable",),
    ),
    # 写入 IFEO 劫持项（调试器替换）
    HvmRule(
        rule_id="hvm_ifeo_hijack",
        detection="HVM:Trojan/DefenseEvasion.gen!IFEO",
        family="DefenseEvasion",
        severity="suspicious",
        confidence=0.70,
        summary="写入 Image File Execution Options（IFEO）调试器/劫持项",
        stages=(
            Stage(("reg.ifeo",), "写入 IFEO 键"),
        ),
        skeleton=("reg.ifeo",),
    ),
    # 服务持久化（创建服务）
    HvmRule(
        rule_id="hvm_service_create",
        detection="HVM:Trojan/MalBehav.gen!V",
        family="MalBehav",
        severity="suspicious",
        confidence=0.60,
        summary="运行期创建/启动系统服务（需与其它行为联合复核）",
        stages=(
            Stage(("service.create",), "创建服务"),
        ),
        skeleton=("service.create",),
    ),
    # 进程镂空（映射视图解除 + 写入目标进程 + 远程执行）
    HvmRule(
        rule_id="hvm_process_hollow",
        detection="HVM:Trojan/Injector.gen!Hollow",
        family="Injector",
        severity="malicious",
        confidence=0.95,
        summary="解除目标进程映射、写入载荷后再从目标进程执行（进程镂空/注入）",
        stages=(
            Stage(("inject.unmap",), "解除目标进程节映射"),
            Stage(("inject.write",), "写入目标进程内存"),
            Stage(("inject.execute",), "在目标进程触发执行"),
        ),
        skeleton=("inject.unmap", "inject.write", "inject.execute"),
    ),
    # 窗口消息沙盒探测（公开资料提到的 Edit/EM_GETLINECOUNT/WM_PARENTNOTIFY 组合）
    HvmRule(
        rule_id="hvm_ui_sandbox_probe",
        detection="HVM:Trojan/AntiSandbox.gen!UI",
        family="AntiSandbox",
        severity="suspicious",
        confidence=0.74,
        summary="向标准控件发送 EM_GETLINECOUNT/WM_SETTEXT/WM_PARENTNOTIFY 组合探测窗口消息环境",
        stages=(
            Stage(("ui.edit.probe",), "探测 Edit 控件行数/文本"),
            Stage(("ui.parent_notify", "ui.edit.settext"), "发送父窗口通知/文本更新"),
        ),
        skeleton=("ui.window.create", "ui.edit.probe", "ui.parent_notify"),
    ),
    HvmRule(
        rule_id="hvm_ui_probe_payload",
        detection="HVM:Trojan/AntiSandbox.gen!UIG",
        family="AntiSandbox",
        severity="malicious",
        confidence=0.87,
        summary="完成窗口消息环境探测后继续落地/执行/联网载荷",
        stages=(
            Stage(("ui.edit.probe",), "窗口消息反沙盒探测"),
            Stage(("file.write.exec", "file.write.pe", "proc.exec", "net.url"), "后续恶意载荷动作"),
        ),
        skeleton=("ui.edit.probe", "file.write.exec", "proc.exec"),
    ),
    # 服务创建 + 可执行载荷落地/执行
    HvmRule(
        rule_id="hvm_service_persist_exec",
        detection="HVM:Trojan/MalBehav.gen!SV",
        family="MalBehav",
        severity="suspicious",
        confidence=0.74,
        summary="运行期创建服务，并伴随可执行文件落地或子进程执行",
        stages=(
            Stage(("service.create",), "创建服务"),
            Stage(("file.write.exec", "file.write.pe", "proc.exec"), "载荷落地或执行"),
        ),
        skeleton=("service.create", "file.write.exec", "proc.exec"),
    ),
    # IFEO 劫持后执行程序
    HvmRule(
        rule_id="hvm_ifeo_exec",
        detection="HVM:Trojan/DefenseEvasion.gen!IFEORun",
        family="DefenseEvasion",
        severity="suspicious",
        confidence=0.76,
        summary="写入 IFEO 劫持项后启动相关程序",
        stages=(
            Stage(("reg.ifeo",), "写入 IFEO"),
            Stage(("proc.exec",), "启动被劫持目标程序"),
        ),
        skeleton=("reg.ifeo", "proc.exec"),
    ),
    # 浏览器注册表劫持 + 执行/联网
    HvmRule(
        rule_id="hvm_browser_hijack_exec",
        detection="HVM:Trojan/BrowserHijack.gen",
        family="BrowserHijack",
        severity="suspicious",
        confidence=0.76,
        summary="写入浏览器启动/搜索劫持项后伴随程序执行或远程访问",
        stages=(
            Stage(("reg.browser",), "写入浏览器劫持项"),
            Stage(("proc.exec", "net.url"), "执行程序或访问 URL"),
        ),
        skeleton=("reg.browser", "proc.exec"),
    ),
)

_RULES_BY_ID = {rule.rule_id: rule for rule in HVM_RULES}


def rule_by_id(rule_id: str) -> HvmRule | None:
    return _RULES_BY_ID.get(rule_id)


# ---------------------------------------------------------------------------
# 轨迹归一化：事件 → 有序 token 序列
# ---------------------------------------------------------------------------

def _is_system_dir(path_low: str) -> bool:
    return any(marker in path_low for marker in SYSTEM_DIR_MARKERS)


def _has_exec_ext(path_low: str) -> bool:
    return path_low.endswith(EXEC_EXTS)


def _is_temp_path(path_low: str) -> bool:
    p = path_low.replace("/", "\\")
    return (
        "\\temp\\" in p
        or "\\tmp\\" in p
        or p.startswith("temp\\")
        or p.startswith("tmp\\")
        or "\\windows\\temp\\" in p
        or "\\appdata\\local\\temp\\" in p
        or p.endswith("\\temp")
        or p.endswith("\\tmp")
    )


def _cleaned_temp_dirs(events: list[dict[str, Any]]) -> set[str]:
    """识别写入 PE 后被完整删除并 RemoveDirectory 的临时解包目录。

    这类目录是便携启动器/自解压器的正常自清理行为，不应把其中的
    write.pe/exec 与 proc.exec 组合当成恶意外投释放。与 Receptor 的
    同名判定口径一致，但本模块独立实现，保持可单独调用。
    """
    deleted: set[str] = set()
    rmdirs: set[str] = set()
    written: dict[str, dict[str, Any]] = {}
    for e in events:
        if e.get("type") != "file":
            continue
        act = str(e.get("action") or "")
        raw = str(e.get("path") or "").replace("/", "\\").strip().lower()
        if not raw:
            continue
        if act == "delete":
            deleted.add(raw)
        elif act == "rmdir":
            rmdirs.add(raw)
        elif act == "write":
            written[raw] = e
    cleaned: set[str] = set()
    for d in rmdirs:
        if not _is_temp_path(d):
            continue
        prefix = d + "\\"
        files = [p for p in written if p.startswith(prefix)]
        if not files or not all(p in deleted for p in files):
            continue
        if not any(written[p].get("starts_pe") or written[p].get("starts_mz") for p in files):
            continue
        cleaned.add(d)
    return cleaned


def _in_dirs(path_low: str, dirs: set[str]) -> bool:
    return any(path_low.startswith(d + "\\") for d in dirs)


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "yes")


def _iter_events(events: Iterable[dict[str, Any]] | None) -> Iterable[dict[str, Any]]:
    for event in events or ():
        if isinstance(event, dict):
            yield event


def _emit(out: list[dict[str, Any]], seq: int, token: str, api: str, detail: str, **extra: Any) -> None:
    row: dict[str, Any] = {"seq": seq, "token": token, "api": api, "detail": detail[:200]}
    if extra:
        row.update(extra)
    out.append(row)


def _process_tokens(text_low: str) -> list[str]:
    """把一条「执行进程/Shell 执行」的文本归成 0~N 个词表 token。"""
    toks: list[str] = ["proc.exec"]
    is_ps = ("powershell" in text_low) or ("pwsh" in text_low)
    if is_ps:
        toks.append("proc.exec.ps")
        hidden = bool(_PS_HIDDEN_RE.search(text_low))
        bypass = bool(_PS_BYPASS_RE.search(text_low))
        encoded = bool(_PS_ENCODED_RE.search(text_low))
        download = bool(_PS_DOWNLOAD_RE.search(text_low))
        if hidden:
            toks.append("proc.exec.ps.hidden")
        if bypass:
            toks.append("proc.exec.ps.bypass")
        if encoded:
            toks.append("proc.exec.ps.encoded")
        if download:
            toks.append("proc.exec.ps.download")
        if "http://" in text_low or "https://" in text_low:
            toks.append("proc.exec.ps.remote")
        # 「隐蔽」组合：隐藏窗口/编码命令/远程载荷任一 + 绕过执行策略
        if (hidden or encoded or ("http://" in text_low or "https://" in text_low)) and (
            bypass or encoded or hidden
        ):
            toks.append("proc.exec.ps.stealth")
    if _RUNDLL32_RE.search(text_low):
        toks.append("proc.exec.rundll32")
        if "\\windows\\" not in text_low and "/windows/" not in text_low:
            toks.append("proc.exec.rundll32.nonsystem")
    if _REGSVR32_RE.search(text_low):
        toks.append("proc.exec.regsvr32")
        if "\\windows\\" not in text_low and "/windows/" not in text_low:
            toks.append("proc.exec.regsvr32.nonsystem")
    if _MSHTA_RE.search(text_low):
        toks.append("proc.exec.mshta")
    if _LOLBIN_RE.search(text_low):
        toks.append("proc.exec.lolbin")
    if _SCHTASKS_RE.search(text_low):
        toks.append("proc.exec.schtasks")
    if _WMIC_RE.search(text_low):
        toks.append("proc.exec.wmic")
    if _SHADOW_DELETE_RE.search(text_low):
        toks.append("proc.exec.shadow_delete")
    if _LOG_CLEAR_RE.search(text_low):
        toks.append("proc.exec.log_clear")
    if _CMD_SELF_DELETE_RE.search(text_low):
        toks.append("proc.exec.self_delete")
    return toks


def tokenize(events: Iterable[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """把有序行为事件归一化成 token 序列（保留原始事件序号 ``seq`` 便于溯源）。"""
    evs = list(_iter_events(events))
    cleaned_dirs = _cleaned_temp_dirs(evs)
    out: list[dict[str, Any]] = []
    for seq, event in enumerate(evs):
        kind = str(event.get("type") or "")
        api = str(event.get("api") or "")
        action = str(event.get("action") or "")
        detail = str(event.get("detail") or "")

        if kind == "file":
            path = str(event.get("path") or "").replace("/", "\\")
            path_low = path.lower()
            if path_low and _in_dirs(path_low, cleaned_dirs):
                # 临时解包目录在样本运行期间被完整删除：属启动器/安装器自清理，
                # 不将其中载荷写入/执行当作外投释放恶意行为。
                continue
            if action == "write":
                if _truthy(event.get("starts_pe")) or _truthy(event.get("starts_mz")):
                    _emit(out, seq, "file.write.pe", api, detail or path)
                if path_low and _has_exec_ext(path_low):
                    _emit(out, seq, "file.write.exec", api, path_low)
                    if _is_system_dir(path_low):
                        _emit(out, seq, "file.write.system_exec", api, path_low)
            elif action == "copy":
                target = detail.split("->")[-1] if "->" in detail else (event.get("dst") or path or detail)
                target_low = str(target).strip().strip('"').replace("/", "\\").lower()
                if target_low and _in_dirs(target_low, cleaned_dirs):
                    continue
                if _has_exec_ext(target_low):
                    _emit(out, seq, "file.copy.exec", api, target_low)
                    if _is_system_dir(target_low):
                        _emit(out, seq, "file.copy.system_exec", api, target_low)
            elif action in ("delete", "move", "rename"):
                _emit(out, seq, "file.delete" if action != "rename" else "file.rename",
                      api, path_low or detail.lower())

        elif kind in ("process", "string") and action in ("create", "create_process", "shell_execute", "winexec"):
            # 命令行可能藏在 cmdline 或 detail（壳/CRT 层的 ShellExecute 记录参数在 detail）；
            # 两处拼起来判断，避免只看 file 字段（rundll32）丢掉真实路径。
            text = " ".join(
                str(part) for part in (event.get("cmdline"), event.get("detail")) if part
            ).strip()
            if not text:
                text = str(event.get("file") or "")
            text_low = text.lower()
            if not text_low:
                continue
            if cleaned_dirs and any(d + "\\" in text_low for d in cleaned_dirs):
                continue
            for token in _process_tokens(text_low):
                _emit(out, seq, token, api, text_low)

        elif kind == "memory":
            prot = int(event.get("prot") or 0)
            if event.get("exec_dynamic") or (prot & 0xF0) or action in ("exec", "protect_exec"):
                _emit(out, seq, "mem.exec", api, detail)

        elif kind == "registry" and action == "set":
            key_low = str(event.get("key") or detail or "").lower()
            if any(marker in key_low for marker in _REG_RUN_MARKERS):
                _emit(out, seq, "reg.persist.run", api, key_low)
            if any(marker in key_low for marker in _REG_DEFENDER_MARKERS):
                _emit(out, seq, "defense.defender_disable", api, key_low)
            if any(marker in key_low for marker in _REG_IFEO_MARKERS):
                _emit(out, seq, "reg.ifeo", api, key_low)
            if any(marker in key_low for marker in _REG_SERVICE_MARKERS):
                _emit(out, seq, "reg.service", api, key_low)
            if any(marker in key_low for marker in _REG_BROWSER_MARKERS):
                _emit(out, seq, "reg.browser", api, key_low)
            if any(marker in key_low for marker in _REG_PERSIST_MARKERS):
                _emit(out, seq, "reg.persist.any", api, key_low)

        elif kind == "network":
            if action in ("http_request", "open_url") or event.get("url"):
                _emit(out, seq, "net.url", api, str(event.get("url") or detail).lower())

        elif kind == "injection":
            if api in ("NtUnmapViewOfSection", "ZwUnmapViewOfSection") or action == "unmap":
                _emit(out, seq, "inject.unmap", api, detail)
            elif api in ("WriteProcessMemory", "NtWriteVirtualMemory", "WriteVirtualMemory",
                         "RtlWriteProcessMemory"):
                _emit(out, seq, "inject.write", api, detail)
            elif api in ("CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx",
                         "QueueUserAPC", "NtQueueApcThread", "SetThreadContext", "RtlCreateUserThread"):
                _emit(out, seq, "inject.execute", api, detail)

        elif kind == "clipboard" and action == "set":
            text = detail.strip().lower()
            if _CRYPTO_ADDR_RE.search(text):
                _emit(out, seq, "clipboard.crypto_addr", api, text)

        elif kind == "service" and action == "create":
            _emit(out, seq, "service.create", api, detail)

        elif kind == "ui":
            if action == "register_class":
                _emit(out, seq, "ui.class.register", api, str(event.get("class_name") or detail).lower())
            elif action == "create_window":
                _emit(out, seq, "ui.window.create", api, str(event.get("class_name") or detail).lower())
            elif action == "send_message":
                msg = int(event.get("msg") or 0) & 0xFFFFFFFF
                cls = str(event.get("class_name") or "").lower()
                if msg == 0x00BA and cls in ("edit", ""):
                    _emit(out, seq, "ui.edit.probe", api, f"EM_GETLINECOUNT {cls}")
                if msg == 0x0210:
                    _emit(out, seq, "ui.parent_notify", api, f"WM_PARENTNOTIFY {cls}")
                if msg == 0x000C and cls in ("edit", "combobox"):
                    _emit(out, seq, "ui.edit.settext", api, f"WM_SETTEXT {cls}")

    return out


# ---------------------------------------------------------------------------
# 匹配与同源
# ---------------------------------------------------------------------------

def match_rule(rule: HvmRule, tokens: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """在有序 token 序列里按阶段顺序匹配规则；全部命中返回各阶段证据，否则 None。"""
    cursor = 0
    matched: list[dict[str, Any]] = []
    for stage in rule.stages:
        found = None
        for index in range(cursor, len(tokens)):
            if tokens[index]["token"] in stage.tokens:
                found = (index, tokens[index])
                break
        if found is None:
            return None
        cursor = found[0] + 1
        matched.append({"stage": stage.label, "token": found[1]["token"],
                        "seq": found[1]["seq"], "api": found[1]["api"],
                        "detail": found[1]["detail"]})
    return matched


def _lcs_len(left: list[str], right: list[str]) -> int:
    if not left or not right:
        return 0
    prev = [0] * (len(right) + 1)
    for item in left:
        cur = [0]
        for j, other in enumerate(right, 1):
            cur.append(prev[j - 1] + 1 if item == other else max(prev[j], cur[j - 1]))
        prev = cur
    return prev[-1]


# 同源比对时把「同概念、不同写法」的 token 折叠成一个概念名（骨架也按概念名书写）。
_CONCEPT_ALIASES = {
    "file.write.system_exec": "file.system_exec",
    "file.copy.system_exec": "file.system_exec",
    "file.write.pe": "file.write.exec",
    "proc.exec.ps.stealth": "proc.exec.ps.hidden",
    "proc.exec.rundll32.nonsystem": "proc.exec.rundll32",
    "proc.exec.regsvr32.nonsystem": "proc.exec.regsvr32",
}


def _concept(token: str) -> str:
    return _CONCEPT_ALIASES.get(token, token)


def _homology(tokens: list[dict[str, Any]]) -> dict[str, Any] | None:
    """轨迹与各规则骨架的最长公共子序列覆盖率（同源相似度）。"""
    if not tokens:
        return None
    seq: list[str] = []
    for t in tokens:
        concept = _concept(t["token"])
        if concept not in seq:  # 概念去重，避免同一概念重复刷分
            seq.append(concept)
    best: dict[str, Any] | None = None
    for rule in HVM_RULES:
        skeleton = [_concept(tok) for tok in (rule.skeleton or tuple(stage.tokens[0] for stage in rule.stages))]
        if not skeleton:
            continue
        common = _lcs_len(seq, skeleton)
        similarity = round(common / max(1, len(skeleton)), 4)
        if similarity <= 0:
            continue
        row = {"rule_id": rule.rule_id, "family": rule.family, "detection": rule.detection,
               "similarity": similarity, "skeleton_hit": common, "skeleton_size": len(skeleton)}
        if best is None or row["similarity"] > best["similarity"]:
            best = row
    return best


# ---------------------------------------------------------------------------
# 对外入口
# ---------------------------------------------------------------------------

def analyze(events: Iterable[dict[str, Any]] | None, *, name: str = "") -> dict[str, Any]:
    """对一段有序行为事件跑 HVM 行为模式识别。

    返回可直接 JSON 化的字典；``verdict`` 只取 ``malicious`` / ``suspicious`` / ``clean``。
    """
    tokens = tokenize(events)
    detections: list[dict[str, Any]] = []
    for rule in HVM_RULES:
        matched = match_rule(rule, tokens)
        if not matched:
            continue
        detections.append({
            "rule_id": rule.rule_id,
            "detection": rule.detection,
            "family": rule.family,
            "severity": rule.severity,
            "confidence": float(rule.confidence),
            "summary": rule.summary,
            "matched": matched,
            "evidence": ["{} · {}".format(m["token"], m["detail"][:120]) for m in matched],
        })
    detections.sort(key=lambda d: (-d["confidence"], d["rule_id"]))
    verdict = "clean"
    confidence = 0.0
    if detections:
        top = detections[0]
        confidence = float(top["confidence"])
        verdict = "malicious" if (top["severity"] == "malicious" and confidence >= MALICIOUS_CONFIDENCE) else "suspicious"
    homology = _homology(tokens)
    return {
        "ok": True,
        "engine": "hvm_behavior",
        "name": name,
        "token_count": len(tokens),
        "tokens": [{"seq": t["seq"], "token": t["token"]} for t in tokens[:40]],
        "detections": detections,
        "detection": detections[0]["detection"] if detections else "",
        "verdict": verdict,
        "confidence": round(confidence, 4),
        "homology": homology,
        "notes": [],
    }
