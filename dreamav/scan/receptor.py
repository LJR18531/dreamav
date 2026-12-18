"""Receptor：行为模拟引擎。

把样本放进 :class:`dreamav.emu.core.Emulator` 里跑一小段入口点指令，收集
Win32 API 调用序列与参数，再映射成行为类别与 [0,1] 评分。

诚实标注（重要）
----------------
- 这是**指令级模拟**，不是真机执行：没有完整 Win32 环境、没有加载器、
  没有网络与注册表。样本一旦依赖未建模的 API / 未映射的内存就会崩溃，
  `emulated=False` 或 `stopped_reason=exception:...` 会如实写出来；
- 没有行为证据时返回 **0.0**（不是 None），与「模拟失败」区分开：
  失败时 `emulated=False`，评分同样为 0，但报告里能看出是没跑到；
- 对需要完整环境的样本（.NET、VMProtect 虚拟化、驱动、服务）成功率低是
  预期内的，不应把 Receptor 的 0 分当成「清白证据」。
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ..emu.core import Budget, Emulator

DEFAULT_BUDGET = Budget(
    max_insns=2_000_000,
    max_seconds=1.5,
    max_api_calls=400,
    max_file_bytes=8 * 1024 * 1024,
    max_dumps=0,
)

CATEGORY_LABELS = {
    "injection": "进程注入",
    "persistence": "持久化",
    "download_network": "下载/联网",
    "crypto_ransom": "加密/勒索",
    "anti_analysis": "反分析/反调试",
    "privilege_lateral": "提权/横向",
    "dropper": "释放载荷",
    "packing_evasion": "动态加载/解包",
    "execution": "进程执行",
}

# 行为类别阈值：>= 0.5 记为「有该类行为」。评分本身是连续的。
BEHAVIOR_THRESHOLD = 0.5
VM_STRINGS = ("vmware", "virtualbox", "vbox", "qemu", "sandbox", "sandboxie", "wine", "xenserver")
PERSIST_KEYS = (
    "\\currentversion\\run",
    "\\currentversion\\runonce",
    "\\currentversion\\runservices",
    "\\currentversion\\runservicesonce",
    "\\currentversion\\policies\\explorer\\run",
    "\\services\\",
    "\\system\\currentcontrolset\\services",
    "startup",
    "\\start menu\\programs\\startup",
)


@dataclass
class ReceptorResult:
    """一次行为模拟的结论。"""

    score: float = 0.0
    categories: dict[str, float] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    emulated: bool = False
    stopped_reason: str = ""
    arch: str = ""
    insns: int = 0
    insns_lower_bound: bool = False
    api_calls: int = 0
    elapsed_ms: float = 0.0
    notes: list[str] = field(default_factory=list)
    top_apis: list[tuple[str, int]] = field(default_factory=list)
    unmodeled_apis: dict[str, int] = field(default_factory=dict)
    evidence: dict[str, list[str]] = field(default_factory=dict)

    @property
    def active_categories(self) -> list[str]:
        return [name for name, value in self.categories.items() if value >= BEHAVIOR_THRESHOLD]

    @property
    def predicted_malicious(self) -> bool:
        return self.score >= BEHAVIOR_THRESHOLD

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 4),
            "predicted_malicious": self.predicted_malicious,
            "categories": {k: round(v, 4) for k, v in self.categories.items()},
            "active_categories": self.active_categories,
            "emulated": self.emulated,
            "stopped_reason": self.stopped_reason,
            "arch": self.arch,
            "insns": self.insns,
            "insns_lower_bound": self.insns_lower_bound,
            "api_calls": self.api_calls,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "top_apis": self.top_apis,
            "unmodeled_apis": dict(list(self.unmodeled_apis.items())[:20]),
            "evidence": {k: v[:6] for k, v in self.evidence.items()},
            "notes": self.notes,
            "event_count": len(self.events),
        }


def _contains_any(text: str, needles: tuple[str, ...]) -> bool:
    return any(needle in text for needle in needles)


def _registry_text(event: dict[str, Any]) -> str:
    return f"{event.get('key', '')}\\{event.get('value', '')}".lower()


def _score_injection(counts: Counter, events: list[dict[str, Any]]) -> tuple[float, list[str]]:
    evidence: list[str] = []
    alloc_ex = counts.get("VirtualAllocEx", 0)
    wpm = counts.get("WriteProcessMemory", 0)
    crt = counts.get("CreateRemoteThread", 0)
    apc = counts.get("QueueUserAPC", 0)
    context = counts.get("SetThreadContext", 0)
    read_proc = counts.get("ReadProcessMemory", 0)
    score = 0.0
    if alloc_ex and wpm:
        score += 0.45
        evidence.append(f"VirtualAllocEx×{alloc_ex} + WriteProcessMemory×{wpm}")
    elif wpm:
        score += 0.25
        evidence.append(f"WriteProcessMemory×{wpm}")
    elif alloc_ex:
        score += 0.12
        evidence.append(f"VirtualAllocEx×{alloc_ex}")
    if crt:
        score += 0.35
        evidence.append(f"CreateRemoteThread×{crt}")
    if alloc_ex and wpm and crt:
        score += 0.15
        evidence.append("注入三件套齐全（分配+写入+远程线程）")
    if apc:
        score += 0.2
        evidence.append(f"QueueUserAPC×{apc}")
    if context:
        score += 0.2
        evidence.append(f"SetThreadContext×{context}")
    if read_proc and counts.get("OpenProcess"):
        score += 0.1
        evidence.append("OpenProcess + ReadProcessMemory（跨进程读取）")
    for event in events:
        if event.get("type") == "injection" and event.get("starts_mz"):
            score += 0.1
            evidence.append("写入远端内存的数据带 MZ 头")
            break
    return min(score, 1.0), evidence


def _score_persistence(counts: Counter, events: list[dict[str, Any]], text: str) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    for event in events:
        if event.get("type") != "registry" or event.get("action") != "set":
            continue
        key_text = _registry_text(event)
        if _contains_any(key_text, PERSIST_KEYS):
            score += 0.7
            evidence.append(f"注册表自启动: {event.get('key', '')}\\{event.get('value', '')}")
            break
    if counts.get("RegCreateKeyExA") and any("run" in _registry_text(e) for e in events if e.get("type") == "registry"):
        score += 0.15
        evidence.append("RegCreateKeyExA 创建自启动键")
    service_events = [e for e in events if e.get("type") == "service" and e.get("action") in ("create", "start")]
    if service_events:
        score += 0.75
        evidence.append(f"服务安装/启动: {service_events[0].get('service') or service_events[0].get('detail', '')[:60]}")
    if "schtasks" in text or "schtasks.exe" in text:
        score += 0.75
        evidence.append("计划任务 schtasks")
    if "startup" in text and not service_events:
        score += 0.5
        evidence.append("Startup 路径字符串")
    for event in events:
        if event.get("type") == "registry" and event.get("action") == "set":
            key_text = _registry_text(event)
            if any(k in key_text for k in ("\\run", "\\runonce", "\\services\\")):
                score += 0.1
                break
    if counts.get("CreateProcessA") or counts.get("CreateProcessW") or counts.get("WinExec"):
        if "reg add" in text or "sc create" in text or "schtasks" in text:
            score += 0.2
            evidence.append("命令行中包含 reg add/sc create/schtasks")
    return min(score, 1.0), evidence


def _score_network(counts: Counter, events: list[dict[str, Any]], text: str) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    downloads = [
        name
        for name in ("URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToCacheFileA")
        if counts.get(name)
    ]
    if downloads:
        score += 0.9
        urls = [e.get("url", "") for e in events if e.get("type") == "download" and e.get("url")]
        evidence.append(f"{downloads[0]} 下载文件" + (f": {urls[0][:100]}" if urls else ""))
    winhttp = sum(counts.get(name, 0) for name in ("WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest"))
    wininet = sum(counts.get(name, 0) for name in ("InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "HttpSendRequestA"))
    sockets = sum(counts.get(name, 0) for name in ("socket", "connect", "send", "recv", "WSAStartup", "gethostbyname"))
    if winhttp:
        score += 0.6
        evidence.append(f"WinHTTP 联网 API×{winhttp}")
    if wininet:
        score += 0.6
        evidence.append(f"WinINet 联网 API×{wininet}")
    if sockets:
        score += 0.55
        evidence.append(f"socket API×{sockets}")
    if ("http://" in text or "https://" in text) and not (winhttp or wininet or downloads):
        score += 0.4
        evidence.append("运行时字符串中出现 URL")
    if score > 0 and events:
        hosts = [e.get("host") for e in events if e.get("type") == "network" and e.get("host")]
        if hosts:
            evidence.append(f"目标主机示例: {hosts[0]}")
    return min(score, 1.0), evidence


def _score_crypto(counts: Counter, events: list[dict[str, Any]]) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    encrypt = sum(counts.get(name, 0) for name in ("CryptEncrypt", "BCryptEncrypt"))
    decrypt = sum(counts.get(name, 0) for name in ("CryptDecrypt", "BCryptDecrypt"))
    keygen = sum(counts.get(name, 0) for name in ("CryptGenKey", "CryptAcquireContextA", "BCryptOpenAlgorithmProvider"))
    if encrypt:
        score += 0.7
        evidence.append(f"加密 API×{encrypt}")
    if keygen:
        score += 0.25
        evidence.append(f"密钥/算法初始化×{keygen}")
    if decrypt:
        score += 0.2
        evidence.append(f"解密 API×{decrypt}")
    writes = [e for e in events if e.get("type") == "file" and e.get("action") == "write"]
    deletes = [e for e in events if e.get("type") == "file" and e.get("action") in ("delete", "move")]
    enumerations = counts.get("FindFirstFileA", 0) + counts.get("FindNextFileA", 0)
    if len(writes) >= 10:
        score += 0.35
        evidence.append(f"大量文件写入×{len(writes)}")
    if enumerations and writes:
        score += 0.4
        evidence.append(f"文件遍历×{enumerations} + 写入×{len(writes)}（勒索行为组合）")
    if deletes:
        score += 0.2
        evidence.append(f"文件删除/移动×{len(deletes)}")
    for event in writes:
        path = str(event.get("path") or "").lower()
        if any(ext in path for ext in (".locked", ".encrypted", ".enc", ".crypt", ".locky", ".wncry")):
            score += 0.5
            evidence.append(f"疑似加密扩展名: {path[-60:]}")
            break
    return min(score, 1.0), evidence


def _score_antianalysis(counts: Counter, events: list[dict[str, Any]], text: str, insns: int) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    if counts.get("IsDebuggerPresent"):
        score += 0.35
        evidence.append(f"IsDebuggerPresent×{counts['IsDebuggerPresent']}")
    if counts.get("CheckRemoteDebuggerPresent"):
        score += 0.3
        evidence.append(f"CheckRemoteDebuggerPresent×{counts['CheckRemoteDebuggerPresent']}")
    sleeps = [int(e.get("ms") or 0) for e in events if e.get("type") == "sleep"]
    if sleeps:
        total = sum(sleeps)
        long_sleeps = [ms for ms in sleeps if ms >= 30000]
        if long_sleeps:
            score += 0.2
            evidence.append(f"长 Sleep×{len(long_sleeps)}（最长 {max(long_sleeps)}ms，反沙箱）")
        if total >= 60000:
            score += 0.1
            evidence.append(f"累计 Sleep {total}ms")
    if counts.get("GetTickCount") or counts.get("GetTickCount64"):
        if sleeps:
            score += 0.1
            evidence.append("GetTickCount + Sleep（时序反调试）")
    if _contains_any(text, VM_STRINGS):
        hits = [needle for needle in VM_STRINGS if needle in text]
        score += 0.4
        evidence.append("VM/沙箱检测字符串: " + ", ".join(hits[:4]))
    return min(score, 1.0), evidence


def _score_privilege(counts: Counter) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    if counts.get("AdjustTokenPrivileges"):
        score += 0.55
        evidence.append(f"AdjustTokenPrivileges×{counts['AdjustTokenPrivileges']}")
    if counts.get("OpenProcessToken"):
        score += 0.2
        evidence.append("OpenProcessToken")
    if counts.get("OpenProcess"):
        score += 0.15
        evidence.append(f"OpenProcess×{counts['OpenProcess']}")
    if counts.get("NetUserAdd") or counts.get("NetLocalGroupAddMembers"):
        score += 0.6
        evidence.append("NetUserAdd/NetLocalGroupAddMembers（账户/组操作）")
    if counts.get("LookupPrivilegeValueA"):
        score += 0.2
        evidence.append("LookupPrivilegeValueA")
    return min(score, 1.0), evidence


def _score_dropper(events: list[dict[str, Any]]) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    file_writes = [e for e in events if e.get("type") == "file" and e.get("action") == "write"]
    pe_writes = [e for e in file_writes if e.get("starts_pe") or e.get("starts_mz")]
    if pe_writes:
        score += 0.85
        evidence.append(f"WriteFile 写出 PE/MZ 数据×{len(pe_writes)}")
    if len(file_writes) >= 3:
        score += 0.2
        evidence.append(f"多次文件写入×{len(file_writes)}")
    for event in events:
        if event.get("type") == "injection" and event.get("starts_mz"):
            score += 0.3
            evidence.append("写进程内存的数据带 MZ 头")
            break
    return min(score, 1.0), evidence


def _score_packing_evasion(counts: Counter) -> tuple[float, list[str]]:
    """动态 API 解析 + 可执行内存分配：加壳/反射加载的典型组合。

    这不是「恶意」的充分条件（部分安装器/保护软件也这么干），所以单独成类、
    权重克制；它捕捉的是「样本在运行期重建导入表/解密代码」这一类规避行为。
    """
    evidence: list[str] = []
    resolve = counts.get("GetProcAddress", 0)
    libs = counts.get("LoadLibraryA", 0) + counts.get("LoadLibraryW", 0) + counts.get("LoadLibraryExA", 0) + counts.get("LoadLibraryExW", 0)
    alloc = counts.get("VirtualAlloc", 0) + counts.get("VirtualAllocEx", 0)
    protect = counts.get("VirtualProtect", 0) + counts.get("VirtualProtectEx", 0)
    score = 0.0
    if resolve and (alloc or protect):
        score += 0.5
        evidence.append(f"GetProcAddress×{resolve} + 可执行内存分配/改保护（动态解包特征）")
    elif resolve >= 8:
        score += 0.35
        evidence.append(f"GetProcAddress×{resolve}（大量动态 API 解析）")
    elif resolve:
        score += 0.15
        evidence.append(f"GetProcAddress×{resolve}（动态 API 解析）")
    if libs:
        score += 0.1
        evidence.append(f"运行时 LoadLibrary×{libs}")
    if protect:
        score += 0.1
        evidence.append(f"VirtualProtect×{protect}")
    if alloc and not resolve:
        score += 0.1
        evidence.append(f"运行期 VirtualAlloc×{alloc}")
    if resolve >= 20:
        score += 0.1
        evidence.append(f"GetProcAddress 次数很高（{resolve}）")
    return min(score, 0.8), evidence


def _score_execution(counts: Counter, text: str) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    execs = (
        counts.get("CreateProcessA", 0)
        + counts.get("CreateProcessW", 0)
        + counts.get("ShellExecuteA", 0)
        + counts.get("ShellExecuteW", 0)
        + counts.get("WinExec", 0)
    )
    if execs:
        score += 0.35
        evidence.append(f"进程创建/执行 API×{execs}")
    suspicious = [token for token in ("cmd /c", "powershell", "wscript", "bitsadmin", "certutil", "schtasks", "reg add", "sc create") if token in text]
    if suspicious:
        score += 0.3
        evidence.append("命令行含可疑工具: " + ", ".join(suspicious[:4]))
    return min(score, 0.7), evidence


def _combine(categories: dict[str, float]) -> float:
    """多类行为的概率并集：1 - Π(1 - c)，单类强信号不会被稀释。"""
    remaining = 1.0
    for value in categories.values():
        if value > 0:
            remaining *= 1.0 - min(max(value, 0.0), 1.0)
    return 1.0 - remaining


def analyze(
    data: bytes,
    hint: str | None = None,
    budget: Budget | dict[str, Any] | None = None,
    *,
    name: str = "sample.exe",
) -> ReceptorResult:
    """对一段 PE 做指令级模拟并给出行为评分。

    `hint` 只作为上下文记录（例如上游壳识别结果），不改变阈值；门控由调用方
    决定。模拟失败返回 score=0、emulated=False，并在 notes 里写清原因。
    """
    result = ReceptorResult()
    emulator = Emulator(
        data,
        Budget.from_value(budget) if budget is not None else DEFAULT_BUDGET,
        detect_oep=False,
        stop_at_oep=False,
        track_writes=False,
        collect_dumps=False,
        name=name,
    )
    emu = emulator.run()
    result.arch = emu.arch
    result.insns = emu.insns
    result.insns_lower_bound = emu.insns_lower_bound
    result.api_calls = emu.api_calls
    result.stopped_reason = emu.stopped_reason
    result.elapsed_ms = emu.elapsed_ms
    result.events = emu.behavior_events
    result.unmodeled_apis = dict(emu.unmodeled_apis)
    result.emulated = emu.emulated
    if hint:
        result.notes.append(f"hint={hint}")
    if not emu.emulated:
        result.notes.append(f"模拟未成功执行指令：{emu.stopped_reason}")
        return result

    counts: Counter = Counter(emu.api_names)
    result.top_apis = counts.most_common(10)
    text_parts: list[str] = []
    for event in result.events:
        kind = event.get("type")
        if kind in ("string", "process", "download", "network", "registry", "file", "service", "module", "resolve"):
            for key in ("detail", "cmdline", "url", "path", "key", "value", "data", "service", "binary", "host", "agent"):
                value = event.get(key)
                if value:
                    text_parts.append(str(value).lower())
    text = " ".join(text_parts)

    scorers = {
        "injection": lambda: _score_injection(counts, result.events),
        "persistence": lambda: _score_persistence(counts, result.events, text),
        "download_network": lambda: _score_network(counts, result.events, text),
        "crypto_ransom": lambda: _score_crypto(counts, result.events),
        "anti_analysis": lambda: _score_antianalysis(counts, result.events, text, emu.insns),
        "privilege_lateral": lambda: _score_privilege(counts),
        "dropper": lambda: _score_dropper(result.events),
        "packing_evasion": lambda: _score_packing_evasion(counts),
        "execution": lambda: _score_execution(counts, text),
    }
    for name_, scorer in scorers.items():
        score, evidence = scorer()
        if score > 0:
            result.categories[name_] = round(min(score, 1.0), 4)
            if evidence:
                result.evidence[name_] = evidence
    result.score = round(_combine(result.categories), 4)
    if emu.stopped_reason.startswith("exception:"):
        result.notes.append(
            f"模拟在 {emu.insns} 条指令后崩溃（{emu.stopped_reason}）：行为证据可能不完整"
        )
    elif emu.stopped_reason == "max_seconds":
        result.notes.append(f"达到时间预算（{emu.elapsed_ms:.0f}ms），行为证据可能不完整")
    elif emu.stopped_reason == "max_api_calls":
        result.notes.append("达到 API 调用预算，行为证据可能不完整")
    if not result.categories:
        result.notes.append("没有观察到可归类的行为证据（不代表清白，只代表没跑到）")
    return result
