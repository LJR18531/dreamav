"""手动深入分析：本地「沙箱式」行为模拟 + 静态证据（不执行样本）。

定位与边界（必须如实）
----------------------
- **不是真机沙箱**：不加载完整 Win32 环境、不联网、不写盘；行为来自 unicorn
  指令级模拟。真正的隔离执行请用 SandboxCatch（界面「沙箱」面板的 MCP 通道）。
- 只用于用户**主动**对某个文件做深入查看：行为类别、API 序列、字符串 IOC、
  节区/导入表、模拟进展与停止原因。
- 模拟失败/超时/崩溃都会如实返回 ``emulated=False`` 和原因；**没跑出行为不等于
  文件干净**。所有结论同时带 limitations。
- 行为模拟在独立子进程里跑：unicorn 原生崩溃只损失这一条分析，不会带走界面。

对外只有一个入口 :func:`analyze_file`，返回可直接 JSON 化 / 前端渲染的 dict。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from ..config import PROJECT_ROOT
from ..features.utils import entropy_array, looks_like_pe

# 字符串 IOC 只抽样前 4MB：与大文件分析口径一致，避免动辄几百 MB 的扫描
_IOC_SAMPLE_BYTES = 4 << 20
# 只收 RFC 3986 里 URL 合法字符，避免把 XML 属性（">true</dpiAware>）一起吃进来
_URL_RE = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,200}")
_IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_MAX_SECTIONS = 24
_MAX_DLLS = 40
_MAX_SUSPICIOUS = 40

# 发布包（PyInstaller 冻结）里 unicorn 曾在个别样本上原生崩溃。旧逻辑是“崩一次
# 就整个会话不再尝试”，这会把大量本来能模拟的软件也一并放弃；现在改为**按文件
# 处理**：失败只影响当前样本，下一条照常重试；冻结态先降预算再重试一次。
_FROZEN_BEHAVIOR_NOTE = (
    "发布包内 unicorn 行为模拟本次未成功（原生崩溃/无回包）；下一条样本会重新尝试，"
    "静态证据不受影响。动态行为可改用 SandboxCatch 沙箱。"
)


def _sha256_and_size(path: Path) -> tuple[str, int, bool]:
    hasher = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            hasher.update(chunk)
            size += len(chunk)
    return hasher.hexdigest(), size, True


def _pe_profile(data: bytes) -> dict[str, Any]:
    """静态画像：头字段 / 节区熵 / 导入表 / overlay。失败返回 available=False。"""
    if not looks_like_pe(data):
        return {"available": False, "reason": "不是有效 PE（MZ/PE 签名不成立）"}
    try:
        import pefile

        from ..features.pe_features import SUSPICIOUS_APIS, overlay_start

        pe = pefile.PE(data=data, fast_load=True)
    except Exception as exc:  # noqa: BLE001 - 解析失败只影响静态画像
        return {"available": False, "reason": f"{type(exc).__name__}: {exc}"}
    try:
        fh = pe.FILE_HEADER
        oh = pe.OPTIONAL_HEADER
        sections = []
        for section in (pe.sections or [])[:_MAX_SECTIONS]:
            raw = section.get_data() or b""
            name = section.Name.rstrip(b"\x00").decode("ascii", "replace")
            flags = int(section.Characteristics or 0)
            sections.append({
                "name": name,
                "entropy": round(entropy_array(raw), 3) if raw else 0.0,
                "raw_size": int(section.SizeOfRawData or 0),
                "virtual_size": int(section.Misc_VirtualSize or 0),
                "executable": bool(flags & 0x20000000),
                "writable": bool(flags & 0x80000000),
            })
        dlls: list[str] = []
        suspicious: list[str] = []
        func_count = 0
        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            suspicious_set = set(SUSPICIOUS_APIS)
            for entry in pe.DIRECTORY_ENTRY_IMPORT or []:
                dlls.append(entry.dll.decode("ascii", "replace"))
                for imp in entry.imports or []:
                    func_count += 1
                    if imp.name:
                        func = imp.name.decode("ascii", "replace")
                        if func in suspicious_set and func not in suspicious:
                            suspicious.append(func)
        except Exception:
            # 导入表可能被壳破坏；已有头/节区信息仍然有效
            pass
        overlay_off = overlay_start(pe, len(data))
        overlay_bytes = max(0, len(data) - overlay_off) if overlay_off else 0
        return {
            "available": True,
            "machine": hex(int(getattr(fh, "Machine", 0) or 0)),
            "timestamp": int(getattr(fh, "TimeDateStamp", 0) or 0),
            "subsystem": int(getattr(oh, "Subsystem", 0) or 0),
            "entrypoint": hex(int(getattr(oh, "AddressOfEntryPoint", 0) or 0)),
            "checksum_valid": bool(getattr(oh, "CheckSum", 0)),
            "sections": sections,
            "imports": {
                "dlls": dlls[:_MAX_DLLS],
                "function_count": func_count,
                "suspicious": suspicious[:_MAX_SUSPICIOUS],
            },
            "overlay_bytes": overlay_bytes,
        }
    finally:
        pe = None  # 不调用 close()：pefile 的 close 会 gc.collect()，这里不需要


def _iocs(data: bytes) -> dict[str, Any]:
    sample = data[:_IOC_SAMPLE_BYTES]
    urls = []
    for match in _URL_RE.findall(sample):
        text = match.decode("ascii", "replace").rstrip(".,;:)'\"")
        if text and text not in urls:
            urls.append(text)
    ips = []
    for match in _IP_RE.findall(sample):
        text = match.decode("ascii", "replace")
        parts = text.split(".")
        if len(parts) == 4 and all(0 <= int(part) <= 255 for part in parts) and text not in ips:
            ips.append(text)
    return {
        "urls": urls[:20],
        "ips": ips[:20],
        # 诚实标注：这些是字符串里的字面量，版本号/manifest 文本也会被收进来
        "note": "URL/IP 来自可打印字符串抽样（前 4MB），可能包含版本号或文档文本，需人工确认。",
    }


def _receptor_preflight(sample: Path) -> str | None:
    """在起 worker 前挡掉明确不支持的输入，避免把可预期的失败变成原生崩溃。

    只做只读 PE 头检查，不做完整解析；返回中文原因或 None。
    """
    try:
        if sample.stat().st_size > 128 * 1024 * 1024:
            return "文件超过 128MB，Receptor 只做小样本指令级模拟"
        import pefile

        pe = pefile.PE(str(sample), fast_load=True)
    except Exception as exc:  # noqa: BLE001
        return f"PE 预检失败（{type(exc).__name__}: {exc}）"
    try:
        from ..emu.core import SUPPORTED_MACHINES

        machine = int(pe.FILE_HEADER.Machine)
        if machine not in SUPPORTED_MACHINES:
            return f"不支持的 PE 架构 machine=0x{machine:x}（仅 x86/x64）"
        opt = pe.OPTIONAL_HEADER
        entry = int(getattr(opt, "AddressOfEntryPoint", 0) or 0)
        image = int(getattr(opt, "SizeOfImage", 0) or 0)
        if entry <= 0 or entry >= image:
            return f"EntryPoint 越界（0x{entry:x} / image 0x{image:x}）"
        # CLR/.NET：Receptor 没有 CLI 运行时，启动即失败，直接给明确原因。
        try:
            com = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
            if int(getattr(com, "VirtualAddress", 0) or 0):
                return "为 .NET/CLR 程序，Receptor 不支持 CLI 运行时"
        except Exception:
            pass
        return None
    finally:
        try:
            pe.close()
        except Exception:
            pass


def run_receptor_worker(path: str | Path, seconds: float, extra_budget: dict[str, Any] | None = None,
                        hint: str | None = None, name: str | None = None,
                        timeout: float | None = None) -> dict[str, Any]:
    """用独立子进程跑行为模拟（`dreamav receptor-worker`）。

    为什么不用 multiprocessing：发布包（PyInstaller 冻结）里 spawn 子进程实测
    会挂起/不回包，引擎侧表现为「行为模拟已隔离: timeout」。改成独立子进程跑
    同一个 exe 的 worker 子命令后，源码态与冻结态路径一致，且 unicorn 原生
    崩溃只影响这个子进程。
    """
    budget = dict(extra_budget or {})
    # 子进程的 cwd 被固定到 PROJECT_ROOT（冻结包里是 exe 目录），所以样本路径
    # 必须先解析成绝对路径，否则相对路径会按子进程 cwd 解释而读不到文件。
    sample = Path(path).resolve()
    if not sample.is_file():
        return {"emulated": False, "error": f"样本不存在或不可读: {sample}"}
    preflight = _receptor_preflight(sample)
    if preflight:
        return {"emulated": False, "error": preflight, "preflight": True}

    base = [sys.executable]
    if getattr(sys, "frozen", False):
        base.append("receptor-worker")
    else:
        base += ["-m", "dreamav", "receptor-worker"]
    base += [str(sample), "--seconds", f"{float(seconds):.3f}",
             "--name", name or sample.name]
    if hint:
        base += ["--hint", str(hint)]
    if budget.get("max_insns"):
        base += ["--insns", str(int(budget["max_insns"]))]
    if budget.get("max_api_calls"):
        base += ["--api-calls", str(int(budget["max_api_calls"]))]
    env = dict(os.environ)
    env.setdefault("DREAMAV_ROOT", str(PROJECT_ROOT))
    wait = float(timeout if timeout is not None else max(6.0, float(seconds) + 30.0))

    # 原生崩溃不缓存为“全局坏了”：当前文件失败后，下一个文件继续。
    # 第一次失败再给一个低预算 safe 重试，很多软件在 1.5s/2M 指令下会触发
    # unicorn 边界问题，降到 0.5s/200k/64 API 后反而能正常返回。
    attempts = [(base, wait, "")] if getattr(sys, "frozen", False) else [(base, wait, "")]
    if getattr(sys, "frozen", False):
        attempts.append((base + ["--safe"], min(wait, 20.0), "safe"))
    last_error = ""
    for cmd, attempt_wait, label in attempts:
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=attempt_wait, cwd=str(PROJECT_ROOT), env=env,
            )
        except subprocess.TimeoutExpired:
            last_error = f"行为模拟超时（>{attempt_wait:.0f}s），已终止子进程"
            continue
        except Exception as exc:  # noqa: BLE001 - 任何失败都如实记录
            last_error = f"{type(exc).__name__}: {exc}"
            continue
        lines = [line for line in (proc.stdout or "").splitlines() if line.strip().startswith("{")]
        if lines:
            try:
                payload = json.loads(lines[-1])
            except json.JSONDecodeError as exc:
                last_error = f"worker JSON 解析失败: {exc}"
                continue
            if not isinstance(payload, dict):
                last_error = "worker 返回了非字典结果"
                continue
            payload.setdefault("emulated", False)
            if label:
                payload.setdefault("notes", []).append(f"低预算重试（{label}）后返回")
            return payload
        tail = (proc.stderr or proc.stdout or "").strip()[-400:]
        last_error = f"worker 无 JSON 输出（退出码 {proc.returncode}）: {tail}"
        # 非冻结态不重试；冻结态第一次失败后走 safe 重试。
    if getattr(sys, "frozen", False):
        return {"emulated": False, "error": f"{_FROZEN_BEHAVIOR_NOTE} {last_error}".strip()}
    return {"emulated": False, "error": last_error or "worker 未返回结果"}


def _behavior_isolated(path: Path, seconds: float, extra_budget: dict[str, Any] | None = None,
                       hint: str | None = None) -> dict[str, Any]:
    """在独立子进程里跑 Receptor；崩溃/超时只损失这一条行为证据。"""
    return run_receptor_worker(path, seconds, extra_budget=extra_budget, hint=hint)


def analyze_file(path: str | Path, *, seconds: float = 8.0,
                 extra_budget: dict[str, Any] | None = None,
                 hint: str | None = None) -> dict[str, Any]:
    """对一个文件做本地深入分析（静态画像 + 隔离行为模拟）。"""
    started = time.perf_counter()
    p = Path(path)
    if not p.is_file():
        return {"ok": False, "error": f"文件不存在或不可读: {p}"}
    try:
        data = p.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": f"读取失败: {type(exc).__name__}: {exc}"}

    sha256, size, _ = _sha256_and_size(p)
    static: dict[str, Any]
    try:
        static = {
            "entropy": round(entropy_array(data[: _IOC_SAMPLE_BYTES]), 3),
            "pe": _pe_profile(data),
            "iocs": _iocs(data),
        }
    except Exception as exc:  # noqa: BLE001 - 静态画像失败不影响行为模拟
        static = {"error": f"{type(exc).__name__}: {exc}"}

    behavior = _behavior_isolated(p, seconds, extra_budget, hint)

    limitations = [
        "本地指令级模拟，不是真机沙箱：没有完整 Win32 环境、不联网、不写盘、不驻留。",
        "字符串 IOC 只抽样文件前 4MB，可能遗漏后段内容。",
        "需要完整环境的样本（.NET、VMProtect/Themida 虚拟化、驱动、服务）模拟成功率低；没跑出行为不代表文件干净。",
        "真正隔离执行请使用 SandboxCatch 沙箱（界面「沙箱」面板的 MCP 通道，需用户显式允许控制）。",
    ]
    if not behavior.get("emulated"):
        limitations.append(
            f"本次行为模拟未成功（{behavior.get('error') or behavior.get('stopped_reason') or '未知原因'}），只能依据静态证据。"
        )

    return {
        "ok": True,
        "path": str(p.resolve()),
        "sha256": sha256,
        "size": size,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
        "static": static,
        "behavior": behavior,
        "limitations": limitations,
    }
