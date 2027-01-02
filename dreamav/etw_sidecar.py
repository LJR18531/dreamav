"""Rust ETW sidecar 的可选 Python 调用桥。

Phase 1 的 sidecar 是独立 exe，默认不进入扫描链路。这里只提供：
- 找到 sidecar；
- 校验 NDJSON 契约；
- 启动并收集事件（一次性 ``collect_events`` / 常驻 ``LiveSidecar``）。

调用方应在 sidecar 不可用/失败时回退到 ``dreamav.etw.TraceSession`` 文件式路径；
本模块不替调用方假装 sidecar 成功。
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import PROJECT_ROOT

PROVIDER_KERNEL_PROCESS = "kernel-process"
PROVIDER_ETW_TI = "etw-ti"
PROVIDERS = (PROVIDER_KERNEL_PROCESS, PROVIDER_ETW_TI)
RETIRED_PROVIDER = "旧版 self-PPL 与依赖该接口的 ETW-TI 采集已停用"

# 只订阅跨进程/内核调用方的 TI 事件，过滤本地分配等高频噪声。
# 掩码来自 provider 清单：ALLOCVM/PROTECTVM/MAPVIEW/QUEUEUSERAPC/
# SETTHREADCONTEXT/READVM/WRITEVM 的 remote + kernel-caller 关键字。
ETW_TI_REMOTE_KEYWORDS = "0xAFCCC"


class EtwSidecarError(RuntimeError):
    pass


def normalize_provider(provider: str | None) -> str:
    """Map user-facing provider aliases to the sidecar's ``--provider`` values."""
    value = str(provider or PROVIDER_KERNEL_PROCESS).strip().lower()
    if value in ("threat-intelligence", "threatintelligence", "ti"):
        value = PROVIDER_ETW_TI
    if value not in PROVIDERS:
        raise EtwSidecarError(f"unsupported ETW provider: {provider!r}")
    return value


def requires_self_ppl(provider: str | None) -> bool:
    """Identify the unsupported provider used by legacy sidecars."""
    return normalize_provider(provider) == PROVIDER_ETW_TI


def _retired_options(command: Sequence[str] | None) -> bool:
    return any(str(arg).lower().split("=", 1)[0] in ("--self-ppl", "--enable-vm-logging")
               for arg in command or ())


@dataclass(frozen=True)
class CollectResult:
    ok: bool
    backend: str
    events: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""


def sidecar_candidates() -> list[Path]:
    """按优先级返回 sidecar 候选路径（先打包布局，再开发布局）。"""
    override = os.environ.get("DREAMAV_ETW_SIDECAR", "").strip()
    if override:
        return [Path(override)]
    root = Path(PROJECT_ROOT)
    return [
        root / "rust" / "dreamav-etw" / "dreamav-etw.exe",
        root / "_internal" / "rust" / "dreamav-etw" / "dreamav-etw.exe",
        root / "rust" / "dreamav-etw" / "target" / "release" / "dreamav-etw.exe",
        root / "dreamav-etw.exe",
    ]


def sidecar_path() -> Path:
    candidates = sidecar_candidates()
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


def available() -> bool:
    return sidecar_path().is_file()


def is_admin() -> bool:
    """ETW Kernel-Process 捕获需要管理员；这里只做能力判断，不尝试提权。"""
    try:
        from .etw import _is_admin

        return _is_admin()
    except Exception:  # noqa: BLE001
        return False


def parse_event(line: str) -> dict[str, Any]:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError as exc:
        raise EtwSidecarError(f"invalid sidecar JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise EtwSidecarError("sidecar event must be a JSON object")
    required = {"provider", "event_id", "time", "process_id", "fields"}
    if set(payload) != required:
        raise EtwSidecarError(f"sidecar event keys mismatch: {sorted(payload)}")
    if not all(isinstance(payload[key], str) for key in ("provider", "event_id", "time", "process_id")):
        raise EtwSidecarError("sidecar event metadata must be strings")
    fields = payload["fields"]
    if not isinstance(fields, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in fields.items()
    ):
        raise EtwSidecarError("sidecar fields must be string -> string")
    return payload


def iter_events(
    *,
    duration: int = 30,
    keywords: str | None = None,
    max_events: int = 0,
    executable: Path | None = None,
    command: Sequence[str] | None = None,
    timeout: float | None = None,
    provider: str = PROVIDER_KERNEL_PROCESS,
    self_ppl: bool = False,
) -> Iterator[dict[str, Any]]:
    """启动 sidecar，逐行解析 NDJSON；失败时抛 EtwSidecarError，不静默返回空。

    依赖旧版自保护的采集路径在启动子进程前拒绝。
    """
    provider = normalize_provider(provider)
    if self_ppl or requires_self_ppl(provider) or _retired_options(command):
        raise EtwSidecarError(RETIRED_PROVIDER)
    if command is None:
        exe = executable or sidecar_path()
        if not exe.is_file():
            raise EtwSidecarError(f"ETW sidecar not found: {exe}")
        cmd = [str(exe), "--provider", provider,
               "--duration", str(int(duration)), "--max-events", str(int(max_events))]
        if keywords:
            cmd.extend(["--keywords", str(keywords)])
    else:
        cmd = list(command)
    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise EtwSidecarError(f"failed to start ETW sidecar: {exc}") from exc

    effective_timeout = timeout if timeout is not None else (max(30, int(duration) + 30) if duration > 0 else None)
    try:
        stdout, stderr = process.communicate(timeout=effective_timeout)
    except subprocess.TimeoutExpired as exc:
        process.kill()
        process.communicate()
        raise EtwSidecarError("ETW sidecar timed out") from exc
    if process.returncode != 0:
        detail = (stderr or "").strip().splitlines()
        raise EtwSidecarError(
            f"ETW sidecar exited {process.returncode}: {detail[-1] if detail else 'no stderr'}"
        )
    for line in (stdout or "").splitlines():
        if line.strip():
            yield parse_event(line)


def collect_events(**kwargs: Any) -> list[dict[str, Any]]:
    return list(iter_events(**kwargs))


class LiveSidecar:
    """常驻 sidecar：stdin 关闭即优雅停止（``--until-stdin``）。

    sidecar 自己负责 ``trace.stop()``，因此 Guard 停止时不会留下 ETW session。
    如果 sidecar 崩溃/启动失败，``start()`` 返回 False；调用方应回退到
    ``ProcessWatcher`` 的 psutil 轮询，而不是假装实时 ETW 已工作。
    """

    def __init__(
        self,
        on_event: Callable[[dict[str, Any]], None],
        *,
        on_error: Callable[[str], None] | None = None,
        executable: Path | None = None,
        keywords: str | None = "0x10",
        startup_timeout: float = 5.0,
        command: Sequence[str] | None = None,
        provider: str = PROVIDER_KERNEL_PROCESS,
        self_ppl: bool = False,
        enable_vm_logging: bool = False,
    ) -> None:
        self._on_event = on_event
        self._on_error = on_error
        self._executable = executable
        self._keywords = keywords
        self._provider = normalize_provider(provider)
        self._unsupported = bool(self_ppl or enable_vm_logging or requires_self_ppl(self._provider)
                                 or _retired_options(command))
        self._startup_timeout = max(0.5, float(startup_timeout))
        self._command = list(command) if command is not None else None
        self._process: subprocess.Popen[str] | None = None
        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._stopping = threading.Event()
        self._lock = threading.Lock()
        self._stop_lock = threading.Lock()
        self._stopped = False
        self._events = 0
        self._parse_errors = 0
        self._error = ""
        self._exit_code: int | None = None
        self._stderr_tail: deque[str] = deque(maxlen=40)

    def _set_error(self, message: str) -> None:
        with self._lock:
            if not self._error:
                self._error = message
        if self._on_error is not None:
            try:
                self._on_error(message)
            except Exception:  # noqa: BLE001 - 错误回调不能杀死读取线程
                pass

    def _command_line(self, executable: Path) -> list[str]:
        if self._unsupported:
            raise EtwSidecarError(RETIRED_PROVIDER)
        if self._command is not None:
            return list(self._command)
        cmd = [str(executable), "--provider", self._provider,
               "--duration", "0", "--until-stdin", "--out", "-"]
        if self._keywords:
            cmd.extend(["--keywords", str(self._keywords)])
        return cmd

    def start(self) -> bool:
        if self._unsupported:
            self._set_error(RETIRED_PROVIDER)
            return False
        with self._stop_lock:
            self._stopped = False
        self._stopping.clear()
        self._ready.clear()
        if self._command is not None:
            cmd = list(self._command)
        else:
            exe = self._executable or sidecar_path()
            if not exe.is_file():
                self._set_error(f"ETW sidecar not found: {exe}")
                return False
            cmd = self._command_line(exe)
        try:
            process = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            self._set_error(f"failed to start ETW sidecar: {exc}")
            return False
        self._process = process
        self._stdout_thread = threading.Thread(
            target=self._read_stdout, name="etw-sidecar-stdout", daemon=True)
        self._stderr_thread = threading.Thread(
            target=self._read_stderr, name="etw-sidecar-stderr", daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()

        deadline = time.monotonic() + self._startup_timeout
        while time.monotonic() < deadline:
            if self._ready.is_set():
                return True
            if process.poll() is not None:
                break
            time.sleep(0.05)
        detail = self._stderr_tail[-1] if self._stderr_tail else ""
        self._set_error(
            f"ETW sidecar did not become ready ({detail or 'no ready line'})")
        self.stop(timeout=2.0)
        return False

    def _read_stdout(self) -> None:
        process = self._process
        if process is None or process.stdout is None:
            return
        for line in process.stdout:
            if not line.strip():
                continue
            try:
                event = parse_event(line)
            except EtwSidecarError as exc:
                with self._lock:
                    self._parse_errors += 1
                self._set_error(f"invalid sidecar event: {exc}")
                continue
            with self._lock:
                self._events += 1
            try:
                self._on_event(event)
            except Exception as exc:  # noqa: BLE001 - 单条事件失败不能杀死消费者
                self._set_error(f"ETW event callback failed: {type(exc).__name__}: {exc}")

    def _read_stderr(self) -> None:
        process = self._process
        if process is None or process.stderr is None:
            return
        for line in process.stderr:
            text = line.rstrip()
            if not text:
                continue
            self._stderr_tail.append(text[:1000])
            if "ready" in text.lower():
                self._ready.set()

    def alive(self) -> bool:
        process = self._process
        return process is not None and process.poll() is None

    def stop(self, timeout: float = 5.0) -> dict[str, Any]:
        with self._stop_lock:
            if self._stopped:
                return self.status()
            self._stopped = True
        self._stopping.set()
        process = self._process
        if process is not None:
            try:
                if process.stdin is not None:
                    process.stdin.close()
            except (OSError, ValueError):
                pass
            try:
                process.wait(timeout=max(0.2, float(timeout)))
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    process.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    process.kill()
                    try:
                        process.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
            self._exit_code = process.returncode
        for thread in (self._stdout_thread, self._stderr_thread):
            if thread is not None and thread.ident is not None:
                thread.join(timeout=2.0)
        return self.status()

    def status(self) -> dict[str, Any]:
        process = self._process
        with self._lock:
            events = self._events
            parse_errors = self._parse_errors
            error = self._error
        return {
            "backend": "rust-sidecar",
            "running": self.alive(),
            "ready": self._ready.is_set(),
            "events": events,
            "parse_errors": parse_errors,
            "error": error,
            "exit_code": self._exit_code if process is None else process.poll(),
            "pid": process.pid if process is not None else 0,
            "stderr_tail": list(self._stderr_tail)[-5:],
        }


def collect_with_fallback(
    *,
    duration: int = 30,
    keywords: str | None = None,
    prefer_sidecar: bool = True,
    fallback: bool = True,
    provider: str = PROVIDER_KERNEL_PROCESS,
    self_ppl: bool = False,
) -> CollectResult:
    """先试 Rust sidecar；失败时显式回退到现有 logman/tracerpt 路径。

    回退不是静默的：``error`` 保留 sidecar 的失败原因，``backend`` 标明实际来源。
    ETW-TI 没有 logman 回退路径（普通会话拿不到 TI 事件），失败时直接返回错误。
    """
    provider = normalize_provider(provider)
    if provider == PROVIDER_ETW_TI or self_ppl:
        return CollectResult(False, "rust-sidecar", error=RETIRED_PROVIDER)
    sidecar_error = "ETW sidecar not available"
    if prefer_sidecar and available():
        try:
            events = collect_events(duration=duration, keywords=keywords,
                                    provider=provider, self_ppl=self_ppl)
            return CollectResult(True, "rust-sidecar", events)
        except EtwSidecarError as exc:
            sidecar_error = str(exc)
            if not fallback:
                return CollectResult(False, "rust-sidecar", error=sidecar_error)
    elif not fallback:
        return CollectResult(False, "rust-sidecar", error=sidecar_error)

    from .etw import TraceSession

    session = TraceSession()
    started = session.start(provider="kernel-process",
                            keywords=keywords or "0xffffffffffffffff")
    if not started.get("ok"):
        return CollectResult(False, "logman", error=str(started.get("error") or "logman 启动失败"))
    if duration > 0:
        time.sleep(duration)
    stopped = session.stop()
    events = session.events(1000)
    error = sidecar_error
    if not stopped.get("ok"):
        error = f"{error}; logman stop 失败: {stopped.get('error', '')}".lstrip("; ")
    return CollectResult(True, "logman", events, error=error)
