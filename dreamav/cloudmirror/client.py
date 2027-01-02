"""云镜 Pro：把文件送进 VM 里的 SandboxCatch agent 做沙箱分析。

设计边界：
- 默认直接说 **SCL/1**（HMAC-SHA256 握手 + AES-256-GCM 帧），上传样本、
  启动 job、轮询、下载报告与衍生物都在一条加密连接里完成；原生握手/命令失败时
  自动回退到 ``sandboxcatch_agent.exe`` 子命令（``transport=auto``）。
- DreamAV 侧**不执行样本**：静态分析在 agent 侧；动态执行必须同时满足 DreamAV
  ``cloudmirror.allow_dynamic=true`` 且 agent 以 ``--allow-dynamic`` 启动。
- 失败语义 fail-closed：agent 不可达、超时、报告缺失、capture 不完整
  → ``status=incomplete/unavailable``，绝不返回 clean。
- 令牌只从文件读取，不写日志、不进命令行之外的参数输出；SCL 帧/发现公告都只
  传 HMAC 证明，不上线明文令牌。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import DATA_DIR, load_config
from .discovery import DiscoveryError, discover_agents
from .scl import SclClient, SclError

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_JOB_RE = re.compile(r"^job\s+([0-9a-fA-F]{4,})\s+queued\s+\((static|dynamic)\)", re.MULTILINE)
_REPORT_JSON_RE = re.compile(
    r"^report json:\s*(.+?)(?:\s+\([0-9][^)]*\))?\s*$", re.MULTILINE)
_UPLOAD_RE = re.compile(r"^uploaded\s+([0-9a-fA-F]+)\s+\(([0-9a-fA-F]{64})\)", re.MULTILINE)
_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class CloudMirrorError(RuntimeError):
    """云镜 Pro 配置/连接/协议错误。"""


@dataclass
class CloudMirrorResult:
    status: str = "unavailable"  # completed / incomplete / error / unavailable / denied
    verdict: str = "unknown"     # malicious / suspicious / clean / unknown
    risk_score: float = 0.0      # 0..1，1 = 风险最高（可被衍生物证据抬高）
    cloud_risk_score: float = 0.0  # 沙箱原始分折算的基线，用于重复应用衍生物证据
    total_risk: float = 0.0      # SandboxCatch 的 0..100 风险分
    risk_level: str = "UNKNOWN"
    mode: str = "static"
    transport: str = ""          # scl / cli，实际使用的通信方式
    job_id: str = ""
    sample_id: str = ""
    sample: dict[str, Any] = field(default_factory=dict)
    capture: dict[str, Any] = field(default_factory=dict)
    behaviors: list[dict[str, Any]] = field(default_factory=list)
    iocs: list[dict[str, Any]] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    # 衍生物：沙箱报告里的落地文件（fileSnapshots / fileDrops / ioc.files），
    # 以及从 process 事件整理出的进程记录。字段是报告数据的结构化副本。
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    processes: list[dict[str, Any]] = field(default_factory=list)
    artifact_summary: dict[str, Any] = field(default_factory=dict)
    # 衍生物证据（哈希名单 / 本地引擎复核）折算出的风险与级别，和沙箱分分开记。
    derivative_risk_score: float = 0.0
    derivative_risk_level: str = "NONE"
    report_json: str = ""
    report_html: str = ""
    agent: dict[str, Any] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    error: str = ""
    note: str = ""

    @property
    def completed(self) -> bool:
        return self.status == "completed"

    @property
    def recommended_action(self) -> str:
        if self.verdict == "malicious":
            return "block"
        if self.verdict == "suspicious":
            return "review"
        return "none"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "verdict": self.verdict,
            "recommended_action": self.recommended_action,
            "risk_score": round(float(self.risk_score), 4),
            "cloud_risk_score": round(float(self.cloud_risk_score), 4),
            "total_risk": round(float(self.total_risk), 2),
            "risk_level": self.risk_level,
            "mode": self.mode,
            "transport": self.transport,
            "job_id": self.job_id,
            "sample_id": self.sample_id,
            "sample": self.sample,
            "capture": self.capture,
            "behaviors": self.behaviors[:200],
            "iocs": self.iocs[:200],
            "mitre": self.mitre[:100],
            "artifacts": self.artifacts[:100],
            "processes": self.processes[:100],
            "artifact_summary": self.artifact_summary,
            "derivative_risk_score": round(float(self.derivative_risk_score), 4),
            "derivative_risk_level": self.derivative_risk_level,
            "report_json": self.report_json,
            "report_html": self.report_html,
            "agent": self.agent,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "error": self.error,
            "note": self.note,
        }


def _derive_verdict(total_risk: float, risk_level: str, *, dynamic: bool,
                    allow_malicious: bool) -> str:
    """把 SandboxCatch 的风险分映射为 DreamAV 可用的沙箱结论。

    保守规则：静态沙箱最高只给 suspicious；只有动态运行且显式允许时才给 malicious。
    LOW/MEDIUM 不声称 clean，统一交给调用方决定；只有完整报告且风险很低才记 clean。
    """
    level = str(risk_level or "").upper()
    if level == "CRITICAL" or total_risk >= 80:
        return "malicious" if (dynamic and allow_malicious) else "suspicious"
    if level == "HIGH" or total_risk >= 50:
        return "suspicious"
    if level == "MEDIUM" or total_risk >= 25:
        return "unknown"
    return "clean"


_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?i?B?)?\s*$", re.IGNORECASE)
_SIZE_UNITS = {"": 1, "B": 1, "KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3, "TB": 1024 ** 4}
_EXECUTABLE_SUFFIXES = {
    ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com", ".pif", ".msi",
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".hta", ".lnk", ".jar", ".py", ".pyw", ".reg",
}
_PROCESS_KINDS = {"process", "process-create", "processcreate", "进程"}


def _text_value(value: Any) -> str:
    """报告文本字段可能是字符串，也可能是 ``{"encoding":"bytes-hex","hex":...}``。"""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        if value.get("encoding") == "bytes-hex":
            try:
                raw = bytes.fromhex(str(value.get("hex") or ""))
            except ValueError:
                return ""
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                # 路径可能不是 UTF-8；latin-1 至少能保留可展示的字节值。
                return raw.decode("latin-1")
        return ""
    if value is None:
        return ""
    return str(value)


def _parse_size(value: Any) -> int | None:
    """把 ``"352.00 KB"`` / ``"未获取"`` / 数字统一成字节数；未知返回 None。"""
    if isinstance(value, (int, float)):
        return max(0, int(value))
    text = _text_value(value).strip()
    if not text or not text[0].isdigit():
        return None
    match = _SIZE_RE.match(text)
    if not match:
        return None
    number, unit = match.group(1), (match.group(2) or "").upper()
    multiplier = _SIZE_UNITS.get(unit)
    if multiplier is None:
        return None
    return int(float(number) * multiplier)


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1] if path else ""


def _sha256_file(path: Path, limit: int) -> str:
    """整文件 SHA-256；超过 ``limit`` 或读失败返回空串（不截断后冒充整文件哈希）。"""
    try:
        size = path.stat().st_size
        if size < 0 or size > limit:
            return ""
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return ""



class CloudMirrorClient:
    """云镜 Pro 客户端：原生 SCL/1 为主，agent CLI 为回退。"""

    def __init__(
        self,
        *,
        agent_exe: str = "",
        host: str = "127.0.0.1",
        port: int = 47100,
        token_file: str = "",
        out_dir: str | Path = "",
        mode: str = "static",
        duration_s: float = 60.0,
        allow_dynamic: bool = False,
        allow_malicious: bool = False,
        timeout_s: float = 300.0,
        discovery: bool = False,
        derivative_scan: bool = True,
        derivative_max_files: int = 10,
        derivative_max_bytes: int = 128 * 1024 * 1024,
        derivative_engines: Sequence[str] | None = None,
        native_scl: bool = True,
        transport: str = "auto",
        discovery_port: int = 47101,
        download_derivatives: bool = True,
        artifact_max_files: int = 20,
        artifact_max_bytes: int = 128 * 1024 * 1024,
        scanner: Callable[[str], Any] | None = None,
        hash_lookup: Callable[[str], str] | None = None,
        config: Any | None = None,
        runner: Callable[[list[str], float], subprocess.CompletedProcess] | None = None,
    ) -> None:
        self.agent_exe = str(agent_exe or os.environ.get("SANDBOXCATCH_AGENT", "")).strip()
        self.host = str(host or "127.0.0.1").strip()
        self.port = int(port)
        self.token_file = str(token_file or os.environ.get("SANDBOXCATCH_TOKEN_FILE", "")).strip()
        self.out_dir = Path(out_dir) if out_dir else DATA_DIR / "cloudmirror"
        self.mode = "dynamic" if str(mode).lower() == "dynamic" else "static"
        self.duration_s = max(1.0, float(duration_s))
        self.allow_dynamic = bool(allow_dynamic)
        self.allow_malicious = bool(allow_malicious)
        self.timeout_s = max(10.0, float(timeout_s))
        self.discovery = bool(discovery)
        self.derivative_scan = bool(derivative_scan)
        self.derivative_max_files = max(0, int(derivative_max_files))
        self.derivative_max_bytes = max(0, int(derivative_max_bytes))
        self.derivative_engines = tuple(str(item) for item in (derivative_engines or ()))
        self.native_scl = bool(native_scl)
        self.transport = str(transport or "auto").strip().lower()
        if self.transport not in ("auto", "scl", "cli"):
            self.transport = "auto"
        self.discovery_port = int(discovery_port or 47101)
        self.download_derivatives = bool(download_derivatives)
        self.artifact_max_files = max(0, int(artifact_max_files))
        self.artifact_max_bytes = max(0, int(artifact_max_bytes))
        self.config = config
        self._scanner = scanner
        self._hash_lookup = hash_lookup
        self._engine: Any = None
        self._hash_filter: Any = None
        self._runner = runner or self._default_runner
        self._info_cache: dict[str, Any] | None = None

    # ------------------------------------------------------------------ setup
    @classmethod
    def from_config(cls, config: Any | None = None) -> CloudMirrorClient:
        cfg = config or load_config()
        raw_engines = cfg.get("cloudmirror.derivative_engines") or ()
        if isinstance(raw_engines, str):
            raw_engines = [item.strip() for item in raw_engines.split(",") if item.strip()]
        return cls(
            agent_exe=str(cfg.get("cloudmirror.agent_exe", "")),
            host=str(cfg.get("cloudmirror.host", "127.0.0.1")),
            port=int(cfg.get("cloudmirror.port", 47100)),
            token_file=str(cfg.get("cloudmirror.token_file", "")),
            out_dir=str(cfg.get("cloudmirror.out_dir", "")),
            mode=str(cfg.get("cloudmirror.mode", "static")),
            duration_s=float(cfg.get("cloudmirror.duration_s", 60.0)),
            allow_dynamic=bool(cfg.get("cloudmirror.allow_dynamic", False)),
            allow_malicious=bool(cfg.get("cloudmirror.allow_malicious", False)),
            timeout_s=float(cfg.get("cloudmirror.timeout_s", 300.0)),
            discovery=bool(cfg.get("cloudmirror.discovery", False)),
            derivative_scan=bool(cfg.get("cloudmirror.derivative_scan", True)),
            derivative_max_files=int(cfg.get("cloudmirror.derivative_max_files", 10)),
            derivative_max_bytes=int(cfg.get("cloudmirror.derivative_max_bytes", 128 * 1024 * 1024)),
            derivative_engines=list(raw_engines),
            native_scl=bool(cfg.get("cloudmirror.native_scl", True)),
            transport=str(cfg.get("cloudmirror.transport", "auto")),
            discovery_port=int(cfg.get("cloudmirror.discovery_port", 47101)),
            download_derivatives=bool(cfg.get("cloudmirror.download_derivatives", True)),
            artifact_max_files=int(cfg.get("cloudmirror.artifact_max_files", 20)),
            artifact_max_bytes=int(cfg.get("cloudmirror.artifact_max_bytes", 128 * 1024 * 1024)),
            config=cfg,
        )

    def _resolve_agent(self) -> str:
        if self.agent_exe and Path(self.agent_exe).is_file():
            return self.agent_exe
        if self.agent_exe:
            raise CloudMirrorError(f"cloudmirror.agent_exe 不存在：{self.agent_exe}")
        found = shutil.which("sandboxcatch_agent.exe") or shutil.which("sandboxcatch_agent")
        if found:
            return found
        raise CloudMirrorError(
            "未配置 SandboxCatch agent。请设置 cloudmirror.agent_exe 指向 "
            "sandboxcatch_agent.exe（或设置环境变量 SANDBOXCATCH_AGENT）。"
        )

    def _resolve_token_file(self) -> Path:
        candidates: list[Path] = []
        if self.token_file:
            candidates.append(Path(self.token_file))
        try:
            agent_dir = Path(self._resolve_agent()).parent
        except CloudMirrorError:
            agent_dir = None
        if agent_dir is not None:
            candidates.append(agent_dir / "data" / "token.txt")
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        raise CloudMirrorError(
            "未找到 SandboxCatch token 文件。请设置 cloudmirror.token_file 指向 "
            "vm-agent\\data\\token.txt（令牌只从文件读取，不写日志）。"
        )

    @staticmethod
    def _read_token(token_file: Path) -> str:
        try:
            token = token_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError as exc:
            raise CloudMirrorError(f"读取 token 文件失败：{exc}") from exc
        if not _TOKEN_RE.match(token):
            raise CloudMirrorError("token 文件内容不是 64 位十六进制令牌")
        return token

    def _scl_client(self, *, host: str | None = None,
                    port: int | None = None) -> SclClient:
        token = self._read_token(self._resolve_token_file())
        return SclClient(host or self.host, port or self.port, token,
                         timeout_s=min(120.0, max(10.0, self.timeout_s)))

    @property
    def _use_native(self) -> bool:
        return bool(self.native_scl) and self.transport != "cli"

    def _command(self, subcommand: str, *extra: str, auto: bool | None = None,
                 endpoint: bool = True, host: str | None = None,
                 port: int | None = None) -> list[str]:
        agent = self._resolve_agent()
        token_file = self._resolve_token_file()
        self._read_token(token_file)  # 只校验，不把令牌放进返回值/日志
        use_auto = self.discovery if auto is None else bool(auto)
        target_host = self.host if host is None else str(host)
        target_port = self.port if port is None else int(port)
        command = [agent, str(subcommand)]
        if use_auto:
            command.append("--auto")
        elif endpoint:
            command += ["--host", target_host, "--port", str(target_port)]
        command += ["--token-file", str(token_file)]
        command += [str(item) for item in extra]
        return command

    @staticmethod
    def _default_runner(command: list[str], timeout: float) -> subprocess.CompletedProcess:
        return subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, creationflags=_CREATE_NO_WINDOW, check=False,
        )

    def _run(self, command: list[str], timeout: float) -> subprocess.CompletedProcess:
        return self._runner(command, timeout)

    # ------------------------------------------------------------------ health
    def info(self, *, host: str | None = None, port: int | None = None,
             auto: bool | None = None) -> dict[str, Any]:
        """连接 agent 读身份信息；优先走原生 SCL/1，失败后回退 CLI。"""
        target_host = str(host or self.host)
        target_port = int(port or self.port)
        native_error = ""
        if self._use_native:
            skip_native = False
            if auto:
                discovery = self.discover()
                candidates = [item for item in discovery.get("agents") or []
                              if isinstance(item, dict) and item.get("verified")]
                if not discovery.get("ok") or not candidates:
                    native_error = discovery.get("error") or "未发现经过令牌验证的 agent"
                    skip_native = True
                    if self.transport == "scl":
                        return {"ok": False, "transport": "scl", "error": native_error,
                                "discovery": discovery}
                else:
                    target_host = str(candidates[0].get("host") or "")
                    target_port = int(candidates[0].get("port") or 47100)
            if not skip_native:
                try:
                    with self._scl_client(host=target_host, port=target_port) as scl:
                        info = scl.info()
                        peer = dict(scl.peer)
                    parsed: dict[str, Any] = {
                        "ok": True, "host": target_host, "port": target_port,
                        "agent": str(info.get("agent") or peer.get("server") or ""),
                        "version": str(info.get("version") or peer.get("version") or ""),
                        "protocol": info.get("protocol") or peer.get("protocol"),
                        "dynamic": "allowed" if info.get("allowDynamic") else "disabled",
                        "samples": info.get("samples", 0), "jobs": info.get("jobs", 0),
                        "cli": "present" if info.get("cliPresent") else "missing",
                        "transport": "scl", "peer": peer, "raw_info": info,
                    }
                    self._info_cache = parsed
                    return parsed
                except (SclError, CloudMirrorError, OSError) as exc:
                    native_error = str(exc)
                    if self.transport == "scl":
                        return {"ok": False, "transport": "scl", "error": native_error}
        try:
            command = self._command("info", auto=auto, host=host, port=port)
        except CloudMirrorError as exc:
            return {"ok": False, "error": str(exc)}
        target = f"{target_host}:{target_port}"
        try:
            proc = self._run(command, min(15.0, self.timeout_s))
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"连接 agent 超时（{target}）"}
        except OSError as exc:
            return {"ok": False, "error": f"启动 agent 失败：{exc}"}
        text = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0:
            return {"ok": False, "error": (text.strip() or f"agent 退出码 {proc.returncode}")[:2000]}
        parsed = {"ok": True, "raw": text.strip(), "transport": "cli",
                  "host": target_host, "port": target_port}
        for line in text.splitlines():
            key, _, value = line.partition(":")
            key = key.strip().lower()
            if key and value.strip() and key not in parsed:
                parsed[key] = value.strip()
        auto_line = text.splitlines()[0].strip() if text.strip() else ""
        if auto_line.lower().startswith("auto:") and "(" in auto_line and ")" in auto_line:
            parsed["auto_peer"] = auto_line[5:auto_line.rfind("(")].strip()
            endpoint = auto_line.rsplit("(", 1)[1].split(")", 1)[0].split(",")[0].strip()
            parsed["auto_endpoint"] = endpoint
        if native_error:
            parsed["native_error"] = native_error
        self._info_cache = parsed
        return parsed

    def discover(self, *, timeout_s: float = 6.0,
                 config: Any | None = None) -> dict[str, Any]:
        """SCL-D/1|2：发现同网段 agent，返回带 ``verified`` 的候选列表。"""
        native_error = ""
        if self._use_native:
            try:
                token = self._read_token(self._resolve_token_file())
                agents = discover_agents(token, timeout_s=timeout_s,
                                         discovery_port=self.discovery_port)
                return {"ok": True, "count": len(agents), "agents": agents,
                        "transport": "scl-d/2"}
            except (DiscoveryError, CloudMirrorError, OSError) as exc:
                native_error = str(exc)
                if self.transport == "scl":
                    return {"ok": False, "transport": "scl-d/2", "error": native_error}
        extra: list[str] = []
        if self.discovery_port != 47101:
            extra += ["--discovery-port", str(self.discovery_port)]
        try:
            command = self._command("discover", "--json", *extra, auto=False, endpoint=False)
        except CloudMirrorError as exc:
            return {"ok": False, "error": str(exc)}
        try:
            proc = self._run(command, max(2.0, float(timeout_s)))
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "发现超时：UDP 没有收到公告"}
        except OSError as exc:
            return {"ok": False, "error": f"启动 agent 失败：{exc}"}
        text = (proc.stdout or "").strip()
        if proc.returncode != 0:
            return {"ok": False, "error": ((proc.stderr or text).strip()
                                          or f"agent 退出码 {proc.returncode}")[:2000]}
        try:
            payload = json.loads(text or "{}")
        except json.JSONDecodeError as exc:
            return {"ok": False, "error": f"discover 输出不是 JSON：{exc}", "raw": text[:1000]}
        agents = payload.get("agents") if isinstance(payload, dict) else None
        if not isinstance(agents, list):
            return {"ok": False, "error": "discover 响应缺少 agents 列表", "raw": text[:1000]}
        result = {"ok": True, "count": len(agents), "agents": agents, "transport": "cli"}
        if native_error:
            result["native_error"] = native_error
        return result

    def connect(self, *, name: str = "", host: str = "", port: int = 0,
                auto: bool = False, save: bool = True,
                config: Any | None = None) -> dict[str, Any]:
        """一键连接：发现/验证 agent，可把 endpoint 写回 ``cloudmirror.host/port``。

        - 显式 ``host``：直接验证该 endpoint；
        - ``auto=True``：用原生发现/CLI ``--auto`` 建立连接；
        - 否则先 ``discover``，仅接受 ``verified=true`` 且名称匹配的候选。
        显式 endpoint 校验失败时回退到自动连接，并把 ``discovery`` 写回配置。
        """
        info: dict[str, Any] = {}
        agent: dict[str, Any] = {}
        target_host = str(host or "").strip()
        target_port = int(port or 0)
        discovery = self.discover() if not target_host and not auto else None
        if discovery is not None and not discovery.get("ok"):
            return {"ok": False, "error": discovery.get("error") or "discover 失败",
                    "discovery": discovery}
        if discovery is not None:
            candidates = [item for item in discovery.get("agents") or []
                          if isinstance(item, dict) and item.get("verified")]
            if name:
                wanted = name.lower()
                candidates = [item for item in candidates
                              if wanted in str(item.get("name") or "").lower()]
            if not candidates:
                return {"ok": False, "error": "未发现经过令牌验证的 SandboxCatch agent",
                        "discovery": discovery}
            agent = candidates[0]
            target_host = str(agent.get("host") or "").strip()
            target_port = int(agent.get("port") or 47100)
        if target_host or (agent and auto):
            info = self.info(host=target_host or None,
                             port=target_port or None, auto=False)
        elif auto:
            info = self.info(auto=True)
        else:
            info = self.info()
        if not info.get("ok"):
            # 显式 endpoint 不可达时，退化为 SCL-D/1 自动连接
            fallback = self.info(auto=True)
            if fallback.get("ok"):
                endpoint = str(fallback.get("auto_endpoint") or "")
                if endpoint and ":" in endpoint:
                    target_host, _, port_text = endpoint.rpartition(":")
                    try:
                        target_port = int(port_text)
                    except ValueError:
                        target_port = 0
                info = fallback
                agent = agent or {"name": fallback.get("auto_peer") or "SandboxCatch",
                                  "verified": True}
            else:
                return {"ok": False, "error": info.get("error") or "连接失败",
                        "discovery": discovery, "info": info}
        auto_endpoint = str(info.get("auto_endpoint") or "")
        if info.get("transport") == "scl" and not target_host:
            target_host = str(info.get("host") or "")
            try:
                target_port = int(info.get("port") or 0)
            except (TypeError, ValueError):
                target_port = 0
        if not target_host and auto_endpoint and ":" in auto_endpoint:
            host_part, _, port_part = auto_endpoint.rpartition(":")
            try:
                port_number = int(port_part)
            except ValueError:
                port_number = 0
            if host_part and 1 <= port_number <= 65535:
                target_host, target_port = host_part, port_number
        saved = False
        if save:
            saved = self._save_connection(target_host, target_port,
                                          discovery=not bool(target_host),
                                          config=config)
        return {"ok": True, "host": target_host or self.host,
                "port": target_port or self.port, "agent": agent, "info": info,
                "saved": saved, "discovery": discovery}

    def _save_connection(self, host: str, port: int, *, discovery: bool,
                         config: Any | None = None) -> bool:
        try:
            save_cloudmirror_connection(host, port, discovery=discovery, config=config)
            return True
        except (CloudMirrorError, OSError, ValueError):
            return False

    def status(self) -> dict[str, Any]:
        info = self._info_cache or self.info()
        return info

    # ------------------------------------------------------------------ analyze
    def _scan_native(self, target: Path, *, run_dynamic: bool, duration: float,
                     out: Path, limit: float, started: float,
                     on_job: Callable[[str], None] | None = None) -> CloudMirrorResult:
        """直接说 SCL/1：上传 → job.start → 轮询 → 下载报告/衍生物。"""
        mode = "dynamic" if run_dynamic else "static"
        client = self._scl_client()
        try:
            client.connect()
            upload = client.upload_sample(target)
            sample_id = str(upload.get("id") or "")
            if not sample_id:
                raise SclError("agent 未返回 sampleId", code="protocol")
            job = client.start_job(sample_id, mode=mode, duration=int(duration))
            job_id = str(job.get("id") or "")
            if not job_id:
                raise SclError("agent 未返回 job id", code="protocol")
            if on_job is not None:
                try:
                    on_job(job_id)
                except Exception:  # noqa: BLE001 - 进度回调失败不影响扫描
                    pass
        except Exception:
            client.close()
            raise
        result = CloudMirrorResult(status="incomplete", mode=mode, transport="scl",
                                   job_id=job_id, sample_id=sample_id,
                                   elapsed_ms=(time.perf_counter() - started) * 1000)
        try:
            done = client.wait_job(job_id, timeout_s=limit)
            status = str(done.get("status") or "")
            if status != "completed":
                result.status = "error" if status in ("failed", "cancelled", "interrupted") else "incomplete"
                result.error = str(done.get("error") or f"agent job 状态：{status or 'unknown'}")
                return result
            report_path = client.fetch_report(job_id, "json", out / f"{job_id}.json")
            result.report_json = str(report_path)
            try:
                html_path = client.fetch_report(job_id, "html", out / f"{job_id}.html")
                result.report_html = str(html_path)
            except SclError:
                pass
            try:
                report = json.loads(report_path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError) as exc:
                result.status = "incomplete"
                result.error = f"读取沙箱报告失败：{exc}"
                return result
            if not isinstance(report, dict):
                result.status = "incomplete"
                result.error = "沙箱报告不是 JSON 对象"
                return result
            result = self._map_report(result, report, dynamic=run_dynamic,
                                      apply_derivatives=False)
            if self.download_derivatives:
                try:
                    self._download_derivatives(result, client)
                except Exception as exc:  # noqa: BLE001 - 衍生物阶段失败不影响沙箱结论
                    result.note = (result.note + "；" if result.note else "") + \
                        f"衍生物下载阶段失败：{exc}"
            result.artifact_summary = self._summarize_artifacts(result)
            self._apply_derivative_evidence(result)
            result.elapsed_ms = (time.perf_counter() - started) * 1000
            return result
        except SclError as exc:
            if exc.code == "timeout":
                result.status = "incomplete"
                result.error = f"云镜 Pro 超时（{limit:.0f}s）"
            else:
                result.status = "incomplete"
                result.error = f"SCL 通信失败：{exc}"
            result.elapsed_ms = (time.perf_counter() - started) * 1000
            return result
        finally:
            client.close()

    def _download_derivatives_for_result(self, result: CloudMirrorResult) -> None:
        try:
            with self._scl_client() as client:
                self._download_derivatives(result, client)
        except Exception as exc:  # noqa: BLE001 - 只影响衍生物增强，不否定报告结论
            result.note = (result.note + "；" if result.note else "") + f"衍生物下载失败：{exc}"
        result.artifact_summary = self._summarize_artifacts(result)
        self._apply_derivative_evidence(result)

    def _download_derivatives(self, result: CloudMirrorResult, client: SclClient) -> None:
        """通过 SCL job.artifact.* 拉回 VM 内的衍生物字节，再交给本地引擎。"""
        if not self.download_derivatives or not result.job_id:
            return
        if result.status != "completed":
            return
        try:
            listed = client.list_artifacts(result.job_id)
        except SclError as exc:
            result.note = (result.note + "；" if result.note else "") + f"衍生物清单不可用：{exc}"
            return
        folder = Path(result.report_json).parent / f"{result.job_id}_artifacts"
        by_sha: dict[str, dict[str, Any]] = {}
        by_name: dict[str, dict[str, Any]] = {}
        for artifact in result.artifacts:
            sha = str(artifact.get("sha256") or "").lower()
            name = str(artifact.get("name") or "").lower()
            if sha:
                by_sha.setdefault(sha, artifact)
            if name:
                by_name.setdefault(name, artifact)
        downloaded = 0
        total = 0
        for item in listed:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("kind") or "").lower()
            if kind not in ("derivative", "dropped", "file"):
                continue
            sha = str(item.get("sha256") or "").lower()
            if len(sha) != 64:
                continue
            target = by_sha.get(sha)
            if target is None:
                candidate = by_name.get(str(item.get("name") or "").lower())
                # 只有报告条目本来就没有哈希时才允许按名字兜底，避免同名不同内容串线。
                if candidate is not None and not candidate.get("sha256"):
                    target = candidate
            if target is None:
                target = self._artifact_entry({
                    "name": item.get("name") or "",
                    "sha256": sha,
                    "size": item.get("size"),
                }, source="artifact")
                if target is None:
                    continue
                result.artifacts.append(target)
                by_sha.setdefault(sha, target)
                if target.get("name"):
                    by_name.setdefault(str(target["name"]).lower(), target)
            local = target.get("local") or {}
            if local.get("available") and not local.get("downloaded"):
                continue  # 同机路径已能做本地复核，无需再拉字节
            if downloaded >= self.artifact_max_files:
                break
            try:
                size = int(item.get("size") or 0)
            except (TypeError, ValueError):
                size = 0
            if size <= 0 or size > self.artifact_max_bytes:
                continue
            if total + size > self.artifact_max_bytes:
                break
            safe = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(str(item.get("name") or "")).name)[:120]
            if not safe:
                safe = f"artifact_{downloaded}"
            target_path = folder / f"{downloaded}_{safe}"
            try:
                client.fetch_artifact(result.job_id, str(item.get("id") or ""), target_path)
            except (SclError, OSError) as exc:
                result.note = (result.note + "；" if result.note else "") + f"衍生物下载失败：{exc}"
                continue
            target["local"] = {"available": True, "path": str(target_path), "size": size,
                               "sha256": sha, "reason": "", "downloaded": True}
            target["analysis"] = {}
            downloaded += 1
            total += size
        if downloaded:
            if result.note:
                result.note += "；"
            result.note += f"已从 agent 拉回 {downloaded} 个衍生物（{total} B）"
            self._analyze_local_artifacts(result)

    # ------------------------------------------------------------------ analyze
    def scan_file(self, path: str | Path, *, dynamic: bool | None = None,
                  duration_s: float | None = None, out_dir: str | Path | None = None,
                  timeout_s: float | None = None,
                  on_job: Callable[[str], None] | None = None) -> CloudMirrorResult:
        started = time.perf_counter()
        target = Path(path).expanduser()
        if not target.is_file():
            return CloudMirrorResult(status="error", error=f"文件不存在或不是普通文件：{target}",
                                     elapsed_ms=(time.perf_counter() - started) * 1000)
        run_dynamic = (self.mode == "dynamic") if dynamic is None else bool(dynamic)
        if run_dynamic and not self.allow_dynamic:
            return CloudMirrorResult(
                status="denied", mode="dynamic",
                error="动态执行未启用（cloudmirror.allow_dynamic=false）；默认只允许静态分析。",
                elapsed_ms=(time.perf_counter() - started) * 1000)
        duration = self.duration_s if run_dynamic else 0.0
        if duration_s is not None:
            duration = max(0.0, float(duration_s))
        out = Path(out_dir) if out_dir else self.out_dir
        try:
            out.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return CloudMirrorResult(status="error", error=f"无法创建输出目录：{exc}",
                                     elapsed_ms=(time.perf_counter() - started) * 1000)
        limit = float(timeout_s) if timeout_s is not None else self.timeout_s
        if run_dynamic:
            limit = max(limit, duration + 60.0)
        native_error = ""
        if self._use_native:
            try:
                return self._scan_native(target, run_dynamic=run_dynamic, duration=duration,
                                         out=out, limit=limit, started=started,
                                         on_job=on_job)
            except (SclError, CloudMirrorError, OSError) as exc:
                native_error = str(exc)
                if self.transport == "scl":
                    return CloudMirrorResult(
                        status="unavailable", mode="dynamic" if run_dynamic else "static",
                        transport="scl", error=f"SCL 连接/分析失败：{native_error}",
                        elapsed_ms=(time.perf_counter() - started) * 1000)
        extra = ["--file", str(target.resolve()), "--out", str(out.resolve())]
        if run_dynamic:
            extra += ["--dynamic", "--duration", str(int(duration))]
        try:
            command = self._command("scan", *extra)
        except CloudMirrorError as exc:
            return CloudMirrorResult(status="unavailable", mode="dynamic" if run_dynamic else "static",
                                     error=str(exc),
                                     elapsed_ms=(time.perf_counter() - started) * 1000)
        report_path = ""
        stdout = ""
        stderr = ""
        try:
            proc = self._run(command, limit)
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            returncode = proc.returncode
        except subprocess.TimeoutExpired:
            return CloudMirrorResult(status="incomplete", mode="dynamic" if run_dynamic else "static",
                                     error=f"云镜 Pro 超时（{limit:.0f}s）",
                                     elapsed_ms=(time.perf_counter() - started) * 1000)
        except OSError as exc:
            return CloudMirrorResult(status="unavailable", error=f"启动 agent 失败：{exc}",
                                     elapsed_ms=(time.perf_counter() - started) * 1000)

        job_match = _JOB_RE.search(stdout)
        job_id = job_match.group(1) if job_match else ""
        report_match = _REPORT_JSON_RE.search(stdout)
        if report_match:
            report_path = report_match.group(1).strip()
        if not report_path and job_id:
            candidate = out / f"{job_id}.json"
            if candidate.is_file():
                report_path = str(candidate)
        upload = _UPLOAD_RE.search(stdout)
        sample_id = upload.group(1) if upload else ""
        if on_job is not None and job_id:
            try:
                on_job(job_id)
            except Exception:  # noqa: BLE001 - 进度回调失败不影响扫描
                pass
        result = CloudMirrorResult(
            status="incomplete", mode="dynamic" if run_dynamic else "static",
            job_id=job_id, sample_id=sample_id,
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )
        if returncode != 0:
            result.status = "error"
            result.error = (stderr.strip() or stdout.strip()
                            or f"agent 退出码 {returncode}")[-2000:]
            return result
        if not report_path or not Path(report_path).is_file():
            result.status = "incomplete"
            result.error = "agent 未返回 JSON 报告（stdout 中找不到 report json 行）"
            return result
        result.report_json = str(report_path)
        html = out / f"{job_id}.html" if job_id else None
        if html is not None and html.is_file():
            result.report_html = str(html)
        try:
            report = json.loads(Path(report_path).read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError) as exc:
            result.status = "incomplete"
            result.error = f"读取沙箱报告失败：{exc}"
            return result
        if not isinstance(report, dict):
            result.status = "incomplete"
            result.error = "沙箱报告不是 JSON 对象"
            return result
        result = self._map_report(result, report, dynamic=run_dynamic,
                                  apply_derivatives=False)
        result.transport = "cli"
        if native_error:
            result.note = f"SCL 失败，已回退 CLI：{native_error}"
        if (self._use_native and self.download_derivatives
                and result.status == "completed" and result.job_id):
            self._download_derivatives_for_result(result)
        else:
            result.artifact_summary = self._summarize_artifacts(result)
            self._apply_derivative_evidence(result)
        result.elapsed_ms = (time.perf_counter() - started) * 1000
        return result

    # ------------------------------------------------------------------ mapping
    def _map_report(self, result: CloudMirrorResult, report: dict[str, Any],
                    *, dynamic: bool, apply_derivatives: bool = True) -> CloudMirrorResult:
        risk = report.get("risk") if isinstance(report.get("risk"), dict) else {}
        capture = report.get("capture") if isinstance(report.get("capture"), dict) else {}
        sample = report.get("sample") if isinstance(report.get("sample"), dict) else {}
        ioc = report.get("ioc") if isinstance(report.get("ioc"), dict) else {}
        total = float(risk.get("totalRisk") or 0.0)
        level = str(risk.get("riskLevel") or "UNKNOWN").upper()
        mode = str(capture.get("mode") or ("dynamic" if dynamic else "static"))
        outcome = str(capture.get("outcome") or "")
        complete = outcome == "complete" and capture.get("complete") is not False
        result.status = "completed" if complete else "incomplete"
        result.mode = mode
        result.total_risk = total
        result.risk_score = min(1.0, max(0.0, total / 100.0))
        result.risk_level = level
        result.capture = {
            "mode": mode,
            "outcome": outcome,
            "complete": bool(complete),
            "sampleExecuted": bool(capture.get("sampleExecuted", False)),
            "fullCoverageGuaranteed": bool(capture.get("fullCoverageGuaranteed", False)),
            "accuracyMeasured": bool(capture.get("accuracyMeasured", False)),
            "retainedEventCount": int(capture.get("retainedEventCount") or 0),
            "droppedEvents": int(capture.get("droppedEvents") or 0),
        }
        result.sample = {
            "fileName": str(sample.get("fileName") or ""),
            "size": sample.get("size"),
            "sha256": str(sample.get("sha256") or ""),
            "md5": str(sample.get("md5") or ""),
            "signatureStatus": str(sample.get("signatureStatus") or ""),
            "arch": str(sample.get("arch") or ""),
            "compileTime": str(sample.get("compileTime") or ""),
            "suspiciousFeatures": sample.get("suspiciousFeatures"),
        }
        behaviors: list[dict[str, Any]] = []
        for factor in risk.get("factors") or []:
            if not isinstance(factor, dict):
                continue
            behaviors.append({
                "source": "risk-factor",
                "category": str(factor.get("dimension") or ""),
                "score": factor.get("score"),
                "detail": str(factor.get("reason") or ""),
            })
        for event in report.get("events") or []:
            if not isinstance(event, dict):
                continue
            behaviors.append({
                "source": "event",
                "category": str(event.get("kind") or event.get("category") or ""),
                "score": event.get("risk"),
                "detail": str(event.get("title") or event.get("detail") or ""),
                "pid": event.get("pid"),
                "evidenceClass": str(event.get("evidenceClass") or ""),
                "operationOutcome": str(event.get("operationOutcome") or ""),
            })
        for label in report.get("yaraLabels") or []:
            behaviors.append({"source": "yara", "category": "yara", "detail": str(label)})
        for label in report.get("sigmaLabels") or []:
            behaviors.append({"source": "sigma", "category": "sigma", "detail": str(label)})
        result.behaviors = behaviors[:300]
        iocs: list[dict[str, Any]] = []
        for key, values in ioc.items():
            if key == "interpretation" or not isinstance(values, list):
                continue
            for value in values[:60]:
                iocs.append({"type": str(key), "value": str(value)})
        result.iocs = iocs[:300]
        result.mitre = [str(item) for item in report.get("mitre") or []][:100]
        result.artifacts = self._collect_artifacts(report, ioc)
        result.processes = self._collect_processes(report)
        for artifact in result.artifacts:
            artifact["intel"] = self._hash_intel(artifact.get("sha256") or "")
        if result.status == "completed":
            self._analyze_local_artifacts(result)
        result.artifact_summary = self._summarize_artifacts(result)
        sample_executed = bool(capture.get("sampleExecuted", False))
        result.verdict = _derive_verdict(total, level,
                                         dynamic=bool(dynamic and sample_executed),
                                         allow_malicious=self.allow_malicious)
        if result.status != "completed":
            result.verdict = "unknown"
            result.error = result.error or f"沙箱采集未完成（outcome={outcome or 'missing'}）"
        result.cloud_risk_score = result.risk_score
        if apply_derivatives:
            self._apply_derivative_evidence(result)
        result.behaviors = result.behaviors[:300]
        result.iocs = result.iocs[:300]
        return result

    # --------------------------------------------------------- derivatives
    def _artifact_entry(self, item: dict[str, Any], *, source: str) -> dict[str, Any] | None:
        """把报告里的落地文件记录规范化；字段缺失时保留空值，不猜内容。"""
        if not isinstance(item, dict):
            return None
        path = _text_value(item.get("path") or item.get("filePath") or "").strip()
        name = _text_value(item.get("name") or item.get("fileName") or "").strip()
        if not name:
            name = _basename(path)
        sha256 = _text_value(item.get("sha256") or "").strip().lower()
        md5 = _text_value(item.get("md5") or "").strip().lower()
        size_bytes = _parse_size(item.get("size") if item.get("size") is not None
                                 else item.get("sizeBytes"))
        type_hint = _text_value(item.get("typeHint") or item.get("type") or "").strip().lower()
        suffix = os.path.splitext(name)[1].lower()
        executable = bool(item.get("executableExtensionHint")) or bool(item.get("isExecutable"))
        if suffix in _EXECUTABLE_SUFFIXES:
            executable = True
        if not type_hint and suffix:
            type_hint = suffix.lstrip(".")
        if not path and not name and not sha256:
            return None
        return {
            "source": source,
            "name": name,
            "path": path,
            "type": type_hint,
            "size": size_bytes,
            "size_text": _text_value(item.get("size") or ""),
            "md5": md5,
            "sha256": sha256,
            "hash_status": _text_value(item.get("hashStatus") or ""),
            "executable": executable,
            "path_matched_process": bool(item.get("pathMatchedProcess")),
            "execution_confirmed": bool(item.get("executionConfirmed")),
            "modified": bool(item.get("modifiedObservation")),
            "owner": _text_value(item.get("owner") or ""),
            "evidence_class": _text_value(item.get("evidenceClass") or ""),
            "first_seen": _text_value(item.get("firstObservedLocal") or ""),
            "intel": {"status": "unhashed", "note": ""},
            "local": {"available": False, "reason": "未检查"},
            "analysis": {},
        }

    def _collect_artifacts(self, report: dict[str, Any],
                           ioc: dict[str, Any]) -> list[dict[str, Any]]:
        """合并 fileSnapshots（新）、fileDrops（旧）、artifacts 与 ioc.files。"""
        collected: list[dict[str, Any]] = []
        seen: dict[str, dict[str, Any]] = {}

        def add(item: dict[str, Any], source: str) -> None:
            entry = self._artifact_entry(item, source=source)
            if entry is None:
                return
            key = (entry["path"] or "").lower() or entry["sha256"] or entry["name"].lower()
            existing = seen.get(key)
            if existing is None:
                seen[key] = entry
                collected.append(entry)
                return
            for field_name in ("name", "path", "type", "md5", "sha256", "hash_status",
                               "owner", "evidence_class", "first_seen", "size_text"):
                if not existing.get(field_name) and entry.get(field_name):
                    existing[field_name] = entry[field_name]
            if existing.get("size") is None and entry.get("size") is not None:
                existing["size"] = entry["size"]
            for flag in ("executable", "path_matched_process", "execution_confirmed", "modified"):
                existing[flag] = bool(existing.get(flag) or entry.get(flag))
            if existing.get("source") == "ioc-file" and entry.get("source") != "ioc-file":
                existing["source"] = entry["source"]

        for key in ("fileSnapshots", "fileDrops", "derivatives", "artifacts"):
            values = report.get(key)
            if not isinstance(values, list):
                continue
            for item in values:
                if isinstance(item, dict):
                    add(item, source=key)
        files = ioc.get("files") if isinstance(ioc.get("files"), list) else []
        for value in files:
            text = _text_value(value).strip()
            if text:
                add({"path": text}, source="ioc-file")
        return collected[:100]

    def _collect_processes(self, report: dict[str, Any]) -> list[dict[str, Any]]:
        """从 process 事件整理进程记录；只收录有 PID 的记录。"""
        processes: list[dict[str, Any]] = []
        seen: set[tuple[int, str]] = set()
        for event in report.get("events") or []:
            if not isinstance(event, dict):
                continue
            kind = _text_value(event.get("kind") or "").strip().lower()
            if kind not in _PROCESS_KINDS and "进程" not in kind:
                continue
            try:
                pid = int(event.get("pid") or 0)
            except (TypeError, ValueError):
                pid = 0
            if pid <= 0:
                continue
            title = _text_value(event.get("title") or "")
            key = (pid, title)
            if key in seen:
                continue
            seen.add(key)
            try:
                ppid = int(event.get("ppid") or 0)
            except (TypeError, ValueError):
                ppid = 0
            try:
                risk = int(event.get("risk") or 0)
            except (TypeError, ValueError):
                risk = 0
            processes.append({
                "pid": pid,
                "ppid": ppid,
                "title": title,
                "detail": _text_value(event.get("detail") or ""),
                "risk": risk,
                "observed_at": _text_value(event.get("observedAtLocal") or ""),
                "evidence_class": _text_value(event.get("evidenceClass") or ""),
                "operation_outcome": _text_value(event.get("operationOutcome") or ""),
            })
            if len(processes) >= 100:
                break
        return processes

    def _hash_intel(self, digest: str) -> dict[str, Any]:
        """用 DreamAV 本地哈希名单判断衍生物哈希；只做只读查询。"""
        text = str(digest or "").strip().lower()
        if len(text) != 64:
            return {"status": "unhashed", "note": "报告没有完整 SHA-256"}
        if self._hash_lookup is not None:
            try:
                status = str(self._hash_lookup(text) or "unknown").lower()
            except Exception:  # noqa: BLE001 - 情报查询失败不阻断报告
                status = "unknown"
            if status not in ("blacklisted", "whitelisted", "unknown"):
                status = "unknown"
            return {"status": status, "note": "外部哈希查询"}
        if self._hash_filter is None:
            try:
                from ..rules.hashes import HashFilter

                cfg = self.config or load_config()
                self._hash_filter = HashFilter.from_files(cfg.blacklist_path,
                                                          cfg.whitelist_path)
            except Exception:  # noqa: BLE001 - 名单不可用时退化为未知
                self._hash_filter = False
        if self._hash_filter:
            if self._hash_filter.is_blacklisted(text):
                return {"status": "blacklisted", "note": "DreamAV 哈希黑名单"}
            if self._hash_filter.is_whitelisted(text):
                return {"status": "whitelisted", "note": "DreamAV 哈希白名单"}
            return {"status": "unknown", "note": "DreamAV 哈希名单未命中"}
        return {"status": "unknown", "note": "哈希名单不可用"}

    def _get_scanner(self) -> Callable[[str], Any]:
        if self._scanner is not None:
            return self._scanner
        if self._engine is None:
            from ..scan.engine import ScanEngine

            cfg = self.config or load_config()
            engines = list(self.derivative_engines) or [
                "tree", "hashes", "yara", "modern", "scripts"]
            self._engine = ScanEngine(cfg, engines=engines)
        return self._engine.scan_file

    @staticmethod
    def _scan_to_dict(scan: Any, fallback_sha: str) -> dict[str, Any]:
        verdict = getattr(scan, "verdict", "unknown")
        verdict = getattr(verdict, "value", verdict)
        try:
            score = float(getattr(scan, "score", 0.0) or 0.0)
        except (TypeError, ValueError):
            score = 0.0
        reasons: list[str] = []
        for item in list(getattr(scan, "reasons", []) or [])[:6]:
            if isinstance(item, dict):
                text = str(item.get("reason") or item.get("detail") or item.get("message") or "")
            else:
                text = str(item)
            if text:
                reasons.append(text)
        return {
            "verdict": str(verdict or "unknown").lower(),
            "score": round(score, 4),
            "reasons": reasons,
            "sha256": str(getattr(scan, "sha256", "") or fallback_sha),
            "error": "",
        }

    @staticmethod
    def _inspect_local(artifact: dict[str, Any]) -> None:
        """只判断报告路径在本机是否可读、大小是否吻合；不执行文件。"""
        # 已从 agent 拉回的字节优先用它自己的本地路径；否则才看报告里的原路径。
        previous = artifact.get("local") if isinstance(artifact.get("local"), dict) else {}
        downloaded = bool(previous.get("downloaded"))
        path_text = str(previous.get("path") if downloaded else artifact.get("path") or "")
        if not path_text:
            artifact["local"] = {"available": False, "reason": "报告未提供落地路径",
                                 "downloaded": downloaded}
            return
        # 报告路径是不可信输入：不主动访问 UNC/网络路径，避免触发 SMB 认证或长时间阻塞。
        if not downloaded and (path_text.startswith("\\\\") or path_text.startswith("//")):
            artifact["local"] = {"available": False, "reason": "网络/UNC 路径不本地复核",
                                 "downloaded": downloaded}
            return
        path = Path(path_text)
        try:
            if path.is_symlink() or not path.is_file():
                artifact["local"] = {"available": False,
                                     "reason": "本机不可访问（可能是 VM 内路径）",
                                     "downloaded": downloaded}
                return
            size = int(path.stat().st_size)
        except OSError as exc:
            artifact["local"] = {"available": False, "reason": f"读取失败：{exc}",
                                 "downloaded": downloaded}
            return
        reported = artifact.get("size")
        if isinstance(reported, int) and reported >= 0 and reported != size:
            artifact["local"] = {"available": False,
                                 "reason": f"大小与报告不符（报告 {reported} B，本机 {size} B）",
                                 "downloaded": downloaded}
            return
        artifact["local"] = {"available": True, "path": str(path), "size": size,
                             "sha256": "", "reason": "", "downloaded": downloaded}

    def _analyze_local_artifacts(self, result: CloudMirrorResult) -> None:
        analyzed = 0
        sample_sha = str(result.sample.get("sha256") or "").lower()
        for artifact in result.artifacts:
            if artifact.get("analysis"):
                continue
            self._inspect_local(artifact)
            local = artifact.get("local") or {}
            if not local.get("available"):
                continue
            if local.get("reason"):
                continue
            if not self.derivative_scan:
                local["reason"] = "未启用衍生物本地复核（cloudmirror.derivative_scan=false）"
                continue
            if analyzed >= self.derivative_max_files:
                local["reason"] = f"达到本地复核上限（{self.derivative_max_files} 个）"
                continue
            if int(local.get("size") or 0) > self.derivative_max_bytes:
                local["reason"] = f"超过本地复核上限（{self.derivative_max_bytes} B）"
                continue
            sha = str(artifact.get("sha256") or "").lower()
            if sample_sha and sha and sha == sample_sha:
                local["reason"] = "与主样本相同，跳过"
                continue
            actual = _sha256_file(Path(str(local["path"])), self.derivative_max_bytes)
            if sha and actual and actual != sha:
                local["reason"] = "SHA-256 与报告不符"
                continue
            if sha and not actual:
                local["reason"] = "无法计算整文件 SHA-256"
                continue
            local["sha256"] = actual or sha
            try:
                scanner = self._get_scanner()
            except Exception as exc:  # noqa: BLE001 - 引擎不可用不影响沙箱结论
                local["reason"] = f"本地引擎不可用：{exc}"
                continue
            started = time.perf_counter()
            try:
                scan = scanner(str(local["path"]))
            except Exception as exc:  # noqa: BLE001 - 单文件失败不阻断其余衍生物
                artifact["analysis"] = {"verdict": "error", "score": 0.0,
                                        "reasons": [], "error": str(exc),
                                        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1)}
                local["reason"] = f"本地复核失败：{exc}"
                analyzed += 1
                continue
            artifact["analysis"] = self._scan_to_dict(scan, str(local.get("sha256") or ""))
            artifact["analysis"]["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
            analyzed += 1

    @staticmethod
    def _summarize_artifacts(result: CloudMirrorResult) -> dict[str, Any]:
        types = Counter(str(item.get("type") or "unknown").lower() for item in result.artifacts)
        intel = Counter(str((item.get("intel") or {}).get("status") or "unknown")
                        for item in result.artifacts)
        verdicts = Counter()
        local_files = 0
        analyzed = 0
        for item in result.artifacts:
            local = item.get("local") or {}
            if local.get("available"):
                local_files += 1
            analysis = item.get("analysis") or {}
            verdict = str(analysis.get("verdict") or "").lower()
            if verdict:
                verdicts[verdict] += 1
                if verdict != "error":
                    analyzed += 1
        return {
            "count": len(result.artifacts),
            "executable": sum(1 for item in result.artifacts if item.get("executable")),
            "path_matched_process": sum(1 for item in result.artifacts
                                        if item.get("path_matched_process")),
            "execution_confirmed": sum(1 for item in result.artifacts
                                       if item.get("execution_confirmed")),
            "local_files": local_files,
            "downloaded": sum(1 for item in result.artifacts
                              if (item.get("local") or {}).get("downloaded")),
            "analyzed": analyzed,
            "verdicts": dict(verdicts),
            "intel": dict(intel),
            "types": dict(types),
            "processes": len(result.processes),
        }

    def _apply_derivative_evidence(self, result: CloudMirrorResult) -> None:
        """把衍生物的哈希情报/本地复核折算成父样本的风险证据。

        保守策略：黑名单或本地恶意复核只把结论抬到 suspicious；只有
        ``allow_malicious=True`` 时才允许升到 malicious。单个衍生物的
        ``recommended_action`` 仍然独立给出 block/review。
        """
        risk = 0.0
        strong = False
        result.behaviors = [item for item in result.behaviors
                            if item.get("source") != "derivative"]
        result.risk_score = float(result.cloud_risk_score or 0.0)
        for artifact in result.artifacts:
            intel = str((artifact.get("intel") or {}).get("status") or "")
            analysis = artifact.get("analysis") or {}
            verdict = str(analysis.get("verdict") or "").lower()
            name = str(artifact.get("name") or artifact.get("path") or "(未命名)")
            source = ""
            detail = ""
            if intel == "blacklisted":
                source = "hash-blacklist"
                detail = f"{name} 的 SHA-256 命中 DreamAV 黑名单"
                risk = max(risk, 0.99)
                strong = True
                artifact["recommended_action"] = "block"
            elif verdict == "malicious":
                score = float(analysis.get("score") or 0.0)
                source = "local-scan"
                detail = f"{name} 本地复核为 malicious（{score:.2f}）"
                risk = max(risk, 0.95)
                strong = True
                artifact["recommended_action"] = "block"
            elif verdict == "suspicious":
                score = float(analysis.get("score") or 0.0)
                source = "local-scan"
                detail = f"{name} 本地复核为 suspicious（{score:.2f}）"
                risk = max(risk, 0.5)
                artifact["recommended_action"] = "review"
            else:
                if intel == "whitelisted":
                    artifact["recommended_action"] = "none"
                continue
            result.behaviors.append({
                "source": "derivative",
                "category": source,
                "detail": detail,
                "score": round(risk * 100),
                "artifact": name,
            })
        result.derivative_risk_score = risk
        result.derivative_risk_level = (
            "CRITICAL" if risk >= 0.9 else "HIGH" if risk >= 0.7
            else "MEDIUM" if risk >= 0.35 else "LOW" if risk > 0 else "NONE")
        if risk <= 0 or result.status != "completed":
            return
        result.risk_score = max(result.risk_score, risk)
        if strong and self.allow_malicious:
            result.verdict = "malicious"
        elif strong and result.verdict in ("clean", "unknown", ""):
            result.verdict = "suspicious"
        elif risk >= 0.35 and result.verdict == "clean":
            # 本地复核为可疑的衍生物也至少把父样本从 clean 抬到 suspicious。
            result.verdict = "suspicious"

    def fetch_report(self, job_id: str, *, fmt: str = "json",
                     out_dir: str | Path | None = None,
                     timeout_s: float | None = None) -> dict[str, Any]:
        fmt = "html" if str(fmt).lower() == "html" else "json"
        out = Path(out_dir) if out_dir else self.out_dir
        out.mkdir(parents=True, exist_ok=True)
        target = out / f"{job_id}.{fmt}"
        native_error = ""
        if self._use_native:
            try:
                with self._scl_client() as client:
                    saved = client.fetch_report(job_id, fmt, target)
                return {"ok": True, "path": str(saved), "output": "",
                        "transport": "scl"}
            except (SclError, CloudMirrorError, OSError) as exc:
                native_error = str(exc)
                if self.transport == "scl":
                    return {"ok": False, "error": native_error, "transport": "scl"}
        try:
            command = self._command("report", "--job", str(job_id), "--format", fmt,
                                    "--out", str(target.resolve()))
        except CloudMirrorError as exc:
            return {"ok": False, "error": str(exc)}
        try:
            proc = self._run(command, float(timeout_s or self.timeout_s))
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "拉取报告超时"}
        except OSError as exc:
            return {"ok": False, "error": f"启动 agent 失败：{exc}"}
        text = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0:
            return {"ok": False, "error": text.strip()[-2000:] or f"退出码 {proc.returncode}"}
        result = {"ok": True, "path": str(target) if target.is_file() else "",
                  "output": text.strip(), "transport": "cli"}
        if native_error:
            result["native_error"] = native_error
        return result

    def cancel(self, job_id: str) -> dict[str, Any]:
        native_error = ""
        if self._use_native:
            try:
                with self._scl_client() as client:
                    payload = client.cancel_job(job_id)
                return {"ok": True, "output": "", "error": "",
                        "transport": "scl", "result": payload}
            except (SclError, CloudMirrorError, OSError) as exc:
                native_error = str(exc)
                if self.transport == "scl":
                    return {"ok": False, "error": native_error, "transport": "scl"}
        try:
            command = self._command("cancel", "--job", str(job_id))
        except CloudMirrorError as exc:
            return {"ok": False, "error": str(exc)}
        try:
            proc = self._run(command, min(30.0, self.timeout_s))
        except (subprocess.TimeoutExpired, OSError) as exc:
            return {"ok": False, "error": str(exc)}
        text = (proc.stdout or "") + (proc.stderr or "")
        result = {"ok": proc.returncode == 0, "output": text.strip(),
                  "error": "" if proc.returncode == 0 else text.strip(),
                  "transport": "cli"}
        if native_error:
            result["native_error"] = native_error
        return result


def save_cloudmirror_connection(host: str = "", port: int = 0, *, discovery: bool = False,
                                config: Any | None = None) -> dict[str, Any]:
    """把一键连接的 endpoint 写回项目 config.json。

    ``discovery=True`` 时只打开 SCL-D/1 自动连接，不写 host/port。
    """
    cfg = config or load_config()
    section = cfg.data.setdefault("cloudmirror", {})
    if discovery:
        section["discovery"] = True
    else:
        host = str(host or "").strip()
        port = int(port or 0)
        if not host or not 1 <= port <= 65535:
            raise CloudMirrorError("host/port 无效，拒绝写入配置")
        section["discovery"] = False
        section["host"] = host
        section["port"] = port
    cfg.save()
    return {"ok": True, "host": str(section.get("host") or ""),
            "port": int(section.get("port") or 0),
            "discovery": bool(section.get("discovery", False))}


def load_cloudmirror(config: Any | None = None) -> CloudMirrorClient:
    return CloudMirrorClient.from_config(config)
