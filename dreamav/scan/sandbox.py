"""沙箱动态分析客户端：DreamAV 与外部沙箱（SandboxCatch 等）之间的唯一入口。

设计原则（安全第一）：
1. **只发路径，不在这里执行样本**。沙箱负责隔离执行；DreamAV 永远不在本机运行样本。
2. **fail-closed**：沙箱不可达、超时、返回格式错误 → ``status="incomplete"``，
   绝不把「没跑出来」当成「干净」。调用方据 status 决定是否采信分数。
3. **单调**：沙箱只能提高可疑度，不能把已经判恶的样本洗白；默认最高只抬到「可疑」，
   除非配置 ``sandbox.allow_malicious=true`` 且有其它引擎证据（由 engine 决定）。
4. **可审计**：结果里保留 sandbox 名称/版本/镜像/规则集/耗时，缓存 namespace 会带上它们。

协议（与沙箱开发对齐，详见 docs/SANDBOX_CONTRACT.md）：

    POST {endpoint}/v1/submit
      {"path": "...", "sha256": "...", "timeout_s": 90,
       "network": "sinkhole"|"off", "profile": "win10_x64"}
    → {"job_id": "..."}

    GET {endpoint}/v1/result/{job_id}
    → {"status": "completed"|"incomplete"|"error", "score": 0.0-1.0,
       "verdict": "malicious"|"suspicious"|"clean"|"unknown",
       "behaviors": [...], "dropped_files": [...], "network": [...],
       "registry": [...], "mutexes": [...], "processes": [...], "mitre": [...],
       "sandbox": {"name": "...", "version": "...", "image": "...", "ruleset": "..."},
       "error": ""}
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class SandboxResult:
    status: str = "unavailable"        # unavailable / incomplete / completed / error
    score: float = 0.0
    verdict: str = "unknown"
    behaviors: list[dict[str, Any]] = field(default_factory=list)
    dropped_files: list[dict[str, Any]] = field(default_factory=list)
    network: list[dict[str, Any]] = field(default_factory=list)
    registry: list[dict[str, Any]] = field(default_factory=list)
    mutexes: list[str] = field(default_factory=list)
    processes: list[dict[str, Any]] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    sandbox: dict[str, Any] = field(default_factory=dict)
    job_id: str = ""
    elapsed_ms: float = 0.0
    error: str = ""

    @property
    def completed(self) -> bool:
        return self.status == "completed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "score": round(float(self.score), 6),
            "verdict": self.verdict,
            "behaviors": self.behaviors[:200],
            "dropped_files": self.dropped_files[:100],
            "network": self.network[:100],
            "registry": self.registry[:100],
            "mutexes": self.mutexes[:50],
            "processes": self.processes[:50],
            "mitre": self.mitre[:50],
            "sandbox": self.sandbox,
            "job_id": self.job_id,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "error": self.error,
        }


def _post_json(url: str, payload: dict[str, Any], timeout: float, token: str = "") -> dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Content-Type", "application/json; charset=utf-8")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - 仅本地地址
        return json.loads(response.read().decode("utf-8", "replace") or "{}")


def _get_json(url: str, timeout: float, token: str = "") -> dict[str, Any]:
    request = urllib.request.Request(url, method="GET")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - 仅本地地址
        return json.loads(response.read().decode("utf-8", "replace") or "{}")


class SandboxClient:
    """HTTP JSON 客户端；不依赖第三方库，线程安全（每次调用独立连接）。"""

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:8765",
        *,
        submit_path: str = "/v1/submit",
        result_path: str = "/v1/result/{job_id}",
        timeout_s: float = 90.0,
        poll_interval_s: float = 1.0,
        network: str = "sinkhole",
        profile: str = "win10_x64",
        api_token: str = "",
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.submit_path = submit_path
        self.result_path = result_path
        self.timeout_s = max(1.0, float(timeout_s))
        self.poll_interval_s = max(0.1, float(poll_interval_s))
        self.network = network
        self.profile = profile
        self.api_token = api_token

    # ------------------------------------------------------------ 健康检查
    def health(self) -> dict[str, Any]:
        try:
            info = _get_json(f"{self.endpoint}/v1/health", timeout=min(5.0, self.timeout_s), token=self.api_token)
            return {"ok": True, **info}
        except Exception as exc:  # noqa: BLE001 - 健康检查失败不是致命错误
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 主入口
    def analyze_file(self, path: str | Path, sha256: str | None = None) -> SandboxResult:
        """提交一个文件路径并轮询结果。任何异常都转成 fail-closed 的 SandboxResult。"""
        started = time.perf_counter()
        p = Path(path)
        try:
            if not p.is_file():
                return SandboxResult(status="unavailable", error="文件不存在或不可读",
                                     elapsed_ms=(time.perf_counter() - started) * 1000)
            digest = (sha256 or "").lower()
            if len(digest) != 64:
                digest = hashlib.sha256(p.read_bytes()).hexdigest()
            submit = _post_json(
                f"{self.endpoint}{self.submit_path}",
                {
                    "path": str(p.resolve()),
                    "sha256": digest,
                    "timeout_s": int(self.timeout_s),
                    "network": self.network,
                    "profile": self.profile,
                },
                timeout=min(30.0, self.timeout_s),
                token=self.api_token,
            )
            job_id = str(submit.get("job_id") or "")
            if not job_id:
                return SandboxResult(status="error", error="沙箱未返回 job_id",
                                     elapsed_ms=(time.perf_counter() - started) * 1000)
            deadline = time.time() + self.timeout_s
            last: dict[str, Any] = {}
            while time.time() < deadline:
                url = f"{self.endpoint}{self.result_path.format(job_id=job_id)}"
                last = _get_json(url, timeout=min(15.0, max(1.0, deadline - time.time())), token=self.api_token)
                state = str(last.get("status") or "").lower()
                if state in ("completed", "incomplete", "error", "failed"):
                    break
                time.sleep(self.poll_interval_s)
            else:
                state = "incomplete"
            result = SandboxResult(
                status="completed" if str(last.get("status")).lower() == "completed" else "incomplete",
                score=float(last.get("score") or 0.0),
                verdict=str(last.get("verdict") or "unknown"),
                behaviors=list(last.get("behaviors") or [])[:200],
                dropped_files=list(last.get("dropped_files") or [])[:100],
                network=list(last.get("network") or [])[:100],
                registry=list(last.get("registry") or [])[:100],
                mutexes=[str(x) for x in (last.get("mutexes") or [])][:50],
                processes=list(last.get("processes") or [])[:50],
                mitre=[str(x) for x in (last.get("mitre") or [])][:50],
                sandbox=dict(last.get("sandbox") or {}),
                job_id=job_id,
                elapsed_ms=(time.perf_counter() - started) * 1000,
                error=str(last.get("error") or ""),
            )
            if state == "incomplete" and result.status != "completed":
                result.status = "incomplete"
                result.error = result.error or "沙箱执行超时/未完成"
            result.score = min(1.0, max(0.0, result.score))
            return result
        except Exception as exc:  # noqa: BLE001 - 沙箱任何失败都 fail-closed
            return SandboxResult(status="incomplete", error=f"{type(exc).__name__}: {exc}",
                                 elapsed_ms=(time.perf_counter() - started) * 1000)


def load_sandbox(config: Any) -> SandboxClient | None:
    """按配置构造客户端；未启用/配置不完整返回 None（引擎会记录原因）。"""
    if not bool(config.get("sandbox.enabled", False)):
        return None
    endpoint = str(config.get("sandbox.endpoint", "http://127.0.0.1:8765")).strip()
    if not endpoint:
        return None
    return SandboxClient(
        endpoint,
        submit_path=str(config.get("sandbox.submit_path", "/v1/submit")),
        result_path=str(config.get("sandbox.result_path", "/v1/result/{job_id}")),
        timeout_s=float(config.get("sandbox.timeout_s", 90.0)),
        poll_interval_s=float(config.get("sandbox.poll_interval_s", 1.0)),
        network=str(config.get("sandbox.network", "sinkhole")),
        profile=str(config.get("sandbox.profile", "win10_x64")),
        api_token=str(config.get("sandbox.api_token", "")),
    )
