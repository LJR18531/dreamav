"""独立 AI 推理 worker 与 ONNX 会话代理。

设计目标：
- 将 ONNX Runtime 推理隔离到独立子进程，主进程/UI 不被模型加载或推理阻塞/崩溃影响；
- worker 崩溃、超时或 unresponsive 时客户端自动重启并重试一次；
- 仍失败时 ``WorkerSession`` 自动回退到本地 CPU 会话（NPU → worker → CPU 回退）；
- 协议为逐行 JSON，输入输出对 numpy 数组做 dtype/shape/data 无损序列化；
- 默认关闭，需 ``DREAMAV_AI_WORKER=1`` 环境变量启用，避免改变现有部署行为。
"""

from __future__ import annotations

import base64
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

DEFAULT_TIMEOUT = 10.0
_MAX_RESPONSE_BYTES = 64 * 1024 * 1024


class WorkerError(RuntimeError):
    """推理 worker 启动/通信/超时/协议错误。"""


def _numpy():
    try:
        import numpy as np  # type: ignore
        return np
    except Exception:  # noqa: BLE001
        return None


_B64_ARRAY_PREFIX = "ndarray_b64:"
_B64_ARRAY_MIN_SIZE = 32


def _encode_value(value: Any) -> dict[str, Any]:
    np = _numpy()
    if np is not None and isinstance(value, np.ndarray):
        shape = [int(x) for x in value.shape]
        # 大数组走紧凑的二进制 base64：JSON 列表编码 1653 维 float32 约 30KB，
        # 且 worker 侧 json.loads 的逐项转 float 很慢；base64 体积约 1/3、解码近零成本。
        if (value.size >= _B64_ARRAY_MIN_SIZE and not value.dtype.hasobject
                and value.dtype.kind in "biufc"):
            contiguous = np.ascontiguousarray(value)
            raw = contiguous.tobytes()
            return {"dtype": _B64_ARRAY_PREFIX + str(contiguous.dtype),
                    "shape": shape,
                    "data": base64.b64encode(raw).decode("ascii")}
        return {"dtype": str(value.dtype), "shape": shape,
                "data": value.tolist()}
    if isinstance(value, (list, tuple)):
        return {"dtype": "", "shape": [], "data": _jsonable(value)}
    if isinstance(value, (bytes, bytearray)):
        return {"dtype": "bytes", "shape": [len(value)],
                "data": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, (int, float, bool)) or value is None:
        return {"dtype": "", "shape": [], "data": value}
    return {"dtype": "str", "shape": [], "data": str(value)}


def _jsonable(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        return [_jsonable(x) for x in value]
    if isinstance(value, (bytes, bytearray)):
        return list(value)
    if hasattr(value, "item"):
        try:
            return value.item()
        except Exception:  # noqa: BLE001
            pass
    return value


def _decode_value(payload: Any) -> Any:
    if not isinstance(payload, dict) or "data" not in payload:
        return payload
    dtype = str(payload.get("dtype") or "")
    shape = payload.get("shape") or []
    data = payload.get("data")
    if dtype == "bytes":
        try:
            return base64.b64decode(str(data or "").encode("ascii"))
        except Exception:  # noqa: BLE001
            return b""
    if dtype == "str":
        return str(data)
    np = _numpy()
    if dtype.startswith(_B64_ARRAY_PREFIX):
        if np is None or not isinstance(data, str):
            return data
        try:
            arr_dtype = np.dtype(dtype[len(_B64_ARRAY_PREFIX):])
            raw = base64.b64decode(data.encode("ascii"), validate=True)
            arr = np.frombuffer(raw, dtype=arr_dtype).copy()
            expected_shape = [int(x) for x in shape]
            if expected_shape and int(np.prod(expected_shape)) != arr.size:
                return data
            if expected_shape:
                arr = arr.reshape(expected_shape)
            return arr
        except Exception:  # noqa: BLE001
            return data
    if np is None or not dtype or not isinstance(data, list):
        return data
    try:
        arr = np.asarray(data, dtype=np.dtype(dtype))
        if shape:
            arr = arr.reshape([int(x) for x in shape])
        return arr
    except Exception:  # noqa: BLE001
        return data


def encode_feed(feed: dict[str, Any] | None) -> dict[str, Any]:
    return {str(k): _encode_value(v) for k, v in (feed or {}).items()}


def decode_feed(payload: dict[str, Any] | None) -> dict[str, Any]:
    return {str(k): _decode_value(v) for k, v in (payload or {}).items()}


def _metadata_rows(items: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in list(items or []):
        if isinstance(item, dict):
            out.append({"name": str(item.get("name") or ""),
                        "type": str(item.get("type") or ""),
                        "shape": list(item.get("shape") or [])})
            continue
        shape = getattr(item, "shape", [])
        try:
            shape = list(shape)
        except Exception:  # noqa: BLE001
            shape = []
        out.append({"name": str(getattr(item, "name", "") or ""),
                    "type": str(getattr(item, "type", "") or ""),
                    "shape": shape})
    return out


def _describe_session(session: Any, providers: list[str]) -> dict[str, Any]:
    rows_in = _metadata_rows(session.get_inputs()) if hasattr(session, "get_inputs") else []
    rows_out = _metadata_rows(session.get_outputs()) if hasattr(session, "get_outputs") else []
    return {"inputs": rows_in, "outputs": rows_out,
            "providers": [str(p) for p in providers]}


def _default_backend(model_path: str, preference: str | None) -> tuple[Any, list[str]]:
    import onnxruntime as ort  # type: ignore
    from .acceleration import create_session
    so = ort.SessionOptions()
    try:
        so.intra_op_num_threads = 1
        so.inter_op_num_threads = 1
    except Exception:  # noqa: BLE001
        pass
    return create_session(ort, model_path, so, preference=preference, allow_worker=False)


def serve(backend_factory: Callable[[str, str | None], tuple[Any, list[str]]] | None = None,
          *, stdin: Any = None, stdout: Any = None) -> int:
    """逐行 JSON worker 主循环（也可在测试中注入 fake backend）。"""
    factory = backend_factory or _default_backend
    inp = stdin or sys.stdin
    out = stdout or sys.stdout
    current: dict[str, Any] = {"path": "", "preference": None, "session": None,
                               "providers": []}

    def send(obj: dict[str, Any]) -> None:
        out.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        out.flush()

    for raw in inp:
        line = str(raw).strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except Exception as exc:  # noqa: BLE001
            send({"id": None, "ok": False, "error": f"JSON 解析失败: {exc}"})
            continue
        req_id = request.get("id")
        cmd = str(request.get("cmd") or "")
        try:
            if cmd == "shutdown":
                send({"id": req_id, "ok": True})
                return 0
            if cmd == "load":
                path = str(request.get("model_path") or "")
                preference = request.get("preference")
                if not path:
                    raise WorkerError("model_path 为空")
                if current["session"] is None or current["path"] != path or \
                        current["preference"] != preference:
                    session, providers = factory(path, preference)
                    current.update({"path": path, "preference": preference,
                                    "session": session, "providers": list(providers)})
                info = _describe_session(current["session"], current["providers"])
                info.update({"id": req_id, "ok": True})
                send(info)
                continue
            if cmd == "run":
                if current["session"] is None:
                    raise WorkerError("尚未加载模型")
                outputs = request.get("outputs")
                feed = decode_feed(request.get("feed"))
                result = current["session"].run(outputs, feed)
                send({"id": req_id, "ok": True, "outputs": [_encode_value(v) for v in result]})
                continue
            if cmd == "ping":
                send({"id": req_id, "ok": True, "pong": True})
                continue
            send({"id": req_id, "ok": False, "error": f"未知命令: {cmd}"})
        except Exception as exc:  # noqa: BLE001
            send({"id": req_id, "ok": False, "error": f"{type(exc).__name__}: {exc}"})
    return 0


def _worker_command() -> list[str]:
    return [sys.executable, "-m", "dreamav.models.inference_worker"]


class InferenceWorkerClient:
    """管理单个推理 worker 子进程；线程安全请求/响应与超时重启。"""

    def __init__(self, *, timeout: float = DEFAULT_TIMEOUT,
                 command: list[str] | None = None,
                 env: dict[str, str] | None = None) -> None:
        self.timeout = max(0.1, float(timeout))
        self.command = list(command or _worker_command())
        self.env = dict(env or {})
        self._proc: subprocess.Popen[str] | None = None
        self._reader: threading.Thread | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._lock = threading.RLock()
        self._next_id = 0
        self.restarts = 0
        self.requests = 0
        self.errors = 0
        self.last_error = ""
        # 已确认加载到当前 worker 的 (model_path, preference)；worker 重启必须清空。
        self._loaded_key: tuple[str, str | None] | None = None

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None

    def _start_locked(self) -> None:
        self._stop_locked()
        env = os.environ.copy()
        env.update(self.env)
        env["DREAMAV_AI_WORKER"] = "0"
        env.setdefault("PYTHONIOENCODING", "utf-8")
        kwargs: dict[str, Any] = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE,
                                  "stderr": subprocess.DEVNULL, "text": True,
                                  "encoding": "utf-8", "bufsize": 1, "env": env}
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            self._proc = subprocess.Popen(self.command, **kwargs)
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"启动失败: {type(exc).__name__}: {exc}"
            self._proc = None
            raise WorkerError(self.last_error) from exc
        q = self._lines = queue.Queue()

        def pump(pipe: Any) -> None:
            try:
                for line in pipe:
                    q.put(line)
            except Exception:  # noqa: BLE001
                pass
            finally:
                q.put(None)

        self._reader = threading.Thread(target=pump, args=(self._proc.stdout,),
                                        daemon=True, name="dreamav-ai-worker-reader")
        self._reader.start()

    def _stop_locked(self) -> None:
        self._loaded_key = None
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                try:
                    if proc.stdin:
                        proc.stdin.write('{"id":0,"cmd":"shutdown"}\n')
                        proc.stdin.flush()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    proc.wait(timeout=0.6)
                except Exception:  # noqa: BLE001
                    proc.kill()
                    try:
                        proc.wait(timeout=1.0)
                    except Exception:  # noqa: BLE001
                        pass
        except Exception:  # noqa: BLE001
            pass

    def close(self) -> None:
        with self._lock:
            self._stop_locked()

    def __enter__(self) -> "InferenceWorkerClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _request_locked(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._proc is None or self._proc.poll() is not None:
            if self._proc is not None:
                self.restarts += 1
            self._start_locked()
        self._next_id += 1
        req_id = self._next_id
        request = dict(payload, id=req_id)
        try:
            assert self._proc is not None and self._proc.stdin is not None
            self._proc.stdin.write(json.dumps(request, ensure_ascii=False,
                                              separators=(",", ":")) + "\n")
            self._proc.stdin.flush()
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"写入 worker 失败: {exc}"
            self._stop_locked()
            raise WorkerError(self.last_error) from exc
        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.errors += 1
                self.last_error = f"worker 请求超时（{self.timeout:.1f}s）"
                self._stop_locked()
                raise WorkerError(self.last_error)
            try:
                line = self._lines.get(timeout=remaining)
            except queue.Empty:
                continue
            if line is None:
                self.errors += 1
                self.last_error = "worker 进程已退出"
                self._stop_locked()
                raise WorkerError(self.last_error)
            if len(line) > _MAX_RESPONSE_BYTES:
                self.errors += 1
                self.last_error = "worker 响应过大"
                self._stop_locked()
                raise WorkerError(self.last_error)
            try:
                response = json.loads(line)
            except Exception:  # noqa: BLE001
                continue
            if response.get("id") != req_id:
                continue
            if not response.get("ok"):
                self.errors += 1
                self.last_error = str(response.get("error") or "worker 返回失败")
                raise WorkerError(self.last_error)
            self.requests += 1
            return response

    def request(self, payload: dict[str, Any], *, retry: bool = True) -> dict[str, Any]:
        with self._lock:
            try:
                return self._request_locked(payload)
            except WorkerError:
                if not retry:
                    raise
                try:
                    self._stop_locked()
                    return self._request_locked(payload)
                except WorkerError:
                    raise

    def describe(self, model_path: str, *, preference: str | None = None) -> dict[str, Any]:
        key = (str(model_path), preference)
        with self._lock:
            response = self.request({"cmd": "load", "model_path": key[0],
                                     "preference": preference})
            self._loaded_key = key
        return {"inputs": _metadata_rows(response.get("inputs")),
                "outputs": _metadata_rows(response.get("outputs")),
                "providers": [str(p) for p in response.get("providers") or []]}

    def run(self, model_path: str, outputs: list[str] | None, feed: dict[str, Any],
            *, preference: str | None = None) -> list[Any]:
        key = (str(model_path), preference)
        payload = {"cmd": "run", "outputs": outputs, "feed": encode_feed(feed)}
        # 同一模型连续推理不再每次重发 load/describe；worker 重启后自动重新加载一次。
        with self._lock:
            if self._loaded_key != key or self._proc is None or self._proc.poll() is not None:
                self.describe(key[0], preference=preference)
            try:
                response = self.request(payload, retry=False)
            except WorkerError:
                self._loaded_key = None
                self.describe(key[0], preference=preference)
                response = self.request(payload, retry=True)
        return [_decode_value(item) for item in (response.get("outputs") or [])]


def _create_cpu_fallback_session(model_path: str) -> Any:
    import onnxruntime as ort  # type: ignore
    from .acceleration import create_session
    so = ort.SessionOptions()
    try:
        so.intra_op_num_threads = 1
        so.inter_op_num_threads = 1
    except Exception:  # noqa: BLE001
        pass
    session, _providers = create_session(ort, str(model_path), so,
                                         preference="cpu", allow_worker=False)
    return session


class WorkerSession:
    """兼容 ONNX Runtime InferenceSession 子集的代理，失败回退本机 CPU。"""

    def __init__(self, model_path: str, *, preference: str | None = None,
                 timeout: float = DEFAULT_TIMEOUT,
                 client: InferenceWorkerClient | None = None) -> None:
        self.model_path = str(model_path)
        self.preference = preference
        self.client = client or InferenceWorkerClient(timeout=timeout)
        self._owns_client = client is None
        self._metadata: dict[str, Any] | None = None
        self._local: Any = None
        self.fallback_used = False
        self.fallback_error = ""
        self._lock = threading.RLock()

    def _ensure_metadata(self) -> dict[str, Any]:
        if self._metadata is None:
            self._metadata = self.client.describe(self.model_path,
                                                  preference=self.preference)
        return self._metadata

    def get_inputs(self) -> list[Any]:
        try:
            meta = self._ensure_metadata()
            return [SimpleNamespace(**row) for row in meta["inputs"]]
        except WorkerError:
            return [SimpleNamespace(**row) for row in
                    _metadata_rows(self._fallback_local().get_inputs())]

    def get_outputs(self) -> list[Any]:
        try:
            meta = self._ensure_metadata()
            return [SimpleNamespace(**row) for row in meta["outputs"]]
        except WorkerError:
            return [SimpleNamespace(**row) for row in
                    _metadata_rows(self._fallback_local().get_outputs())]

    def get_providers(self) -> list[str]:
        try:
            return list(self._ensure_metadata().get("providers") or [])
        except WorkerError:
            return ["CPUExecutionProvider"]

    def _fallback_local(self) -> Any:
        with self._lock:
            if self._local is None:
                self.fallback_used = True
                try:
                    from .acceleration import _record_fallback
                    _record_fallback(f"worker: {self.fallback_error or 'unavailable'}")
                except Exception:  # noqa: BLE001
                    pass
                self._local = _create_cpu_fallback_session(self.model_path)
            return self._local

    def run(self, output_names: list[str] | None, input_feed: dict[str, Any], *args: Any,
            **kwargs: Any) -> list[Any]:
        try:
            return self.client.run(self.model_path, output_names, input_feed,
                                   preference=self.preference)
        except WorkerError as exc:
            self.fallback_error = str(exc)
            self.fallback_used = True
            local = self._fallback_local()
            return list(local.run(output_names, input_feed))

    def close(self) -> None:
        if self._owns_client:
            self.client.close()
        self._local = None


def create_worker_session(model_path: str, *, preference: str | None = None,
                          timeout: float = DEFAULT_TIMEOUT) -> WorkerSession:
    return WorkerSession(model_path, preference=preference, timeout=timeout)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--serve" in args:
        return serve()
    print("usage: python -m dreamav.models.inference_worker --serve", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
