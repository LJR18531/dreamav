"""NPU / 加速推理提供程序选择（ONNX Runtime + OpenVINO NPU）。

- 默认 ``auto``：仅在检测到真实 NPU 硬件且 OpenVINO 运行时自检通过时优先 NPU；
  否则回退 CPU，不把“硬件存在”或“Provider 已注册”误报为“NPU 已加速”。
- 支持 ``cpu / auto / npu`` 偏好；偏好持久化到 ``data/guard/acceleration.json``，
  扫描引擎在新进程或新创建模型会话时会自动读取。
- OpenVINO 运行库既可从已安装的 Python 包定位，也可从发布包内置的
  ``openvino_npu/libs`` 目录加载（Windows 下通过 ``os.add_dll_directory``）。
- 所有加速会话创建失败都自动回退 CPU，不影响扫描可用性。
"""

from __future__ import annotations

import ctypes
import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

# 对 CPU 有显著减压作用的专用加速 Provider（按优先级）
NPU_PROVIDERS = [
    "QNNExecutionProvider",       # 高通 Hexagon NPU
    "VitisAIExecutionProvider",   # AMD/Xilinx NPU
    "OpenVINOExecutionProvider",  # Intel NPU
    "NnapiExecutionProvider",     # Android NNAPI
    "CANExecutionProvider",
]
GPU_PROVIDERS = [
    "DmlExecutionProvider",       # Windows DirectML（GPU）
    "TensorrtExecutionProvider",
    "CUDAExecutionProvider",
    "ROCMExecutionProvider",
    "CoreMLExecutionProvider",
]
CPU_PROVIDER = "CPUExecutionProvider"
DEFAULT_PREFERENCE = "auto"

_RUNTIME_LOCK = threading.RLock()
_DLL_HANDLES: list[Any] = []
_RUNTIME_STATE: dict[str, Any] = {
    "prepared": False,
    "openvino_libs": "",
    "error": "",
    "openvino_dll": False,
}

_PREF_LOCK = threading.RLock()
_PREF_OVERRIDE: str | None = None
# 磁盘偏好文件缓存：(path, mtime_ns, size) -> preference；避免每次建会话都读盘解析 JSON。
_PREF_FILE_CACHE: tuple[tuple[str, int, int] | None, str] = (None, DEFAULT_PREFERENCE)

_SESSION_LOCK = threading.RLock()
_SESSION_STATS: dict[str, Any] = {
    "total": 0,
    "accelerated": 0,
    "cpu": 0,
    "by_provider": {},
    "fallbacks": 0,
    "last_fallback": "",
}


def _valid_preference(value: Any) -> str | None:
    pref = str(value or "").strip().lower()
    return pref if pref in ("cpu", "auto", "npu") else None


def _default_config_path() -> Path:
    try:
        from ..config import DATA_DIR

        return Path(DATA_DIR) / "guard" / "acceleration.json"
    except Exception:  # noqa: BLE001
        return Path.cwd() / "data" / "guard" / "acceleration.json"


def set_runtime_preference(preference: str) -> None:
    """设置当前进程的推理偏好；供配置保存后新创建的会话立即生效。"""
    pref = _valid_preference(preference)
    if pref is None:
        return
    global _PREF_OVERRIDE
    with _PREF_LOCK:
        _PREF_OVERRIDE = pref


def reset_runtime_preference() -> None:
    """清除进程内覆盖（测试隔离用）。"""
    global _PREF_OVERRIDE, _PREF_FILE_CACHE
    with _PREF_LOCK:
        _PREF_OVERRIDE = None
        _PREF_FILE_CACHE = (None, DEFAULT_PREFERENCE)


def _runtime_preference() -> str:
    global _PREF_FILE_CACHE
    env = _valid_preference(os.environ.get("DREAMAV_NPU_ACCEL", ""))
    if env:
        return env
    with _PREF_LOCK:
        if _PREF_OVERRIDE:
            return _PREF_OVERRIDE
    path = _default_config_path()
    try:
        st = path.stat()
        key = (str(path), int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        key = (str(path), -1, -1)
    with _PREF_LOCK:
        cached_key, cached_pref = _PREF_FILE_CACHE
        if cached_key == key:
            return cached_pref
    pref = DEFAULT_PREFERENCE
    if key[1] >= 0:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            parsed = _valid_preference(raw.get("preference") if isinstance(raw, dict) else None)
            if parsed:
                pref = parsed
        except Exception:  # noqa: BLE001
            pass
    with _PREF_LOCK:
        _PREF_FILE_CACHE = (key, pref)
    return pref


def _candidate_openvino_libs() -> list[Path]:
    seen: set[str] = set()
    out: list[Path] = []

    def add(p: Path | str | None) -> None:
        if not p:
            return
        try:
            path = Path(p).resolve()
        except OSError:
            path = Path(p)
        key = str(path).lower()
        if key in seen:
            return
        seen.add(key)
        out.append(path)

    add(os.environ.get("DREAMAV_OPENVINO_LIBS"))
    meipass = getattr(sys, "_MEIPASS", "")
    if meipass:
        add(Path(meipass) / "openvino_npu" / "libs")
        add(Path(meipass) / "openvino" / "libs")
    try:
        exe_dir = Path(sys.executable).resolve().parent
    except OSError:
        exe_dir = Path.cwd()
    add(exe_dir / "_internal" / "openvino_npu" / "libs")
    add(exe_dir / "openvino_npu" / "libs")
    try:
        spec = importlib.util.find_spec("openvino")
        if spec and spec.origin:
            add(Path(spec.origin).resolve().parent / "libs")
    except Exception:  # noqa: BLE001
        pass
    try:
        from ..config import PROJECT_ROOT

        add(Path(PROJECT_ROOT) / "npu_runtime" / "openvino" / "libs")
        add(Path(PROJECT_ROOT) / "data" / "npu_runtime" / "openvino" / "libs")
    except Exception:  # noqa: BLE001
        pass
    return out


def prepare_openvino_runtime() -> dict[str, Any]:
    """把 OpenVINO 运行库目录加入 Windows DLL 搜索路径并验证加载。"""
    with _RUNTIME_LOCK:
        if _RUNTIME_STATE.get("prepared"):
            return dict(_RUNTIME_STATE)
        if os.name != "nt":
            _RUNTIME_STATE.update(prepared=True, error="仅 Windows 需要 DLL 搜索路径配置")
            return dict(_RUNTIME_STATE)
        found = next((p for p in _candidate_openvino_libs()
                      if (p / "openvino.dll").is_file()), None)
        if found is None:
            _RUNTIME_STATE.update(
                prepared=True,
                error="未找到 OpenVINO 运行库（openvino.dll）；请安装 openvino==2025.4.1",
            )
            return dict(_RUNTIME_STATE)
        try:
            if hasattr(os, "add_dll_directory"):
                _DLL_HANDLES.append(os.add_dll_directory(str(found)))
            current = os.environ.get("PATH", "")
            if str(found).lower() not in current.lower():
                os.environ["PATH"] = str(found) + os.pathsep + current
            # 显式加载一次，尽早暴露依赖/ABI 不匹配，避免只注册了 Provider 却无法创建会话。
            _DLL_HANDLES.append(ctypes.WinDLL(str(found / "openvino.dll")))
            _RUNTIME_STATE.update(
                prepared=True, openvino_libs=str(found), error="", openvino_dll=True,
            )
        except Exception as exc:  # noqa: BLE001
            _RUNTIME_STATE.update(
                prepared=True, openvino_libs=str(found), openvino_dll=False,
                error=f"OpenVINO 运行库加载失败: {type(exc).__name__}: {exc}",
            )
        return dict(_RUNTIME_STATE)


def runtime_info() -> dict[str, Any]:
    return dict(_RUNTIME_STATE)


def _record_session(actual: list[str]) -> None:
    with _SESSION_LOCK:
        _SESSION_STATS["total"] += 1
        accel = [p for p in actual if p != CPU_PROVIDER]
        if accel:
            _SESSION_STATS["accelerated"] += 1
        else:
            _SESSION_STATS["cpu"] += 1
        by = _SESSION_STATS["by_provider"]
        for p in actual:
            by[p] = int(by.get(p, 0)) + 1


def _record_fallback(reason: str) -> None:
    with _SESSION_LOCK:
        _SESSION_STATS["fallbacks"] += 1
        _SESSION_STATS["last_fallback"] = reason[:300]


def session_stats() -> dict[str, Any]:
    with _SESSION_LOCK:
        return {
            **{k: v for k, v in _SESSION_STATS.items() if k != "by_provider"},
            "by_provider": dict(_SESSION_STATS["by_provider"]),
        }


def session_provider_label(providers: list[str] | tuple[str, ...] | None) -> str:
    names = list(providers or [])
    if "OpenVINOExecutionProvider" in names:
        return "OpenVINO NPU"
    for name in names:
        if name in NPU_PROVIDERS:
            return name.replace("ExecutionProvider", "")
    for name in names:
        if name in GPU_PROVIDERS:
            return name.replace("ExecutionProvider", "")
    return "CPU"


def _device_is_npu(name: str) -> bool:
    low = str(name or "").casefold()
    return any(token in low for token in (
        "npu", "neural", "ai boost", "ai accelerator", "hexagon", "vpu",
        "ryzen ai", "xdna", "compute accelerator", "ascend", "cambricon",
        "haban", "graphcore", " tensor", "ipu",
    ))


class AccelerationManager:
    def __init__(self, path: Path | str | None = None, *,
                 provider_probe: Any = None,
                 hardware_probe_fn: Any = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.RLock()
        self._provider_probe = provider_probe
        self._hardware_probe_fn = hardware_probe_fn
        self._hardware_cache: tuple[float, dict[str, Any]] | None = None
        self._selftest_cache: tuple[float, dict[str, Any]] | None = None
        self._config = {"preference": DEFAULT_PREFERENCE, "auto_fallback": True}
        if self.path and self.path.exists():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    pref = _valid_preference(raw.get("preference"))
                    if pref:
                        self._config["preference"] = pref
            except Exception:  # noqa: BLE001
                pass

    def _save(self) -> None:
        if not self.path:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=self.path.name + ".", suffix=".tmp",
                                       dir=str(self.path.parent))
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(self._config, handle, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def available_providers(self) -> dict[str, Any]:
        if self._provider_probe is not None:
            try:
                raw = self._provider_probe()
            except Exception as exc:  # noqa: BLE001
                return {"available": False, "providers": [], "error": f"{type(exc).__name__}: {exc}",
                        "ort_installed": True, "runtime_prepared": False,
                        "openvino_libs": "", "runtime_error": ""}
            providers = [str(p) for p in (raw or [])]
            return {"available": True, "providers": providers, "ort_installed": True, "error": "",
                    "runtime_prepared": False, "openvino_libs": "", "runtime_error": ""}
        installed = importlib.util.find_spec("onnxruntime") is not None
        if not installed:
            return {"available": False, "providers": [CPU_PROVIDER], "ort_installed": False,
                    "error": "onnxruntime 未安装", "runtime_prepared": False,
                    "openvino_libs": "", "runtime_error": ""}
        runtime = prepare_openvino_runtime()
        try:
            import onnxruntime as ort  # type: ignore

            providers = list(ort.get_available_providers())
            if "OpenVINOExecutionProvider" in providers and runtime.get("error"):
                providers = [p for p in providers if p != "OpenVINOExecutionProvider"]
            return {"available": True, "providers": providers,
                    "ort_installed": True, "error": "",
                    "runtime_prepared": bool(runtime.get("prepared")),
                    "openvino_libs": str(runtime.get("openvino_libs") or ""),
                    "runtime_error": str(runtime.get("error") or "")}
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "providers": [CPU_PROVIDER], "ort_installed": True,
                    "error": f"{type(exc).__name__}: {exc}", "runtime_prepared": bool(runtime.get("prepared")),
                    "openvino_libs": str(runtime.get("openvino_libs") or ""),
                    "runtime_error": str(runtime.get("error") or "")}

    def _find_selftest_model(self) -> Path | None:
        candidates: list[Path] = []
        env = os.environ.get("DREAMAV_NPU_TEST_MODEL", "").strip()
        if env:
            candidates.append(Path(env))
        try:
            from ..config import DATA_DIR, PROJECT_ROOT

            candidates.append(Path(DATA_DIR) / "models" / "malconv.onnx")
            candidates.append(Path(PROJECT_ROOT) / "data" / "models" / "malconv.onnx")
        except Exception:  # noqa: BLE001
            pass
        meipass = getattr(sys, "_MEIPASS", "")
        if meipass:
            candidates.append(Path(meipass) / "data" / "models" / "malconv.onnx")
        exe_dir = Path(sys.executable).resolve().parent
        candidates.append(exe_dir / "_internal" / "data" / "models" / "malconv.onnx")
        candidates.append(exe_dir / "data" / "models" / "malconv.onnx")
        for p in candidates:
            try:
                if p.is_file():
                    return p
            except OSError:
                continue
        return None

    def selftest(self, *, force: bool = False) -> dict[str, Any]:
        """真实创建 NPU 会话并推理一次；成功才把 NPU 标记为可用。"""
        if self._provider_probe is not None:
            return {"ok": False, "skipped": True, "device": "NPU", "provider": "",
                    "error": "当前使用注入的 Provider 探针，不执行真实 NPU 推理",
                    "hardware": "", "init_ms": 0.0, "inference_ms": 0.0, "model": ""}
        now = time.monotonic()
        with self._lock:
            cached = self._selftest_cache
            if not force and cached is not None and now - cached[0] < 30.0:
                return dict(cached[1])
        out: dict[str, Any] = {
            "ok": False, "skipped": False, "device": "NPU", "provider": "",
            "error": "", "hardware": "", "init_ms": 0.0, "inference_ms": 0.0, "model": "",
        }
        try:
            hw = self.hardware_probe()
            devices = hw.get("devices") or []
            npu_names = [str(d.get("name") or "") for d in devices
                         if isinstance(d, dict) and _device_is_npu(str(d.get("name") or ""))]
            out["hardware"] = npu_names[0] if npu_names else ""
            if not npu_names and not hw.get("available"):
                out["error"] = "本机未检测到 NPU 硬件"
            else:
                probe = self.available_providers()
                providers = list(probe.get("providers") or [])
                out["provider"] = "OpenVINOExecutionProvider"
                if "OpenVINOExecutionProvider" not in providers:
                    out["error"] = (
                        "ONNX Runtime 未提供 OpenVINOExecutionProvider"
                        + (f"（{probe.get('error') or probe.get('runtime_error')}）"
                           if (probe.get("error") or probe.get("runtime_error")) else "")
                    )
                else:
                    model = self._find_selftest_model()
                    if model is None:
                        out["error"] = "未找到 NPU 自检模型 malconv.onnx"
                    else:
                        import numpy as np
                        import onnxruntime as ort

                        so = ort.SessionOptions()
                        so.log_severity_level = 3
                        # 限制 CPU 回退子图与线程池自旋，避免“NPU 推理但 CPU 占用飙升”。
                        so.intra_op_num_threads = 1
                        so.inter_op_num_threads = 1
                        t0 = time.perf_counter()
                        sess = ort.InferenceSession(
                            str(model), sess_options=so,
                            providers=[("OpenVINOExecutionProvider", {"device_type": "NPU"})],
                        )
                        out["init_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                        actual = list(sess.get_providers())
                        if "OpenVINOExecutionProvider" not in actual:
                            out["error"] = "NPU 会话未启用 OpenVINOExecutionProvider"
                        else:
                            inp = sess.get_inputs()[0]
                            shape = [d if isinstance(d, int) and d > 0 else 1 for d in inp.shape]
                            if "int64" in str(inp.type):
                                feed = np.zeros(shape, dtype=np.int64)
                            elif "int32" in str(inp.type):
                                feed = np.zeros(shape, dtype=np.int32)
                            else:
                                feed = np.zeros(shape, dtype=np.float32)
                            t1 = time.perf_counter()
                            result = sess.run(None, {inp.name: feed})[0]
                            out["inference_ms"] = round((time.perf_counter() - t1) * 1000.0, 2)
                            arr = np.asarray(result, dtype=np.float64)
                            if arr.size == 0 or not bool(np.isfinite(arr).all()):
                                out["error"] = "NPU 自检输出非有限值"
                            else:
                                out["ok"] = True
                                out["model"] = model.name
        except Exception as exc:  # noqa: BLE001
            out["error"] = f"{type(exc).__name__}: {str(exc)[:240]}"
        with self._lock:
            self._selftest_cache = (now, dict(out))
        return dict(out)

    def select(self, preference: str | None = None) -> dict[str, Any]:
        pref = _valid_preference(preference) or _valid_preference(self._config.get("preference")) or DEFAULT_PREFERENCE
        probe = self.available_providers()
        providers = list(probe.get("providers") or [])
        selected: list[str] = [CPU_PROVIDER]
        mode = "cpu"
        selftest: dict[str, Any] = {"ok": False, "skipped": True, "error": "", "hardware": ""}
        if pref != "cpu" and probe.get("available"):
            npu_selected = ""
            for name in NPU_PROVIDERS:
                if name not in providers:
                    continue
                if name == "OpenVINOExecutionProvider":
                    selftest = self.selftest()
                    if not selftest.get("ok"):
                        continue
                npu_selected = name
                break
            if npu_selected:
                selected = [npu_selected, CPU_PROVIDER]
                mode = "npu"
            elif pref == "auto":
                for name in GPU_PROVIDERS:
                    if name in providers:
                        selected = [name, CPU_PROVIDER]
                        mode = "gpu"
                        break
        selftest_any = selftest.get("ok") if selftest else False
        if pref == "cpu":
            # 即使当前选择 CPU，也给界面一份真实的 NPU 就绪状态。
            probe_for_selftest = "OpenVINOExecutionProvider" in providers
            if probe_for_selftest:
                selftest = self.selftest()
                selftest_any = bool(selftest.get("ok"))
        npu_other = any(p in providers for p in NPU_PROVIDERS
                        if p != "OpenVINOExecutionProvider")
        npu_available = bool(selftest_any or npu_other)
        device = str(selftest.get("hardware") or "")
        if not device:
            hw = self.hardware_probe()
            for row in hw.get("devices") or []:
                name = str((row or {}).get("name") or "")
                if _device_is_npu(name):
                    device = name
                    break
        if "OpenVINOExecutionProvider" in providers:
            runtime_name = "openvino"
        elif "DmlExecutionProvider" in providers:
            runtime_name = "directml"
        else:
            runtime_name = "cpu"
        npu_error = ""
        if "OpenVINOExecutionProvider" in providers and not selftest_any:
            npu_error = str(selftest.get("error") or "")
        elif probe.get("runtime_error"):
            npu_error = str(probe.get("runtime_error") or "")
        return {"ok": True, "preference": pref, "mode": mode, "providers": selected,
                "npu_available": npu_available, "npu_ready": bool(selftest_any),
                "npu_device": device, "npu_error": npu_error,
                "selftest": selftest,
                "runtime": runtime_name,
                "runtime_prepared": bool(probe.get("runtime_prepared")),
                "openvino_libs": str(probe.get("openvino_libs") or ""),
                "available_providers": providers, "ort_installed": bool(probe.get("ort_installed")),
                "probe_error": probe.get("error", ""),
                "note": ("auto/npu 在真实 NPU 自检通过时优先 NPU（OpenVINO device_type=NPU），"
                         "失败自动回退 CPU；cpu 保持低占用")}

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}
        with self._lock:
            if "preference" in patch:
                pref = str(patch["preference"]).lower()
                if pref not in ("cpu", "auto", "npu"):
                    return {"ok": False, "error": "preference 只能是 cpu/auto/npu"}
                self._config["preference"] = pref
                self._save()
                set_runtime_preference(pref)
            return self.status()

    def hardware_probe(self, *, force: bool = False) -> dict[str, Any]:
        """真实探测本机 NPU/AI 加速硬件（Windows PnP 设备，30 秒缓存）。"""
        now = time.monotonic()
        with self._lock:
            cached = self._hardware_cache
            if not force and cached is not None and now - cached[0] < 30.0:
                return dict(cached[1])
        if self._hardware_probe_fn is not None:
            try:
                raw = self._hardware_probe_fn()
                data = raw if isinstance(raw, dict) else {"available": bool(raw), "devices": []}
            except Exception as exc:  # noqa: BLE001
                data = {"available": False, "devices": [],
                        "error": f"{type(exc).__name__}: {exc}"}
            data = {"available": bool(data.get("available") or data.get("devices")),
                    "devices": list(data.get("devices") or []),
                    "error": str(data.get("error") or ""), "method": str(data.get("method") or "callback"),
                    "probed": True}
        elif os.name != "nt":
            data = {"available": False, "devices": [], "error": "仅 Windows 支持 PnP 硬件探测",
                    "method": "none", "probed": True}
        else:
            data = self._probe_windows_pnp()
        with self._lock:
            self._hardware_cache = (now, data)
        return dict(data)

    @staticmethod
    def _probe_windows_pnp() -> dict[str, Any]:
        shell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                             "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        if not os.path.isfile(shell):
            shell = "powershell"
        pattern = (r"\bNPU\b|\bNeural\b|AI Accelerator|AI Boost|\bHexagon\b|\bVPU\b|"
                   r"\bGNA\b|Ryzen AI|XDNA|Meteor Lake|Lunar Lake|Snapdragon|"
                   r"Compute Accelerator|Ascend|Cambricon|Graphcore|Habana|"
                   r"\bTensor\b|\bIPU\b")
        script = (
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
            "$ErrorActionPreference='Stop';"
            "Get-CimInstance -ClassName Win32_PnPEntity | "
            f"Where-Object {{ $_.Name -match '{pattern}' }} | "
            "Select-Object Name,Manufacturer,PNPClass,Status,DeviceID | ConvertTo-Json -Compress"
        )
        creationflags = 0x08000000 if os.name == "nt" else 0
        try:
            proc = subprocess_run(shell, script, creationflags)
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "devices": [], "error": f"PnP 探测失败: {exc}",
                    "method": "Win32_PnPEntity", "probed": True}
        if proc.returncode != 0:
            return {"available": False, "devices": [],
                    "error": f"PnP 探测失败: {(proc.stderr or proc.stdout or '').strip()[:200]}",
                    "method": "Win32_PnPEntity", "probed": True}
        raw = (proc.stdout or "").strip()
        devices: list[dict[str, str]] = []
        if raw:
            try:
                parsed = json.loads(raw)
                rows = parsed if isinstance(parsed, list) else [parsed]
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    name = str(row.get("Name") or "").strip()
                    if not name:
                        continue
                    devices.append({
                        "name": name,
                        "manufacturer": str(row.get("Manufacturer") or "").strip(),
                        "pnp_class": str(row.get("PNPClass") or "").strip(),
                        "status": str(row.get("Status") or "").strip(),
                        "device_id": str(row.get("DeviceID") or "").strip(),
                    })
            except ValueError as exc:
                return {"available": False, "devices": [],
                        "error": f"PnP 输出解析失败: {exc}",
                        "method": "Win32_PnPEntity", "probed": True}
        return {"available": bool(devices), "devices": devices, "error": "",
                "method": "Win32_PnPEntity", "probed": True}

    def status(self) -> dict[str, Any]:
        with self._lock:
            config = dict(self._config)
        result = self.select(config.get("preference"))
        hardware = self.hardware_probe()
        return {"ok": True, "config": config, **result,
                "hardware": hardware,
                "hardware_available": bool(hardware.get("available")),
                "session_stats": session_stats(),
                "runtime_info": runtime_info(),
                "env_override": os.environ.get("DREAMAV_NPU_ACCEL", "")}


def subprocess_run(shell: str, script: str, creationflags: int) -> Any:
    import subprocess

    return subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=8.0, creationflags=creationflags,
    )


def select_provider_list(ort_module: Any = None, *, preference: str | None = None) -> list[str]:
    """供推理加载代码调用：返回本次 InferenceSession 的 Provider 顺序（名称）。"""
    entries = _select_provider_entries(ort_module, preference=preference)
    return [entry[0] if isinstance(entry, tuple) else entry for entry in entries]


def _select_provider_entries(ort_module: Any, *, preference: str | None = None) -> list[Any]:
    pref = _valid_preference(preference) or _runtime_preference()
    if pref == "cpu" or ort_module is None:
        return [CPU_PROVIDER]
    runtime = prepare_openvino_runtime()
    try:
        available = [str(p) for p in ort_module.get_available_providers()]
    except Exception:  # noqa: BLE001
        return [CPU_PROVIDER]
    if pref in ("auto", "npu"):
        for name in NPU_PROVIDERS:
            if name not in available:
                continue
            if name == "OpenVINOExecutionProvider":
                if runtime.get("error") or not runtime.get("openvino_dll"):
                    continue
                return [("OpenVINOExecutionProvider", {"device_type": "NPU"}), CPU_PROVIDER]
            return [name, CPU_PROVIDER]
    if pref == "auto":
        for name in GPU_PROVIDERS:
            if name in available:
                return [name, CPU_PROVIDER]
    return [CPU_PROVIDER]


def _entry_name(entry: Any) -> str:
    return str(entry[0]) if isinstance(entry, tuple) else str(entry)


def _uses_npu(entries: list[Any]) -> bool:
    return any(_entry_name(entry) in NPU_PROVIDERS for entry in entries)


def create_session(ort_module: Any, model_path: str, sess_options: Any, *,
                   preference: str | None = None,
                   allow_worker: bool = True) -> tuple[Any, list[str]]:
    """创建 InferenceSession；加速 Provider 失败或初始化异常时自动回退 CPU。

    NPU 会话把 CPU 线程数限制为 1：OpenVINO EP 不支持的部分节点会回退到
    ORT CPU 子图，默认多线程池在 Windows 上自旋会抬高 CPU 占用；实测将
    `intra_op_num_threads` 限制为 1 后，MalConv 每次推理进程 CPU 时间由
    ~35ms 降至 ~0.5ms，而 NPU 主导的墙钟耗时基本不变。

    ``DREAMAV_AI_WORKER=1`` 时优先返回独立推理 worker 代理（WorkerSession），
    worker 不可用/失败自动回退本机 CPU；worker 进程内部以 allow_worker=False
    创建真实 ONNX 会话，避免递归。
    """
    if allow_worker and os.environ.get("DREAMAV_AI_WORKER") == "1":
        try:
            from .inference_worker import WorkerSession
            timeout = float(os.environ.get("DREAMAV_AI_WORKER_TIMEOUT", "10") or 10)
            proxy = WorkerSession(str(model_path), preference=preference,
                                  timeout=timeout)
            try:
                proxy.get_inputs()
                proxy.get_outputs()
                providers = proxy.get_providers()
            except Exception:
                proxy.close()
                raise
            _record_session(providers or [CPU_PROVIDER])
            return proxy, list(providers or [CPU_PROVIDER])
        except Exception as exc:  # noqa: BLE001
            _record_fallback(f"worker: {type(exc).__name__}: {exc}")
    entries = _select_provider_entries(ort_module, preference=preference)
    npu_mode = _uses_npu(entries)
    saved_threads: tuple[Any, Any] | None = None
    if npu_mode and sess_options is not None:
        try:
            saved_threads = (getattr(sess_options, "intra_op_num_threads", None),
                             getattr(sess_options, "inter_op_num_threads", None))
            sess_options.intra_op_num_threads = 1
            sess_options.inter_op_num_threads = 1
        except Exception:  # noqa: BLE001
            saved_threads = None
    try:
        session = ort_module.InferenceSession(str(model_path), sess_options=sess_options,
                                              providers=entries)
        try:
            actual = list(session.get_providers())
        except Exception:  # noqa: BLE001
            actual = [_entry_name(e) for e in entries]
        _record_session(actual)
        return session, actual
    except Exception as exc:  # noqa: BLE001
        if entries == [CPU_PROVIDER]:
            raise
        _record_fallback(f"{type(exc).__name__}: {exc}")
        if npu_mode and sess_options is not None and saved_threads is not None:
            try:
                sess_options.intra_op_num_threads = int(saved_threads[0] or 0)
                sess_options.inter_op_num_threads = int(saved_threads[1] or 0)
            except Exception:  # noqa: BLE001
                pass
        session = ort_module.InferenceSession(str(model_path), sess_options=sess_options,
                                              providers=[CPU_PROVIDER])
        try:
            actual = list(session.get_providers())
        except Exception:  # noqa: BLE001
            actual = [CPU_PROVIDER]
        _record_session(actual)
        return session, actual