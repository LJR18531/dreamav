"""Rust 核心（dreamav-core）加载与调用桥。

- 通过 ctypes 直接加载 Rust 共享库，进程内执行后量子密码（ML-KEM-768 /
  ML-DSA-65 / 后量子证书）与高速扫描原语；
- 任何调用失败都显式抛出或返回 None，由上层按需回退到 Python 实现；
- 共享库缺失时不会伪造可用状态，`status()` 会报告 load_error。
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Iterable

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_LIB_NAMES = (
    ("dreamav_core.dll",)
    if os.name == "nt"
    else (("libdreamav_core.so",) if sys.platform != "darwin" else ("libdreamav_core.dylib",))
)


class RustCoreError(RuntimeError):
    """Rust 核心返回业务错误。"""


class RustCoreUnavailable(RustCoreError):
    """Rust 核心共享库不可用。"""


class _NonPeFeatureMeta(ctypes.Structure):
    _fields_ = [
        ("handled", ctypes.c_uint32),
        ("dim", ctypes.c_uint32),
        ("file_entropy", ctypes.c_double),
        ("num_strings", ctypes.c_uint64),
        ("urls", ctypes.c_uint64),
        ("keyword_mask", ctypes.c_uint64),
        ("ascii_count", ctypes.c_uint64),
        ("wide_count", ctypes.c_uint64),
    ]


_lock = threading.RLock()
_loaded = False
_lib: ctypes.CDLL | None = None
_lib_path: str = ""
_load_error: str = ""
_functions: dict[str, Any] = {}
_info_cache: dict[str, Any] | None = None


def _deploy_root() -> Path:
    override = os.environ.get("DREAMAV_ROOT", "").strip()
    if override:
        return Path(override).resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return _PROJECT_ROOT


def _candidate_libs() -> list[Path]:
    names = list(_LIB_NAMES)
    candidates: list[Path] = []
    override = os.environ.get("DREAMAV_RUST_CORE_LIB", "").strip()
    if override:
        candidates.append(Path(override))
    override_dir = os.environ.get("DREAMAV_RUST_CORE_DIR", "").strip()
    if override_dir:
        candidates.extend(Path(override_dir) / name for name in names)
    # 打包布局：build.ps1 把 rust/ 移到 exe 旁边，spec 把 DLL 放在 rust/dreamav-core；
    # 同时兼容 PyInstaller _MEIPASS 内尚未搬出的位置。
    if getattr(sys, "frozen", False):
        if hasattr(sys, "_MEIPASS"):
            candidates.extend(Path(str(sys._MEIPASS)) / "rust" / "dreamav-core" / name for name in names)
        candidates.extend(Path(sys.executable).resolve().parent / "rust" / "dreamav-core" / name for name in names)
    deploy_root = _deploy_root()
    candidates.extend(deploy_root / "rust" / "dreamav-core" / name for name in names)
    # 开发/仓库布局：release 优先，其次 debug。
    for base in (deploy_root, _PROJECT_ROOT):
        for profile in ("release", "debug"):
            candidates.extend(base / "rust" / "dreamav-core" / "target" / profile / name for name in names)
    candidates.extend(_PROJECT_ROOT / "dreamav" / "native" / name for name in names)
    # 去重保序
    seen: set[str] = set()
    unique: list[Path] = []
    for item in candidates:
        key = str(item)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _bind(lib: ctypes.CDLL) -> dict[str, Any]:
    call = lib.dreamav_core_call_json
    call.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    call.restype = ctypes.c_void_p
    free = lib.dreamav_core_free_string
    free.argtypes = [ctypes.c_void_p]
    free.restype = None
    version = lib.dreamav_core_version
    version.argtypes = []
    version.restype = ctypes.c_char_p
    read_capped = lib.dreamav_read_file_capped
    read_capped.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64,
        ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p,
    ]
    read_capped.restype = ctypes.c_int64
    sha256 = lib.dreamav_sha256_hex
    sha256.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
    sha256.restype = ctypes.c_int32
    sha256_file = lib.dreamav_sha256_file_hex
    sha256_file.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
    sha256_file.restype = ctypes.c_int32
    read_handle_alloc = getattr(lib, "dreamav_read_handle_bytes_alloc", None)
    free_bytes = getattr(lib, "dreamav_free_bytes", None)
    if read_handle_alloc is not None and free_bytes is not None:
        read_handle_alloc.argtypes = [
            ctypes.c_size_t, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t),
        ]
        read_handle_alloc.restype = ctypes.c_int32
        free_bytes.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        free_bytes.restype = None
    else:
        read_handle_alloc = None
        free_bytes = None
    script_scan_direct = getattr(lib, "dreamav_script_scan", None)
    if script_scan_direct is not None:
        script_scan_direct.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
        ]
        script_scan_direct.restype = ctypes.c_void_p
    script_analyze_direct = getattr(lib, "dreamav_script_analyze", None)
    if script_analyze_direct is not None:
        script_analyze_direct.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
        ]
        script_analyze_direct.restype = ctypes.c_void_p
    pe_infection_check_direct = getattr(lib, "dreamav_pe_infection_check", None)
    if pe_infection_check_direct is not None:
        pe_infection_check_direct.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        pe_infection_check_direct.restype = ctypes.c_void_p
    realtime_scan_path = getattr(lib, "dreamav_realtime_scan_path", None)
    if realtime_scan_path is not None:
        realtime_scan_path.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64]
        realtime_scan_path.restype = ctypes.c_void_p
    realtime_scan_handle = getattr(lib, "dreamav_realtime_scan_handle", None)
    if realtime_scan_handle is not None:
        realtime_scan_handle.argtypes = [
            ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_uint64, ctypes.c_uint64,
        ]
        realtime_scan_handle.restype = ctypes.c_void_p
    apirules_load_direct = getattr(lib, "dreamav_apirules_load_json", None)
    if apirules_load_direct is not None:
        apirules_load_direct.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        apirules_load_direct.restype = ctypes.c_void_p
    apirules_evaluate_direct = getattr(lib, "dreamav_apirules_evaluate_json", None)
    if apirules_evaluate_direct is not None:
        apirules_evaluate_direct.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
        apirules_evaluate_direct.restype = ctypes.c_void_p
    apiguard_ingest_direct = getattr(lib, "dreamav_apiguard_ingest_json", None)
    if apiguard_ingest_direct is not None:
        apiguard_ingest_direct.argtypes = [
            ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_double,
        ]
        apiguard_ingest_direct.restype = ctypes.c_void_p
    apiguard_ingest_rules_direct = getattr(lib, "dreamav_apiguard_ingest_rules_json", None)
    if apiguard_ingest_rules_direct is not None:
        apiguard_ingest_rules_direct.argtypes = [
            ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_double,
            ctypes.c_uint32,
        ]
        apiguard_ingest_rules_direct.restype = ctypes.c_void_p
    apiguard_event_for_direct = getattr(lib, "dreamav_apiguard_event_for_json", None)
    if apiguard_event_for_direct is not None:
        apiguard_event_for_direct.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ]
        apiguard_event_for_direct.restype = ctypes.c_void_p
    pe_nonpe_features = getattr(lib, "dreamav_pe_nonpe_features", None)
    if pe_nonpe_features is not None:
        pe_nonpe_features.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.POINTER(_NonPeFeatureMeta),
        ]
        pe_nonpe_features.restype = ctypes.c_int32
    pe_shared_features = getattr(lib, "dreamav_pe_shared_features", None)
    if pe_shared_features is not None:
        pe_shared_features.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.POINTER(_NonPeFeatureMeta),
        ]
        pe_shared_features.restype = ctypes.c_int32
    pe_entropy_ranges = getattr(lib, "dreamav_pe_entropy_ranges", None)
    if pe_entropy_ranges is not None:
        pe_entropy_ranges.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_void_p,
        ]
        pe_entropy_ranges.restype = ctypes.c_int32
    pe_tables = getattr(lib, "dreamav_pe_tables_json", None)
    if pe_tables is not None:
        pe_tables.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_uint32, ctypes.c_uint32,
        ]
        pe_tables.restype = ctypes.c_void_p
    pe_tables_summary = getattr(lib, "dreamav_pe_tables_summary_json", None)
    if pe_tables_summary is not None:
        pe_tables_summary.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_uint32, ctypes.c_uint32,
        ]
        pe_tables_summary.restype = ctypes.c_void_p
    pe_feature_tables = getattr(lib, "dreamav_pe_feature_tables_json", None)
    if pe_feature_tables is not None:
        pe_feature_tables.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_uint32, ctypes.c_uint32,
        ]
        pe_feature_tables.restype = ctypes.c_void_p
    pe_info = getattr(lib, "dreamav_pe_info_json", None)
    if pe_info is not None:
        pe_info.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        pe_info.restype = ctypes.c_void_p
    guardcmd_match_csv = getattr(lib, "dreamav_guardcmd_match_csv", None)
    if guardcmd_match_csv is not None:
        guardcmd_match_csv.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.c_size_t,
        ]
        guardcmd_match_csv.restype = ctypes.c_void_p
    lgbm_load_file = getattr(lib, "dreamav_lgbm_load_file", None)
    if lgbm_load_file is not None:
        lgbm_load_file.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lgbm_load_file.restype = ctypes.c_uint64
    lgbm_info = getattr(lib, "dreamav_lgbm_info", None)
    if lgbm_info is not None:
        lgbm_info.argtypes = [
            ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
        ]
        lgbm_info.restype = ctypes.c_int32
    lgbm_predict = getattr(lib, "dreamav_lgbm_predict", None)
    if lgbm_predict is not None:
        lgbm_predict.argtypes = [
            ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_size_t, ctypes.c_void_p,
        ]
        lgbm_predict.restype = ctypes.c_int32
    lgbm_free = getattr(lib, "dreamav_lgbm_free", None)
    if lgbm_free is not None:
        lgbm_free.argtypes = [ctypes.c_uint64]
        lgbm_free.restype = None
    return {
        "call": call,
        "free": free,
        "version": version,
        "read_capped": read_capped,
        "sha256": sha256,
        "sha256_file": sha256_file,
        "read_handle_bytes": read_handle_alloc,
        "free_bytes": free_bytes,
        "script_scan": script_scan_direct,
        "script_analyze": script_analyze_direct,
        "pe_infection_check": pe_infection_check_direct,
        "realtime_scan_path": realtime_scan_path,
        "realtime_scan_handle": realtime_scan_handle,
        "apirules_load_json": apirules_load_direct,
        "apirules_evaluate_json": apirules_evaluate_direct,
        "apiguard_ingest_json": apiguard_ingest_direct,
        "apiguard_ingest_rules_json": apiguard_ingest_rules_direct,
        "apiguard_event_for_json": apiguard_event_for_direct,
        "pe_nonpe_features": pe_nonpe_features,
        "pe_shared_features": pe_shared_features,
        "pe_entropy_ranges": pe_entropy_ranges,
        "pe_tables": pe_tables,
        "pe_tables_summary": pe_tables_summary,
        "pe_feature_tables": pe_feature_tables,
        "pe_info": pe_info,
        "guardcmd_match_csv": guardcmd_match_csv,
        "lgbm_load_file": lgbm_load_file,
        "lgbm_info": lgbm_info,
        "lgbm_predict": lgbm_predict,
        "lgbm_free": lgbm_free,
    }


def _ensure_loaded() -> bool:
    global _loaded, _lib, _lib_path, _load_error, _functions
    if _loaded:
        return _lib is not None
    with _lock:
        if _loaded:
            return _lib is not None
        errors: list[str] = []
        for path in _candidate_libs():
            if not path.is_file():
                continue
            try:
                lib = ctypes.CDLL(str(path))
                funcs = _bind(lib)
                _lib = lib
                _lib_path = str(path)
                _functions = funcs
                _load_error = ""
                _loaded = True
                return True
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{path}: {type(exc).__name__}: {exc}")
        _load_error = "; ".join(errors) or "未找到 dreamav_core 共享库（请先构建 rust/dreamav-core）"
        _loaded = True
        return False


def available() -> bool:
    return _ensure_loaded()


def library_path() -> str:
    _ensure_loaded()
    return _lib_path


def load_error() -> str:
    _ensure_loaded()
    return _load_error


def version() -> str:
    if not _ensure_loaded() or _lib is None:
        return ""
    raw = _functions["version"]()
    return raw.decode("ascii", "replace") if raw else ""


def call(op: str, **fields: Any) -> Any:
    """Invoke one JSON operation on the Rust core and return its `result`."""
    if not _ensure_loaded():
        raise RustCoreUnavailable(load_error())
    request = {"op": op}
    request.update(fields)
    payload = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    buf = ctypes.create_string_buffer(payload, len(payload))
    funcs = _functions
    ptr = funcs["call"](ctypes.cast(buf, ctypes.c_void_p), len(payload))
    if not ptr:
        raise RustCoreError("Rust 核心返回空指针")
    try:
        text = ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        funcs["free"](ptr)
    try:
        response = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RustCoreError(f"Rust 核心返回非 JSON：{exc}") from exc
    if not isinstance(response, dict) or not response.get("ok"):
        raise RustCoreError(str((response or {}).get("error") or "Rust 核心调用失败"))
    return response.get("result")


def tool_analyze(tool: str, snapshot: Any) -> dict[str, Any] | None:
    """Run one read-only Security Suite analyzer in Rust.

    Returns None when the loaded core does not provide ``tools.analyze`` or the
    snapshot cannot be handled, so the caller falls back to the identical Python
    implementation.
    """
    if not _ensure_loaded():
        return None
    try:
        result = call("tools.analyze", tool=str(tool), snapshot=snapshot)
    except Exception:  # noqa: BLE001 - fallback path is intentional
        return None
    return result if isinstance(result, dict) else None


def tools_available() -> bool:
    """Whether the loaded Rust core advertises the read-only tools engine."""
    try:
        data = info()
    except Exception:  # noqa: BLE001
        return False
    section = data.get("tools") if isinstance(data, dict) else None
    return isinstance(section, dict) and "tools.analyze" in (section.get("ops") or [])


def tools_info(*, refresh: bool = False) -> dict[str, Any]:
    data = info(refresh=refresh)
    section = data.get("tools") if isinstance(data, dict) else None
    return dict(section) if isinstance(section, dict) else {}


def apirules_load(rules: list[dict[str, Any]]) -> Any:
    """直通 C ABI 加载 API 规则包，避免通用 dispatch 构造整棵 JSON DOM。

    新版核心优先走 ``dreamav_apirules_load_json``（Rust 直接从 JSON 反序列化
    紧凑规则结构，降低加载耗时和常驻内存）；旧 DLL 缺少该符号时退回
    ``apirules.load`` JSON 操作。
    """
    if not _ensure_loaded():
        raise RustCoreUnavailable(load_error())
    funcs = _functions
    direct = funcs.get("apirules_load_json")
    if direct is None:
        return call("apirules.load", rules=rules)
    payload = json.dumps(
        {"rules": rules}, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    payload_ref = ctypes.c_char_p(payload)
    ptr = direct(ctypes.cast(payload_ref, ctypes.c_void_p), len(payload))
    if not ptr:
        raise RustCoreError("Rust 核心返回空指针")
    try:
        text = ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        funcs["free"](ptr)
    return _parse_response(text)


def apirules_uses_direct_loader() -> bool:
    """当前加载的 Rust 核心是否提供直通规则包加载 C ABI。"""
    if not _ensure_loaded():
        return False
    return _functions.get("apirules_load_json") is not None


def _consume_c_json(ptr: int) -> Any:
    if not ptr:
        raise RustCoreError("Rust 核心返回空指针")
    try:
        text = ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        _functions["free"](ptr)
    return _parse_response(text)


def apirules_evaluate(context: dict[str, Any], limit: int = 4) -> Any:
    """直通 C ABI 评估内置 API 规则：只传上下文 JSON，不包通用请求信封。"""
    if not _ensure_loaded():
        raise RustCoreUnavailable(load_error())
    funcs = _functions
    direct = funcs.get("apirules_evaluate_json")
    if direct is None:
        return call("apirules.evaluate", context=context, limit=int(limit))
    payload = json.dumps(context, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    payload_ref = ctypes.c_char_p(payload)
    bounded_limit = max(0, min(int(limit), 0xFFFFFFFF))
    ptr = direct(
        ctypes.cast(payload_ref, ctypes.c_void_p), len(payload), bounded_limit,
    )
    return _consume_c_json(ptr)


def apirules_uses_direct_evaluator() -> bool:
    """当前加载的 Rust 核心是否提供直通规则评估 C ABI。"""
    if not _ensure_loaded():
        return False
    return _functions.get("apirules_evaluate_json") is not None


def _encode_event_json(value: Any, label: str) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise RustCoreError(f"{label} JSON 序列化失败：{exc}") from exc


def apiguard_ingest(handle: int, event: Any, *, now: float) -> Any:
    """直通 C ABI 摄入 API 事件；无该符号时回退 apiguard.ingest JSON 操作。"""
    if not _ensure_loaded():
        raise RustCoreUnavailable(load_error())
    funcs = _functions
    direct = funcs.get("apiguard_ingest_json")
    if direct is None:
        return call("apiguard.ingest", handle=int(handle), event=event, now=float(now))
    raw = _encode_event_json(event, "事件")
    payload_ref = ctypes.c_char_p(raw)
    ptr = direct(
        int(handle),
        ctypes.cast(payload_ref, ctypes.c_void_p) if raw else None,
        len(raw),
        float(now),
    )
    return _consume_c_json(ptr)


def apiguard_ingest_rules(handle: int, event: Any, *, now: float, limit: int = 4) -> Any:
    """直通 C ABI：一次摄入 API 事件并在规则包已加载时直接评估内置规则。

    返回 ``{assessment, rules_ready, rule_evaluated, rule_matches}``；旧版核心
    缺少该符号时返回 ``None``，由调用方沿用 ``apiguard_ingest`` + 规则评估。
    """
    if not _ensure_loaded():
        raise RustCoreUnavailable(load_error())
    funcs = _functions
    direct = funcs.get("apiguard_ingest_rules_json")
    if direct is None:
        return None
    raw = _encode_event_json(event, "事件")
    payload_ref = ctypes.c_char_p(raw)
    bounded_limit = max(0, min(int(limit), 0xFFFFFFFF))
    ptr = direct(
        int(handle),
        ctypes.cast(payload_ref, ctypes.c_void_p) if raw else None,
        len(raw),
        float(now),
        bounded_limit,
    )
    return _consume_c_json(ptr)


def apiguard_ingest_rules_available() -> bool:
    """当前加载的 Rust 核心是否提供摄入+内置规则评估合并 C ABI。"""
    if not _ensure_loaded():
        return False
    return _functions.get("apiguard_ingest_rules_json") is not None


def apiguard_event_for(assessment: Any, finding: Any = None) -> Any:
    """直通 C ABI 把评估结果与命中项转为 dreamav.event.v1 事件。"""
    if not _ensure_loaded():
        raise RustCoreUnavailable(load_error())
    funcs = _functions
    direct = funcs.get("apiguard_event_for_json")
    if direct is None:
        return call("apiguard.event_for", assessment=assessment, finding=finding)
    a_raw = _encode_event_json(assessment, "评估结果")
    f_raw = _encode_event_json(finding, "命中项")
    a_ref = ctypes.c_char_p(a_raw)
    f_ref = ctypes.c_char_p(f_raw)
    ptr = direct(
        ctypes.cast(a_ref, ctypes.c_void_p) if a_raw else None, len(a_raw),
        ctypes.cast(f_ref, ctypes.c_void_p) if f_raw else None, len(f_raw),
    )
    return _consume_c_json(ptr)


def nonpe_features(data: bytes | bytearray | memoryview) -> tuple[bytes, dict[str, Any]] | None:
    """Rust 非 PE 特征提取：返回 (1653 个 f32 的原始字节, 元数据)；不可用时 None。"""
    if not _ensure_loaded():
        return None
    funcs = _functions
    direct = funcs.get("pe_nonpe_features")
    if direct is None:
        return None
    raw = data if isinstance(data, bytes) else bytes(data)
    out = (ctypes.c_float * 1653)()
    meta = _NonPeFeatureMeta()
    buf = ctypes.c_char_p(raw) if raw else None
    try:
        code = direct(
            ctypes.cast(buf, ctypes.c_void_p) if buf is not None else None,
            len(raw),
            ctypes.cast(out, ctypes.c_void_p),
            1653,
            ctypes.byref(meta),
        )
    except Exception:  # noqa: BLE001 - 直通失败时由上层回退 Python
        return None
    if code != 0 or not meta.handled:
        return None
    vector_bytes = ctypes.string_at(out, 1653 * 4)
    return vector_bytes, {
        "file_entropy": float(meta.file_entropy),
        "num_strings": int(meta.num_strings),
        "urls": int(meta.urls),
        "keyword_mask": int(meta.keyword_mask),
        "ascii_count": int(meta.ascii_count),
        "wide_count": int(meta.wide_count),
        "dim": int(meta.dim),
    }


def nonpe_features_available() -> bool:
    """当前加载的 Rust 核心是否提供非 PE 特征直通 C ABI。"""
    if not _ensure_loaded():
        return False
    return _functions.get("pe_nonpe_features") is not None


def shared_features(data: bytes | bytearray | memoryview) -> tuple[bytes, dict[str, Any]] | None:
    """Rust PE 分支共享特征直通：返回 (1653 f32 原始字节, 元数据)；不可用时 None。

    与 ``nonpe_features`` 使用同一套字符串/关键词/字节分布算法，但允许 PE 输入，
    供 Python 的 pefile 分支跳过昂贵的字符串/关键词/字节网格计算。
    """
    if not _ensure_loaded():
        return None
    direct = _functions.get("pe_shared_features")
    if direct is None:
        return None
    raw = data if isinstance(data, bytes) else bytes(data)
    out = (ctypes.c_float * 1653)()
    meta = _NonPeFeatureMeta()
    buf = ctypes.c_char_p(raw) if raw else None
    try:
        code = direct(
            ctypes.cast(buf, ctypes.c_void_p) if buf is not None else None,
            len(raw),
            ctypes.cast(out, ctypes.c_void_p),
            1653,
            ctypes.byref(meta),
        )
    except Exception:  # noqa: BLE001 - 直通失败时由上层回退 Python
        return None
    if code != 0 or not meta.handled:
        return None
    vector_bytes = ctypes.string_at(out, 1653 * 4)
    return vector_bytes, {
        "file_entropy": float(meta.file_entropy),
        "num_strings": int(meta.num_strings),
        "urls": int(meta.urls),
        "keyword_mask": int(meta.keyword_mask),
        "ascii_count": int(meta.ascii_count),
        "wide_count": int(meta.wide_count),
        "dim": int(meta.dim),
    }


def shared_features_available() -> bool:
    """当前加载的 Rust 核心是否提供 PE 分支共享特征 C ABI。"""
    if not _ensure_loaded():
        return False
    return _functions.get("pe_shared_features") is not None


def entropy_ranges(
    data: bytes | bytearray | memoryview,
    ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...],
) -> list[float] | None:
    """Rust 批量区间香农熵：``ranges`` 为 ``(start, length)``，越界按空区间处理。

    返回与输入等长的浮点列表；Rust 不可用或调用失败时返回 ``None`` 由调用方回退。
    """
    if not _ensure_loaded():
        return None
    direct = _functions.get("pe_entropy_ranges")
    if direct is None:
        return None
    items = list(ranges)
    count = len(items)
    if count == 0:
        return []
    raw = data if isinstance(data, bytes) else bytes(data)
    starts = (ctypes.c_uint64 * count)(*[max(0, int(start)) for start, _ in items])
    lens = (ctypes.c_uint64 * count)(*[max(0, int(length)) for _, length in items])
    out = (ctypes.c_double * count)()
    buf = ctypes.c_char_p(raw) if raw else None
    try:
        code = direct(
            ctypes.cast(buf, ctypes.c_void_p) if buf is not None else None,
            len(raw),
            ctypes.cast(starts, ctypes.c_void_p),
            ctypes.cast(lens, ctypes.c_void_p),
            count,
            ctypes.cast(out, ctypes.c_void_p),
        )
    except Exception:  # noqa: BLE001
        return None
    if code != 0:
        return None
    return [float(out[i]) for i in range(count)]


def entropy_ranges_available() -> bool:
    """当前加载的 Rust 核心是否提供批量区间熵 C ABI。"""
    if not _ensure_loaded():
        return False
    return _functions.get("pe_entropy_ranges") is not None


def _pe_tables_call(
    direct_name: str,
    data: bytes | bytearray | memoryview,
    sections: list[int] | tuple[int, ...],
    size_of_headers: int,
    is64: bool,
) -> dict[str, Any] | None:
    if not _ensure_loaded():
        return None
    direct = _functions.get(direct_name)
    if direct is None:
        return None
    raw = data if isinstance(data, bytes) else bytes(data)
    try:
        flat = [int(value) for value in sections]
        headers = int(size_of_headers)
    except (TypeError, ValueError):
        return None
    if len(flat) % 4 != 0 or headers < 0 or headers > 0xFFFFFFFF:
        return None
    if any(value < 0 or value > 0xFFFFFFFF for value in flat):
        return None
    count = len(flat) // 4
    arr = (ctypes.c_uint32 * len(flat))(*flat) if flat else None
    buf = ctypes.c_char_p(raw) if raw else None
    try:
        ptr = direct(
            ctypes.cast(buf, ctypes.c_void_p) if buf is not None else None,
            len(raw),
            ctypes.cast(arr, ctypes.c_void_p) if arr is not None else None,
            count,
            headers,
            1 if is64 else 0,
        )
        if not ptr:
            return None
        result = _consume_c_json(ptr)
    except Exception:  # noqa: BLE001 - 直通失败时由上层回退 Python
        return None
    return result if isinstance(result, dict) else None


def pe_tables(
    data: bytes | bytearray | memoryview,
    sections: list[int] | tuple[int, ...],
    size_of_headers: int,
    is64: bool,
) -> dict[str, Any] | None:
    """Rust PE 导入/导出表解析直通 C ABI。

    ``sections`` 为扁平化的四元组序列
    ``(VirtualAddress, VirtualSize, SizeOfRawData, PointerToRawData)``。
    返回 ``{"imports": [...], "export": {...}, "import_features": {...}}``；
    Rust 不可用、参数越界或调用失败时返回 ``None``，由上层回退等价的 Python 解析。
    """
    return _pe_tables_call("pe_tables", data, sections, size_of_headers, is64)


def pe_tables_summary(
    data: bytes | bytearray | memoryview,
    sections: list[int] | tuple[int, ...],
    size_of_headers: int,
    is64: bool,
) -> dict[str, Any] | None:
    """Rust PE 热路径摘要直通：返回 ``{"export": {...}, "import_features": {...}}``。

    与 :func:`pe_tables` 使用同一解析器，但省略原始导入条目 JSON，供特征提取器
    直接使用。Rust 不可用或调用失败时返回 ``None``。
    """
    return _pe_tables_call("pe_tables_summary", data, sections, size_of_headers, is64)


def pe_tables_available() -> bool:
    """当前加载的 Rust 核心是否提供 PE 导入/导出表解析 C ABI。"""
    if not _ensure_loaded():
        return False
    return _functions.get("pe_tables") is not None


def pe_tables_summary_available() -> bool:
    """当前加载的 Rust 核心是否提供 PE 热路径摘要 C ABI。"""
    if not _ensure_loaded():
        return False
    return _functions.get("pe_tables_summary") is not None


def pe_feature_tables(
    data: bytes | bytearray | memoryview,
    sections: list[int] | tuple[int, ...],
    size_of_headers: int,
    is64: bool,
) -> dict[str, Any] | None:
    """Rust PE 特征表紧凑摘要：预聚合导出统计 + 导入特征。

    返回 ``{"export_features": {...}, "import_features": {...}}``，导出表只
    传前 20 个导出名预览、名称长度汇总和 256 桶字节直方图，避免大 DLL 的
    完整导出名/序号跨边界。旧 DLL 或调用失败时返回 ``None``。
    """
    return _pe_tables_call("pe_feature_tables", data, sections, size_of_headers, is64)


def pe_feature_tables_available() -> bool:
    """当前加载的 Rust 核心是否提供紧凑 PE 特征表 C ABI。"""
    if not _ensure_loaded():
        return False
    return _functions.get("pe_feature_tables") is not None


def pe_infection_check(data: bytes | bytearray | memoryview) -> dict[str, Any] | None:
    """Rust PE 感染静态预检直通 C ABI。

    返回 ``{"action": "clean"}`` 表示可确定无感染特征，调用方可直接结束
    检查；返回 ``{"action": "fallback", ...}`` 表示存在结构变种或旧式入口/
    导入/TLS 劫持前置条件，需由 Python 完整复检并生成修复计划。旧版核心
    缺少该符号、数据为空或调用异常时返回 ``None``，由上层回退 Python。
    """
    if not _ensure_loaded():
        return None
    direct = _functions.get("pe_infection_check")
    if direct is None:
        return None
    raw = data if isinstance(data, bytes) else bytes(data)
    try:
        ptr = direct(raw if raw else b"", len(raw))
        if not ptr:
            return None
        result = _consume_c_json(ptr)
    except Exception:  # noqa: BLE001 - 直通失败由上层回退 Python
        return None
    return result if isinstance(result, dict) else None


def pe_infection_check_available() -> bool:
    """当前加载的 Rust 核心是否提供 PE 感染静态预检直通 C ABI。"""
    if not _ensure_loaded():
        return False
    return _functions.get("pe_infection_check") is not None


def pe_info(data: bytes | bytearray | memoryview) -> dict[str, Any] | None:
    """Rust 原生 PE 头/节区/调试目录/校验和解析直通。

    返回包含 file_header、optional_header、sections、pdb_path_hex、
    computed_checksum 的字典；非标准 PE 或 Rust 不可用时返回 ``None``，
    由上层回退 pefile 原路径。
    """
    if not _ensure_loaded():
        return None
    direct = _functions.get("pe_info")
    if direct is None:
        return None
    raw = data if isinstance(data, bytes) else bytes(data)
    buf = ctypes.c_char_p(raw) if raw else None
    try:
        ptr = direct(
            ctypes.cast(buf, ctypes.c_void_p) if buf is not None else None,
            len(raw),
        )
        if not ptr:
            return None
        result = _consume_c_json(ptr)
    except Exception:  # noqa: BLE001 - 直通失败由 pefile 回退
        return None
    return result if isinstance(result, dict) else None


def pe_info_available() -> bool:
    """当前加载的 Rust 核心是否提供原生 PE 元数据解析 C ABI。"""
    if not _ensure_loaded():
        return False
    return _functions.get("pe_info") is not None


def info(*, refresh: bool = False) -> dict[str, Any]:
    global _info_cache
    if not _ensure_loaded():
        return {"available": False, "error": load_error()}
    with _lock:
        if _info_cache is None or refresh:
            _info_cache = call("system.info")
        return dict(_info_cache)


def status() -> dict[str, Any]:
    if not _ensure_loaded():
        return {
            "available": False, "backend": "python-fallback",
            "lib_path": "", "error": load_error(),
        }
    try:
        data = info()
    except Exception as exc:  # noqa: BLE001
        return {
            "available": False, "backend": "python-fallback",
            "lib_path": _lib_path, "error": f"{type(exc).__name__}: {exc}",
        }
    return {
        "available": True, "backend": "rust", "lib_path": _lib_path,
        "version": data.get("version") or version(), "abi_version": data.get("abi_version"),
        "pq": data.get("pq") or {}, "scan": data.get("scan") or {},
        "traffic": data.get("traffic") or {}, "oem": data.get("oem") or {},
        "logs": data.get("logs") or {}, "apiguard": data.get("apiguard") or {},
        "apirules": data.get("apirules") or {},
        "realtime": data.get("realtime") or {}, "script": data.get("script") or {},
        "tools": data.get("tools") or {},
    }


def _realtime_path_bytes(path: str | os.PathLike[str]) -> bytes | None:
    try:
        path_text = os.fspath(path)
        if isinstance(path_text, bytes):
            path_text = os.fsdecode(path_text)
        return path_text.encode("utf-8")
    except Exception:  # noqa: BLE001
        return None


def realtime_scan(path: str | os.PathLike[str], *, max_prefix: int | None = None) -> dict[str, Any]:
    """Rust 实时快扫：流式 SHA-256 + 头部特征 + PE 资源节感染快速判据。

    新版核心优先走 ``dreamav_realtime_scan_path`` 直通 C ABI：不再把请求/
    结果各包一层 JSON 往返；旧版核心缺少该符号时自动退回 ``realtime.scan``。
    """
    if not _ensure_loaded():
        raise RustCoreUnavailable(load_error())
    funcs = _functions
    direct = funcs.get("realtime_scan_path")
    if direct is None:
        fields: dict[str, Any] = {"path": os.fspath(path)}
        if max_prefix is not None:
            # Field name must match Rust `handle_scan` (max_scan_prefix).
            fields["max_scan_prefix"] = int(max_prefix)
        return call("realtime.scan", **fields)
    path_bytes = _realtime_path_bytes(path)
    if path_bytes is None:
        raise RustCoreError("实时快扫路径编码失败")
    path_buf = ctypes.create_string_buffer(path_bytes, len(path_bytes))
    ptr = direct(
        ctypes.cast(path_buf, ctypes.c_void_p),
        len(path_bytes),
        int(max_prefix or 0),
    )
    if not ptr:
        raise RustCoreError("Rust 核心返回空指针")
    try:
        raw = ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        funcs["free"](ptr)
    return _parse_response(raw)


def realtime_scan_handle(
    handle: int,
    path: str | os.PathLike[str],
    *,
    expected_size: int | None = None,
    max_prefix: int | None = None,
) -> dict[str, Any]:
    """直接扫描已打开并校验过的 Windows 文件句柄。

    Rust 侧仅借用句柄并复制一份独立文件游标，不关闭调用方句柄；路径只用于
    结果展示。`expected_size` 不匹配时 Rust 返回错误，避免扫描到被替换的文件。
    新版核心优先走直通 C ABI，旧版缺少符号时回退 JSON 调用。
    """
    if os.name != "nt":
        raise RustCoreError("句柄扫描仅支持 Windows")
    raw_handle = int(handle)
    if raw_handle <= 0:
        raise RustCoreError("无效文件句柄")
    if not _ensure_loaded():
        raise RustCoreUnavailable(load_error())
    funcs = _functions
    direct = funcs.get("realtime_scan_handle")
    if direct is None:
        fields: dict[str, Any] = {"handle": raw_handle, "path": os.fspath(path)}
        if expected_size is not None:
            fields["expected_size"] = int(expected_size)
        if max_prefix is not None:
            fields["max_scan_prefix"] = int(max_prefix)
        return call("realtime.scan_handle", **fields)
    path_bytes = _realtime_path_bytes(path)
    if path_bytes is None:
        raise RustCoreError("实时快扫路径编码失败")
    path_buf = ctypes.create_string_buffer(path_bytes, len(path_bytes))
    ptr = direct(
        raw_handle,
        ctypes.cast(path_buf, ctypes.c_void_p),
        len(path_bytes),
        int(expected_size or 0),
        int(max_prefix or 0),
    )
    if not ptr:
        raise RustCoreError("Rust 核心返回空指针")
    try:
        raw = ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        funcs["free"](ptr)
    return _parse_response(raw)


def realtime_info() -> dict[str, Any]:
    return call("realtime.info")


def _parse_response(text: str) -> Any:
    try:
        response = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RustCoreError(f"Rust 核心返回非 JSON：{exc}") from exc
    if not isinstance(response, dict) or not response.get("ok"):
        raise RustCoreError(str((response or {}).get("error") or "Rust 核心调用失败"))
    return response.get("result")


def script_scan(text: str, kind: str = "script") -> dict[str, Any]:
    """Rust 脚本规则引擎：在已解码文本上执行合并后的规则匹配。

    新版核心优先走 `dreamav_script_scan` 直通 C ABI：直接传 UTF-8 缓冲，
    不再把整段脚本包成 JSON 往返，显著降低大脚本的峰值内存与耗时；
    旧版核心缺少该符号时自动退回通用 JSON 调用。
    """
    if not _ensure_loaded():
        raise RustCoreUnavailable(load_error())
    funcs = _functions
    direct = funcs.get("script_scan")
    if direct is None:
        return call("script.scan", text=text, kind=kind)
    text_bytes = text.encode("utf-8")
    kind_bytes = (kind or "script").encode("utf-8")
    ptr = direct(text_bytes, len(text_bytes), kind_bytes, len(kind_bytes))
    if not ptr:
        raise RustCoreError("Rust 核心返回空指针")
    try:
        raw = ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        funcs["free"](ptr)
    return _parse_response(raw)


def script_analyze(data: bytes, suffix: str = "") -> dict[str, Any] | None:
    """Rust 字节级脚本分析：识别编码、截断 4M 字符、格式闸门并直接扫描。

    返回 ``None`` 表示旧版核心没有该直通 ABI，调用方需走原有 Python 解码链；
    返回 ``{"handled": false}`` 表示 cp936/latin-1 等需要 Python 回退解码。
    """
    if not _ensure_loaded():
        return None
    funcs = _functions
    direct = funcs.get("script_analyze")
    if direct is None:
        return None
    if not isinstance(data, bytes):
        data = bytes(data)
    suffix_bytes = (suffix or "").encode("utf-8")
    ptr = direct(data, len(data), suffix_bytes, len(suffix_bytes))
    if not ptr:
        raise RustCoreError("Rust 核心返回空指针")
    try:
        raw = ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        funcs["free"](ptr)
    return _parse_response(raw)


def realtime_watcher_path() -> Path | None:
    """定位 Rust 原生实时监控 sidecar (`dreamav-realtime`)。"""
    suffix = ".exe" if os.name == "nt" else ""
    names = (f"dreamav-realtime{suffix}",)
    candidates: list[Path] = []
    env_bin = os.environ.get("DREAMAV_RUST_REALTIME", "").strip()
    if env_bin:
        candidates.append(Path(env_bin))
    if _ensure_loaded() and _lib_path:
        candidates.extend(Path(_lib_path).resolve().parent / name for name in names)
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidates.extend(Path(str(sys._MEIPASS)) / "rust" / "dreamav-core" / name for name in names)
    deploy_root = _deploy_root()
    candidates.extend(deploy_root / "rust" / "dreamav-core" / name for name in names)
    for base in (deploy_root, _PROJECT_ROOT):
        for profile in ("release", "debug"):
            candidates.extend(base / "rust" / "dreamav-core" / "target" / profile / name for name in names)
    seen: set[str] = set()
    for item in candidates:
        key = str(item)
        if key in seen:
            continue
        seen.add(key)
        if item.is_file():
            return item
    return None


def cli_path() -> Path | None:
    """Return the built `dreamav-core-cli` executable next to the shared library."""
    suffix = ".exe" if os.name == "nt" else ""
    names = (f"dreamav-core-cli{suffix}",)
    candidates: list[Path] = []
    env_cli = os.environ.get("DREAMAV_RUST_CORE_CLI", "").strip()
    if env_cli:
        candidates.append(Path(env_cli))
    if _ensure_loaded() and _lib_path:
        candidates.extend(Path(_lib_path).resolve().parent / name for name in names)
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidates.extend(Path(str(sys._MEIPASS)) / "rust" / "dreamav-core" / name for name in names)
    deploy_root = _deploy_root()
    candidates.extend(deploy_root / "rust" / "dreamav-core" / name for name in names)
    for base in (deploy_root, _PROJECT_ROOT):
        for profile in ("release", "debug"):
            candidates.extend(base / "rust" / "dreamav-core" / "target" / profile / name for name in names)
    seen: set[str] = set()
    for item in candidates:
        key = str(item)
        if key in seen:
            continue
        seen.add(key)
        if item.is_file():
            return item
    return None


def read_file_capped(
    path: str | os.PathLike[str],
    max_bytes: int,
    *,
    size_hint: int | None = None,
) -> tuple[bytes, str, bool] | None:
    """Rust 流式读文件前缀 + 整文件 SHA-256。

    成功返回 ``(prefix, sha256, truncated)``；共享库不可用、缓冲区不足或路径
    编码失败时返回 ``None``，调用方应回退 Python 读取路径（保证异常语义一致）。
    """
    if not _ensure_loaded():
        return None
    if max_bytes < 0:
        return None
    try:
        path_text = os.fspath(path)
        if isinstance(path_text, bytes):
            path_text = os.fsdecode(path_text)
        path_bytes = path_text.encode("utf-8")
    except Exception:  # noqa: BLE001
        return None
    cap = max_bytes if size_hint is None or size_hint < 0 else min(max_bytes, int(size_hint))
    # 空文件不会进入此路径，但保证至少分配 1 字节以提供有效指针。
    cap = max(1, int(cap))
    out = ctypes.create_string_buffer(cap)
    sha = ctypes.create_string_buffer(64)
    truncated = ctypes.c_ubyte(0)
    path_buf = ctypes.create_string_buffer(path_bytes, len(path_bytes))
    try:
        written = _functions["read_capped"](
            ctypes.cast(path_buf, ctypes.c_void_p),
            len(path_bytes),
            int(max_bytes),
            ctypes.cast(out, ctypes.c_void_p),
            cap,
            ctypes.cast(sha, ctypes.c_void_p),
            64,
            ctypes.byref(truncated),
        )
    except Exception:  # noqa: BLE001
        return None
    if written < 0 or written > cap:
        return None
    return out.raw[:written], sha.raw[:64].decode("ascii", "replace"), bool(truncated.value)


def read_handle_bytes(
    handle: int,
    expected_size: int,
    *,
    max_bytes: int | None = None,
) -> bytes | None:
    """在 Rust 内从已验证的 Windows 文件句柄读取精确字节数。

    与 ``read_open_file`` 不同，本函数要求实际大小严格等于 ``expected_size``，
    读取失败、文件大小变化、旧 DLL 或非 Windows 时返回 ``None``，调用方回退
    Python 读取路径。Rust 侧借用句柄并恢复文件游标，不关闭调用方句柄。
    """
    if os.name != "nt" or not _ensure_loaded():
        return None
    funcs = _functions
    alloc = funcs.get("read_handle_bytes")
    free = funcs.get("free_bytes")
    if alloc is None or free is None:
        return None
    size = int(expected_size)
    limit = size if max_bytes is None else int(max_bytes)
    if handle <= 0 or size <= 0 or limit < size:
        return None
    ptr = ctypes.c_void_p()
    length = ctypes.c_size_t(0)
    try:
        code = alloc(int(handle), size, limit, ctypes.byref(ptr), ctypes.byref(length))
    except Exception:  # noqa: BLE001
        return None
    try:
        if code != 0 or not ptr.value or int(length.value) != size:
            return None
        return ctypes.string_at(ptr.value, size)
    finally:
        if ptr.value and length.value:
            try:
                free(ptr, ctypes.c_size_t(length.value))
            except Exception:  # noqa: BLE001
                pass


def sha256_bytes(data: bytes | bytearray | memoryview) -> str | None:
    if not _ensure_loaded():
        return None
    raw = bytes(data)
    out = ctypes.create_string_buffer(64)
    buf = ctypes.create_string_buffer(raw, len(raw)) if raw else None
    code = _functions["sha256"](
        ctypes.cast(buf, ctypes.c_void_p) if buf is not None else None,
        len(raw),
        ctypes.cast(out, ctypes.c_void_p),
        64,
    )
    if code != 0:
        return None
    return out.raw[:64].decode("ascii", "replace")


def sha256_file_hex(path: str | os.PathLike[str]) -> str | None:
    """在 Rust 内流式哈希磁盘文件（与 scan.features/realtime.scan 共用哈希实现）。

    共享库不可用、路径编码失败或文件读取失败时返回 ``None``，由调用方按
    原有语义回退 Python 或抛出对应异常。
    """
    if not _ensure_loaded():
        return None
    try:
        path_text = os.fspath(path)
        if isinstance(path_text, bytes):
            path_text = os.fsdecode(path_text)
        path_bytes = path_text.encode("utf-8")
    except Exception:  # noqa: BLE001
        return None
    out = ctypes.create_string_buffer(64)
    path_buf = ctypes.create_string_buffer(path_bytes, len(path_bytes))
    try:
        code = _functions["sha256_file"](
            ctypes.cast(path_buf, ctypes.c_void_p),
            len(path_bytes),
            ctypes.cast(out, ctypes.c_void_p),
            64,
        )
    except Exception:  # noqa: BLE001
        return None
    if code != 0:
        return None
    digest = out.raw[:64].decode("ascii", "replace").lower()
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        return None
    return digest


def hash_file(path: str | os.PathLike[str]) -> dict[str, Any]:
    return call("scan.hash", path=os.fspath(path))


def features(path: str | os.PathLike[str], *, max_scan_prefix: int | None = None) -> dict[str, Any]:
    fields: dict[str, Any] = {"path": os.fspath(path)}
    if max_scan_prefix is not None:
        fields["max_scan_prefix"] = int(max_scan_prefix)
    return call("scan.features", **fields)


def batch_features(
    paths: Iterable[str | os.PathLike[str]],
    *,
    max_scan_prefix: int | None = None,
) -> dict[str, Any]:
    fields: dict[str, Any] = {"paths": [os.fspath(p) for p in paths]}
    if max_scan_prefix is not None:
        fields["max_scan_prefix"] = int(max_scan_prefix)
    return call("scan.batch_features", **fields)


def parse_client_hello(data: bytes | bytearray | memoryview) -> dict[str, Any] | None:
    """Parse a TLS ClientHello through Rust; None only when the core is unavailable."""
    if not _ensure_loaded():
        return None
    raw = bytes(data or b"")
    try:
        result = call("traffic.parse_client_hello", data_b64=base64.b64encode(raw).decode("ascii"))
        if isinstance(result, dict):
            return {"ok": True, **result}
        return {"ok": False, "error": "Rust ClientHello 解析返回无效结果"}
    except RustCoreError as exc:
        return {"ok": False, "error": str(exc)}


def extract_tls_certificates(data: bytes | bytearray | memoryview) -> list[bytes] | None:
    """Extract DER certificates from plaintext TLS handshake records via Rust."""
    if not _ensure_loaded():
        return None
    raw = bytes(data or b"")
    try:
        result = call("traffic.extract_certificates", data_b64=base64.b64encode(raw).decode("ascii"))
    except RustCoreError:
        return None
    if not isinstance(result, dict):
        return []
    out: list[bytes] = []
    for item in result.get("certificates") or []:
        try:
            out.append(base64.b64decode(str(item)))
        except Exception:  # noqa: BLE001
            continue
    return out


def parse_http(raw: bytes | bytearray | str, direction: str = "outbound") -> dict[str, Any] | None:
    """Parse one HTTP/1.x message through Rust; None only when unavailable."""
    if not _ensure_loaded():
        return None
    payload = raw.encode("utf-8", "replace") if isinstance(raw, str) else bytes(raw or b"")
    try:
        result = call("traffic.parse_http",
                      raw_b64=base64.b64encode(payload).decode("ascii"),
                      direction=str(direction or "outbound"))
    except RustCoreError as exc:
        return {"ok": False, "error": str(exc)}
    if isinstance(result, dict):
        return {"ok": True, **result}
    return {"ok": False, "error": "Rust HTTP 解析返回无效结果"}


def inspect_http_exploit(
    method: str,
    url: str,
    headers: Any = None,
    body: str = "",
) -> dict[str, Any] | None:
    """Run the Rust HTTP exploit-request shield; None when core/operation unavailable."""
    if not _ensure_loaded():
        return None
    pairs: list[list[str]] = []
    try:
        if isinstance(headers, dict):
            items = list(headers.items())
        elif headers is not None and hasattr(headers, "items"):
            items = list(headers.items())
        elif isinstance(headers, (list, tuple)):
            items = list(headers)
        else:
            items = []
        for pair in items[:64]:
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                key, value = pair
                pairs.append([str(key)[:128], str(value)[:1024]])
    except Exception:  # noqa: BLE001 - 异常输入统一按无头字段处理
        pairs = []
    try:
        result = call(
            "traffic.inspect_exploit",
            method=str(method or "")[:16],
            url=str(url or "")[:4096],
            headers=pairs,
            body=str(body or "")[:8192],
        )
    except RustCoreError:
        return None
    if isinstance(result, dict):
        return {"ok": True, **result}
    return None


def exploit_rules() -> list[dict[str, Any]] | None:
    """Return the Rust exploit-shield rule catalog; None when unavailable."""
    if not _ensure_loaded():
        return None
    try:
        result = call("traffic.exploit_rules")
    except RustCoreError:
        return None
    if isinstance(result, dict) and isinstance(result.get("rules"), list):
        return list(result["rules"])
    return None


def oem_scan(path: str | os.PathLike[str]) -> dict[str, Any] | None:
    """Run the Rust reference OEM engine protocol query; None if core unavailable."""
    if not _ensure_loaded():
        return None
    return call("oem.scan", path=os.fspath(path))


def boot_analyze(
    *,
    mbr: bytes = b"",
    gpt_primary: bytes | None = None,
    gpt_backup: bytes | None = None,
    vbrs: list[dict[str, Any]] | None = None,
    sector_size: int = 512,
    disk_size: int | None = None,
) -> dict[str, Any] | None:
    """Run Rust read-only MBR/GPT/VBR analysis; None if core/op unavailable."""
    if not _ensure_loaded():
        return None
    fields: dict[str, Any] = {
        "mbr": base64.b64encode(bytes(mbr or b"")).decode("ascii"),
        "sector_size": int(sector_size),
    }
    if gpt_primary:
        fields["gpt_primary"] = base64.b64encode(bytes(gpt_primary)).decode("ascii")
    if gpt_backup:
        fields["gpt_backup"] = base64.b64encode(bytes(gpt_backup)).decode("ascii")
    if disk_size:
        fields["disk_size"] = int(disk_size)
    if vbrs:
        encoded = []
        for item in vbrs:
            encoded.append({
                "name": str(item.get("name") or ""),
                "data": base64.b64encode(bytes(item.get("data") or b"")).decode("ascii"),
            })
        fields["vbrs"] = encoded
    try:
        result = call("boot.analyze", **fields)
    except (RustCoreError, TypeError, ValueError):
        return None
    if isinstance(result, dict) and result.get("schema") == 1:
        return result
    return None


def boot_available() -> bool:
    """Whether the loaded Rust core advertises the boot.analyze operation."""
    try:
        data = info()
    except Exception:  # noqa: BLE001
        return False
    boot = data.get("boot") if isinstance(data, dict) else None
    return isinstance(boot, dict) and "boot.analyze" in (boot.get("ops") or [])


def guardcmd_available() -> bool:
    """Whether the loaded Rust core advertises the guardcmd.match engine."""
    try:
        data = info()
    except Exception:  # noqa: BLE001
        return False
    section = data.get("guardcmd") if isinstance(data, dict) else None
    return isinstance(section, dict) and "guardcmd.match" in (section.get("ops") or [])


def guardcmd_uses_direct_match() -> bool:
    """Whether the loaded Rust core exposes the direct command-match C ABI."""
    if not _ensure_loaded():
        return False
    return _functions.get("guardcmd_match_csv") is not None


def guardcmd_match_direct(
    command: str,
    mode: str | int = "first",
    disabled: Any = (),
) -> list[int] | None:
    """Match a command line through the direct guardcmd C ABI.

    Returns matched rule indexes (``[]`` when no rule matched), or ``None`` if
    the symbol is unavailable / the call failed so the caller can fall back to
    the JSON ``guardcmd.match`` path.  No JSON envelope or response object is
    built on this hot path.
    """
    if not _ensure_loaded():
        return None
    direct = _functions.get("guardcmd_match_csv")
    if direct is None:
        return None
    if isinstance(mode, int):
        mode_id = mode
    else:
        mode_id = {"first": 0, "sensitive_first": 1, "all": 2}.get(str(mode), -1)
    if mode_id not in (0, 1, 2):
        return None
    command_bytes = str(command or "").encode("utf-8")
    disabled_bytes = (
        "\n".join(str(item) for item in disabled if item).encode("utf-8")
        if disabled else b""
    )
    command_ref = ctypes.c_char_p(command_bytes)
    disabled_ref = ctypes.c_char_p(disabled_bytes)
    ptr = direct(
        ctypes.cast(command_ref, ctypes.c_void_p),
        len(command_bytes),
        mode_id,
        ctypes.cast(disabled_ref, ctypes.c_void_p),
        len(disabled_bytes),
    )
    if not ptr:
        return None
    try:
        raw = ctypes.string_at(ptr).decode("ascii", "strict")
    except UnicodeDecodeError:
        return None
    finally:
        _functions["free"](ptr)
    if not raw:
        return []
    try:
        return [int(part) for part in raw.split(",")]
    except ValueError:
        return None


def behaviorgraph_available() -> bool:
    """Whether the loaded Rust core advertises the behaviorgraph engine."""
    try:
        data = info()
    except Exception:  # noqa: BLE001
        return False
    section = data.get("behaviorgraph") if isinstance(data, dict) else None
    return isinstance(section, dict) and "behaviorgraph.create" in (section.get("ops") or [])


def correlator_available() -> bool:
    """Whether the loaded Rust core advertises the behavior correlator engine."""
    try:
        data = info()
    except Exception:  # noqa: BLE001
        return False
    section = data.get("correlator") if isinstance(data, dict) else None
    return isinstance(section, dict) and "correlator.create" in (section.get("ops") or [])


def smartguard_available() -> bool:
    """Whether the loaded Rust core advertises the smartguard rule engine."""
    try:
        data = info()
    except Exception:  # noqa: BLE001
        return False
    section = data.get("smartguard") if isinstance(data, dict) else None
    return isinstance(section, dict) and "smartguard.scan" in (section.get("ops") or [])


def adaptive_available() -> bool:
    """Whether the loaded Rust core advertises the adaptive defense engine."""
    try:
        data = info()
    except Exception:  # noqa: BLE001
        return False
    section = data.get("adaptive") if isinstance(data, dict) else None
    return isinstance(section, dict) and "adaptive.create" in (section.get("ops") or [])


def query_jsonl_log(
    path: str | os.PathLike[str],
    fmt: str,
    *,
    lines: int = 500,
    bytes_per_line: int = 700,
    query: str = "",
    level: str = "",
    category: str = "",
    since: float = 0.0,
    before: float = 0.0,
    tz_offset: int = 0,
) -> dict[str, Any]:
    """Run one structured JSONL log query in Rust (guard/scan/ops/network)."""
    return call(
        "log.query_jsonl",
        path=os.fspath(path),
        format=str(fmt),
        lines=int(lines),
        bytes_per_line=int(bytes_per_line),
        query=str(query or ""),
        level=str(level or ""),
        category=str(category or ""),
        since=float(since or 0.0),
        before=float(before or 0.0),
        tz_offset=int(tz_offset),
    )


def lgbm_available() -> bool:
    """当前加载的 Rust 核心是否提供原生 LightGBM 推理 C ABI。"""
    if not _ensure_loaded():
        return False
    return (
        _functions.get("lgbm_load_file") is not None
        and _functions.get("lgbm_info") is not None
        and _functions.get("lgbm_predict") is not None
    )


def lgbm_load_file(path: str | os.PathLike[str]) -> int:
    """加载一个数值型 LightGBM 文本模型，返回句柄；失败返回 0。"""
    if not _ensure_loaded():
        return 0
    fn = _functions.get("lgbm_load_file")
    if fn is None:
        return 0
    raw = os.fspath(path).encode("utf-8")
    try:
        return int(fn(raw, len(raw)) or 0)
    except Exception:  # noqa: BLE001 - 调用方回退 Python LightGBM
        return 0


def lgbm_model_info(handle: int) -> tuple[int, int] | None:
    """返回 (num_features, num_trees)；句柄失效时返回 None。"""
    if not _ensure_loaded():
        return None
    fn = _functions.get("lgbm_info")
    if fn is None or not handle:
        return None
    n_features = ctypes.c_uint32()
    n_trees = ctypes.c_uint32()
    try:
        code = fn(int(handle), ctypes.byref(n_features), ctypes.byref(n_trees))
    except Exception:  # noqa: BLE001
        return None
    if code != 0:
        return None
    return int(n_features.value), int(n_trees.value)


def lgbm_predict(handle: int, features: Any) -> Any:
    """对 numpy float32 特征矩阵执行原生树推理，失败返回 None。"""
    if not _ensure_loaded():
        return None
    fn = _functions.get("lgbm_predict")
    if fn is None or not handle:
        return None
    import numpy as np

    try:
        arr = np.ascontiguousarray(features, dtype=np.float32)
        if arr.ndim == 1:
            arr = arr.reshape(1, -1)
        if arr.ndim != 2:
            return None
        n_rows, n_features = int(arr.shape[0]), int(arr.shape[1])
        out = np.empty(n_rows, dtype=np.float64)
        code = fn(
            int(handle),
            ctypes.cast(arr.ctypes.data, ctypes.c_void_p),
            n_rows,
            n_features,
            ctypes.cast(out.ctypes.data, ctypes.c_void_p),
        )
        if code != 0:
            return None
        return out
    except Exception:  # noqa: BLE001
        return None


def lgbm_free(handle: int) -> None:
    if not handle or not _ensure_loaded():
        return
    fn = _functions.get("lgbm_free")
    if fn is None:
        return
    try:
        fn(int(handle))
    except Exception:  # noqa: BLE001
        pass


def reset_for_tests() -> None:
    """仅测试使用：清空已加载状态，便于验证无库回退路径。"""
    global _loaded, _lib, _lib_path, _load_error, _functions, _info_cache
    with _lock:
        _loaded = False
        _lib = None
        _lib_path = ""
        _load_error = ""
        _functions = {}
        _info_cache = None