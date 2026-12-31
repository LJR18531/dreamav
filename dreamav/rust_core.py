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
    return {
        "call": call,
        "free": free,
        "version": version,
        "read_capped": read_capped,
        "sha256": sha256,
        "script_scan": script_scan_direct,
        "script_analyze": script_analyze_direct,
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
        "script": data.get("script") or {},
    }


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