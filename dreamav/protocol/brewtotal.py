"""BrewTotal 平台常驻引擎接入（stdin/stdout NDJSON）。

规范：工作区根目录《BrewTotal 引擎与平台交互规范.md》。

设计要点
--------
* 启动后先向 **真 stdout** 写一行 ready JSON，之后一行请求 → 一行响应；
* 启动时把 fd 1/2 重定向到日志文件：stdout 只留协议通道，stderr 绝对静默
  （规范 3.1：日志必须落盘，不得污染 I/O 通道）；
* 支持 EXIT 指令、EOF 退出、畸形 JSON、缺失字段、超时；
* 压缩包（zip/7z）递归拆解并按“最高水位”汇总，details 返回内层检出；
* 单线程阻塞式一问一答（规范 3.3），内部用 daemon 线程做软超时，
  平台强杀时不会因为卡住的扫描线程而无法退出。
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import __version__
from ..config import PROJECT_ROOT, load_config
from ..scan.engine import ScanEngine
from ..scan.verdict import ScanResult, Verdict

READY_MESSAGE = "Engine initialized and ready."
SHUTDOWN_MESSAGE = "Engine is shutting down."
DEFAULT_TIMEOUT_MS = 30_000
DEFAULT_MAX_FILE_MB = 500
DEFAULT_ARCHIVE_DEPTH = 3
# 平台模式默认「极深」：所有文件都按最大拆解深度、全本地引擎扫描。
# 不用云镜/沙箱，不做任何外发；平台请求里的低档位参数不能把它降级。
DEEP_MAX_FILE_MB = 512
DEEP_ARCHIVE_DEPTH = 4
DEEP_ENGINES = (
    "tree", "cnn", "yara", "hashes", "packers", "enzyme",
    "knn", "openset", "modern", "scripts", "fpguard", "receptor", "vision",
)
MAX_ENTRIES = 256
MAX_DETAILS = 64

_RANK = {"Malware": 3, "Suspicious": 2, "Undetected": 1, "Benign": 0}
_ARCHIVE_SUFFIXES = {".zip", ".7z"}
# 这些后缀本身是 ZIP 容器，但语义上是“文档/安装包”，必须整体交给
# 宏/格式/安装包链，不能按普通压缩包拆成 XML/资源文件。
_KNOWN_CONTAINER_SUFFIXES = {
    ".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm",
    ".pptx", ".pptm", ".potx", ".potm", ".pssx", ".odt", ".ods", ".odp",
    ".jar", ".apk", ".aab", ".msix", ".appx", ".vsix", ".nupkg", ".whl",
    ".epub", ".cbz", ".xpi", ".crx",
}
_ZIP_MAGIC = b"PK\x03\x04"
_SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"
# 拆包时单个成员的解压上限：超大 PE 只取前缀分析，不做无界内存解压。
_ENTRY_SCAN_CAP = 64 * 1024 * 1024

_CATEGORY_HINTS = (
    ("ransom", "Ransomware"),
    ("backdoor", "Backdoor"),
    ("trojan", "Trojan"),
    ("worm", "Worm"),
    ("stealer", "Stealer"),
    ("spyware", "Spyware"),
    ("miner", "CoinMiner"),
    ("coin", "CoinMiner"),
    ("dropper", "Dropper"),
    ("downloader", "Downloader"),
    ("adware", "Adware"),
    ("pua", "PUA"),
    ("pup", "PUA"),
    ("exploit", "Exploit"),
    ("hacktool", "HackTool"),
    ("rat", "RAT"),
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return default
    if out != out or out in (float("inf"), float("-inf")):  # NaN / inf
        return default
    return out


def _category_for(text: str, verdict: str) -> str | None:
    low = text.lower()
    for needle, name in _CATEGORY_HINTS:
        if needle in low:
            return name
    if verdict == "Malware":
        return "Malware"
    if verdict == "Suspicious":
        return "Heuristic"
    return None


class _ProtocolIO:
    """把真 stdout 留给协议，fd 1/2 重定向到日志文件。"""

    def __init__(self, log_path: Path) -> None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log = log_path.open("a", encoding="utf-8", buffering=1)
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:  # noqa: BLE001 - 某些宿主 stdout 已被关闭
            pass
        try:
            self._out_fd = os.dup(1)
            os.dup2(self.log.fileno(), 1)
            os.dup2(self.log.fileno(), 2)
        except OSError:
            # 极端环境（无 fd 表）退化：直接复用 sys.stdout，至少保证协议可用
            self._out_fd = -1
        if self._out_fd >= 0:
            self.writer = os.fdopen(self._out_fd, "w", encoding="utf-8", newline="\n", buffering=1)
        else:
            self.writer = sys.stdout

    def send(self, payload: dict[str, Any]) -> None:
        # ensure_ascii=True：纯 ASCII 帧，平台无论用什么编码读都不会破坏 JSON；
        # 中文命中原因会以 \uXXXX 转义出现，仍是合法 UTF-8。
        text = json.dumps(payload, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        self.writer.write(text + "\n")
        self.writer.flush()

    def note(self, message: str) -> None:
        try:
            self.log.write(f"{_utc_now()} {message}\n")
            self.log.flush()
        except Exception:  # noqa: BLE001
            pass


class BrewTotalEngine:
    def __init__(
        self,
        *,
        config_path: str | Path | None = None,
        log_path: str | Path | None = None,
        stdio: _ProtocolIO | None = None,
        deep: bool = True,
    ) -> None:
        root = Path(PROJECT_ROOT)
        self.log_path = Path(log_path) if log_path else root / "data" / "logs" / "brewtotal-engine.log"
        self.io = stdio or _ProtocolIO(self.log_path)
        self.config_path = config_path
        self.deep = bool(deep)
        self.engine: ScanEngine | None = None
        self.engine_basic: ScanEngine | None = None
        self._scan_lock = threading.Lock()
        self._started = time.time()

    @staticmethod
    def _apply_deep_config(config) -> None:
        """把平台常驻引擎固定到本地极深档，并彻底关闭云镜/沙箱外发。

        平台下发的 scan_options 仍用于任务超时和安全预算，但
        ``max_archive_depth`` / ``max_file_size_mb`` / ``enable_heuristics``
        不能再把档位降下来；所有文件都走全本地引擎。
        """
        config.set("engines.enabled", list(DEEP_ENGINES))
        config.set("scan.use_index", False)
        config.set("scan.skip_over_bytes", 0)
        config.set("scan.max_file_bytes", DEEP_MAX_FILE_MB * 1024 * 1024)
        config.set("scan.timeout_seconds", 300.0)
        config.set("scan.debug_log", False)
        config.set("cache.enabled", False)
        config.set("unpack.enabled", True)
        config.set("unpack.max_depth", DEEP_ARCHIVE_DEPTH)
        config.set("vision.enabled", True)
        config.set("fusion.vision_weight", 0.25)
        config.set("url_feeds.auto_update", False)
        config.set("sandbox.enabled", False)
        config.set("cloudmirror.enabled", False)
        config.set("cloudmirror.auto_submit", False)

    # ------------------------------------------------------------------ 启动
    def initialize(self) -> bool:
        try:
            config = load_config(self.config_path)
            if self.deep:
                self._apply_deep_config(config)
            self.engine = ScanEngine(config)
            if self.deep and self.engine.enzyme is not None:
                self.engine.enzyme.max_depth = DEEP_ARCHIVE_DEPTH
            for note in getattr(self.engine, "load_notes", []) or []:
                self.io.note(f"[engine] {note}")
            self.io.note(
                f"[ready] {len(getattr(self.engine, 'load_notes', []) or [])} notes, "
                f"init={time.time() - self._started:.2f}s, version={__version__}, "
                f"deep={self.deep}, cloudmirror=off"
            )
            self.io.send({"engine_status": {"code": "SUCCESS", "message": READY_MESSAGE}})
            # ready 已发出，视觉分支在后台初始化；首个 PE 请求若先到会等这把锁，
            # 但不会再让平台把「启动慢」算进首个扫描任务。
            try:
                threading.Thread(
                    target=self.engine.warm_vision,
                    name="dreamav-vision-warm",
                    daemon=True,
                ).start()
            except Exception:  # noqa: BLE001 - 预热线程起不来只影响首扫延迟
                pass
            return True
        except Exception as exc:  # noqa: BLE001 - 初始化失败也必须给平台一个 JSON 帧
            self.io.note(f"[init-failed] {type(exc).__name__}: {exc}")
            try:
                self.io.send({
                    "engine_status": {
                        "code": "ERR_INITIALIZATION",
                        "message": f"Engine initialization failed: {type(exc).__name__}: {exc}",
                    }
                })
            except Exception:  # noqa: BLE001
                pass
            return False

    def _basic_engine(self) -> ScanEngine:
        """enable_heuristics=false 时用的规则/哈希档（不加载 ML 树与 CNN）。"""
        if self.engine_basic is None:
            config = load_config(self.config_path)
            self.engine_basic = ScanEngine(config, use_tree=False, use_cnn=False)
        return self.engine_basic

    # ------------------------------------------------------------------ 主循环
    def serve(self) -> int:
        stream = getattr(sys.stdin, "buffer", sys.stdin)
        while True:
            raw = stream.readline()
            if not raw:
                self.io.note("[eof] stdin closed, exit 0")
                return 0
            if isinstance(raw, str):
                line = raw.strip()
            else:
                line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            if line.lstrip("\ufeff").startswith("{"):
                try:
                    payload = json.loads(line.lstrip("\ufeff"))
                except json.JSONDecodeError as exc:
                    self.io.send(self._error_payload(None, None, None,
                                                     "ERR_INTERNAL",
                                                     f"Malformed JSON request: {exc}"))
                    continue
                if isinstance(payload, dict) and "command" in payload:
                    if str(payload.get("command", "")).upper() == "EXIT":
                        self.io.send({"engine_status": {"code": "SUCCESS", "message": SHUTDOWN_MESSAGE}})
                        self.io.note("[exit] EXIT command, exit 0")
                        return 0
                    self.io.send(self._error_payload(None, None, None,
                                                     "ERR_INTERNAL",
                                                     f"Unknown command: {payload.get('command')!r}"))
                    continue
                try:
                    self._handle_request(payload)
                except Exception as exc:  # noqa: BLE001 - 单条请求绝不允许带崩引擎
                    self.io.note(f"[request-failed] {type(exc).__name__}: {exc}")
                    self.io.send(self._error_payload(None, None, None, "ERR_INTERNAL",
                                                     f"Request failed: {type(exc).__name__}: {exc}"))
            else:
                # 非 JSON 行：规范 3.5 要求返回错误响应且不退出
                self.io.send(self._error_payload(None, None, None,
                                                 "ERR_INTERNAL",
                                                 "Malformed JSON request received (not a JSON object)."))

    # ------------------------------------------------------------------ 请求
    def _handle_request(self, payload: Any) -> None:
        if not isinstance(payload, dict):
            self.io.send(self._error_payload(None, None, None,
                                             "ERR_INTERNAL", "Request must be a JSON object."))
            return
        task_info = payload.get("task_info") if isinstance(payload.get("task_info"), dict) else {}
        target = payload.get("target") if isinstance(payload.get("target"), dict) else {}
        options = payload.get("scan_options") if isinstance(payload.get("scan_options"), dict) else {}
        task_id = task_info.get("task_id")
        file_path = target.get("file_path")
        file_name = target.get("file_name")
        client_sha = target.get("sha256")

        if not task_id:
            self.io.send(self._error_payload(None, file_path, file_name, "ERR_INTERNAL",
                                             "Missing required field: task_info.task_id"))
            return
        if not file_path:
            self.io.send(self._error_payload(task_id, None, file_name, "ERR_INTERNAL",
                                             "Missing required field: target.file_path"))
            return
        if str(target.get("type", "LOCAL_PATH")).upper() != "LOCAL_PATH":
            self.io.send(self._error_payload(task_id, file_path, file_name, "ERR_UNSUPPORTED",
                                             f"Unsupported target.type: {target.get('type')!r}"))
            return

        path = self._local_path(file_path)
        if not path.exists():
            self.io.send(self._error_payload(task_id, file_path, file_name, "ERR_FILE_ACCESS",
                                             f"File not found: {file_path}"))
            return
        if not path.is_file():
            self.io.send(self._error_payload(task_id, file_path, file_name, "ERR_FILE_ACCESS",
                                             f"Not a regular file: {file_path}"))
            return

        timeout_ms, max_mb, depth, heuristics = self._effective_limits(
            task_info, options, deep=self.deep
        )
        if self.deep:
            self.io.note(
                f"[deep] task={task_id} max_mb={max_mb} depth={depth} "
                f"heuristics={heuristics} cloudmirror=off"
            )
        timeout_s = max(0.05, timeout_ms / 1000.0)
        max_bytes = max(1, max_mb) * 1024 * 1024

        try:
            result = self._run_with_timeout(
                lambda: self._scan_path(path, file_name, client_sha, max_bytes, max(0, depth), heuristics),
                timeout_s,
            )
        except TimeoutError:
            self.io.send(self._error_payload(task_id, file_path, file_name, "ERR_TIMEOUT",
                                             f"Engine internal timeout after {timeout_ms} ms."))
            return
        except Exception as exc:  # noqa: BLE001 - 任何异常都转成 JSON 错误，不崩
            self.io.note(f"[error] task={task_id} {type(exc).__name__}: {exc}")
            self.io.send(self._error_payload(task_id, file_path, file_name, "ERR_INTERNAL",
                                             f"Engine internal error: {type(exc).__name__}: {exc}"))
            return

        payload_out, status_code, message = self._build_response(
            task_id, file_path, file_name, client_sha, result, path
        )
        if "scan_result" in payload_out and status_code in ("SUCCESS", "ERR_PARTIAL"):
            payload_out["engine_metadata"] = {
                "engine_name": "DreamAV",
                "engine_version": __version__,
                "signature_version": self._signature_version(),
                "scan_time_ms": int(round(_safe_float(result.get("elapsed_ms"), 0.0))),
                "scan_timestamp": _utc_now(),
            }
        self.io.send(payload_out)
        metadata = payload_out.get("engine_metadata") or {}
        scan_ms = metadata.get("scan_time_ms")
        if scan_ms is None:
            scan_ms = int(round(_safe_float(result.get("elapsed_ms"), 0.0)))
        verdict_text = (
            payload_out.get("scan_result", {}).get("verdict")
            if "scan_result" in payload_out else "error"
        )
        self.io.note(
            f"[scan] task={task_id} path={file_path} code={status_code} "
            f"verdict={verdict_text} ms={scan_ms}"
        )

    @staticmethod
    def _effective_limits(
        task_info: dict[str, Any],
        options: dict[str, Any],
        *,
        deep: bool,
    ) -> tuple[int, int, int, bool]:
        """平台下发值优先；deep 只做绝对上限，不把平台的小预算抬大。"""
        timeout_ms = int(_safe_float(task_info.get("timeout_ms"), DEFAULT_TIMEOUT_MS)
                         or DEFAULT_TIMEOUT_MS)
        max_mb = int(_safe_float(options.get("max_file_size_mb"), DEFAULT_MAX_FILE_MB)
                     or DEFAULT_MAX_FILE_MB)
        depth = int(_safe_float(options.get("max_archive_depth"), DEFAULT_ARCHIVE_DEPTH)
                    or DEFAULT_ARCHIVE_DEPTH)
        heuristics = bool(options.get("enable_heuristics", True))
        if deep:
            max_mb = min(max_mb, DEEP_MAX_FILE_MB)
            depth = min(depth, DEEP_ARCHIVE_DEPTH)
        return timeout_ms, max_mb, depth, heuristics

    @staticmethod
    def _local_path(file_path: str) -> Path:
        text = str(file_path)
        # 规范要求 / 分隔；Windows 下转成本地分隔符
        if os.name == "nt":
            text = text.replace("/", "\\")
        return Path(text)

    def _run_with_timeout(self, fn, timeout_s: float):
        box: dict[str, Any] = {}

        def target() -> None:
            with self._scan_lock:
                try:
                    box["result"] = fn()
                except Exception as exc:  # noqa: BLE001
                    box["error"] = exc

        worker = threading.Thread(target=target, daemon=True)
        worker.start()
        worker.join(timeout_s)
        if worker.is_alive():
            raise TimeoutError
        if "error" in box:
            raise box["error"]
        return box.get("result")

    # ------------------------------------------------------------------ 扫描
    def _scan_path(
        self,
        path: Path,
        file_name: str | None,
        client_sha: str | None,
        max_bytes: int,
        depth: int,
        heuristics: bool,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        size = path.stat().st_size
        suffix = path.suffix.lower()
        label = str(file_name or path.name)
        real_sha = self._sha256_stream(path)
        data = self._read_capped(path, max_bytes)

        if suffix in _ARCHIVE_SUFFIXES:
            result = self._scan_archive(data, label, max_bytes, depth, heuristics)
        elif suffix in _KNOWN_CONTAINER_SUFFIXES:
            # OOXML/JAR/APK/MSIX 等：整体交给宏/格式链，不按普通 ZIP 拆；
            # 但容器里若带 .ps1/.vbs/.lnk 等脚本成员，仍要单独扫描。
            result = self._scan_blob(
                data, label, size_hint=size, sha=real_sha, heuristics=heuristics,
            )
            if data.startswith(_ZIP_MAGIC):
                supplement = self._scan_zip_script_members(
                    data, label, max_bytes, heuristics,
                )
                if supplement:
                    result = {
                        "result": None, "details": supplement, "archive_errors": [],
                        "kind": "archive",
                    }
        elif self._content_is_archive(data):
            # 内容嗅探：Brew 的冷门样本常带 .gen-<hash> 等伪造后缀，
            # 只按扩展名会漏掉整个压缩包（实测 16 个 ZIP/2 个 7z 全部漏检）。
            result = self._scan_archive(data, label, max_bytes, depth, heuristics)
        else:
            result = self._scan_blob(
                data, label, size_hint=size, sha=real_sha, heuristics=heuristics,
            )
            # 内容嗅探为 MSIX/PSF 的扩展名缺失样本：整体宏/格式链之外，仍单独
            # 扫描包内脚本成员（与 _KNOWN_CONTAINER_SUFFIXES 分支保持一致）。
            if data.startswith(_ZIP_MAGIC):
                try:
                    import zipfile
                    with zipfile.ZipFile(io.BytesIO(data)) as zf:
                        is_msix = any(
                            name.replace("\\", "/").lower() == "appxmanifest.xml"
                            for name in zf.namelist()[:64]
                        )
                except Exception:
                    is_msix = False
                if is_msix:
                    supplement = self._scan_zip_script_members(
                        data, label, max_bytes, heuristics,
                    )
                    if supplement:
                        result = {
                            "result": None, "details": supplement,
                            "archive_errors": [], "kind": "archive",
                        }
        result["elapsed_ms"] = (time.perf_counter() - started) * 1000.0
        result["file_size"] = size
        result["sha256_calculated"] = real_sha
        result["client_sha"] = client_sha
        result["sha_mismatch"] = bool(client_sha and str(client_sha).lower() != real_sha.lower())
        return result

    @staticmethod
    def _read_capped(path: Path, max_bytes: int) -> bytes:
        with path.open("rb") as fh:
            return fh.read(max_bytes)

    @staticmethod
    def _sha256_stream(path: Path) -> str:
        import hashlib

        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()

    def _scan_blob(
        self,
        data: bytes,
        label: str,
        *,
        size_hint: int | None = None,
        sha: str | None = None,
        heuristics: bool = True,
    ) -> dict[str, Any]:
        engine = self.engine if heuristics else self._basic_engine()
        if engine is None:
            raise RuntimeError("engine not initialized")
        truncated = bool(size_hint is not None and int(size_hint) > len(data))
        result: ScanResult = engine.scan_bytes(
            data,
            label=label,
            size_hint=size_hint,
            sha256=sha,
            truncated=truncated,
        )
        return {"result": result, "details": [], "archive_errors": [], "kind": "file"}

    # ---- 压缩包 -------------------------------------------------------
    _SCRIPT_MEMBER_SUFFIXES = {
        ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".bat", ".cmd",
        ".lnk", ".hta", ".wsf", ".sh", ".bash", ".py", ".pl",
    }

    def _scan_zip_script_members(
        self, data: bytes, label: str, max_bytes: int, heuristics: bool,
    ) -> list[dict[str, Any]]:
        """只抽取 ZIP 容器里的脚本/快捷方式成员扫描（用于 MSIX/OOXML 等）。"""
        import zipfile

        out: list[dict[str, Any]] = []
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.is_dir() or len(out) >= MAX_DETAILS:
                        continue
                    name = info.filename.replace("\\", "/")
                    suffix = Path(name).suffix.lower()
                    if suffix not in self._SCRIPT_MEMBER_SUFFIXES:
                        if not self._double_extension(name):
                            continue
                    if int(info.file_size or 0) > min(int(max_bytes), _ENTRY_SCAN_CAP):
                        continue
                    try:
                        with zf.open(info) as fh:
                            raw = fh.read(min(int(max_bytes), _ENTRY_SCAN_CAP))
                    except Exception:
                        continue
                    inner = f"{label}/{name}"
                    sub = self._scan_blob(raw, inner, size_hint=int(info.file_size or 0),
                                          heuristics=heuristics)
                    res: ScanResult = sub["result"]
                    if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                        out.append({
                            "file_path": inner,
                            "threat_name": self._threat_name(res, inner),
                            "verdict": self._verdict_of(res),
                        })
                    elif self._double_extension(name):
                        out.append({
                            "file_path": inner,
                            "threat_name": "HEUR:Trojan.Dropper.DoubleExtension",
                            "verdict": "Suspicious",
                        })
        except Exception:
            return out
        return out

    @staticmethod
    def _content_is_archive(data: bytes) -> bool:
        """按魔数判断是否需要拆包，并排除 OOXML/JAR/APK 等“文档型 ZIP”。"""
        if data.startswith(_SEVENZ_MAGIC) or data.startswith(b"Rar!") or data.startswith(b"\x1f\x8b"):
            return True
        if not data.startswith(_ZIP_MAGIC):
            return False
        try:
            import zipfile

            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = [n.replace("\\", "/").lower() for n in zf.namelist()[:64]]
        except Exception:
            # 打不开就先按普通 ZIP 试一次；真正的损坏包由 _read_zip 记录错误。
            return True
        joined = "\n".join(names)
        if (
            "[content_types].xml" in joined
            or "androidmanifest.xml" in joined
            or "appxmanifest.xml" in joined
            or "meta-inf/manifest.mf" in joined
            or names[:1] == ["mimetype"]
            or joined.startswith("word/")
            or "\nword/" in joined
            or "\nxl/" in joined
            or "\nppt/" in joined
        ):
            return False
        return True

    @staticmethod
    def _double_extension(name: str) -> bool:
        low = str(name).replace("\\", "/").rsplit("/", 1)[-1].lower()
        return bool(
            re.search(
                r"\.(?:pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|zip|rar|7z|iso|mp[34]|avi)"
                r"\.(?:exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|ps1|msi)$",
                low,
            )
        )

    def _scan_archive(
        self,
        data: bytes,
        label: str,
        max_bytes: int,
        depth: int,
        heuristics: bool,
    ) -> dict[str, Any]:
        state: dict[str, Any] = {"details": [], "errors": [], "scanned": 0, "total": 0}

        def handle(name: str, blob: bytes, size_hint: int | None = None) -> None:
            if state["scanned"] >= MAX_ENTRIES or state["total"] >= max_bytes * 8:
                return
            state["scanned"] += 1
            state["total"] += len(blob)
            inner_label = f"{label}/{name}"
            suffix = Path(name).suffix.lower()
            member_is_archive = suffix in _ARCHIVE_SUFFIXES or (
                suffix not in _KNOWN_CONTAINER_SUFFIXES and self._content_is_archive(blob)
            )
            if member_is_archive and depth > 0 and suffix not in _KNOWN_CONTAINER_SUFFIXES:
                sub = self._scan_archive(blob, inner_label, max_bytes, depth - 1, heuristics)
                state["details"].extend(sub.get("details") or [])
                state["errors"].extend(sub.get("archive_errors") or [])
                return
            if len(state["details"]) >= MAX_DETAILS:
                return
            sub = self._scan_blob(
                blob, inner_label, size_hint=size_hint or len(blob), heuristics=heuristics,
            )
            res: ScanResult = sub["result"]
            if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                state["details"].append({
                    "file_path": inner_label,
                    "threat_name": self._threat_name(res, inner_label),
                    "verdict": self._verdict_of(res),
                })
            elif self._double_extension(name):
                # 双扩展名（发票.pdf.exe / ORDER.pdf.vbs）本身就是强投递信号。
                state["details"].append({
                    "file_path": inner_label,
                    "threat_name": "HEUR:Trojan.Dropper.DoubleExtension",
                    "verdict": "Suspicious",
                })

        suffix = Path(label).suffix.lower()
        if suffix == ".zip" or data[:2] == b"PK":
            self._read_zip(data, handle, state["errors"], max_bytes)
        elif suffix == ".7z" or data[:6] == b"7z\xbc\xaf\x27\x1c":
            self._read_7z(data, handle, state["errors"], max_bytes)
        elif data[:2] == b"\x1f\x8b":
            self._read_gzip(data, handle, state["errors"], max_bytes)
        elif data[:4] == b"Rar!":
            self._read_rar(data, handle, state["errors"], max_bytes)
        else:
            # 不认识的容器：按普通字节扫描，不报错（平台可选地看 Undetected）
            base = self._scan_blob(data, label, size_hint=len(data), heuristics=heuristics)
            base["kind"] = "file"
            return base

        return {"result": None, "details": state["details"], "archive_errors": state["errors"],
                "kind": "archive"}

    def _read_zip(self, data: bytes, handle, errors: list[str], max_entry_bytes: int) -> None:
        import zipfile

        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            try:
                import pyzipper

                zf = pyzipper.AESZipFile(io.BytesIO(data))
                zf.setpassword(b"infected")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"zip open failed: {type(exc).__name__}")
                return
        try:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                name = info.filename.replace("\\", "/")
                full_size = int(info.file_size or 0)
                # 超大成员（实测有 576MB/724MB 的 .NET 释放器）只解压前缀，
                # 交给引擎按 truncated 处理；不能直接跳过，否则整个包漏检。
                cap = min(int(max_entry_bytes), _ENTRY_SCAN_CAP)
                limit = cap if full_size > cap else None
                try:
                    pwd = b"infected" if (info.flag_bits & 0x1) else None
                    with zf.open(info, pwd=pwd) as fh:
                        raw = fh.read(limit) if limit else fh.read()
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{name}: {type(exc).__name__}")
                    continue
                handle(name, raw, full_size or len(raw))
        finally:
            try:
                zf.close()
            except Exception:  # noqa: BLE001
                pass

    def _read_gzip(self, data: bytes, handle, errors: list[str], max_entry_bytes: int) -> None:
        import gzip

        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
                raw = fh.read(min(int(max_entry_bytes), _ENTRY_SCAN_CAP))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"gzip decompress failed: {type(exc).__name__}")
            return
        if raw:
            handle("gunzip.bin", raw, len(raw))

    def _read_rar(self, data: bytes, handle, errors: list[str], max_entry_bytes: int) -> None:
        """RAR 用发布包自带的 7z.exe 释放到临时目录（不依赖系统 unrar）。"""
        import subprocess
        import tempfile

        seven = PROJECT_ROOT / "tools" / "unpack_tools" / "7z" / "7z.exe"
        if not seven.exists():
            errors.append("rar: 7z.exe unavailable")
            return
        try:
            with tempfile.TemporaryDirectory(prefix="dreamav-rar-") as tmp:
                root = Path(tmp)
                archive = root / "in.rar"
                archive.write_bytes(data)
                outdir = root / "out"
                outdir.mkdir()
                proc = subprocess.run(
                    [str(seven), "x", "-y", f"-o{outdir}", str(archive)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=60,
                )
                if proc.returncode not in (0, 1):
                    errors.append(f"rar: 7z exit {proc.returncode}")
                    return
                for candidate in outdir.rglob("*"):
                    if not candidate.is_file():
                        continue
                    name = str(candidate.relative_to(outdir)).replace("\\", "/")
                    size = candidate.stat().st_size
                    try:
                        with candidate.open("rb") as fh:
                            raw = fh.read(min(int(max_entry_bytes), _ENTRY_SCAN_CAP))
                    except OSError as exc:
                        errors.append(f"{name}: {type(exc).__name__}")
                        continue
                    handle(name, raw, size or len(raw))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"rar extract failed: {type(exc).__name__}")

    def _read_7z(self, data: bytes, handle, errors: list[str], max_entry_bytes: int) -> None:
        try:
            import py7zr
        except Exception as exc:  # noqa: BLE001
            errors.append(f"py7zr unavailable: {type(exc).__name__}")
            return
        import tempfile

        try:
            with py7zr.SevenZipFile(io.BytesIO(data), mode="r") as zf:
                names = [str(n).replace("\\", "/") for n in zf.getnames()]
                total = 0
                for name in names:
                    try:
                        info = zf.getinfo(name)
                        total += int(getattr(info, "uncompressed", 0) or 0)
                    except Exception:
                        pass
                if total > max_entry_bytes * 8:
                    errors.append(f"7z too large ({total} bytes)")
                    return
                # py7zr 1.1 移除了 read()/readall()，只能先释放到临时目录。
                with tempfile.TemporaryDirectory(prefix="dreamav-7z-") as tmp:
                    zf.extractall(path=tmp)
                    root = Path(tmp).resolve()
                    for name in names:
                        candidate = (root / name).resolve()
                        if root not in candidate.parents and candidate != root:
                            continue
                        if not candidate.is_file():
                            continue
                        size = candidate.stat().st_size
                        cap = min(int(max_entry_bytes), _ENTRY_SCAN_CAP)
                        try:
                            with candidate.open("rb") as fh:
                                raw = fh.read(cap)
                        except OSError as exc:
                            errors.append(f"{name}: {type(exc).__name__}")
                            continue
                        handle(name, raw, size or len(raw))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"7z open failed: {type(exc).__name__}")

    # ------------------------------------------------------------------ 响应
    def _build_response(
        self,
        task_id: str,
        file_path: str,
        file_name: str | None,
        client_sha: str | None,
        result: dict[str, Any],
        path: Path,
    ) -> tuple[dict[str, Any], str, str]:
        calculated = result.get("sha256_calculated") or ""
        target_info = {
            "task_id": task_id,
            "file_path": file_path,
            "file_name": file_name or path.name,
            "sha256": calculated or client_sha,
        }
        status_code = "SUCCESS"
        message = "Scan completed successfully."
        sub_code = 1 if result.get("sha_mismatch") else 0
        kind = result.get("kind", "file")

        if kind == "archive":
            details = result.get("details") or []
            errors = result.get("archive_errors") or []
            verdict_rank = -1
            for item in details:
                verdict_rank = max(verdict_rank, _RANK.get(item.get("verdict", "Undetected"), 1))
            top_verdict = {3: "Malware", 2: "Suspicious", 1: "Undetected", 0: "Benign"}.get(verdict_rank, "Undetected")
            if errors and top_verdict in ("Malware", "Suspicious"):
                status_code, message = "ERR_PARTIAL", "Archive partially scanned; threat found."
            elif errors:
                status_code = "ERR_EXTRACTION"
                message = f"Archive extraction failed: {errors[0]}"
                return self._error_payload(task_id, file_path, file_name, status_code, message), status_code, message
            elif sub_code:
                message += " sha256 mismatch between request and local file."
            scan_result = {
                "verdict": top_verdict,
                # 规范要求 Float 0.0–100.0；Benign 视为确认安全，Undetected 不给置信度。
                "confidence": self._archive_confidence(top_verdict),
                "threat_name": self._archive_threat_name(details, top_verdict),
                "threat_category": _category_for(
                    " ".join(str(d.get("threat_name") or "") for d in details), top_verdict),
                "matched_rules": [],
                "details": details[:MAX_DETAILS],
            }
            return {"target_info": target_info,
                    "engine_status": {"code": status_code, "sub_code": sub_code, "message": message},
                    "scan_result": scan_result}, status_code, message

        res: ScanResult = result.get("result")
        if res is None:
            return self._error_payload(task_id, file_path, file_name, "ERR_INTERNAL",
                                       "Internal error: missing scan result."), "ERR_INTERNAL", ""
        if res.verdict == Verdict.ERROR:
            return self._error_payload(task_id, file_path, file_name, "ERR_INTERNAL",
                                       f"Analysis failed: {res.error or 'unknown error'}"), "ERR_INTERNAL", ""

        verdict = self._verdict_of(res)
        confidence = self._confidence(res, verdict)
        threat_name = self._threat_name(res, path.name) if verdict in ("Malware", "Suspicious") else None
        category = _category_for(f"{res.detection} {' '.join(res.reasons[:6])}", verdict)
        rules = [str(r) for r in (res.reasons or [])][:20]
        for hit in res.yara_hits[:10]:
            rule = hit.get("rule") if isinstance(hit, dict) else str(hit)
            if rule:
                rules.append(str(rule))
        scan_result = {
            "verdict": verdict,
            "confidence": confidence,
            "threat_name": threat_name,
            "threat_category": category,
            "matched_rules": rules,
            "details": [],
        }
        if verdict == "Malware":
            message = "Scan completed: malware detected."
        elif verdict == "Suspicious":
            message = "Scan completed: suspicious sample."
        else:
            message = "Scan completed successfully."
        if sub_code:
            message += " sha256 mismatch between request and local file."
        return {"target_info": target_info,
                "engine_status": {"code": status_code, "sub_code": sub_code, "message": message},
                "scan_result": scan_result}, status_code, message

    @staticmethod
    def _verdict_of(res: ScanResult) -> str:
        if res.verdict == Verdict.MALICIOUS:
            return "Malware"
        if res.verdict == Verdict.SUSPICIOUS:
            return "Suspicious"
        # 干净：命中白名单 / 有效签名 / 系统保护文件 → Benign，否则 Undetected
        reasons = " ".join(str(r) for r in (res.reasons or []))
        if any(word in reasons for word in ("白名单", "签名有效", "受信任", "系统文件")):
            return "Benign"
        return "Undetected"

    @staticmethod
    def _archive_confidence(verdict: str) -> float:
        if verdict in ("Malware", "Benign"):
            return 100.0
        if verdict == "Suspicious":
            return 50.0
        return 0.0

    @staticmethod
    def _confidence(res: ScanResult, verdict: str) -> float:
        score = max(0.0, min(1.0, _safe_float(res.score, 0.0)))
        if verdict in ("Malware", "Suspicious"):
            out = score * 100.0
        else:
            out = (1.0 - score) * 100.0
        return round(max(0.0, min(100.0, out)), 1)

    @staticmethod
    def _threat_name(res: ScanResult, label: str) -> str:
        name = str(res.detection or "").strip()
        if name:
            return name
        if res.verdict == Verdict.MALICIOUS:
            return "Malware.AI.Generic"
        if res.verdict == Verdict.SUSPICIOUS:
            return "Heur.Generic"
        return ""

    @staticmethod
    def _archive_threat_name(details: list[dict[str, Any]], verdict: str) -> str | None:
        for item in details:
            if item.get("threat_name"):
                return str(item["threat_name"])
        return None

    @staticmethod
    def _error_payload(
        task_id: Any,
        file_path: Any,
        file_name: Any,
        code: str,
        message: str,
    ) -> dict[str, Any]:
        return {
            "target_info": {
                "task_id": task_id,
                "file_path": file_path,
                "file_name": file_name,
                "sha256": None,
            },
            "engine_status": {"code": code, "sub_code": 0, "message": message},
        }

    @staticmethod
    def _signature_version() -> str:
        """用 data/models 下最新模型文件的日期当签名版本。

        平台可据此判断是否需要重推模型；因此不能再只看 tree_*.txt——
        stack_v2.json / ECSA ONNX / MalConv / Bitremal 的更新也必须反映出来。
        """
        models = PROJECT_ROOT / "data" / "models"
        try:
            files = [p for p in models.rglob("*") if p.is_file()]
            if not files:
                return "00000000"
            newest = max(files, key=lambda p: p.stat().st_mtime)
            return time.strftime("%Y%m%d", time.localtime(newest.stat().st_mtime))
        except Exception:  # noqa: BLE001
            return "00000000"


def run_server(
    *,
    config_path: str | Path | None = None,
    log_path: str | Path | None = None,
    deep: bool = True,
) -> int:
    server = BrewTotalEngine(config_path=config_path, log_path=log_path, deep=deep)
    server.io.note(f"[boot] pid={os.getpid()} argv={' '.join(sys.argv[1:])} deep={deep}")
    if not server.initialize():
        return 1
    try:
        return server.serve()
    except KeyboardInterrupt:
        return 0
    except Exception as exc:  # noqa: BLE001 - 最后一层兜底：绝不能把异常写到 stderr
        server.io.note(f"[fatal] {type(exc).__name__}: {exc}")
        try:
            # 规范 2.2：错误响应必须保留 target_info 节点（字段可为 null）。
            server.io.send(server._error_payload(
                None, None, None, "ERR_INTERNAL",
                f"Fatal: {type(exc).__name__}: {exc}",
            ))
        except Exception:  # noqa: BLE001
            pass
        return 1


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="dreamav-brewtotal", description="BrewTotal 平台常驻引擎")
    parser.add_argument("--config", default=None, help="配置文件路径（默认 exe 旁 config.json）")
    parser.add_argument("--log-file", default=None, help="内部日志路径（默认 data/logs/brewtotal-engine.log）")
    parser.add_argument("--no-deep", action="store_true",
                        help="兼容旧行为，恢复平台下发档位（默认强制极深、全本地引擎）")
    args = parser.parse_args(argv)
    return run_server(config_path=args.config, log_path=args.log_file, deep=not args.no_deep)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
