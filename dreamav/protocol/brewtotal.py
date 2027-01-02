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
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

from .. import __version__
from ..config import PROJECT_ROOT, load_config
from ..scan.engine import ScanCancelled, ScanEngine
from ..scan.verdict import ScanResult, Verdict

READY_MESSAGE = "Engine initialized and ready."
SHUTDOWN_MESSAGE = "Engine is shutting down."
DEFAULT_TIMEOUT_MS = 30_000
DEFAULT_MAX_FILE_MB = 500
DEFAULT_ARCHIVE_DEPTH = 3
# 平台模式默认「极深」：所有文件都按最大拆解深度、全本地引擎扫描。
# 平台版只保留本地扫描能力：不带 Receptor（云镜行为模拟）、不带 CloudMirror（云镜 Pro）
# 与外部 sandbox 外发；其余本地引擎（含烛鉴 hashes、烛龙 cobra、视觉 vision）全部启用。
DEEP_MAX_FILE_MB = 512
DEEP_ARCHIVE_DEPTH = 4
DEEP_ENGINES = (
    "tree", "cnn", "yara", "hashes", "packers", "enzyme",
    "knn", "openset", "modern", "scripts", "fpguard", "cobra", "vision",
)
# 单个压缩包最多扫描的成员数；超过时不再静默跳过，而是在响应 message 里写明
# 达到上限（并且 _read_zip 会优先扫描可执行/脚本/嵌套压缩包成员）。
MAX_ENTRIES = 1024
# 返回给平台的 details 条数上限；注意达到上限后只停止追加 details，
# 绝不能停止扫描剩余成员（旧实现直接 return 会导致后面的恶意文件完全不被扫描）。
MAX_DETAILS = 64

_RANK = {"Malware": 3, "Suspicious": 2, "Undetected": 1, "Benign": 0}
_ARCHIVE_SUFFIXES = {".zip", ".7z"}
# 压缩包内优先扫描的成员后缀（在 MAX_ENTRIES 上限下尽量避免被普通文件垫满）。
_PRIORITY_SUFFIXES = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv",
    ".msi", ".msp", ".msu", ".cab", ".pyd", ".xll", ".xlam", ".bin", ".dat",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".lnk", ".url", ".reg", ".inf", ".chm",
    ".jar", ".py", ".pl", ".sh", ".iso", ".vhd", ".vhdx",
}
# 已知容器（docx/msix/jar 等）内部需要补扫的可执行成员后缀；
# 否则 MSIX 里塞一个 payload.exe 会因只扫脚本成员而漏判（同一 ZIP 改 .zip 后缀却能检出）。
_CONTAINER_EXEC_SUFFIXES = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv",
    ".msi", ".msp", ".msu", ".cab", ".pyd", ".xll", ".xlam",
    ".lnk", ".url", ".reg", ".inf", ".chm", ".vhd", ".vhdx", ".iso",
    ".pyc", ".pyo", ".appref-ms", ".settingcontent-ms", ".scf",
}


class _ScanCancelled(BaseException):
    """内部软超时后用于让扫描线程在下一个检查点尽快退出，释放 _scan_lock。

    与引擎的 ScanCancelled 一样继承 BaseException，避免被各阶段宽泛的
    ``except Exception`` 降级分支误吞后继续长时间扫描。
    """


def _check_cancel(cancel: threading.Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise _ScanCancelled


def _name_suffix(name: str) -> str:
    """取文件名后缀；先去掉 Windows 会忽略的尾部空格/点，避免 ``payload.exe `` 绕过。"""
    base = str(name or "").replace("\\", "/").rsplit("/", 1)[-1].rstrip(" .")
    return Path(base).suffix.lower()


def _store_detail_capped(details: list[dict[str, Any]], item: dict[str, Any]) -> None:
    """追加 details，但不超过 MAX_DETAILS；满额时用更高等级的新条目替换最低等级条目，
    防止前面的低等级诱饵把后面的 Malware 挤出 details。"""
    if len(details) < MAX_DETAILS:
        details.append(item)
        return
    rank = _RANK.get(item.get("verdict", "Undetected"), 1)
    worst_idx = min(
        range(len(details)),
        key=lambda i: _RANK.get(details[i].get("verdict", "Undetected"), 1),
    )
    if rank > _RANK.get(details[worst_idx].get("verdict", "Undetected"), 1):
        details[worst_idx] = item
# 这些后缀本身是 ZIP 容器，但语义上是“文档/安装包”，必须整体交给
# 宏/格式/安装包链，不能按普通压缩包拆成 XML/资源文件。
_KNOWN_CONTAINER_SUFFIXES = {
    ".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm",
    ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm", ".pssx", ".odt", ".ods", ".odp",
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
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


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
        # 日志文件打不开（只读安装目录 / 路径被占用 / 权限不足）不能带崩启动：
        # 依次退到系统临时目录、os.devnull，保证协议通道仍可用且 stderr 依然静默。
        self.log = self._open_log(log_path)
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:  # noqa: BLE001 - 某些宿主 stdout 已被关闭
            pass
        # 先保存原始 stdout/stderr 句柄。若重定向中途失败（例如 stderr 关闭），
        # 必须把 stdout 恢复回协议管道，否则异常分支会一直用 sys.stdout（此时指向
        # 日志文件）应答，平台将永远收不到帧。
        saved_out = saved_err = None
        try:
            saved_out = os.dup(1)
            saved_err = os.dup(2)
            if self.log is not None:
                os.dup2(self.log.fileno(), 1)
                os.dup2(self.log.fileno(), 2)
            self._out_fd = saved_out
            saved_out = None
        except Exception:  # noqa: BLE001
            # 极端环境（无 fd 表 / 日志不可用）退化：恢复原句柄并复用 sys.stdout，
            # 至少保证协议通道仍然指向平台管道。
            if saved_out is not None:
                try:
                    os.dup2(saved_out, 1)
                except Exception:  # noqa: BLE001
                    pass
            if saved_err is not None:
                try:
                    os.dup2(saved_err, 2)
                except Exception:  # noqa: BLE001
                    pass
            self._out_fd = -1
        finally:
            for fd in (saved_out, saved_err):
                if fd is not None:
                    try:
                        os.close(fd)
                    except Exception:  # noqa: BLE001
                        pass
        if self._out_fd >= 0:
            try:
                self.writer = os.fdopen(
                    self._out_fd, "w", encoding="utf-8", newline="\n", buffering=1,
                )
            except Exception:  # noqa: BLE001
                try:
                    os.dup2(self._out_fd, 1)
                except Exception:  # noqa: BLE001
                    pass
                try:
                    os.close(self._out_fd)
                except Exception:  # noqa: BLE001
                    pass
                self._out_fd = -1
                self.writer = sys.stdout
        else:
            self.writer = sys.stdout

    @staticmethod
    def _open_log(log_path: Path):
        candidates = [Path(log_path)]
        try:
            import tempfile
            candidates.append(Path(tempfile.gettempdir()) / "dreamav-brewtotal-engine.log")
        except Exception:  # noqa: BLE001
            pass
        for candidate in candidates:
            try:
                candidate.parent.mkdir(parents=True, exist_ok=True)
                return candidate.open("a", encoding="utf-8", buffering=1)
            except Exception:  # noqa: BLE001
                continue
        try:
            return open(os.devnull, "a", encoding="utf-8")
        except Exception:  # noqa: BLE001
            return None

    def send(self, payload: dict[str, Any]) -> None:
        # ensure_ascii=True：纯 ASCII 帧，平台无论用什么编码读都不会破坏 JSON；
        # 中文命中原因会以 \uXXXX 转义出现，仍是合法 UTF-8。
        text = json.dumps(payload, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        self.writer.write(text + "\n")
        self.writer.flush()

    def note(self, message: str) -> None:
        try:
            if self.log is not None:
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
        # BrewTotal 版永远使用极深最强扫描档：不接受 deep=False（保留参数只为兼容旧调用）。
        self.deep = True
        self.engine: ScanEngine | None = None
        self._scan_lock = threading.Lock()
        self._started = time.time()

    @staticmethod
    def _apply_deep_config(config) -> None:
        """把平台常驻引擎固定到本地极深档，并彻底关闭云镜/沙箱外发。

        平台下发的 scan_options 仍用于任务超时和安全预算，但
        ``max_archive_depth`` / ``max_file_size_mb`` / ``enable_heuristics``
        不能再把档位降下来：**enable_heuristics=false 也照样走极深最强引擎
        （含树 / CNN / 视觉），不存在“基础/规则档”**；所有文件都走全本地引擎。
        """
        config.set("engines.enabled", list(DEEP_ENGINES))
        config.set("scan.use_index", False)
        config.set("scan.skip_over_bytes", 0)
        config.set("scan.max_file_bytes", DEEP_MAX_FILE_MB * 1024 * 1024)
        config.set("scan.timeout_seconds", 300.0)
        config.set("scan.debug_log", False)
        config.set("cache.enabled", False)
        # 扫描期提取出来的东西（拆包/模拟/安装器临时文件）统一放安装目录下的
        # data/tmp，不放 %TEMP% 等外部位置（会被平台拦截）；这不是扫描缓存。
        config.set("scan.temp_dir", str(Path(PROJECT_ROOT) / "data" / "tmp"))
        config.set("unpack.enabled", True)
        config.set("unpack.max_depth", DEEP_ARCHIVE_DEPTH)
        # BrewTotal 打包版（PyInstaller 冻结进程）里 unicorn VM 内存脱壳会在
        # 原生 Emulator.run() 崩溃，隔离 worker 退回一次性 spawn 每次白耗 1.5~2s；
        # 且该层对普通 PE/误报壳（如 PluginManager 被 PEiD 标成 Armadillo）本来
        # 就解不出候选。BrewTotal 只保留静态/UPX/安装包/通用壳拆解。
        config.set("unpack.vm_enabled", False)
        config.set("vision.enabled", True)
        config.set("fusion.vision_weight", 0.25)
        # 树模型高度确信安全（≤0.005）的 PE：视觉融合最高也只能到 ~0.24，
        # 不影响 0.35 可疑阈值；跳过视觉省 ~100ms/文件，签名有效时也跳过无效拆解。
        config.set("fusion.vision_skip_below_tree", 0.005)
        config.set("unpack.skip_signed_clean_below", 0.005)
        # BrewTotal 不依赖 torch：只要包内 ONNX 资产存在就强制走 ONNX 分支，
        # 即使调用方传的是根目录默认配置（malconv.pt / bitremal.pt）也能正常加载。
        models_dir = Path(PROJECT_ROOT) / "data" / "models"
        if (models_dir / "malconv.onnx").is_file():
            config.set("models.cnn", "malconv.onnx")
        if (models_dir / "vision" / "bitremal.onnx").is_file():
            config.set("vision.model", "vision/bitremal.onnx")
            config.set("vision.meta", "vision/bitremal.meta.json")
        # 生产默认已是候选 A 单树（无旧 stack_v2 / tree_aux / ECSA 叠层）。
        # 旧版 config.json 若仍指向旧树与 5 树 + 3 ECSA ONNX 的二级融合，
        # 每个 PE 会多花约 2~4 秒；只要新树资产存在就强制切到候选 A。
        if (models_dir / "leakfree_v1_tree.txt").is_file():
            config.set("models.tree", "leakfree_v1_tree.txt")
            config.set("models.tree_meta", "leakfree_v1_tree.meta.json")
            config.set("models.tree_aux", "")
            config.set("models.tree_aux_meta", "")
            config.set("models.tree_aux_weight", 0.0)
            config.set("stack.enabled", False)
        config.set("url_feeds.auto_update", False)
        # 云镜（Receptor）、云镜 Pro（CloudMirror / VM 沙箱）与外部 sandbox 一律关闭。
        config.set("sandbox.enabled", False)
        config.set("cloudmirror.enabled", False)
        config.set("cloudmirror.auto_submit", False)
        config.set("receptor.enabled", False)
        # 烛龙（内部 key: cobra）本次随全本地引擎一起启用：对象识别 / HVM / DNA / 感染修复。
        config.set("cobra.enabled", True)
        # 平台误报治理（上架评测实测静态高启发误报率偏高）：所有引擎仍全开、证据仍
        # 完整记录，但「仅结构启发式 / 仅 kNN 近邻 / 无模型共识的低精度 YARA」不再
        # 单独把 clean 抬成 suspicious；判定以 tree/CNN/vision 融合模型和高置信规则
        # 为主，避免平台良性文件被静态启发式扫成 Neuron 报毒。
        config.set("heuristics.lift_verdict", False)
        config.set("knn.lift_verdict", False)
        config.set("yara.low_precision_lift", False)

    def _warm_unpack_worker(self) -> None:
        """预热 Enzyme/VM 常驻拆解 worker，避免首个壳样本吃满启动延迟。

        同步完成：若异步预热在平台发 EXIT 时仍在 spawn，子进程可能继承
        stdout 管道导致宿主等不到 EOF。预热失败不阻塞启动，后续按需启动。
        """
        engine = self.engine
        if engine is None:
            return
        try:
            if not bool(engine.config.get("unpack.warm_worker", True)):
                return
        except Exception:  # noqa: BLE001
            return
        started = time.perf_counter()
        try:
            from ..packers.emu_pool import get_warm_worker

            ok = get_warm_worker().warm(timeout=10.0)
            self.io.note(
                f"[unpack] warm_worker prewarm={'ok' if ok else 'failed'} "
                f"elapsed={time.perf_counter() - started:.2f}s"
            )
        except Exception as exc:  # noqa: BLE001
            self.io.note(f"[unpack] warm_worker prewarm error: {type(exc).__name__}: {exc}")

    @staticmethod
    def _required_engine_problems(engine: Any) -> list[str]:
        """核对极深档要求的所有本地引擎是否真的接入并加载成功。

        任何一项缺失都不能假装 ready：BrewTotal 返回 ERR_INITIALIZATION 比
        「平台以为 13 个引擎都在跑，实际少了烛龙/烛鉴/视觉」更安全。
        测试里的轻量 Fake 引擎没有 enabled_engines，直接跳过。
        """
        actual = getattr(engine, "enabled_engines", None)
        if actual is None:
            return []
        problems: list[str] = []
        expected = set(DEEP_ENGINES)
        selected = set(actual)
        missing = sorted(expected - selected)
        extra = sorted(selected - expected)
        if missing:
            problems.append("未生效引擎: " + ", ".join(missing))
        if extra:
            problems.append("意外启用引擎: " + ", ".join(extra))

        def check(name: str, ok: bool) -> None:
            if not ok:
                problems.append(f"{name} 未就绪")

        check("tree", getattr(engine, "tree", None) is not None)
        check("cnn", bool(getattr(engine, "_cnn_wanted", False)
                          and getattr(engine, "_cnn_present", False)))
        yara = getattr(engine, "yara", None)
        check("yara", bool(yara is not None and getattr(yara, "available", False)))
        check("hashes", getattr(engine, "hashes", None) is not None)
        # 烛鉴的本地情报库（DreamAV 自有 SQLite）必须随包可用，缺失即初始化失败。
        check("intel", getattr(engine, "intel", None) is not None
              and bool(getattr(engine.intel, "available", lambda: False)()))
        peid = getattr(engine, "peid", None)
        check("packers", bool(peid is not None and int(getattr(peid, "count", 0) or 0) > 0))
        check("enzyme", getattr(engine, "enzyme", None) is not None)
        check("knn", getattr(engine, "knn", None) is not None)
        check("openset", getattr(engine, "openset", None) is not None)
        check("cobra", getattr(engine, "cobra", None) is not None)
        check("vision", bool(getattr(engine, "_vision_wanted", False)
                             and getattr(engine, "vision", None) is not None))
        return problems

    # ------------------------------------------------------------------ 启动
    def initialize(self) -> bool:
        try:
            config = load_config(self.config_path)
            # 无条件套极深档：无论构造参数 deep 是什么、平台下发什么选项，
            # BrewTotal 都只用最深最强的全本地扫描配置。
            self._apply_deep_config(config)
            # BrewTotal 平台版不用任何扫描缓存：内存结果缓存 / verdict 磁盘缓存由
            # cache.enabled=false 关掉；签名校验磁盘缓存（data/cache/signature_cache.json）
            # 用进程级开关关掉 —— BrewTotal 进程只跑本引擎，不影响别的进程/引擎。
            config.set("cache.enabled", False)
            # 扫描期提取物一律放安装目录下 data/tmp（不放 %TEMP%）。
            config.set("scan.temp_dir", str(Path(PROJECT_ROOT) / "data" / "tmp"))
            from ..scan.trusted_signers import set_disk_cache_enabled

            set_disk_cache_enabled(False)
            self.engine = ScanEngine(config)
            if self.engine.enzyme is not None:
                self.engine.enzyme.max_depth = DEEP_ARCHIVE_DEPTH
            # 视觉分支在 ready 之前同步预热（ONNX 实测 ~0.2s）：全本地引擎档必须
            # 在握手时 13 个引擎都真实就绪，不能等首个 PE 请求才发现模型加载失败。
            try:
                self.engine.warm_vision()
            except Exception as exc:  # noqa: BLE001 - 记录后交给下方统一校验
                self.io.note(f"[vision] warm failed: {type(exc).__name__}: {exc}")
            for note in getattr(self.engine, "load_notes", []) or []:
                self.io.note(f"[engine] {note}")
            problems = self._required_engine_problems(self.engine)
            registry = getattr(getattr(self.engine, "engines_registry", None), "to_list", None)
            reg_text = " ".join(
                f"{item.get('key')}:{item.get('status')}"
                for item in (registry() if callable(registry) else [])
            )
            if problems:
                raise RuntimeError("引擎接入校验失败: " + "; ".join(problems))
            self._warm_unpack_worker()
            self.io.note(
                f"[ready] {len(getattr(self.engine, 'load_notes', []) or [])} notes, "
                f"init={time.time() - self._started:.2f}s, version={__version__}, "
                f"deep={self.deep}, cloudmirror=off, receptor=off, "
                f"engines={','.join(sorted(getattr(self.engine, 'enabled_engines', []) or []))}, "
                f"registry=[{reg_text}]"
            )
            self.io.send({"engine_status": {"code": "SUCCESS", "message": READY_MESSAGE}})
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
                lambda cancel: self._scan_path(
                    path, file_name, client_sha, max_bytes, max(0, depth), heuristics,
                    cancel=cancel,
                ),
                timeout_s,
            )
        except TimeoutError:
            self.io.note(
                f"[timeout] task={task_id} after {timeout_ms} ms; "
                "cancellation requested, waiting worker will exit at next checkpoint"
            )
            self.io.send(self._error_payload(task_id, file_path, file_name, "ERR_TIMEOUT",
                                             f"Engine internal timeout after {timeout_ms} ms."))
            return
        except OSError as exc:
            # 权限不足 / 文件被独占锁定 / 读取中消失：规范要求归为 ERR_FILE_ACCESS。
            self.io.note(f"[file-access] task={task_id} {type(exc).__name__}: {exc}")
            self.io.send(self._error_payload(task_id, file_path, file_name, "ERR_FILE_ACCESS",
                                             f"File access failed: {type(exc).__name__}: {exc}"))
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
        """平台下发值优先；deep 只做绝对上限，不把平台的小预算抬大。

        ``enable_heuristics`` 恒为 True：BrewTotal 不管平台下发什么都不降档，
        永远使用最深最强的扫描引擎（含树 / CNN / 视觉）。
        """
        timeout_ms = int(_safe_float(task_info.get("timeout_ms"), DEFAULT_TIMEOUT_MS)
                         or DEFAULT_TIMEOUT_MS)
        max_mb = int(_safe_float(options.get("max_file_size_mb"), DEFAULT_MAX_FILE_MB)
                     or DEFAULT_MAX_FILE_MB)
        depth = int(_safe_float(options.get("max_archive_depth"), DEFAULT_ARCHIVE_DEPTH)
                    or DEFAULT_ARCHIVE_DEPTH)
        # 故意忽略平台下发的 enable_heuristics=false：不存在降级的基础/规则档。
        heuristics = True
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
        cancel = threading.Event()

        def target() -> None:
            with self._scan_lock:
                if cancel.is_set():
                    return
                try:
                    box["result"] = fn(cancel)
                except _ScanCancelled:
                    return
                except Exception as exc:  # noqa: BLE001
                    box["error"] = exc
                except BaseException as exc:  # noqa: BLE001 - 线程异常也必须回传主线程
                    box["error"] = RuntimeError(
                        f"scan worker aborted: {type(exc).__name__}: {exc}"
                    )

        worker = threading.Thread(target=target, daemon=True)
        worker.start()
        worker.join(timeout_s)
        if worker.is_alive():
            # 软超时：通知扫描线程在下一个检查点退出，避免它长期占着 _scan_lock
            # 让后续请求全部被拖到超时（线程内正在跑的单文件 engine 调用无法强杀）。
            cancel.set()
            raise TimeoutError
        if "error" in box:
            raise box["error"]
        if "result" not in box:
            raise RuntimeError("scan worker exited without a result")
        return box["result"]

    def _maybe_promote_double_extension(
        self, result: dict[str, Any], label: str,
    ) -> dict[str, Any]:
        """顶层文件/压缩包双扩展名（发票.pdf.exe / 发票.pdf.zip）至少标 Suspicious。"""
        if not self._double_extension(label):
            return result
        kind = result.get("kind")
        threat = "HEUR:Trojan.Dropper.DoubleExtension"
        if kind == "file":
            res = result.get("result")
            if isinstance(res, ScanResult):
                if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                    return result
                # 引擎分析失败必须保留 ERR_INTERNAL，不能被文件名启发式伪装成威胁。
                if res.verdict == Verdict.ERROR:
                    return result
                # 显式白名单/受信任签名（Benign）不能被文件名启发式覆盖成可疑，
                # 保持“哈希/白名单优先”的既定判定。
                if res.verdict == Verdict.CLEAN and self._verdict_of(res) == "Benign":
                    return result
            return {
                "result": None,
                "details": [{
                    "file_path": label,
                    "threat_name": threat,
                    "verdict": "Suspicious",
                }],
                "archive_errors": list(result.get("archive_errors") or []),
                "kind": "archive",
                "top_rank": _RANK["Suspicious"],
                "top_threat": threat,
                "limit_notes": list(result.get("limit_notes") or []),
            }
        if kind == "archive":
            if int(result.get("top_rank", -1)) >= _RANK["Suspicious"]:
                return result
            details = list(result.get("details") or [])
            _store_detail_capped(details, {
                "file_path": label,
                "threat_name": threat,
                "verdict": "Suspicious",
            })
            out = dict(result)
            out["details"] = details
            out["top_rank"] = _RANK["Suspicious"]
            out["top_threat"] = threat
            return out
        return result

    def _scan_top_archive(
        self,
        data: bytes,
        label: str,
        size: int,
        sha: str,
        max_bytes: int,
        depth: int,
        heuristics: bool,
        *,
        cancel: threading.Event | None = None,
    ) -> dict[str, Any]:
        """顶层压缩包先尊重整文件哈希黑白名单，再进入拆包。

        旧路径对 .zip/.7z/.rar/.gz 直接拆包，永远不查 hashes 引擎的整文件
        黑白名单：白名单里的已知安全压缩包会被包内启发式误报，黑名单里的
        恶意压缩包则可能因解包失败/内容干净而漏报。
        """
        hashes = getattr(getattr(self, "engine", None), "hashes", None)
        if hashes is not None and sha:
            try:
                listed = bool(hashes.is_whitelisted(sha)) or bool(hashes.is_blacklisted(sha))
            except Exception:  # noqa: BLE001
                listed = False
            if listed:
                return self._scan_blob(
                    data, label, size_hint=size, sha=sha, heuristics=heuristics,
                    cancel=cancel,
                )
        return self._scan_archive(
            data, label, max_bytes, depth, heuristics, cancel=cancel,
        )

    # ------------------------------------------------------------------ 扫描
    def _scan_path(
        self,
        path: Path,
        file_name: str | None,
        client_sha: str | None,
        max_bytes: int,
        depth: int,
        heuristics: bool,
        *,
        cancel: threading.Event | None = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        _check_cancel(cancel)
        size = path.stat().st_size
        suffix = path.suffix.lower()
        label = str(file_name or path.name)
        data, real_sha = self._read_capped_with_sha256(path, max_bytes, cancel=cancel)
        archive_kind = self._archive_kind(data)

        if suffix in _ARCHIVE_SUFFIXES and archive_kind is not None:
            result = self._scan_top_archive(
                data, label, size, real_sha, max_bytes, depth, heuristics, cancel=cancel,
            )
        elif suffix in _ARCHIVE_SUFFIXES:
            # 后缀是压缩包但魔数不是：可能是 PE/文档改名（malware.exe -> sample.zip）
            # 或前置自解压体；必须按普通文件扫描，不能直接当解包失败。
            result = self._scan_blob(
                data, label, size_hint=size, sha=real_sha, heuristics=heuristics,
                cancel=cancel,
            )
        elif suffix in _KNOWN_CONTAINER_SUFFIXES:
            if archive_kind in ("7z", "gzip", "rar") or (
                archive_kind == "zip" and self._content_is_archive(data, suffix)
            ):
                # 已知容器后缀但内容其实是 7z/gzip/RAR（改后缀绕过），或只是
                # 普通 ZIP 改名成 .docx/.msix（没有容器结构）：不能只当 blob 扫，
                # 按真实魔数走压缩包拆解。
                result = self._scan_top_archive(
                    data, label, size, real_sha, max_bytes, depth, heuristics,
                    cancel=cancel,
                )
            else:
                # 真实的 OOXML/JAR/APK/MSIX 等：整体交给宏/格式链，不按普通 ZIP 拆；
                # 但容器里若带脚本/可执行成员/伪装的 PE 或嵌套包，仍要逐个补扫。
                result = self._scan_blob(
                    data, label, size_hint=size, sha=real_sha, heuristics=heuristics,
                    cancel=cancel,
                )
                if archive_kind == "zip":
                    supplement = self._scan_zip_script_members(
                        data, label, max_bytes, heuristics, depth=depth,
                        cancel=cancel,
                    )
                    result = self._merge_container_supplement(result, supplement, label)
        elif archive_kind is not None and self._content_is_archive(data):
            # 内容嗅探：Brew 的冷门样本常带 .gen-<hash> 等伪造后缀，
            # 只按扩展名会漏掉整个压缩包（实测 16 个 ZIP/2 个 7z 全部漏检）。
            result = self._scan_top_archive(
                data, label, size, real_sha, max_bytes, depth, heuristics,
                cancel=cancel,
            )
        else:
            result = self._scan_blob(
                data, label, size_hint=size, sha=real_sha, heuristics=heuristics,
                cancel=cancel,
            )
            # 内容嗅探为 MSIX/PSF/OOXML/JAR 等文档型 ZIP（扩展名缺失或伪造）：
            # 整体宏/格式链之外，仍单独扫描包内脚本/可执行/嵌套包成员。
            if archive_kind == "zip" and not self._content_is_archive(data):
                supplement = self._scan_zip_script_members(
                    data, label, max_bytes, heuristics, depth=depth,
                    cancel=cancel,
                )
                result = self._merge_container_supplement(result, supplement, label)
        result = self._maybe_promote_double_extension(result, label)
        _check_cancel(cancel)
        result["elapsed_ms"] = (time.perf_counter() - started) * 1000.0
        result["file_size"] = size
        result["sha256_calculated"] = real_sha
        result["client_sha"] = client_sha
        result["sha_mismatch"] = bool(client_sha and str(client_sha).lower() != real_sha.lower())
        return result

    @staticmethod
    def _read_capped_with_sha256(
        path: Path,
        max_bytes: int,
        *,
        cancel: threading.Event | None = None,
    ) -> tuple[bytes, str]:
        """一次顺序读取同时拿到分析用前缀与整文件真实 SHA-256。

        旧实现先流式哈希一遍、再读一遍文件；大文件白白多一次磁盘读。
        这里只在内存保留 ``max_bytes`` 前缀，超过上限的部分仍继续流式哈希，
        保持 ``sha256_calculated`` 永远是整文件摘要的契约。
        """
        import hashlib

        hasher = hashlib.sha256()
        parts: list[bytes] = []
        keep = max(0, int(max_bytes))
        remaining = keep
        with path.open("rb") as fh:
            while True:
                _check_cancel(cancel)
                chunk = fh.read(4 * 1024 * 1024)
                if not chunk:
                    break
                hasher.update(chunk)
                if remaining > 0:
                    take = chunk if len(chunk) <= remaining else chunk[:remaining]
                    parts.append(take)
                    remaining -= len(take)
        return b"".join(parts), hasher.hexdigest()

    @staticmethod
    def _read_capped(path: Path, max_bytes: int, *, cancel: threading.Event | None = None) -> bytes:
        parts: list[bytes] = []
        remaining = max(0, int(max_bytes))
        with path.open("rb") as fh:
            while remaining > 0:
                _check_cancel(cancel)
                chunk = fh.read(min(4 * 1024 * 1024, remaining))
                if not chunk:
                    break
                parts.append(chunk)
                remaining -= len(chunk)
        return b"".join(parts)

    @staticmethod
    def _sha256_stream(path: Path, *, cancel: threading.Event | None = None) -> str:
        import hashlib

        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                _check_cancel(cancel)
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
        cancel: threading.Event | None = None,
    ) -> dict[str, Any]:
        # heuristics 参数保留只为兼容调用签名：BrewTotal 永远走极深最强 engine
        # （树 + CNN + 视觉 + 全部规则引擎），enable_heuristics=false 也不降档。
        del heuristics
        _check_cancel(cancel)
        engine = self.engine
        if engine is None:
            raise RuntimeError("engine not initialized")
        truncated = bool(size_hint is not None and int(size_hint) > len(data))
        cancel_check = (lambda: cancel.is_set()) if cancel is not None else None
        try:
            result: ScanResult = engine.scan_bytes(
                data,
                label=label,
                size_hint=size_hint,
                sha256=sha,
                truncated=truncated,
                cancel_check=cancel_check,
            )
        except ScanCancelled:
            raise _ScanCancelled
        _check_cancel(cancel)
        return {"result": result, "details": [], "archive_errors": [], "kind": "file"}

    # ---- 压缩包 -------------------------------------------------------
    _SCRIPT_MEMBER_SUFFIXES: ClassVar[set[str]] = {
        ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".bat", ".cmd",
        ".lnk", ".hta", ".wsf", ".sh", ".bash", ".py", ".pl", ".pyc", ".pyo",
    }

    def _scan_zip_script_members(
        self, data: bytes, label: str, max_bytes: int, heuristics: bool,
        *, depth: int = 0, cancel: threading.Event | None = None,
    ) -> dict[str, Any]:
        """扫描 ZIP 容器里的脚本/快捷方式/可执行/伪装嵌套包成员（用于 MSIX/OOXML 等）。

        返回 ``{"details", "errors", "notes", "top_rank", "top_threat", "limited",
        "size_limited"}``：达到上限后仍继续扫描，保证后面的恶意成员能抬高 top_rank。
        除按后缀外还会读取成员头部魔数，识别改名成图片/XML 的 PE 或嵌套压缩包。
        """
        import zipfile

        out: list[dict[str, Any]] = []
        errors: list[str] = []
        notes: list[str] = []
        top_rank = -1
        top_threat: str | None = None
        limited = False
        size_limited = False
        scanned = 0
        cap = min(int(max_bytes), _ENTRY_SCAN_CAP)

        def note(msg: str) -> None:
            if msg not in notes:
                notes.append(msg)

        def record(item: dict[str, Any]) -> None:
            nonlocal top_rank, top_threat
            rank = _RANK.get(item.get("verdict", "Undetected"), 1)
            threat = item.get("threat_name")
            if rank > top_rank:
                top_rank = rank
                top_threat = str(threat) if threat else top_threat
            elif rank == top_rank and not top_threat and threat:
                top_threat = str(threat)
            _store_detail_capped(out, item)

        def record_double_extension(name: str, inner: str) -> None:
            if self._double_extension(name):
                record({
                    "file_path": inner,
                    "threat_name": "HEUR:Trojan.Dropper.DoubleExtension",
                    "verdict": "Suspicious",
                })

        def merge_sub_details(sub: dict[str, Any]) -> None:
            nonlocal top_rank, top_threat
            sub_rank = int(sub.get("top_rank", -1))
            sub_threat = sub.get("top_threat")
            if sub_rank > top_rank:
                top_rank = sub_rank
                top_threat = str(sub_threat) if sub_threat else top_threat
            elif sub_rank == top_rank and not top_threat and sub_threat:
                top_threat = str(sub_threat)
            for item in sub.get("details") or []:
                record(item)
            for sub_error in sub.get("archive_errors") or []:
                errors.append(str(sub_error))
            for sub_note in sub.get("limit_notes") or []:
                note(str(sub_note))

        zf = None
        try:
            try:
                zf = zipfile.ZipFile(io.BytesIO(data))
                try:
                    needs_aes = any(
                        not info.is_dir()
                        and int(getattr(info, "compress_type", 0) or 0) == 99
                        for info in zf.infolist()
                    )
                except Exception:  # noqa: BLE001
                    needs_aes = False
                if needs_aes:
                    zf.close()
                    zf = None
            except Exception:  # noqa: BLE001
                zf = None
            if zf is None:
                try:
                    import pyzipper

                    zf = pyzipper.AESZipFile(io.BytesIO(data))
                    zf.setpassword(b"infected")
                except Exception as exc:  # noqa: BLE001
                    zf = None
                    errors.append(f"container zip open failed: {type(exc).__name__}")
            if zf is not None:
                try:
                    infos = sorted(zf.infolist(), key=self._zip_member_priority)
                except Exception:  # noqa: BLE001
                    infos = zf.infolist()
                for info in infos:
                    _check_cancel(cancel)
                    if info.is_dir():
                        continue
                    if scanned >= MAX_ENTRIES:
                        limited = True
                        break
                    name = info.filename.replace("\\", "/")
                    suffix = _name_suffix(name)
                    obvious = (
                        suffix in self._SCRIPT_MEMBER_SUFFIXES
                        or suffix in _CONTAINER_EXEC_SUFFIXES
                        or self._double_extension(name)
                    )
                    scanned += 1
                    pwd = (
                        b"infected"
                        if int(getattr(info, "flag_bits", 0) or 0) & 0x1
                        else None
                    )
                    if not obvious:
                        # 非候选后缀（如 word/media/image1.png、附件 .dat）也可能
                        # 实际是 MZ/PE 或 ZIP/7z/RAR；读前 8 字节做魔数嗅探。
                        try:
                            with zf.open(info, pwd=pwd) as fh:
                                head = fh.read(8)
                        except Exception as exc:  # noqa: BLE001
                            if int(getattr(info, "flag_bits", 0) or 0) & 0x1:
                                errors.append(f"{name}: {type(exc).__name__}")
                            continue
                        _check_cancel(cancel)
                        if head[:2] != b"MZ" and self._archive_kind(head) is None:
                            continue
                    full_size = int(info.file_size or 0)
                    limit = cap if full_size > cap else None
                    if limit is not None:
                        size_limited = True
                    try:
                        with zf.open(info, pwd=pwd) as fh:
                            raw = fh.read(limit) if limit is not None else fh.read()
                    except Exception as exc:  # noqa: BLE001
                        errors.append(f"{name}: {type(exc).__name__}")
                        continue
                    _check_cancel(cancel)
                    inner = f"{label}/{name}"
                    kind = self._archive_kind(raw)
                    real_container = (
                        kind == "zip"
                        and suffix in _KNOWN_CONTAINER_SUFFIXES
                        and not self._content_is_archive(raw, suffix)
                    )
                    if kind is not None and not real_container:
                        if depth > 0:
                            sub = self._scan_archive(
                                raw, inner, max_bytes, depth - 1, heuristics, cancel=cancel,
                            )
                            merge_sub_details(sub)
                            if int(sub.get("top_rank", -1)) < _RANK["Suspicious"]:
                                record_double_extension(name, inner)
                        else:
                            note(
                                f"max archive depth reached; nested archive scanned as file: {name}"
                            )
                            sub = self._scan_blob(
                                raw, inner, size_hint=full_size or len(raw),
                                heuristics=heuristics, cancel=cancel,
                            )
                            res: ScanResult = sub["result"]
                            if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                                record({
                                    "file_path": inner,
                                    "threat_name": self._threat_name(res, inner),
                                    "verdict": self._verdict_of(res),
                                })
                            elif self._double_extension(name):
                                record_double_extension(name, inner)
                        continue
                    sub = self._scan_blob(
                        raw, inner, size_hint=full_size or len(raw),
                        heuristics=heuristics, cancel=cancel,
                    )
                    _check_cancel(cancel)
                    res = sub["result"]
                    if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                        record({
                            "file_path": inner,
                            "threat_name": self._threat_name(res, inner),
                            "verdict": self._verdict_of(res),
                        })
                    elif self._double_extension(name):
                        record_double_extension(name, inner)
                    # 真实的嵌套文档容器（例如 docx 里嵌 docx）：再补扫一层成员。
                    if real_container and depth > 0:
                        nested_supp = self._scan_zip_script_members(
                            raw, inner, max_bytes, heuristics, depth=depth - 1,
                            cancel=cancel,
                        )
                        nested_rank = int(nested_supp.get("top_rank", -1))
                        nested_threat = nested_supp.get("top_threat")
                        if nested_rank > top_rank:
                            top_rank = nested_rank
                            top_threat = str(nested_threat) if nested_threat else top_threat
                        elif nested_rank == top_rank and not top_threat and nested_threat:
                            top_threat = str(nested_threat)
                        for item in nested_supp.get("details") or []:
                            record(item)
                        errors.extend(str(e) for e in nested_supp.get("errors") or [])
                        for msg in nested_supp.get("notes") or []:
                            note(str(msg))
                        if nested_supp.get("limited"):
                            note(f"container member entry cap reached in {name}")
                        if nested_supp.get("size_limited"):
                            note(
                                f"container member size cap reached in {name}; "
                                "scanned by truncated prefix"
                            )
        except _ScanCancelled:
            raise
        except Exception as exc:  # noqa: BLE001
            # 容器目录本身损坏/截断：不静默吞掉，交由响应按 ERR_EXTRACTION 报告。
            errors.append(f"container zip parse failed: {type(exc).__name__}")
        finally:
            if zf is not None:
                try:
                    zf.close()
                except Exception:  # noqa: BLE001
                    pass
        return {
            "details": out,
            "errors": errors,
            "notes": notes,
            "top_rank": top_rank,
            "top_threat": top_threat,
            "limited": limited,
            "size_limited": size_limited,
        }

    def _merge_container_supplement(
        self, blob_result: dict[str, Any], supplement: dict[str, Any], label: str,
    ) -> dict[str, Any]:
        """把脚本成员检出合并进容器整体的 blob 扫描结果（不能直接替换，否则
        blob 扫描已判 Malware 的结论可能被仅 Suspicious 的脚本成员覆盖降级）。"""
        supp_details = supplement.get("details") or []
        supp_errors = [str(e) for e in (supplement.get("errors") or []) if e]
        supp_notes = [str(n) for n in (supplement.get("notes") or []) if n]
        # 整个容器字节命中白名单/受信任签名时保持 Benign 优先，避免包内普通
        # 脚本/资源被额外补扫启发式抬成 Suspicious。
        blob_res = blob_result.get("result")
        if isinstance(blob_res, ScanResult) and blob_res.verdict == Verdict.CLEAN:
            if self._verdict_of(blob_res) == "Benign":
                return blob_result
        if (
            isinstance(blob_res, ScanResult)
            and blob_res.verdict == Verdict.ERROR
            and int(supplement.get("top_rank", -1)) < _RANK["Suspicious"]
        ):
            # 容器主扫描失败且补扫未发现威胁：保留 ERROR，不能因 limit note 变成 SUCCESS。
            return blob_result
        if (
            not supp_details
            and int(supplement.get("top_rank", -1)) < 0
            and not supplement.get("limited")
            and not supplement.get("size_limited")
            and not supp_errors
            and not supp_notes
        ):
            return blob_result

        details: list[dict[str, Any]] = []
        top_rank = -1
        top_threat: str | None = None

        res: ScanResult | None = blob_result.get("result")
        if res is not None and res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            verdict_text = self._verdict_of(res)
            threat = self._threat_name(res, label)
            details.append({
                "file_path": label,
                "threat_name": threat,
                "verdict": verdict_text,
            })
            top_rank = _RANK.get(verdict_text, 1)
            top_threat = threat

        for item in supp_details:
            rank = _RANK.get(item.get("verdict", "Undetected"), 1)
            if rank > top_rank:
                top_rank = rank
                top_threat = str(item.get("threat_name") or "") or top_threat
            elif rank == top_rank and not top_threat and item.get("threat_name"):
                top_threat = str(item["threat_name"])
            _store_detail_capped(details, item)

        supp_rank = int(supplement.get("top_rank", -1))
        supp_threat = supplement.get("top_threat")
        if supp_rank > top_rank:
            top_rank = supp_rank
            top_threat = str(supp_threat) if supp_threat else top_threat
        elif supp_rank == top_rank and not top_threat and supp_threat:
            top_threat = str(supp_threat)

        limit_notes = []
        if supplement.get("limited"):
            limit_notes.append("container member entry cap reached")
        if supplement.get("size_limited"):
            limit_notes.append("container member size cap reached; scanned by truncated prefix")
        for msg in supp_notes:
            if msg not in limit_notes:
                limit_notes.append(msg)
        return {
            "result": None,
            "details": details,
            "archive_errors": list(blob_result.get("archive_errors") or []) + supp_errors,
            "kind": "archive",
            "top_rank": top_rank,
            "top_threat": top_threat,
            "limit_notes": limit_notes,
        }

    @staticmethod
    def _archive_kind(data: bytes) -> str | None:
        """按文件头魔数判断压缩包类型；扩展名不可信（PE 改名 .zip 很常见）。"""
        if data[:2] == b"PK":
            return "zip"
        if data[:6] == _SEVENZ_MAGIC:
            return "7z"
        if data[:2] == b"\x1f\x8b":
            return "gzip"
        if data[:4] == b"Rar!":
            return "rar"
        return None

    @staticmethod
    def _content_is_archive(data: bytes, suffix: str | None = None) -> bool:
        """按魔数判断是否需要拆包，并排除 OOXML/JAR/APK 等“文档型 ZIP”。

        ``suffix`` 仅在已知容器分支传入：用于识别没有通用 OOXML 标记的合法
        容器（wheel/xpi/crx/cbz），避免正常容器被误当普通压缩包全量拆解；
        普通 ZIP 只是改后缀成 .docx/.msix 时仍返回 True，按真实压缩包扫描。
        """
        if data.startswith(_SEVENZ_MAGIC) or data.startswith(b"Rar!") or data.startswith(b"\x1f\x8b"):
            return True
        if not data.startswith(_ZIP_MAGIC):
            return False
        try:
            import zipfile

            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = [n.replace("\\", "/").lower().lstrip("./") for n in zf.namelist()[:64]]
        except Exception:
            # 打不开就先按普通 ZIP 试一次；真正的损坏包由 _read_zip 记录错误。
            return True
        joined = "\n".join(names)
        if (
            any(n.rsplit("/", 1)[-1] == "[content_types].xml" for n in names)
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
        low_suffix = (suffix or "").lower()
        if low_suffix == ".whl" and any(
            n.endswith(".dist-info") or ".dist-info/" in n for n in names
        ):
            return False
        if low_suffix in (".xpi", ".crx") and (
            "manifest.json" in names or any(n.endswith("/manifest.json") for n in names)
        ):
            return False
        if low_suffix == ".cbz" and any(
            _name_suffix(n) in {
                ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".avif", ".jxl",
            }
            for n in names
        ):
            return False
        return True

    @staticmethod
    def _double_extension(name: str) -> bool:
        low = (
            str(name)
            .replace("\\", "/")
            .rsplit("/", 1)[-1]
            .lower()
            .rstrip(" .")
        )
        # 去掉文件名尾部的空格/点（Windows 打开文件时会自动忽略，不能用来绕过）。
        return bool(
            re.search(
                r"\.(?:pdf|docm?|docx?|dotx?|dotm|xlsm?|xlsx?|xltx?|xltm|pptm?|pptx?|"
                r"potx?|potm|rtf|txt|csv|html?|xml|eml|msg|one|pub|jpe?g|png|gif|bmp|"
                r"svg|webp|zip|rar|7z|iso|mp[34]|avi|mkv)"
                r"\.(?:exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|wsh|hta|lnk|ps1|msi|"
                r"xll|xlam)$",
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
        *,
        cancel: threading.Event | None = None,
    ) -> dict[str, Any]:
        state: dict[str, Any] = {
            "details": [], "errors": [], "scanned": 0, "total": 0,
            "top_rank": -1, "top_threat": None, "limit_notes": [],
        }

        def note_limit(note: str) -> None:
            if note not in state["limit_notes"]:
                state["limit_notes"].append(note)

        def record(item: dict[str, Any]) -> None:
            rank = _RANK.get(item.get("verdict", "Undetected"), 1)
            threat = item.get("threat_name")
            if rank > state["top_rank"]:
                state["top_rank"] = rank
                state["top_threat"] = str(threat) if threat else state["top_threat"]
            elif rank == state["top_rank"] and not state["top_threat"] and threat:
                state["top_threat"] = str(threat)
            # 只限制返回 details 的条数，不停止扫描后续成员；满额时高等级条目会替换低等级条目。
            _store_detail_capped(state["details"], item)

        def merge_top(rank: int, threat: str | None) -> None:
            if rank > state["top_rank"]:
                state["top_rank"] = rank
                state["top_threat"] = str(threat) if threat else state["top_threat"]
            elif rank == state["top_rank"] and not state["top_threat"] and threat:
                state["top_threat"] = str(threat)

        def handle(name: str, blob: bytes, size_hint: int | None = None) -> bool:
            _check_cancel(cancel)
            if state["scanned"] >= MAX_ENTRIES:
                note_limit(
                    f"archive entry cap reached ({MAX_ENTRIES}); remaining entries not scanned"
                )
                return False
            if state["total"] >= max_bytes * 8:
                note_limit("archive total decompressed size cap reached")
                return False
            state["scanned"] += 1
            state["total"] += len(blob)
            if size_hint and int(size_hint) > len(blob):
                note_limit("archive member size cap reached; scanned by truncated prefix")
            inner_label = f"{label}/{name}"
            suffix = _name_suffix(name)
            kind = self._archive_kind(blob)

            # 先按魔数判断嵌套压缩包（后缀不可信）；已知容器后缀只有“结构
            # 确实匹配该容器”的 ZIP 才算文档容器。普通 ZIP 改名成 .docx/.msix
            # （没有 OOXML/MSIX/JAR 等标记）或魔数为 7z/gzip/RAR 时仍按压缩包递归拆。
            real_container = (
                kind == "zip"
                and suffix in _KNOWN_CONTAINER_SUFFIXES
                and not self._content_is_archive(blob, suffix)
            )
            is_nested_archive = kind is not None and not real_container
            if is_nested_archive:
                if depth > 0:
                    sub = self._scan_archive(
                        blob, inner_label, max_bytes, depth - 1, heuristics, cancel=cancel,
                    )
                    for item in sub.get("details") or []:
                        record(item)
                    state["errors"].extend(sub.get("archive_errors") or [])
                    merge_top(int(sub.get("top_rank", -1)), sub.get("top_threat"))
                    for msg in sub.get("limit_notes") or []:
                        note_limit(str(msg))
                    if (
                        int(sub.get("top_rank", -1)) < _RANK["Suspicious"]
                        and self._double_extension(name)
                    ):
                        record({
                            "file_path": inner_label,
                            "threat_name": "HEUR:Trojan.Dropper.DoubleExtension",
                            "verdict": "Suspicious",
                        })
                    return True
                note_limit(
                    f"max archive depth reached; nested archive scanned as file: {name}"
                )

            sub = self._scan_blob(
                blob, inner_label, size_hint=size_hint or len(blob),
                heuristics=heuristics, cancel=cancel,
            )
            _check_cancel(cancel)
            res: ScanResult = sub["result"]
            if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                record({
                    "file_path": inner_label,
                    "threat_name": self._threat_name(res, inner_label),
                    "verdict": self._verdict_of(res),
                })
            elif self._double_extension(name):
                # 双扩展名（发票.pdf.exe / ORDER.pdf.vbs）本身就是强投递信号。
                record({
                    "file_path": inner_label,
                    "threat_name": "HEUR:Trojan.Dropper.DoubleExtension",
                    "verdict": "Suspicious",
                })

            # 压缩包内的 OOXML/MSIX/JAR 等真实已知容器：与顶层一致，补扫成员。
            if real_container:
                supplement = self._scan_zip_script_members(
                    blob, inner_label, max_bytes, heuristics, depth=depth, cancel=cancel,
                )
                for item in supplement.get("details") or []:
                    record(item)
                state["errors"].extend(str(e) for e in supplement.get("errors") or [])
                merge_top(int(supplement.get("top_rank", -1)), supplement.get("top_threat"))
                for msg in supplement.get("notes") or []:
                    note_limit(str(msg))
                if supplement.get("limited"):
                    note_limit(f"container member entry cap reached in {name}")
                if supplement.get("size_limited"):
                    note_limit(
                        f"container member size cap reached in {name}; scanned by truncated prefix"
                    )
            return True

        kind = self._archive_kind(data)
        suffix = Path(label).suffix.lower()
        if kind == "zip" or (kind is None and suffix == ".zip"):
            self._read_zip(data, handle, state["errors"], max_bytes, cancel=cancel)
        elif kind == "7z" or (kind is None and suffix == ".7z"):
            self._read_7z(data, handle, state["errors"], max_bytes, cancel=cancel)
        elif kind == "gzip":
            self._read_gzip(
                data, handle, state["errors"], max_bytes,
                name_hint=self._gunzip_name(label), cancel=cancel,
            )
        elif kind == "rar":
            self._read_rar(data, handle, state["errors"], max_bytes, cancel=cancel)
        else:
            # 不认识的容器：按普通字节扫描，不报错（平台可选地看 Undetected）
            base = self._scan_blob(
                data, label, size_hint=len(data), heuristics=heuristics, cancel=cancel,
            )
            base["kind"] = "file"
            return base

        # 解包出错（损坏/截断/加密）且还没有任何可疑结论时，回退扫描原始字节：
        # 损坏 ZIP 里残留的未压缩 PE 不能因为 central directory 缺失而直接丢弃。
        # 解压大小超限/工具缺失不是损坏，跳过回退避免对炸弹包做整包大扫描。
        fallback_errors = [
            str(e) for e in state["errors"]
            if "too large" not in str(e) and "unavailable" not in str(e)
        ]
        if fallback_errors and state["top_rank"] < _RANK["Suspicious"]:
            _check_cancel(cancel)
            try:
                fallback = self._scan_blob(
                    data, label, size_hint=len(data), heuristics=heuristics, cancel=cancel,
                )
            except _ScanCancelled:
                raise
            except Exception:  # noqa: BLE001 - 兜底扫描失败仍按原解包错误返回
                fallback = None
            if fallback is not None:
                res = fallback.get("result")
                if isinstance(res, ScanResult) and res.verdict in (
                    Verdict.MALICIOUS, Verdict.SUSPICIOUS,
                ):
                    record({
                        "file_path": label,
                        "threat_name": self._threat_name(res, label),
                        "verdict": self._verdict_of(res),
                    })
            if state["top_rank"] < _RANK["Suspicious"]:
                # 容器魔数会让引擎跳过内嵌 PE 定位；单独再找一次合法 PE 头。
                try:
                    from ..scan.formats import find_embedded_pe

                    offset = find_embedded_pe(data)
                except Exception:  # noqa: BLE001
                    offset = None
                if offset:
                    _check_cancel(cancel)
                    try:
                        embedded = self._scan_blob(
                            data[int(offset):], f"{label}!embedded",
                            size_hint=max(0, len(data) - int(offset)),
                            heuristics=heuristics, cancel=cancel,
                        )
                    except _ScanCancelled:
                        raise
                    except Exception:  # noqa: BLE001
                        embedded = None
                    if embedded is not None:
                        res = embedded.get("result")
                        if isinstance(res, ScanResult) and res.verdict in (
                            Verdict.MALICIOUS, Verdict.SUSPICIOUS,
                        ):
                            path_label = f"{label}!embedded"
                            record({
                                "file_path": path_label,
                                "threat_name": self._threat_name(res, path_label),
                                "verdict": self._verdict_of(res),
                            })

        return {
            "result": None,
            "details": state["details"],
            "archive_errors": state["errors"],
            "kind": "archive",
            "top_rank": state["top_rank"],
            "top_threat": state["top_threat"],
            "limit_notes": state["limit_notes"],
        }

    @staticmethod
    def _gunzip_name(label: str) -> str:
        base = (Path(str(label)).name or "gunzip.bin").rstrip(" .") or "gunzip.bin"
        low = base.lower()
        if low.endswith(".tgz") and len(base) > 4:
            return base[:-4] + ".tar"
        if low.endswith(".gz") and len(base) > 3:
            stripped = base[:-3]
            if Path(stripped).suffix:
                return stripped
        if Path(base).suffix.lower() not in ("", ".gz"):
            return base
        return "gunzip.bin"

    def _member_priority_name(self, name: str) -> tuple[int, str]:
        normalized = str(name or "").replace("\\", "/")
        low = normalized.rsplit("/", 1)[-1].lower().rstrip(" .")
        suffix = Path(low).suffix
        if self._double_extension(normalized):
            return (0, low)
        if suffix in _PRIORITY_SUFFIXES or suffix in self._SCRIPT_MEMBER_SUFFIXES:
            return (0, low)
        if suffix in _ARCHIVE_SUFFIXES or suffix in _KNOWN_CONTAINER_SUFFIXES:
            return (1, low)
        if suffix == "":
            return (2, low)
        return (3, low)

    def _zip_member_priority(self, info) -> tuple[int, str]:
        return self._member_priority_name(str(info.filename or ""))

    def _read_zip(
        self, data: bytes, handle, errors: list[str], max_entry_bytes: int,
        *, cancel: threading.Event | None = None,
    ) -> None:
        import zipfile

        zf = None
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            zf = None

        if zf is not None:
            try:
                infos = zf.infolist()
                needs_aes = any(
                    not info.is_dir() and int(getattr(info, "compress_type", 0) or 0) == 99
                    for info in infos
                )
            except Exception:  # noqa: BLE001
                needs_aes = False
            if needs_aes:
                # stdlib zipfile 能打开 AES 包的中央目录，但 zf.open() 会抛
                # NotImplementedError；必须在读取成员前切到 pyzipper。
                try:
                    zf.close()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    import pyzipper

                    zf = pyzipper.AESZipFile(io.BytesIO(data))
                    zf.setpassword(b"infected")
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"zip open failed: {type(exc).__name__}")
                    return
        else:
            try:
                import pyzipper

                zf = pyzipper.AESZipFile(io.BytesIO(data))
                zf.setpassword(b"infected")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"zip open failed: {type(exc).__name__}")
                return

        try:
            try:
                infos = sorted(zf.infolist(), key=self._zip_member_priority)
            except Exception:  # noqa: BLE001
                infos = zf.infolist()
            for info in infos:
                _check_cancel(cancel)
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
                if handle(name, raw, full_size or len(raw)) is False:
                    break
        finally:
            try:
                zf.close()
            except Exception:  # noqa: BLE001
                pass

    def _read_gzip(
        self, data: bytes, handle, errors: list[str], max_entry_bytes: int,
        *, name_hint: str = "gunzip.bin",
        cancel: threading.Event | None = None,
    ) -> None:
        import zlib

        _check_cancel(cancel)
        cap = min(int(max_entry_bytes), _ENTRY_SCAN_CAP)
        parts: list[bytes] = []
        total = 0
        decompress_error: Exception | None = None
        remaining = bytes(data)
        while remaining and total <= cap:
            _check_cancel(cancel)
            # 直接流式 zlib 解压：既能在超限时只保留前缀，也能在截断/尾部损坏
            # （EOFError / zlib.error）时保留已经解出的部分字节继续扫描。
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            pos = 0
            member_done = False
            try:
                while pos < len(remaining) and total <= cap:
                    _check_cancel(cancel)
                    end = min(pos + 256 * 1024, len(remaining))
                    piece = remaining[pos:end]
                    pos = end
                    out = decomp.decompress(piece, cap + 1 - total)
                    if out:
                        parts.append(out)
                        total += len(out)
                    while decomp.unconsumed_tail and total <= cap:
                        _check_cancel(cancel)
                        out = decomp.decompress(
                            decomp.unconsumed_tail, cap + 1 - total,
                        )
                        if not out:
                            break
                        parts.append(out)
                        total += len(out)
                    if total > cap:
                        break
                    if decomp.eof:
                        member_done = True
                        break
                if total <= cap:
                    out = decomp.flush()
                    if out:
                        parts.append(out)
                        total += len(out)
            except zlib.error as exc:
                decompress_error = exc
                break
            if total > cap:
                break
            if not member_done or not decomp.eof:
                decompress_error = EOFError("truncated gzip stream")
                break
            # 串联 gzip 成员：unused_data + 尚未喂入的字节作为下一成员输入。
            remaining = (decomp.unused_data or b"") + remaining[pos:]
            if not remaining:
                break
            if not remaining.startswith(b"\x1f\x8b"):
                if remaining.strip(b"\x00"):
                    decompress_error = zlib.error("trailing data after gzip stream")
                break
        _check_cancel(cancel)
        raw = b"".join(parts)
        if decompress_error is not None:
            errors.append(f"gzip decompress failed: {type(decompress_error).__name__}")
        if not raw:
            return
        truncated = total > cap
        if truncated:
            raw = raw[:cap]
        size_hint = len(raw)
        if truncated or decompress_error is not None:
            isize = int.from_bytes(data[-4:], "little") if len(data) >= 4 else 0
            # gzip 尾部 ISIZE 是原大小 mod 2^32；取不小于已读长度的值，确保
            # _scan_blob 能算出 truncated=True（触发引擎截断降级）。
            size_hint = max(len(raw) + 1, isize if isize > len(raw) else 0)
        handle(name_hint, raw, size_hint)

    def _temp_root(self) -> Path:
        """扫描期临时工作目录：安装目录下 data/tmp（不放系统临时目录，避免被拦截）。"""
        root = Path(PROJECT_ROOT) / "data" / "tmp"
        try:
            root.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        return root

    @staticmethod
    def _run_process(
        args: list[str],
        timeout: float,
        *,
        cancel: threading.Event | None = None,
        **kwargs,
    ):
        """运行外部解包工具；带 cancel 时轮询可在软超时后立即结束子进程。"""
        import subprocess

        if cancel is None:
            return subprocess.run(args, timeout=timeout, **kwargs)
        _check_cancel(cancel)
        proc = subprocess.Popen(args, **kwargs)
        try:
            deadline = time.monotonic() + max(0.1, float(timeout))
            while True:
                _check_cancel(cancel)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    proc.kill()
                    try:
                        proc.communicate(timeout=2)
                    except Exception:  # noqa: BLE001
                        pass
                    raise subprocess.TimeoutExpired(args, timeout)
                try:
                    out, err = proc.communicate(timeout=min(0.2, remaining))
                    return subprocess.CompletedProcess(args, proc.returncode, out, err)
                except subprocess.TimeoutExpired:
                    continue
        except BaseException:
            try:
                if proc.poll() is None:
                    proc.kill()
                proc.communicate(timeout=2)
            except Exception:  # noqa: BLE001
                pass
            raise

    def _read_rar(
        self, data: bytes, handle, errors: list[str], max_entry_bytes: int,
        *, cancel: threading.Event | None = None,
    ) -> None:
        """RAR 用发布包自带的 7z.exe 释放到临时目录（不依赖系统 unrar）。"""
        import subprocess
        import tempfile

        _check_cancel(cancel)
        seven = PROJECT_ROOT / "tools" / "unpack_tools" / "7z" / "7z.exe"
        if not seven.exists():
            errors.append("rar: 7z.exe unavailable")
            return
        try:
            with tempfile.TemporaryDirectory(
                prefix="dreamav-rar-", dir=str(self._temp_root())
            ) as tmp:
                root = Path(tmp)
                archive = root / "in.rar"
                archive.write_bytes(data)
                env = {**os.environ, "TEMP": str(root), "TMP": str(root)}
                # 先列目录累加原始大小，防止 RAR 炸弹在 7z x 阶段把磁盘写满。
                try:
                    listed = self._run_process(
                        [str(seven), "l", "-slt", "-pinfected", str(archive)],
                        30, cancel=cancel,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        text=True, encoding="utf-8", errors="replace",
                        env=env, stdin=subprocess.DEVNULL,
                    )
                    if listed.returncode in (0, 1):
                        total = 0
                        for line in listed.stdout.splitlines():
                            m = re.match(r"^Size = (\d+)\s*$", line)
                            if m:
                                total += int(m.group(1))
                        if total > max_entry_bytes * 8:
                            errors.append(f"rar too large ({total} bytes)")
                            return
                except _ScanCancelled:
                    raise
                except Exception:  # noqa: BLE001 - 列目录失败时仍继续按原逻辑解压
                    pass
                _check_cancel(cancel)
                outdir = root / "out"
                outdir.mkdir()
                proc = self._run_process(
                    [str(seven), "x", "-y", "-pinfected", f"-o{outdir}", str(archive)],
                    60, cancel=cancel,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=env,
                )
                if proc.returncode not in (0, 1):
                    errors.append(f"rar: 7z exit {proc.returncode}")
                    return
                # 与 ZIP 一致按优先级（可执行/脚本/嵌套包优先）扫描，避免普通
                # 文件占满 MAX_ENTRIES 上限后漏掉后面的恶意成员。
                candidates: list[tuple[str, Path]] = []
                for candidate in outdir.rglob("*"):
                    if candidate.is_file():
                        name = str(candidate.relative_to(outdir)).replace("\\", "/")
                        candidates.append((name, candidate))
                candidates.sort(key=lambda item: self._member_priority_name(item[0]))
                for name, candidate in candidates:
                    _check_cancel(cancel)
                    size = candidate.stat().st_size
                    try:
                        with candidate.open("rb") as fh:
                            raw = fh.read(min(int(max_entry_bytes), _ENTRY_SCAN_CAP))
                    except OSError as exc:
                        errors.append(f"{name}: {type(exc).__name__}")
                        continue
                    if handle(name, raw, size or len(raw)) is False:
                        break
        except _ScanCancelled:
            raise
        except Exception as exc:  # noqa: BLE001
            errors.append(f"rar extract failed: {type(exc).__name__}")

    def _read_7z(
        self, data: bytes, handle, errors: list[str], max_entry_bytes: int,
        *, cancel: threading.Event | None = None,
    ) -> None:
        try:
            import py7zr
        except Exception as exc:  # noqa: BLE001
            errors.append(f"py7zr unavailable: {type(exc).__name__}")
            return
        import tempfile

        _check_cancel(cancel)
        try:
            with py7zr.SevenZipFile(io.BytesIO(data), mode="r", password="infected") as zf:
                names = [str(n).replace("\\", "/") for n in zf.getnames()]
                for raw_name in names:
                    parts = raw_name.split("/")
                    if (
                        raw_name.startswith("/")
                        or re.match(r"^[A-Za-z]:", raw_name)
                        or ".." in parts
                    ):
                        errors.append("7z unsafe path")
                        return
                # 与 ZIP 一致按优先级扫描；否则 1024 个普通文件垫满上限后
                # 排在后面的恶意可执行成员会被 MAX_ENTRIES 截断漏掉。
                scan_names = sorted(names, key=self._member_priority_name)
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
                with tempfile.TemporaryDirectory(
                    prefix="dreamav-7z-", dir=str(self._temp_root())
                ) as tmp:
                    _check_cancel(cancel)
                    zf.extractall(path=tmp)
                    _check_cancel(cancel)
                    root = Path(tmp).resolve()
                    cap = min(int(max_entry_bytes), _ENTRY_SCAN_CAP)
                    for name in scan_names:
                        _check_cancel(cancel)
                        candidate = (root / name).resolve()
                        if root not in candidate.parents and candidate != root:
                            continue
                        if not candidate.is_file():
                            continue
                        size = candidate.stat().st_size
                        try:
                            with candidate.open("rb") as fh:
                                raw = fh.read(cap)
                        except OSError as exc:
                            errors.append(f"{name}: {type(exc).__name__}")
                            continue
                        if handle(name, raw, size or len(raw)) is False:
                            break
        except _ScanCancelled:
            raise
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
            limit_notes = [str(n) for n in (result.get("limit_notes") or []) if n]
            verdict_rank = int(result.get("top_rank", -1))
            if verdict_rank < 0:
                verdict_rank = -1
                for item in details:
                    verdict_rank = max(verdict_rank, _RANK.get(item.get("verdict", "Undetected"), 1))
            top_verdict = {3: "Malware", 2: "Suspicious", 1: "Undetected", 0: "Benign"}.get(verdict_rank, "Undetected")
            threat_name = (
                str(result.get("top_threat"))
                if result.get("top_threat")
                else self._archive_threat_name(details, top_verdict)
            )
            if errors and top_verdict in ("Malware", "Suspicious"):
                status_code, message = "ERR_PARTIAL", "Archive partially scanned; threat found."
            elif errors:
                status_code = "ERR_EXTRACTION"
                message = f"Archive extraction failed: {errors[0]}"
                if limit_notes:
                    message += " " + "; ".join(limit_notes)
                return self._error_payload(task_id, file_path, file_name, status_code, message), status_code, message
            elif sub_code:
                message += " sha256 mismatch between request and local file."
            if limit_notes:
                message += " " + "; ".join(limit_notes) + "."
            scan_result = {
                "verdict": top_verdict,
                # 规范要求 Float 0.0–100.0；Benign 视为确认安全，Undetected 不给置信度。
                "confidence": self._archive_confidence(top_verdict),
                "threat_name": threat_name,
                "threat_category": _category_for(
                    f"{threat_name or ''} " + " ".join(str(d.get("threat_name") or "") for d in details),
                    top_verdict),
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
        for hit in (res.yara_hits or [])[:10]:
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
        if verdict == "Undetected":
            # 规范语义：Undetected 没有可信的“安全置信度”，与压缩包路径
            # （_archive_confidence 返回 0.0）保持一致，不能输出 100.0。
            return 0.0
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
        # 优先取与顶层 verdict 同级的成员名，避免 Malware 配 Suspicious 成员的名称。
        for item in details:
            if item.get("verdict") == verdict and item.get("threat_name"):
                return str(item["threat_name"])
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
    del deep  # BrewTotal 永远极深最强档：忽略 deep=False（保留参数只为兼容旧调用）
    try:
        server = BrewTotalEngine(config_path=config_path, log_path=log_path, deep=True)
    except Exception as exc:  # noqa: BLE001 - 构造期失败也要保证 stdout 有且仅有一帧 JSON、stderr 静默
        try:
            frame = {
                "engine_status": {
                    "code": "ERR_INITIALIZATION",
                    "message": f"Engine initialization failed: {type(exc).__name__}: {exc}",
                }
            }
            sys.stdout.write(json.dumps(frame, ensure_ascii=True, separators=(",", ":")) + "\n")
            sys.stdout.flush()
        except Exception:  # noqa: BLE001
            pass
        return 1
    server.io.note(f"[boot] pid={os.getpid()} argv={' '.join(sys.argv[1:])} deep=True")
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
                        help="已废弃（保留仅为兼容）：BrewTotal 始终使用极深最强扫描档")
    args = parser.parse_args(argv)
    # 不管命令行传什么，BrewTotal 永远极深最强档（deep=True）。
    return run_server(config_path=args.config, log_path=args.log_file, deep=True)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
