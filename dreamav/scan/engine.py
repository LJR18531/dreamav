"""扫描引擎：把特征、模型、规则、融合串成一次完整判定。

单次扫描流程：
    读字节 -> SHA256 -> 白名单/黑名单 -> YARA -> 特征提取 -> 树模型
          -> CNN -> 融合 -> 判定等级 -> 生成证据

大文件口径（V8）：
- 送进分析的字节最多 ``scan.max_file_bytes``（默认 256MB）；
- **SHA256 永远是整文件真实哈希**：超过上限时用流式哈希把剩余字节也算完，
  只是不把它们送进分析。这样日志/缓存/名单里的哈希能和真实文件对上；
- 结果里 ``truncated=True`` + ``analyzed_bytes`` 显式说明「只分析了前 N 字节」；
- 缓存键 = 真实 SHA256 + 文件大小 + 分析字节数，同前缀不同尾部的两个文件不会互相命中。

设计原则：
- **任何单环节失败都不拖垮整次扫描**，失败原因写入 result.error；
- 按 SHA256 缓存结果，同一文件（含硬链接/副本）只算一次；
- 引擎缺失时显式降级并在结果里标注，绝不假装「没检出=安全」。
"""

from __future__ import annotations

import hashlib
import json
import math
from types import SimpleNamespace
import os
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Sequence

import numpy as np

from ..config import CACHE_DIR, EXTERNAL_RULE_DIRS, MODELS_DIR, PROJECT_ROOT, RULES_DIR, Config, load_config, resolve_scan_temp_dir
from ..engines import (
    EngineRegistry,
    available_engine_keys,
    build_detection_name,
    classify_threat,
    default_engine_keys,
    normalize_engine_selection,
)
from ..features.pe_features import FEATURE_DIM, PEFeatureExtractor
from ..models.fusion import fuse
from ..models.tree import TreeModel
from ..rules.hashes import HashFilter
from ..rules.yara_engine import SEVERITY_ORDER, YaraEngine
from .explain import explain_shap
from .downloader import evaluate_downloader
from .verdict import ScanResult, Verdict, decide, now_ms

# 可信发布者/签名链校验依赖 wintrust 的 WinDLL 和 200+ 组织名表，模块导入本身约
# 80ms。多数未签名文件/非 PE 的扫描路径根本用不到它，改成真正需要时再导入（进程内
# 只加载一次）；函数名保持与原来的导入别名一致，调用方无需改动。
def _name_trusted(subject: str) -> bool:
    from .trusted_signers import is_trusted_publisher
    return bool(is_trusted_publisher(subject))


def signature_trusted(path: str, subject: str, extra: Iterable[str] = ()) -> bool:
    from .trusted_signers import signature_trusted as _impl
    return _impl(path, subject, extra)


def signature_cache_stats() -> dict[str, Any]:
    from .trusted_signers import cache_stats
    return cache_stats()


_log = __import__("logging").getLogger("dreamav.engine")


class ScanCancelled(BaseException):
    """调用方主动取消扫描（例如平台单请求超时）。

    继承 BaseException 而非 Exception：各阶段大量 ``except Exception`` 降级
    分支不能把它吞掉，否则取消信号会在某个阶段被悄悄转成普通错误继续扫描；
    只有调用方（如 BrewTotal 协议层）显式捕获。
    """

# 安装器桶内层树分 Platt 校准兜底参数（**非 fast** val 安装器样本重拟合，见
# tools/installer_inner_collect_val_nonfast.py / tools/nonfast_inner_calibration_compare.py
# 与 data/models/installer_inner_platt.json；fast 拟合旧参数备份在
# data/models/installer_inner_platt_fast.json 可离线回滚）。
_INNER_PLATT_FALLBACK: tuple[float, float] = (0.28561776077091305, -1.0213201227786766)


def _heuristic_lift_allowed(hits: list[dict[str, Any]]) -> bool:
    """高启发升级门槛：强线索一条，或弱线索至少两条。

    弱线索（节区异常、WE 节区、TLS 无导入、带签名同名 DLL）单独出现时
    在真实软件里很常见，不能一条就报可疑；两条独立弱线索才算组合证据。
    不带 severity 的旧调用按强线索处理，保持向后兼容。
    """
    strong = sum(
        1 for h in hits
        if str(h.get("severity") or "strong") == "strong"
    )
    weak = sum(
        1 for h in hits
        if str(h.get("severity") or "strong") == "weak"
    )
    return strong > 0 or weak >= 2

# 流式哈希的读取块大小（只用于文件超过分析上限后的剩余字节）
_HASH_CHUNK_BYTES = 8 * 1024 * 1024

# Windows 目录联接（junction）/符号链接都属于 reparse point
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

# 非 PE 里这些扩展名不值得跑字节 CNN（图片/音视频/文本/数据/字体）。
# 注意：压缩包（zip/7z/rar/msi/cab）**不在此列**，它们走容器拆解。
_CNN_SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".svg", ".tif", ".tiff",
    ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm",
    ".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a",
    ".txt", ".log", ".json", ".xml", ".md", ".csv", ".yml", ".yaml", ".ini", ".cfg",
    ".html", ".htm", ".css", ".map",
    ".db", ".sqlite", ".dat", ".tmp", ".bak", ".cache",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
}

# 非 PE 的安装/压缩容器：字节 CNN 看到的是压缩后的 CAB/zip 数据，没有判别意义；
# 真正该做的是交给 Enzyme 拆出内层 PE 再扫。实测 171MB 的 Chrome MSI 被 CNN 打到 0.9954。
_CONTAINER_EXTENSIONS = {
    ".msi", ".msp", ".msix", ".appx", ".cab",
    ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".iso", ".img",
}


def _is_link_or_reparse(path: str | Path) -> bool:
    """判断路径是否是符号链接或 Windows 目录联接。

    只用 ``os.path.islink`` 会漏掉 junction：``AppData\\Local\\Application Data``
    指向 ``AppData\\Local`` 本身，``islink()`` 却是 False，``os.walk`` 会跟进去
    造成无限递归/重复枚举（表现就是界面一直停在「正在枚举文件」）。
    """
    raw = str(path)
    if os.path.islink(raw):
        return True
    try:
        st = os.stat(raw, follow_symlinks=False)
    except OSError:
        return True  # 拿不到属性就当它不能安全遍历
    return bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _is_media_like(label: str) -> bool:
    """非 PE 的媒体/文本/数据文件：字节 CNN 对它们没有判别意义。

    实测：桌面与 Temp 里的 PNG 被 CNN 打到 0.97~0.99，再被"非 PE 最高判可疑"
    的规则抬成可疑，快速扫描出来 122 条可疑里几乎全是截图。这类文件跳过 CNN，
    YARA 规则与容器拆解照常执行（规则仍然能命中，不放弃检测）。
    """
    suffix = Path(str(label)).suffix.lower()
    return suffix in _CNN_SKIP_EXTENSIONS


# 可信发布者名单与「签名可信」判定见 ``dreamav/scan/trusted_signers.py``：
# 名单是完整组织名（等值匹配，不是子串），且签名豁免还要求 WinVerifyTrust 链校验通过。
# 这里保留 ``_is_trusted_publisher`` 作为「只查名字」的兼容入口（测试/诊断用），
# 引擎的签名豁免必须调用 ``signature_trusted(path, subject)``。
def _is_trusted_publisher(subject: str) -> bool:
    return bool(_name_trusted(subject))


def _is_container_like(label: str) -> bool:
    """非 PE 的安装/压缩容器（msi/zip/7z/...）：字节模型不适用，YARA 也不硬阻断。"""
    return Path(str(label)).suffix.lower() in _CONTAINER_EXTENSIONS


# 非 PE 独立归档的魔数：靠头部即可判定，不需要读全文件。
_CONTAINER_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "zip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"MSCF", "cab"),
    (b"Rar!\x1a\x07", "rar"),
)


def _container_evidence(data: bytes) -> str:
    """独立归档（非 PE）的容器线索，返回类型名或空串。

    旧实现里 ``.zip``/``.tar.gz``/``.asar`` 这类文件**根本不会触发拆解**：
    enzyme 只在「PEiD 命中/节区高熵/是安装包」时启动，而非 PE 没有节区。
    结果压缩包里装恶意文件时，外层只按压缩字节扫，判安全。
    """
    head = data[:512]
    for magic, name in _CONTAINER_MAGICS:
        if head.startswith(magic):
            return name
    if len(data) >= 265 and data[257:262] == b"ustar":
        return "tar"
    # Electron ASAR：前 4 字节是固定 4，16 字节后紧跟 {"files"
    if data[:4] == b"\x04\x00\x00\x00" and b'{"files"' in data[: 1024 * 1024]:
        return "asar"
    return ""


def _read_capped_with_sha256(path: Path, max_bytes: int) -> tuple[bytes, str, bool]:
    """读「前 max_bytes 字节用于分析」，同时用流式哈希算出**整文件**真实 SHA256。

    返回 ``(分析用字节, 整文件 sha256, 是否被截断)``。

    为什么不能只对读到的字节算哈希（V8 修掉的老 bug）：文件超过上限时，
    只哈希前缀会让日志/缓存/哈希名单里出现一个「根本不是这个文件」的 SHA256——
    同一前缀不同尾部的两个文件会被当成同一个，缓存也会串。

    优先走 Rust 核心（``rust_core.read_file_capped``）一次流式完成前缀读取与整文件
    SHA-256；设置 ``DREAMAV_SCAN_RUST=0``、共享库不可用或读失败时回退纯 Python。
    """
    if max_bytes >= 0 and os.environ.get("DREAMAV_SCAN_RUST", "1").strip() != "0":
        try:
            from .. import rust_core
            if rust_core.available():
                size_hint = None
                try:
                    size_hint = path.stat().st_size
                except OSError:
                    size_hint = None
                fast = rust_core.read_file_capped(path, max_bytes, size_hint=size_hint)
                if fast is not None:
                    return fast
        except Exception:  # noqa: BLE001 - 任何桥接异常都回退 Python，保证扫描不中断
            pass
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        data = fh.read(max_bytes)
        hasher.update(data)
        if len(data) < max_bytes:
            return data, hasher.hexdigest(), False
        # 恰好读满上限：再读 1 字节判断文件是否真的更大（不影响送分析的前缀）
        extra = fh.read(1)
        if not extra:
            return data, hasher.hexdigest(), False
        hasher.update(extra)
        while True:
            chunk = fh.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
        return data, hasher.hexdigest(), True

# Inno Setup / NSIS 的标准卸载器命名：unins000.exe、uninst.exe、Uninstall.exe
_UNINSTALLER_RE = re.compile(r"^unins", re.IGNORECASE)


def _calibrate_probability(p: float, bias: float, temperature: float = 2.0) -> float:
    """在 logit 空间做「平移 + 温度缩放」，保持单调（只改尺度，不改排序）。

    V5 视觉模型的验证阈值是 0.0024，直接拿去和 0.75/0.35 的融合分数加权没有意义。
    这里让「验证阈值 → 0.5」，同时用 temperature=2 把良性端压回 0 附近：
    实测 logit 平移后再乘 2，良性 notepad 从 0.20 降到 0.06，恶意 Satana 反而是 0.97，
    分离度才够加权融合用。
    """
    if bias == 0.0:
        return p
    eps = 1e-6
    q = min(max(float(p), eps), 1.0 - eps)
    z = (math.log(q / (1.0 - q)) + bias) * temperature
    return 1.0 / (1.0 + math.exp(-z))


# 媒体/容器魔数：用来**按内容**判断“字节 CNN 对这种文件没有判别意义”。
# 绝不按后缀判断——改个扩展名就能绕过检测（这是上一版犯过的错）。
_MEDIA_MAGICS = (
    b"\x89PNG", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"BM", b"RIFF", b"ftyp",
    b"ID3", b"OggS", b"fLaC", b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08",
    b"Rar!", b"7z\xbc\xaf\x27\x1c", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00",
    b"%PDF", b"\xd0\xcf\x11\xe0", b"MSCF",
)


# Mach-O / ELF / Java class：不是 Windows PE，不应由 Windows 树/CNN/视觉判定。
# 特别是 Electron 的 macOS Framework、Linux 版 app-builder 常被 CNN 打出高误报。
_NON_WINDOWS_MAGICS = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",   # Mach-O 32
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",   # Mach-O 64
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",   # Mach-O fat / Java class
    b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",   # Mach-O fat64
)


def _looks_non_windows_binary(data: bytes) -> bool:
    """按内容判断 Mach-O/ELF/Java，而不是按扩展名。"""
    return any(data.startswith(m) for m in _NON_WINDOWS_MAGICS)


# 已经是“容器/文档”的输入：内部可能嵌 PE，但外层必须由专门的
# 压缩包/宏/格式链处理，不能把外层直接当成 PE 偏移载体。
_NONPE_CONTAINER_MAGICS = (
    b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08",
    b"Rar!", b"7z\xbc\xaf\x27\x1c", b"\x1f\x8b", b"BZh",
    b"\xfd7zXZ\x00", b"MSCF", b"{\\rtf", b"\xd0\xcf\x11\xe0",
)


def _looks_like_nonpe_container(data: bytes) -> bool:
    return any(data.startswith(m) for m in _NONPE_CONTAINER_MAGICS)


def _looks_non_modelable(data: bytes) -> bool:
    """内容是否为媒体/压缩包/纯文本——这类输入不该由字节 CNN 判定。

    判据只看**字节内容**（魔数或可打印比例），与文件名/扩展名无关：
    把恶意 PE 改名成 .png 仍会被 PE 解析器识别（valid_pe）而走树/CNN；
    把二进制载荷改名成 .txt 也不会命中“纯文本”分支。
    """
    head = data[:16]
    if any(head.startswith(m) for m in _MEDIA_MAGICS):
        return True
    probe = data[:4096]
    if not probe:
        return True
    printable = sum(1 for b in probe if 9 <= b <= 13 or 32 <= b <= 126)
    return printable / len(probe) >= 0.95


def _pe_has_executable_section(factors: dict) -> bool:
    """PE 是否含可执行节——.mui/.mun 这类纯资源 PE 没有，kNN 的“像某木马”没有意义。

    没有节区信息时返回 True（宁可多跑 kNN，也不因解析失败静默关闭证据）。
    """
    sections = factors.get("sections")
    if not sections:
        return True
    return any(bool(sec.get("executable")) for sec in sections if isinstance(sec, dict))


class ScanEngine:
    """一个可复用的扫描引擎实例（线程安全，内部有锁保护缓存）。"""

    def __init__(
        self,
        config: Config | None = None,
        *,
        engines: Sequence[str] | None = None,
        use_tree: bool = True,
        use_cnn: bool = True,
        use_yara: bool | None = None,
        use_hashes: bool = True,
        use_packers: bool | None = None,
        use_enzyme: bool | None = None,
        use_vision: bool | None = None,
        use_cobra: bool | None = None,
        cache_size: int = 4096,
        heuristic_scope: Any = None,
        yara_preload: dict[str, Any] | None = None,
        peid_preload: Sequence[tuple[str, bytes, bytes, bool]] | None = None,
    ) -> None:
        self.config = config or load_config()
        self._yara_preload = yara_preload
        self._peid_preload = peid_preload
        # 高启发范围策略（HighHeuristicPolicy，可选）：仅当调用方提供 source 时生效。
        self.heuristic_scope: Any = heuristic_scope
        self._heuristic_scope_lock = threading.Lock()
        self.extractor = PEFeatureExtractor()
        # 额外可信发布者（完整组织名），用于不改代码扩充签名白名单。
        self._extra_trusted_publishers = tuple(
            str(item) for item in (self.config.get("scan.extra_trusted_publishers") or [])
            if str(item).strip()
        )

        # ---- 引擎开关（用户可选）----
        # 优先级：显式 engines 参数 > config engines.enabled > 旧 use_* 布尔参数。
        # 显式选择时，未列出的引擎一律不加载/不运行；旧参数路径保持原有默认行为。
        if engines is not None:
            selection = normalize_engine_selection(engines)
        elif self.config.get("engines.enabled") is not None:
            selection = normalize_engine_selection(self.config.get("engines.enabled"))
        else:
            selection = None
        self._engine_selection: set[str] | None = set(selection) if selection is not None else None
        if selection is not None:
            use_tree = "tree" in selection
            use_cnn = "cnn" in selection
            use_yara = "yara" in selection
            use_hashes = "hashes" in selection
            use_packers = ("packers" in selection) or ("enzyme" in selection)
            use_enzyme = "enzyme" in selection
            use_vision = "vision" in selection
            use_cobra = "cobra" in selection
        self.enabled_engines: set[str] = set(selection or ())
        self.sandbox_client: Any = None
        self._sandbox_healthy = False

        self.tree: TreeModel | None = None
        self.tree_aux: TreeModel | None = None  # 可选的第二棵树（新样本档），按阈值取 max
        self.stack: Any = None  # 二级 stack 融合（5 棵 LightGBM 基树 + logistic）
        self.cnn: Any = None  # MalConvModel，延迟导入避免强制依赖 torch
        self.vision: Any = None  # VisionDetector（Bitremal 多模态），同样延迟导入
        self._vision_bias: float = 0.0
        self._knn: Any = None  # 检索增强索引（NeighborIndex），首次访问时才加载
        self._knn_loaded = False
        self._knn_lock = threading.Lock()
        self.openset: Any = None  # 开集门控（OpenSetGate），只读
        self.yara: YaraEngine | None = None
        self.hashes: HashFilter | None = None
        self.intel: Any = None  # DreamAV 本地情报库（火绒只读转换：指纹/域名/IP/驱动等）
        self._intel_counts: dict[str, Any] = {}
        self.peid: Any = None          # PeidMatcher
        self.enzyme: Any = None        # EnzymeEngine
        self.cobra: Any = None         # CobraEngine
        self.packer_catalog: Any = None
        self.engines_registry = EngineRegistry()

        self.load_notes: list[str] = []
        self._cache: OrderedDict[str | tuple[str, str], ScanResult] = OrderedDict()
        self._cache_size = max(16, cache_size)
        # cache.enabled=false（BrewTotal 平台版 / 极深档等）→ 结果缓存一律不用：
        # 不进内存 LRU、不初始化 verdict 磁盘缓存（Enzyme 临时目录也移出 data/cache）。
        # 注意：签名校验磁盘缓存是进程级开关，由 BrewTotalEngine.initialize() 显式关闭
        # （不在这里改，避免同进程里不同配置的引擎互相影响全局状态）。
        self._cache_enabled = bool(self.config.get("cache.enabled", True))
        # scan.temp_dir：扫描期临时/解包工作目录（BrewTotal 固定设到安装目录下
        # data/tmp，避免 %TEMP% 被平台拦截）；None = 沿用系统临时目录。
        self._scan_temp_root_override: Path | None = resolve_scan_temp_dir(self.config)
        self._lock = threading.Lock()
        self._vision_lock = threading.Lock()
        self._vision_wanted = False
        self._vision_failed = False
        self.stats: dict[str, int] = {"scanned": 0, "malicious": 0, "suspicious": 0, "clean": 0, "errors": 0, "cached": 0}
        self.verdict_cache: Any = None  # 磁盘缓存（内容寻址 + 命名空间 + HMAC 链）
        self._cache_namespace_base: str | None = None
        self._cache_write = True
        self._security_events = 0
        # 检索增强索引（kNN）只在有效 PE 才会用到，整盘扫描的 worker 不必在启动时
        # 全部加载 8433 条样本的 PCA 索引；改成首次访问 self.knn 时按需加载。
        self._cleanup_stale_receptor_temp()
        if use_tree:
            self._load_tree()
            self._load_stack()
        # CNN 惰性加载：onnxruntime session 初始化实测 ~2.6s，而树分 ≤0.005 的良性
        # 根本不会跑 CNN（占 97.8%）。启动时只记"权重在不在"，第一次真正要用才建 session。
        self._cnn_present = bool(self.config.cnn_model_path.exists())
        self._cnn_wanted = bool(use_cnn)
        if not self._cnn_present and self.config.cnn_model_path.with_suffix(".onnx").exists():
            self._cnn_present = True
        # 视觉分支：默认跟随配置（模型不存在时静默降级，不阻塞扫描）。
        # 融合权重为 0 时它不参与判定，加载只会白花 ~256ms 初始化时间。
        if use_vision is None:
            use_vision = bool(self.config.get("vision.enabled", True))
        vision_weight = float(self.config.get("fusion.vision_weight", 0.0))
        # 用户显式勾选「视觉」引擎时，必须给它一个参与判定的融合权重：
        # 旧行为是配置权重 0 → 模型加载了也不参与，等于勾了没反应。
        if selection is not None and "vision" in selection and vision_weight <= 0.0:
            vision_weight = float(self.config.get("vision.explicit_weight", 0.2))
        self._vision_weight = max(0.0, float(vision_weight))
        if use_vision and self._vision_weight <= 0.0 and not bool(self.config.get("vision.always_load", False)):
            self.load_notes.append(
                "视觉分支: 未启用（融合权重 0，不参与判定；需要时勾选视觉引擎或设 vision.always_load=true）"
            )
            use_vision = False
        if use_vision:
            # 视觉分支按需加载：模型初始化（ONNX session）只应在真的要跑视觉时付。
            # 常驻协议入口会在 ready 之后后台预热，避免第一个 PE 任务等初始化。
            self._vision_wanted = True
            self.load_notes.append("视觉分支: 按需加载（ready 后后台预热，首次 PE 扫描可用）")
        if use_hashes:
            self._load_hashes()
            self._load_intel()
        if use_yara is None:
            use_yara = bool(self.config.get("yara.enabled", True))
        if use_yara:
            self._load_yara()

        if use_packers is None:
            use_packers = bool(self.config.get("packers.enabled", True))
        if use_enzyme is None:
            use_enzyme = bool(self.config.get("unpack.enabled", True))
        if use_packers or use_enzyme:
            self._load_packers(use_packers, use_enzyme)

        # ---- 烛龙 反病毒综合引擎（内部 key/模块兼容 cobra；对象识别 / 调度 / HVM / DNA / 清除副本）----
        # 第七引擎默认关闭（用户要求「第七个模型先不添加」）；显式 engines=["cobra"] 或配置 true 才加载。
        if use_cobra is None:
            use_cobra = bool(self.config.get("cobra.enabled", False))
        self._cobra_load_error = ""
        if use_cobra:
            try:
                from ..cobra import CobraEngine

                dna_raw = str(self.config.get("cobra.dna_path", "") or "").strip()
                clean_raw = str(self.config.get("cobra.clean_dir", "") or "").strip()
                dna_path = Path(dna_raw) if dna_raw else None
                if dna_path is not None and not dna_path.is_absolute():
                    dna_path = PROJECT_ROOT / dna_path
                clean_dir = Path(clean_raw) if clean_raw else None
                if clean_dir is not None and not clean_dir.is_absolute():
                    clean_dir = PROJECT_ROOT / clean_dir
                self.cobra = CobraEngine(dna_path=dna_path, clean_dir=clean_dir)
                dna_stats = self.cobra.stats()
                self.load_notes.append(
                    f"烛龙引擎: 就绪（DNA 家族 {dna_stats.get('families', 0)} 个 / "
                    f"片段 {dna_stats.get('fragments', 0)} 个；HVM 虚拟脱壳与清理副本可用）"
                )
            except Exception as exc:  # noqa: BLE001
                self.cobra = None
                self._cobra_load_error = f"{type(exc).__name__}: {exc}"
                self.load_notes.append(f"烛龙引擎加载失败（已跳过）: {self._cobra_load_error}")

        # 解包能力（只查文件，不起子进程）：发布包/开发环境缺 innoextract 时，
        # 安装包只能看外壳，必须在加载说明里说清楚，别让用户以为「扫过了」。
        self.unpack_tools: dict[str, Any] = {}
        if use_enzyme:
            try:
                from ..packers.installer import tools_available as _tools_available

                self.unpack_tools = _tools_available()
                missing = [
                    name for name in ("7z", "innoextract")
                    if not (self.unpack_tools.get(name) or {}).get("available")
                ]
                if missing:
                    self.load_notes.append(
                        f"安装包解包工具缺失: {', '.join(missing)}（Inno/SFX 安装包只做外壳分析；"
                        "发布包应自带 tools/unpack_tools）"
                    )
            except Exception as exc:  # 工具探测失败不该阻塞引擎加载
                self.load_notes.append(f"解包工具探测失败（已跳过）: {exc}")


        # 把六个引擎的真实加载状态登记下来（界面上不能出现「有但没跑」）
        self.engines_registry.mark("genome", True, {"dim": self.extractor.dim})
        self.engines_registry.mark(
            "neuron", self.tree is not None or self.cnn is not None,
            {"tree": self.tree is not None, "cnn": self.cnn is not None or self._cnn_present},
        )
        self.engines_registry.mark("motif", bool(self.yara and self.yara.available),
                                   {"yara_rules": self.yara.rule_count if self.yara else 0})
        self.engines_registry.mark("enzyme", self.enzyme is not None,
                                   {"upx": bool(self.enzyme and self.enzyme.upx_available)})
        # Receptor 是真实可用的指令级行为模拟（unicorn + capstone），但六引擎面板在
        # DEFAULT_ENGINES 里把它写死成「未实现 / 需要驱动 Hook」：界面顶栏一直显示
        # 4/6 引擎可用，用户会以为勾了也没用（2026-11-21 实测灰区样本确实产出了
        # behavior 证据与 receptor=0.48 分）。这里按真实依赖 + 配置标状态。
        receptor_ready = False
        receptor_note = "纯指令级行为模拟（unicorn，不真执行；所有判定只来自模拟期行为）"
        try:
            import importlib.util as _importlib_util

            missing = [m for m in ("unicorn", "capstone") if _importlib_util.find_spec(m) is None]
            if missing:
                receptor_note = f"缺少依赖: {', '.join(missing)}（pip install {' '.join(missing)}）"
            elif not self._layer_enabled("receptor", "receptor.enabled"):
                receptor_note = "已在引擎配置中关闭（engines.enabled 不含 receptor）"
            else:
                receptor_ready = True
        except Exception as exc:  # 依赖探测失败不该阻塞引擎加载
            receptor_note = f"状态探测失败: {type(exc).__name__}: {exc}"
        self.engines_registry.mark(
            "receptor", receptor_ready,
            {"deps": ["unicorn", "capstone"], "gate": "pure_behavior_all_samples"},
            note=receptor_note,
            status="ready" if receptor_ready else "unavailable",
        )
        # 烛龙第七引擎：记录真实加载状态（DNA 库家族数 / HVM 依赖 / 可用能力）
        if self.cobra is not None:
            try:
                caps = self.cobra.capabilities()
                self.engines_registry.mark(
                    "cobra", True,
                    {
                        "version": caps.get("version"),
                        "dna_families": int((caps.get("dna") or {}).get("families", 0)),
                        "dna_fragments": int((caps.get("dna") or {}).get("fragments", 0)),
                        "hvm_available": bool((caps.get("hvm") or {}).get("available")),
                        "cleaner_ready": bool((caps.get("cleaner") or {}).get("ready")),
                    },
                    note="对象识别 + 核心调度 + HVM 虚拟脱壳 + 自适应 DNA + 宏/感染型清除副本",
                    status="ready",
                )
            except Exception as exc:  # noqa: BLE001
                self.engines_registry.mark(
                    "cobra", True, {"capabilities_error": type(exc).__name__},
                    note=f"烛龙已加载，但能力摘要读取失败: {type(exc).__name__}", status="ready",
                )
        elif use_cobra:
            self.engines_registry.mark(
                "cobra", False, {},
                note=f"烛龙加载失败: {self._cobra_load_error or '未知错误'}",
                status="unavailable",
            )
        else:
            self.engines_registry.mark(
                "cobra", False, {},
                note="已在引擎配置中关闭（engines.enabled 不含 cobra）", status="disabled",
            )

        # 烛鉴 哈希与指纹扫描引擎（2026-12-19 正式纳入引擎注册表；自有格式 HashPack v1 + 情报库）
        if self.hashes is not None:
            intel_counts: dict[str, Any] = {}
            if self.intel is not None:
                intel_counts = dict(getattr(self, "_intel_counts", None) or {})
            self.engines_registry.mark(
                "hashes", True,
                {
                    "format": "DreamAV HashPack v1 + Intel SQLite",
                    "sha256_black": len(self.hashes.blacklist),
                    "sha256_white": len(self.hashes.whitelist),
                    "fingerprint_black": int(intel_counts.get("fingerprint_black", 0) or 0),
                    "fingerprint_white": int(intel_counts.get("fingerprint_white", 0) or 0),
                    "risk_software": int(intel_counts.get("risk_software", 0) or 0),
                    "behavior_rules": int(intel_counts.get("behavior_rules", 0) or 0),
                    "autorun_profiles": int(intel_counts.get("autorun_profiles", 0) or 0),
                    "intel_available": self.intel is not None,
                },
                note="DreamAV 自有格式：SHA-256 黑白名单 + Fingerprint Pack v1（h1/h2 流指纹）+ 本地情报库",
                status="ready",
            )
        elif use_hashes:
            self.engines_registry.mark(
                "hashes", False, {"enabled": True},
                note="哈希/指纹引擎加载失败（已跳过，不阻断主扫描链路）", status="unavailable",
            )
        else:
            self.engines_registry.mark(
                "hashes", False, {"enabled": False},
                note="未启用：在引擎开关勾选「烛鉴 哈希/指纹扫描」", status="disabled",
            )

        # 最终生效的引擎集合：显式选择时就是选择本身；旧路径按实际加载/配置推导。
        if self._engine_selection is None:
            enabled: set[str] = set()
            if use_tree:
                enabled.add("tree")
            if use_cnn:
                enabled.add("cnn")
            if use_hashes:
                enabled.add("hashes")
            if use_yara:
                enabled.add("yara")
            if use_packers:
                enabled.add("packers")
            if use_enzyme:
                enabled.add("enzyme")
            if use_vision:
                enabled.add("vision")
            for name, key in (
                ("knn", "knn.enabled"),
                ("openset", "openset.enabled"),
                ("modern", "modern.enabled"),
                ("scripts", "scripts.enabled"),
                ("fpguard", "fpguard.enabled"),
                ("receptor", "receptor.enabled"),
            ):
                if bool(self.config.get(key, True)):
                    enabled.add(name)
            if self.cobra is not None:
                enabled.add("cobra")
            self.enabled_engines = enabled
        else:
            self.enabled_engines = set(self._engine_selection)

        # 磁盘缓存的命名空间必须包含最终引擎集合（否则同一文件用不同开关扫会复用旧结论）
        self._init_verdict_cache()

        # 沙箱动态分析：只有显式启用且配置打开时才构造客户端；不可达也不影响静态扫描。
        if "sandbox" in self.enabled_engines and bool(self.config.get("sandbox.enabled", False)):
            try:
                from .sandbox import load_sandbox

                self.sandbox_client = load_sandbox(self.config)
                if self.sandbox_client is not None:
                    health = self.sandbox_client.health()
                    self._sandbox_healthy = bool(health.get("ok"))
                    if health.get("ok"):
                        label = health.get("name") or health.get("version") or "unknown"
                        self.load_notes.append(f"沙箱动态分析已启用: {label} @ {self.sandbox_client.endpoint}")
                    else:
                        self.load_notes.append(
                            f"沙箱动态分析不可达（{health.get('error', 'unknown')}），"
                            "启用后按 incomplete 处理、不会当干净"
                        )
            except Exception as exc:  # 沙箱是可选能力，任何异常都不能拖垮静态扫描
                self.sandbox_client = None
                self.load_notes.append(f"沙箱动态分析未加载: {type(exc).__name__}: {exc}")
        elif "sandbox" in self.enabled_engines:
            self.load_notes.append("沙箱引擎已选择，但 config sandbox.enabled=false → 不提交样本")

        self._init_openset()
        self._init_security_log()


    def _cleanup_stale_receptor_temp(self) -> None:
        """清理崩溃/被强杀时残留的 receptor 临时文件（不参与任何判定绕过）。

        正常路径在 ``_receptor_isolated`` 的 finally 里已删除；只有硬杀进程会漏。
        只删超过 1 小时的，避免误删正在运行的行为模拟输入；删除不等于放行：
        文件没了就不会被扫到，不是“按名字跳过判定”。
        """
        import glob
        import os
        import tempfile
        import time as _time

        cutoff = _time.time() - 3600
        removed = 0
        roots = {tempfile.gettempdir()}
        if self._scan_temp_root_override is not None:
            roots.add(str(self._scan_temp_root_override))
        for root in roots:
            for path in glob.glob(os.path.join(root, "dreamav-receptor-*")):
                try:
                    if os.path.isfile(path) and os.path.getmtime(path) < cutoff:
                        os.unlink(path)
                        removed += 1
                except OSError:
                    pass
        if removed:
            self.load_notes.append(f"已清理 {removed} 个残留的 receptor 临时文件（超 1 小时）")



    def _layer_enabled(self, name: str, cfg_key: str | None = None) -> bool:
        """引擎开关判定：显式选择时只看选择集合；否则按配置默认。"""
        if self._engine_selection is not None:
            return name in self._engine_selection
        if cfg_key is not None:
            return bool(self.config.get(cfg_key, True))
        return name in self.enabled_engines

    # ------------------------------------------------------------ 加载
    def base_cache_namespace(self) -> str:
        """规则/模型/阈值决定的缓存命名空间基础串（首次计算后复用）。

        增量索引与 verdict 磁盘缓存必须绑定同一组规则/模型，否则规则或模型
        更新后旧 clean 结论会被错误复用。这里显式复用 YARA 已扫描出的规则
        摘要，避免初始化阶段再次遍历规则树；模型文件列表与旧版判定缓存一致。
        """
        cached = getattr(self, "_cache_namespace_base", None)
        if cached:
            return cached
        from .cache import namespace_for

        cfg = self.config
        rules_dirs = list(EXTERNAL_RULE_DIRS) + [PROJECT_ROOT / "data" / "rules"]
        model_paths = [
            p for p in (
                cfg.tree_model_path,
                cfg.cnn_model_path,
                cfg.get("vision.model") and (PROJECT_ROOT / "data" / "models" / str(cfg.get("vision.model"))),
                cfg.tree_aux_model_path,
            ) if p is not None
        ]
        if bool(cfg.get("stack.enabled", False)) and str(cfg.get("stack.model", "") or "").strip():
            stack_path = cfg.models_dir / str(cfg.get("stack.model"))
            model_paths.append(stack_path)
            # 基树权重变了也必须让缓存失效；JSON 只记录文件名，这里补进哈希。
            try:
                import json

                data = json.loads(stack_path.read_text(encoding="utf-8"))
                for rel in (data.get("tree_files") or {}).values():
                    if rel:
                        model_paths.append(cfg.models_dir / str(rel))
                for rel in (data.get("ecsa_models") or {}).values():
                    if rel:
                        model_paths.append(cfg.models_dir / str(rel))
            except Exception:
                pass
        rule_entries = None
        yara_engine = getattr(self, "yara", None)
        digests = getattr(yara_engine, "rule_digests_by_dir", None) if yara_engine else None
        if digests:
            rule_entries = {
                os.path.normcase(os.path.abspath(os.fspath(root))): entries
                for root, entries in digests.items()
            }
        ns = namespace_for(
            cfg,
            models=model_paths,
            rules_dirs=rules_dirs,
            rule_entries=rule_entries,
        )
        self._cache_namespace_base = ns
        return ns

    def _init_verdict_cache(self) -> None:
        """初始化磁盘缓存。

        缓存的第一约束是「不能被恶意软件利用」，所以键是内容 SHA256，头部绑定
        namespace（模型/规则/阈值哈希），条目带 HMAC 链。命名空间不匹配或验签
        失败 → 整份丢弃（fail-closed），绝不会把脏数据当白名单用。
        """
        if not bool(self.config.get("cache.enabled", True)):
            self.load_notes.append("磁盘缓存: 已关闭")
            return
        try:
            from .cache import VerdictCache

            cfg = self.config
            cache_path = Path(str(cfg.get("cache.path", "verdicts.jsonl")))
            if not cache_path.is_absolute():
                cache_path = CACHE_DIR / cache_path
            ns = self.base_cache_namespace()
            # 引擎开关也是一等公民：tree/cnn/enzyme/... 的开关组合必须进命名空间。
            if self.enabled_engines:
                ns = f"{ns}:engines={','.join(sorted(self.enabled_engines))}"
            self.verdict_cache = VerdictCache(
                cache_path,
                ns,
                max_entries=int(cfg.get("cache.max_entries", 200000)),
                clean_ttl_hours=float(cfg.get("cache.clean_ttl_hours", 168)),
                malicious_ttl_hours=float(cfg.get("cache.malicious_ttl_hours", 720)),
                decisive_clean=float(cfg.get("cache.decisive_clean", 0.05)),
                decisive_malicious=float(cfg.get("cache.decisive_malicious", 0.95)),
            ).load()
            self.load_notes.append(
                f"磁盘缓存: {len(self.verdict_cache._entries)} 条（命名空间 {ns[:8]}）"
            )
        except Exception as exc:  # 缓存坏了不能拖垮扫描
            self.verdict_cache = None
            self.load_notes.append(f"磁盘缓存不可用（已禁用）: {type(exc).__name__}: {exc}")

    def flush_cache(self) -> None:
        """把缓存原子写盘。批量扫描结束后调用一次，避免每个文件都重写整份。"""
        if self.verdict_cache is not None and self._cache_write:
            try:
                self.verdict_cache.flush()
            except Exception as exc:  # pragma: no cover
                _log.warning("缓存写盘失败: %s", exc)
        if self.security_log is not None:
            try:
                self.security_log.flush()
            except Exception:  # pragma: no cover
                pass

    def _init_security_log(self) -> None:
        """初始化安全事件日志（火绒格式）。缺失时静默禁用。"""
        self.security_log: Any = None
        if not bool(self.config.get("logging.security_log_enabled", True)):
            return
        try:
            from ..report.security_log import SecurityLog

            path = Path(str(self.config.get("logging.security_log", "data/logs/security.log")))
            if not path.is_absolute():
                path = PROJECT_ROOT / path
            self.security_log = SecurityLog(path).load()
            self.load_notes.append(f"安全日志: {path}")
        except Exception as exc:
            self.security_log = None
            self.load_notes.append(f"安全日志不可用: {type(exc).__name__}: {exc}")

    @property
    def knn(self) -> Any:
        """检索增强索引：首次真正访问时再加载（没有 PE 需要 kNN 时零成本）。"""
        if not self._knn_loaded:
            with self._knn_lock:
                if not self._knn_loaded:
                    self._init_knn()
        return self._knn

    @knn.setter
    def knn(self, value: Any) -> None:
        # 兼容测试/调用方直接注入替身索引
        self._knn = value
        self._knn_loaded = True

    def _init_knn(self) -> None:
        """加载检索增强索引（kNN 证据）。只读语料派生物，缺失时静默降级。"""
        try:
            if not self._layer_enabled("knn", "knn.enabled"):
                self._knn = None
                return
            from .neighbors import load_index

            self._knn = load_index()
            info = self._knn.describe()
            self.load_notes.append(
                f"检索增强：{info['count']} 个已知样本 / PCA {info['pca_dim']} 维"
                f"（解释方差 {info['explained_variance']}）"
            )
        except FileNotFoundError:
            self._knn = None
            self.load_notes.append("检索增强未加载: 索引不存在（运行 tools/build_knn_index.py）")
        except Exception as exc:
            self._knn = None
            self.load_notes.append(f"检索增强未加载: {type(exc).__name__}: {exc}")
        finally:
            self._knn_loaded = True

    def _init_openset(self) -> None:
        """加载开集门控（两阶段的第二级）。fail-closed：产物不匹配就拒绝加载。"""
        if not self._layer_enabled("openset", "openset.enabled"):
            return
        try:
            from .openset import load as load_openset

            rel = str(self.config.get("openset.model_dir", "data/models/openset/prod"))
            model_dir = Path(rel)
            if not model_dir.is_absolute():
                model_dir = PROJECT_ROOT / model_dir
            self.openset = load_openset(model_dir)
            info = self.openset.info()
            backend = getattr(self.openset, "backend_label", None)
            if not backend:
                backend = "ONNX（按需加载）" if getattr(self.openset, "_onnx_path", None) else (
                    "ONNX" if getattr(self.openset, "_onnx", None) is not None else "torch"
                )
            self.load_notes.append(
                f"开集门控已加载（{info['model_role']}，{info['n_prototypes']} 个原型 / "
                f"{info['n_classes']} 类，阈值 {info['threshold']:.4f}，{backend} 推理，"
                f"escalate={bool(self.config.get('openset.escalate', False))}）"
            )
        except Exception as exc:
            self.openset = None
            self.load_notes.append(f"开集门控未加载: {type(exc).__name__}: {exc}")

    @staticmethod
    def _decode_emu_payload(payload: dict[str, Any]) -> dict[str, Any]:
        """把 worker 回传的 base64 候选解码成 ScanEngine 能复扫的对象。"""
        import base64
        from types import SimpleNamespace

        decoded = dict(payload or {})
        decoded["_candidates"] = [
            SimpleNamespace(
                kind=str(c.get("kind", "")),
                note=str(c.get("note", "")),
                truncated=bool(c.get("truncated", False)),
                data=base64.b64decode(c.get("data", "")),
            )
            for c in decoded.get("candidates", [])
        ]
        return decoded

    def _emu_isolated(
        self,
        data: bytes,
        mode: str,
        options: dict[str, Any],
        timeout: float,
        *,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """在独立子进程里跑 Enzyme/VM 解包；unicorn 原生崩溃只影响这一条样本。

        优先复用常驻 worker（``unpack.warm_worker=true``）；常驻进程崩溃/超时
        仍回退到一次性的 spawn 路径。安全边界不变：原生崩溃只丢本次拆解结果。
        ``cancel_check`` 为真时立即终止等待中的拆解子进程并抛出 ScanCancelled，
        释放平台请求线程（安装包拆解预算可达数分钟，不能只靠上层扫描完再检查）。
        """
        import multiprocessing as mp
        import os
        import tempfile
        import time as _time

        from ..packers.emu_worker import run_worker

        def _check_cancel() -> None:
            if cancel_check is not None and cancel_check():
                raise ScanCancelled()

        _check_cancel()
        fd, path = tempfile.mkstemp(
            prefix="dreamav-emu-", suffix=".bin", dir=str(self._scan_temp_root())
        )
        os.close(fd)
        proc = None
        parent = None
        try:
            _check_cancel()
            Path(path).write_bytes(data)
            _check_cancel()
            payload_options = dict(options)
            payload_options["mode"] = mode
            payload: dict[str, Any] | None = None

            # 常驻 worker：连续壳样本省掉每次 spawn + import 模型的开销。
            if bool(self.config.get("unpack.warm_worker", True)):
                try:
                    from ..packers.emu_pool import get_warm_worker

                    payload = get_warm_worker().request(
                        path, payload_options, timeout, cancel_check=cancel_check,
                    )
                    _check_cancel()
                except ScanCancelled:
                    raise
                except Exception as exc:  # noqa: BLE001 - 常驻失败回退一次性 worker
                    self.load_notes.append(f"常驻拆解 worker 不可用，回退一次性进程: {exc}")
                    payload = None

            if payload is None:
                ctx = mp.get_context("spawn")
                parent, child = ctx.Pipe(duplex=False)
                proc = ctx.Process(target=run_worker, args=(path, payload_options, child), daemon=True)
                proc.start()
                deadline = _time.time() + max(3.0, float(timeout))
                while _time.time() < deadline:
                    _check_cancel()
                    if parent.poll(0.1):
                        try:
                            payload = parent.recv()
                        except EOFError:
                            payload = {"error": "worker exited without payload", "report": {}, "candidates": []}
                        break
                    if not proc.is_alive():
                        break
                if payload is None:
                    payload = {
                        "error": f"worker crashed/timeout (exit {proc.exitcode})",
                        "report": {},
                        "candidates": [],
                    }
            return self._decode_emu_payload(payload)
        except Exception as exc:  # noqa: BLE001 - 隔离失败也不能拖垮扫描
            return {"error": f"{type(exc).__name__}: {exc}", "report": {},
                    "candidates": [], "_candidates": []}
        finally:
            try:
                if proc is not None and proc.is_alive():
                    proc.terminate()
                    proc.join(2.0)
            except Exception:
                pass
            try:
                if parent is not None:
                    parent.close()
            except Exception:
                pass
            try:
                os.unlink(path)
            except OSError:
                pass

    def _load_tree(self) -> None:
        try:
            self.tree = TreeModel.load(self.config.tree_model_path, self.config.tree_meta_path)
            self.load_notes.append(
                f"树模型已加载（{self.tree.meta.dim} 维, {self.tree.meta.num_trees} 棵树）"
            )
        except FileNotFoundError as exc:
            self.load_notes.append(f"树模型未加载: {exc}")
        except Exception as exc:
            self.load_notes.append(f"树模型加载失败: {type(exc).__name__}: {exc}")
        aux_path = self.config.tree_aux_model_path
        if aux_path is None or self.tree is None:
            return
        try:
            self.tree_aux = TreeModel.load(aux_path, self.config.tree_aux_meta_path)
            self.load_notes.append(
                f"辅助树已加载（{self.tree_aux.meta.num_trees} 棵，"
                f"阈值 {float(self.config.get('models.tree_aux_threshold', 0.85)):.2f}）"
            )
        except Exception as exc:
            self.tree_aux = None
            self.load_notes.append(f"辅助树未加载: {type(exc).__name__}: {exc}")

    def _load_stack(self) -> None:
        """加载二级 stack 融合层；缺失/配置不一致时静默回退到生产树。"""
        if not bool(self.config.get("stack.enabled", False)):
            return
        if self.tree is None:
            self.load_notes.append("二级融合: 未启用（树模型未加载）")
            return
        if self.tree_aux is None:
            self.load_notes.append("二级融合: 未启用（辅助树未加载，生产树混合不完整）")
            return
        try:
            from ..models.stack_fusion import StackFusion

            self.stack = StackFusion.load(self.config)
            info = self.stack.describe()
            ecsa_n = int((info.get("ecsa") or {}).get("sessions") or 0)
            extra = f" + {ecsa_n} 个 ECSA ONNX" if ecsa_n else ""
            if ecsa_n:
                try:
                    from ..models.acceleration import session_provider_label

                    ecsa_providers = (info.get("ecsa") or {}).get("providers") or []
                    extra += f"（{session_provider_label(ecsa_providers)}）"
                except Exception:
                    pass
            self.load_notes.append(
                f"二级融合已加载（{info['model']}，{len(info['boosters'])} 棵基树{extra}，"
                f"blend={info['blend_weight']:.2f}）"
            )
        except Exception as exc:
            self.stack = None
            self.load_notes.append(f"二级融合未加载: {type(exc).__name__}: {exc}")

    def _load_cnn(self) -> None:
        try:
            from ..models.cnn import load_cnn

            pt_path = self.config.cnn_model_path
            onnx_path = pt_path.with_suffix(".onnx")
            if not pt_path.exists() and not onnx_path.exists():
                self.load_notes.append("CNN 未加载: 权重文件不存在（也没有 malconv.onnx）")
                return
            self.cnn = load_cnn(pt_path, self.config.cnn_meta_path)
            backend = "ONNX Runtime" if type(self.cnn).__name__ == "MalConvOnnx" else "torch"
            if backend == "ONNX Runtime":
                try:
                    from ..models.acceleration import session_provider_label

                    providers = getattr(self.cnn, "providers", []) or []
                    backend += f" · {session_provider_label(providers)}"
                except Exception:
                    pass
            self.load_notes.append(f"CNN 已加载（{backend}）")
        except Exception as exc:
            self.load_notes.append(f"CNN 未加载: {type(exc).__name__}: {exc}")

    def _load_vision(self) -> None:
        """加载 Bitremal 多模态视觉分支。

        这是「Neuron」引擎的第三个模型：原始字节灰度图 + 汇编序列 + 熵图 +
        导入表序列四路输入。模型文件不存在时只记一条 note，不抛异常——视觉分支
        是增强项，缺了主判定仍然成立。

        分数校准：训练产物在验证集上选出的阈值（meta['threshold']，V5 是 0.0024）
        与 0.5 的含义不一致（模型输出没有饱和）。这里在 logit 空间平移，
        让「验证阈值 → 0.5」，保持单调性（不改变排序，只让加权融合有意义）。
        """
        try:
            from ..vision import load_detector

            cfg = self.config
            model_rel = cfg.get("vision.model")
            meta_rel = cfg.get("vision.meta")
            model_path = PROJECT_ROOT / "data" / "models" / str(model_rel) if model_rel else None
            meta_path = PROJECT_ROOT / "data" / "models" / str(meta_rel) if meta_rel else None
            detector = load_detector(model_path, meta_path)
            self.vision = detector
            thr = float(detector.meta.get("threshold", 0.0) or 0.0)
            if 0.0 < thr < 1.0:
                self._vision_bias = -math.log(thr / (1.0 - thr))
            vision_backend = ""
            try:
                from ..models.acceleration import session_provider_label

                if getattr(detector, "providers", None):
                    vision_backend = f"，{session_provider_label(detector.providers)}"
            except Exception:
                pass
            self.load_notes.append(
                f"视觉分支已加载（Bitremal{vision_backend}，验证阈值 {thr:.5f} → 校准 {math.exp(self._vision_bias):.1f}× logit 平移）"
            )
        except FileNotFoundError:
            self.load_notes.append("视觉分支未加载: 模型文件不存在")
        except Exception as exc:
            self.load_notes.append(f"视觉分支未加载: {type(exc).__name__}: {exc}")

    def _ensure_vision(self) -> None:
        """首次真正需要视觉分数时再建 ONNX session；失败只尝试一次。"""
        if not self._vision_wanted or self.vision is not None or self._vision_failed:
            return
        with self._vision_lock:
            if self.vision is not None or self._vision_failed:
                return
            self._load_vision()
            if self.vision is None:
                self._vision_failed = True

    def warm_vision(self) -> None:
        """供常驻引擎在 ready 后后台预热；失败静默走已有的降级路径。"""
        try:
            if self._vision_wanted and self._vision_weight > 0.0:
                self._ensure_vision()
        except Exception:  # noqa: BLE001 - 预热失败不能影响服务
            self._vision_failed = True

    def _load_hashes(self) -> None:
        try:
            self.hashes = HashFilter.from_files(self.config.blacklist_path, self.config.whitelist_path)
            self.load_notes.append(
                f"哈希名单: 黑 {len(self.hashes.blacklist)} / 白 {len(self.hashes.whitelist)}"
            )
        except Exception as exc:
            self.load_notes.append(f"哈希名单加载失败: {exc}")

    def _load_intel(self) -> None:
        """加载 DreamAV 自有情报库（存在才启用；异常不影响主扫描链路）。"""
        self._intel_counts: dict[str, Any] = {}
        try:
            from ..intel.store import get_intel_store
            store = get_intel_store(refresh=True)
            if store.available():
                self.intel = store
                # 只取轻量计数做引擎注册/加载说明；不要在这里算行为/启动项/HIPS 摘要
                # （摘要会全量扫表并编译启动项通配正则，每个 worker 白付数百毫秒）。
                counts = store.scan_counts()
                self._intel_counts = dict(counts)
                self.load_notes.append(
                    "情报库: 白指纹 {0} / 黑指纹 {1} / 恶意域名 {2}".format(
                        counts.get("fingerprint_white", 0),
                        counts.get("fingerprint_black", 0),
                        counts.get("domains", 0),
                    )
                )
            else:
                self.intel = None
        except Exception as exc:  # noqa: BLE001 - 情报库失败不影响主引擎
            self.intel = None
            self.load_notes.append(f"情报库加载失败: {exc}")

    def reload_hashes(self) -> dict[str, int]:
        """Reload trust hashes after a GUI trust add/remove without restarting."""
        before = (len(self.hashes.blacklist), len(self.hashes.whitelist)) if self.hashes else (0, 0)
        self._load_hashes()
        self._load_intel()
        after = (len(self.hashes.blacklist), len(self.hashes.whitelist)) if self.hashes else (0, 0)
        # 不无限追加 load_notes：只保留最后一条名单状态
        self.load_notes = [note for note in self.load_notes
                           if not note.startswith("哈希名单") and not note.startswith("哈希名单加载失败")
                           and not note.startswith("情报库")]
        self.load_notes.append(f"哈希名单: 黑 {after[0]} / 白 {after[1]}")
        if self.intel is not None:
            counts = dict(getattr(self, "_intel_counts", None) or {})
            self.load_notes.append(
                "情报库: 白指纹 {0} / 黑指纹 {1} / 恶意域名 {2}".format(
                    counts.get("fingerprint_white", 0),
                    counts.get("fingerprint_black", 0),
                    counts.get("domains", 0),
                )
            )
        return {"before_black": before[0], "before_white": before[1],
                "black": after[0], "white": after[1]}

    def _load_yara(self) -> None:
        dirs: list[Path] = list(EXTERNAL_RULE_DIRS)
        # 必须用 config 的 RULES_DIR（DREAMAV_ROOT 解析）：冻结包里 __file__ 在
        # _internal 下，按文件位置拼路径会指向已被 build.ps1 移走的目录。
        local = RULES_DIR
        if local.exists():
            dirs.append(local)
        # 编译缓存属于可选的加速缓存：cache.enabled=false（BrewTotal 扫描平台）
        # 时完全不读写 data/cache，保持「包内不落任何缓存」的既有约定。
        engine = YaraEngine(
            dirs,
            enabled=True,
            cache_dir=(CACHE_DIR / "yara") if self._cache_enabled else None,
            preload=self._yara_preload,
        )
        count = engine.load()
        if engine.available:
            self.yara = engine
            self.load_notes.append(f"YARA 已加载 {count} 个规则文件")
        else:
            self.load_notes.append("YARA 未启用: " + "; ".join(engine.load_errors[:2]))

    def _scan_temp_root(self) -> Path:
        """扫描期临时文件根目录：scan.temp_dir 配了就放那里，否则系统临时目录。"""
        if self._scan_temp_root_override is not None:
            try:
                self._scan_temp_root_override.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass
            return self._scan_temp_root_override
        import tempfile

        return Path(tempfile.gettempdir())

    def _enzyme_temp_dir(self) -> Path:
        """Enzyme 解包临时目录。

        优先级：``scan.temp_dir``（BrewTotal 平台版固定设到安装目录下 data/tmp，
        扫描期提取物不放 %TEMP%，也不碰 data/cache）→ 启用缓存时
        ``data/cache/enzyme`` → 否则系统临时目录 ``%TEMP%/dreamav-enzyme``。
        """
        if self._scan_temp_root_override is not None:
            return self._scan_temp_root() / "enzyme"
        if self._cache_enabled:
            return CACHE_DIR / "enzyme"
        import tempfile

        return Path(tempfile.gettempdir()) / "dreamav-enzyme"

    # ------------------------------------------------------------ 壳识别 / 拆解
    def _load_packers(self, use_packers: bool, use_enzyme: bool) -> None:
        if use_packers:
            try:
                from ..packers.catalog import PackerCatalog
                from ..packers.peid import PACKER_NAME_PATTERN, PeidMatcher

                db = PROJECT_ROOT / str(self.config.get("packers.peid_db", "data/rules/peid/userdb.txt"))
                if self._peid_preload:
                    self.peid = PeidMatcher(
                        db_path=db, name_filter=PACKER_NAME_PATTERN,
                        preload=self._peid_preload,
                    )
                else:
                    self.peid = PeidMatcher(
                        db_path=db, name_filter=PACKER_NAME_PATTERN,
                        cache_dir=(CACHE_DIR / "peid") if self._cache_enabled else None,
                    )
                self.packer_catalog = PackerCatalog().build_from_matcher(self.peid)
                if self.peid.count:
                    self.load_notes.append(
                        f"PEiD 壳签名已加载（{self.peid.count} 条 → 归一化 {self.packer_catalog.recognized} 个壳家族，"
                        f"{self.packer_catalog.with_recipe} 个有专用去壳配方）"
                    )
                else:
                    self.load_notes.append(f"PEiD 签名库为空或不存在: {db}")
            except Exception as exc:
                self.load_notes.append(f"PEiD 未加载: {type(exc).__name__}: {exc}")

        if use_enzyme:
            try:
                from ..packers.enzyme import EnzymeEngine

                upx = PROJECT_ROOT / str(self.config.get("unpack.upx_path", "tools/upx/upx.exe"))
                self.enzyme = EnzymeEngine(
                    upx if upx.exists() else None,
                    max_depth=int(self.config.get("unpack.max_depth", 2)),
                    max_candidates=int(self.config.get("unpack.max_candidates", 4)),
                    temp_dir=self._enzyme_temp_dir(),
                    timeout_seconds=float(self.config.get("unpack.timeout_seconds", 60)),
                    enable_generic=bool(self.config.get("unpack.generic", True)),
                    generic_max_seconds=float(self.config.get("unpack.generic_seconds", 1.5)),
                    enable_extra=bool(self.config.get("unpack.extra", True)),
                    extra_max_seconds=float(self.config.get("unpack.extra_seconds", 2.0)),
                    installer_max_entries=int(self.config.get("unpack.installer_max_entries", 0)),
                    installer_max_bytes=int(self.config.get("unpack.installer_max_bytes", 0)),
                    installer_scan_candidates=int(self.config.get("unpack.installer_scan_candidates", 0)),
                    installer_candidate_max_bytes=int(
                        self.config.get("unpack.installer_candidate_max_bytes", 0)),
                    installer_candidate_total_bytes=int(
                        self.config.get("unpack.installer_candidate_total_bytes", 0)),
                    installer_allow_msiexec=bool(self.config.get("unpack.installer_allow_msiexec", True)),
                )
                note = f"Enzyme 拆解已启用（深度 {self.enzyme.max_depth}）"
                note += "，UPX 可去壳" if self.enzyme.upx_available else "，未找到 upx.exe（跳过 UPX 去壳）"
                self.load_notes.append(note)
            except Exception as exc:
                self.load_notes.append(f"Enzyme 未启用: {type(exc).__name__}: {exc}")

    # ------------------------------------------------------------ 高启发范围
    def set_heuristic_scope(self, policy: Any) -> None:
        """绑定 HighHeuristicPolicy；扫描入口传入 source（usb/download/web）时生效。"""
        self.heuristic_scope = policy

    def _heuristic_decide(self, source: str | None, label: str) -> dict[str, Any] | None:
        policy = self.heuristic_scope
        if policy is None or not source:
            return None
        try:
            row = policy.decide(str(source), os.path.basename(str(label)))
        except Exception:  # noqa: BLE001 - 策略异常不能阻断扫描
            return None
        return row if isinstance(row, dict) and row.get("ok") else None

    # ------------------------------------------------------------ 扫描
    def scan_file(self, path: str | Path, *, source: str | None = None) -> ScanResult:
        """扫描磁盘文件：分析前 ``scan.max_file_bytes`` 字节，SHA256 覆盖整文件。"""
        p = Path(path)
        started = time.perf_counter()
        try:
            stat = p.stat()
        except FileNotFoundError as exc:
            return ScanResult(str(p), "", 0, Verdict.ERROR, 0.0,
                              error=f"文件不存在: {exc}", elapsed_ms=now_ms(started))
        except OSError as exc:
            # 无权访问不是「无法判定」：按跳过处理（安全侧不误报），原因写清楚。
            return ScanResult(str(p), "", 0, Verdict.CLEAN, 0.0,
                              reasons=[f"跳过：无法访问（{type(exc).__name__}: {exc}）"],
                              elapsed_ms=now_ms(started))
        if stat.st_size == 0:
            return ScanResult(str(p), "", 0, Verdict.CLEAN, 0.0, reasons=["空文件"], elapsed_ms=now_ms(started))
        max_bytes = int(self.config.get("scan.max_file_bytes", 256 * 1024 * 1024))
        try:
            data, sha, truncated = _read_capped_with_sha256(p, max_bytes)
        except FileNotFoundError as exc:
            return ScanResult(str(p), "", stat.st_size, Verdict.ERROR, 0.0,
                              error=f"文件已不存在: {exc}", elapsed_ms=now_ms(started))
        except OSError as exc:
            # 读取失败同样按跳过处理，不制造「无法判定」条目。
            return ScanResult(str(p), "", stat.st_size, Verdict.CLEAN, 0.0,
                              reasons=[f"跳过：读取失败（{type(exc).__name__}: {exc}）"],
                              elapsed_ms=now_ms(started))
        # 大小口径：被截断时用磁盘上的原始大小；未截断时用真实读到的字节数
        size = stat.st_size if truncated else len(data)
        return self.scan_bytes(
            data, label=str(p), size_hint=size, sha256=sha, truncated=truncated, source=source
        )

    def scan_bytes(
        self,
        data: bytes,
        label: str = "<memory>",
        size_hint: int | None = None,
        _depth: int = 0,
        *,
        sha256: str | None = None,
        truncated: bool = False,
        detached: bool = False,
        source: str | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> ScanResult:
        """扫描一段字节。

        ``source``：扫描来源（usb/download/web，可为空）。提供且引擎绑定了
        ``HighHeuristicPolicy`` 时，开启对应范围后强制高启发全量扫描（跳过判定缓存、
        不跳过 CNN），并把决策写入 ``factors["high_heuristic"]``。

        ``sha256``：调用方已知的**真实整文件**哈希（文件被截断时必须传，否则缓存的
        哈希只是前缀摘要）。不传则对 ``data`` 计算。
        ``truncated``：``data`` 只是文件前 N 字节。``size_hint`` 大于 ``len(data)``
        时也会自动推断为截断，避免调用方忘记传。
        ``detached``：label 只用于报告和名称启发式，不作为可重新打开的磁盘路径。
        ``cancel_check``：可选的协作式取消回调；返回 True 时抛出 ScanCancelled，
        包括立即终止等待中的 Enzyme/VM 隔离拆解子进程，避免大安装包长时间占用
        调用方请求线程。
        """
        if cancel_check is not None and cancel_check():
            raise ScanCancelled()
        started = time.perf_counter()
        sha = sha256 or hashlib.sha256(data).hexdigest()
        cache_key = (sha, label) if detached else sha
        size = size_hint if size_hint is not None else len(data)
        truncated = bool(truncated or int(size) > len(data))
        analyzed_bytes = len(data)
        scope_decision = self._heuristic_decide(source, label)
        force_heuristic = bool(scope_decision and scope_decision.get("apply"))

        # ---- 0. 哈希名单优先于任何缓存 ----
        # 必须放在内存/磁盘/判定缓存之前：否则用户刚把误报加入白名单，旧缓存
        # 仍会继续返回可疑。这是实测 7za/Rufus 加白后仍报的直接原因。
        if self.hashes is not None:
            if self.hashes.is_whitelisted(sha):
                return self._finish(
                    label, sha, size, Verdict.CLEAN, 0.0, {},
                    ["SHA256 命中本机白名单（受信任文件）"], [], {}, None, started,
                    truncated=truncated, analyzed_bytes=analyzed_bytes, cache_key=None,
                )
            if self.hashes.is_blacklisted(sha):
                return self._finish(
                    label, sha, size, Verdict.MALICIOUS, 1.0, {"hash": 1.0, "hashes": 1.0},
                    ["SHA256 命中黑名单（已知恶意样本）"], [], {}, None, started,
                    truncated=truncated, analyzed_bytes=analyzed_bytes, cache_key=None,
                )

        # ---- 0.1 DreamAV 本地情报库（火绒兼容指纹，当前覆盖非 PE 数据流）----
        if self.intel is not None and not truncated and not (
            len(data) >= 2 and data[:2] == b"MZ"
        ):
            try:
                from ..intel.store import huorong_stream_fingerprint
                h1, h2 = huorong_stream_fingerprint(data, size=size)
                fp_hit = self.intel.lookup_fingerprint(h1, h2)
                if fp_hit is not None:
                    hit_name = str(fp_hit.get("name") or "unknown")
                    if fp_hit.get("kind") == "white":
                        return self._finish(
                            label, sha, size, Verdict.CLEAN, 0.0, {},
                            [f"情报库白名单指纹命中：{hit_name}"], [], {}, None, started,
                            truncated=truncated, analyzed_bytes=analyzed_bytes, cache_key=None,
                        )
                    return self._finish(
                        label, sha, size, Verdict.MALICIOUS, 1.0,
                        {"intel_fingerprint": 1.0, "hashes": 1.0},
                        [f"情报库黑名单指纹命中：{hit_name}"], [], {}, None, started,
                        truncated=truncated, analyzed_bytes=analyzed_bytes, cache_key=None,
                    )
            except Exception:  # noqa: BLE001 - 情报库查询失败不阻断主链路
                pass

        if self._cache_enabled and not force_heuristic:
            with self._lock:
                cached = self._cache.get(cache_key)
                if cached is not None and (
                    int(cached.size) == int(size)
                    and int(cached.analyzed_bytes or len(data)) == analyzed_bytes
                    and cached.truncated == truncated
                ):
                    self._cache.move_to_end(cache_key)
                    self.stats["cached"] += 1
                    out = ScanResult(**{**cached.__dict__, "path": label, "cached": True, "elapsed_ms": now_ms(started)})
                    return out

        # ---- 0. 磁盘缓存 ----
        # 键是「整文件真实字节的 SHA256」+ 文件大小 + 分析字节数。所以缓存条目只对
        # 完全相同的文件生效：恶意软件无法借良性文件的判定，改一个字节就必然 miss；
        # 同前缀不同尾部的两个大文件也不会因为「前缀一样」互相命中。
        if not detached and self.verdict_cache is not None and not force_heuristic:
            entry = self.verdict_cache.get(sha, size, analyzed_bytes)
            if entry is not None:
                out = entry.to_result(label)
                out.elapsed_ms = now_ms(started)
                with self._lock:
                    self._cache[cache_key] = out
                    self._cache.move_to_end(cache_key)
                    while len(self._cache) > self._cache_size:
                        self._cache.popitem(last=False)
                    self.stats["cached"] += 1
                return out

        engines: dict[str, float | None] = {}
        reasons: list[str] = []
        yara_hits: list[dict[str, Any]] = []
        # 记录「YARA 命中但模型反对 → 降级可疑」是否发生过。安装包拆开且内层
        # 清白时，这种降级要再退一步到「安全」（见 6.7）。
        yara_downgraded = False
        factors: dict[str, Any] = {}
        error: str | None = None
        verdict: Verdict
        score = 0.0
        if truncated and not sha256:
            # 调用方只给了一段前缀又没给整文件哈希：此时 sha256 只能是前缀摘要，
            # 必须写清楚，别让日志/报告把它当整文件哈希用。
            reasons.append(
                f"调用方只提供了前 {analyzed_bytes} 字节且未提供整文件哈希，"
                "本结果 sha256 仅为该前缀的摘要（非整文件真实哈希）"
            )

        # ---- 1. 哈希名单已在缓存之前处理（见 ---- 0.）----
        # ---- 2. YARA（级联：放到模型打分之后，只在「拿不准」时执行）----
        # 规则扫描是纯 CPU 的字节级匹配，几 MB 的文件要几十毫秒。对模型已经
        # 非常有把握的文件（>0.98 或 <0.02）跳过它能省掉大头开销，而模型拿不准
        # 的区间正是规则最能补位的地方。

        # ---- 3. 静态特征 ----
        # 3.0 偏移/垫片 PE：恶意样本常用「32KB 零前缀 + 完整 PE」或把 PE 追加在
        # 外壳数据后，靠 MZ 不在 0 位置绕过 PE 解析器。这里在**非容器**输入里找
        # 合法 PE 头，找到就把分析对象切到该 PE（SHA/文件大小仍保留整文件口径）。
        embedded_pe_offset = 0
        if not data[:2] == b"MZ" and not _looks_like_nonpe_container(data):
            try:
                from .formats import find_embedded_pe

                _off = find_embedded_pe(data)
            except Exception:
                _off = None
            if _off:
                embedded_pe_offset = int(_off)
                data = data[embedded_pe_offset:]
                analyzed_bytes = len(data)
                reasons.append(
                    f"检测到偏移 0x{embedded_pe_offset:X} 的内嵌 PE："
                    "外层不是合法 PE（常见于加垫/追加式免杀），已按内嵌 PE 分析"
                )

        non_windows_binary = _looks_non_windows_binary(data)
        if non_windows_binary:
            reasons.append(
                "检测到 Mach-O/ELF/Java 非 Windows 可执行文件：Windows PE 特征树、"
                "CNN、视觉与检索模型不适用；YARA 仅作证据，不参与裁决"
            )
        feature_vec = np.zeros(FEATURE_DIM, dtype=np.float32)
        try:
            result = self.extractor.extract(data)
            feature_vec = result.vector
            factors = result.factors
            if not result.ok:
                reasons.append("不是有效的 PE 文件（或结构严重畸形）")
                if result.error:
                    reasons.append(f"解析问题: {result.error}")
        except Exception as exc:
            error = f"特征提取失败: {type(exc).__name__}: {exc}"
        if scope_decision is not None:
            # 读取真实签名状态后再记录范围事件，保证日志与扫描结论一致。
            try:
                recorded = self.heuristic_scope.evaluate(
                    str(source), os.path.basename(str(label)),
                    signed=bool(factors.get("is_signed")),
                    archive=bool(scope_decision.get("archive")), size=size,
                )
                if isinstance(recorded, dict) and recorded.get("ok"):
                    scope_decision = recorded
            except Exception as exc:  # noqa: BLE001
                reasons.append(f"高启发范围记录失败（已忽略）: {type(exc).__name__}: {exc}")
            factors["high_heuristic"] = {
                "source": scope_decision.get("source") or str(source),
                "enabled": bool(scope_decision.get("enabled")),
                "apply": bool(scope_decision.get("apply")),
                "action": scope_decision.get("action") or "standard",
                "record_only": bool(scope_decision.get("record_only")),
                "archive": bool(scope_decision.get("archive")),
                "reason": str(scope_decision.get("reason") or ""),
            }
            if force_heuristic:
                reasons.append(
                    f"高启发范围（{factors['high_heuristic']['source']}）: "
                    f"{factors['high_heuristic']['reason']}；已跳过判定缓存并执行全量扫描"
                )
        if truncated:
            # 特征只覆盖前 analyzed_bytes 字节：显式标注，别让报告看起来像看了全文
            factors["truncated"] = True
            factors["analyzed_bytes"] = analyzed_bytes
            reasons.append(
                f"大文件截断分析：只分析了前 {analyzed_bytes / 1048576:.1f}MB / 共 {size / 1048576:.1f}MB"
                "（SHA256 仍是整文件真实哈希）"
            )

        # ---- 3.5 壳识别（PEiD + 启发式）----
        packer_info = self._detect_packer(data, factors) if self.peid is not None else None
        if packer_info and packer_info.get("name"):
            source = {"peid-ep": "入口点签名", "peid-scan": "全文件签名"}.get(
                str(packer_info.get("source")), "节区特征"
            )
            reasons.append(f"识别到壳: {packer_info['name']}（{source}）")

        # ---- 3.6 结构启发式（DLL 劫持 / 导出混淆 / 导入组合 / WE 节区）----
        heuristic_hits: list[dict[str, Any]] = []
        try:
            from . import heuristics as heuristics_mod

            heuristic_hits = heuristics_mod.run_all(label, factors, detached=detached) if factors else []
            for hit in heuristic_hits:
                reasons.append(f"结构线索: {hit.get('note')}")
        except Exception:
            heuristic_hits = []

        # ---- 3.65 内嵌攻击命令 / 勒索文本（只对**未签名** PE；≥2 类才允许升级）----
        # 签名 PE 跳过：命令串在正常运维/备份/安全软件里很常见，且签名样本的
        # 判断由 modern 层负责；不签名是绝大多数恶意落盘样本的共同点。
        artifact_info: dict[str, Any] | None = None
        if factors.get("valid_pe") and not factors.get("is_signed"):
            try:
                from .artifacts import analyze as artifact_analyze

                artifact_hit = artifact_analyze(data)
                if artifact_hit.hit:
                    artifact_info = artifact_hit.to_dict()
                    labels = "、".join(artifact_info.get("labels") or [])
                    reasons.append(f"内嵌攻击命令/勒索文本: {labels}")
                    if artifact_hit.escalate:
                        heuristic_hits.append({
                            "kind": "artifact_combo",
                            "categories": list(artifact_hit.categories),
                            "severity": "strong",
                            "note": f"内嵌 {len(artifact_hit.categories)} 类攻击命令（{labels}）",
                        })
            except Exception:  # noqa: BLE001 - 证据层异常不能影响扫描
                artifact_info = None

        # ---- 3.7 开发框架指纹（只作路由与命名，**不参与定罪**）----
        # 易语言在国内样本里占比很高：靠 krnln.fnr / .epl 节区识别后可以路由到
        # 对应启发式与命名，而不会因为「易语言」三个字被模型当恶意特征。
        try:
            from .static_intel import framework_fingerprint

            framework = framework_fingerprint(
                factors.get("dll_names") or [],
                [str(sec.get("name") or "") for sec in (factors.get("sections") or [])],
                None,
                is_dotnet=bool(factors.get("is_dotnet")),
            )
            if framework is not None:
                factors["framework"] = framework.id
                factors["framework_label"] = framework.label
                factors["framework_evidence"] = framework.evidence
        except Exception:  # noqa: BLE001 - 指纹失败不能影响扫描
            pass

        # ---- 4. 树模型 ----
        # 树模型的特征全部来自 PE 结构。非 PE 文件（脚本、文档、压缩包）会得到
        # 全零向量，模型对零向量的输出没有意义，必须跳过，否则会把普通文本文件
        # 判成可疑（实测 .ps1xml 被打了 0.72）。
        tree_score: float | None = None
        if self.tree is not None:
            if factors.get("valid_pe"):
                try:
                    tree_score = float(self.tree.predict_proba(feature_vec[None, :])[0])
                    if self.tree_aux is not None:
                        aux_score = float(self.tree_aux.predict_proba(feature_vec[None, :])[0])
                        aux_weight = float(self.config.get("models.tree_aux_weight", 0.0) or 0.0)
                        if 0.0 < aux_weight <= 1.0:
                            # v20(高召回) + v28(低误报) 的校准加权；比直接 max 稳。
                            tree_score = (1.0 - aux_weight) * tree_score + aux_weight * aux_score
                            engines["tree_aux"] = aux_score
                        else:
                            aux_min = float(self.config.get("models.tree_aux_threshold", 0.85))
                            if aux_score >= aux_min:
                                tree_score = max(tree_score, aux_score)
                                engines["tree_aux"] = aux_score
                    engines["tree"] = tree_score
                except Exception as exc:
                    reasons.append(f"树模型推理失败（已跳过）: {exc}")
            else:
                reasons.append("非 PE 文件：跳过 PE 特征树模型，仅由字节 CNN 判定")

        # ---- 4.5 二级 stack 融合（只对 PE；失败保留生产树分数）----
        # 5 棵 LightGBM 基树 + logistic（0.5 logit 等权融合生产树）。模型/配置
        # 不一致时 _load_stack 已回退，这里任何异常都不能影响主判定。
        if self.stack is not None and tree_score is not None and factors.get("valid_pe"):
            try:
                stacked = self.stack.predict(feature_vec, tree_score, data)
                engines["stack"] = stacked.stack
                engines["stack_blend"] = stacked.blended
                reasons.append(
                    f"二级融合: stack={stacked.stack:.3f} × 生产树={tree_score:.3f} "
                    f"→ {stacked.blended:.3f}"
                )
                tree_score = stacked.blended
                engines["tree"] = tree_score
            except Exception as exc:  # noqa: BLE001 - 证据层失败不能阻断开扫描
                reasons.append(f"二级融合推理失败（已跳过）: {exc}")

        # ---- 5. CNN ----
        # 提前短路：树模型已经极度确信「安全」的 PE，不必再跑 CNN。
        # 实测（21k 语料逐样本分数）：树分 ≤0.005 的良性占 97.8%，恶意里只有 2 个
        # （且这 2 个本来就没检出）→ 跳过 CNN 损失 0 个检出，但每文件省 ~12ms。
        # 非 PE 文件不跳：它们没有树分，CNN 是唯一模型。
        cnn_score: float | None = None
        skip_below = float(self.config.get("fusion.cnn_skip_below_tree", 0.005))
        skip_cnn = (
            tree_score is not None
            and bool(factors.get("valid_pe"))
            and tree_score <= skip_below
            and not force_heuristic
        )
        # 与 CNN 同口径：树模型已极度确信安全时，视觉分支（Bitremal）融合权重
        # 最高只能把分数抬到约 0.24（远低于 suspicious 0.35），且 YARA 硬阻断
        # 还要求 tree >= block_floor，跳过不改变裁决；默认 0 关闭，BrewTotal 启用。
        vision_skip_below = float(self.config.get("fusion.vision_skip_below_tree", 0.0))
        skip_vision = (
            vision_skip_below > 0.0
            and tree_score is not None
            and bool(factors.get("valid_pe"))
            and tree_score <= vision_skip_below
            and not force_heuristic
        )
        # 非 PE 且**内容**是媒体/压缩包/纯文本时才跳过 CNN（按魔数/可打印比例，
        # 不按扩展名——改名绕过在这里不成立）。二进制非 PE 仍然跑 CNN，
        # 再由后面的「非 PE 只采信高置信 CNN」规则钳制。
        media_skip = (
            not factors.get("valid_pe")
            and (non_windows_binary or _looks_non_modelable(data))
        )
        if skip_cnn:
            reasons.append(
                f"树模型高度确信安全（{tree_score:.4f} ≤ {skip_below}），跳过 CNN 以提速"
            )
        if skip_vision:
            reasons.append(
                f"树模型高度确信安全（{tree_score:.4f} ≤ {vision_skip_below}），跳过视觉以提速"
            )
        if media_skip:
            if non_windows_binary:
                reasons.append("非 Windows 可执行文件（Mach-O/ELF/Java）：跳过字节 CNN")
            else:
                reasons.append(
                    "非 PE 且内容为媒体/压缩包/纯文本（按文件头判定）：字节模型不适用，"
                    "跳过 CNN；YARA 与容器拆解照常执行"
                )
        if (self.cnn is not None or (self._cnn_wanted and self._cnn_present)) \
                and len(data) > 0 and not skip_cnn and not media_skip:
            if self.cnn is None:  # 惰性加载：只有真的要打分时才付 onnx session 的启动成本
                self._load_cnn()
            try:
                cnn_score = float(self.cnn.predict_bytes(data))
                engines["cnn"] = cnn_score
            except Exception as exc:
                reasons.append(f"CNN 推理失败（已跳过）: {exc}")

        # ---- 5.5 视觉分支（Bitremal 多模态：字节图 + 汇编序列 + 熵图 + 导入表）----
        # 默认只对 PE 运行：四路输入里汇编序列要 capstone 反汇编代码节，
        # 非 PE 没有代码节，跑了也是空输入。mode 支持 off / pe / always。
        # 权重为 0 时直接跳过——算出一个不参与决策的分数只是浪费 CPU。
        vision_score: float | None = None
        if self._vision_wanted and len(data) > 0 and self._vision_weight > 0 and not skip_vision:
            vision_mode = str(self.config.get("vision.mode", "pe")).lower()
            run_vision = vision_mode == "always" or (
                vision_mode == "pe" and bool(factors.get("valid_pe"))
            )
            if run_vision:
                self._ensure_vision()
                if self.vision is not None:
                    try:
                        raw_vision = float(self.vision.predict_bytes(data))
                        vision_score = _calibrate_probability(raw_vision, self._vision_bias)
                        engines["vision"] = vision_score
                        engines["vision_raw"] = raw_vision
                    except Exception as exc:
                        reasons.append(f"视觉分支推理失败（已跳过）: {exc}")

        # ---- 6. 融合 ----
        outcome = fuse(
            tree_score,
            cnn_score,
            tree_weight=float(self.config.get("fusion.tree_weight", 0.8)),
            cnn_weight=float(self.config.get("fusion.cnn_weight", 0.2)),
            tree_short_circuit=float(self.config.get("fusion.tree_short_circuit", 0.995)),
            cnn_short_circuit=float(self.config.get("fusion.cnn_short_circuit", 1.01)),
            vision_score=engines.get("vision"),
            vision_weight=float(getattr(self, "_vision_weight", 0.0)),
            escalation_min_tree=float(self.config.get("fusion.escalation_min_tree", 0.3)),
            disagreement_lift=bool(self.config.get("fusion.disagreement_lift", False)),
            tree_protect_threshold=float(self.config.get("fusion.tree_protect_threshold", 0.0)),
            tree_protect_margin=float(self.config.get("fusion.tree_protect_margin", 0.0)),
        )
        score = outcome.score
        if outcome.short_circuit:
            reasons.append(f"{outcome.note}（短路）")
        if outcome.note and not outcome.short_circuit:
            reasons.append(outcome.note)

        verdict = decide(score, self.config.malicious_threshold, self.config.suspicious_threshold)
        # 记录融合模型自身的判定，供后续「检测命名」区分真正由 tree/CNN/vision
        # 驱动的告警与仅由结构启发式 / kNN / 低精度 YARA 抬起的告警。
        model_verdict = verdict

        # ---- 6.4 检索增强证据（kNN）：最像的 K 个已知样本 ----
        # 只在「结构模型判清白」时提分，方向单调（只能抬到可疑，不能把可疑降成安全），
        # 所以恶意软件没法把它当白名单用。实测留出家族检出 93.46% → 94.55%，误报不增。
        knn_lifted = False
        knn_evidence: dict[str, Any] | None = None
        if (factors.get("valid_pe") and not truncated and _pe_has_executable_section(factors)
                and self._layer_enabled("knn") and self.knn is not None):
            try:
                ev = self.knn.query(feature_vec)
                knn_evidence = ev.to_dict()
                engines["knn"] = ev.mal_ratio
                min_ratio = float(self.config.get("knn.min_ratio", 0.8))
                min_sim = float(self.config.get("knn.min_similarity", 0.6))
                if verdict is Verdict.CLEAN and ev.mal_ratio >= min_ratio and ev.top_similarity >= min_sim:
                    fams = "、".join(list(dict.fromkeys(ev.neighbor_families))[:3])[:60]
                    if bool(self.config.get("knn.lift_verdict", True)):
                        score = max(score, self.config.suspicious_threshold)
                        verdict = Verdict.SUSPICIOUS
                        knn_lifted = True
                        reasons.append(
                            f"检索证据：最像的 {ev.k} 个已知样本中 {ev.mal_ratio:.0%} 为恶意"
                            f"（最相似 {ev.top_similarity:.2f}；{fams}），抬到可疑"
                        )
                    else:
                        reasons.append(
                            f"检索证据（仅记录，不改变判定）：最像的 {ev.k} 个已知样本中 "
                            f"{ev.mal_ratio:.0%} 为恶意（最相似 {ev.top_similarity:.2f}；{fams}）"
                        )
            except Exception as exc:
                reasons.append(f"检索证据推理失败（已跳过）: {exc}")

        # ---- 6.45 现代样本层：签名完整性 / 品牌仿冒 / PUP ----
        # 只升不降（max 合并），所以不会被恶意软件当成白名单；成本目标 <10ms。
        modern_info: dict[str, Any] | None = None
        if self._layer_enabled("modern", "modern.enabled") and factors.get("valid_pe"):
            try:
                from .modern import analyze as modern_analyze
                from .modern import combine_with_engine

                mres = modern_analyze(data, str(label), measure=False, truncated=truncated)
                modern_info = mres.to_dict()
                engines["modern"] = mres.score
                combined = combine_with_engine(
                    score, verdict.value, mres,
                    malicious_threshold=self.config.malicious_threshold,
                    suspicious_threshold=self.config.suspicious_threshold,
                )
                if float(combined.get("score", 0.0)) > score:
                    score = float(combined["score"])
                    for extra in mres.reasons[:3]:
                        reasons.append(f"现代样本层: {extra}")
                new_verdict = str(combined.get("verdict", verdict.value))
                if new_verdict == "malicious" and verdict is not Verdict.MALICIOUS:
                    verdict = Verdict.MALICIOUS
                elif new_verdict == "suspicious" and verdict is Verdict.CLEAN:
                    verdict = Verdict.SUSPICIOUS
            except Exception as exc:
                reasons.append(f"现代样本层失败（已跳过）: {exc}")
        if modern_info is not None:
            sig_status = str((modern_info.get("signature") or {}).get("status") or "")
            if sig_status == "skipped" and not detached:
                reasons.append(
                    "现代样本层: 文件被截断，内存版 Authenticode 校验跳过（下面改用流式校验）"
                )
                # 大文件被截断时内存版校验必然 skipped；这里改用**流式**校验
                # （只读文件头 + seek 证书表 + 分块摘要，283MB 约 0.26s / 16MB 内存），
                # 让 >256MB 的样本也能得到真实签名结论。
                try:
                    candidate = Path(str(label))
                    if candidate.is_file():
                        from .authstream import verify_authenticode_file

                        streamed = verify_authenticode_file(str(candidate))
                        modern_info["signature"] = streamed.to_dict()
                        modern_info["signature_source"] = "authstream"
                        reasons.append(
                            "现代样本层: 截断文件改用流式 Authenticode 校验 → "
                            f"{streamed.status}"
                            + (f"（{streamed.signer_subject[:60]}）" if streamed.signer_subject else "")
                        )
                        engines["modern"] = float(modern_info.get("score") or 0.0)
                except Exception as exc:
                    reasons.append(f"流式签名校验失败（保留 skipped）: {type(exc).__name__}: {exc}")

        # ---- 6.47 开集门控（两阶段：树模型处理已知、度量学习处理未知）----
        # 方向写死为单调：只会把「安全」抬到「可疑」，不会把可疑降成安全，
        # 也不会越过恶意阈值（openset.shadow 内有断言）。默认 escalate=False，
        # 即只作证据（标出「离已知家族多远、最近的是谁」），判定不受影响。
        openset_info: dict[str, Any] | None = None
        if self._layer_enabled("openset") and self.openset is not None and factors.get("valid_pe") and tree_score is not None:
            try:
                shadow = self.openset.shadow(
                    feature_vec,
                    float(tree_score),
                    gray_low=float(self.config.get("openset.gray_low", 0.05)),
                    gray_high=float(self.config.get("openset.gray_high", 0.75)),
                    suspicious_floor=self.config.suspicious_threshold,
                    malicious_threshold=self.config.malicious_threshold,
                    # 灰区外不会 lift；跳过 embedding 证据，省掉每次扫描的 ONNX forward。
                    return_evidence=bool(self.config.get("openset.outside_gray_evidence", False)),
                )
                openset_info = shadow
                if shadow.get("openset") is not None:
                    engines["openset"] = float(shadow["openset"]["calibrated_score"])
                if shadow["lifted"]:
                    ev = shadow["openset"]
                    if bool(self.config.get("openset.escalate", False)) and verdict is Verdict.CLEAN:
                        score = max(score, self.config.suspicious_threshold)
                        verdict = Verdict.SUSPICIOUS
                    reasons.append(
                        f"开集证据：离最近已知家族 {ev['distance_to_known']:.3f}"
                        f"（{ev['nearest_family']}，相似度 {ev['nearest_similarity']:.2f}），"
                        f"判为{'未知' if ev['novel_flag'] else '已知'}形态"
                        + ("，抬到可疑待复核" if bool(self.config.get("openset.escalate", False))
                           and verdict is Verdict.SUSPICIOUS else "（仅作证据）")
                    )
            except Exception as exc:
                reasons.append(f"开集门控失败（已跳过）: {exc}")

        # ---- 6.46 Receptor 行为模拟（指令级，不真执行）----
        # 门控很严：只对 PE 且「灰区」或「强壳」的样本跑，避免每个文件多付 100~200ms。
        behavior_info: dict[str, Any] | None = None
        hvm_detection = ""
        if (
            self._layer_enabled("receptor", "receptor.enabled")
            and factors.get("valid_pe")
            and _depth == 0
        ):
            gray_low = float(self.config.get("receptor.gray_low", 0.03))
            packed_name = str((packer_info or {}).get("name") or "")
            strong_packers = ("VMProtect", "Themida", "Enigma", "WinLicense", "Obsidium", "CodeVirtualizer")
            is_strong = any(k.lower() in packed_name.lower() for k in strong_packers)
            # 门控（实测调过两次）：
            # - 只在「已经是可疑待复核」的样本上跑，用来补行为证据（不引入新误报）；
            # - 或强壳家族（VMProtect/Themida 这类）无论判定都跑，因为它们本身就可疑。
            # 早先"灰区分就模拟"让 2,000 个良性里 24 个多花 100~3600ms、可疑打扰涨到 1.2%，故收紧。
            # 评分默认只作证据（receptor.raise_verdict=false）：见下方抬分分支说明。
            is_review = verdict is Verdict.SUSPICIOUS and score < self.config.malicious_threshold
            # HVM 行为沙盒门控：树分数落在灰区 [gray_low, gray_high) 的样本也做一次模拟，
            # 但**不**按受体连续评分抬分——只有「高置信 HVM 行为链完整命中」（如写入系统目录
            # 后执行、隐蔽 PowerShell、rundll32 非系统路径执行…）才允许改变判定，见下方 HVM 分支。
            is_hvm_gray = (
                bool(self.config.get("hvm.enabled", True))
                and bool(self.config.get("hvm.gray_emulate", True))
                and tree_score is not None
                and gray_low <= float(tree_score) < float(self.config.get("hvm.gray_high", 0.75))
            )
            if not (is_strong or is_review or is_hvm_gray):
                # 不静默跳过：UI/报告必须能看见“云镜为什么没跑”。
                behavior_info = {
                    "status": "skipped", "emulated": False,
                    "reason": "非灰区且非强壳；Receptor 只在可疑复核/强壳/灰区(HVM)样本上运行",
                    "tree_score": tree_score, "verdict": verdict.value,
                    "gate": "suspicious_or_strong_packer_or_hvm_gray",
                }
            if is_strong or is_review or is_hvm_gray:
                try:
                    seconds = float(self.config.get("receptor.budget_seconds", 1.2))
                    isolate = bool(self.config.get("receptor.isolate", False)) or bool(
                        getattr(__import__("sys"), "frozen", False)
                    )
                    payload = None
                    if isolate:
                        payload = self._receptor_isolated(
                            data, packed_name or None, seconds, Path(str(label)).name
                        )
                    if payload is None:
                        from .receptor import analyze as receptor_analyze

                        rres = receptor_analyze(
                            data,
                            hint=packed_name or None,
                            budget={"max_seconds": seconds},
                            name=Path(str(label)).name,
                        )
                        payload = rres.to_dict()
                        payload["_score"] = float(rres.score)
                    err = payload.get("error")
                    if err:
                        reasons.append(f"行为模拟已隔离（本次无行为证据）: {err}")
                        behavior_info = {"status": "error", "emulated": False, "error": str(err),
                                         "reason": "Receptor 子进程失败/超时"}
                    else:
                        behavior_info = {k: v for k, v in payload.items() if k != "_score"}
                        behavior_info["status"] = "emulated"
                        r_score = float(payload.get("_score", payload.get("score", 0.0)) or 0.0)
                        engines["receptor"] = r_score
                        raise_at = float(self.config.get("receptor.raise_threshold", 0.6))
                        # 云镜只作证据：默认不再凭行为模拟单独把 CLEAN 抬到可疑。
                        # 行为模拟只跑入口点一小段指令（预算 1.2s），强壳/保护器/安装器的
                        # 初始化代码（GetProcAddress + VirtualAlloc、CreateProcess、socket…）
                        # 就足以把 packing_evasion/execution 等类别顶过阈值，普通软件也会
                        # “扫什么都被抬成可疑”。只有显式打开 receptor.raise_verdict=true
                        # （保留旧行为，供消融/回归）才允许抬分。
                        if r_score >= raise_at:
                            cats = "、".join((payload.get("active_categories") or [])[:4]) or "行为"
                            if (verdict is Verdict.CLEAN
                                    and bool(self.config.get("receptor.raise_verdict", False))):
                                score = max(score, self.config.suspicious_threshold)
                                verdict = Verdict.SUSPICIOUS
                                reasons.append(f"行为模拟: {cats}（评分 {r_score:.2f}）→ 抬到可疑")
                            else:
                                reasons.append(
                                    f"行为模拟: {cats}（评分 {r_score:.2f}，仅作证据，不单独改变判定）"
                                )
                        # ---- HVM 行为沙盒：行为链模式命中（有序 token 阶段匹配）----
                        # 与上面的「类别连续评分」不同：这里要求一整条行为链按顺序成立
                        # （例如：写入/复制可执行体到系统目录 → 执行；隐蔽 PowerShell；
                        # rundll32 非系统路径加载…），属离散的模式级证据，因此允许在
                        # 置信度达到门槛时直接给出恶意判定，并对齐 HVM:<TYPE>/<Name>.gen 检测名。
                        hvm_info = payload.get("hvm") if isinstance(payload.get("hvm"), dict) else {}
                        hvm_verdict = str(hvm_info.get("verdict") or "")
                        hvm_name = str(hvm_info.get("detection") or "")
                        hvm_conf = float(hvm_info.get("confidence") or 0.0)
                        if hvm_verdict in ("malicious", "suspicious") and hvm_name:
                            reasons.append(
                                f"HVM 行为沙盒命中 {hvm_name}（行为链置信 {hvm_conf:.2f}）"
                            )
                            if (
                                hvm_verdict == "malicious"
                                and hvm_conf >= float(self.config.get("hvm.raise_confidence", 0.85))
                                and bool(self.config.get("hvm.raise_verdict", True))
                                and verdict is not Verdict.MALICIOUS
                            ):
                                verdict = Verdict.MALICIOUS
                                score = max(score, float(self.config.malicious_threshold))
                                hvm_detection = hvm_name
                                reasons.append(
                                    f"HVM 行为链证据完整（{hvm_name}）→ 判恶意（不依赖静态模型分数）"
                                )
                except Exception as exc:
                    reasons.append(f"行为模拟失败（已跳过）: {exc}")
                    behavior_info = {"status": "error", "emulated": False, "error": str(exc),
                                     "reason": "Receptor 执行失败"}
        if behavior_info is None:
            behavior_info = {"status": "not_applicable", "emulated": False,
                             "reason": "非 PE、嵌套扫描或未启用行为模拟"}

        # ---- 6.5 YARA 硬阻断裁决（放在模型打分之后）----
        # 为什么不在前面直接 return：规则库里存在大量「只凭导入表里出现某 API 名」
        # 的 high 规则，几乎命中所有系统 DLL（实测 60 个系统 DLL 里 50 个命中）。
        # 所以硬阻断要满足严重度阈值，并且在模型没有强烈反对时才生效；
        # 模型强烈认为是安全文件时降级为「可疑」并显式记录冲突，交由人工复核。
        # ---- 6.5 YARA 裁决（含级联触发）----
        # 降级/封顶反证审计：记录每条「本可判恶意但被压低」的规则与依据
        counter_evidence: list[dict[str, Any]] = []
        if self._layer_enabled("yara") and self.yara is not None and self.yara.available:
            # 模型很确定时跳过规则扫描；没有模型时一律扫描。
            decisive = tree_score is not None and (tree_score >= 0.98 or tree_score <= 0.02)
            if not decisive:
                try:
                    hits = self.yara.scan_bytes(data)
                    yara_hits = [h.to_dict() for h in hits]
                    if hits:
                        best = max(hits, key=lambda h: h.severity_rank)
                        reasons.append(
                            f"YARA 命中 {best.rule}"
                            + (f"（标签: {','.join(best.tags)}）" if best.tags else "")
                        )
                        for extra in hits[1:4]:
                            reasons.append(f"YARA 命中 {extra.rule}")
                except Exception as exc:
                    reasons.append(f"YARA 扫描异常（已跳过）: {exc}")

        if yara_hits:
            best_rank = max(
                (SEVERITY_ORDER.get(str(h.get("severity", "")).lower(), 2) for h in yara_hits),
                default=2,
            )
            min_rank = SEVERITY_ORDER.get(
                str(self.config.get("yara.hard_block_min_severity", "high")).lower(), 3
            )
            # 非 PE 的安装/压缩容器：规则库是 PE 导向的，在 CAB/zip 压缩流里命中
            # HVM_Injection_APCInjection 这类规则没有判定意义（实测 171MB Chrome MSI
            # 被命中 3 条 high）。这里只保留为证据，不参与裁决。
            if _is_container_like(label) and not factors.get("valid_pe"):
                reasons.append(
                    f"非 PE 容器：YARA 命中 {len(yara_hits)} 条（{yara_hits[0].get('rule')} 等）"
                    "仅作证据，不参与判定（容器内层由拆解层扫描）"
                )
                yara_hits = []
                engines["yara"] = None
        if non_windows_binary and yara_hits:
            reasons.append(
                f"非 Windows 可执行文件：YARA 命中 {len(yara_hits)} 条"
                f"（{yara_hits[0].get('rule')} 等）仅作证据，不参与裁决"
            )
            yara_hits = []
            engines["yara"] = None
        if yara_hits:
            if bool(self.config.get("yara.hard_block", True)) and best_rank >= min_rank:
                # 规则权威性不能无限大：本机规则库里大量 high 规则只是在找 API 名字
                # （实测 60 个系统 DLL 命中 50 个，连合法加壳软件也会被 HVM_Disk_DirectWrite
                # 打到）。所以要求模型至少「倾向可疑」才允许硬阻断，否则降级。
                block_floor = float(self.config.get("yara.block_min_model_score", 0.5))
                tree_s = float(tree_score or 0.0)
                cnn_s = float(cnn_score or 0.0)
                vision_s = float(engines.get("vision") or 0.0)
                valid_pe = bool(factors.get("valid_pe"))
                # 模型共识（P0 收紧）：必须树模型也过半且字节/视觉模型提供支持；
                # 只有树模型未加载时才允许 CNN 单独高置信（≥0.9）。不再接受
                # 「CNN≥0.5 单路同意」——实测 Visio 查看器（tree 0.21/cnn 0.83）、
                # IBM 组件（tree 0.41/cnn 0.57）被 HVM_Persistence_Registry 硬阻断到 1.0。
                byte_support = cnn_s >= 0.2 or vision_s >= 0.5
                # 树模型高置信（≥0.9）本身就是强模型共识：不再因 CNN 低而否定
                # （HVM 规则命中的恶意样本常见 tree 0.93 / cnn 0.00）。
                tree_strong = tree_s >= float(self.config.get("yara.tree_override_score", 0.90))
                model_agrees = valid_pe and (
                    (tree_s >= block_floor and (byte_support or tree_strong))
                    or (tree_score is None and cnn_s >= 0.9)
                )
                # 安装器 / 有效签名上下文：注册表 Run 键等持久化字符串在安装器、企业软件里
                # 很常见（InstallShield 等，实测 HVM_Persistence_Registry 误报 3 例）。
                # 这类上下文不能仅凭规则 + 模型硬阻断，必须另有第二强证据，否则降级可疑。
                sig_ctx = (modern_info or {}).get("signature") or {}
                signed_ok = str(sig_ctx.get("status") or "").lower() == "ok"
                installer_ctx = False
                if valid_pe:
                    try:
                        from ..packers.installer import detect_installer

                        installer_ctx = detect_installer(data, Path(str(label)).name) is not None
                    except Exception:  # noqa: BLE001
                        installer_ctx = False
                    if not installer_ctx:
                        installer_ctx = bool(
                            ((modern_info or {}).get("pup") or {}).get("installer_context")
                        )
                guard_ctx = signed_ok or installer_ctx
                # 第二强证据：现代层确定性证据（HashMismatch 等）/ 强结构组合启发式 /
                # critical 级规则。命中任一条才允许在受限上下文里维持硬阻断。
                evidence = self._modern_deterministic_evidence(modern_info)
                strong_heuristic = any(
                    str(h.get("severity") or "") == "strong" for h in heuristic_hits
                )
                second_evidence = bool(evidence) or strong_heuristic or best_rank >= 4
                # 本地高置信「链条断点」规则可显式声明不要求模型共识：
                # 例如已经拿到完整 DoH 配置、导出桩和宿主侧载链的 campaign 规则。
                # 这是规则作者显式 opt-in，外部规则默认仍走模型共识降级。
                bypass_model = bool(
                    getattr(best, "meta", {}).get("dreamav_bypass_model_agreement", False)
                )
                # 规则 precision 分级：高 precision 硬规则（本地 DreamAV 定向规则 /
                # critical campaign 规则）保留硬阻断，不要求模型共识；低 precision
                # 的通用 HVM 规则才要求模型共识/受限上下文条件。
                hp_prefixes = tuple(
                    str(x) for x in (self.config.get("yara.high_precision_prefixes")
                                     or ["APT_AhaDoctor_"])
                )
                hp_rules = {str(x) for x in (self.config.get("yara.high_precision_rules") or [])}
                hit_rules = [str(h.get("rule") or "") for h in yara_hits]
                is_high_precision = any(
                    r in hp_rules or (hp_prefixes and r.startswith(hp_prefixes))
                    for r in hit_rules
                )
                require_agree = bool(self.config.get("yara.require_model_agreement", True))
                allow_block = (
                    is_high_precision or bypass_model or (not require_agree)
                    or (model_agrees and ((not guard_ctx) or second_evidence))
                )
                if allow_block:
                    engines["yara"] = 1.0
                    score = 1.0
                    verdict = Verdict.MALICIOUS
                    if is_high_precision and not model_agrees:
                        reasons.append(
                            f"YARA 高 precision 规则 {yara_hits[0].get('rule')} "
                            "命中，直接判恶意（不要求低 precision 规则的模型共识）"
                        )
                    elif bypass_model and not model_agrees:
                        reasons.append(
                            f"YARA 本地高置信规则 {yara_hits[0].get('rule')} "
                            "显式允许绕过模型共识，直接判恶意"
                        )
                    elif guard_ctx and second_evidence:
                        second_desc = (
                            "现代层确定性证据" if evidence
                            else ("强结构启发式" if strong_heuristic else "critical 规则")
                        )
                        reasons.append(
                            f"YARA 高危规则 {yara_hits[0].get('rule')} 命中 + 模型高置信 + "
                            f"第二强证据（{second_desc}），直接判恶意"
                        )
                    else:
                        reasons.append("YARA 高危规则命中（模型未反对），直接判恶意")
                elif model_agrees and guard_ctx:
                    # 安装器 / 有效签名上下文 + 无第二强证据：不得硬阻断 → 可疑待复核
                    prev_verdict, prev_score = verdict.value, float(score)
                    verdict = Verdict.SUSPICIOUS
                    score = max(score, self.config.suspicious_threshold)
                    engines["yara"] = None
                    yara_downgraded = True
                    ctx_name = "有效签名" if signed_ok else "安装器"
                    reasons.append(
                        f"规则命中但处于{ctx_name}上下文（tree={tree_s:.3f} cnn={cnn_s:.3f} "
                        f"vision={vision_s:.3f}，规则 {yara_hits[0].get('rule')}），"
                        "无第二强证据 → 降级为可疑待复核"
                    )
                    counter_evidence.append({
                        "stage": "yara", "action": "downgrade", "reason": f"{ctx_name}上下文无第二强证据",
                        "rule": yara_hits[0].get("rule"), "from_verdict": prev_verdict,
                        "from_score": round(prev_score, 6), "to_verdict": "suspicious",
                        "to_score": round(float(score), 6), "tree": tree_s, "cnn": cnn_s,
                        "vision": vision_s, "rule_precision": "low",
                    })
                elif evidence:
                    # 保留当前判定与分数，不冒充「YARA 硬阻断」的权威
                    engines["yara"] = None
                    reasons.append(
                        f"规则命中但无模型共识（tree={tree_s:.3f} cnn={cnn_s:.3f} "
                        f"vision={vision_s:.3f}，规则 {yara_hits[0].get('rule')}），"
                        f"但已有确定性恶意证据：{evidence}；维持当前判定，不做降级"
                    )
                else:
                    prev_verdict, prev_score = verdict.value, float(score)
                    engines["yara"] = None
                    if bool(self.config.get("yara.low_precision_lift", True)):
                        verdict = Verdict.SUSPICIOUS
                        score = max(score, self.config.suspicious_threshold)
                        yara_downgraded = True
                        reasons.append(
                            f"规则命中但无模型共识（tree={tree_s:.3f} cnn={cnn_s:.3f} "
                            f"vision={vision_s:.3f}，规则 {yara_hits[0].get('rule')}），"
                            "降级为可疑待复核"
                        )
                        counter_evidence.append({
                            "stage": "yara", "action": "downgrade", "reason": "低 precision 规则且无模型共识",
                            "rule": yara_hits[0].get("rule"), "from_verdict": prev_verdict,
                            "from_score": round(prev_score, 6), "to_verdict": "suspicious",
                            "to_score": round(float(score), 6), "tree": tree_s, "cnn": cnn_s,
                            "vision": vision_s, "rule_precision": "low",
                        })
                    else:
                        reasons.append(
                            f"规则命中但无模型共识（tree={tree_s:.3f} cnn={cnn_s:.3f} "
                            f"vision={vision_s:.3f}，规则 {yara_hits[0].get('rule')}），"
                            "仅记录为证据，不改变判定"
                        )
                        counter_evidence.append({
                            "stage": "yara", "action": "record_only", "reason": "低 precision 规则且无模型共识，仅记录",
                            "rule": yara_hits[0].get("rule"), "from_verdict": prev_verdict,
                            "from_score": round(prev_score, 6), "to_verdict": prev_verdict,
                            "to_score": round(prev_score, 6), "tree": tree_s, "cnn": cnn_s,
                            "vision": vision_s, "rule_precision": "low",
                        })

        # ---- 6.6 Enzyme：识别到壳 / 安装包就尝试拆出来再扫一遍 ----
        enzyme_overrode = False
        inner_effective_malicious = False
        unpacked_info: dict[str, Any] | None = None
        installer_hit = False
        inner_evidence = False
        inner_best = None
        # 内层证据审计/校准用：外层基线分与反证记录（不改判定口径）
        outer_score_before_inner = float(score)
        outer_verdict_before_inner = verdict.value
        outer_tree_before_inner = float(tree_score) if tree_score is not None else engines.get("tree")
        outer_cnn_before_inner = float(cnn_score) if cnn_score is not None else engines.get("cnn")
        if self._layer_enabled("enzyme") and self.enzyme is not None and _depth < self.enzyme.max_depth:
            packed_evidence = bool(packer_info and packer_info.get("name"))
            high_entropy = float(factors.get("section_entropy_max", 0.0) or 0.0) > 7.0
            # 安装包不是「加壳 PE」：MSI 是 OLE、NSIS/Inno 是自解压，两者都没有
            # 「高熵节区 + PEiD 签名」，所以只看 packed_evidence/high_entropy 的话
            # 安装包拆解永远不会触发（实测银狐 36915.msi 就漏在门外）。
            installer_hit = False
            try:
                from ..packers.installer import detect_installer

                # 无条件探测：高熵/加壳判定与「是不是安装包」正交。安装包要拿到
                # 更长的解包+内层复扫预算，不能被 packed_evidence 分支跳过探测。
                # 必须带文件名：真实 MSI 的 CFB 里不一定有 MSI 标记串，扩展名是
                # 唯一可靠线索（实测 Windows\Installer 里的 45KB 补丁 MSI：
                # detect_installer(data) 返回 None，带 .msi 才识别，于是整条
                # 拆包链路都不触发）。与 detect_installer_file 的口径保持一致。
                installer_hit = detect_installer(data, Path(str(label)).name) is not None
            except Exception:
                installer_hit = False
            # 独立归档（.zip/.tar.gz/.xz/.asar…）：非 PE 没有「节区高熵/PEiD」可用，
            # 靠魔数触发容器拆解，否则压缩包里的载荷永远不会被看到。
            container_hit: str = ""
            if not factors.get("valid_pe"):
                container_hit = _container_evidence(data)
            unpack_skip_below = float(self.config.get("unpack.skip_signed_clean_below", 0.0))
            sig_status_unpack = str(((modern_info or {}).get("signature") or {}).get("status") or "").lower()
            # BrewTotal 快速路径：有效签名 + 树模型高度确信安全 + 非安装包/容器时，
            # 即使 PEiD 误报壳签名（如 Armadillo）也不值得排队拆解 worker；默认 0 关闭。
            skip_clean_unpack = (
                unpack_skip_below > 0.0
                and verdict is Verdict.CLEAN
                and bool(factors.get("valid_pe"))
                and tree_score is not None
                and tree_score <= unpack_skip_below
                and sig_status_unpack == "ok"
                and not installer_hit
                and not bool(container_hit)
            )
            # 安装包/容器即使已被判恶意也要拆：里面往往还有载荷，报告要看得见。
            should_unpack = (
                packed_evidence or high_entropy or installer_hit or bool(container_hit)
            ) and (
                verdict is not Verdict.MALICIOUS or installer_hit or bool(container_hit)
            ) and not skip_clean_unpack
            if skip_clean_unpack:
                reasons.append("有效签名且树模型高度确信安全，跳过拆解以提速")
            if should_unpack:
                try:
                    hint = (packer_info or {}).get("name")
                    # 通用模拟脱壳的二次门控（成本控制）：
                    # - 只对 ≤16MB 的输入跑（壳 stub 型样本通常很小）；
                    # - 签名有效的文件不跑：正版安装器/驱动即使加壳，拆解收益低、
                    #   模拟开销高；签名丢失/不匹配/无法解析才值得花 1.5~3s。
                    sig_status_now = str(((modern_info or {}).get("signature") or {}).get("status") or "")
                    allow_generic = len(data) <= 16 * 1024 * 1024 and sig_status_now != "ok"
                    upx_path = getattr(self.enzyme, "upx_path", None)
                    emu_options = {
                        "hint": hint,
                        "truncated": bool(truncated),
                        "filename": Path(str(label)).name,
                        "allow_generic": allow_generic,
                        "upx": str(upx_path) if upx_path else "",
                        "max_depth": int(self.config.get("unpack.max_depth", 2)),
                        "max_candidates": int(self.config.get("unpack.max_candidates", 4)),
                        "temp_dir": str(self._enzyme_temp_dir()),
                        "timeout_seconds": float(self.config.get("unpack.timeout_seconds", 60)),
                        "enable_generic": bool(self.config.get("unpack.generic", True)),
                        "generic_max_seconds": float(self.config.get("unpack.generic_seconds", 1.5)),
                        "enable_extra": bool(self.config.get("unpack.extra", True)),
                        "extra_max_seconds": float(self.config.get("unpack.extra_seconds", 2.0)),
                        "installer_model_scan": bool(self.config.get("unpack.installer_model_scan", True)),
                        "installer_script_scan": bool(self.config.get("unpack.installer_script_scan", True)),
                        "installer_inner_use_aux": bool(
                            self.config.get("unpack.installer_inner_use_aux", False)),
                        "installer_model_scan_max_bytes": int(
                            self.config.get("unpack.installer_model_scan_max_bytes", 0)),
                        "installer_max_entries": int(self.config.get("unpack.installer_max_entries", 0)),
                        "installer_max_bytes": int(self.config.get("unpack.installer_max_bytes", 0)),
                        "installer_scan_candidates": int(self.config.get("unpack.installer_scan_candidates", 0)),
                        "installer_inner_workers": int(
                            self.config.get("unpack.installer_inner_workers", 8)),
                        "installer_inner_dedupe": bool(
                            self.config.get("unpack.installer_inner_dedupe", False)),
                        "installer_all_files_model": bool(
                            self.config.get("unpack.installer_all_files_model", True)),
                        "installer_model_batch": int(
                            self.config.get("unpack.installer_model_batch", 32)),
                        "installer_candidate_max_bytes": int(
                            self.config.get("unpack.installer_candidate_max_bytes", 0)),
                        "installer_candidate_total_bytes": int(
                            self.config.get("unpack.installer_candidate_total_bytes", 0)),
                        "installer_timeout_seconds": float(
                            self.config.get("unpack.installer_timeout_seconds", 600.0)),
                        "installer_allow_msiexec": bool(self.config.get("unpack.installer_allow_msiexec", True)),
                    }
                    # 内层复扫与父引擎同口径：透传模型/阈值/融合/YARA 配置和引擎选择
                    engine_config: dict[str, Any] = {}
                    for key in (
                        "models.tree", "models.tree_meta", "models.tree_aux",
                        "models.tree_aux_meta", "models.tree_aux_threshold", "models.tree_aux_weight",
                        "stack.enabled", "stack.model",
                        "verdict.malicious_threshold", "verdict.suspicious_threshold",
                        "fusion.tree_weight", "fusion.cnn_weight",
                        "fusion.tree_short_circuit", "fusion.cnn_short_circuit",
                        "fusion.cnn_skip_below_tree", "fusion.vision_skip_below_tree",
                        "fusion.escalation_min_tree",
                        "yara.enabled", "yara.hard_block", "yara.hard_block_min_severity",
                        "yara.require_model_agreement", "yara.block_min_model_score",
                    ):
                        value = self.config.get(key)
                        if value is not None:
                            engine_config[key] = value
                    emu_options["engine_config"] = engine_config
                    emu_options["engine_selection"] = (
                        sorted(self._engine_selection) if self._engine_selection else None
                    )
                    enzyme_timeout = float(self.config.get("unpack.timeout_seconds", 60)) + 8.0
                    if installer_hit:
                        # 完整拆包 + 全量内层模型扫描可能上千个文件，给安装包单独
                        # 的预算；壳/模拟崩溃的快速失败路径不受影响。
                        enzyme_timeout = float(
                            self.config.get("unpack.installer_timeout_seconds", 600.0)) + 8.0
                    payload = self._emu_isolated(
                        data,
                        "enzyme",
                        emu_options,
                        enzyme_timeout,
                        cancel_check=cancel_check,
                    )
                    if payload.get("error"):
                        # unicorn 层（generic/extra）崩了就退到静态层重试一次：
                        # UPX / ZIP / 7z / 安装包解析不跑指令模拟，仍有机会拿到载荷。
                        fallback = dict(emu_options)
                        fallback.update({"enable_generic": False, "enable_extra": False, "allow_generic": False})
                        payload = self._emu_isolated(
                            data, "enzyme", fallback,
                            enzyme_timeout,
                            cancel_check=cancel_check,
                        )
                        if not payload.get("error"):
                            payload.setdefault("report", {})
                            payload["report"]["emulation_fallback"] = "generic/extra 子进程崩溃，已退回静态拆解"
                    if payload.get("error"):
                        raise RuntimeError(f"拆解子进程: {payload['error']}")
                    report_candidates = payload.get("_candidates", [])
                    best: ScanResult | None = None
                    best_kind = ""
                    cand_results: list[dict[str, Any]] = []
                    for candidate in report_candidates:
                        if cancel_check is not None and cancel_check():
                            raise ScanCancelled()
                        inner = self.scan_bytes(
                            candidate.data,
                            label=f"{label}!{candidate.kind}",
                            _depth=_depth + 1,
                            truncated=bool(getattr(candidate, "truncated", False)),
                            detached=True,
                            cancel_check=cancel_check,
                        )
                        cand_results.append({
                            "name": str(getattr(candidate, "note", "") or candidate.kind)[:160],
                            "kind": str(candidate.kind or "pe"),
                            "verdict": inner.verdict.value,
                            "score": round(float(inner.score), 6),
                            "tree": (None if inner.engines.get("tree") is None
                                     else round(float(inner.engines["tree"]), 6)),
                            "cnn": (None if inner.engines.get("cnn") is None
                                    else round(float(inner.engines["cnn"]), 6)),
                            "signed": bool(inner.factors.get("is_signed")),
                        })
                        if best is None or inner.score > best.score:
                            best, best_kind = inner, candidate.kind
                    inner_scan = payload.get("inner_scan") or []
                    inner_best = best
                    unpacked_info = payload.get("report") or {}
                    inner_items_for_agg: list[dict[str, Any]] = []
                    inner_agg_mode = ""
                    if cand_results:
                        inner_agg_mode = "candidates"
                        inner_items_for_agg = list(cand_results[:100])
                    if inner_scan:
                        # 报告里保留逐文件判定，供 GUI 显示安装包内层路径与结果。
                        unpacked_info["inner_scan"] = [
                            {
                                "name": str(item.get("name") or ""),
                                "kind": str(item.get("kind") or "pe"),
                                "verdict": str(item.get("verdict") or ""),
                                "score": item.get("score"),
                                "size": item.get("size"),
                                "skipped": item.get("skipped"),
                            }
                            for item in inner_scan[:500]
                        ]
                    # 拆解报告是「是不是安装包」的权威结论（父进程未探测到高熵/未识别时兜底）
                    if not installer_hit and unpacked_info.get("installers"):
                        installer_hit = True
                    if inner_scan:
                        # 安装包完整扫描：worker 已把每个内层 PE 喂给模型、把
                        # PYZ/pyc/脚本做高信号静态检查；这里只汇总，不搬字节。
                        scored = [item for item in inner_scan
                                  if str(item.get("verdict")) in ("malicious", "suspicious", "clean")]
                        # kind 由 worker 给出：pe / script / data。旧实现把所有非 script
                        # 都当 PE 统计，于是「MSI 20 个表流」被写成「20 个 PE」——会
                        # 把报告结论说错，必须按 kind 分开。
                        pe_scored = [item for item in scored
                                     if str(item.get("kind") or "pe") == "pe"]
                        script_scored = [item for item in scored if str(item.get("kind")) == "script"]
                        data_scored = [item for item in scored
                                       if str(item.get("kind") or "pe") not in ("pe", "script")]
                        skipped = [item for item in inner_scan if str(item.get("verdict")) == "skipped"]
                        errors = [item for item in inner_scan if str(item.get("verdict")) == "error"]

                        def _hist(items: list[dict]) -> dict[str, int]:
                            bag: dict[str, int] = {}
                            for item in items:
                                key = str(item.get("verdict"))
                                bag[key] = bag.get(key, 0) + 1
                            return bag

                        pe_hist = _hist(pe_scored)
                        script_hist = _hist(script_scored)
                        pool = list(pe_scored) + list(script_scored)
                        inner_agg_mode = "inner_scan"
                        inner_items_for_agg = [
                            {
                                "name": str(item.get("name") or "")[:160],
                                "kind": str(item.get("kind") or "pe"),
                                "verdict": str(item.get("verdict") or ""),
                                "score": round(float(item.get("score") or 0.0), 6),
                                "tree": (None if item.get("tree") is None
                                         else round(float(item.get("tree")), 6)),
                                "cnn": (None if item.get("cnn") is None
                                        else round(float(item.get("cnn")), 6)),
                            }
                            for item in pool[:100]
                        ]
                        top = max(pool, key=lambda item: float(item.get("score") or 0.0), default=None)
                        if pe_scored:
                            pe_top = max(pe_scored, key=lambda item: float(item.get("score") or 0.0))
                            reasons.append(
                                f"安装包内层完整复扫 {len(pe_scored)} 个 PE：恶意 "
                                f"{pe_hist.get('malicious', 0)} / 可疑 {pe_hist.get('suspicious', 0)} / "
                                f"安全 {pe_hist.get('clean', 0)}，最高 {Path(str(pe_top.get('name'))).name} "
                                f"{float(pe_top.get('score') or 0.0):.2f}"
                            )
                        if script_scored:
                            script_top = max(script_scored, key=lambda item: float(item.get("score") or 0.0))
                            evidence = ""
                            for item in script_scored:
                                hits = list(item.get("high_strings") or []) + list(item.get("high_modules") or [])
                                if hits and str(item.get("verdict")) != "clean":
                                    evidence = f"；命中: {', '.join(str(x) for x in hits[:4])}"
                                    break
                            reasons.append(
                                f"安装包内层非 PE 代码（PYZ/pyc/脚本）扫了 {len(script_scored)} 个："
                                f"恶意 {script_hist.get('malicious', 0)} / 可疑 "
                                f"{script_hist.get('suspicious', 0)}，最高 {Path(str(script_top.get('name'))).name} "
                                f"{float(script_top.get('score') or 0.0):.2f}{evidence}"
                            )
                        if data_scored:
                            data_top = max(data_scored, key=lambda item: float(item.get("score") or 0.0))
                            reasons.append(
                                f"安装包内层 {len(data_scored)} 个数据/文本流（非 PE、非脚本）也喂了模型，"
                                f"最高 {Path(str(data_top.get('name'))).name} "
                                f"{float(data_top.get('score') or 0.0):.2f}"
                            )
                        if skipped:
                            reasons.append(f"安装包内层有 {len(skipped)} 个超大条目未喂模型（配置上限）")
                        if errors:
                            reasons.append(f"安装包内层有 {len(errors)} 个条目推理失败（已记错误）")
                        if top is not None:
                            inner_verdict = Verdict(str(top.get("verdict")))
                            inner_best = SimpleNamespace(
                                verdict=inner_verdict,
                                score=float(top.get("score") or 0.0),
                                name=str(top.get("name") or ""),
                                kind=str(top.get("kind") or "pe"),
                            )
                            # 内层证据聚合统一放到 VM 阶段之后：外层分与校准内层分联合聚合
                            # （不再在这里直接用 inner_best.score 覆盖 score/verdict）。
                    elif installer_hit and inner_best is not None:
                        reasons.append(
                            f"安装包内层复扫 {len(report_candidates)} 个载荷，最高判定 "
                            f"{inner_best.verdict.value}（{inner_best.score:.2f}）"
                        )
                    # ---- Enzyme 第 3 层：VM 内存脱壳（unicorn 指令级模拟，不真执行）----
                    # 只对强壳触发；实测 UPX 类能解出（.text 与 upx -d 100% 一致），
                    # VMProtect 类目前解不出（如实记 0 候选），不假装成功。
                    # 二次门控：普通「加壳良性 DLL」（如 ACProtect 的 FastDetector.dll）
                    # 不值得花 1~4 秒模拟，只在已知 VM 壳或已判可疑/恶意时才拆。
                    try:
                        from ..packers.vmunpack import looks_like_strong_packer

                        vm_names = ("vmprotect", "themida", "enigma", "winlicense", "obsidium",
                                    "codevirtualizer", "execryptor", "armadillo")
                        name_l = str(hint or "").lower()
                        worth_vm = verdict is not Verdict.CLEAN or any(k in name_l for k in vm_names)
                        vm_enabled = bool(self.config.get("unpack.vm_enabled", True))
                        if vm_enabled and worth_vm and looks_like_strong_packer(data, hint):
                            vm_seconds = float(self.config.get("unpack.vm_seconds", 2.0))
                            vm_payload = self._emu_isolated(
                                data,
                                "vm",
                                {"hint": hint, "seconds": vm_seconds, "filename": Path(str(label)).name},
                                vm_seconds + 8.0,
                                cancel_check=cancel_check,
                            )
                            if vm_payload.get("error"):
                                raise RuntimeError(f"VM 子进程: {vm_payload['error']}")
                            vm_candidates = vm_payload.get("_candidates", [])
                            vm_info = []
                            for cand in vm_candidates:
                                if cancel_check is not None and cancel_check():
                                    raise ScanCancelled()
                                vm_inner = self.scan_bytes(
                                    cand.data,
                                    label=f"{label}!vm-memory",
                                    _depth=_depth + 1,
                                    detached=True,
                                    cancel_check=cancel_check,
                                )
                                vm_info.append({"kind": cand.kind, "note": cand.note, "size": len(cand.data)})
                                cand_results.append({
                                    "name": f"vm-memory:{cand.note}"[:160],
                                    "kind": "vm-memory",
                                    "verdict": vm_inner.verdict.value,
                                    "score": round(float(vm_inner.score), 6),
                                    "tree": (None if vm_inner.engines.get("tree") is None
                                             else round(float(vm_inner.engines["tree"]), 6)),
                                    "cnn": (None if vm_inner.engines.get("cnn") is None
                                            else round(float(vm_inner.engines["cnn"]), 6)),
                                    "signed": bool(vm_inner.factors.get("is_signed")),
                                })
                                if best is None or vm_inner.score > best.score:
                                    best, best_kind = vm_inner, "vm-memory"
                            unpacked_info["vm_unpack"] = {
                                "attempted": True,
                                "candidates": vm_info,
                                # 模拟器只看到被截断的前缀时，必须显式标注（内部预算本身保留）
                                "input_truncated": bool(truncated),
                            }
                    except Exception as exc:
                        unpacked_info["vm_unpack"] = {
                            "attempted": True,
                            "error": f"{type(exc).__name__}: {exc}",
                            "input_truncated": bool(truncated),
                        }
                    if inner_agg_mode == "candidates":
                        inner_items_for_agg = list(cand_results[:100])
                    # 外层可信签名状态（内层联合聚合与审计都要用）
                    _sig_now = (modern_info or {}).get("signature") or {}
                    _sig_ok_now = str(_sig_now.get("status") or "").lower() == "ok"
                    _sig_subject_now = str(_sig_now.get("signer_subject") or "")
                    try:
                        _sig_trusted_now = bool(_sig_ok_now and signature_trusted(
                            label, _sig_subject_now, self._extra_trusted_publishers))
                    except Exception:
                        _sig_trusted_now = False
                    # ---- 内层证据联合聚合（P0）：外层分/树 与（校准后的）内层分联合，不再直接替换 ----
                    _agg = self._joint_inner_aggregate(
                        outer_score=outer_score_before_inner,
                        outer_verdict=outer_verdict_before_inner,
                        outer_tree=(None if outer_tree_before_inner is None else float(outer_tree_before_inner)),
                        outer_cnn=(None if outer_cnn_before_inner is None else float(outer_cnn_before_inner)),
                        items=inner_items_for_agg,
                        installer_ctx=bool(installer_hit or inner_agg_mode == "inner_scan"),
                        outer_signed_ok=bool(_sig_ok_now),
                        outer_signed_trusted=bool(_sig_trusted_now),
                        outer_rule_downgraded=bool(yara_downgraded),
                    )
                    inner_effective_malicious = False
                    if _agg.get("usable"):
                        _new_v = Verdict(str(_agg.get("new_verdict") or verdict.value))
                        _joint = float(_agg.get("joint_score") or outer_score_before_inner)
                        _action = str(_agg.get("action") or "none")
                        _top_raw = _agg.get("top") or {}
                        _top_name = str(_top_raw.get("name") or "")
                        _top_kind = str(_top_raw.get("kind") or "pe")
                        _outer_was_malicious = outer_verdict_before_inner == "malicious"
                        _prev_score_for_inner = float(score)
                        _prev_verdict_for_inner = verdict.value
                        _downgrade_to_susp = (
                            _action == "cap_suspicious"
                            and _new_v is Verdict.SUSPICIOUS
                            and verdict is Verdict.MALICIOUS
                        )
                        if _new_v.rank > verdict.rank or _downgrade_to_susp:
                            verdict = _new_v
                        if _new_v is Verdict.MALICIOUS and _joint >= self.config.malicious_threshold:
                            if _outer_was_malicious:
                                score = max(float(score), _joint)
                            else:
                                score = _joint
                        elif _new_v is Verdict.SUSPICIOUS:
                            _cap_score = min(_joint, float(self.config.malicious_threshold) - 0.01)
                            if _downgrade_to_susp:
                                score = min(float(score), _cap_score)
                            else:
                                score = max(float(score), _cap_score)
                        if _action == "allow_malicious" and _new_v is Verdict.MALICIOUS:
                            inner_effective_malicious = True
                        if _action in ("allow_malicious", "calibrated_below_threshold",
                                       "allow_suspicious", "cap_suspicious"):
                            if _action != "keep_outer_malicious":
                                enzyme_overrode = True
                                if _action in ("allow_malicious", "allow_suspicious"):
                                    inner_evidence = True
                            engines["installer_inner"] = float(_agg.get("effective_inner") or 0.0)
                            _cal = _agg.get("calibrated_inner")
                            _detail = (
                                f"内层联合聚合：外层 {outer_score_before_inner:.3f} / 内层 {(_agg.get('effective_inner') or 0):.3f}"
                                + (f"（树分校准后 {_cal:.3f}）" if _cal is not None else "")
                                + f" → {score:.3f}"
                            )
                            if _action == "allow_malicious" and _new_v is Verdict.MALICIOUS:
                                _inner_changed = (not _outer_was_malicious) or (
                                    float(score) > _prev_score_for_inner + 1e-9)
                                if _inner_changed:
                                    if inner_agg_mode == "inner_scan":
                                        reasons.insert(0, f"安装包内层{'代码' if _top_kind == 'script' else '载荷'}判定"
                                                           f"（{_top_name}）")
                                    else:
                                        reasons.insert(0, f"去壳后判定（{_top_kind}）")
                                    reasons.insert(1, _detail)
                            elif _action == "cap_suspicious":
                                if inner_agg_mode != "inner_scan":
                                    reasons.insert(0, f"去壳后判定（{_top_kind}，内层证据不足以独立判恶意 → 最高可疑）")
                                reasons.append(_detail)
                            elif _action == "calibrated_below_threshold":
                                reasons.append(_detail + "（未达恶意阈值，不直接替换外层）")
                            else:
                                reasons.append(_detail)
                            counter_evidence.append({
                                "stage": "inner_joint", "action": _action,
                                "reason": (
                                    "外层虽被低 precision YARA 规则降级，但内层多数（≥50%）为 Malicious（第二证据），允许回抬为恶意"
                                    if (bool(yara_downgraded) and _action == "allow_malicious")
                                    else (
                                        "外层已被低 precision YARA 规则降级，内层未达多数恶意，不得回抬为恶意"
                                        if bool(yara_downgraded)
                                        else "内层树分校准 + 与外层分联合聚合"
                                    )
                                ),
                                "from_verdict": _prev_verdict_for_inner,
                                "from_score": round(_prev_score_for_inner, 6),
                                "to_verdict": _new_v.value,
                                "to_score": round(float(score), 6),
                                "outer_score": round(outer_score_before_inner, 6),
                                "outer_tree": (None if outer_tree_before_inner is None
                                               else round(float(outer_tree_before_inner), 6)),
                                "calibrated_inner": (None if _cal is None else round(float(_cal), 6)),
                                "effective_inner": round(float(_agg.get("effective_inner") or 0.0), 6),
                                "top_inner_tree": _top_raw.get("tree"),
                                "top_inner_verdict": _top_raw.get("verdict"),
                                "installer_ctx": bool(installer_hit or inner_agg_mode == "inner_scan"),
                                "outer_rule_downgraded": bool(yara_downgraded),
                                "multi_malicious": bool(_agg.get("multi_malicious")),
                                "inner_majority_malicious": bool(_agg.get("inner_majority_malicious")),
                                "malicious_n": int(_agg.get("malicious_n") or 0),
                                "scored_n": int(_agg.get("scored_n") or 0),
                            })
                        # 后续 §6.7/§6.8 以「联合聚合后的内层判定」为准，而不是原始内层最高分
                        if inner_effective_malicious and _new_v is Verdict.MALICIOUS:
                            inner_best = SimpleNamespace(
                                verdict=Verdict.MALICIOUS, score=float(score),
                                name=_top_name, kind=_top_kind,
                            )
                        elif str(_top_raw.get("verdict") or "") == "malicious" and not inner_effective_malicious:
                            inner_best = SimpleNamespace(
                                verdict=Verdict.SUSPICIOUS,
                                score=min(float(_agg.get("effective_inner") or 0.0),
                                          float(self.config.malicious_threshold) - 0.01),
                                name=_top_name, kind=_top_kind,
                            )
                    # 内层证据审计摘要（报告/校准用）
                    unpacked_info["inner_agg"] = {
                        "mode": inner_agg_mode,
                        "outer_score": round(outer_score_before_inner, 6),
                        "outer_verdict": outer_verdict_before_inner,
                        "outer_tree": (None if outer_tree_before_inner is None
                                       else round(float(outer_tree_before_inner), 6)),
                        "outer_cnn": (None if outer_cnn_before_inner is None
                                      else round(float(outer_cnn_before_inner), 6)),
                        "installer_hit": bool(installer_hit),
                        "signed_ok": bool(_sig_ok_now),
                        "signed_trusted": bool(_sig_trusted_now),
                        "scored_n": int(_agg.get("scored_n") or len(inner_items_for_agg)),
                        "malicious_n": int(_agg.get("malicious_n") or 0),
                        "suspicious_n": int(_agg.get("suspicious_n") or 0),
                        "top": _agg.get("top"),
                        "items": inner_items_for_agg[:30],
                        "applied": bool(enzyme_overrode),
                        "action": _agg.get("action"),
                        "calibrated_inner": _agg.get("calibrated_inner"),
                        "effective_inner": _agg.get("effective_inner"),
                        "allow_malicious": _agg.get("allow_malicious"),
                        "outer_rule_downgraded": _agg.get("outer_rule_downgraded"),
                        "inner_majority_malicious": _agg.get("inner_majority_malicious"),
                        "multi_malicious": _agg.get("multi_malicious"),
                        "single_strong": _agg.get("single_strong"),
                        "top_cnn_low": _agg.get("top_cnn_low"),
                        "malicious_ratio": _agg.get("malicious_ratio"),
                        "final_score": round(float(score), 6),
                        "final_verdict": verdict.value,
                        "inner_effective_malicious": bool(inner_effective_malicious),
                    }
                except Exception as exc:
                    unpacked_info = {"attempted": False, "error": f"{type(exc).__name__}: {exc}"}

        # ---- 6.7 安装包外壳不采信：完整拆开且内层无恶意 → 外壳结构分不定罪 ----
        # 安装器外壳（NSIS/Inno/7z SFX/PyInstaller）结构上就是「自解压 + 大覆盖层 +
        # 调试/提权 API」，树模型天然给高分。实测官方 7-Zip SFX 0.973、火绒安装包、
        # Qoder/Thonny/sysdiag 安装包都被判恶意——这是安装包类最大的误报来源。
        # 既然已经像火绒那样完整拆开、内层 PE 与脚本都扫过且没有恶意载荷，就不该再
        # 拿外壳分定罪。内层脚本命中（pynput/PyArmor/凭据串等）不在此列：那说明代码
        # 里确实有可疑逻辑，维持可疑/恶意。
        if (
            installer_hit
            and verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)
            and inner_best is not None
            and inner_best.verdict is Verdict.CLEAN
        ):
            info = unpacked_info or {}
            installers = info.get("installers") or []
            scan_info = info.get("installer_scan") or {}
            scored = int(scan_info.get("scored") or 0)
            scripts = int(scan_info.get("script_scanned") or 0)
            script_flagged = int(scan_info.get("script_flagged") or 0)
            pe_total = int(scan_info.get("pe_total") or 0)
            complete = (
                bool(installers)
                and not info.get("failed")
                and not info.get("partial")
                and int(info.get("skipped") or 0) == 0
                and (scored + scripts) > 0
                and scored >= pe_total
            )
            evidence = self._deterministic_malicious_evidence(
                0.0,
                modern_info,
                malicious_threshold=self.config.malicious_threshold,
                # 融合分本身正是「外壳结构分」，不能反过来当证据自我证明
                include_fused_score=False,
            )
            yara_blocked = engines.get("yara") == 1.0
            hash_blocked = engines.get("hash") is not None and float(engines.get("hash") or 0.0) >= 0.9
            signature = (modern_info or {}).get("signature") or {}
            signed_trusted = (
                not detached
                and str(signature.get("status") or "").lower() == "ok"
                and signature_trusted(
                    label,
                    str(signature.get("signer_subject") or ""),
                    self._extra_trusted_publishers,
                )
            )
            # 只有内层**全部安全（CLEAN）**才允许「外壳结构分不定罪」判安全；
            # 内层有可疑项（未达恶意阈值）时最多保持外层判定/可疑，绝不能把
            # 外层 0.999 的恶意安装器洗成 clean（非 fast 全量实测：503 条
            # installer_clean_shell 中 492 条是恶意包，被误洗成 clean 0 分）。
            # 另外，外层树已经是极端置信（>=0.98）且没有可信签名时，也不能
            # 仅凭「内层拆出来是干净文件」洗白：非 fast 全量有 30 条恶意安装器
            # （PyInstaller/SFX/加壳壳）内层全干净但外层树 0.96~0.9999，被
            # clean_shell 洗掉后 PE 池 TPR@FPR0.1% 掉约 0.2pp。生产树给 7z SFX
            # 的外壳分是 0.973（<0.98），仍保留合法安装器的清白豁免。
            outer_tree_now = engines.get("tree")
            outer_cnn_now = engines.get("cnn")
            extreme_outer_tree = (
                outer_tree_now is not None and float(outer_tree_now) >= 0.98
            )
            # 未可信签名且外壳「高树 + 高 CNN」双高（tree≥0.95 且 cnn≥0.40）时也不能
            # 仅凭内层干净洗白：实测恶意安装器外层 tree 0.96~0.98、cnn 0.45~0.71、
            # 内层仅 1 个干净 PE/4 个干净脚本即被清零漏检；合法 7z SFX 外壳
            # tree≈0.04 / cnn≈0.05，不落入该区间，合法安装器豁免不受影响。
            dual_high_shell = (
                not signed_trusted
                and outer_tree_now is not None and float(outer_tree_now) >= 0.95
                and outer_cnn_now is not None and float(outer_cnn_now) >= 0.40
            )
            override_ok = bool(signed_trusted) or (not extreme_outer_tree and not dual_high_shell)
            if complete and not evidence and not hash_blocked and not script_flagged and override_ok:
                inner_suspicious = False
                dl = evaluate_downloader(
                    data,
                    signed_ok=(str(signature.get("status") or "").lower() == "ok"),
                    version_info=(modern_info or {}).get("version_info") or {},
                )
                base_reason = (
                    f"安装包已完整拆开（内层 PE {scored}/{pe_total}、非 PE 代码 {scripts} 个）："
                    + ("内层有可疑项但未达恶意阈值，" if inner_suspicious else "内层全部安全，")
                    + ("外层 YARA 命中属打包内容、已由内层清白覆盖；" if yara_blocked else "")
                )
                if dl.hit:
                    # 纯下载器型安装包：内层干净但外壳有网络拉取链，升为可疑待复核
                    verdict = Verdict.SUSPICIOUS
                    score = 0.55
                    reasons.append(base_reason + dl.reason())
                else:
                    _prev_v7, _prev_s7 = verdict.value, float(score)
                    verdict = Verdict.CLEAN
                    score = 0.0
                    reasons.append(base_reason + "外壳的加壳/覆盖层结构分不单独定罪 → 按安全处理")
                    counter_evidence.append({
                        "stage": "installer_clean_shell", "action": "downgrade_clean",
                        "reason": "安装包完整拆开且内层无恶意/无确定性证据",
                        "from_verdict": _prev_v7, "from_score": round(_prev_s7, 6),
                        "to_verdict": "clean", "to_score": 0.0,
                        "installer_hit": True,
                    })

        # ---- 7. 证据链 ----
        if self.tree is not None and (verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)):
            try:
                top = self.tree.explain(feature_vec[None, :], top_k=10)[0]
                reasons.extend(explain_shap(top, factors, limit=6))
            except Exception:
                pass

        if verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            reasons.extend(self._structural_reasons(factors))

        # 非 PE 文件：树模型被跳过，CNN 是唯一模型。CNN 是在 PE 字节上训练的，
        # 对文本/脚本/日志属于分布外输入（实测 .txt 能被它打到 0.55，随机二进制 0.93）。
        # 因此非 PE 场景**不采信单路 CNN**：只有 CNN 一个信号时一律按安全处理并留说明；
        # 必须有第二路独立证据（YARA 命中 / 结构启发 / 现代层确定性结论）才允许升级，
        # 而那种情况下 verdict 本就会被那一路证据抬起来。
        if (
            not factors.get("valid_pe")
            and tree_score is None
            and verdict is not Verdict.CLEAN
            and not enzyme_overrode  # 拆包内层是真正的 PE 分析，不能再被外层「非 PE」钳制
        ):
            other_evidence = bool(engines.get("yara")) or bool(heuristic_hits) \
                or self._modern_deterministic_evidence(modern_info) is not None
            if not other_evidence:
                reasons.append(
                    f"非 PE 文件且只有 CNN 单路证据（{score:.2f}）：证据不足以升级，按安全处理"
                )
                verdict = Verdict.CLEAN
                score = min(score, self.config.suspicious_threshold - 0.01)
            elif score < 0.9:
                reasons.append(f"非 PE 文件：CNN 分数 {score:.2f} 未达高置信度（0.90），按安全处理")
                verdict = Verdict.CLEAN
                score = min(score, self.config.suspicious_threshold - 0.01)
            elif verdict is Verdict.MALICIOUS:
                # 非 PE 对字节模型属于分布外输入：CNN 是在 PE 字节上训练的，
                # 对 .msi/.doc/.js 这类结构差异大的文件，高分只代表「字节分布异常」。
                # 实测 6 个已签名卸载器（非 PE 分支）被 CNN 打到 0.998~0.999，
                # 若直接判恶意就是 6 个误报。所以非 PE 最高只到「可疑」。
                reasons.append(
                    f"非 PE 文件：CNN 分数 {score:.2f}，但字节模型对非 PE 属分布外输入，最高判可疑"
                )
                verdict = Verdict.SUSPICIOUS
                score = min(score, self.config.malicious_threshold - 0.01)

        # 已签名的卸载程序：结构上就是「自解压 + 自删除」，树模型天然给高分。
        # 实测 4 个带数字签名的 unins*.exe 拿到 0.82~0.96（Steam++/DingPrint/
        # EasyShare/Seewo）。降级为可疑而不是放行：签名可被窃取，仍要能看见。
        # 例外：modern 层拿到 HashMismatch 这类**确定性**证据时不再降级——签名后被
        # 篡改的文件恰恰最不应该用「文件名像卸载器」来洗白。
        if verdict is Verdict.MALICIOUS and factors.get("is_signed") and not engines.get("yara"):
            _base = str(label).replace("\\", "/").rsplit("/", 1)[-1]
            signed_evidence = self._modern_deterministic_evidence(modern_info)
            _sig_u = (modern_info or {}).get("signature") or {}
            try:
                _trusted_u = (
                    str(_sig_u.get("status") or "").lower() == "ok"
                    and signature_trusted(
                        label, str(_sig_u.get("signer_subject") or ""),
                        self._extra_trusted_publishers,
                    )
                )
            except Exception:
                _trusted_u = False
            if (
                _UNINSTALLER_RE.match(_base)
                and _trusted_u
                and not signed_evidence
                and not self._is_suspicious_path(label)
            ):
                _prev_v, _prev_s = verdict.value, float(score)
                reasons.append(
                    f"已签名（可信颁发者）的卸载程序 {_base}：结构与自解压器相似 → 降级为可疑待复核"
                )
                verdict = Verdict.SUSPICIOUS
                score = min(score, self.config.malicious_threshold - 0.01)
                counter_evidence.append({
                    "stage": "uninstaller_signed", "action": "cap_suspicious",
                    "reason": "可信签名 + 卸载器文件名 + 无确定性证据 + 非可疑路径",
                    "from_verdict": _prev_v, "from_score": round(_prev_s, 6),
                    "to_verdict": "suspicious", "to_score": round(float(score), 6),
                    "signer": str(_sig_u.get("signer_subject") or "")[:120],
                })

        # ---- 6.8 安装器上下文封顶：有效签名的安装器、且内层无 Malware → 整包最高可疑 ----
        # 安装器外壳结构分高是常态（自解压 + 覆盖层 + 提权 API）。有有效签名、内层
        # 也扫过且没有恶意载荷时，不凭外壳分判恶意；保留可疑让人能看见，但不自动定罪。
        if (
            verdict is Verdict.MALICIOUS
            and installer_hit
            and not detached
            and not engines.get("yara")
            and not (engines.get("hash") is not None and float(engines.get("hash") or 0.0) >= 0.9)
            and not self._modern_deterministic_evidence(modern_info)
            and not self._is_suspicious_path(label)
        ):
            _sig_i = (modern_info or {}).get("signature") or {}
            try:
                _sig_ok_i = str(_sig_i.get("status") or "").lower() == "ok"
                _sig_trusted_i = bool(_sig_ok_i and signature_trusted(
                    label, str(_sig_i.get("signer_subject") or ""),
                    self._extra_trusted_publishers,
                ))
            except Exception:
                _sig_trusted_i = False
            _agg_i = (unpacked_info or {}).get("inner_agg")
            if isinstance(_agg_i, dict) and "inner_effective_malicious" in _agg_i:
                # 以联合聚合后的口径为准：单个弱内层恶意被压成可疑后，不再阻断可信签名安装器封顶
                inner_has_malware = bool(_agg_i.get("inner_effective_malicious"))
            else:
                _inner_items = (unpacked_info or {}).get("inner_scan") or []
                inner_has_malware = any(
                    str(item.get("verdict") or "").lower() == "malicious" for item in _inner_items
                ) or (inner_best is not None and inner_best.verdict is Verdict.MALICIOUS)
            # 必须同时满足：可信签名（不是只 status=ok 的自签/未知颁发者）+ 内层无恶意
            # + 非可疑路径，才允许安装器上下文封顶；否则正常按恶意处理（实测 70 条
            # 带 ISBRInstaller/ISfreemium 等不可信签名的下载器被旧规则封顶到 0.74）。
            if _sig_trusted_i and not inner_has_malware:
                _prev_v, _prev_s = verdict.value, float(score)
                reasons.append(
                    "安装器上下文：外壳有可信数字签名、内层未发现恶意载荷 → 整包最高判可疑待复核"
                )
                verdict = Verdict.SUSPICIOUS
                score = min(score, self.config.malicious_threshold - 0.01)
                counter_evidence.append({
                    "stage": "installer_signed", "action": "cap_suspicious",
                    "reason": "可信签名 + 内层无恶意 + 非可疑路径",
                    "from_verdict": _prev_v, "from_score": round(_prev_s, 6),
                    "to_verdict": "suspicious", "to_score": round(float(score), 6),
                    "signer": str(_sig_i.get("signer_subject") or "")[:120],
                    "inner_has_malware": False,
                })
            elif not _sig_trusted_i:
                reasons.append(
                    "安装器上下文：外层签名非可信颁发者（或无效），不适用签名安装器封顶"
                )

        # ---- 6.9 有效签名 + 加壳且模型置信未达极端 → 最高可疑 ----
        # 合法加壳软件常被壳结构分推到恶意区（GPU-Z/Rufus 为 UPX，tree 0.78~0.84）。
        # 有效 Authenticode 签名 + 无确定性证据 + tree<0.95 时封顶可疑，不自动定罪。
        # 判别边界：600 恶意中带有效签名 + 加壳且 tree 0.959~0.989 的 6 条仍按恶意处理
        # （阈值若放宽到 0.99 会误降它们）；带有效签名 + UPX 的 7 条 tree 全 ≥0.9989。
        if (
            verdict is Verdict.MALICIOUS
            and not detached
            and not engines.get("yara")
            and not (engines.get("hash") is not None and float(engines.get("hash") or 0.0) >= 0.9)
            and not self._modern_deterministic_evidence(modern_info)
            and not self._is_suspicious_path(label)
            and bool(factors.get("is_signed"))
            and packer_info
        ):
            _sig_p = (modern_info or {}).get("signature") or {}
            _sig_ok_p = str(_sig_p.get("status") or "").lower() == "ok"
            _tree_p = engines.get("tree")
            _upx_p = "upx" in str(packer_info.get("name") or "").lower()
            # 统一阈值 tree<0.95：600 恶意中有签名 + 加壳且 tree 0.959~0.989 的 6 条
            # 若放宽到 0.99 会被误降为可疑；合法加壳工具（GPU-Z/Rufus）tree 仅 0.78~0.84。
            _tree_limit_p = 0.95
            if _sig_ok_p and _tree_p is not None and float(_tree_p) < _tree_limit_p:
                _prev_v, _prev_s = verdict.value, float(score)
                _stage_p = "signed_upx_shell" if _upx_p else "signed_packed_shell"
                _kind_p = "UPX" if _upx_p else str(packer_info.get("name") or "加壳")
                reasons.append(
                    f"有效数字签名 + {_kind_p} 加壳且模型置信未达极端（tree<{_tree_limit_p}）："
                    "加壳结构分不自动定罪 → 降级为可疑待复核"
                )
                verdict = Verdict.SUSPICIOUS
                score = min(score, self.config.malicious_threshold - 0.01)
                counter_evidence.append({
                    "stage": _stage_p, "action": "cap_suspicious",
                    "reason": f"有效签名 + {_kind_p} 加壳 + tree<{_tree_limit_p} + 无确定性证据 + 非可疑路径",
                    "from_verdict": _prev_v, "from_score": round(_prev_s, 6),
                    "to_verdict": "suspicious", "to_score": round(float(score), 6),
                    "signer": str(_sig_p.get("signer_subject") or "")[:120],
                    "tree": round(float(_tree_p), 6),
                })

        # ---- 6.10 Python 扩展模块（.pyd）与 Go 工具链豁免 ----
        # 30k 白样本实测：真实 Python C 扩展（Py2 导出 init<name> / Py3 导出 PyInit_<name>，
        # 导入 pythonXX.dll / libpython*.dll）被旧工具链编译后树模型常给 0.93~0.99；
        # Go 工具链自带工具（\Go\pkg\tool\*、\Go\bin\*，含 Go buildinf）被误认成 tElock 壳。
        # 仅在结构确认 + 无任何确定性证据 + 非可疑路径时豁免；Go 恶意样本 tree 可达 0.99+
        # （600 恶意中 8 个 Go 二进制全部仍按恶意处理），故 Go 豁免严格限定工具链路径。
        _is_ripgrep_runtime = (
            str(factors.get("pdb_path") or "").split("\x00", 1)[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
            == "ripgrep.pdb"
            and any(
                str(sec.get("name") or "").lower() == ".buildid"
                for sec in (factors.get("sections") or [])
                if isinstance(sec, dict)
            )
        )
        if (
            verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)
            and factors.get("valid_pe")
            and not engines.get("yara")
            and not (engines.get("hash") is not None and float(engines.get("hash") or 0.0) >= 0.9)
            and not self._modern_deterministic_evidence(modern_info)
            and (not self._is_suspicious_path(label) or _is_ripgrep_runtime)
        ):
            _lbl_low = str(label).replace("/", "\\").lower()
            _dlls_low = [str(d).lower() for d in (factors.get("dll_names") or [])]
            _py_dll = any(
                (d.startswith("python") or d.startswith("libpython")) and d.endswith(".dll")
                for d in _dlls_low
            )
            _py_init = any(
                str(x).startswith(("PyInit_", "init"))
                for x in (factors.get("export_names") or [])
            )
            _is_pyd = _lbl_low.endswith(".pyd")
            _go_tool = (
                ("\\go\\pkg\\tool\\" in _lbl_low or "\\go\\bin\\" in _lbl_low)
                and (b"Go buildinf:" in data or b"Go build ID:" in data)
            )
            _ripgrep_tool = _is_ripgrep_runtime
            _high_yara = any(
                str(((h or {}).get("meta") or {}).get("severity") or "").lower() in ("high", "critical")
                for h in (yara_hits or [])
            )
            _why = ""
            if ((_is_pyd and (_py_dll or _py_init)) or (_py_dll and _py_init)) and not yara_hits:
                _why = "Python 扩展模块（导入 Python 运行时 DLL / 导出 PyInit_/init 入口）"
                _stage_e = "python_extension"
            elif _go_tool and not _high_yara:
                _why = "Go 工具链自带工具（Go buildinf + 工具链目录）"
                _stage_e = "go_toolchain_tool"
            elif _ripgrep_tool and not _high_yara and (
                engines.get("tree") is None or float(engines.get("tree")) < 0.6
            ) and (
                engines.get("cnn") is None or float(engines.get("cnn")) < 0.3
            ):
                _why = "Rust 构建的 ripgrep 运行时（ripgrep.pdb + .buildid 节）"
                _stage_e = "ripgrep_runtime"
            if _why:
                _prev_v, _prev_s = verdict.value, float(score)
                reasons.append(f"{_why}，且无确定性证据 → 不按模型分定罪，按安全处理")
                verdict = Verdict.CLEAN
                score = 0.0
                counter_evidence.append({
                    "stage": _stage_e, "action": "downgrade_clean",
                    "reason": f"{_why} + 无确定性证据 + 非可疑路径",
                    "from_verdict": _prev_v, "from_score": round(_prev_s, 6),
                    "to_verdict": "clean", "to_score": 0.0,
                    "python_dll": bool(_py_dll), "python_init_export": bool(_py_init),
                    "go_tool": bool(_go_tool),
                })

        # 结构线索（如 DLL 劫持）不硬判恶意，但高置信线索可以抬到「可疑」。
        # 单条弱线索（节区异常、WE 节区、TLS 无导入、带签名同名 DLL）只展示，
        # 不单独改变判定；两条独立弱线索才允许抬到可疑。这样减少“一条结构特征
        # 就报可疑”的高启发误报，同时保留组合证据的召回。
        if heuristic_hits and verdict is Verdict.CLEAN:
            if bool(self.config.get("heuristics.lift_verdict", True)):
                # 受信任签名（含 Windows catalog 签名，如 ks.sys/lrtp.sys/msvcp140.dll）
                # 本身已经是完整性/发布者证据；单纯导出名熵高、入口点不在节区等结构
                # 线索在系统组件上很常见，不能把已签名组件抬成可疑。
                _sig_h = (modern_info or {}).get("signature") or {}
                _trusted_h = False
                try:
                    _horiz_ok = str(_sig_h.get("status") or "").lower() == "ok"
                    if _horiz_ok and signature_trusted(
                        label, str(_sig_h.get("signer_subject") or ""),
                        self._extra_trusted_publishers,
                    ):
                        _trusted_h = True
                    elif signature_trusted(label, "", self._extra_trusted_publishers):
                        _trusted_h = True
                except Exception:
                    _trusted_h = False
                _ripgrep_heur_ok = (
                    _is_ripgrep_runtime
                    and (
                        engines.get("tree") is None or float(engines.get("tree")) < 0.6
                    )
                    and (
                        engines.get("cnn") is None or float(engines.get("cnn")) < 0.3
                    )
                    and not any(
                        str(((h or {}).get("meta") or {}).get("severity") or "").lower()
                        in ("high", "critical")
                        for h in (yara_hits or [])
                    )
                )
                if _ripgrep_heur_ok:
                    reasons.append(
                        "Rust 构建的 ripgrep 运行时（ripgrep.pdb + .buildid 节）：结构线索仅作参考，不抬到可疑"
                    )
                elif _trusted_h and not yara_hits:
                    reasons.append(
                        "文件签名可信（受信任发布者或 Windows 目录签名）：结构线索仅作参考，不抬到可疑"
                    )
                elif _heuristic_lift_allowed(heuristic_hits):
                    verdict = Verdict.SUSPICIOUS
                    score = max(score, self.config.suspicious_threshold)
                else:
                    reasons.append(
                        "结构线索仅作参考：单条弱线索不足以抬到可疑（未改变判定）"
                    )
            else:
                reasons.append("结构线索仅作参考：当前扫描配置不单独改变判定")

        # ---- 6.9 脚本检测链（非 PE 的 bat/cmd/ps1/vbs/js/wsf/hta）----
        # 树模型对非 PE 完全不可用，字节 CNN 又是拿 PE 训练的，所以脚本类此前
        # 100% 漏检（实测 40 条 BAT 服务看门狗 0/40）。这一层用证据组合规则补位，
        # 分数上限 0.74：**只能把安全抬到可疑，绝不判恶意**。
        script_info: dict[str, Any] | None = None
        if not factors.get("valid_pe") and self._layer_enabled("scripts", "scripts.enabled"):
            try:
                from .scripts import SCRIPT_EXTENSIONS as _SCRIPT_EXTENSIONS
                from .scripts import SUSPICIOUS_THRESHOLD as _SCRIPT_SUSPICIOUS
                from .scripts import analyze as script_analyze
                from .formats import KNOWN_NON_SCRIPT_SUFFIXES as _KNOWN_NON_SCRIPT

                # 双保险：协议层可能只传 file_name（无扩展名）或内部标签，脚本链
                # 自己也会按内容闸门拒识。这里只挡**已知**文本/容器后缀，
                # 未知/伪造后缀（.gen-<hash>）放行给内容嗅探。
                _suffix = Path(str(label)).suffix.lower()
                if _suffix and _suffix not in _SCRIPT_EXTENSIONS and _suffix in _KNOWN_NON_SCRIPT:
                    sres = None
                else:
                    sres = script_analyze(data, str(label))
                if sres is not None and sres.applicable:
                    script_info = {
                        "score": round(float(sres.score), 4),
                        "signals": list(sres.signals[:8]),
                        "kind": sres.kind,
                    }
                    _intent_info = getattr(sres, "intent", None)
                    if isinstance(_intent_info, dict) and _intent_info:
                        script_info["intent"] = {
                            "verdict": str(_intent_info.get("verdict") or "clean"),
                            "score": round(float(_intent_info.get("score") or 0.0), 4),
                            "families": list(_intent_info.get("families") or []),
                            "findings": list(_intent_info.get("findings") or [])[:8],
                        }
                    _intent_malicious = (
                        isinstance(_intent_info, dict)
                        and str(_intent_info.get("verdict") or "") == "malicious"
                    )
                    if _intent_malicious:
                        _intent_score = float(_intent_info.get("score") or 0.0)
                        if verdict is not Verdict.MALICIOUS:
                            verdict = Verdict.MALICIOUS
                            score = max(score, min(0.95, max(_intent_score, 0.9)))
                        _intent_reasons = [
                            str(item.get("reason") or "")
                            for item in (_intent_info.get("findings") or [])
                            if isinstance(item, dict)
                            and str(item.get("role") or "") == "primary"
                            and item.get("reason")
                        ]
                        _intent_detail = "；".join(_intent_reasons[:2]) or "脚本破坏行为组合"
                        reasons.append(
                            f"脚本破坏行为分析: {_intent_detail}"
                            f"（意图分 {_intent_score:.2f}）→ 判定恶意"
                        )
                        for extra in _intent_reasons[:4]:
                            reasons.append(f"脚本意图: {extra}")
                    elif float(sres.score) >= float(_SCRIPT_SUSPICIOUS):
                        detail = "、".join(sres.signals[:4]) or "证据组合"
                        if verdict is Verdict.CLEAN:
                            score = max(score, min(float(sres.score), 0.74))
                            verdict = Verdict.SUSPICIOUS
                            reasons.append(
                                f"脚本检测链: {detail}（评分 {sres.score:.2f}）→ 抬到可疑"
                            )
                        else:
                            reasons.append(f"脚本检测链补充证据: {detail}（评分 {sres.score:.2f}）")
                        for extra in sres.reasons[:2]:
                            reasons.append(f"脚本证据: {extra}")
                    elif float(sres.score) >= 0.0 and sres.signals:
                        # 有低权重线索但未达阈值：保持 clean，不输出误导性升级理由
                        pass
            except Exception as exc:
                reasons.append(f"脚本检测链失败（已跳过）: {exc}")

        # ---- 6.9b 宏病毒检测链（OLE/OOXML/RTF 宏，静态解码 VBA，不运行 Office）----
        macro_info: dict[str, Any] | None = None
        if not factors.get("valid_pe"):
            try:
                from .macro import scan_macro_bytes

                mres = scan_macro_bytes(data, str(label))
                if mres.attempted:
                    macro_info = mres.to_dict()
                    engines["macro"] = round(float(mres.score), 4)
                    if mres.verdict == "malicious":
                        verdict = Verdict.MALICIOUS
                        score = max(score, 0.9)
                        reasons.append(
                            "宏病毒检测: 自动执行入口 + 高危宏 API（"
                            + ", ".join(mres.autoexec[:3]) + " / "
                            + ", ".join(mres.risk[:4]) + "）"
                        )
                    elif mres.verdict == "suspicious":
                        if verdict is Verdict.CLEAN:
                            verdict = Verdict.SUSPICIOUS
                            score = max(score, min(0.74, mres.score))
                        reasons.append(
                            "宏病毒检测: " + ("；".join(mres.reasons[:2]) or "存在宏/内嵌对象")
                            + " → 可疑待复核"
                        )
                    elif mres.verdict == "clean":
                        engines.pop("macro", None)
            except Exception as exc:  # noqa: BLE001
                reasons.append(f"宏检测链失败（已跳过）: {type(exc).__name__}")

        # ---- 6.9c 非 PE 结构化格式链（LNK / RTF / HTML-HTA / OLE 容器 / Base64-PE）----
        # 宏链只覆盖 VBA/XLM；快捷方式、漏洞 RTF、HTA、OLE 内嵌对象和编码 PE
        # 需要独立的“执行链”证据。这里只对非 PE 生效，且解析失败不影响主判定。
        format_info: dict[str, Any] | None = None
        if not factors.get("valid_pe"):
            try:
                from .formats import analyze as format_analyze

                fres = format_analyze(
                    data, str(label),
                    allow_elf=bool(self.config.get("linux_elf.enabled", True)),
                )
                if fres is not None:
                    format_info = fres.to_dict()
                    engines["formats"] = round(float(fres.score), 4)
                    detail = "；".join(fres.reasons[:2]) or "结构化格式证据"
                    if fres.verdict == "malicious":
                        verdict = Verdict.MALICIOUS
                        score = max(score, 0.9)
                        reasons.append(f"格式检测[{fres.kind}]: {detail} → 判恶意")
                    elif verdict is Verdict.CLEAN:
                        verdict = Verdict.SUSPICIOUS
                        score = max(score, min(0.74, float(fres.score)))
                        reasons.append(f"格式检测[{fres.kind}]: {detail} → 可疑待复核")
                    else:
                        reasons.append(f"格式检测[{fres.kind}]补充证据: {detail}")
                    heuristic_hits.append({
                        "kind": f"format_{fres.kind}",
                        "categories": list(fres.signals[:6]),
                        "severity": "strong" if fres.verdict == "malicious" else "weak",
                        "note": detail,
                    })
            except Exception as exc:  # noqa: BLE001
                reasons.append(f"格式检测链失败（已跳过）: {type(exc).__name__}")

        # ---- 6.9d 烛龙 反病毒综合引擎（对象识别 → 核心调度 → HVM/DNA → 清毒建议）----
        cobra_info: dict[str, Any] | None = None
        cobra_enabled = self.cobra is not None and self._layer_enabled("cobra", "cobra.enabled")
        # 感染型 PE 确定性核：不依赖第七引擎是否开启；即使 CLI/普通扫描未加载完整烛龙，
        # 只要字节级确认 PE 感染（入口/导入/TLS 劫持或重定位节载荷变种 A/B/C），就给出恶意结论与清毒建议。
        if factors.get("valid_pe") and not truncated and not cobra_enabled:
            try:
                from ..cobra.pe_infection import inspect_pe_infection

                infection_info = inspect_pe_infection(data)
            except Exception as exc:  # noqa: BLE001
                infection_info = None
                reasons.append(f"PE 感染核失败（已跳过）: {type(exc).__name__}")
            if isinstance(infection_info, dict) and infection_info.get("detected"):
                hook_label = str(infection_info.get("hook_label") or "PE 感染型代码劫持")
                variant = str(infection_info.get("variant") or "")
                variant_label = str(infection_info.get("variant_label") or "")
                repair_mode = str(infection_info.get("repair_mode") or "")
                cleanable = bool(infection_info.get("cleanable"))
                plan = infection_info.get("section_repair") or {}
                if repair_mode == "truncate_reloc_payload":
                    mode_label = "剥离感染载荷并修复宿主" if cleanable else "PE 感染型载荷变种（暂不可安全自动修复）"
                    mode_text = "重定位节尾部载荷扩展，保留合法重定位块前缀"
                    dispatch_detail = (
                        f"{hook_label}，可剥离载荷 {plan.get('truncated_bytes', 0)} 字节"
                        f"（{'可剥离载荷并修复宿主' if cleanable else '检出但需人工复核'}）"
                    )
                    effect_text = f"末节扩展 {plan.get('truncated_bytes', 0)} 字节"
                    clean_target = "剥离病毒代码并修复宿主"
                elif repair_mode == "truncate_rsrc_payload":
                    mode_label = "剥离 .rsrc 尾部载荷并修复宿主" if cleanable else "PE 感染型载荷变种（暂不可安全自动修复）"
                    mode_text = ".rsrc 资源节尾部载荷扩展，按资源目录树边界恢复资源节"
                    dispatch_detail = (
                        f"{hook_label}，可剥离 .rsrc 尾部载荷 "
                        f"{plan.get('payload_removed_bytes', plan.get('truncated_bytes', 0))} 字节"
                        f"（{'可剥离载荷并修复宿主' if cleanable else '检出但需人工复核'}）"
                    )
                    effect_text = (
                        f".rsrc 尾部载荷 "
                        f"{plan.get('payload_removed_bytes', plan.get('truncated_bytes', 0))} 字节"
                    )
                    clean_target = "剥离 .rsrc 载荷并修复宿主"
                elif repair_mode == "remove_appended_rsrc_section":
                    mode_label = "移除追加同名 .rsrc 节并修复宿主" if cleanable else "PE 感染型载荷变种（暂不可安全自动修复）"
                    mode_text = "追加同名可写 .rsrc 节，移除追加节并恢复原节表"
                    dispatch_detail = (
                        f"{hook_label}，可移除追加 .rsrc 节 "
                        f"{plan.get('old_raw_size', plan.get('truncated_bytes', 0))} 字节"
                        f"（{'可移除载荷节并修复宿主' if cleanable else '检出但需人工复核'}）"
                    )
                    effect_text = (
                        f"追加 .rsrc 节 "
                        f"{plan.get('old_raw_size', plan.get('truncated_bytes', 0))} 字节"
                    )
                    clean_target = "移除追加 .rsrc 节并修复宿主"
                else:
                    mode_label = "清除感染代码并修复宿主" if cleanable else "PE 感染型（暂不可安全自动修复）"
                    mode_text = "入口/导入/TLS 被改指病毒代码"
                    dispatch_detail = (
                        f"{hook_label}，末节可恢复 {plan.get('truncated_bytes', 0)} 字节"
                        f"（{'可清除并修复宿主' if cleanable else '检出但需人工复核'}）"
                    )
                    effect_text = f"末节扩展 {plan.get('truncated_bytes', 0)} 字节"
                    clean_target = "剥离病毒代码并修复宿主"
                inf_reasons = [str(x) for x in (infection_info.get("reasons") or [])]
                repair = {
                    "available": cleanable,
                    "strategy": "repair-pe-infection",
                    "label": (mode_label + "（生成副本）") if cleanable else mode_label,
                    "auto_applied": False,
                    "hook_type": str(infection_info.get("hook_type") or ""),
                    "hook_label": hook_label,
                    "variant": variant,
                    "variant_label": variant_label,
                    "repair_mode": repair_mode,
                    "reloc_blocks_preserved": int(plan.get("reloc_blocks") or infection_info.get("reloc_blocks") or 0),
                    "resource_leaves_preserved": int(
                        plan.get("resource_leaves") or infection_info.get("resource_leaves") or 0
                    ),
                    "removed_section_name": str(plan.get("removed_section_name") or ""),
                    "cleanable": cleanable,
                    "section_name": str(plan.get("section_name_after") or ""),
                    "truncated_bytes": int(plan.get("truncated_bytes") or 0),
                    "payload_removed_bytes": int(
                        plan.get("payload_removed_bytes") or plan.get("truncated_bytes") or 0
                    ),
                    "remaining_sections": int(plan.get("remaining_sections") or 0),
                    "reasons": inf_reasons[:6],
                }
                cobra_info = {
                    "engine": "cobra",
                    "display_name": "烛龙",
                    "mode": "infection_core",
                    "object": {"kind": "pe", "label": "PE 可执行文件（感染核）", "confidence": 1.0,
                               "attributes": {"valid_pe": True, "infection_core": True}},
                    "dispatch": [
                        {"core": "infection", "status": "detected", "detail": dispatch_detail},
                        {"core": "repair", "status": "available" if cleanable else "manual_review",
                         "detail": mode_label},
                    ],
                    "cores": {
                        "infection": {
                            "detected": True,
                            "cleanable": cleanable,
                            "family": str(infection_info.get("family") or ""),
                            "hook_type": str(infection_info.get("hook_type") or ""),
                            "hook_label": hook_label,
                            "variant": variant,
                            "variant_label": variant_label,
                            "repair_mode": repair_mode,
                            "architecture": str(infection_info.get("architecture") or ""),
                            "repairs": list(infection_info.get("repairs") or [])[:8],
                            "section_repair": plan,
                            "reasons": inf_reasons[:6],
                        },
                        "repair": repair,
                    },
                    "repair": repair,
                    "verdict": "malicious",
                    "score": 0.93,
                    "reasons": inf_reasons[:8],
                    "elapsed_ms": 0.0,
                }
                engines["cobra"] = 0.93
                verdict = Verdict.MALICIOUS
                score = max(float(score), 0.93)
                reasons.append(
                    f"烛龙感染核: {hook_label}（{mode_text}，{effect_text}；"
                    f"{'可生成' + clean_target + '的副本' if cleanable else '可检出但暂无法安全自动修复'}）"
                )
                for _ir in inf_reasons[:3]:
                    if _ir not in reasons:
                        reasons.append(_ir)
                factors["pe_infection_hook"] = str(infection_info.get("hook_type") or "")
                if variant:
                    factors["pe_infection_variant"] = variant
        if self.cobra is not None and self._layer_enabled("cobra", "cobra.enabled"):
            try:
                cobra_hvm_runner = None
                # 即使 Enzyme 已加载，只要它没有真正跑过 VM 沙盘，烛龙命中强壳/VM
                # 壳门槛时仍可自行调用隔离 HVM；Enzyme 已跑过时下方 analyze 会复用
                # unpacked.vm_unpack，不会重复模拟（实时文件扫描因此始终有 HVM）。
                if factors.get("valid_pe") and bool(self.config.get("unpack.vm_enabled", True)):
                    def cobra_hvm_runner(blob: bytes, hint_text: str) -> dict[str, Any]:
                        seconds = max(0.4, min(float(self.config.get("cobra.hvm_seconds", 1.8)), 4.0))
                        return self._emu_isolated(
                            blob, "vm",
                            {"hint": hint_text, "seconds": seconds,
                             "filename": Path(str(label)).name},
                            seconds + 7.0,
                            cancel_check=cancel_check,
                        )

                if cancel_check is not None and cancel_check():
                    raise ScanCancelled()
                cobra_info = self.cobra.analyze(
                    data, str(label),
                    macro_info=macro_info,
                    format_info=format_info,
                    script_info=script_info,
                    unpacked_info=unpacked_info,
                    hint=str((packer_info or {}).get("name") or ""),
                    hvm_runner=cobra_hvm_runner,
                )
                cobra_score = float(cobra_info.get("score") or 0.0)
                cobra_verdict = str(cobra_info.get("verdict") or "clean")
                engines["cobra"] = round(cobra_score, 4)
                if cobra_verdict == "malicious" and verdict is not Verdict.MALICIOUS:
                    verdict = Verdict.MALICIOUS
                    score = max(score, 0.9)
                elif cobra_verdict == "suspicious" and verdict is Verdict.CLEAN:
                    verdict = Verdict.SUSPICIOUS
                    score = max(score, min(0.74, max(cobra_score, self.config.suspicious_threshold)))
                    if cobra_score < self.config.suspicious_threshold:
                        cobra_info["score"] = round(float(score), 4)
                        engines["cobra"] = round(float(score), 4)
                for _cr in (cobra_info.get("reasons") or [])[:4]:
                    reasons.append(str(_cr))
            except Exception as exc:  # noqa: BLE001
                cobra_info = None
                reasons.append(f"烛龙引擎失败（已跳过）: {type(exc).__name__}: {exc}")

        # ---- 6.11 已签名系统组件 / 本地信任链内核驱动的模型误报豁免 ----
        # 全盘/快速扫描会扫到 System32 下微软/硬件厂商签名的驱动与运行库，以及本机
        # 启用测试签名后安装的驱动：它们的导出名熵高、带调试目录、字符串含内核 API，
        # 树模型常给 0.4~0.9。签名链/可信发布者是可验证证据，在没有 YARA 硬阻断、
        # 现代层确定性恶意证据与烛龙自有恶意证据时，不应仅凭模型分报可疑/恶意。
        if (
            verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)
            and factors.get("valid_pe")
            and not detached
            and not truncated
            and engines.get("yara") != 1.0
            and not (engines.get("hash") is not None and float(engines.get("hash") or 0.0) >= 0.9)
            and not self._modern_deterministic_evidence(modern_info)
            and not self._is_suspicious_path(label)
            and not (
                bool(self.config.get("receptor.raise_verdict", False))
                and float(engines.get("receptor") or 0.0) >= 0.6
            )
            and not (
                isinstance(cobra_info, dict)
                and str(cobra_info.get("native_verdict") or "clean").lower()
                in ("suspicious", "malicious")
            )
        ):
            _sig_e = (modern_info or {}).get("signature") or {}
            _sig_e_status = str(_sig_e.get("status") or "").lower()
            _sig_e_subject = str(_sig_e.get("signer_subject") or "")
            _sig_e_org = str(_sig_e.get("signer_org") or "")
            _trusted_e = False
            try:
                if _sig_e_status == "ok" and signature_trusted(
                    label, _sig_e_subject, self._extra_trusted_publishers
                ):
                    _trusted_e = True
                elif signature_trusted(label, "", self._extra_trusted_publishers):
                    _trusted_e = True
            except Exception:
                _trusted_e = False
            _in_windows_e = False
            try:
                _abs_e = os.path.normcase(os.path.abspath(str(label)))
                _windir_e = os.path.normcase(
                    os.path.abspath(os.environ.get("SystemRoot", r"C:\Windows"))
                )
                _in_windows_e = _abs_e.startswith(_windir_e + os.sep)
            except Exception:
                _in_windows_e = False
            if _trusted_e and _in_windows_e:
                _who_e = _sig_e_subject or _sig_e_org or "Windows 目录签名"
                _prev_v_e, _prev_s_e = verdict.value, float(score)
                verdict = Verdict.CLEAN
                score = 0.0
                reasons.append(
                    "Windows 系统目录内文件且签名可信（"
                    f"{_who_e[:90]}）：无确定性恶意证据 → 按安全处理（系统组件误报豁免）"
                )
                counter_evidence.append({
                    "stage": "trusted_system_component", "action": "downgrade_clean",
                    "reason": "Windows 系统目录 + 可信签名/目录签名 + 无确定性证据",
                    "from_verdict": _prev_v_e, "from_score": round(_prev_s_e, 6),
                    "to_verdict": "clean", "to_score": 0.0,
                    "signer": _who_e[:120],
                })
            elif (
                (str(label).lower().endswith(".sys") or bool(factors.get("is_driver")))
                and _sig_e_status == "ok"
                and not _trusted_e
            ):
                # 仅对内核驱动放开到「本地 WinVerifyTrust 链有效」：本机启用了测试签名时，
                # 自建/测试签名驱动会通过链校验但发布者不在公开厂商名单。仍要求模型置信
                # 未达极端（tree<0.95、cnn<0.8），避免给高分可疑样本放行。
                _chain_e = False
                try:
                    from .trusted_signers import embedded_chain_valid

                    _chain_e = bool(embedded_chain_valid(str(label)))
                except Exception:
                    _chain_e = False
                _tree_e = engines.get("tree")
                _cnn_e = engines.get("cnn")
                if (
                    _chain_e
                    and (_tree_e is None or float(_tree_e) < 0.95)
                    and (_cnn_e is None or float(_cnn_e) < 0.8)
                ):
                    _prev_v_e, _prev_s_e = verdict.value, float(score)
                    verdict = Verdict.CLEAN
                    score = 0.0
                    reasons.append(
                        "内核驱动的嵌入式签名证书链校验通过（"
                        f"{_sig_e_subject[:90]}），且模型置信未达极端、无确定性恶意证据 → 按安全处理"
                    )
                    counter_evidence.append({
                        "stage": "chain_valid_kernel_driver", "action": "downgrade_clean",
                        "reason": "内核驱动 + WinVerifyTrust 链有效 + tree<0.95 + cnn<0.8 + 无确定性证据",
                        "from_verdict": _prev_v_e, "from_score": round(_prev_s_e, 6),
                        "to_verdict": "clean", "to_score": 0.0,
                        "signer": _sig_e_subject[:120],
                    })

        # 截断分析（文件 > scan.max_file_bytes，只看了前 N 字节）：
        # 前缀里的证据不足以支撑「恶意」这种不可逆结论——尤其大体积已签名安装包
        # （实测 283MB WeChatSetup 被截断后树模型给 0.947，误判恶意）。降为可疑，
        # 并明确写出"分析不完整"；只有 YARA 硬阻断或现代层确定性证据能维持恶意。
        if truncated and verdict is Verdict.MALICIOUS:
            evidence = self._deterministic_malicious_evidence(
                score, modern_info,
                malicious_threshold=self.config.malicious_threshold,
                include_fused_score=False,  # 截断场景不能拿融合分自证
            )
            yara_blocked = engines.get("yara") == 1.0
            if not yara_blocked and not evidence:
                analyzed_mb = analyzed_bytes / (1024 * 1024) if analyzed_bytes else 0
                total_mb = size / (1024 * 1024) if size else 0
                verdict = Verdict.SUSPICIOUS
                score = min(score, self.config.malicious_threshold - 0.01)
                reasons.append(
                    f"分析不完整：文件 {total_mb:.0f} MB 超过上限，只分析了前 {analyzed_mb:.0f} MB；"
                    "前缀证据不足以判恶意，降为可疑待复核"
                )

        # ---- 7.5 误报降级（证据型，只降不放）----
        # 已知误报类型（自解压安装器 / WDF 驱动联装器 / 第三方卸载器 / 签名失效但
        # 模型无恶意证据）由 fpguard 给出「最高判到可疑」的建议；它绝不把任何东西
        # 判成安全，也不触碰"模型+规则都指向恶意"的样本。
        if verdict is Verdict.MALICIOUS and self._layer_enabled("fpguard", "fpguard.enabled") and not inner_evidence:
            try:
                from .fpguard import evaluate as fp_evaluate

                fg = fp_evaluate(factors, modern_info, engines, verdict, score, str(label))
                if fg.applied and str(fg.cap or "") == "suspicious":
                    verdict = Verdict.SUSPICIOUS
                    score = min(score, self.config.malicious_threshold - 0.01)
                    reasons.append(f"误报降级[{fg.rule}]: {fg.reason}")
            except Exception as exc:
                reasons.append(f"误报降级失败（已跳过）: {exc}")

        # ---- 7.6 超大已签名安装包：全文件签名有效 + 可信发布者 → 按安全处理 ----
        # 关键点：流式 Authenticode 校验覆盖**整个文件**（不是前缀），所以它是对
        # 「这份文件是不是该发布者签的那份」的完整答案。283MB 微信安装包此前只因为
        # 256MiB 分析上限拿不到签名、被树模型在截断前缀上判恶意，属于最伤的误报。
        # 仍然保留两个护栏：YARA 硬阻断优先；发布者必须命中可信白名单。
        if (
            not detached
            and verdict is not Verdict.CLEAN
            and size >= 100 * 1024 * 1024
            and (modern_info or {}).get("signature_source") == "authstream"
            and engines.get("yara") != 1.0
        ):
            sig = (modern_info or {}).get("signature") or {}
            subject = str(sig.get("signer_subject") or "")
            if (str(sig.get("status")) == "ok"
                    and signature_trusted(label, subject, self._extra_trusted_publishers)):
                reasons.append(
                    f"超大文件（{size/1024/1024:.0f}MB）签名有效且发布者可信："
                    f"{subject[:70]}；按安全处理（模型只看了前缀，签名覆盖整个文件）"
                )
                verdict = Verdict.CLEAN
                score = 0.0
                engines["signed_installer"] = 1.0

        # ---- 7.7 沙箱动态分析（可选外部服务；失败/超时一律 incomplete，不当干净）----
        sandbox_info: dict[str, Any] | None = None
        if (
            not detached
            and self.sandbox_client is not None
            and self._sandbox_healthy
            and _depth == 0
            and not truncated
            and bool(self.config.get("sandbox.enabled", False))
        ):
            run_on = str(self.config.get("sandbox.run_on", "clean")).lower()
            should_run = run_on == "always" or (run_on == "clean" and verdict is Verdict.CLEAN)
            if should_run:
                try:
                    candidate = Path(str(label))
                    if candidate.is_file():
                        sres = self.sandbox_client.analyze_file(candidate, sha256=sha)
                        sandbox_info = sres.to_dict()
                        if sres.completed:
                            engines["sandbox"] = float(sres.score)
                            if sres.score >= self.config.malicious_threshold:
                                if bool(self.config.get("sandbox.allow_malicious", False)):
                                    verdict = Verdict.MALICIOUS
                                    score = max(score, float(sres.score))
                                    reasons.append(
                                        f"沙箱动态分析: 评分 {sres.score:.2f} ≥ 恶意阈值"
                                        "（sandbox.allow_malicious=true）"
                                    )
                                elif bool(self.config.get("sandbox.lift_suspicious", True)):
                                    verdict = Verdict.SUSPICIOUS
                                    score = max(
                                        score,
                                        min(float(sres.score), self.config.malicious_threshold - 0.01),
                                    )
                                    reasons.append(
                                        f"沙箱动态分析: 评分 {sres.score:.2f} → 抬到可疑待复核"
                                        "（沙箱单独不给恶意结论）"
                                    )
                            elif sres.score >= self.config.suspicious_threshold and verdict is Verdict.CLEAN:
                                verdict = Verdict.SUSPICIOUS
                                score = max(score, float(sres.score))
                                reasons.append(f"沙箱动态分析: 评分 {sres.score:.2f} → 可疑")
                            cats = [str(b.get("category")) for b in sres.behaviors[:6] if b.get("category")]
                            if cats:
                                reasons.append("沙箱行为: " + ", ".join(dict.fromkeys(cats)))
                            if sres.dropped_files:
                                reasons.append(f"沙箱观察到 {len(sres.dropped_files)} 个释放文件")
                        elif sres.status == "incomplete":
                            reasons.append(
                                f"沙箱动态分析未完成（{sres.error or '超时'}），不作为干净证据"
                            )
                except Exception as exc:  # 沙箱是可选能力，失败不能影响静态结论
                    reasons.append(f"沙箱动态分析失败（已跳过）: {type(exc).__name__}: {exc}")
            else:
                sandbox_info = {"status": "skipped", "reason": f"run_on={run_on}, verdict={verdict.value}"}

        # ---- 8. 检测命名（Neuron!Enzyme@UPX:Trojan.Generic）----
        detection = ""
        if verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            try:
                packer_family = None
                if packer_info and self.packer_catalog is not None:
                    packer_family = self.packer_catalog.family_for(packer_info.get("name"))
                unpacked_used = bool(unpacked_info) and any(
                    "去壳后" in reason for reason in reasons
                )
                yara_blocked = engines.get("yara") == 1.0
                # 只有 tree/CNN/vision 融合模型自身在附加证据之前就已给出
                # suspicious/malicious，才把告警归到 Neuron；如果模型原本判 clean，
                # 是结构启发式 / kNN / 低精度 YARA / 脚本链等把它抬起来的，
                # 检测名必须显示真正触发的那一层（Motif / Zhulong / Genome），
                # 否则所有 PE 告警都会一律显示成 Neuron，掩盖误报来源。
                model_drove = (
                    model_verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)
                    and (engines.get("tree") is not None or engines.get("cnn") is not None)
                    # 非 PE 的字节 CNN 属于分布外输入，引擎只允许它抬到可疑、不判恶意；
                    # 只有 PE 结构模型或模型自身给出恶意时才算 Neuron 主导，否则会把
                    # LNK/脚本/EICAR 等 Motif/Zhulong 证据全部盖成 Neuron。
                    and (bool(factors.get("valid_pe")) or model_verdict is Verdict.MALICIOUS)
                )
                _motif_chain = False
                if isinstance(format_info, dict) and str(format_info.get("verdict") or "") in (
                    "suspicious", "malicious"
                ):
                    _motif_chain = True
                if isinstance(macro_info, dict) and str(macro_info.get("verdict") or "") in (
                    "suspicious", "malicious"
                ):
                    _motif_chain = True
                if isinstance(script_info, dict):
                    try:
                        from .scripts import SUSPICIOUS_THRESHOLD as _SCRIPT_SUSP_TH

                        _script_susp_th = float(_SCRIPT_SUSP_TH)
                    except Exception:
                        _script_susp_th = 0.45
                    if float(script_info.get("score") or 0.0) >= _script_susp_th:
                        _motif_chain = True
                # 烛龙仅在自有核心（DNA/HVM 内存候选/PE overlay/感染修复，或独立
                # 运行且主导判定的核心）驱动时署名；仅复用主扫描器的宏/脚本/格式
                # 结论时，检测名必须归回 Motif，不能把所有格式告警都显示成 Zhulong。
                cobra_native = False
                if isinstance(cobra_info, dict):
                    if "native_verdict" in cobra_info:
                        cobra_native = str(cobra_info.get("native_verdict") or "").lower() in (
                            "suspicious", "malicious"
                        )
                    else:
                        cobra_native = bool(engines.get("cobra", 0) > 0)
                if yara_blocked:
                    primary = "motif"
                elif model_drove:
                    primary = "neuron"
                elif cobra_native and engines.get("cobra") is not None and engines.get("cobra", 0) > 0:
                    primary = "cobra"
                elif _motif_chain or heuristic_hits or yara_hits or knn_lifted or script_info \
                        or format_info or macro_info:
                    primary = "motif"
                else:
                    primary = "genome"
                texts = [str(h.get("rule", "")) for h in yara_hits]
                texts += [str(x) for x in (factors.get("keywords") or [])]
                texts += [str(h.get("kind", "")) for h in heuristic_hits]
                if isinstance(macro_info, dict):
                    texts += [str(x) for x in (macro_info.get("reasons") or [])[:3]]
                if isinstance(format_info, dict):
                    texts += [str(format_info.get("kind") or "")]
                    texts += [str(x) for x in (format_info.get("reasons") or [])[:2]]
                if isinstance(script_info, dict):
                    texts += [str(x) for x in (script_info.get("signals") or [])[:3]]
                    _si_intent = script_info.get("intent")
                    if isinstance(_si_intent, dict):
                        texts += [str(x) for x in (_si_intent.get("families") or [])[:3]]
                if isinstance(cobra_info, dict) and primary == "cobra":
                    texts += [str(r) for r in (cobra_info.get("reasons") or [])[:4]]
                detection = build_detection_name(
                    primary,
                    via="enzyme" if unpacked_used else None,
                    packer=packer_family,
                    threat_class=classify_threat(texts),
                )
                # HVM 行为沙盒驱动的判定：检测名直接用 HVM:<TYPE>/<Name>.gen 命名，
                # 让报告能看出「这一条是行为链证据判的」而不是静态模型判的。
                if hvm_detection:
                    detection = hvm_detection
                # 意图链判定：用 Intent@muyuer 品牌检测名，标注「语义行为链证据判的」。
                # 只在脚本链本身主导判定（primary == motif）时署名，避免覆盖
                # YARA/模型/行为沙盒的既有检测名。
                _intent_si = script_info.get("intent") if isinstance(script_info, dict) else None
                if (
                    primary == "motif"
                    and isinstance(_intent_si, dict)
                    and str(_intent_si.get("verdict") or "clean") != "clean"
                ):
                    _intent_fams = [
                        str(f) for f in (_intent_si.get("families") or [])[:3] if f
                    ] or ["Generic"]
                    _intent_name = "Intent@muyuer:Trojan." + ".".join(_intent_fams)
                    detection = f"{detection} ({_intent_name})" if str(detection).startswith("Motif:") else _intent_name
            except Exception:
                detection = ""

        if error:
            # 静态分析异常不再输出「无法判定」：
            # - 有效 PE：按可疑处理（保留证据，避免未知样本被放成安全）；
            # - 非 PE / 解析失败：按跳过（安全）处理；但格式链已经拿到明确
            #   执行证据（LNK/RTF/OLE/Base64-PE）时不能被“非 PE”兜底洗掉。
            if factors.get("valid_pe"):
                verdict = Verdict.SUSPICIOUS
                reasons.append(f"静态分析异常，按可疑处理（保留证据）：{error}")
            elif format_info and format_info.get("verdict") in ("malicious", "suspicious"):
                reasons.append(f"静态分析异常，但格式链已拿到证据（保留判定）：{error}")
            else:
                verdict = Verdict.CLEAN
                reasons.append(f"跳过：静态分析异常（非 PE 或解析失败）：{error}")
        return self._finish(
            label, sha, size, verdict, score, engines, reasons, yara_hits, factors, error, started,
            packer=packer_info, unpacked=unpacked_info, heuristics=heuristic_hits, detection=detection,
            neighbors=knn_evidence, modern=modern_info, behavior=behavior_info,
            openset=openset_info, script=script_info, sandbox=sandbox_info,
            cobra=cobra_info,
            truncated=truncated, analyzed_bytes=analyzed_bytes,
            cache_key=None if force_heuristic else cache_key,
            counter_evidence=counter_evidence,
        )

    # ------------------------------------------------------------ 裁决辅助
    # ------------------------------------------------------------ Receptor 隔离
    def _receptor_isolated(
        self, data: bytes, hint: str | None, seconds: float, name: str
    ) -> dict[str, Any] | None:
        """在独立子进程里跑 Receptor；原生崩溃只损失这一条样本的行为证据。

        子进程用 `dreamav receptor-worker` 子命令，而不是 multiprocessing：
        发布包（PyInstaller 冻结）里 spawn 子进程实测会挂起/不回包（引擎日志
        表现为「行为模拟已隔离: timeout」），走 exe 子命令在源码态和冻结态
        行为一致。
        """
        import os
        import tempfile

        from .deep import run_receptor_worker

        fd, path = tempfile.mkstemp(
            prefix="dreamav-receptor-", suffix=".bin", dir=str(self._scan_temp_root())
        )
        os.close(fd)
        try:
            Path(path).write_bytes(data)
            return run_receptor_worker(
                path, seconds, hint=hint, name=name,
                timeout=max(6.0, float(seconds) + 8.0),
            )
        except Exception:
            return None
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    def _inner_installer_platt_params(self) -> tuple[float, float]:
        """安装器桶内层树分 Platt 校准参数（val 拟合；配置/模型文件缺失时用内置同参兜底）。"""
        cached = getattr(self, "_inner_platt_cache", None)
        if cached is not None:
            return cached
        a, b = _INNER_PLATT_FALLBACK
        try:
            raw = str(self.config.get("unpack.installer_inner_calibration") or "").strip()
            p = Path(raw) if raw else (MODELS_DIR / "installer_inner_platt.json")
            if not p.is_absolute():
                p = PROJECT_ROOT / p
                if not p.is_file():
                    p = MODELS_DIR / p.name
            if p.is_file():
                data = json.loads(p.read_text(encoding="utf-8"))
                a = float(data.get("a", a))
                b = float(data.get("b", b))
        except Exception:
            a, b = _INNER_PLATT_FALLBACK
        self._inner_platt_cache = (a, b)
        return self._inner_platt_cache

    def _calibrate_installer_inner_tree(self, raw_tree: float) -> float:
        a, b = self._inner_installer_platt_params()
        x = min(max(float(raw_tree), 1e-5), 1.0 - 1e-5)
        z = a * math.log(x / (1.0 - x)) + b
        z = min(max(z, -60.0), 60.0)
        return 1.0 / (1.0 + math.exp(-z))

    def _joint_inner_aggregate(
        self,
        *,
        outer_score: float,
        outer_verdict: str,
        outer_tree: float | None,
        outer_cnn: float | None,
        items: list[dict[str, Any]],
        installer_ctx: bool,
        outer_signed_ok: bool,
        outer_signed_trusted: bool,
        outer_rule_downgraded: bool = False,
    ) -> dict[str, Any]:
        """内层证据联合聚合（P0）：不再用内层原始分直接替换外层分/判定。

        规则：
        - 安装器桶内层树分先做 Platt 校准（val 拟合），final 取外层分与校准内层分的联合
          （max，一般不降外层；但外层仅阈值边缘恶意且安装器内层校准不支持恶意时封顶可疑）；
        - 单个内层 Malicious：若 CNN 低（<0.5）/ 无签名（外层非可信签名）/ 安装器上下文，
          最高只到 Suspicious；
        - 多个内层 Malicious（>=2 且占比 >=0.20）或单个非安装器强佐证（CNN>=0.5 且外层可信签名）
          才允许 Malicious；
        - 若外层 verdict 已被低 precision YARA 规则降级为 Suspicious（outer_rule_downgraded），
          默认不得把降级结果回抬成 Malicious（非 fast 深拆壳会改变内层分布：InstallShield
          fast 下只有 1 个内层恶意被压住，非 fast 拆出多个内层恶意后曾把 YARA 降级回抬为恶意）；
          例外（第二证据）：内层已扫载荷中 Malicious 占多数（>=50%），且 scored_n>=4、
          malicious_n>=2 时允许回抬为 Malicious，避免把「真恶意安装器 + 安装器上下文规则降级 +
          内层多数恶意」压成 Suspicious，也避免 1/2 之类小样本误放；
        - 内层 Suspicious 仍需 >=2 且占比>=25%（或未签名 >=3 且占比>=15%）才允许抬到可疑。
        """
        scored = [x for x in items if str(x.get("verdict")) in ("malicious", "suspicious", "clean")]
        if not scored:
            return {
                "usable": False, "action": "none", "top": None, "scored_n": 0, "malicious_n": 0,
                "suspicious_n": 0, "malicious_ratio": 0.0, "calibrated_inner": None,
                "effective_inner": None, "joint_score": round(float(outer_score), 6),
                "new_verdict": outer_verdict, "allow_malicious": False,
                "inner_majority_malicious": False,
            }
        # 内存模拟（enzyme vm-memory/generic-memory）一次运行可能产出多份
        # 同一镜像的快照；它们是同一个载荷，不能当作「多个独立内层恶意文件」
        # 用来把外层可疑/干净样本直接抬成恶意。实测 BASS 良性 DLL 外层树 0.522，
        # 2 份内存镜像都被树判 0.99 → 被 multi_mal 抬到 0.9902 成硬误报。
        memory_items = [
            x for x in scored
            if str(x.get("kind") or "").endswith("-memory")
        ]
        if len(memory_items) > 1:
            best_mem = max(memory_items, key=lambda x: float(x.get("score") or 0.0))
            counted = [x for x in scored if not str(x.get("kind") or "").endswith("-memory")]
            counted.append(best_mem)
        else:
            counted = scored
        top = max(counted, key=lambda x: float(x.get("score") or 0.0))
        n = len(counted)
        mal_n = sum(1 for x in counted if str(x.get("verdict")) == "malicious")
        susp_n = sum(1 for x in counted if str(x.get("verdict")) == "suspicious")
        ratio = mal_n / max(1, n)
        top_tree = top.get("tree")
        top_cnn = top.get("cnn")
        top_score = float(top.get("score") or 0.0)
        top_verdict = str(top.get("verdict") or "")
        calibrated = None
        if installer_ctx and top_tree is not None:
            calibrated = self._calibrate_installer_inner_tree(float(top_tree))
        effective = calibrated if calibrated is not None else top_score
        cnn_min = float(self.config.get("unpack.inner_joint_cnn_support", 0.5))
        cnn_low = top_cnn is None or float(top_cnn) < cnn_min
        min_mal = int(self.config.get("unpack.inner_joint_min_mal_count", 2))
        ratio_thr = float(self.config.get("unpack.inner_joint_mal_ratio", 0.20))
        multi_mal = mal_n >= min_mal and ratio >= ratio_thr
        # 规则降级后的「第二证据」：内层多数已扫载荷为恶意（>=50%），且
        # 至少扫描 4 个内层载荷、至少 2 个恶意（避免 1/2=50% 之类的小样本放行）。
        # 区分 InstallShield（非 fast 3/13=23%、fast 4/34=12%，保持可疑）与
        # val 两个真恶意安装器（3/6=50%、2/4=50%，内层多数恶意，允许回抬）。
        repromote_ratio = float(
            self.config.get("unpack.inner_joint_rule_downgrade_repromote_ratio", 0.5)
        )
        repromote_min_scored = int(
            self.config.get("unpack.inner_joint_rule_downgrade_min_scored", 4)
        )
        inner_majority_malicious = bool(
            multi_mal and mal_n >= 2 and n >= repromote_min_scored and ratio >= repromote_ratio
        )
        single_strong = (
            mal_n == 1
            and not installer_ctx
            and not cnn_low
            and bool(outer_signed_trusted)
            # 单个内层恶意只能「确认」本就可疑的外层，不能把外层的干净分单独抬成恶意
            # （实测 val 两个外层 tree=0.002 的良性 third_dll 被单个内层 embedded-pe 0.995
            # 抬到高分段，直接拉低 TPR@FPR0.1% 3.4pp）
            and outer_verdict != "clean"
            and float(outer_score) >= float(self.config.suspicious_threshold)
        )
        # 内层证据只能「确认」外层本就可疑/恶意的样本；外层 clean 时不得靠内层把
        # 整包独立抬成恶意（val 两个 outer tree=0.002 的良性 third_dll 被内嵌 PE
        # 多个 Malicious 抬到 0.995，直接把 TPR@FPR0.1% 拉低约 3.4pp）。
        outer_supports_malicious = (
            outer_verdict != "clean" or float(outer_score) >= float(self.config.suspicious_threshold)
        )
        allow_mal = (
            ((not outer_rule_downgraded) or inner_majority_malicious)
            and (top_verdict == "malicious") and outer_supports_malicious
            and (multi_mal or single_strong)
        )
        allow_susp = (top_verdict == "suspicious") and (
            (susp_n >= 2 and susp_n / max(1, n) >= 0.25)
            or (not outer_signed_trusted and susp_n >= 3 and susp_n / max(1, n) >= 0.15)
        )
        mal_thr = float(self.config.malicious_threshold)
        susp_thr = float(self.config.suspicious_threshold)
        cap_susp = max(susp_thr, mal_thr - 0.01)
        # 安装器上下文下，外层只是阈值边缘的恶意（<0.85）且内层校准并不支持恶意时，
        # 将整包封顶为 Suspicious（QQPinyin 等正常安装器曾被单树 0.78 直接判恶意）。
        weak_installer_outer = (
            outer_verdict == "malicious"
            and installer_ctx
            and outer_tree is not None
            and float(outer_tree) < 0.85
            and float(outer_score) < 0.85
            and not allow_mal
        )
        joint = float(outer_score)
        new_verdict = outer_verdict
        action = "none"
        if top_verdict == "malicious":
            if allow_mal:
                boosted = max(joint, min(1.0, float(effective)))
                if outer_verdict == "malicious" or boosted >= mal_thr:
                    joint = boosted
                    if outer_verdict != "malicious":
                        new_verdict = "malicious"
                    action = "allow_malicious"
                else:
                    # 允许但校准分不足恶意阈值：保持外层；外层干净时最多可疑
                    if outer_verdict == "clean":
                        joint = max(joint, min(float(effective), cap_susp))
                        new_verdict = "suspicious" if joint >= susp_thr else outer_verdict
                    action = "calibrated_below_threshold"
            else:
                # 单个弱内层：最高可疑（不得把外层拉到恶意，也不覆盖外层已有的更高判定）
                capped = min(float(effective), cap_susp)
                if outer_verdict == "malicious" and not weak_installer_outer:
                    action = "keep_outer_malicious"
                else:
                    joint = max(joint, capped)
                    if weak_installer_outer:
                        joint = min(joint, cap_susp)
                        new_verdict = "suspicious"
                    elif outer_verdict == "clean" and joint >= susp_thr:
                        new_verdict = "suspicious"
                    action = "cap_suspicious"
        elif top_verdict == "suspicious":
            if allow_susp:
                joint = max(joint, min(float(effective), cap_susp))
                if outer_verdict == "clean" and joint >= susp_thr:
                    new_verdict = "suspicious"
                action = "allow_suspicious"
            else:
                action = "keep_outer"
        return {
            "usable": True,
            "action": action,
            "top": top,
            "scored_n": n,
            "malicious_n": mal_n,
            "suspicious_n": susp_n,
            "malicious_ratio": round(ratio, 4),
            "calibrated_inner": (None if calibrated is None else round(float(calibrated), 6)),
            "effective_inner": round(float(effective), 6),
            "top_cnn_low": bool(cnn_low),
            "multi_malicious": bool(multi_mal),
            "single_strong": bool(single_strong),
            "allow_malicious": bool(allow_mal),
            "outer_rule_downgraded": bool(outer_rule_downgraded),
            "inner_majority_malicious": bool(inner_majority_malicious),
            "allow_suspicious": bool(allow_susp),
            "outer_tree": outer_tree,
            "outer_cnn": outer_cnn,
            "signed_ok": bool(outer_signed_ok),
            "signed_trusted": bool(outer_signed_trusted),
            "joint_score": round(float(joint), 6),
            "new_verdict": new_verdict,
        }

    def _is_suspicious_path(self, label: str) -> bool:
        """扫描路径是否处于临时/下载/缓存等可疑目录（用于签名安装器封顶的反证条件）。"""
        norm = str(label or "").replace("\\", "/").lower()
        tokens = ("/temp/", "/tmp/", "/downloads/", "/download/", "/cache/", "/recycle",
                  "/appdata/local/temp/", "/windows/temp/")
        if any(tok in norm for tok in tokens):
            return True
        return norm.endswith(("/temp", "/tmp", "/downloads", "/download", "/cache"))

    def _modern_deterministic_evidence(self, modern_info: dict[str, Any] | None) -> str | None:
        """modern 层给出的**确定性**恶意证据（不是「像可疑」这种弱信号）。

        目前只有两类：
        - ``signature.status == 'mismatch'``：Authenticode 摘要与重算不一致（签名后被改过）；
        - 现代层自身判定 malicious 且分数达到恶意阈值（品牌仿冒 + 未签名/伪签名组合等）。
        这些证据不足以单独推翻「文件名像卸载器」之外的降级规则，但足以阻止把
        已知恶意结论压成可疑（见 _deterministic_malicious_evidence）。
        """
        if not modern_info:
            return None
        sig = modern_info.get("signature") or {}
        if str(sig.get("status") or "") == "mismatch":
            return "Authenticode HashMismatch（签名记录的摘要与按规范重算的内容不一致）"
        if str(modern_info.get("verdict") or "") == "malicious":
            mscore = float(modern_info.get("score") or 0.0)
            if mscore >= self.config.malicious_threshold:
                label = modern_info.get("detection") or modern_info.get("category") or "现代样本层确定性规则"
                return f"现代样本层评分 {mscore:.2f}（{label}）"
        return None

    def _deterministic_malicious_evidence(
        self,
        score: float,
        modern_info: dict[str, Any] | None,
        *,
        malicious_threshold: float | None = None,
        include_fused_score: bool = True,
    ) -> str | None:
        """返回「已足以支撑恶意结论」的确定性证据描述；没有则 None。

        用途：YARA「规则命中但模型冲突」的降级不得推翻这类证据——融合分已经
        达到恶意阈值却输出「可疑」，是自相矛盾的裁决（V8 实测缺陷）。

        ``include_fused_score=False`` 用于**截断分析**：此时融合分本身就是
        「只看了前缀」得出的，不能反过来当成"证据"自我证明（否则截断降级永远
        被绕过，实测 283MB WeChatSetup 因此保住了恶意判定）。
        """
        threshold = (
            self.config.malicious_threshold if malicious_threshold is None else float(malicious_threshold)
        )
        if include_fused_score and float(score) >= threshold:
            return f"融合分数 {float(score):.2f} ≥ 恶意阈值 {threshold:.2f}"
        return self._modern_deterministic_evidence(modern_info)

    # ------------------------------------------------------------ 收尾
    def _detect_packer(self, data: bytes, factors: dict[str, Any]) -> dict[str, Any] | None:
        """壳识别：入口点签名 → （仅疑似加壳时）全文件签名 → 节区名启发式。

        性能要点：全文件签名搜索很贵（128KB × 数百条通配签名）。系统 DLL 在
        入口点匹配失败后如果继续全文件扫，单文件会从 ~5ms 涨到几秒。所以只有在
        已经出现「加壳迹象」（高熵节区 / 已知壳节区名）时才做第二阶段。
        """
        hits = []
        try:
            from ..packers.peid import entry_point_offset

            ep = entry_point_offset(data)
            if ep is not None:
                hits = self.peid.match_at(data, ep)
        except Exception:
            hits = []

        hints = list(factors.get("packer_hint_sections") or [])[:5]
        looks_packed = bool(hints) or float(factors.get("section_entropy_max", 0.0) or 0.0) > 7.0

        # 全文件壳签名扫描很贵（纯 Python 逐偏移 × 57 条通配签名，实测 240ms/文件、
        # 最慢 5.8s）。小于 4KB 的文件不可能放下 packer stub，直接跳过；
        # 更大的优化（Aho-Corasick 锚点索引）见 docs/V8_PERF.md §7.1 的补丁建议。
        if not hits and looks_packed and len(data) >= 4096:
            try:
                limit = int(self.config.get("packers.scan_limit_bytes", 131072))
                hits = self.peid.scan(data, limit=limit)
            except Exception:
                hits = []

        if hits:
            best = hits[0]
            return {
                "name": best.name,
                "source": "peid-ep" if best.ep_only else "peid-scan",
                "matches": [h.to_dict() for h in hits[:5]],
                "section_hints": hints,
            }
        if hints:
            return {"name": f"未签名壳（节区 {hints[0]}）", "source": "heuristic", "matches": [], "section_hints": hints}
        return None

    def _structural_reasons(self, factors: dict[str, Any]) -> list[str]:
        """不依赖模型的、可直接讲清楚的结构证据。"""
        out: list[str] = []
        for name in factors.get("high_entropy_sections", [])[:3]:
            out.append(f"节区 {name} 熵值极高（疑似加壳或加密）")
        for name in factors.get("packer_hint_sections", [])[:3]:
            out.append(f"节区名 {name} 命中已知加壳工具特征")
        apis = factors.get("suspicious_apis") or []
        if len(apis) >= 3:
            out.append("导入高危 API: " + "、".join(apis[:6]) + ("等" if len(apis) > 6 else ""))
        elif apis:
            out.append("导入高危 API: " + "、".join(apis[:6]))
        ordinals = int(factors.get("ordinal_imports") or 0)
        imports = int(factors.get("num_imports") or 0)
        if ordinals >= 10 and imports and ordinals / imports >= 0.5:
            out.append(
                f"导入以序号为主（{ordinals}/{imports}）：常见于刻意隐藏 API 名的样本"
            )
        if factors.get("valid_pe") and int(factors.get("num_sections") or 0) == 0:
            out.append("PE 节区数为 0：结构异常，常见于手工构造样本")
        keywords = factors.get("keywords") or []
        if keywords:
            out.append("字符串命中: " + "、".join(keywords[:6]))
        tags = factors.get("behavior_tags") or []
        if tags:
            labels = "、".join(str(tag.get("label") or tag.get("id")) for tag in tags[:3])
            out.append(f"导入组合: {labels}")
        framework_label = str(factors.get("framework_label") or "")
        if framework_label:
            out.append(
                f"开发框架: {framework_label}"
                f"（{factors.get('framework_evidence') or '结构指纹'}；只作路由，不参与定罪）"
            )
        try:
            timestamp = int(factors.get("timestamp") or 0)
            if timestamp > time.time() + 2 * 86400:
                out.append(
                    "PE 时间戳在未来（"
                    + time.strftime("%Y-%m-%d", time.localtime(timestamp))
                    + "）：常见于手工构造/篡改时间戳的样本"
                )
        except (OverflowError, OSError, ValueError):
            pass
        if factors.get("has_overlay") and factors.get("overlay_size", 0) > 4096:
            out.append(f"PE 末尾有 {factors['overlay_size']} 字节附加数据（常见于捆绑载荷）")
        if factors.get("num_imports", 0) == 0 and factors.get("valid_pe"):
            out.append("导入表为空（常见于加壳或手工构造样本）")
        return out

    def _finish(
        self,
        label: str,
        sha: str,
        size: int,
        verdict: Verdict,
        score: float,
        engines: dict[str, float | None],
        reasons: list[str],
        yara_hits: list[dict[str, Any]],
        factors: dict[str, Any],
        error: str | None,
        started: float,
        packer: dict[str, Any] | None = None,
        unpacked: dict[str, Any] | None = None,
        heuristics: list[dict[str, Any]] | None = None,
        detection: str = "",
        neighbors: dict[str, Any] | None = None,
        modern: dict[str, Any] | None = None,
        behavior: dict[str, Any] | None = None,
        openset: dict[str, Any] | None = None,
        script: dict[str, Any] | None = None,
        sandbox: dict[str, Any] | None = None,
        cobra: dict[str, Any] | None = None,
        truncated: bool = False,
        analyzed_bytes: int | None = None,
        counter_evidence: list[dict[str, Any]] | None = None,
        *,
        cache_key: str | tuple[str, str] | None,
    ) -> ScanResult:
        result = ScanResult(
            path=label,
            sha256=sha,
            size=size,
            verdict=verdict,
            score=score,
            engines=engines,
            reasons=[r for r in dict.fromkeys(reasons)],  # 去重保序
            yara_hits=yara_hits,
            factors={k: v for k, v in factors.items() if k in _SAFE_FACTOR_KEYS},
            packer=packer,
            unpacked=unpacked,
            heuristics=heuristics or [],
            detection=detection,
            neighbors=neighbors,
            modern=modern,
            behavior=behavior,
            openset=openset,
            script=script,
            sandbox=sandbox,
            cobra=cobra,
            error=error,
            elapsed_ms=now_ms(started),
            truncated=bool(truncated),
            analyzed_bytes=int(analyzed_bytes if analyzed_bytes is not None else size),
            counter_evidence=list(counter_evidence or []),
        )
        with self._lock:
            if cache_key is not None and self._cache_enabled:
                self._cache[cache_key] = result
                self._cache.move_to_end(cache_key)
                while len(self._cache) > self._cache_size:
                    self._cache.popitem(last=False)
            self.stats["scanned"] += 1
            if verdict is Verdict.MALICIOUS:
                self.stats["malicious"] += 1
            elif verdict is Verdict.SUSPICIOUS:
                self.stats["suspicious"] += 1
            elif verdict is Verdict.CLEAN:
                self.stats["clean"] += 1
            else:
                self.stats["errors"] += 1
        # 只有「决定性判定」才进磁盘缓存（见 cache.should_store），可疑/错误不缓存
        if isinstance(cache_key, str) and self.verdict_cache is not None and self._cache_write:
            try:
                self.verdict_cache.put(result)
            except Exception:  # pragma: no cover - 缓存写入失败不影响判定
                pass
        # 安全事件日志（火绒格式）：只记恶意/可疑，安全文件不刷日志
        if self.security_log is not None and verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            try:
                from ..report.security_log import write_scan_event

                write_scan_event(self.security_log, result)
                self._security_events += 1
                if self._security_events % 20 == 0:
                    self.security_log.flush()
            except Exception:  # pragma: no cover
                pass
        return result

    # ------------------------------------------------------------ 批量
    def scan_paths(
        self,
        paths: Iterable[str | Path],
        workers: int | None = None,
        on_result: Callable[[ScanResult], None] | None = None,
    ) -> Iterator[ScanResult]:
        """并发扫描一批文件，按完成顺序产出结果。"""
        workers = workers or self.config.workers
        pending = [Path(p) for p in paths]
        if not pending:
            return
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futures = {pool.submit(self.scan_file, p): p for p in pending}
            for fut in as_completed(futures):
                try:
                    res = fut.result()
                except Exception as exc:  # 理论上 scan_file 已兜底
                    p = futures[fut]
                    res = ScanResult(str(p), "", 0, Verdict.CLEAN, 0.0,
                                     reasons=[f"跳过：内部异常（{type(exc).__name__}: {exc}）"])
                if on_result:
                    on_result(res)
                yield res

    def walk_entries(
        self,
        root: str | Path,
        recursive: bool | None = None,
        skip_over_bytes: int | None = None,
        stats: dict[str, int] | None = None,
        matcher: object | None = None,
    ) -> Iterator[Any]:
        """快速枚举待扫描文件，返回 ``WalkEntry(path, size, mtime_ns)``。

        使用 ``os.scandir`` 复用目录项自带的元数据，避免每文件多次 stat 和
        Path 分配；同时跳过符号链接与 Windows 目录联接（reparse point）。
        """
        recursive = bool(self.config.get("scan.recursive", True)) if recursive is None else bool(recursive)
        skip = self.config.get("scan.skip_over_bytes") if skip_over_bytes is None else skip_over_bytes
        # 延迟导入，保持引擎模块本身的导入热路径轻量。
        from .walker import iter_files

        return iter_files(
            os.fspath(root),
            recursive=recursive,
            skip_over_bytes=skip,
            stats=stats,
            matcher=matcher,
        )

    def walk(
        self,
        root: str | Path,
        recursive: bool | None = None,
        skip_over_bytes: int | None = None,
    ) -> Iterator[Path]:
        """遍历待扫描文件，跳过超大文件、符号链接与目录联接。

        注意：**不能只看 ``os.path.islink``**。Windows 的目录联接（junction，
        例如 ``AppData\\Local\\Application Data`` → ``AppData\\Local``）在 Python
        里 ``islink()`` 返回 False，``os.walk`` 会照常跟进，结果是无限递归 +
        把同一批文件重复枚举几十遍（实测"快速扫描"卡在「正在枚举文件」）。
        这里统一按 reparse point 属性剪枝。
        """
        for entry in self.walk_entries(root, recursive=recursive, skip_over_bytes=skip_over_bytes):
            yield Path(entry.path)

    # ------------------------------------------------------------ 状态
    def _unpack_worker_status(self) -> dict[str, Any]:
        if not bool(self.config.get("unpack.warm_worker", True)):
            return {"enabled": False, "alive": False, "pid": None,
                    "starts": 0, "requests": 0, "last_error": ""}
        try:
            from ..packers.emu_pool import get_warm_worker

            return {"enabled": True, **get_warm_worker().status()}
        except Exception as exc:  # noqa: BLE001
            return {"enabled": True, "alive": False, "pid": None,
                    "starts": 0, "requests": 0,
                    "last_error": f"{type(exc).__name__}: {exc}"}

    def describe(self) -> dict[str, Any]:
        return {
            "notes": self.load_notes,
            "tree": self.tree is not None,
            "stack": self.stack.describe() if self.stack is not None else None,
            "cnn": self.cnn is not None or self._cnn_present,
            "cnn_loaded": self.cnn is not None,
            "vision": self._vision_wanted and self._vision_weight > 0.0,
            "vision_loaded": self.vision is not None,
            "yara": bool(self.yara and self.yara.available),
            "hashes": self.hashes.describe() if self.hashes else None,
            "intel": self.intel.status() if self.intel is not None else None,
            "cache": self.verdict_cache.describe() if self.verdict_cache is not None else {"enabled": False},
            "signature_trust": signature_cache_stats(),
            "knn": self.knn.describe() if self.knn is not None else None,
            "openset": self.openset.info() if self.openset is not None else None,
            "engines": self.engines_registry.to_list(),
            "engine_summary": self.engines_registry.summary(),
            # 用户可选的引擎开关（GUI/CLI 用它渲染复选框）
            "engine_selection": {
                "enabled": sorted(self.enabled_engines),
                "available": available_engine_keys(),
                "default": default_engine_keys(),
                "explicit": self._engine_selection is not None,
            },
            "sandbox": {
                "enabled": self.sandbox_client is not None,
                "healthy": self._sandbox_healthy,
                "endpoint": getattr(self.sandbox_client, "endpoint", ""),
            },
            "packers": self.packer_catalog.to_dict() if self.packer_catalog else None,
            "unpack_tools": self.unpack_tools or {},
            "unpack_worker": self._unpack_worker_status(),
            "thresholds": {
                "malicious": self.config.malicious_threshold,
                "suspicious": self.config.suspicious_threshold,
            },
            # 大文件口径（V8）：送进分析的上限 / 跳过阈值 / SHA256 口径
            "limits": {
                "max_file_bytes": int(self.config.get("scan.max_file_bytes", 256 * 1024 * 1024)),
                "skip_over_bytes": self.config.get("scan.skip_over_bytes"),
                "sha256_scope": "whole_file",
            },
            "workers": self.config.workers,
            "stats": dict(self.stats),
        }


_SAFE_FACTOR_KEYS = {
    "file_size", "valid_pe", "file_entropy", "num_sections", "num_imports",
    "num_dlls", "num_exports", "num_strings", "has_overlay", "overlay_size",
    "is_dotnet", "is_pe64", "is_signed", "has_debug", "has_tls", "has_resource",
    "pdb_path", "rich_header", "checksum_valid", "suspicious_apis", "keywords",
    "urls", "high_entropy_sections", "packer_hint_sections", "section_entropy_max",
    "sections", "dll_names", "timestamp", "ordinal_imports", "truncated",
    "analyzed_bytes", "behavior_tags", "behavior_tag_ids", "behavior_strong_ids",
    "behavior_score", "framework", "framework_label", "framework_evidence",
    "entry_point", "high_heuristic",
}
