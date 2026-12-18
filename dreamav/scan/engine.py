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
import math
import os
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Sequence

import numpy as np

from ..config import CACHE_DIR, EXTERNAL_RULE_DIRS, PROJECT_ROOT, RULES_DIR, Config, load_config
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
from .trusted_signers import cache_stats as signature_cache_stats
from .trusted_signers import is_trusted_publisher as _name_trusted
from .trusted_signers import signature_trusted
from .verdict import ScanResult, Verdict, decide, now_ms

_log = __import__("logging").getLogger("dreamav.engine")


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
    """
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
        cache_size: int = 4096,
    ) -> None:
        self.config = config or load_config()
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
        self.enabled_engines: set[str] = set(selection or ())
        self.sandbox_client: Any = None
        self._sandbox_healthy = False

        self.tree: TreeModel | None = None
        self.tree_aux: TreeModel | None = None  # 可选的第二棵树（新样本档），按阈值取 max
        self.stack: Any = None  # 二级 stack 融合（5 棵 LightGBM 基树 + logistic）
        self.cnn: Any = None  # MalConvModel，延迟导入避免强制依赖 torch
        self.vision: Any = None  # VisionDetector（Bitremal 多模态），同样延迟导入
        self._vision_bias: float = 0.0
        self.knn: Any = None  # 检索增强索引（NeighborIndex），只读
        self.openset: Any = None  # 开集门控（OpenSetGate），只读
        self.yara: YaraEngine | None = None
        self.hashes: HashFilter | None = None
        self.peid: Any = None          # PeidMatcher
        self.enzyme: Any = None        # EnzymeEngine
        self.packer_catalog: Any = None
        self.engines_registry = EngineRegistry()

        self.load_notes: list[str] = []
        self._cache: OrderedDict[str | tuple[str, str], ScanResult] = OrderedDict()
        self._cache_size = max(16, cache_size)
        self._lock = threading.Lock()
        self._vision_lock = threading.Lock()
        self._vision_wanted = False
        self._vision_failed = False
        self.stats: dict[str, int] = {"scanned": 0, "malicious": 0, "suspicious": 0, "clean": 0, "errors": 0, "cached": 0}
        self.verdict_cache: Any = None  # 磁盘缓存（内容寻址 + 命名空间 + HMAC 链）
        self._cache_write = True
        self._security_events = 0
        self._init_knn()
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
        receptor_note = "指令级行为模拟（unicorn，仅灰区/强壳样本执行，不真执行）"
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
            {"deps": ["unicorn", "capstone"], "gate": "gray_zone_or_strong_packer"},
            note=receptor_note,
            status="ready" if receptor_ready else "unavailable",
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
        for path in glob.glob(os.path.join(tempfile.gettempdir(), "dreamav-receptor-*")):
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
            from .cache import VerdictCache, namespace_for

            cfg = self.config
            cache_path = Path(str(cfg.get("cache.path", "verdicts.jsonl")))
            if not cache_path.is_absolute():
                cache_path = CACHE_DIR / cache_path
            rules_dirs = list(EXTERNAL_RULE_DIRS) + [PROJECT_ROOT / "data" / "rules"]
            model_paths = [p for p in (cfg.tree_model_path, cfg.cnn_model_path, cfg.get("vision.model") and (PROJECT_ROOT / "data" / "models" / str(cfg.get("vision.model"))), cfg.tree_aux_model_path) if p is not None]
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
            ns = namespace_for(
                cfg,
                models=model_paths,
                rules_dirs=rules_dirs,
            )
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

    def _init_knn(self) -> None:
        """加载检索增强索引（kNN 证据）。只读语料派生物，缺失时静默降级。"""
        if not self._layer_enabled("knn", "knn.enabled"):
            return
        try:
            from .neighbors import load_index

            self.knn = load_index()
            info = self.knn.describe()
            self.load_notes.append(
                f"检索增强：{info['count']} 个已知样本 / PCA {info['pca_dim']} 维"
                f"（解释方差 {info['explained_variance']}）"
            )
        except FileNotFoundError:
            self.load_notes.append("检索增强未加载: 索引不存在（运行 tools/build_knn_index.py）")
        except Exception as exc:
            self.knn = None
            self.load_notes.append(f"检索增强未加载: {type(exc).__name__}: {exc}")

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
            backend = "ONNX" if getattr(self.openset, "_onnx", None) is not None else "torch"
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

    def _emu_isolated(self, data: bytes, mode: str, options: dict[str, Any], timeout: float) -> dict[str, Any]:
        """在独立子进程里跑 Enzyme/VM 解包；unicorn 原生崩溃只影响这一条样本。

        优先复用常驻 worker（``unpack.warm_worker=true``）；常驻进程崩溃/超时
        仍回退到一次性的 spawn 路径。安全边界不变：原生崩溃只丢本次拆解结果。
        """
        import multiprocessing as mp
        import os
        import tempfile
        import time as _time

        from ..packers.emu_worker import run_worker

        fd, path = tempfile.mkstemp(prefix="dreamav-emu-", suffix=".bin")
        os.close(fd)
        proc = None
        parent = None
        try:
            Path(path).write_bytes(data)
            payload_options = dict(options)
            payload_options["mode"] = mode
            payload: dict[str, Any] | None = None

            # 常驻 worker：连续壳样本省掉每次 spawn + import 模型的开销。
            if bool(self.config.get("unpack.warm_worker", True)):
                try:
                    from ..packers.emu_pool import get_warm_worker

                    payload = get_warm_worker().request(path, payload_options, timeout)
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
            self.load_notes.append(
                f"视觉分支已加载（Bitremal，验证阈值 {thr:.5f} → 校准 {math.exp(self._vision_bias):.1f}× logit 平移）"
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

    def reload_hashes(self) -> dict[str, int]:
        """Reload trust hashes after a GUI trust add/remove without restarting."""
        before = (len(self.hashes.blacklist), len(self.hashes.whitelist)) if self.hashes else (0, 0)
        self._load_hashes()
        after = (len(self.hashes.blacklist), len(self.hashes.whitelist)) if self.hashes else (0, 0)
        # 不无限追加 load_notes：只保留最后一条名单状态
        self.load_notes = [note for note in self.load_notes
                           if not note.startswith("哈希名单") and not note.startswith("哈希名单加载失败")]
        self.load_notes.append(f"哈希名单: 黑 {after[0]} / 白 {after[1]}")
        return {"before_black": before[0], "before_white": before[1],
                "black": after[0], "white": after[1]}

    def _load_yara(self) -> None:
        dirs: list[Path] = list(EXTERNAL_RULE_DIRS)
        # 必须用 config 的 RULES_DIR（DREAMAV_ROOT 解析）：冻结包里 __file__ 在
        # _internal 下，按文件位置拼路径会指向已被 build.ps1 移走的目录。
        local = RULES_DIR
        if local.exists():
            dirs.append(local)
        engine = YaraEngine(dirs, enabled=True)
        count = engine.load()
        if engine.available:
            self.yara = engine
            self.load_notes.append(f"YARA 已加载 {count} 个规则文件")
        else:
            self.load_notes.append("YARA 未启用: " + "; ".join(engine.load_errors[:2]))

    # ------------------------------------------------------------ 壳识别 / 拆解
    def _load_packers(self, use_packers: bool, use_enzyme: bool) -> None:
        if use_packers:
            try:
                from ..packers.catalog import PackerCatalog
                from ..packers.peid import PACKER_NAME_PATTERN, PeidMatcher

                db = PROJECT_ROOT / str(self.config.get("packers.peid_db", "data/rules/peid/userdb.txt"))
                self.peid = PeidMatcher(db_path=db, name_filter=PACKER_NAME_PATTERN)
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
                    temp_dir=CACHE_DIR / "enzyme",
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

    # ------------------------------------------------------------ 扫描
    def scan_file(self, path: str | Path) -> ScanResult:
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
            data, label=str(p), size_hint=size, sha256=sha, truncated=truncated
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
    ) -> ScanResult:
        """扫描一段字节。

        ``sha256``：调用方已知的**真实整文件**哈希（文件被截断时必须传，否则缓存的
        哈希只是前缀摘要）。不传则对 ``data`` 计算。
        ``truncated``：``data`` 只是文件前 N 字节。``size_hint`` 大于 ``len(data)``
        时也会自动推断为截断，避免调用方忘记传。
        ``detached``：label 只用于报告和名称启发式，不作为可重新打开的磁盘路径。
        """
        started = time.perf_counter()
        sha = sha256 or hashlib.sha256(data).hexdigest()
        cache_key = (sha, label) if detached else sha
        size = size_hint if size_hint is not None else len(data)
        truncated = bool(truncated or int(size) > len(data))
        analyzed_bytes = len(data)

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
                    label, sha, size, Verdict.MALICIOUS, 1.0, {"hash": 1.0},
                    ["SHA256 命中黑名单（已知恶意样本）"], [], {}, None, started,
                    truncated=truncated, analyzed_bytes=analyzed_bytes, cache_key=None,
                )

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
        if not detached and self.verdict_cache is not None:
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
        if self._vision_wanted and len(data) > 0 and self._vision_weight > 0:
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
        )
        score = outcome.score
        if outcome.short_circuit:
            reasons.append(f"{outcome.note}（短路）")
        if outcome.note and not outcome.short_circuit:
            reasons.append(outcome.note)

        verdict = decide(score, self.config.malicious_threshold, self.config.suspicious_threshold)

        # ---- 6.4 检索增强证据（kNN）：最像的 K 个已知样本 ----
        # 只在「结构模型判清白」时提分，方向单调（只能抬到可疑，不能把可疑降成安全），
        # 所以恶意软件没法把它当白名单用。实测留出家族检出 93.46% → 94.55%，误报不增。
        knn_evidence: dict[str, Any] | None = None
        if self._layer_enabled("knn") and self.knn is not None and factors.get("valid_pe") \
                and not truncated and _pe_has_executable_section(factors):
            try:
                ev = self.knn.query(feature_vec)
                knn_evidence = ev.to_dict()
                engines["knn"] = ev.mal_ratio
                min_ratio = float(self.config.get("knn.min_ratio", 0.8))
                min_sim = float(self.config.get("knn.min_similarity", 0.6))
                if verdict is Verdict.CLEAN and ev.mal_ratio >= min_ratio and ev.top_similarity >= min_sim:
                    score = max(score, self.config.suspicious_threshold)
                    verdict = Verdict.SUSPICIOUS
                    fams = "、".join(list(dict.fromkeys(ev.neighbor_families))[:3])[:60]
                    reasons.append(
                        f"检索证据：最像的 {ev.k} 个已知样本中 {ev.mal_ratio:.0%} 为恶意"
                        f"（最相似 {ev.top_similarity:.2f}；{fams}），抬到可疑"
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
                )
                openset_info = shadow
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
            is_review = verdict is Verdict.SUSPICIOUS and score < self.config.malicious_threshold
            if not (is_strong or is_review):
                # 不静默跳过：UI/报告必须能看见“云镜为什么没跑”。
                behavior_info = {
                    "status": "skipped", "emulated": False,
                    "reason": "非灰区且非强壳；Receptor 只在可疑复核/强壳样本上运行",
                    "tree_score": tree_score, "verdict": verdict.value,
                    "gate": "suspicious_or_strong_packer",
                }
            if is_strong or is_review:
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
                        if r_score >= float(self.config.get("receptor.raise_threshold", 0.6)) and verdict is Verdict.CLEAN:
                            score = max(score, self.config.suspicious_threshold)
                            verdict = Verdict.SUSPICIOUS
                            cats = "、".join((payload.get("active_categories") or [])[:4]) or "行为"
                            reasons.append(f"行为模拟: {cats}（评分 {r_score:.2f}）→ 抬到可疑")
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
                model_max = max(tree_s, cnn_s, vision_s)
                # 「模型未反对」不能只用 max(tree, cnn)：树的高分可能来自 PDB/
                # checksum/header 捷径，而 CNN 接近 0。实测 app-builder/7za 这类
                # 官方工具就是 tree 0.86~0.96 + cnn 0.000~0.166，YARA 直接写 1.0。
                # 现在要求：PE 上树高时必须有一个字节/视觉模型提供支持，或 CNN
                # 自己就达到阈值；非 PE 不靠 Windows 模型硬阻断。
                byte_support = cnn_s >= 0.2 or vision_s >= 0.5
                model_agrees = bool(factors.get("valid_pe")) and (
                    (tree_s >= block_floor and byte_support) or cnn_s >= block_floor
                )
                # 但降级不能把「已有确定性证据」的恶意结论压成可疑，否则会出现
                # 「分数 1.0、判定却只是可疑」这种自相矛盾的裁决（V8 实测到的缺陷）：
                # 117MB DingTalk 篡改样本被 modern 层 HashMismatch 抬到 1.0 后，
                # 只因树/CNN 分数是 0.09 就被这里降成 SUSPICIOUS。
                evidence = self._deterministic_malicious_evidence(
                    score, modern_info, malicious_threshold=self.config.malicious_threshold
                )
                # 本地高置信「链条断点」规则可显式声明不要求模型共识：
                # 例如已经拿到完整 DoH 配置、导出桩和宿主侧载链的 campaign 规则。
                # 这是规则作者显式 opt-in，外部规则默认仍走模型共识降级。
                bypass_model = bool(
                    getattr(best, "meta", {}).get("dreamav_bypass_model_agreement", False)
                )
                if (not model_agrees and not bypass_model
                        and bool(self.config.get("yara.require_model_agreement", True))):
                    if evidence:
                        # 保留当前（恶意）判定与分数，不冒充「YARA 硬阻断」的权威
                        engines["yara"] = None
                        reasons.append(
                            f"规则命中但无模型共识（tree={tree_s:.3f} cnn={cnn_s:.3f} "
                            f"vision={vision_s:.3f}，规则 {yara_hits[0].get('rule')}），"
                            f"但已有确定性恶意证据：{evidence}；维持当前判定，不做降级"
                        )
                    else:
                        verdict = Verdict.SUSPICIOUS
                        score = max(score, self.config.suspicious_threshold)
                        engines["yara"] = None
                        yara_downgraded = True
                        reasons.append(
                            f"规则命中但无模型共识（tree={tree_s:.3f} cnn={cnn_s:.3f} "
                            f"vision={vision_s:.3f}，规则 {yara_hits[0].get('rule')}），"
                            "降级为可疑待复核"
                        )
                else:
                    engines["yara"] = 1.0
                    score = 1.0
                    verdict = Verdict.MALICIOUS
                    if bypass_model and not model_agrees:
                        reasons.append(
                            f"YARA 本地高置信规则 {yara_hits[0].get('rule')} "
                            "显式允许绕过模型共识，直接判恶意"
                        )
                    else:
                        reasons.append("YARA 高危规则命中（模型未反对），直接判恶意")

        # ---- 6.6 Enzyme：识别到壳 / 安装包就尝试拆出来再扫一遍 ----
        enzyme_overrode = False
        unpacked_info: dict[str, Any] | None = None
        installer_hit = False
        inner_evidence = False
        inner_best = None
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
            # 安装包/容器即使已被判恶意也要拆：里面往往还有载荷，报告要看得见。
            should_unpack = (
                packed_evidence or high_entropy or installer_hit or bool(container_hit)
            ) and (
                verdict is not Verdict.MALICIOUS or installer_hit or bool(container_hit)
            )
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
                        "temp_dir": str(CACHE_DIR / "enzyme"),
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
                        "fusion.cnn_skip_below_tree", "fusion.escalation_min_tree",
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
                    )
                    if payload.get("error"):
                        # unicorn 层（generic/extra）崩了就退到静态层重试一次：
                        # UPX / ZIP / 7z / 安装包解析不跑指令模拟，仍有机会拿到载荷。
                        fallback = dict(emu_options)
                        fallback.update({"enable_generic": False, "enable_extra": False, "allow_generic": False})
                        payload = self._emu_isolated(
                            data, "enzyme", fallback,
                            enzyme_timeout,
                        )
                        if not payload.get("error"):
                            payload.setdefault("report", {})
                            payload["report"]["emulation_fallback"] = "generic/extra 子进程崩溃，已退回静态拆解"
                    if payload.get("error"):
                        raise RuntimeError(f"拆解子进程: {payload['error']}")
                    report_candidates = payload.get("_candidates", [])
                    best: ScanResult | None = None
                    best_kind = ""
                    for candidate in report_candidates:
                        inner = self.scan_bytes(
                            candidate.data,
                            label=f"{label}!{candidate.kind}",
                            _depth=_depth + 1,
                            truncated=bool(getattr(candidate, "truncated", False)),
                            detached=True,
                        )
                        if best is None or inner.score > best.score:
                            best, best_kind = inner, candidate.kind
                    inner_scan = payload.get("inner_scan") or []
                    inner_best = best
                    unpacked_info = payload.get("report") or {}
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
                        from types import SimpleNamespace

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
                            # 内层证据优先：取比外层更高的分（恶意脚本/载荷都算）
                            # 单个内层 Suspicious 不得抬升整包（正常安装器常有一个组件被判可疑），
                            # 需 >=2 个 Suspicious 或内层 Malicious 才允许覆盖。
                            inner_suspicious_n = int(pe_hist.get("suspicious", 0)) + int(
                                script_hist.get("suspicious", 0))
                            inner_scored_n = max(1, len(pool))
                            inner_susp_ratio = inner_suspicious_n / inner_scored_n
                            try:
                                outer_signed = str(
                                    ((modern_info or {}).get("signature") or {}).get("status") or ""
                                ).lower() == "ok"
                            except Exception:
                                outer_signed = False
                            # 联合判断（数量 + 比例 + 外层签名）：单个 Suspicious 不抬整包；
                            # 2 个及以上且占已扫内层比例 >=25% 才采信；未签名包 3 个及以上也采信。
                            # 外层有有效签名时更保守（签名安装器里的少量可疑更可能是打包噪声）。
                            inner_lift_ok = inner_verdict is Verdict.MALICIOUS or (
                                inner_verdict is Verdict.SUSPICIOUS
                                and (
                                    (inner_suspicious_n >= 2 and inner_susp_ratio >= 0.25)
                                    or (not outer_signed and inner_suspicious_n >= 3
                                        and inner_susp_ratio >= 0.15)
                                )
                            )
                            if inner_lift_ok and inner_best.score > score:
                                enzyme_overrode = True
                                inner_evidence = True
                                score = inner_best.score
                                verdict = inner_verdict
                                engines["installer_inner"] = inner_best.score
                                if top.get("tree") is not None:
                                    engines["tree"] = float(top["tree"])
                                if top.get("cnn") is not None:
                                    engines["cnn"] = float(top["cnn"])
                                reasons.insert(
                                    0, f"安装包内层{'代码' if inner_best.kind == 'script' else '载荷'}判定"
                                       f"（{inner_best.name}）")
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
                        if worth_vm and looks_like_strong_packer(data, hint):
                            vm_seconds = float(self.config.get("unpack.vm_seconds", 2.0))
                            vm_payload = self._emu_isolated(
                                data,
                                "vm",
                                {"hint": hint, "seconds": vm_seconds, "filename": Path(str(label)).name},
                                vm_seconds + 8.0,
                            )
                            if vm_payload.get("error"):
                                raise RuntimeError(f"VM 子进程: {vm_payload['error']}")
                            vm_candidates = vm_payload.get("_candidates", [])
                            vm_info = []
                            for cand in vm_candidates:
                                inner = self.scan_bytes(
                                    cand.data,
                                    label=f"{label}!vm-memory",
                                    _depth=_depth + 1,
                                    detached=True,
                                )
                                vm_info.append({"kind": cand.kind, "note": cand.note, "size": len(cand.data)})
                                if best is None or inner.score > best.score:
                                    best, best_kind = inner, "vm-memory"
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
                    if best is not None and best.score > score:
                        margin = float(self.config.get("unpack.malicious_margin", 0.05))
                        near_threshold = (
                            best.verdict is Verdict.MALICIOUS
                            and best.score < self.config.malicious_threshold + margin
                        )
                        if near_threshold:
                            # 阈值 margin 内需要第二证据：去壳结果单独不能把外层判成恶意
                            enzyme_overrode = True
                            score = max(score, min(best.score, self.config.suspicious_threshold))
                            if verdict is Verdict.CLEAN:
                                verdict = Verdict.SUSPICIOUS
                            engines = dict(best.engines)
                            reasons = [
                                f"去壳后判定（{best_kind}，{best.score:.3f} 距阈值 "
                                f"{self.config.malicious_threshold:.2f} 不足 {margin:.2f}，需第二证据 → 按可疑处理）"
                            ] + list(best.reasons)
                        else:
                            enzyme_overrode = True
                            score = best.score
                            verdict = best.verdict
                            engines = dict(best.engines)
                            reasons = [f"去壳后判定（{best_kind}）"] + list(best.reasons)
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
            and inner_best.verdict is not Verdict.MALICIOUS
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
            # enzyme_overrode 表示「内层判定压过外壳」。若安装包有可信签名、内层只是
            # 低分可疑（<0.7）而非恶意，仍允许 §6.7 用「完整拆开 + 内层无恶意」判安全；
            # 否则正常 Inno/NSIS 安装器（火绒 sysdiag、带插件的正规安装包）会被内层
            # 一个 0.5x 的 DLL 拖成可疑。恶意内层（>=0.7 或 verdict=malicious）不放行。
            override_ok = (not enzyme_overrode) or (
                inner_best is not None
                and inner_best.verdict is Verdict.SUSPICIOUS
                and float(inner_best.score or 0.0) < float(self.config.malicious_threshold)
            )
            if complete and not evidence and not hash_blocked and not script_flagged and override_ok:
                inner_suspicious = inner_best.verdict is Verdict.SUSPICIOUS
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
                    verdict = Verdict.CLEAN
                    score = 0.0
                    reasons.append(base_reason + "外壳的加壳/覆盖层结构分不单独定罪 → 按安全处理")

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
            if _UNINSTALLER_RE.match(_base) and not signed_evidence:
                reasons.append(
                    f"已签名的卸载程序 {_base}：结构与自解压器相似，降级为可疑待复核"
                )
                verdict = Verdict.SUSPICIOUS
                score = min(score, self.config.malicious_threshold - 0.01)

        # ---- 6.8 安装器上下文封顶：有效签名的安装器、且内层无 Malware → 整包最高可疑 ----
        # 安装器外壳结构分高是常态（自解压 + 覆盖层 + 提权 API）。有有效签名、内层
        # 也扫过且没有恶意载荷时，不凭外壳分判恶意；保留可疑让人能看见，但不自动定罪。
        if (
            verdict is Verdict.MALICIOUS
            and installer_hit
            and not detached
            and str(((modern_info or {}).get("signature") or {}).get("status") or "").lower() == "ok"
            and not engines.get("yara")
            and not (engines.get("hash") is not None and float(engines.get("hash") or 0.0) >= 0.9)
            and not self._modern_deterministic_evidence(modern_info)
        ):
            _inner_items = (unpacked_info or {}).get("inner_scan") or []
            inner_has_malware = any(
                str(item.get("verdict") or "").lower() == "malicious" for item in _inner_items
            ) or (inner_best is not None and inner_best.verdict is Verdict.MALICIOUS)
            if not inner_has_malware:
                reasons.append(
                    "安装器上下文：外壳有有效数字签名、内层未发现恶意载荷 → 整包最高判可疑待复核"
                )
                verdict = Verdict.SUSPICIOUS
                score = min(score, self.config.malicious_threshold - 0.01)

        # 结构线索（如 DLL 劫持）不硬判恶意，但高置信线索可以抬到「可疑」。
        # 单条弱线索（节区异常、WE 节区、TLS 无导入、带签名同名 DLL）只展示，
        # 不单独改变判定；两条独立弱线索才允许抬到可疑。这样减少“一条结构特征
        # 就报可疑”的高启发误报，同时保留组合证据的召回。
        if heuristic_hits and verdict is Verdict.CLEAN:
            if _heuristic_lift_allowed(heuristic_hits):
                verdict = Verdict.SUSPICIOUS
                score = max(score, self.config.suspicious_threshold)
            else:
                reasons.append(
                    "结构线索仅作参考：单条弱线索不足以抬到可疑（未改变判定）"
                )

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
                    if float(sres.score) >= float(_SCRIPT_SUSPICIOUS):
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
                if yara_blocked:
                    primary = "motif"
                elif engines.get("tree") is not None or engines.get("cnn") is not None:
                    primary = "neuron"
                elif heuristic_hits:
                    primary = "motif"
                else:
                    primary = "genome"
                texts = [str(h.get("rule", "")) for h in yara_hits]
                texts += [str(x) for x in (factors.get("keywords") or [])]
                texts += [str(h.get("kind", "")) for h in heuristic_hits]
                detection = build_detection_name(
                    primary,
                    via="enzyme" if unpacked_used else None,
                    packer=packer_family,
                    threat_class=classify_threat(texts),
                )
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
            truncated=truncated, analyzed_bytes=analyzed_bytes, cache_key=cache_key,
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

        fd, path = tempfile.mkstemp(prefix="dreamav-receptor-", suffix=".bin")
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
        truncated: bool = False,
        analyzed_bytes: int | None = None,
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
            error=error,
            elapsed_ms=now_ms(started),
            truncated=bool(truncated),
            analyzed_bytes=int(analyzed_bytes if analyzed_bytes is not None else size),
        )
        with self._lock:
            if cache_key is not None:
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
        root = Path(root)
        recursive = bool(self.config.get("scan.recursive", True)) if recursive is None else recursive
        skip = self.config.get("scan.skip_over_bytes") if skip_over_bytes is None else skip_over_bytes
        if root.is_file():
            yield root
            return
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d for d in dirnames if not _is_link_or_reparse(os.path.join(dirpath, d))
            ]
            for name in filenames:
                p = Path(dirpath) / name
                try:
                    if _is_link_or_reparse(p):
                        continue
                    if skip is not None and p.stat().st_size > int(skip):
                        continue
                except OSError:
                    continue
                yield p
            if not recursive:
                break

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
    "entry_point",
}
