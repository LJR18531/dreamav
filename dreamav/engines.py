"""引擎注册表：按 Lossta Sentry 的六引擎命名组织现有能力。

| 引擎 | 定位 | 本项目实现 |
|------|------|-----------|
| deepsea | 静态特征模型 | 1653 维 PE 特征提取（`features/pe_features.py`） |
| 天眼 | 静态机器学习引擎 | LightGBM 树模型 + 字节 CNN（`models/`） |
| 禹启 | 静态语义启发模型 | YARA 规则 + 结构启发式（`rules/`、`scan/heuristics.py`） |
| 盘古 | 静态仿真拆解引擎 | 壳识别 + 容器解析 + UPX 去壳 + 嵌套 PE（`packers/`） |
| 烛鉴 | 哈希与指纹扫描引擎 | DreamAV 自有格式：SHA-256 黑白名单 + Fingerprint Pack v1（h1/h2 流指纹）+ 情报库（`rules/hashes.py`、`intel/`） |
| 云镜 | 动态行为防护引擎 | unicorn+capstone 纯指令级行为模拟（不真执行；所有判定来自模拟期行为） |
| 烛龙 | 反病毒综合引擎 | 对象类型识别 + 核心调度 + HVM 虚拟脱壳 + 自适应 DNA + 宏/感染型清除（内部 key/模块名兼容 `cobra`） |
| 天宫 | 云鉴定引擎 | **按需求不接入云端** |

内部 key（genome/neuron/motif/enzyme/receptor/zerosta）与检测名格式
``Neuron!Enzyme@UPX:Trojan.Generic`` 保持不变（机器可读协议），
界面与报告展示层用上面的中文/品牌名。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class EngineInfo:
    key: str
    display: str
    role: str
    status: str = "ready"          # ready / partial / unavailable / disabled
    note: str = ""
    loaded: bool = False
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "display": self.display,
            "role": self.role,
            "status": self.status,
            "note": self.note,
            "loaded": self.loaded,
            "detail": self.detail,
        }


ENGINE_ORDER = ("hashes", "genome", "neuron", "motif", "enzyme", "receptor", "cobra", "zerosta")

DEFAULT_ENGINES: dict[str, EngineInfo] = {
    "hashes": EngineInfo(
        "hashes", "烛鉴", "哈希与指纹扫描引擎",
        note="DreamAV 自有格式：SHA-256 黑白名单 + Fingerprint Pack v1（h1/h2 流指纹）+ 本地情报库",
    ),
    "genome": EngineInfo("genome", "deepsea", "静态特征模型", note="1653 维 PE 特征"),
    "neuron": EngineInfo("neuron", "天眼", "静态机器学习引擎", note="LightGBM 树模型 + 字节 CNN"),
    "motif": EngineInfo("motif", "禹启", "静态语义启发模型", note="YARA 规则 + 结构启发式"),
    "enzyme": EngineInfo("enzyme", "盘古", "静态仿真拆解引擎", note="壳识别 / 容器解析 / 去壳"),
    "receptor": EngineInfo(
        "receptor", "云镜", "动态行为防护引擎",
        note="纯指令级行为模拟（unicorn，样本指令在模拟 CPU 上执行，不真执行；判定只来自模拟期行为）",
    ),
    "cobra": EngineInfo(
        "cobra", "烛龙", "反病毒综合引擎",
        note="对象类型识别 + 核心调度 + HVM 虚拟脱壳 + 自适应病毒 DNA + 宏/感染型清除副本",
    ),
    "zerosta": EngineInfo(
        "zerosta", "天宫", "云鉴定引擎", status="disabled",
        note="按需求不接入云端",
    ),
}


class EngineRegistry:
    """记录每个引擎是否真的加载成功，避免"界面上有但实际没跑"。"""

    def __init__(self) -> None:
        self.engines: dict[str, EngineInfo] = {k: EngineInfo(**vars(v)) for k, v in DEFAULT_ENGINES.items()}

    def mark(self, key: str, loaded: bool, detail: dict[str, Any] | None = None,
             note: str | None = None, status: str | None = None) -> None:
        engine = self.engines.get(key)
        if engine is None:
            return
        engine.loaded = loaded
        if detail:
            engine.detail.update(detail)
        if note is not None:
            engine.note = note
        if status is not None:
            # 允许调用方把「默认写死不可用」的引擎改成真实状态（Receptor 就属于这种：
            # DEFAULT_ENGINES 里写的 unavailable 是两年前的状态，实际早就能跑）。
            engine.status = status
        elif not loaded and engine.status == "ready":
            engine.status = "partial"

    def get(self, key: str) -> EngineInfo | None:
        return self.engines.get(key)

    def to_list(self) -> list[dict[str, Any]]:
        return [self.engines[k].to_dict() for k in ENGINE_ORDER if k in self.engines]

    def summary(self) -> str:
        parts = []
        for key in ENGINE_ORDER:
            e = self.engines[key]
            mark = "✓" if e.loaded else ("–" if e.status in ("disabled", "unavailable") else "…")
            parts.append(f"{mark}{e.display}")
        return " ".join(parts)


# ---------------------------------------------------------------- 可开关引擎
# 用户可见的「引擎开关」清单：CLI --engines、config engines.enabled、GUI 复选框共用。
# key 与 ScanEngine 的 enabled_engines 一一对应；default 为未显式选择时的默认值。
# 2026-12-19 生产默认：tree + 证据层 + 烛鉴哈希/指纹扫描（hashes 默认启用）；CNN 移出默认，
# vision/sandbox 保持关闭，烛龙（内部 key: cobra）按用户要求保持关闭（可手动勾选）。
AVAILABLE_ENGINES: tuple[dict[str, Any], ...] = (
    {"key": "tree", "display": "天眼 树模型", "default": True,
     "note": "LightGBM 1653 维 PE 特征，单文件 1-2ms"},
    {"key": "cnn", "display": "天眼 字节 CNN", "default": False,
     "note": "MalConv ONNX；树模型高度确信安全时自动跳过"},
    {"key": "yara", "display": "禹启 YARA 规则", "default": True,
     "note": "规则命中可独立抬分（有模型冲突降级）"},
    {"key": "hashes", "display": "烛鉴 哈希/指纹扫描", "default": True,
     "note": "DreamAV 自有格式哈希与流指纹引擎：SHA-256 黑白名单 + Fingerprint Pack v1 + 情报库（默认启用，最快路径）"},
    {"key": "packers", "display": "PEiD 壳识别", "default": True,
     "note": "壳签名/壳家族报告；Enzyme 提示依赖它"},
    {"key": "enzyme", "display": "盘古 拆包/去壳", "default": True,
     "note": "安装包/容器/UPX/通用模拟脱壳/VM 内存脱壳"},
    {"key": "knn", "display": "kNN 近邻检索", "default": True,
     "note": "与已知恶意样本的相似度增强（离线索引）"},
    {"key": "openset", "display": "开集门控", "default": True,
     "note": "未知家族影子模式，默认只记录不抬分"},
    {"key": "modern", "display": "现代样本层", "default": True,
     "note": "签名完整性/品牌仿冒/PUP 规则，只升不降"},
    {"key": "scripts", "display": "脚本检测链", "default": True,
     "note": "BAT/VBS/PS1/JS/HTA 证据组合，最高可疑"},
    {"key": "fpguard", "display": "误报治理", "default": True,
     "note": "证据型降级（安装器/卸载器/驱动联装/签名失效）"},
    {"key": "receptor", "display": "云镜 行为模拟", "default": True,
     "note": "unicorn 指令级 API 序列模拟，不真执行"},
    {"key": "cobra", "display": "烛龙反病毒引擎", "default": False,
     "note": "烛龙：对象类型识别 + 核心调度 + HVM 虚拟脱壳 + 自适应 DNA + 宏/感染型清除（暂不默认启用，内部 key 兼容 cobra）"},
    {"key": "vision", "display": "Bitremal 视觉分支", "default": False,
     "note": "多模态视觉模型，慢；融合权重 0 时默认不加载"},
    {"key": "sandbox", "display": "沙箱动态分析", "default": False,
     "note": "需要外部沙箱服务；默认关闭，失败按 incomplete 处理"},
)

ENGINE_ALIASES: dict[str, tuple[str, ...]] = {
    "ml": ("tree", "cnn"),
    "neuron": ("tree", "cnn"),
    "rules": ("yara",),
    "heuristics": ("yara", "modern"),
    "hash": ("hashes",),
    "zhujian": ("hashes",),
    "烛鉴": ("hashes",),
    "unpack": ("enzyme", "packers"),
    "behavior": ("receptor",),
    # 对外品牌更名「烛龙」；中文名与拼音作为别名，内部 key 仍为 cobra
    "zhulong": ("cobra",),
    "烛龙": ("cobra",),
    "all": tuple(e["key"] for e in AVAILABLE_ENGINES),
}


def available_engine_keys() -> list[str]:
    return [str(e["key"]) for e in AVAILABLE_ENGINES]


def default_engine_keys() -> list[str]:
    return [str(e["key"]) for e in AVAILABLE_ENGINES if e["default"]]


def normalize_engine_selection(names: Any) -> list[str]:
    """把用户输入（list/逗号字符串/别名/all）规范成可校验的引擎 key 列表。

    - 支持 "tree,cnn,yara"、["tree","cnn"]、["ml","-vision"]；
    - 前缀 "-" 表示排除；"all" 表示全部；未知名字抛 ValueError（列出合法值）。
    """
    valid = set(available_engine_keys())
    if names is None:
        return default_engine_keys()
    if isinstance(names, str):
        raw = [item.strip() for item in names.replace(";", ",").split(",") if item.strip()]
    else:
        raw = [str(item).strip() for item in names if str(item).strip()]
    if not raw:
        return default_engine_keys()
    lower = [item.lower() for item in raw]
    if any(item in ("default", "auto") for item in lower):
        return default_engine_keys()
    if "all" in lower:
        return available_engine_keys()

    adds: set[str] = set()
    dels: set[str] = set()
    unknown: list[str] = []
    for item in raw:
        low = item.lower()
        target = dels if low.startswith("-") else adds
        key = low[1:] if low.startswith("-") else low
        keys = ENGINE_ALIASES.get(key, (key,))
        bad = [k for k in keys if k not in valid]
        if bad:
            unknown.append(item)
            continue
        target |= set(keys)
    if unknown:
        raise ValueError(f"未知引擎: {', '.join(unknown)}（合法值: {', '.join(sorted(valid))}）")
    # 只写排除项时以默认集合为基准；否则用户显式列出的就是全集
    selected = set(default_engine_keys()) if not adds else set()
    selected = (selected | adds) - dels
    if not selected:
        selected = set(default_engine_keys())
    return [k for k in available_engine_keys() if k in selected]


# ---------------------------------------------------------------- 检测命名
# 威胁分类：没有家族情报时给通用分类，有 YARA 标签/元数据时优先用具体家族。
_GENERIC_CLASS = "Trojan.Generic"

_CLASS_HINTS = (
    ("ransom", "Ransom.Generic"),
    ("ransomware", "Ransom.Generic"),
    ("worm", "Worm.Generic"),
    ("virus", "Virus.Generic"),
    ("backdoor", "Backdoor.Generic"),
    ("rat", "Backdoor.RAT"),
    ("downloader", "Downloader.Generic"),
    ("dropper", "Dropper.Generic"),
    ("miner", "Miner.Generic"),
    ("botnet", "Botnet.Generic"),
    ("keylog", "Spyware.Keylogger"),
    ("stealer", "Spyware.Stealer"),
    ("spyware", "Spyware.Generic"),
    ("adware", "Adware.Generic"),
    ("packed", "Packed.Generic"),
)


def classify_threat(texts: list[str]) -> str:
    """从标签/规则名里推断通用威胁分类。"""
    joined = " ".join(texts).lower()
    for needle, label in _CLASS_HINTS:
        if needle in joined:
            return label
    return _GENERIC_CLASS


_DETECTION_ENGINE_NAMES = {"cobra": "Zhulong"}


def build_detection_name(
    primary: str,
    via: str | None = None,
    packer: str | None = None,
    threat_class: str | None = None,
) -> str:
    """拼出 ``Neuron!Enzyme@UPX:Trojan.Generic`` / ``Zhulong:Trojan.Generic`` 这类检测名。

    primary: neuron / motif / enzyme / genome / cobra（烛龙，检测名品牌 token 为 Zhulong）
    via: 途经引擎（只有「去壳后才检出」时才写 enzyme）
    packer: 归一化后的壳家族名
    """
    name = _DETECTION_ENGINE_NAMES.get(primary, primary.capitalize())
    if via:
        name += "!" + _DETECTION_ENGINE_NAMES.get(via, via.capitalize())
    if packer:
        name += "@" + packer
    name += ":" + (threat_class or _GENERIC_CLASS)
    return name
