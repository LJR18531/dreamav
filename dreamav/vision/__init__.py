"""DreamAV 多模态视觉检测引擎（Bitremal V5 工作流）。

四路输入 → 四个编码分支 → 512 维融合 → Conv1d 分词 + Transformer → 2 类。
训练/评估脚本见 ``tools/train_vision.py`` / ``tools/eval_vision.py``，
优化与实测数据见 ``docs/V5_VISION_OPT.md``。

对外只需要三个东西：

* :func:`extract_features`：原始字节 → 四路输入（numpy）；
* :func:`score_vision`：文件路径 → 恶意概率 ``float | None``；
* :func:`load_detector`：拿到 :class:`~dreamav.vision.bitremal.VisionDetector`，
  批量场景用它（``predict_bytes(..., pe=..., factors=...)`` 可复用主引擎解析结果）。

``score_vision`` 返回 ``None`` 的语义是「这条引擎没有参与」——模型文件缺失或
样本读取失败时绝不能返回 0.0 冒充「判定安全」。
"""

from __future__ import annotations

from .features import (
    ASM_SEQ,
    ASM_VOCAB,
    ENTROPY_DIM,
    IMPORT_DIM,
    RAW_BYTES,
    VISION_FEATURE_VERSION,
    VisionFeatures,
    extract_features,
    feature_spec,
)

__all__ = [
    "ASM_SEQ",
    "ASM_VOCAB",
    "ENTROPY_DIM",
    "IMPORT_DIM",
    "RAW_BYTES",
    "VISION_FEATURE_VERSION",
    "VisionFeatures",
    "extract_features",
    "feature_spec",
    "score_vision",
    "load_detector",
    "load_onnx_detector",
]


def load_onnx_detector(model_path=None, meta_path=None, onnx_path=None):
    """显式走纯 ONNX 后端（发布包/无 torch 环境）。"""
    from .onnx_detector import load_detector as _load_onnx

    return _load_onnx(model_path, meta_path, onnx_path=onnx_path)


def load_detector(model_path=None, meta_path=None, onnx_path=None, use_onnx=True):
    """惰性加载检测器：torch 不可用/发布包不带 .pt 时退回纯 ONNX。"""
    # 调用方已经明确给的是 .onnx（或单独指定 onnx_path）时，不要再走
    # VisionDetector.load() 的 torch.load 分支：那会把 ONNX 字节当 pickle 读，
    # 在装有 torch 的开发机上抛 UnpicklingError，视觉分支被静默降级。
    suffix = str(model_path).lower() if model_path is not None else ""
    if use_onnx and (onnx_path is not None or suffix.endswith(".onnx")):
        from .onnx_detector import load_detector as _load_onnx

        return _load_onnx(model_path, meta_path, onnx_path=onnx_path)
    try:
        from .bitremal import load_detector as _load

        return _load(model_path, meta_path, onnx_path=onnx_path, use_onnx=use_onnx)
    except Exception as exc:
        from .onnx_detector import load_detector as _load_onnx

        try:
            return _load_onnx(model_path, meta_path, onnx_path=onnx_path)
        except Exception:
            raise exc


def score_vision(path, model_path=None, meta_path=None, pe=None, factors=None, imports=None):
    """文件路径 → Bitremal 恶意概率；模型缺失 / 读取失败返回 ``None``。

    ``pe`` / ``factors`` / ``imports`` 可选：主引擎已经解析过同一份字节时传进来，
    可省掉 vision 侧重复的 pefile / 导入表解析（见 docs/V5_VISION_OPT.md §7）。
    """
    from .bitremal import score_vision as _score

    return _score(path, model_path, meta_path, pe=pe, factors=factors, imports=imports)
