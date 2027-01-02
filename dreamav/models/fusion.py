"""多引擎融合。

这一版的权重和规则不是拍脑袋定的，是用 ``tools/eval_manifest.py`` 对
**5060 条真实样本**（1060 恶意 / 4000 良性，71 个恶意家族）逐样本打分后
离线校准出来的。校准证据（全部来自本机实测）：

1. **CNN 短路是误报的主要来源，必须去掉**
   良性里 CNN 分数 ≥0.995 的有 1 个（``iyuv_32.dll``，真系统 DLL，树模型只给
   7e-05），旧规则 "CNN ≥0.995 直接判恶意" 就是那唯一一次误报的直接原因。
   良性 CNN 分布：≥0.5 有 124 个、≥0.9 有 17 个、≥0.99 有 3 个——字节 CNN
   在合法系统二进制上的校准很差，不能给它"一票否决"的权力。

2. **树模型是主力：权重要压到 0.8**
   1060 个恶意里树模型 ≥0.5 的有 1048 个，良性里几乎没有高于 0.01 的。
   旧权重 0.6/0.4 会把 CNN 的噪声放大。

3. **"引擎分歧就抬分" 只允许在树模型也不清白时生效**
   旧规则对 ``tree=0.0001, cnn=0.99`` 的文件抬到 0.69，直接把 18 个合法
   系统/第三方 DLL 顶到"可疑"。现在要求 tree ≥ 0.3 才允许抬分。

4. **阈值**：恶意 0.75 / 可疑 0.35。在这 5060 条上：检出 99.25%、纯恶意
   98.40%、良性命中 0；按家族隔离做 5 折重选阈值再留出评估：98.61% ± 0.30
   检出、10000 次良性评估里只有 3 次命中（0.03%）。

融合仍然坚持三条现实约束：某引擎未加载时权重重归一化（不能当 0 分）；
极端确信可以短路（但只保留树模型这一路）；引擎分歧要显式记录而不是静默平均。
"""

from __future__ import annotations

import math
from dataclasses import dataclass


def _sanitize_score(score: float | None) -> float | None:
    """模型输出必须是 [0,1] 有限概率；NaN/Inf 视为该引擎未产出分数。

    NaN 直接进入加权平均会让最终 score 变成 NaN，随后与阈值比较全为 False
    而被误判成 CLEAN；对安全产品来说宁可退化为单引擎结果，也不能静默放行。
    """
    if score is None:
        return None
    try:
        value = float(score)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(value):
        return None
    return float(min(max(value, 0.0), 1.0))


def calibrate_probability(probability: float, temperature: float = 1.0,
                          bias: float = 0.0) -> float:
    """Logit 空间的温度缩放 + 偏置校准（保序，不改 AUC，只改阈值工作点）。

    ``temperature > 1`` 压缩极端置信度，常用于纠正过自信的 CNN；``bias < 0``
    在同等排序下压低误报倾向。默认 1.0/0.0 为恒等变换。
    """
    p = _sanitize_score(probability)
    if p is None:
        return 0.0
    p = min(max(p, 1e-6), 1.0 - 1e-6)
    logit = math.log(p / (1.0 - p))
    try:
        scale = float(temperature)
    except (TypeError, ValueError):
        scale = 1.0
    if not math.isfinite(scale) or scale <= 0:
        scale = 1.0
    try:
        shift = float(bias)
    except (TypeError, ValueError):
        shift = 0.0
    if not math.isfinite(shift):
        shift = 0.0
    z = logit / scale + shift
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


@dataclass
class FusionOutcome:
    score: float
    weights_used: dict[str, float]
    short_circuit: str | None = None
    disagreement: float = 0.0
    note: str = ""


def fuse(
    tree_score: float | None,
    cnn_score: float | None,
    tree_weight: float = 0.8,
    cnn_weight: float = 0.2,
    tree_short_circuit: float = 0.995,
    cnn_short_circuit: float = 1.01,
    disagreement_threshold: float = 0.7,
    vision_score: float | None = None,
    vision_weight: float = 0.0,
    escalation_min_tree: float = 0.3,
    disagreement_lift: bool = True,
    tree_protect_threshold: float = 0.0,
    tree_protect_margin: float = 0.0,
    cnn_temperature: float = 1.0,
    cnn_bias: float = 0.0,
) -> FusionOutcome:
    """融合各引擎的 0-1 分数，返回最终分数与说明。

    ``cnn_short_circuit`` 默认 1.01（即关闭）：良性系统 DLL 会被 CNN 打到
    0.99 以上，短路必然制造误报。需要时可通过配置显式打开。
    """
    scores: dict[str, float] = {}
    tree_clean = _sanitize_score(tree_score)
    cnn_clean = _sanitize_score(cnn_score)
    if cnn_clean is not None and (cnn_temperature != 1.0 or cnn_bias != 0.0):
        cnn_clean = calibrate_probability(cnn_clean, cnn_temperature, cnn_bias)
    if tree_clean is not None:
        scores["tree"] = tree_clean
    if cnn_clean is not None:
        scores["cnn"] = cnn_clean
    vision_clean = _sanitize_score(vision_score)
    if vision_clean is not None:
        scores["vision"] = vision_clean

    if not scores:
        return FusionOutcome(0.0, {}, note="无可用引擎")

    # 短路：只有结构模型极端确信才允许（CNN 的校准不支持短路，见模块注释）
    if "tree" in scores and scores["tree"] >= tree_short_circuit:
        return FusionOutcome(scores["tree"], {"tree": 1.0}, short_circuit="tree", note="树模型极端确信")
    if "cnn" in scores and scores["cnn"] >= cnn_short_circuit:
        return FusionOutcome(scores["cnn"], {"cnn": 1.0}, short_circuit="cnn", note="CNN 极端确信")

    if len(scores) == 1:
        name, value = next(iter(scores.items()))
        # 措辞很重要：这里通常不是「引擎坏了」，而是树模型高度确信安全后按短路
        # 规则跳过了 CNN。写成「仅 tree 引擎可用」会让用户以为安装缺模型。
        return FusionOutcome(value, {name: 1.0}, note=f"本次只有 {name} 参与融合（其余模型未参与：短路跳过或未启用）")

    raw = {
        "tree": max(0.0, float(tree_weight)),
        "cnn": max(0.0, float(cnn_weight)),
        "vision": max(0.0, float(vision_weight)),
    }
    denom = sum(raw[k] for k in scores)
    if denom <= 0:
        weights = {k: 1.0 / len(scores) for k in scores}
    else:
        weights = {k: raw[k] / denom for k in scores}

    blended = sum(scores[k] * weights[k] for k in scores)
    disagreement = max(scores.values()) - min(scores.values())
    tree_value = scores.get("tree")

    note = ""
    final = blended
    if disagreement >= disagreement_threshold:
        top = max(scores.values())
        # 树模型明确判清白（<0.3）时，不接受其他引擎把它抬到"可疑"：
        # 实测合法系统/第三方 DLL 会被 CNN 打到 0.99，这种抬分是纯误报。
        if disagreement_lift and top >= 0.9 and (tree_value is None or tree_value >= escalation_min_tree):
            final = max(blended, 0.5 * top + 0.5 * blended)
            note = (
                f"引擎分歧 {disagreement:.2f}"
                f"（tree={scores.get('tree')}, cnn={scores.get('cnn')}），建议人工复核"
            )
        elif top >= 0.9 and (tree_value is None or tree_value >= escalation_min_tree):
            # disagreement_lift=False（默认）：树高/CNN 低是安装器、带壳正常软件的常见形态，
            # 分歧大时不得单独抬到恶意；保持加权分并提示人工复核。
            note = (
                f"引擎分歧 {disagreement:.2f}"
                f"（tree={scores.get('tree')}, cnn={scores.get('cnn')}），分歧抬分已关闭，按加权处理，建议人工复核"
            )
        elif top >= 0.9:
            tree_txt = f"{tree_value:.3f}" if tree_value is not None else "缺失"
            note = (
                f"引擎分歧 {disagreement:.2f}（tree={scores.get('tree')}, cnn={scores.get('cnn')}），"
                f"但结构模型明确判清白（{tree_txt}），按结构模型为准"
            )
        else:
            note = (
                f"引擎分歧 {disagreement:.2f}（tree={scores.get('tree')}, cnn={scores.get('cnn')}），"
                f"较高分 {top:.2f} 未达 0.90，按加权处理"
            )

    # 高树分保护（P0）：树模型高置信（≥ tree_protect_threshold）时，CNN 不得把分数
    # 拉低（final = max(final, tree - margin)）。全量 leakfree test 实测：固定
    # 0.8×tree + 0.2×cnn 会把「树高 CNN 低」的恶意高分尾部压扁，TPR@FPR0.1% 从
    # 单树 95.41% 掉到 90.70%（纯融合口径 94.67% → 47.60%）；树高置信时只信树，
    # 中间区间才用 CNN 补充证据。
    tree_value_for_protect = scores.get("tree")
    if (
        tree_value_for_protect is not None
        and float(tree_protect_threshold) > 0.0
        and tree_value_for_protect >= float(tree_protect_threshold)
    ):
        protected = max(final, tree_value_for_protect - max(0.0, float(tree_protect_margin)))
        if protected > final + 1e-12:
            final = protected
            note = (
                (note + "；" if note else "")
                + f"树模型高置信（{tree_value_for_protect:.3f} ≥ {float(tree_protect_threshold):.2f}），"
                f"高树分保护：CNN 不拉低（{final:.3f}）"
            )

    return FusionOutcome(float(min(max(final, 0.0), 1.0)), weights, disagreement=disagreement, note=note)
