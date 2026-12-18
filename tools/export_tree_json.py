"""把 LightGBM 树模型导出成 C# 可直接求值的扁平 JSON。

为什么要扁平化：C# 端要零依赖地做推理（NativeAOT 里不方便带 LightGBM 原生库），
所以把每棵树的嵌套结构压成节点数组，C# 侧只需一个循环 + 数组索引，
既快又不依赖任何第三方推理库。

输出结构（每棵树一个 nodes 数组）：
    节点 = {"f": 特征下标, "t": 阈值, "l": 左孩子, "r": 右孩子, "d": 默认走左(0/1)}
         或 {"leaf": 叶子值}
判定规则与 LightGBM 一致：value <= threshold 走左，否则走右。

用法：
    python tools/export_tree_json.py [输出路径]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import lightgbm as lgb

from dreamav.config import MODELS_DIR, load_config
from dreamav.features.pe_features import FEATURE_DIM, FEATURE_SET_NAME


def flatten_tree(node: dict, nodes: list[dict]) -> int:
    """深度优先展开一棵树，返回根节点下标。"""
    index = len(nodes)
    nodes.append({})  # 先占位

    decision_type = node.get("decision_type", "<=")
    split = node.get("split_feature")
    if split is None or "leaf_value" in node and not node.get("split_feature"):
        nodes[index] = {"leaf": float(node.get("leaf_value", 0.0))}
        return index

    # 我们的模型没有类别特征；出现 '==' 说明模型结构与预期不符，必须显式失败
    if decision_type not in ("<=", "<"):
        raise ValueError(f"不支持的决策类型: {decision_type}")

    left = flatten_tree(node["left_child"], nodes)
    right = flatten_tree(node["right_child"], nodes)
    nodes[index] = {
        "f": int(split),
        "t": float(node["threshold"]),
        "l": left,
        "r": right,
        "d": 1 if node.get("default_left") else 0,
    }
    return index


def main() -> int:
    cfg = load_config()
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else (MODELS_DIR / "tree_model.json")

    booster = lgb.Booster(model_file=str(cfg.tree_model_path))
    dump = booster.dump_model()

    trees = []
    for tree_info in dump["tree_info"]:
        nodes: list[dict] = []
        flatten_tree(tree_info["tree_structure"], nodes)
        trees.append({"nodes": nodes})

    meta_path = cfg.tree_meta_path
    threshold = 0.5
    if meta_path.exists():
        threshold = float(json.loads(meta_path.read_text(encoding="utf-8")).get("threshold", 0.5))

    payload = {
        "formatVersion": 2,
        "featureSet": FEATURE_SET_NAME,
        "dim": int(booster.num_feature()),
        "numTrees": len(trees),
        "threshold": threshold,
        "featureNames": list(booster.feature_name()),
        "trees": trees,
    }
    out.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")

    total_nodes = sum(len(t["nodes"]) for t in trees)
    print(f"[导出] {out}")
    print(f"  树 {len(trees)} 棵 / 节点 {total_nodes} 个 / 维度 {payload['dim']} / 阈值 {threshold:.4f}")
    print(f"  体积 {out.stat().st_size / 1024:.0f} KB")

    # 自检：用 numpy 手算一遍，与 booster.predict 对齐
    import numpy as np

    rng = np.random.default_rng(0)
    probe = rng.random((5, payload["dim"]), dtype=np.float32) * 4.0
    expected = booster.predict(probe)

    def sigmoid(x: float) -> float:
        return 1.0 / (1.0 + np.exp(-x))

    for row, exp in zip(probe, expected):
        total = 0.0
        for tree in trees:
            nodes = tree["nodes"]
            i = 0
            while "leaf" not in nodes[i]:
                node = nodes[i]
                if row[node["f"]] <= node["t"]:
                    i = node["l"]
                else:
                    i = node["r"]
            total += nodes[i]["leaf"]
        got = float(sigmoid(total))
        if abs(got - float(exp)) > 1e-6:
            print(f"  [自检失败] 期望 {exp:.8f} 实得 {got:.8f}")
            return 1
    print("  自检通过：扁平化求值与 LightGBM 原生预测一致（5 个随机样本）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
