"""构建检索增强判定（kNN 证据）索引。

用法：
    python tools/build_knn_index.py [--cache data/cache/features.npz] [--pca 128]

索引产物在 ``data/models/knn/``：``index.npz``（PCA 向量 + 投影矩阵）、
``index.meta.json``（特征集/维度/解释方差/时间）、``sha.json``、``families.json``。

注意：索引必须与 ``dreamav/features/pe_features.py`` 的 FEATURE_SET_NAME 同源。
换了特征集要重跑本脚本，否则 ``load_index`` 会拒绝加载（防止语义漂移）。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from dreamav.scan.neighbors import NeighborIndex  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=str(PROJECT_ROOT / "data" / "cache" / "features.npz"))
    ap.add_argument("--out", default=str(PROJECT_ROOT / "data" / "models" / "knn"))
    ap.add_argument("--pca", type=int, default=128)
    args = ap.parse_args()

    cache = Path(args.cache)
    if not cache.exists():
        print(f"[错误] 特征缓存不存在: {cache}（先运行 dreamav train 生成）")
        return 1
    idx = NeighborIndex.build(cache, args.out, pca_dim=args.pca)
    meta = idx.describe()
    print(f"[索引] {meta['count']} 条（恶意 {meta['malicious']}），PCA {meta['pca_dim']} 维，"
          f"解释方差 {meta['explained_variance']}")
    print(f"[输出] {Path(args.out) / 'index.npz'}")

    # 自检：用索引里的样本查自己，最近邻应该就是自己、相似度 1.0
    import numpy as np

    arr = np.load(args.cache, allow_pickle=False)
    X = arr["X"].astype(np.float32)
    y = arr["y"]
    probe = int(np.flatnonzero(y == 1)[0])
    ev = idx.query(X[probe], k=5)
    print(f"[自检] 查询索引内第 {probe} 条（恶意）：mal_ratio={ev.mal_ratio:.2f} "
          f"top_sim={ev.top_similarity:.4f} 邻居家族={ev.neighbor_families[:3]}")
    ok = ev.top_similarity > 0.99 and ev.mal_ratio >= 0.8
    print("[自检]", "通过" if ok else "失败（索引或投影有问题）")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
