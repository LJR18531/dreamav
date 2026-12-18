"""验证 count_strings 的 numpy 游程实现与正则实现**逐位等价**，并给出加速比。

为什么必须做这个验证
--------------------
特征提取的输出直接喂给已训练好的 LightGBM 模型。字符串统计哪怕只差 1，
1653 维特征向量就变了，历史模型和这份代码的语义就对不上——线上判定会悄悄漂移。
所以这次性能优化必须证明「结果完全一样」，而不是「看起来差不多」。

验证两层：
1. ``count_strings`` vs ``_count_strings_regex``：5 元组（ascii 数 / wide 数 /
   平均长度 / 最大长度 / ascii 字符串列表）**完全相等**；
2. 整条链路：对缓存里已有特征矩阵的样本重新 ``PEFeatureExtractor().extract``，
   与 ``data/cache/features.npz`` 里存的那一行**逐元素相等**。
"""

from __future__ import annotations

import random
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np  # noqa: E402

from dreamav.data.corpus import load_manifest, read_sample  # noqa: E402
from dreamav.features.pe_features import PEFeatureExtractor  # noqa: E402
from dreamav.features.utils import _count_strings_regex, count_strings  # noqa: E402


def _cmp(a, b) -> bool:
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if isinstance(x, float) and isinstance(y, float):
            if x != y and not (x != x and y != y):  # NaN 视为相等
                return False
        elif x != y:
            return False
    return True


def main() -> int:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    samples = load_manifest()
    rng = random.Random(20261114)
    mal = [s for s in samples if s.label == 1]
    ben = [s for s in samples if s.label == 0]
    rng.shuffle(mal)
    rng.shuffle(ben)
    picked = mal[: limit // 2] + ben[: limit // 2]

    mismatch = 0
    checked = 0
    t_fast = t_slow = 0.0
    total_bytes = 0
    for s in picked:
        try:
            data = read_sample(s, max_bytes=32 * 1024 * 1024)
        except Exception:
            continue
        total_bytes += len(data)
        t0 = time.perf_counter()
        fast = count_strings(data)
        t_fast += time.perf_counter() - t0
        t0 = time.perf_counter()
        slow = _count_strings_regex(data)
        t_slow += time.perf_counter() - t0
        checked += 1
        if not _cmp(fast, slow):
            mismatch += 1
            if mismatch <= 5:
                print(f"[差异] {s.locator[:80]}")
                for i, name in enumerate(["ascii数", "wide数", "平均长度", "最大长度"]):
                    if fast[i] != slow[i]:
                        print(f"   {name}: fast={fast[i]} slow={slow[i]}")
                if fast[4] != slow[4]:
                    print(f"   ascii 列表长度: {len(fast[4])} vs {len(slow[4])}")

    print(f"[count_strings] 比对 {checked} 个文件（{total_bytes/1024/1024:.1f} MB），差异 {mismatch} 个")
    if checked:
        print(f"  正则 {t_slow/checked*1000:.1f} ms/文件 → 游程 {t_fast/checked*1000:.1f} ms/文件 "
              f"（{t_slow/max(t_fast,1e-9):.1f}×）")

    # 第二层：整条特征链路与缓存矩阵逐元素比对
    cache_npz = PROJECT_ROOT / "data" / "cache" / "features.npz"
    if not cache_npz.exists():
        print("[整链路] 没有特征缓存，跳过")
        return 0 if mismatch == 0 else 1
    arr = np.load(cache_npz, allow_pickle=False)
    X = arr["X"]
    sha_list = [str(x) for x in arr["sha"]]
    index = {sha: i for i, sha in enumerate(sha_list)}
    extractor = PEFeatureExtractor()
    vec_mismatch = 0
    vec_checked = 0
    for s in picked[:60]:
        if s.sha256 not in index:
            continue
        try:
            data = read_sample(s, max_bytes=64 * 1024 * 1024)
            vec = extractor.extract(data).vector
        except Exception:
            continue
        vec_checked += 1
        if not np.array_equal(vec, X[index[s.sha256]]):
            vec_mismatch += 1
            diff = np.abs(vec - X[index[s.sha256]])
            print(f"[向量差异] {s.locator[:70]}  max|Δ|={diff.max():.6g} 非零维={int((diff>0).sum())}")
    print(f"[整链路] 重抽 {vec_checked} 个样本与缓存特征矩阵比对，差异 {vec_mismatch} 个")
    return 0 if mismatch == 0 and vec_mismatch == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
