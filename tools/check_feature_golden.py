"""独立校验：perf 优化后的特征提取是否与历史缓存逐位一致（golden test）。

缓存 data/cache/features.npz 是 2026-11-14 20:31 生成的（早于任何性能优化），
用它当黄金基准：抽 N 条样本重新提取，要求与缓存向量**每一位完全相同**。
"""

import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest, read_sample  # noqa: E402
from dreamav.features.pe_features import PEFeatureExtractor  # noqa: E402

N = 120
cache = ROOT / "data" / "cache" / "features.npz"
arr = np.load(cache, allow_pickle=False)
X, y, shas = arr["X"], arr["y"], list(arr["sha"])

samples = {s.sha256: s for s in load_manifest(ROOT / "data/corpus/manifest.csv")}
ext = PEFeatureExtractor()
rng = np.random.default_rng(20261114)
idx = rng.choice(len(shas), size=min(N, len(shas)), replace=False)

ok = bad = skipped = 0
bad_rows = []
for i in idx:
    sha = shas[i]
    s = samples.get(sha)
    if s is None:
        skipped += 1
        continue
    try:
        data = read_sample(s, max_bytes=256 * 1024 * 1024)
    except Exception:
        skipped += 1
        continue
    vec = ext.extract(data).vector
    if np.array_equal(vec, X[i]):
        ok += 1
    else:
        bad += 1
        diff = np.abs(vec.astype(np.float64) - X[i].astype(np.float64))
        nz = np.nonzero(diff)[0]
        bad_rows.append((sha[:12], int(len(nz)), float(diff.max()),
                         [ext.dim and None] or []))
        if len(bad_rows) <= 5:
            names = []
            print(f"  DIFF {sha[:12]} 不同维度 {len(nz)} max={diff.max():.3e}")
            for j in nz[:6]:
                print(f"     dim {j}: cached={X[i][j]:.9g} now={vec[j]:.9g}")

print(f"\n逐位一致 {ok}/{len(idx)}，不一致 {bad}，跳过 {skipped}")
print("结果:", "PASS" if bad == 0 else "FAIL")
raise SystemExit(0 if bad == 0 else 1)
