"""调试：为什么扫描时的分数与训练/评估不一致。"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import load_config
from dreamav.data.corpus import load_manifest, read_sample
from dreamav.features.pe_features import PEFeatureExtractor, feature_names
from dreamav.models.tree import TreeModel

cfg = load_config()
model = TreeModel.load(cfg.tree_model_path, cfg.tree_meta_path)
ex = PEFeatureExtractor()

dll = Path(r"C:\Windows\System32\aadauthhelper.dll")
v = ex.extract_file(dll)
print(f"扫描路径: {dll.name} dim={v.dim} ok={v.ok} score={model.predict_proba(v.vector[None, :])[0]:.6f}")

samples = load_manifest()
benign = [s for s in samples if s.label == 0][:3]
mal = [s for s in samples if s.label == 1][:3]
for s in benign:
    data = read_sample(s)
    r = ex.extract(data)
    print(f"训练良性 {Path(s.locator).name[:40]:42s} score={model.predict_proba(r.vector[None, :])[0]:.6f}")
for s in mal:
    data = read_sample(s)
    r = ex.extract(data)
    print(f"训练恶意 {s.locator.split('::')[-1][-40:]:42s} score={model.predict_proba(r.vector[None, :])[0]:.6f}")

# 对比：同一份 DLL 的特征，与训练集里某个良性样本特征的差异
names = feature_names()
r_benign = ex.extract(read_sample(benign[0]))
diff = np.abs(v.vector - r_benign.vector)
top = np.argsort(-diff)[:12]
print("\n扫描 DLL 与训练良性样本差异最大的特征：")
for i in top:
    print(f"  {names[i]:50s} 扫描={v.vector[i]:12.4f} 训练={r_benign.vector[i]:12.4f}")

# SHAP：看模型靠什么把 DLL 判成恶意
expl = model.explain(v.vector[None, :], top_k=10)[0]
print("\nSHAP Top（扫描 DLL）：")
for item in expl:
    print(f"  {item['feature']:50s} {item['contribution']:+.4f}  {item['direction']}")
