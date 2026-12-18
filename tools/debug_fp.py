"""诊断 4 个误报文件：是模型判错还是 YARA 硬命中。"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import load_config
from dreamav.features.pe_features import PEFeatureExtractor
from dreamav.models.tree import TreeModel
from dreamav.rules.yara_engine import YaraEngine
from dreamav.config import EXTERNAL_RULE_DIRS

cfg = load_config()
model = TreeModel.load(cfg.tree_model_path, cfg.tree_meta_path)
ex = PEFeatureExtractor()
yara = YaraEngine(EXTERNAL_RULE_DIRS, enabled=True)
yara.load()

targets = [
    "api-ms-win-core-processthreads-l1-1-0.dll",
    "apphelp.dll",
    "AppVEntSubsystemController.dll",
    "AppVEntSubsystems64.dll",
]
for name in targets:
    path = Path(r"C:\Windows\System32") / name
    if not path.exists():
        print(f"{name}: 不存在")
        continue
    data = path.read_bytes()
    r = ex.extract(data)
    score = model.predict_proba(r.vector[None, :])[0]
    hits = yara.scan_bytes(data)
    print(f"\n{name}  size={len(data):,}  model={score:.4f}")
    print(f"  节区={r.factors.get('num_sections')} 导入={r.factors.get('num_imports')} "
          f"导出={r.factors.get('num_exports')} 熵={r.factors.get('file_entropy')}")
    for h in hits:
        print(f"  YARA: {h.rule} sev={h.severity} rank={h.severity_rank}")
    if score > 0.5:
        for item in model.explain(r.vector[None, :], top_k=6)[0]:
            print(f"    SHAP {item['feature']:46s} {item['contribution']:+.4f} {item['direction']}")
