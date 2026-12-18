"""打印训练报告里的关键信息（避免 PowerShell 引号地狱）。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(r"E:\le\0Safe\my2dream\data\reports\train_report.json")
d = json.loads(path.read_text(encoding="utf-8"))
print("切分模式:", d.get("split_mode"), "| 留出家族:", d.get("held_out_families"))
print("树数量:", d.get("num_trees"), "| 阈值:", round(float(d.get("threshold", 0)), 4))
t = d.get("test") or {}
print(f"主指标(家族隔离): AUC={t.get('auc', 0):.4f} F1={t.get('f1', 0):.4f} "
      f"P={t.get('precision', 0):.4f} R={t.get('recall', 0):.4f} "
      f"FPR={t.get('fpr', 0):.4f} TP={t.get('tp')} FP={t.get('fp')} FN={t.get('fn')} TN={t.get('tn')}")
r = d.get("test_random")
if r:
    print(f"对照(随机): AUC={r.get('auc', 0):.4f} F1={r.get('f1', 0):.4f} FPR={r.get('fpr', 0):.4f}")
print("Top 15 特征增益占比:")
for i in d.get("feature_importance", [])[:15]:
    print(f"  {i['gain_ratio'] * 100:6.2f}%  {i['feature']}")
