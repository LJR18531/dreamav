"""检查 E:\\le\\rules 的 YARA 规则对系统文件的误报情况。"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import EXTERNAL_RULE_DIRS
from dreamav.rules.yara_engine import YaraEngine

engine = YaraEngine(EXTERNAL_RULE_DIRS, enabled=True)
n = engine.load()
print(f"加载 {n} 个规则文件，可用={engine.available}")
for err in engine.load_errors[:5]:
    print("  加载错误:", err)

targets = sorted(Path(r"C:\Windows\System32").glob("*.dll"))[:60]
counter: Counter[str] = Counter()
hit_files = 0
for path in targets:
    hits = engine.scan_file(path)
    if hits:
        hit_files += 1
        for h in hits:
            counter[f"{h.rule} (sev={h.severity}, tags={','.join(h.tags)})"] += 1
print(f"\n{len(targets)} 个系统 DLL 中，被 YARA 命中的有 {hit_files} 个")
for rule, count in counter.most_common(20):
    print(f"  {count:4d}  {rule}")
