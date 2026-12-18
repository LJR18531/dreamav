"""验证两件事：1) 遍历不再跟进 Windows 目录联接；2) 快速扫描的枚举规模与耗时。"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.gui_web.api import QUICK_TARGETS, _is_quick_shallow  # noqa: E402
from dreamav.scan.engine import ScanEngine  # noqa: E402


def expand(raw: str) -> str:
    out = raw
    for key, value in os.environ.items():
        out = out.replace(f"%{key}%", value)
    return os.path.expandvars(out)


engine = ScanEngine(use_tree=False, use_cnn=False, use_yara=False,
                    use_hashes=False, use_enzyme=False)

print("== 1) 目录联接剪枝（AppData\\Local 下必须看不到 Application Data 递归） ==")
local = Path(os.environ["LOCALAPPDATA"])
t0 = time.time()
n = 0
bad = 0
for p in engine.walk(local):
    n += 1
    if "application data" in str(p).lower():
        bad += 1
    if time.time() - t0 > 40:
        print(f"  40s 内枚举到 {n} 个文件后中止（说明没有死循环）")
        break
else:
    print(f"  枚举完成：{n} 个文件，{time.time()-t0:.1f}s")
print(f"  含 'Application Data' 的路径数：{bad}（应为 0）")

print("\n== 2) 快速扫描枚举规模 ==")
total = 0
t_all = time.time()
for raw in QUICK_TARGETS:
    root = Path(expand(raw))
    if not root.exists():
        print(f"  {raw:<62} 不存在")
        continue
    recursive = not _is_quick_shallow(root)
    t0 = time.time()
    k = sum(1 for _ in engine.walk(root, recursive=recursive))
    total += k
    print(f"  {raw:<62} {'递归' if recursive else '一层'}  {k:>6} 个文件  {time.time()-t0:5.2f}s")
print(f"\n  合计 {total} 个文件，枚举耗时 {time.time()-t_all:.1f}s")
print(f"  按本机实测 ~12 文件/秒 估算单线程扫描：{total/12/60:.1f} 分钟；6 进程约 {total/12/6/60:.1f} 分钟")
