"""检查已下载压缩包的完整性与样本数。"""

from __future__ import annotations

import glob
import os
import zipfile

ok, bad = [], []
for path in sorted(glob.glob(r"E:\le\0Safe\my2dream\data\raw\malware\*.zip")):
    try:
        with zipfile.ZipFile(path) as z:
            n = len([i for i in z.infolist() if not i.is_dir()])
        ok.append((os.path.basename(path), n, os.path.getsize(path) / 1e6))
    except Exception:
        bad.append(os.path.basename(path))

for name, n, mb in ok:
    print(f"{name:16s} {n:5d} 个样本  {mb:7.1f} MB  OK")
print()
print(f"完好 {len(ok)} 个包，共 {sum(n for _, n, _ in ok)} 个样本")
print(f"未完成 {len(bad)} 个包: {', '.join(bad) if bad else '无'}")
