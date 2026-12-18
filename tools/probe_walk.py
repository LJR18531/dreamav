import os
import stat as statmod
import sys
import time
from pathlib import Path

targets = [
    "%TEMP%", "%LOCALAPPDATA%", "%APPDATA%", "%USERPROFILE%\\Downloads",
    "%USERPROFILE%\\Desktop", "%USERPROFILE%\\Documents", "%ProgramData%",
    "C:\\Windows\\Temp", "C:\\Windows\\System32\\drivers", "C:\\Windows\\System32\\Tasks",
    "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
]


def expand(raw: str) -> str:
    out = raw
    for key, value in os.environ.items():
        out = out.replace(f"%{key}%", value)
    return out


def is_reparse(path: str) -> bool:
    try:
        st = os.stat(path, follow_symlinks=False)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & statmod.FILE_ATTRIBUTE_REPARSE_POINT)


print("junction/symlink 检测：")
for p in [
    Path(os.environ["LOCALAPPDATA"]) / "Application Data",
    Path(os.environ["PROGRAMDATA"]) / "Application Data",
    Path(os.environ["USERPROFILE"]) / "Documents" / "My Music",
    Path(os.environ["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu",
]:
    if p.exists():
        try:
            is_link = os.path.islink(p)
            is_junc = getattr(os.path, "isjunction", lambda x: False)(p)
        except Exception:
            is_link = is_junc = "?"
        print(f"  {p}\n    islink={is_link} isjunction={is_junc} reparse={is_reparse(str(p))}")

print("\n逐目录枚举耗时（上限 20 秒 / 单目录）：")
total = 0
for raw in targets:
    root = expand(raw)
    if not os.path.isdir(root):
        print(f"  {raw:<45} 不存在")
        continue
    t0 = time.time()
    n = 0
    loops = 0
    seen = 0
    start = time.time()
    for dirpath, dirnames, filenames in os.walk(root):
        # 只剪断 reparse point
        keep = []
        for d in dirnames:
            full = os.path.join(dirpath, d)
            if is_reparse(full):
                loops += 1
                continue
            keep.append(d)
        dirnames[:] = keep
        n += len(filenames)
        seen += 1
        if time.time() - start > 20:
            print(f"  {raw:<45} 超时 20s：已访问 {seen} 个目录 / {n} 个文件")
            break
    else:
        print(f"  {raw:<45} {n:>7} 个文件  {time.time()-t0:6.2f}s  （剪掉 reparse {loops} 个）")
    total += n
print(f"\n合计（剪断 reparse 后）：{total} 个文件")
