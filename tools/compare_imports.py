"""逐条比对导入表：pefile 视角 vs 我们的 C# 解析器视角。

用法：
    python tools/compare_imports.py <文件>
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pefile

TOOL = Path(r"E:\le\0Safe\my2dream\csharp\src\DreamAV.FeatureExtractor\bin\Debug\net11.0\dreamav-features.exe")


def python_imports(path: Path) -> dict[str, list[str]]:
    pe = pefile.PE(data=path.read_bytes(), fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    out: dict[str, list[str]] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = entry.dll.decode("latin-1", "ignore").lower() if isinstance(entry.dll, bytes) else str(entry.dll).lower()
        funcs = []
        for imp in getattr(entry, "imports", []) or []:
            name = getattr(imp, "name", None)
            if isinstance(name, bytes):
                funcs.append(name.decode("latin-1", "ignore"))
            elif isinstance(name, str) and name:
                funcs.append(name)
        out[dll] = funcs
    pe.close()
    return out


def csharp_imports(path: Path) -> dict[str, list[str]]:
    proc = subprocess.run([str(TOOL), "imports", str(path)], capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    out: dict[str, list[str]] = {}
    for line in (proc.stdout or "").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        out[parts[0]] = [f for f in parts[2].split(",") if f]
    if (proc.stderr or "").strip():
        print("[C# stderr]", proc.stderr.strip()[:300])
    return out


def main() -> int:
    path = Path(sys.argv[1])
    py = python_imports(path)
    cs = csharp_imports(path)

    print(f"文件: {path.name}")
    print(f"pefile: {len(py)} 个 DLL；C#: {len(cs)} 个 DLL")
    only_py = set(py) - set(cs)
    only_cs = set(cs) - set(py)
    if only_py:
        print("  仅 pefile 有:", sorted(only_py))
    if only_cs:
        print("  仅 C# 有:", sorted(only_cs))

    for dll in sorted(set(py) & set(cs)):
        a, b = py[dll], cs[dll]
        if a == b:
            continue
        sa, sb = set(a), set(b)
        print(f"\n[{dll}] pefile {len(a)} 项 / C# {len(b)} 项")
        if sa - sb:
            print("  仅在 pefile:", sorted(sa - sb)[:10])
        if sb - sa:
            print("  仅在 C#   :", sorted(sb - sa)[:10])
        if len(a) != len(sa) or len(b) != len(sb):
            print(f"  （存在重复项：pefile {len(a)} 条含 {len(sa)} 唯一；C# {len(b)} 条含 {len(sb)} 唯一）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
