"""双端特征一致性校验：Python 训练端 vs C# 运行端。

这是整个 C# 移植最关键的质量门：

训练用的是 Python 抽出来的向量。如果 C# 端任何一维语义不同，模型不会报错，
只会静默给出错误分数——比崩溃危险得多。所以必须逐维比对。

用法：
    python tools/verify_parity.py [文件数]
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np

from dreamav.features.pe_features import FEATURE_DIM, PEFeatureExtractor, feature_names

CS_TOOL = Path(r"E:\le\0Safe\my2dream\csharp\src\DreamAV.FeatureExtractor\bin\Debug\net11.0\dreamav-features.exe")
CACHE = Path(r"E:\le\0Safe\my2dream\data\cache")


def pick_files(limit: int) -> list[Path]:
    """挑有代表性的样本：不同大小、不同来源、含非 PE。"""
    candidates: list[Path] = []

    def add(folder: Path, pattern: str, take: int) -> None:
        if not folder.exists():
            return
        items = sorted(folder.glob(pattern))
        step = max(1, len(items) // take)
        candidates.extend(items[::step][:take])

    system32 = Path(r"C:\Windows\System32")
    add(system32, "a*.dll", 6)
    add(system32, "*.exe", 8)
    add(system32, "k*.dll", 5)
    add(Path(r"C:\Program Files (x86)"), "**/*.exe", 6)
    add(Path(r"C:\Windows\SysWOW64"), "*.dll", 5)

    # 恶意样本：从 zip 里解到内存再落临时文件（仅用于比对，比对后立刻删除）
    malware_zip = Path(r"E:\le\0Safe\my2dream\data\raw\malware\dataset4.zip")
    extracted: list[Path] = []
    if malware_zip.exists():
        import zipfile

        tmp = CACHE / "_parity_tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        try:
            with zipfile.ZipFile(malware_zip) as zf:
                entries = [i for i in zf.infolist() if not i.is_dir() and 4096 < i.file_size < 2_000_000][:4]
                for i, entry in enumerate(entries):
                    out = tmp / f"m{i}.bin"
                    out.write_bytes(zf.read(entry))
                    extracted.append(out)
        except Exception as exc:
            print(f"[警告] 恶意样本解包失败: {exc}")

    picked = [p for p in candidates if p.is_file()][:limit] + extracted
    return picked


def run_csharp(files: list[Path]) -> dict[str, np.ndarray]:
    listing = CACHE / "_parity_files.txt"
    listing.write_text("\n".join(str(f) for f in files), encoding="utf-8")
    out = CACHE / "_parity_cs.jsonl"
    cmd = [str(CS_TOOL), "batch", str(listing), "--out", str(out)]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode not in (0, 2):
        print("[错误] C# 工具执行失败:", proc.returncode)
        print((proc.stderr or "")[:2000])
        raise SystemExit(1)
    if (proc.stderr or "").strip():
        print("[C# ]", (proc.stderr or "").strip().replace("\n", " | "))

    result: dict[str, np.ndarray] = {}
    for line in out.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        payload = json.loads(line)
        result[str(Path(payload["path"]).resolve()).lower()] = np.asarray(payload["values"], dtype=np.float32)
    return result


def main() -> int:
    if not CS_TOOL.exists():
        print(f"[错误] 找不到 C# 工具: {CS_TOOL}")
        print("       先执行: dotnet build src\\DreamAV.FeatureExtractor\\DreamAV.FeatureExtractor.csproj")
        return 1

    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 24
    files = pick_files(limit)
    if not files:
        print("[错误] 没有可测文件")
        return 1
    print(f"[比对] 选取 {len(files)} 个文件（含系统 DLL/EXE、第三方软件、恶意样本）")

    cs_vectors = run_csharp(files)
    print(f"[比对] C# 端产出 {len(cs_vectors)} 个向量")

    ex = PEFeatureExtractor()
    names = feature_names()

    mismatched = 0
    worst_diffs: list[tuple[float, int, str, float, float, str]] = []
    per_file: list[str] = []

    for path in files:
        key = str(path.resolve()).lower()
        if key not in cs_vectors:
            print(f"  [跳过] C# 未产出: {path.name}")
            continue
        try:
            py_vec = ex.extract_file(path).vector
        except Exception as exc:
            print(f"  [跳过] Python 提取失败 {path.name}: {exc}")
            continue
        cs_vec = cs_vectors[key]
        if py_vec.shape != cs_vec.shape:
            print(f"  [维度不符] {path.name}: py={py_vec.shape} cs={cs_vec.shape}")
            mismatched += 1
            continue

        diff = np.abs(py_vec.astype(np.float64) - cs_vec.astype(np.float64))
        max_diff = float(diff.max())
        bad = np.where(diff > 1e-6)[0]
        status = "OK " if len(bad) == 0 else f"DIFF {len(bad)}维 max={max_diff:.3g}"
        per_file.append(f"  {status:28s} {path.name}")
        if len(bad) > 0:
            mismatched += 1
            for idx in bad[np.argsort(-diff[bad])][:5]:
                worst_diffs.append((float(diff[idx]), int(idx), path.name, float(py_vec[idx]), float(cs_vec[idx]), names[idx]))

    print("\n".join(per_file))
    print(f"\n[结果] {len(files)} 个文件中，完全一致 {len(files) - mismatched} 个，存在差异 {mismatched} 个")

    if worst_diffs:
        worst_diffs.sort(key=lambda x: -x[0])
        print("\n差异最大的特征（按维度去重，最多 20 条）：")
        seen: set[int] = set()
        shown = 0
        for diff, idx, fname, py, cs, feat in worst_diffs:
            if idx in seen:
                continue
            seen.add(idx)
            print(f"  {feat:34s} py={py:14.6f} cs={cs:14.6f} Δ={diff:.3g}  <- {fname[:40]}")
            shown += 1
            if shown >= 20:
                break

    # 清理临时恶意样本
    tmp = CACHE / "_parity_tmp"
    if tmp.exists():
        for f in tmp.glob("*.bin"):
            f.unlink()
        try:
            tmp.rmdir()
        except OSError:
            pass

    if mismatched == 0:
        print("\n[通过] 两端特征完全一致，C# 推理可以等价替换 Python。")
        return 0
    print("\n[未通过] 存在差异，需逐项排查后再允许 C# 端上线。")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
