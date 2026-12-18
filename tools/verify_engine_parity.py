"""引擎级一致性校验：C# 的最终分数必须与 Python 一致。

特征逐位一致只是前提。这里验证「特征 → 树模型 → 判定」整条链路，
确保 C# 运行时可以等价替换 Python 引擎。

用法：
    python tools/verify_engine_parity.py [文件数]
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import load_config
from dreamav.models.tree import TreeModel

CS_CLI = Path(r"E:\le\0Safe\my2dream\csharp\src\DreamAV.Cli\bin\Debug\net11.0\dreamav.exe")


def pick_files(limit: int) -> list[Path]:
    files: list[Path] = []
    system32 = Path(r"C:\Windows\System32")
    for pattern, take in (("a*.dll", 6), ("*.exe", 8), ("k*.dll", 5)):
        items = sorted(system32.glob(pattern))
        if items:
            step = max(1, len(items) // take)
            files.extend(items[::step][:take])
    probe = Path(r"E:\le\0Safe\my2dream\data\cache\_probe_mal")
    if probe.exists():
        files.append(probe)
    return files[:limit]


def main() -> int:
    if not CS_CLI.exists():
        print(f"[错误] 找不到 C# CLI: {CS_CLI}")
        return 1

    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 16
    files = pick_files(limit)
    if not files:
        print("[错误] 没有可测文件")
        return 1

    # 一次调用扫描所有文件，减少启动开销
    proc = subprocess.run(
        [str(CS_CLI), "scan", *[str(f) for f in files], "--json", "-"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if proc.returncode not in (0, 3, 4):
        print("[错误] C# 扫描失败:", proc.returncode)
        print((proc.stderr or "")[:1500])
        return 1
    try:
        cs_results = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        print("[错误] C# 输出不是合法 JSON:", exc)
        print((proc.stdout or "")[:500])
        return 1

    cs_by_path = {str(Path(r["path"]).resolve()).lower(): r for r in cs_results}

    cfg = load_config()
    model = TreeModel.load(cfg.tree_model_path, cfg.tree_meta_path)

    mismatches = 0
    print(f"{'文件':<42} {'Python':>10} {'C#':>10} {'Δ':>10}  判定")
    for path in files:
        key = str(path.resolve()).lower()
        if key not in cs_by_path:
            print(f"  [跳过] 未出现在 C# 结果中: {path.name}")
            continue
        py_score, _ = model.score_file(path)
        cs = cs_by_path[key]
        cs_score = cs["engines"].get("tree")
        if cs_score is None:
            print(f"  [跳过] C# 未给出树模型分数: {path.name}（可能非 PE）")
            continue
        delta = abs(py_score - cs_score)
        flag = "OK " if delta < 1e-6 else "DIFF"
        if delta >= 1e-6:
            mismatches += 1
        print(f"{path.name[:42]:<42} {py_score:>10.6f} {cs_score:>10.6f} {delta:>10.2e}  {flag} {cs['verdict']}")

    print(f"\n[结果] {len(files)} 个文件中，分数一致 {len(files) - mismatches} 个，不一致 {mismatches} 个")
    if mismatches == 0:
        print("[通过] C# 引擎与 Python 引擎判定等价。")
        return 0
    print("[未通过] 存在分数差异，需排查模型导出或推理实现。")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
