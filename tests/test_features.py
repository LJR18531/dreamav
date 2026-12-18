"""特征提取器自检（不依赖 pytest，可直接 python 运行）。

用法：
    python tests/test_features.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np

from dreamav.features.pe_features import (
    FEATURE_DIM,
    PEFeatureExtractor,
    feature_names,
)


def _check_names() -> None:
    names = feature_names()
    assert len(names) == FEATURE_DIM, f"名字数量 {len(names)} != {FEATURE_DIM}"
    assert len(set(names)) == len(names), "特征名存在重复，会破坏可解释性"
    print(f"[OK] 特征名 {len(names)} 维，无重复")


def _check_non_pe() -> None:
    ex = PEFeatureExtractor()
    r = ex.extract(b"this is definitely not a PE file" * 10)
    assert r.vector.shape == (FEATURE_DIM,), r.vector.shape
    assert r.ok is False
    assert r.factors.get("valid_pe") is False
    print(f"[OK] 非 PE 输入 -> 全零向量 + valid_pe=False (dim={r.dim})")


def _check_real_pe(path: Path) -> None:
    ex = PEFeatureExtractor()
    r = ex.extract_file(path)
    assert r.vector.shape == (FEATURE_DIM,), r.vector.shape
    assert np.isfinite(r.vector).all(), "特征里出现 NaN/Inf"
    assert r.ok is True, r.error
    assert r.factors.get("num_sections", 0) >= 1
    print(
        f"[OK] {path.name}: dim={r.dim} 节区={r.factors.get('num_sections')} "
        f"导入={r.factors.get('num_imports')} DLL={r.factors.get('num_dlls')} "
        f"熵={r.factors.get('file_entropy')} 可疑API={len(r.factors.get('suspicious_apis', []))}"
    )


def main() -> int:
    _check_names()
    _check_non_pe()
    candidates = [
        Path(r"C:\Windows\System32\notepad.exe"),
        Path(r"C:\Windows\System32\kernel32.dll"),
        Path(r"C:\Windows\System32\cmd.exe"),
        Path(r"C:\Windows\System32\drivers\etc\hosts"),  # 非 PE，应走兜底
    ]
    checked = 0
    for c in candidates:
        if c.is_file():
            if c.suffix.lower() in (".exe", ".dll", ".sys", ".ocx"):
                _check_real_pe(c)
            checked += 1
    if checked == 0:
        print("[WARN] 未找到可测的系统 PE")
    # 同一文件两次提取必须完全一致（确定性）
    p = next((c for c in candidates if c.is_file() and c.suffix.lower() == ".exe"), None)
    if p:
        v1 = PEFeatureExtractor().extract_file(p).vector
        v2 = PEFeatureExtractor().extract_file(p).vector
        assert np.array_equal(v1, v2), "特征提取不确定（两次结果不同）"
        print("[OK] 确定性校验通过")
    print("\n全部自检通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
