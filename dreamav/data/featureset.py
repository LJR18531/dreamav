"""把样本清单批量转换成特征矩阵，并缓存为 .npz。

特征提取是 CPU 密集且受 GIL 限制的纯 Python 计算，因此用**多进程**并行。
缓存以清单内容哈希为键，清单不变则直接复用，避免重复提取。
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

import numpy as np

from ..config import ANALYSIS_MAX_BYTES, CACHE_DIR, load_config
from ..features.pe_features import FEATURE_DIM, FEATURE_SET_NAME, PEFeatureExtractor
from .corpus import Sample, read_sample

FEATURES_NPZ = "features.npz"
FEATURES_META = "features.meta.json"


def _analysis_max_bytes() -> int:
    """读取上限与生产扫描同一口径（scan.max_file_bytes），不再写死 64MB。"""
    try:
        value = int(load_config().get("scan.max_file_bytes", ANALYSIS_MAX_BYTES))
    except Exception:  # pragma: no cover - 配置坏掉也要能跑
        value = ANALYSIS_MAX_BYTES
    return max(1, value)


def _extract_one(sample: Sample, max_bytes: int = ANALYSIS_MAX_BYTES) -> tuple[str, np.ndarray, bool, str]:
    """子进程任务：读样本字节 -> 特征向量。"""
    try:
        data = read_sample(sample, max_bytes=int(max_bytes))
        result = PEFeatureExtractor().extract(data)
        return sample.sha256, result.vector, result.ok, result.error or ""
    except Exception as exc:  # 单个样本失败不能拖垮整个数据集
        return sample.sha256, np.zeros(FEATURE_DIM, dtype=np.float32), False, f"{type(exc).__name__}: {exc}"


def _manifest_fingerprint(samples: Sequence[Sample], max_bytes: int = ANALYSIS_MAX_BYTES) -> str:
    h = hashlib.sha256()
    for s in sorted(samples, key=lambda x: x.sha256):
        h.update(f"{s.sha256}:{s.label}".encode())
    h.update(FEATURE_SET_NAME.encode())
    h.update(str(FEATURE_DIM).encode())
    # 读取上限也进指纹：上限从 64MB 改成 256MB 后，大文件特征会变，
    # 旧缓存必须失效，否则训练会静默用「截断口径」的特征。
    h.update(f"max_bytes={int(max_bytes)}".encode())
    return h.hexdigest()[:16]


def extract_feature_matrix(
    samples: Sequence[Sample],
    cache_dir: Path | None = None,
    workers: int | None = None,
    force: bool = False,
    verbose: bool = True,
    max_bytes: int | None = None,
) -> tuple[np.ndarray, np.ndarray, list[str], dict]:
    """返回 (X, y, sha 列表, meta)。行顺序按 sha256 排序，保证可复现。

    ``max_bytes``：单样本读取上限，默认取配置 ``scan.max_file_bytes``（256MB），
    与生产扫描同一口径——训练特征不能比推理少读一半文件。
    """
    cache_dir = Path(cache_dir) if cache_dir else CACHE_DIR
    cache_dir.mkdir(parents=True, exist_ok=True)
    max_bytes = int(max_bytes) if max_bytes else _analysis_max_bytes()
    ordered = sorted(samples, key=lambda s: s.sha256)
    fingerprint = _manifest_fingerprint(ordered, max_bytes)
    npz_path = cache_dir / FEATURES_NPZ
    meta_path = cache_dir / FEATURES_META

    if not force and npz_path.exists() and meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if meta.get("fingerprint") == fingerprint:
                arr = np.load(npz_path, allow_pickle=False)
                if verbose:
                    print(f"[特征] 命中缓存 {npz_path.name}（{meta['count']} 条, {meta['dim']} 维）")
                return arr["X"], arr["y"], list(arr["sha"]), meta
        except Exception as exc:  # 缓存损坏则重新计算
            if verbose:
                print(f"[特征] 缓存不可用，重新提取: {exc}")

    n = len(ordered)
    if n == 0:
        raise ValueError("样本清单为空")

    workers = workers or max(1, min(16, (os.cpu_count() or 4) - 2))
    X = np.zeros((n, FEATURE_DIM), dtype=np.float32)
    y = np.zeros(n, dtype=np.int8)
    ok = np.zeros(n, dtype=bool)
    errors: list[str] = []
    index_by_sha = {s.sha256: i for i, s in enumerate(ordered)}

    started = time.time()
    if verbose:
        print(f"[特征] 开始提取 {n} 个样本（{workers} 进程，单样本读取上限 {max_bytes / 1048576:.0f}MB）...")
    try:
        from tqdm import tqdm

        # 非交互环境（后台任务/管道）禁用进度条，否则会把日志刷爆
        interactive = bool(getattr(sys.stderr, "isatty", lambda: False)())
        progress = tqdm(total=n, desc="特征提取", unit="样本", ncols=88, disable=not interactive)
    except Exception:  # pragma: no cover
        progress = None

    with ProcessPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_extract_one, s, max_bytes) for s in ordered]
        done = 0
        for fut in as_completed(futures):
            sha, vector, valid, err = fut.result()
            i = index_by_sha[sha]
            X[i] = vector
            y[i] = ordered[i].label
            ok[i] = valid
            if err and len(errors) < 50:
                errors.append(f"{sha[:12]}: {err}")
            done += 1
            if progress is not None:
                progress.update(1)
            elif verbose and done % 500 == 0:
                print(f"  已处理 {done}/{n}")
    if progress is not None:
        progress.close()

    elapsed = time.time() - started
    meta = {
        "fingerprint": fingerprint,
        "feature_set": FEATURE_SET_NAME,
        "dim": FEATURE_DIM,
        "count": n,
        "max_bytes": max_bytes,
        "malicious": int(y.sum()),
        "benign": int(n - y.sum()),
        "parse_ok": int(ok.sum()),
        "parse_ok_ratio": round(float(ok.mean()) if n else 0.0, 4),
        "elapsed_seconds": round(elapsed, 1),
        "samples_per_second": round(n / elapsed, 1) if elapsed > 0 else 0.0,
        "errors_sample": errors,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    np.savez_compressed(
        npz_path,
        X=X,
        y=y,
        sha=np.asarray([s.sha256 for s in ordered]),
        ok=ok,
        families=np.asarray([s.family for s in ordered]),
    )
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    if verbose:
        print(
            f"[特征] 完成：{n} 条 / {FEATURE_DIM} 维 / PE 解析成功 {meta['parse_ok_ratio']*100:.1f}% "
            f"/ 耗时 {elapsed:.1f}s ({meta['samples_per_second']} 样本/秒)"
        )
        print(f"[特征] 缓存 -> {npz_path}")
    return X, y, [s.sha256 for s in ordered], meta


def load_cached_features(cache_dir: Path | None = None) -> tuple[np.ndarray, np.ndarray, list[str], dict]:
    cache_dir = Path(cache_dir) if cache_dir else CACHE_DIR
    npz_path = cache_dir / FEATURES_NPZ
    meta_path = cache_dir / FEATURES_META
    if not npz_path.exists():
        raise FileNotFoundError(f"特征缓存不存在: {npz_path}")
    arr = np.load(npz_path, allow_pickle=False)
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    return arr["X"], arr["y"], list(arr["sha"]), meta
