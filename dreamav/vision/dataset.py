"""Bitremal 数据集：复用 corpus 的样本读取逻辑 + 四路特征 npz 缓存。

恶意样本仍在内存中从 ``zip::条目`` 解压（不落盘明文），良性读真实文件。
缓存布局（``data/cache/vision/``）::

    features.npz    raw uint8 (N,16384) / asm uint16 (N,512)
                    entropy float16 (N,512) / imports float16 (N,512)   ← V5（v4 为 1024）
                    label int8 (N,) / sha256 <U64 (N,)
    features.meta.json   样本数、维度、提取耗时、字段说明、样本顺序来源
    train.log      训练日志（train_vision.py 写）

V4 旧模型的缓存单独放在 ``data/cache/vision/v4/``（熵图 1024 维），回退时用
``--cache-dir data/cache/vision/v4`` 指定，避免新旧缓存互相覆盖。

为什么缓存：单样本四路提取约 5ms（V5，V4 约 22ms），一次训练要反复过数据多轮；
缓存后每轮只做 embedding 查表与卷积，CPU 上才可能跑得动。
"""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

import numpy as np

from ..config import CACHE_DIR
from ..data.corpus import Sample, load_manifest, read_sample
from .features import (
    ASM_SEQ,
    ENTROPY_DIM,
    IMPORT_DIM,
    RAW_BYTES,
    VISION_FEATURE_VERSION,
    extract_features,
    feature_spec,
)

VISION_CACHE_DIR = CACHE_DIR / "vision"
FEATURES_NPZ = "features.npz"
FEATURES_META = "features.meta.json"


# ------------------------------------------------------------------ 样本读取
def load_vision_samples(manifest: Path | str | None = None) -> list[Sample]:
    """读取 manifest（与主流水线共用同一个 csv 与解析器）。"""
    return load_manifest(Path(manifest) if manifest else None)


def _extract_job(sample: Sample) -> tuple[str, dict[str, np.ndarray] | None, str | None]:
    """单样本提取（可在子进程运行）。失败返回错误字符串，不抛异常。"""
    try:
        data = read_sample(sample)
        feats = extract_features(data)
        return sample.sha256, feats.as_dict(), None
    except Exception as exc:  # 语料损坏时不让整个缓存构建失败
        return sample.sha256, None, f"{type(exc).__name__}: {exc}"


# ------------------------------------------------------------------ 缓存
def cache_paths(cache_dir: Path | str | None = None) -> tuple[Path, Path]:
    root = Path(cache_dir) if cache_dir else VISION_CACHE_DIR
    return root / FEATURES_NPZ, root / FEATURES_META


def build_feature_cache(
    samples: Sequence[Sample] | None = None,
    cache_dir: Path | str | None = None,
    force: bool = False,
    workers: int = 0,
    verbose: bool = True,
) -> dict[str, Any]:
    """提取并保存四路特征缓存；已存在且样本数一致时直接复用。

    返回 ``{"raw","asm","entropy","imports","label","sha256","families",
    "locators","meta_path","reused","seconds","failed"}``。
    """
    samples = list(samples) if samples is not None else load_vision_samples()
    npz_path, meta_path = cache_paths(cache_dir)
    npz_path.parent.mkdir(parents=True, exist_ok=True)

    if npz_path.exists() and meta_path.exists() and not force:
        try:
            cached = load_feature_cache(cache_dir)
            previous = json.loads(meta_path.read_text(encoding="utf-8"))
            same = (
                len(cached["label"]) == len(samples)
                and previous.get("feature_version") == VISION_FEATURE_VERSION
                and list(cached["sha256"]) == [s.sha256 for s in samples]
            )
            if same:
                if verbose:
                    print(f"[缓存] 复用 {npz_path}（{len(samples)} 样本）")
                cached["reused"] = True
                cached["seconds"] = 0.0
                cached["failed"] = int(previous.get("failed", 0))
                return cached
            if verbose:
                print("[缓存] 已有缓存与当前 manifest 不一致，重新提取")
        except Exception as exc:  # 缓存损坏则重建
            if verbose:
                print(f"[缓存] 读取失败（{exc}），重新提取")

    n = len(samples)
    raw = np.zeros((n, RAW_BYTES), dtype=np.uint8)
    asm = np.zeros((n, ASM_SEQ), dtype=np.uint16)
    entropy = np.zeros((n, ENTROPY_DIM), dtype=np.float16)
    imports = np.zeros((n, IMPORT_DIM), dtype=np.float16)
    labels = np.asarray([s.label for s in samples], dtype=np.int8)
    shas = np.asarray([s.sha256 for s in samples])
    failed: list[str] = []

    started = time.time()
    if workers and workers > 1:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            for i, (sha, feats, err) in enumerate(pool.map(_extract_job, samples, chunksize=8)):
                if feats is None:
                    failed.append(f"{sha}: {err}")
                else:
                    raw[i] = feats["raw"]
                    asm[i] = feats["asm"]
                    entropy[i] = feats["entropy"].astype(np.float16)
                    imports[i] = feats["imports"].astype(np.float16)
                if verbose and (i + 1) % 500 == 0:
                    print(f"  特征缓存 {i + 1}/{n}  {time.time() - started:.0f}s", flush=True)
    else:
        for i, sample in enumerate(samples):
            sha, feats, err = _extract_job(sample)
            if feats is None:
                failed.append(f"{sha}: {err}")
            else:
                raw[i] = feats["raw"]
                asm[i] = feats["asm"]
                entropy[i] = feats["entropy"].astype(np.float16)
                imports[i] = feats["imports"].astype(np.float16)
            if verbose and (i + 1) % 500 == 0:
                print(f"  特征缓存 {i + 1}/{n}  {time.time() - started:.0f}s", flush=True)

    seconds = time.time() - started
    np.savez_compressed(
        npz_path,
        raw=raw,
        asm=asm,
        entropy=entropy,
        imports=imports,
        label=labels,
        sha256=shas,
    )
    meta = {
        "feature_version": VISION_FEATURE_VERSION,
        "n": int(n),
        "malicious": int(labels.sum()),
        "benign": int(n - labels.sum()),
        "families": len({s.family for s in samples if s.label == 1}),
        "seconds": round(seconds, 1),
        "failed": len(failed),
        "failed_examples": failed[:20],
        "workers": int(workers),
        "spec": feature_spec(),
        "dtypes": {"raw": "uint8", "asm": "uint16", "entropy": "float16", "imports": "float16"},
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    if verbose:
        print(
            f"[缓存] 写入 {npz_path}  {raw.shape}  {time.time() - started:.1f}s  "
            f"失败 {len(failed)} / {n}"
        )
    return {
        "raw": raw,
        "asm": asm,
        "entropy": entropy,
        "imports": imports,
        "label": labels,
        "sha256": shas,
        "families": np.asarray([s.family for s in samples]),
        "locators": np.asarray([s.locator for s in samples]),
        "meta_path": str(meta_path),
        "reused": False,
        "seconds": round(seconds, 1),
        "failed": len(failed),
    }


def load_feature_cache(cache_dir: Path | str | None = None) -> dict[str, Any]:
    """只读加载缓存（不带 family / locator；需要时按 manifest 顺序对齐）。"""
    npz_path, meta_path = cache_paths(cache_dir)
    if not npz_path.exists():
        raise FileNotFoundError(f"特征缓存不存在: {npz_path}（先运行 tools/train_vision.py 或 build_feature_cache）")
    blob = np.load(npz_path)
    return {
        "raw": blob["raw"],
        "asm": blob["asm"],
        "entropy": blob["entropy"],
        "imports": blob["imports"],
        "label": blob["label"],
        "sha256": blob["sha256"],
        "meta_path": str(meta_path),
    }


def cache_summary(cache_dir: Path | str | None = None) -> dict[str, Any]:
    npz_path, meta_path = cache_paths(cache_dir)
    if meta_path.exists():
        return json.loads(meta_path.read_text(encoding="utf-8"))
    return {"exists": npz_path.exists()}
