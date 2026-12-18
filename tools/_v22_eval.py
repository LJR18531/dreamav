"""V22 三个旁路检索引擎重训/重建的共享工具（新文件，不改动原有脚本）。

- 只读 ``data/cache`` 与 ``data/corpus``，从不写回源素材；
- 所有指标都在本文件里用真实数组算出来，不做任何估算/插值；
- 旧模型目录一律不碰，新产物写 ``data/models/{fingerprint,openset,knn}_v22/``。
"""

from __future__ import annotations

import csv
import hashlib
import json
import time
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

ROOT = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------- 数据路径
# 污染版 v22 语料（含 live_heldout/live_oct，留作文档证据；训练一律不用）
CACHE_V22 = ROOT / "data" / "cache" / "v10" / "v22" / "features.npz"
# 干净 v22 语料（lead 重建：23,741 行 = 11,305 恶意 : 12,436 良性，已剔除 live_*）
CACHE_V22_CLEAN = ROOT / "data" / "cache" / "v10" / "v22_clean" / "features.npz"
MANIFEST_V22_CLEAN = ROOT / "data" / "corpus" / "manifest_v22_clean.csv"
MANIFEST_V22_POLLUTED = ROOT / "data" / "corpus" / "manifest_v22_train_1to11.csv"
SMOKE_CACHE = ROOT / "data" / "cache" / "v10" / "v22_clean_smoke2k" / "features.npz"
EVAL_CACHE = ROOT / "data" / "cache" / "v10_eval"
BENIGN_13397 = EVAL_CACHE / "benign_13397" / "features.npz"
BENIGN_4K = EVAL_CACHE / "benign_4k" / "features.npz"
LIVE_HELDOUT = EVAL_CACHE / "live_heldout" / "features.npz"
LIVE_OCT = EVAL_CACHE / "live_oct_heldout" / "features.npz"
MANIFEST_HN_EVAL = ROOT / "data" / "corpus" / "manifest_benign_hn_eval.csv"

MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"

SEED = 20261114
SMOKE_ROWS = 2000


# ---------------------------------------------------------------- 通用 I/O
def jsonable(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [jsonable(v) for v in obj]
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    if isinstance(obj, (np.floating, np.integer)):
        value = obj.item()
        return value if np.isfinite(value) else None
    if isinstance(obj, float):
        return obj if np.isfinite(obj) else None
    if isinstance(obj, Path):
        return str(obj)
    return obj


def write_json(path: Path | str, obj: Any) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(jsonable(obj), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def read_json(path: Path | str, default: Any = None) -> Any:
    path = Path(path)
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def sha_list_hash(shas: Iterable[str]) -> str:
    h = hashlib.sha256()
    for s in sorted(str(x) for x in shas):
        h.update(s.encode())
        h.update(b"\n")
    return h.hexdigest()


def file_mb(path: Path | str) -> float:
    return round(float(Path(path).stat().st_size) / (1024.0 * 1024.0), 2)


# ---------------------------------------------------------------- 数据装载
def load_cache(path: Path | str) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """读特征缓存，返回 X float32 / y int8 / sha str / families str。"""
    arr = np.load(str(path), allow_pickle=True)
    X = np.asarray(arr["X"], dtype=np.float32)
    y = np.asarray(arr["y"], dtype=np.int8)
    sha = np.asarray([str(s) for s in arr["sha"]])
    families = np.asarray([str(f) for f in arr["families"]])
    return X, y, sha, families


def hn_sha_set() -> set[str]:
    """manifest_benign_hn_eval.csv 的 6,775 条硬负例 sha（小写）。"""
    out: set[str] = set()
    with MANIFEST_HN_EVAL.open(encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            sha = (row.get("sha256") or "").strip().lower()
            if sha:
                out.add(sha)
    return out


def hn_mask_for(shas: Sequence[str]) -> np.ndarray:
    hn = hn_sha_set()
    return np.asarray([str(s).lower() in hn for s in shas], dtype=bool)


def eval_sets() -> dict[str, dict[str, Any]]:
    """四个评估集（绝不进训练）：live_heldout / live_oct / benign_13397(+6,775 HN) / benign_4k。"""
    out: dict[str, dict[str, Any]] = {}
    for name, path in (
        ("live_heldout", LIVE_HELDOUT),
        ("live_oct_heldout", LIVE_OCT),
        ("benign_13397", BENIGN_13397),
        ("benign_4k", BENIGN_4K),
    ):
        X, y, sha, families = load_cache(path)
        out[name] = {"X": X, "y": y, "sha": sha, "families": families, "path": str(path)}
    hn = hn_mask_for(out["benign_13397"]["sha"])
    out["benign_13397"]["hn_mask"] = hn
    out["benign_13397"]["n_hn"] = int(hn.sum())
    return out


# ---------------------------------------------------------------- 指标
def tpr_at_fpr(pos: np.ndarray, neg: np.ndarray, fpr: float) -> dict[str, float]:
    """在 neg（负类/良性）上取 fpr 分位阈值，返回 pos 的召回。"""
    pos = np.asarray(pos, dtype=np.float64)
    neg = np.asarray(neg, dtype=np.float64)
    if len(pos) == 0 or len(neg) == 0:
        return {"tpr": float("nan"), "threshold": float("nan"), "fpr": float("nan"),
                "n_pos": int(len(pos)), "n_neg": int(len(neg))}
    thr = float(np.quantile(neg, 1.0 - float(fpr), method="higher"))
    return {
        "tpr": float((pos >= thr).mean()),
        "threshold": thr,
        "fpr": float((neg >= thr).mean()),
        "n_pos": int(len(pos)),
        "n_neg": int(len(neg)),
    }


def recall_at_threshold(scores: np.ndarray, threshold: float) -> float:
    scores = np.asarray(scores, dtype=np.float64)
    return float((scores >= float(threshold)).mean()) if len(scores) else float("nan")


def roc_auc(known: np.ndarray, unknown: np.ndarray) -> float:
    """AUROC（unknown=正类，分数越大越未知）。"""
    from sklearn.metrics import roc_auc_score

    known = np.asarray(known, dtype=np.float64)
    unknown = np.asarray(unknown, dtype=np.float64)
    if len(known) == 0 or len(unknown) == 0:
        return float("nan")
    y = np.r_[np.ones(len(unknown)), np.zeros(len(known))]
    return float(roc_auc_score(y, np.r_[unknown, known]))


# ---------------------------------------------------------------- 引擎阈值（只读 config）
def engine_thresholds() -> dict[str, Any]:
    """读 dreamav.config 的真实默认值（不修改）。"""
    from dreamav.config import load_config

    cfg = load_config()
    return {
        "suspicious_threshold": float(cfg.get("verdict.suspicious_threshold", 0.35)),
        "malicious_threshold": float(cfg.get("verdict.malicious_threshold", 0.75)),
        "knn": {
            "enabled": bool(cfg.get("knn.enabled", True)),
            "k": int(cfg.get("knn.k", 5)),
            "min_ratio": float(cfg.get("knn.min_ratio", 1.0)),
            "min_similarity": float(cfg.get("knn.min_similarity", 0.7)),
        },
        "openset": {
            "enabled": bool(cfg.get("openset.enabled", True)),
            "gray_low": float(cfg.get("openset.gray_low", 0.05)),
            "gray_high": float(cfg.get("openset.gray_high", 0.75)),
        },
        "fusion": {
            "tree_weight": float(cfg.get("fusion.tree_weight", 0.8)),
            "cnn_weight": float(cfg.get("fusion.cnn_weight", 0.2)),
        },
    }


# ---------------------------------------------------------------- 基座树（只读）
def detect_base_tree() -> Path | None:
    """优先用 v22 树（他人产出）；没有就退回 v21 生产树，并在报告里写明。"""
    for name in ("tree_v22_big.txt", "tree_v22.txt", "tree_v21_big.txt", "tree_v21_11.txt"):
        p = MODELS / name
        if p.exists():
            return p
    return None


def base_tree_scores(tree_path: Path | str | None, X: np.ndarray) -> np.ndarray:
    """lightgbm 基座在给定特征矩阵上的真实分数。"""
    import lightgbm as lgb

    booster = lgb.Booster(model_file=str(tree_path))
    num = booster.num_feature()
    if int(num) != int(X.shape[1]):
        raise RuntimeError(f"基座树特征维度 {num} != {X.shape[1]}")
    return np.asarray(booster.predict(np.asarray(X, dtype=np.float32)), dtype=np.float64)


# ---------------------------------------------------------------- smoke 子集
def build_smoke_cache(dst: Path | str = SMOKE_CACHE, src: Path | str = CACHE_V22_CLEAN,
                      n: int = SMOKE_ROWS, seed: int = SEED) -> dict[str, Any]:
    """按家族比例抽 2,000 条子集（保留家族结构，保证 family split 仍可构建）。

    规则：每个恶意家族抽 round(家族样本数 * n/总行数)（至少 1 条），良性补足到 n 条。
    这样大/中/小家族的比例与全量一致，``build_family_split`` 的四种角色都能出现。
    """
    dst = Path(dst)
    if dst.exists():
        arr = np.load(str(dst), allow_pickle=True)
        return {"path": str(dst), "rows": int(len(arr["y"])), "cached": True,
                "malicious": int(arr["y"].sum()), "benign": int((arr["y"] == 0).sum())}
    X, y, sha, families = load_cache(src)
    frac = float(n) / float(len(y))
    rng = np.random.default_rng(seed)
    picked: list[int] = []
    for fam in sorted(set(str(f) for f in families[y == 1])):
        idx = np.flatnonzero((y == 1) & (families == fam))
        k = max(1, int(round(len(idx) * frac)))
        k = min(k, len(idx))
        picked.extend(int(v) for v in rng.choice(idx, size=k, replace=False))
    picked = sorted(set(picked))
    need = int(n) - len(picked)
    ben_idx = np.flatnonzero(y == 0)
    if need > 0:
        picked.extend(int(v) for v in rng.choice(ben_idx, size=min(need, len(ben_idx)), replace=False))
    idx = np.sort(np.asarray(sorted(set(picked)), dtype=np.int64))
    dst.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        dst, X=X[idx], y=y[idx], sha=sha[idx], families=families[idx],
        ok=np.ones(len(idx), dtype=bool),
    )
    return {"path": str(dst), "rows": int(len(idx)), "cached": False,
            "malicious": int((y[idx] == 1).sum()), "benign": int((y[idx] == 0).sum())}


# ---------------------------------------------------------------- 数据完整性（v22 语料）
def row_digests(X: np.ndarray) -> list[bytes]:
    """每行特征向量（float32 逐位）的 16 字节摘要，用于找「同内容不同 sha」的重复行。"""
    return [hashlib.blake2b(np.ascontiguousarray(r, dtype=np.float32).tobytes(),
                            digest_size=16).digest() for r in np.asarray(X, dtype=np.float32)]


def v22_cache_shas(cache: Path | str = CACHE_V22_CLEAN) -> set[str]:
    arr = np.load(str(cache), allow_pickle=False)
    return set(str(s).lower() for s in arr["sha"])


def eval_set_shas(path: Path | str) -> set[str]:
    arr = np.load(str(path), allow_pickle=False)
    return set(str(s).lower() for s in arr["sha"])


def contamination_report(cache: Path | str = CACHE_V22_CLEAN) -> dict[str, Any]:
    """训练语料 vs 评估集的真实交叠（只读核对，不改数据）。

    污染版 v22 语料（``CACHE_V22``）里 live_heldout 1,013/1,015、live_oct 139/141 都在训练集里
    （manifest_v22_train_1to11.csv 里则是 1,015/1,015 + 141/141）；
    干净语料（``CACHE_V22_CLEAN``）应当为 0。benign_13397 / benign_4k 与语料 sha 无交集，
    但有少量「同特征不同 sha」的重复行，做负类时应排除。
    """
    v22 = load_cache(cache)
    train_dig = set(row_digests(v22[0]))
    train_shas = set(str(s).lower() for s in v22[2])
    out: dict[str, Any] = {"cache": str(cache), "cache_rows": int(len(v22[2])),
                           "cache_malicious": int(v22[1].sum()),
                           "cache_benign": int((v22[1] == 0).sum()), "sets": {}}
    for name, path in (("live_heldout", LIVE_HELDOUT), ("live_oct_heldout", LIVE_OCT),
                       ("benign_13397", BENIGN_13397), ("benign_4k", BENIGN_4K)):
        X, y, sha, _ = load_cache(path)
        dig = row_digests(X)
        shas = [str(s).lower() for s in sha]
        out["sets"][name] = {
            "n": int(len(shas)),
            "sha_in_cache": int(sum(1 for s in shas if s in train_shas)),
            "exact_feature_dup_with_train": int(sum(1 for d in dig if d in train_dig)),
        }
    out["ok_no_leak"] = all(v["sha_in_cache"] == 0 for v in out["sets"].values())
    return out


def clean_benign(cache: Path | str = CACHE_V22_CLEAN) -> dict[str, Any]:
    """benign_13397 / benign_4k 去掉与训练行特征逐位相同的行（负类去污染）。"""
    v22 = load_cache(cache)
    train_dig = set(row_digests(v22[0]))
    out: dict[str, Any] = {}
    for name, path in (("benign_13397", BENIGN_13397), ("benign_4k", BENIGN_4K)):
        X, y, sha, families = load_cache(path)
        dig = row_digests(X)
        keep = np.asarray([d not in train_dig for d in dig], dtype=bool)
        hn = np.zeros(len(X), dtype=bool)
        if name == "benign_13397":
            hn = hn_mask_for(sha)
        out[name] = {
            "X": X[keep], "y": y[keep], "sha": sha[keep], "families": families[keep],
            "hn_mask": hn[keep], "keep": keep,
            "n_total": int(len(X)), "n_clean": int(keep.sum()),
            "n_excluded_feature_dup": int((~keep).sum()),
            "n_hn_clean": int((hn & keep).sum()),
        }
    return out


def clean_novel_queries(cache: Path | str = CACHE_V22_CLEAN) -> dict[str, Any]:
    """训练语料的家族隔离测试集（未参与该语料训练）中，再排除旧模型/旧树训练见过的行。

    - 指纹旧模型（v6）训练缓存 data/cache/features.npz：排除其 sha；
    - 基座树 tree_v21* 训练缓存 data/cache/v10/v21_11/features.npz：排除其 sha。
    返回 clean_for_v6 与 clean_for_both 两个掩码。
    """
    from dreamav.scan.fingerprint import build_family_split

    X, y, sha, families = load_cache(cache)
    split = build_family_split(y, families, seed=SEED)
    test = np.asarray(split.test)
    test_shas = np.asarray([str(s).lower() for s in sha[test]])
    v6 = np.load(str(ROOT / "data" / "cache" / "features.npz"), allow_pickle=False)
    v6_shas = set(str(s).lower() for s in v6["sha"])
    v21_path = ROOT / "data" / "cache" / "v10" / "v21_11" / "features.npz"
    v21_shas: set[str] = set()
    if v21_path.exists():
        v21_shas = set(str(s).lower() for s in np.load(str(v21_path), allow_pickle=False)["sha"])
    keep_v6 = np.asarray([s not in v6_shas for s in test_shas], dtype=bool)
    keep_v21 = np.asarray([s not in v21_shas for s in test_shas], dtype=bool)
    return {
        "cache": str(cache),
        "test_idx": test,
        "X": X[test],
        "y": y[test],
        "sha": sha[test],
        "families": families[test],
        "clean_for_v6": keep_v6,
        "clean_for_both": keep_v6 & keep_v21,
        "n_test": int(len(test)),
        "n_clean_for_v6": int(keep_v6.sum()),
        "n_clean_for_both": int((keep_v6 & keep_v21).sum()),
        "n_in_v6_train": int((~keep_v6).sum()),
        "n_in_v21_train": int((~keep_v21).sum()),
    }


def live_novel_family_mask(cache: Path | str = CACHE_V22_CLEAN) -> dict[str, Any]:
    """live_heldout 里「家族名不在训练语料」的子集（真正的新家族），用于公平的开放集召回。

    实测：1,015 条里 655 条的 family 是语料里已有的 ``Unknown`` 大桶（对模型是已知标签），
    只有 360 条属于语料没有的家族（LummaStealer 等）——这部分才是严格意义上的新家族。
    """
    X, y, sha, families = load_cache(cache)
    train_fams = set(str(f) for f in families[y == 1])
    live = load_cache(LIVE_HELDOUT)
    lf = np.asarray([str(f) for f in live[3]])
    novel = np.asarray([f not in train_fams for f in lf], dtype=bool)
    return {
        "n_total": int(len(lf)),
        "n_novel_family": int(novel.sum()),
        "n_known_family": int((~novel).sum()),
        "mask": novel,
        "known_family_values": sorted(set(lf[~novel].tolist())),
        "novel_family_counts": {
            k: int(v) for k, v in sorted(
                ((f, int(np.sum(lf == f))) for f in set(lf[novel].tolist())),
                key=lambda kv: -kv[1])[:12]},
    }


# ---------------------------------------------------------------- 小工具
def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def elapsed(t0: float) -> float:
    return round(time.time() - t0, 1)
