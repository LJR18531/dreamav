"""时间感知对比学习：把 PE 编译时间当**分组标签**（不是特征）。

问题
----
V8 已证实「时代捷径」：模型若能用编译时间特征，随机切分 AUC 0.9992 是虚高；把 3 个时间戳特征
置零（`dreamav-pe-v5-nostamp`）后时间外切分 AUC 0.9740 才是真实水平。时间戳不能再进特征，
但**可以当对比学习的正对标签**——同家族跨时间桶的样本作为正对，强迫编码器忽略编译器/年代差异、
抓住家族核心恶意行为。

本模块只做「时间侧」的四件事，不修改 V6 的编码器/损失/推理：
1. **时间读取**：直接从样本原始字节的 PE 文件头读 ``TimeDateStamp``（``e_lfanew+8``），
   与 ``pefile`` 的 ``factors["timestamp"]`` 逐条一致；时间表可落盘复用。**不执行任何样本。**
2. **时间分桶**：绝对 N 年桶（默认 3 年，锚点 1990）或族内时间三分位；无效时间戳记 ``-1``。
3. **加权 SupCon**：同 class 全组合正对 / 只跨桶正对 / 跨桶加权三种模式，温度 τ、权重 λ、总权重 β 可配；
   只在恶意类 anchor 上算（良性单类不参与，避免 5,000+ 条良性跨 40 年淹没对比项）。
4. **时间侧指标**：留出家族的跨桶同族余弦（含同桶/跨桶/跨家族诊断）、
   「晚于全部训练样本」的查询检索与检出（按类自己的训练时间线定义未来）、配对 bootstrap 工具。

设计约定（与 `docs/V8_TEMPORAL.md` 的预注册一致）
----------------------------------------------
- 有效时间窗口：1990-01-01 ≤ ts < 2030-01-01，窗口外/0 → ``bucket = -1`` 且不参与时间对比项。
- ``L = L_anchor + β · L_time``，``L_time`` 是加权 SupCon：
  ``-Σ w_ij log(exp(z_i·z_j/τ)/Σ_k exp(z_i·z_k/τ)) / Σ w_ij``。
- ``temporal_cross`` 模式下"同 class 同桶"既不是正对也不在分母里（纯时间对比）；
  ``temporal_weighted`` 模式下同 class 对全部是正对、跨桶对权重 λ。
"""

from __future__ import annotations

import csv
import datetime as _dt
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

try:  # torch 只在训练/评估时需要
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
except Exception as exc:  # pragma: no cover
    raise RuntimeError("时间对比学习需要 PyTorch（CPU 版即可）") from exc

from ..config import CACHE_DIR, CORPUS_DIR, MODELS_DIR

DEFAULT_MANIFEST = CORPUS_DIR / "manifest.csv"
DEFAULT_CACHE = CACHE_DIR / "features.npz"
DEFAULT_TIMESTAMP_CSV = MODELS_DIR / "fingerprint_temporal" / "timestamps.csv"

# 有效编译时间窗口（与 tools/eval_temporal.py 一致的 1990–2030）
TS_MIN = 631152000       # 1990-01-01T00:00:00Z
TS_MAX = 1893456000      # 2030-01-01T00:00:00Z
BUCKET_ANCHOR_YEAR = 1990
DEFAULT_BUCKET_WIDTH = 3
INVALID_BUCKET = -1
_TS_HEAD_BYTES = 64 * 1024


# --------------------------------------------------------------------- 时间读取
def utc_year(ts: float | int) -> int:
    """UTC 年份（不依赖本地时区，避免复现时漂移）。"""
    return int(
        _dt.datetime.fromtimestamp(float(ts), tz=_dt.timezone.utc).year
    )


def pe_timestamp_from_bytes(data: bytes) -> int | None:
    """从 PE 原始字节读 ``TimeDateStamp``；非 PE/头不完整返回 ``None``。

    只读前 64KB 就够：``e_lfanew`` 指向的 COFF 头在正常 PE 里都在文件头部，
    解析逻辑与 ``C#``/pefile 一致（MZ → e_lfanew → PE\\0\\0 → +8）。
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    if e_lfanew <= 0 or e_lfanew + 12 > len(data):
        return None
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    return int.from_bytes(data[e_lfanew + 8 : e_lfanew + 12], "little")


def _timestamp_worker(item: dict) -> dict:
    """进程池 worker：只读文件头、不执行样本。"""
    from dreamav.data.corpus import Sample, read_sample

    row = {
        "sha256": item["sha256"], "label": item["label"], "family": item["family"],
        "kind": item["kind"], "timestamp_raw": "", "year": "", "valid_pe": 0, "error": "",
    }
    try:
        sample = Sample(
            sha256=item["sha256"], label=int(item["label"]), size=int(item["size"]),
            family=item["family"], kind=item["kind"], locator=item["locator"],
        )
        head = read_sample(sample, max_bytes=_TS_HEAD_BYTES)
        ts = pe_timestamp_from_bytes(head)
        if ts is None:
            row["error"] = "not_pe"
            return row
        row["valid_pe"] = 1
        row["timestamp_raw"] = str(int(ts))
        if TS_MIN <= ts < TS_MAX:
            row["year"] = str(utc_year(ts))
        elif ts == 0:
            row["year"] = "0"
        elif ts >= TS_MAX:
            row["year"] = "future"
        else:
            row["year"] = "pre1990"
        return row
    except Exception as exc:  # pragma: no cover - 坏样本/缺文件
        row["error"] = f"{type(exc).__name__}: {exc}"[:160]
        return row


def read_timestamp_csv(path: Path | str = DEFAULT_TIMESTAMP_CSV) -> dict[str, dict[str, str]]:
    path = Path(path)
    if not path.exists():
        return {}
    with path.open(newline="", encoding="utf-8") as fh:
        return {row["sha256"]: row for row in csv.DictReader(fh)}


def load_timestamp_table(
    cache: Path | str = DEFAULT_CACHE,
    csv_path: Path | str = DEFAULT_TIMESTAMP_CSV,
    *,
    strict: bool = True,
) -> tuple[np.ndarray, np.ndarray]:
    """返回与 cache 行号对齐的 ``(timestamp_float, valid)`` 两个数组。

    ``timestamps.csv`` 缺条目时默认报错（``strict=True``），用
    :func:`ensure_timestamp_table` 生成；``strict=False`` 时缺条目记 NaN/无效。
    """
    arr = np.load(str(cache), allow_pickle=False)
    sha = [str(s) for s in arr["sha"]]
    table = read_timestamp_csv(csv_path)
    ts = np.full(len(sha), np.nan, dtype=np.float64)
    valid = np.zeros(len(sha), dtype=bool)
    missing: list[str] = []
    for i, s in enumerate(sha):
        row = table.get(s)
        if row is None:
            missing.append(s)
            continue
        raw = row.get("timestamp_raw", "")
        if raw in ("", None):
            # valid_pe=0 表示"解析过、确实不是 PE/解析失败"：时间是无效值，不算缺表
            if str(row.get("valid_pe", "")) == "0":
                continue
            missing.append(s)
            continue
        value = float(raw)
        ts[i] = value
        valid[i] = TS_MIN <= value < TS_MAX and value != 0.0
    if strict and missing:
        raise FileNotFoundError(
            f"{csv_path} 缺少 {len(missing)}/{len(sha)} 条 cache 样本的时间戳；"
            f"先运行 ensure_timestamp_table()（第一条缺失 {missing[0][:16]}…）"
        )
    return ts, valid


def ensure_timestamp_table(
    cache: Path | str = DEFAULT_CACHE,
    manifest: Path | str = DEFAULT_MANIFEST,
    csv_path: Path | str = DEFAULT_TIMESTAMP_CSV,
    *,
    workers: int = 6,
    verbose: bool = True,
) -> dict[str, dict[str, str]]:
    """确保 cache 里每条样本都有时间戳记录；缺的从样本文件头真实提取并写回 CSV。"""
    from concurrent.futures import ProcessPoolExecutor

    cache_path, manifest_path, out = Path(cache), Path(manifest), Path(csv_path)
    arr = np.load(str(cache_path), allow_pickle=False)
    shas = [str(s) for s in arr["sha"]]
    man = {r["sha256"]: r for r in csv.DictReader(manifest_path.open(encoding="utf-8"))}
    table = read_timestamp_csv(out)
    missing = [
        s for s in shas
        if s not in table or (
            table[s].get("timestamp_raw", "") in ("", None)
            and str(table[s].get("valid_pe", "")) != "0"
        )
    ]
    if not missing:
        return table
    items = []
    for sha in missing:
        row = man.get(sha)
        if row is None:
            table[sha] = {
                "sha256": sha, "label": "", "family": "", "kind": "", "timestamp_raw": "",
                "year": "", "valid_pe": 0, "error": "not_in_manifest",
            }
            continue
        items.append({
            "sha256": sha, "label": row["label"], "size": row["size"],
            "family": row["family"], "kind": row["kind"], "locator": row["locator"],
        })
    if verbose:
        print(f"[timestamp] cache={len(shas)} 已有={len(shas) - len(missing)} 待提取={len(items)}", flush=True)
    started = time.time()
    if items:
        with ProcessPoolExecutor(max_workers=max(1, int(workers))) as pool:
            for row in pool.map(_timestamp_worker, items, chunksize=16):
                table[row["sha256"]] = row
        if verbose:
            print(f"[timestamp] 提取 {len(items)} 条耗时 {time.time() - started:.1f}s", flush=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=[
            "sha256", "label", "family", "kind", "timestamp_raw", "year", "valid_pe", "error"])
        writer.writeheader()
        for sha in sorted(table):
            writer.writerow({k: table[sha].get(k, "") for k in writer.fieldnames})
    if verbose:
        print(f"[timestamp] 写入 {out}（{len(table)} 条）", flush=True)
    return table


# --------------------------------------------------------------------- 时间分桶
def assign_buckets(
    timestamps: np.ndarray,
    *,
    width: int = DEFAULT_BUCKET_WIDTH,
    anchor_year: int = BUCKET_ANCHOR_YEAR,
    mode: str = "absolute",
    classes: Sequence[str] | None = None,
) -> np.ndarray:
    """按编译时间给每条样本分桶。

    - ``mode="absolute"``：``bucket = (UTC 年 − anchor_year) // width``，有效窗口外/0 → ``-1``；
    - ``mode="tertile"``：同一 class 内按时间排序等分 3 桶（0/1/2），样本数 <3 的族全部 0 桶，
      避免 2 条样本伪造"跨桶"；需要传 ``classes``。
    """
    ts = np.asarray(timestamps, dtype=np.float64)
    buckets = np.full(len(ts), INVALID_BUCKET, dtype=np.int32)
    valid = np.isfinite(ts) & (ts > 0) & (ts >= TS_MIN) & (ts < TS_MAX)
    if mode == "absolute":
        if int(width) <= 0:
            raise ValueError("width 必须 > 0")
        years = np.asarray([utc_year(t) for t in ts[valid]], dtype=np.int32)
        buckets[valid] = ((years - int(anchor_year)) // int(width)).astype(np.int32)
        return buckets
    if mode == "tertile":
        if classes is None:
            raise ValueError("mode=tertile 需要 classes 数组")
        classes = np.asarray([str(c) for c in classes])
        for cls in sorted(set(classes.tolist())):
            rows = np.where(classes == cls)[0]
            rows = rows[valid[rows]]
            n = len(rows)
            if n < 3:
                buckets[rows] = 0
                continue
            order = rows[np.argsort(ts[rows], kind="stable")]
            ranks = np.arange(n)
            buckets[order] = (ranks * 3 // n).astype(np.int32)
        return buckets
    raise ValueError(f"未知分桶模式: {mode}")


def bucket_summary(
    buckets: np.ndarray,
    classes: Sequence[str],
    labels: Sequence[int],
) -> dict[str, Any]:
    """各 class 的有效时间样本数与桶分布（写进 meta.json / 文档）。"""
    buckets = np.asarray(buckets)
    classes = np.asarray([str(c) for c in classes])
    labels = np.asarray(labels)
    per: dict[str, dict[str, Any]] = {}
    for cls in sorted(set(classes.tolist())):
        rows = classes == cls
        valid = rows & (buckets >= 0)
        dist = {
            int(b): int(np.sum(buckets[valid] == b)) for b in sorted(set(buckets[valid].tolist()))
        }
        per[cls] = {
            "n": int(rows.sum()),
            "n_valid": int(valid.sum()),
            "is_malicious": bool(np.any(labels[rows] == 1)),
            "buckets": dist,
        }
    return {
        "n_samples": int(len(buckets)),
        "n_valid": int(np.sum(buckets >= 0)),
        "n_invalid": int(np.sum(buckets < 0)),
        "per_class": per,
    }


def bucket_pair_stats(
    classes: Sequence[str],
    buckets: Sequence[int],
    *,
    malicious_only: bool = True,
    labels: Sequence[int] | None = None,
) -> dict[str, Any]:
    """同 class 全组合对里"跨桶对"的占比（数据几何，不是模型指标）。"""
    classes = np.asarray([str(c) for c in classes])
    buckets = np.asarray(buckets, dtype=np.int64)
    labels = None if labels is None else np.asarray(labels)
    total = cross = same = 0
    per_class: dict[str, Any] = {}
    for cls in sorted(set(classes.tolist())):
        rows = np.where(classes == cls)[0]
        if malicious_only and labels is not None and not np.any(labels[rows] == 1):
            continue
        n = len(rows)
        if n < 2:
            continue
        c = 0
        s = 0
        for a in range(n):
            ba = buckets[rows[a]]
            for b in range(a + 1, n):
                bb = buckets[rows[b]]
                if ba < 0 or bb < 0:
                    continue
                if ba != bb:
                    c += 1
                else:
                    s += 1
        total += c + s
        cross += c
        same += s
        per_class[cls] = {"n": int(n), "pairs": int(c + s), "cross": int(c),
                          "cross_frac": float(c / max(1, c + s))}
    return {
        "pairs": int(total), "cross_pairs": int(cross), "same_bucket_pairs": int(same),
        "cross_frac": float(cross / max(1, total)), "per_class": per_class,
    }


# --------------------------------------------------------------------- 加权 SupCon
_MODES = ("uniform", "weighted", "cross_only")


class TemporalSupConLoss(nn.Module):
    """时间对比项：加权 supervised contrastive（batch 内全组合正对）。

    ``mode="uniform"``：同 class 全对权重 1（**不使用时间信息**，消融对照）；
    ``mode="weighted"``：同 class 全对，跨桶对权重 ``lambda_cross``，其余权重 1（主臂）；
    ``mode="cross_only"``：只有同 class 且跨桶对是正对；同 class 同桶/无效桶样本从分母剔除
    （纯时间对比，逼迫跨时代同族靠拢而不惩罚同桶同族）。

    ``anchor_mask`` 只让恶意类样本作 anchor；``sample_ids`` 用于剔除 PK 有放回采样造成的重复行
    （同一行号出现两次时视为 self，不进正对也不进分母）。
    """

    def __init__(
        self,
        *,
        mode: str = "weighted",
        tau: float = 0.1,
        lambda_cross: float = 3.0,
    ) -> None:
        super().__init__()
        if mode not in _MODES:
            raise ValueError(f"未知 mode={mode}，可选 {_MODES}")
        self.mode = str(mode)
        self.tau = float(tau)
        self.lambda_cross = float(lambda_cross)

    def forward(
        self,
        emb: torch.Tensor,
        labels: torch.Tensor,
        buckets: torch.Tensor,
        *,
        anchor_mask: torch.Tensor | None = None,
        sample_ids: torch.Tensor | None = None,
    ) -> tuple[torch.Tensor, dict[str, float]]:
        """emb (B,d) 已 L2 归一化；labels (B,) int；buckets (B,) int（-1=无效）。"""
        if emb.ndim != 2 or emb.shape[0] < 2:
            zero = emb.sum() * 0.0 if emb.numel() else torch.zeros((), dtype=torch.float32)
            return zero, {"n_anchors": 0.0, "pos_weight_mean": 0.0, "cross_frac": 0.0}
        b = int(emb.shape[0])
        device = emb.device
        sim = (emb @ emb.t()) / self.tau  # (B,B)
        self_mask = torch.eye(b, dtype=torch.bool, device=device)
        if sample_ids is not None:
            ids = sample_ids.view(-1, 1)
            self_mask = self_mask | (ids == ids.t())
        same_label = labels.view(-1, 1) == labels.view(1, -1)
        valid_b = buckets >= 0
        cross = (
            same_label
            & (buckets.view(-1, 1) != buckets.view(1, -1))
            & valid_b.view(-1, 1)
            & valid_b.view(1, -1)
        )
        # 允许的对（分母）；-inf 表示不允许/自身
        allowed = ~self_mask

        if self.mode == "uniform":
            weights = same_label.to(emb.dtype)
        elif self.mode == "weighted":
            weights = torch.where(
                cross, torch.full_like(sim, self.lambda_cross), torch.ones_like(sim)
            ) * same_label.to(emb.dtype)
        else:  # cross_only：同 class 非跨桶对既不是正对也不进分母
            weights = cross.to(emb.dtype)
            allowed = allowed & ~(same_label & ~cross)
        # 自身/重复行永远不是正对（否则对角线的 self 相似度会主导损失）
        weights = torch.where(self_mask, torch.zeros_like(weights), weights)
        weights = torch.where(weights > 0, weights, torch.zeros_like(weights))

        # 自身/不允许的位置从相似度矩阵里去掉；用有限大负数避免全 -inf 的 nan
        sim_allowed = sim.masked_fill(~allowed, -1e4)
        log_denom = torch.logsumexp(sim_allowed, dim=1, keepdim=True)
        log_prob = sim_allowed - log_denom

        if anchor_mask is None:
            anchor_mask = torch.ones(b, dtype=torch.bool, device=device)
        row_w = weights.sum(dim=1)
        valid_rows = anchor_mask.to(device) & (row_w > 1e-9)
        if not bool(valid_rows.any()):
            zero = emb.sum() * 0.0
            return zero, {"n_anchors": 0.0, "pos_weight_mean": 0.0, "cross_frac": 0.0}
        loss_i = -(weights * log_prob).sum(dim=1) / row_w.clamp_min(1e-9)
        loss = loss_i[valid_rows].mean()
        cross_w = (weights * cross.to(emb.dtype)).sum()
        stats = {
            "n_anchors": float(valid_rows.sum().item()),
            "pos_weight_mean": float(row_w[valid_rows].mean().item()),
            "cross_frac": float((cross_w / row_w[valid_rows].sum().clamp_min(1e-9)).item()),
        }
        return loss, stats


def temporal_supcon_loss(
    emb: torch.Tensor,
    labels: torch.Tensor,
    buckets: torch.Tensor,
    *,
    mode: str = "weighted",
    tau: float = 0.1,
    lambda_cross: float = 3.0,
    anchor_mask: torch.Tensor | None = None,
    sample_ids: torch.Tensor | None = None,
) -> tuple[torch.Tensor, dict[str, float]]:
    """函数式入口（测试/自定义训练循环用）。"""
    return TemporalSupConLoss(mode=mode, tau=tau, lambda_cross=lambda_cross)(
        emb, labels, buckets, anchor_mask=anchor_mask, sample_ids=sample_ids
    )


# --------------------------------------------------------------------- 时间侧指标
def build_cross_time_pair_table(
    classes: Sequence[str],
    buckets: Sequence[int],
    *,
    families_keep: Sequence[str] | None = None,
    max_inter_pairs: int = 50000,
    seed: int = 0,
) -> dict[str, Any]:
    """固定同族同桶/跨桶对表 + 跨家族诊断对表（索引可跨模型配对复用）。

    返回的 ``same_bucket`` / ``cross_bucket`` 是 (m,2) 行号数组；``inter_same_bucket`` /
    ``inter_cross_bucket`` 是不同 class 之间的诊断对（跨家族相似度，用于看有没有把异族拉近）。
    """
    classes = np.asarray([str(c) for c in classes])
    buckets = np.asarray(buckets, dtype=np.int64)
    keep = set(str(f) for f in families_keep) if families_keep is not None else None
    same: list[tuple[int, int]] = []
    cross: list[tuple[int, int]] = []
    per_family: dict[str, dict[str, int]] = {}
    for cls in sorted(set(classes.tolist())):
        if keep is not None and cls not in keep:
            continue
        rows = np.where(classes == cls)[0]
        rows = rows[buckets[rows] >= 0]
        n = len(rows)
        if n < 2:
            continue
        c = s = 0
        for a in range(n):
            for b in range(a + 1, n):
                if buckets[rows[a]] == buckets[rows[b]]:
                    same.append((int(rows[a]), int(rows[b])))
                    s += 1
                else:
                    cross.append((int(rows[a]), int(rows[b])))
                    c += 1
        per_family[cls] = {"n": int(n), "same_pairs": s, "cross_pairs": c}
    # 跨家族诊断对：确定性子采样，避免 O(n²) 爆表
    rng = np.random.default_rng(seed)
    valid_rows = np.where(buckets >= 0)[0]
    inter_same: list[tuple[int, int]] = []
    inter_cross: list[tuple[int, int]] = []
    if len(valid_rows) >= 2:
        total = len(valid_rows) * (len(valid_rows) - 1) // 2
        take = min(int(max_inter_pairs), total)
        # 随机抽对，去重后按同桶/跨桶分桶
        seen: set[tuple[int, int]] = set()
        tries = 0
        while len(seen) < take and tries < take * 20 + 1000:
            a, b = rng.integers(0, len(valid_rows), size=2)
            if a == b:
                tries += 1
                continue
            i, j = int(valid_rows[min(a, b)]), int(valid_rows[max(a, b)])
            tries += 1
            if classes[i] == classes[j]:
                continue
            key = (i, j)
            if key in seen:
                continue
            seen.add(key)
            if buckets[i] == buckets[j]:
                inter_same.append(key)
            else:
                inter_cross.append(key)
    return {
        "classes": classes.tolist(),
        "buckets": buckets.tolist(),
        "same_bucket": same,
        "cross_bucket": cross,
        "per_family": per_family,
        "inter_same_bucket": inter_same,
        "inter_cross_bucket": inter_cross,
    }


def _pair_mean(vectors: np.ndarray, pairs: Sequence[tuple[int, int]]) -> tuple[float, np.ndarray]:
    if not pairs:
        return float("nan"), np.zeros(0, dtype=np.float64)
    idx = np.asarray(pairs, dtype=np.int64)
    sims = np.sum(vectors[idx[:, 0]] * vectors[idx[:, 1]], axis=1).astype(np.float64)
    return float(sims.mean()), sims


def cross_time_similarity(
    vectors: np.ndarray,
    pair_table: dict[str, Any],
) -> dict[str, Any]:
    """在固定对表上算跨桶/同桶同族余弦与跨家族诊断余弦（pair 级值可跨模型配对）。"""
    vectors = np.asarray(vectors, dtype=np.float32)
    vectors = vectors / np.maximum(np.linalg.norm(vectors, axis=1, keepdims=True), 1e-9)
    same_mean, same_sims = _pair_mean(vectors, pair_table["same_bucket"])
    cross_mean, cross_sims = _pair_mean(vectors, pair_table["cross_bucket"])
    i_same_mean, i_same_sims = _pair_mean(vectors, pair_table["inter_same_bucket"])
    i_cross_mean, i_cross_sims = _pair_mean(vectors, pair_table["inter_cross_bucket"])
    per_family: dict[str, Any] = {}
    families = sorted(set(pair_table.get("per_family", {}).keys()))
    same_by_fam: dict[str, list[float]] = {}
    cross_by_fam: dict[str, list[float]] = {}
    classes = pair_table["classes"]
    for i, j in pair_table["same_bucket"]:
        same_by_fam.setdefault(str(classes[i]), []).append(
            float(np.dot(vectors[i], vectors[j]))
        )
    for i, j in pair_table["cross_bucket"]:
        cross_by_fam.setdefault(str(classes[i]), []).append(
            float(np.dot(vectors[i], vectors[j]))
        )
    for fam in families:
        s = same_by_fam.get(fam, [])
        c = cross_by_fam.get(fam, [])
        per_family[fam] = {
            "same_bucket_mean": float(np.mean(s)) if s else float("nan"),
            "cross_bucket_mean": float(np.mean(c)) if c else float("nan"),
            "gap": float(np.mean(s) - np.mean(c)) if s and c else float("nan"),
            "n_same_pairs": len(s), "n_cross_pairs": len(c),
        }
    return {
        "same_bucket_mean": same_mean,
        "cross_bucket_mean": cross_mean,
        "gap": float(same_mean - cross_mean) if same_sims.size and cross_sims.size else float("nan"),
        "inter_family_same_bucket_mean": i_same_mean,
        "inter_family_cross_bucket_mean": i_cross_mean,
        "n_same_pairs": int(same_sims.size),
        "n_cross_pairs": int(cross_sims.size),
        "n_inter_same_pairs": int(i_same_sims.size),
        "n_inter_cross_pairs": int(i_cross_sims.size),
        "per_family": per_family,
        "same_pair_sims": same_sims.tolist(),
        "cross_pair_sims": cross_sims.tolist(),
        "inter_same_pair_sims": i_same_sims.tolist(),
        "inter_cross_pair_sims": i_cross_sims.tolist(),
    }


def cross_time_similarity_diff(
    a: dict[str, Any],
    b: dict[str, Any],
    *,
    what: str = "cross_bucket_mean",
    bootstrap: int = 1000,
    seed: int = 0,
) -> dict[str, float]:
    """配对差（a−b）的 bootstrap 95%CI。对表固定，所以对级值天然配对。"""
    keys = {
        "cross_bucket_mean": ("cross_pair_sims",),
        "same_bucket_mean": ("same_pair_sims",),
        "inter_family_same_bucket_mean": ("inter_same_pair_sims",),
        "inter_family_cross_bucket_mean": ("inter_cross_pair_sims",),
    }
    if what not in keys:
        raise ValueError(f"what 必须是 {sorted(keys)}")
    key = keys[what][0]
    x = np.asarray(a.get(key, []), dtype=np.float64)
    y = np.asarray(b.get(key, []), dtype=np.float64)
    return paired_bootstrap_delta(x, y, bootstrap=bootstrap, seed=seed)


# --------------------------------------------------------------------- 晚到查询协议
def later_than_gallery_eval(
    vectors: np.ndarray,
    *,
    classes: Sequence[str],
    labels: Sequence[int],
    timestamps: np.ndarray,
    fit_idx: Sequence[int],
    heldout_idx: Sequence[int],
    fpr: float = 0.01,
    bootstrap: int = 1000,
    seed: int = 0,
) -> dict[str, Any]:
    """「测试样本晚于该类全部训练样本」的检索与检出。

    每类（恶意家族或 benign）把 ``fit`` 里有有效时间的样本按时间排序，**最早一半作 gallery**，
    其最大时间记为该类 cutoff；``heldout``（fit_val ∪ known_eval，从不参与训练）里
    ``ts > cutoff`` 的样本作 query。因此每条 query 都晚于它这一类的全部 gallery 样本。

    - 检索：query 在全部 gallery 中的最近邻是否同 class（``retrieval@1``）；
    - 检出：``score = max cos(恶意 gallery) − max cos(良性 gallery)``，阈值取早期留出良性的
      ``1−fpr`` 分位；报晚到恶意 TPR@FPR、晚到良性实际 FPR、AUROC。
    """
    vectors = np.asarray(vectors, dtype=np.float32)
    vectors = vectors / np.maximum(np.linalg.norm(vectors, axis=1, keepdims=True), 1e-9)
    classes = np.asarray([str(c) for c in classes])
    labels = np.asarray(labels)
    timestamps = np.asarray(timestamps, dtype=np.float64)
    fit_idx = np.asarray(fit_idx, dtype=np.int64)
    heldout_idx = np.asarray(heldout_idx, dtype=np.int64)
    ts_valid = np.isfinite(timestamps) & (timestamps > 0) & (timestamps >= TS_MIN) & (timestamps < TS_MAX)

    gallery_by_class: dict[str, np.ndarray] = {}
    cutoff: dict[str, float] = {}
    for cls in sorted(set(classes.tolist())):
        rows = fit_idx[(classes[fit_idx] == cls) & ts_valid[fit_idx]]
        if len(rows) < 2:
            continue
        order = rows[np.argsort(timestamps[rows], kind="stable")]
        gallery = order[: max(1, len(order) // 2)]
        gallery_by_class[cls] = gallery
        cutoff[cls] = float(timestamps[gallery[-1]])
    mal_classes = [c for c in gallery_by_class if c != "benign"]
    if not mal_classes or "benign" not in gallery_by_class:
        return {"available": False, "reason": "恶意或良性 gallery 不足"}
    gallery_mal = np.concatenate([gallery_by_class[c] for c in mal_classes])
    gallery_ben = gallery_by_class["benign"]
    gallery_all = np.concatenate([gallery_mal, gallery_ben])
    gallery_class = np.asarray(
        [c for c in mal_classes for _ in gallery_by_class[c]] + ["benign"] * len(gallery_ben))
    gallery_is_mal = np.asarray(
        [1] * len(gallery_mal) + [0] * len(gallery_ben), dtype=np.int8)

    # query：heldout 中晚于该类 gallery 最大时间的样本
    q_rows = [
        int(i) for i in heldout_idx
        if ts_valid[i] and str(classes[i]) in cutoff and timestamps[i] > cutoff[str(classes[i])]
    ]
    q_rows = np.asarray(sorted(q_rows), dtype=np.int64)
    if len(q_rows) == 0:
        return {"available": False, "reason": "没有晚到 query"}
    q_class = classes[q_rows]
    q_is_mal = labels[q_rows].astype(np.int8)

    # 检索@1
    sims_gallery = vectors[q_rows] @ vectors[gallery_all].T
    top1 = sims_gallery.argmax(axis=1)
    hit = (gallery_class[top1] == q_class).astype(np.float64)

    # 检出分数
    sim_mal = (vectors[q_rows] @ vectors[gallery_mal].T).max(axis=1)
    sim_ben = (vectors[q_rows] @ vectors[gallery_ben].T).max(axis=1)
    score = (sim_mal - sim_ben).astype(np.float64)
    # 校准：早期留出良性（heldout 良性且 ts <= benign cutoff）
    calib = [
        int(i) for i in heldout_idx
        if ts_valid[i] and labels[i] == 0
        and timestamps[i] <= cutoff.get("benign", timestamps[i] - 1.0)
    ]
    calib = np.asarray(sorted(calib), dtype=np.int64)
    if len(calib) == 0:
        return {"available": False, "reason": "早期留出良性为空"}
    calib_score = (
        (vectors[calib] @ vectors[gallery_mal].T).max(axis=1)
        - (vectors[calib] @ vectors[gallery_ben].T).max(axis=1)
    ).astype(np.float64)
    threshold = float(np.quantile(calib_score, 1.0 - float(fpr)))
    mal_q = q_is_mal == 1
    ben_q = ~mal_q
    tpr = float((score[mal_q] >= threshold).mean()) if np.any(mal_q) else float("nan")
    actual_fpr = float((score[ben_q] >= threshold).mean()) if np.any(ben_q) else float("nan")
    auc_info = auroc_with_ci(
        score[ben_q], score[mal_q], bootstrap=bootstrap, seed=seed) if (
        np.any(mal_q) and np.any(ben_q)) else {
        "auroc": float("nan"), "ci_low": float("nan"), "ci_high": float("nan"),
        "n_known": int(ben_q.sum()), "n_unknown": int(mal_q.sum())}

    per_query = [
        {
            "idx": int(i), "class": str(classes[i]), "is_malicious": int(labels[i]),
            "timestamp": float(timestamps[i]),
            "rank1_class": str(gallery_class[int(top1[k])]),
            "hit": float(hit[k]), "score": float(score[k]),
        }
        for k, i in enumerate(q_rows)
    ]
    per_class: dict[str, Any] = {}
    for cls in sorted(set(q_class.tolist())):
        rows = np.where(q_class == cls)[0]
        per_class[cls] = {
            "n_queries": int(len(rows)),
            "retrieval@1": float(hit[rows].mean()),
            "cutoff": float(cutoff.get(cls, float("nan"))),
        }
    return {
        "available": True,
        "retrieval@1": float(hit.mean()) if len(hit) else float("nan"),
        "retrieval_ci": bootstrap_mean_ci(hit, bootstrap=bootstrap, seed=seed),
        "detection": {
            "auroc": float(auc_info["auroc"]),
            "ci_low": float(auc_info["ci_low"]),
            "ci_high": float(auc_info["ci_high"]),
            "tpr_at_fpr": tpr, "actual_fpr": actual_fpr, "target_fpr": float(fpr),
            "threshold": threshold,
            "calibration_benign_n": int(len(calib)),
        },
        "n_malicious_queries": int(mal_q.sum()),
        "n_benign_queries": int(ben_q.sum()),
        "n_malicious_gallery": int(len(gallery_mal)),
        "n_benign_gallery": int(len(gallery_ben)),
        "per_class": per_class,
        "per_query": per_query,
    }


# --------------------------------------------------------------------- bootstrap 工具
def bootstrap_mean_ci(
    values: Sequence[float] | np.ndarray,
    *,
    bootstrap: int = 1000,
    seed: int = 0,
) -> dict[str, float]:
    """点估计 + percentile bootstrap 95%CI（配对单位由调用方决定）。"""
    v = np.asarray(list(values), dtype=np.float64)
    v = v[np.isfinite(v)]
    if v.size == 0:
        return {"mean": float("nan"), "ci_low": float("nan"), "ci_high": float("nan"),
                "std": float("nan"), "n": 0}
    rng = np.random.default_rng(seed)
    boots = np.empty(int(bootstrap), dtype=np.float64)
    n = len(v)
    for k in range(int(bootstrap)):
        boots[k] = float(v[rng.integers(0, n, n)].mean())
    return {
        "mean": float(v.mean()),
        "ci_low": float(np.quantile(boots, 0.025)),
        "ci_high": float(np.quantile(boots, 0.975)),
        "std": float(v.std(ddof=0)),
        "n": int(n),
    }


def paired_bootstrap_delta(
    a: Sequence[float] | np.ndarray,
    b: Sequence[float] | np.ndarray,
    *,
    bootstrap: int = 1000,
    seed: int = 0,
) -> dict[str, float]:
    """配对差 ``a − b`` 的 percentile bootstrap 95%CI（长度取短者，按序配对）。"""
    x = np.asarray(a, dtype=np.float64)
    y = np.asarray(b, dtype=np.float64)
    n = min(len(x), len(y))
    if n == 0:
        return {"mean_delta": float("nan"), "ci_low": float("nan"),
                "ci_high": float("nan"), "std_delta": float("nan"), "n": 0}
    x, y = x[:n], y[:n]
    ok = np.isfinite(x) & np.isfinite(y)
    x, y = x[ok], y[ok]
    n = len(x)
    if n == 0:
        return {"mean_delta": float("nan"), "ci_low": float("nan"),
                "ci_high": float("nan"), "std_delta": float("nan"), "n": 0}
    d = x - y
    rng = np.random.default_rng(seed)
    boots = np.empty(int(bootstrap), dtype=np.float64)
    for k in range(int(bootstrap)):
        boots[k] = float(d[rng.integers(0, n, n)].mean())
    return {
        "mean_delta": float(d.mean()),
        "ci_low": float(np.quantile(boots, 0.025)),
        "ci_high": float(np.quantile(boots, 0.975)),
        "std_delta": float(d.std(ddof=0)),
        "n": int(n),
    }


def auroc_with_ci(
    known_scores: Sequence[float] | np.ndarray,
    unknown_scores: Sequence[float] | np.ndarray,
    *,
    bootstrap: int = 1000,
    seed: int = 0,
) -> dict[str, float]:
    """开放集 AUROC（unknown 为正类）+ bootstrap 95%CI（known/unknown 各自重采样）。"""
    from sklearn.metrics import roc_auc_score

    known = np.asarray(known_scores, dtype=np.float64)
    unknown = np.asarray(unknown_scores, dtype=np.float64)
    known = known[np.isfinite(known)]
    unknown = unknown[np.isfinite(unknown)]
    if len(known) == 0 or len(unknown) == 0:
        return {"auroc": float("nan"), "ci_low": float("nan"), "ci_high": float("nan"),
                "n_known": int(len(known)), "n_unknown": int(len(unknown))}
    y = np.r_[np.ones(len(unknown)), np.zeros(len(known))]
    s = np.r_[unknown, known]
    auc = float(roc_auc_score(y, s))
    rng = np.random.default_rng(seed)
    boots: list[float] = []
    for _ in range(int(bootstrap)):
        uk = unknown[rng.integers(0, len(unknown), len(unknown))]
        kk = known[rng.integers(0, len(known), len(known))]
        boots.append(float(roc_auc_score(np.r_[np.ones(len(uk)), np.zeros(len(kk))], np.r_[uk, kk])))
    return {
        "auroc": auc,
        "ci_low": float(np.quantile(boots, 0.025)),
        "ci_high": float(np.quantile(boots, 0.975)),
        "n_known": int(len(known)),
        "n_unknown": int(len(unknown)),
    }


def paired_auroc_delta(
    known_a: Sequence[float], unknown_a: Sequence[float],
    known_b: Sequence[float], unknown_b: Sequence[float],
    *,
    bootstrap: int = 1000,
    seed: int = 0,
) -> dict[str, float]:
    """同一批 known/unknown 重采样下 ``AUROC(a) − AUROC(b)`` 的配对 bootstrap CI。"""
    from sklearn.metrics import roc_auc_score

    ka, ua = (np.asarray(v, dtype=np.float64) for v in (known_a, unknown_a))
    kb, ub = (np.asarray(v, dtype=np.float64) for v in (known_b, unknown_b))
    n = min(len(ka), len(kb))
    m = min(len(ua), len(ub))
    ka, kb, ua, ub = ka[:n], kb[:n], ua[:m], ub[:m]
    delta = float(roc_auc_score(np.r_[np.ones(m), np.zeros(n)], np.r_[ua, ka])
                  - roc_auc_score(np.r_[np.ones(m), np.zeros(n)], np.r_[ub, kb]))
    rng = np.random.default_rng(seed)
    boots = np.empty(int(bootstrap), dtype=np.float64)
    for k in range(int(bootstrap)):
        ki = rng.integers(0, n, n)
        ui = rng.integers(0, m, m)
        y = np.r_[np.ones(m), np.zeros(n)]
        boots[k] = (float(roc_auc_score(y, np.r_[ua[ui], ka[ki]]))
                    - float(roc_auc_score(y, np.r_[ub[ui], kb[ki]])))
    return {
        "mean_delta": delta,
        "ci_low": float(np.quantile(boots, 0.025)),
        "ci_high": float(np.quantile(boots, 0.975)),
        "bootstrap": int(bootstrap),
    }


__all__ = [
    "BUCKET_ANCHOR_YEAR",
    "DEFAULT_BUCKET_WIDTH",
    "DEFAULT_CACHE",
    "DEFAULT_MANIFEST",
    "DEFAULT_TIMESTAMP_CSV",
    "INVALID_BUCKET",
    "TS_MAX",
    "TS_MIN",
    "TemporalSupConLoss",
    "assign_buckets",
    "auroc_with_ci",
    "bootstrap_mean_ci",
    "bucket_pair_stats",
    "bucket_summary",
    "build_cross_time_pair_table",
    "cross_time_similarity",
    "cross_time_similarity_diff",
    "ensure_timestamp_table",
    "later_than_gallery_eval",
    "load_timestamp_table",
    "paired_auroc_delta",
    "paired_bootstrap_delta",
    "pe_timestamp_from_bytes",
    "read_timestamp_csv",
    "temporal_supcon_loss",
    "utc_year",
]
