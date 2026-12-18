"""训练 V8 开集门控所需的两个模型 + 自适应原型库 + 良性阈值校准。

两个模型（权重分开，用途不同）
------------------------------
- ``data/models/openset/eval/``：**评估模型** = V6 家族隔离模型（29 个训练家族、67 个留出家族）。
  默认直接复用 ``data/models/fingerprint``（同一 seed/配置），保证与 V6 报数同口径；
  ``--train-eval`` 可现场重训。A/B/C 的所有「与 V6 同口径」数字都来自它。
- ``data/models/openset/prod/``：**生产模型** = 在全部 98 个恶意家族 + 良性（8,433 条缓存）上重训，
  gallery/原型覆盖全部已知家族；上线用它。它没有留出家族，所以不能用它跑 A/B 的
  零样本数字，只用它做开集门控的良性误报/延迟验证。

流程
----
1. （可选）构建 19,956 条良性特征缓存 ``cache/benign_full/``（阈值校准/误报验证用，与训练语料独立）；
2. eval 模型：复用或重训；prod 模型：全量重训（CPU，--threads 6）；
3. 用嵌入空间**自适应多原型**（DBSCAN/层次聚类，不固定 K）为每个模型构建 ``prototypes.npz``：
   ``{family, centroid, radius, count}``；eval 模型同时用选型家族（dataset9/Tab）在
   hierarchical / dbscan 两种方法间做**预注册选择**（测试集不参与）；
4. 在**独立良性**上校准阈值（2,000 条校准 / 其余做误报验证；同时记录「全部 19,956 条良性
   里 2,000/17,956」的字面切分），把阈值、良性距离分位数、校准集 hash 写进 ``meta.json``；
5. 用 ``dreamav.scan.openset.load`` 做一次真实加载+打分自检（fail-closed 校验必须过）。

跑法::

    .venv\\Scripts\\python.exe tools\\train_openset.py --threads 6

    # 只重建良性缓存（已存在会命中）
    .venv\\Scripts\\python.exe tools\\train_openset.py --threads 6 --build-benign-cache

    # 重训评估模型（一般不需要，默认复用 V6）
    .venv\\Scripts\\python.exe tools\\train_openset.py --threads 6 --train-eval
"""

from __future__ import annotations

import os

# 必须在 import numpy/torch 前钉住线程，避免嵌套并行抢占（机器上还有其他 torch 任务）
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

import argparse
import csv
import hashlib
import json
import math
import shutil
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

for _stream in (sys.stdout, sys.stderr):
    try:  # Windows 控制台 GBK；统一 UTF-8
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import numpy as np  # noqa: E402
import torch  # noqa: E402

import train_fingerprint as tf  # noqa: E402  复用 PK 采样/早停/泛化指标，保证训练协议一致
from dreamav.features.pe_features import FEATURE_SET_NAME  # noqa: E402
from dreamav.scan import openset  # noqa: E402
from dreamav.scan.fingerprint import (  # noqa: E402
    DEFAULT_CACHE,
    FingerprintEncoder,
    MultiProxyAnchorLoss,
    adaptive_family_prototypes,
    build_family_split,
    init_proxies,
    l2,
    load_feature_cache,
    prototype_library_save,
)

OPEN_SET_ROOT = PROJECT_ROOT / "data" / "models" / "openset"
EVAL_DIR = OPEN_SET_ROOT / "eval"
PROD_DIR = OPEN_SET_ROOT / "prod"
BENIGN_CACHE_DIR = OPEN_SET_ROOT / "cache" / "benign_full"
TIMESTAMP_CSV = OPEN_SET_ROOT / "cache" / "timestamps.csv"
V6_MODEL_DIR = PROJECT_ROOT / "data" / "models" / "fingerprint"
BENIGN_CACHE = BENIGN_CACHE_DIR / "features.npz"
BENIGN_META = BENIGN_CACHE_DIR / "features.meta.json"

LOG_LINES: list[str] = []


# --------------------------------------------------------------------- 小工具
def _log(path: Path, msg: str) -> None:
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    LOG_LINES.append(line)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _hash_sha_list(shas) -> str:
    h = hashlib.sha256()
    for s in sorted(str(x) for x in shas):
        h.update(s.encode())
        h.update(b"\n")
    return h.hexdigest()


def _jsonable(obj):
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    if isinstance(obj, (np.floating, np.integer)):
        return obj.item()
    return obj


def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_jsonable(obj), indent=2, ensure_ascii=False), encoding="utf-8")


# --------------------------------------------------------------------- 良性缓存
def build_benign_cache(workers: int = 5) -> dict:
    """从 manifest.csv 的 19,956 条良性提取 1653 维特征（只读系统文件）。"""
    from dreamav.data.corpus import Sample
    from dreamav.data.featureset import extract_feature_matrix

    rows = [
        r
        for r in csv.DictReader((PROJECT_ROOT / "data/corpus/manifest.csv").open(encoding="utf-8"))
        if r["label"] == "0"
    ]
    samples = [
        Sample(r["sha256"], 0, int(r["size"]), r["family"], r["kind"], r["locator"])
        for r in rows
    ]
    X, y, sha, meta = extract_feature_matrix(
        samples, cache_dir=BENIGN_CACHE_DIR, workers=workers, verbose=True
    )
    meta = dict(meta)
    meta["source_manifest"] = "data/corpus/manifest.csv (label=0)"
    meta["purpose"] = "openset threshold calibration / false-positive validation"
    _write_json(BENIGN_META, meta)
    return meta


def load_benign_cache() -> tuple[np.ndarray, np.ndarray]:
    if not BENIGN_CACHE.exists():
        raise FileNotFoundError(f"良性缓存不存在: {BENIGN_CACHE}（先 --build-benign-cache）")
    arr = np.load(BENIGN_CACHE, allow_pickle=False)
    Xb = np.asarray(arr["X"], dtype=np.float32)
    shab = np.asarray([str(s) for s in arr["sha"]])
    return Xb, shab


# --------------------------------------------------------------------- PE 时间戳缓存（FARM 用）
def _pe_ts_from_head(data: bytes) -> int:
    """从 PE 头前 64KB 读 TimeDateStamp（不执行样本、不落盘明文）。"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return 0
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    if e_lfanew <= 0 or e_lfanew + 0x5C > len(data):
        return 0
    if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        return 0
    return int.from_bytes(data[e_lfanew + 8 : e_lfanew + 12], "little")


def _read_pe_head(locator: str, n: int = 65536) -> bytes:
    import zipfile

    path, _, entry = locator.partition("::")
    if entry:
        with zipfile.ZipFile(path) as zf:
            with zf.open(entry) as fh:
                return fh.read(n)
    with open(path, "rb") as fh:
        return fh.read(n)


def _ts_task(args):
    sha, locator = args
    try:
        return sha, _pe_ts_from_head(_read_pe_head(locator)), "computed", ""
    except Exception as exc:  # pragma: no cover
        return sha, 0, "error", f"{type(exc).__name__}: {exc}"


def build_timestamp_cache(workers: int = 4) -> dict:
    """为 ``features.npz`` 的 8,433 条样本构建 PE TimeDateStamp 缓存（FARM 时间切分用）。"""
    from concurrent.futures import ProcessPoolExecutor

    arr = np.load(DEFAULT_CACHE, allow_pickle=False)
    shas = [str(s) for s in arr["sha"]]
    locators: dict[str, str] = {}
    for name in ("data/corpus/manifest_train_balanced.csv", "data/corpus/manifest.csv"):
        for r in csv.DictReader((PROJECT_ROOT / name).open(encoding="utf-8")):
            locators.setdefault(r["sha256"], r["locator"])
    missing = [s for s in shas if s not in locators]
    if missing:
        raise RuntimeError(f"有 {len(missing)} 条缓存样本找不到 locator")
    cached: dict[str, float] = {}
    ts_path = PROJECT_ROOT / "data/reports/temporal_pe_timestamps.csv"
    if ts_path.exists():
        for r in csv.DictReader(ts_path.open(encoding="utf-8")):
            if r.get("parse_ok") == "1":
                try:
                    ts = float(r["timestamp_raw"])
                except (TypeError, ValueError):
                    continue
                if ts > 0:
                    cached[r["sha256"]] = ts
    results: dict[str, tuple[float, str, str]] = {}
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for sha, ts, source, err in pool.map(_ts_task, [(s, locators[s]) for s in shas], chunksize=64):
            if sha in cached and ts <= 0:
                ts, source = cached[sha], "cached"
            results[sha] = (float(ts), source, err)
    import datetime as _dt

    TIMESTAMP_CSV.parent.mkdir(parents=True, exist_ok=True)
    n_ok = 0
    years: dict[int, int] = {}
    with TIMESTAMP_CSV.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["sha256", "timestamp", "utc", "year", "source", "error"])
        for sha in shas:
            ts, source, err = results[sha]
            year = 0
            if 631152000 <= ts <= 1893456000:
                n_ok += 1
                year = _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).year
                years[year] = years.get(year, 0) + 1
            w.writerow([sha, int(ts),
                        _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).isoformat() if year else "",
                        year, source, err])
    summary = {"n": len(shas), "n_valid": n_ok, "n_missing": len(shas) - n_ok,
               "years": dict(sorted(years.items())), "path": str(TIMESTAMP_CSV)}
    # 标签/已知家族维度的有效性拆分（供 docs 复盘；越界值不参与 FARM）
    yv = np.asarray(arr["y"], dtype=np.int8)
    famv = np.asarray([str(f) for f in arr["families"]])
    v = np.asarray([results[s][0] for s in shas], dtype=np.float64)
    inr = (v >= 631152000) & (v <= 1893456000)
    zero = v <= 0
    oor = (~inr) & (~zero)
    fam_split = build_family_split(yv, famv, seed=20261114)
    known = np.isin(famv, fam_split.known_families) & (yv == 1)
    summary["by_label"] = {
        name: {"n": int((yv == lab).sum()), "valid": int(inr[yv == lab].sum()),
               "zero": int(zero[yv == lab].sum()),
               "out_of_range": int(oor[yv == lab].sum())}
        for name, lab in (("benign", 0), ("malicious", 1))
    }
    summary["known_families"] = {
        "n_rows": int(known.sum()), "valid": int(inr[known].sum()),
        "zero": int(zero[known].sum()), "out_of_range": int(oor[known].sum()),
        "missing_filled_by_family_median": int((~inr[known]).sum()),
        "missing_ratio": round(float((~inr[known]).mean()), 4),
    }
    summary["notes"] = ("valid = 1990-01-01<=TimeDateStamp<=2030-01-01；FARM 只用 valid，"
                        "其余按缺失用家族内中位填充")
    _write_json(TIMESTAMP_CSV.with_name("timestamps.meta.json"), summary)
    print(f"[timestamps] {summary}")
    return summary


# --------------------------------------------------------------------- eval 模型（复用 V6）
def prepare_eval_model(*, train_eval: bool, threads: int, seed: int) -> dict:
    """评估模型 = V6 家族隔离模型。默认复制，--train-eval 时现场重训（同协议同 seed）。"""
    EVAL_DIR.mkdir(parents=True, exist_ok=True)
    log = EVAL_DIR / "train.log"
    if not train_eval:
        if not (V6_MODEL_DIR / "encoder.pt").exists():
            raise FileNotFoundError(f"V6 模型不存在: {V6_MODEL_DIR}")
        for name in ("encoder.pt", "proxies.npz", "gallery.npz", "splits.npz"):
            shutil.copy2(V6_MODEL_DIR / name, EVAL_DIR / name)
        src_log = V6_MODEL_DIR / "train.log"
        header = (
            f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [provenance] 评估模型复制自 "
            f"{V6_MODEL_DIR.relative_to(PROJECT_ROOT)}（V6 最终配置 dim=128/K=4/alpha=16/delta=0.05，"
            f"31 epochs，家族隔离切分；复制不改变权重）\n"
        )
        text = src_log.read_text(encoding="utf-8") if src_log.exists() else ""
        log.write_text(header + text, encoding="utf-8")
        print(f"[eval] 复用 V6 家族隔离模型 -> {EVAL_DIR}")
        return {"mode": "reuse-v6", "source": str(V6_MODEL_DIR.relative_to(PROJECT_ROOT))}
    if log.exists():
        log.unlink()
    meta = tf.train_one(
        dim=128, proxies_per_class=4, epochs=60, seed=seed, hidden=256,
        alpha=16.0, delta=0.05, lr=1e-3, weight_decay=1e-4, batch_size=256,
        threads=threads, warmup_epochs=5, patience=12, proxy_init="kmeans",
        cache=DEFAULT_CACHE, out_dir=EVAL_DIR, verbose=True,
    )
    return {"mode": "retrained", "train_seconds": meta["train"]["train_seconds"]}


# --------------------------------------------------------------------- prod 模型（全 98 家族）
def _production_split(
    y: np.ndarray, families: np.ndarray, seed: int
) -> tuple[np.ndarray, np.ndarray]:
    """全量训练的内部分层切分：每类留 ~10% 做早停（小家族全进 fit）。"""
    keys = np.asarray([str(f) if int(l) == 1 else "benign" for l, f in zip(y, families)])
    rng = np.random.default_rng(seed)
    fit: list[int] = []
    val: list[int] = []
    for k in sorted(set(keys.tolist())):
        idx = np.where(keys == k)[0]
        idx = rng.permutation(idx)
        n = len(idx)
        n_val = max(1, int(round(n * 0.10))) if n >= 20 else (1 if n >= 10 else 0)
        val.extend(idx[:n_val].tolist())
        fit.extend(idx[n_val:].tolist())
    return np.sort(np.asarray(fit, np.int64)), np.sort(np.asarray(val, np.int64))


def train_production_model(*, threads: int, seed: int, cache: Path, train_all: bool = True) -> dict:
    """在全部 98 个恶意家族 + 良性上重训（生产模型）。

    ``train_all=True``（默认）：**8,433 条全部进权重训练**，无留出早停；epoch 数固定为
    pilot 运行（90/10 早停）选出的 24+1=25 轮，避免"生产模型只用了 90% 样本"的口径问题。
    """
    PROD_DIR.mkdir(parents=True, exist_ok=True)
    log = PROD_DIR / "train.log"
    if log.exists():
        log.unlink()
    torch.set_num_threads(max(1, int(threads)))
    torch.manual_seed(int(seed))
    np.random.seed(int(seed))

    X, y, sha, families = load_feature_cache(cache)
    if train_all:
        fit_idx = np.arange(len(X), dtype=np.int64)
        val_idx = np.asarray([], dtype=np.int64)
        epochs = 25
    else:
        fit_idx, val_idx = _production_split(y, families, seed)
        epochs = 60
    classes, labels, class_indices = tf._class_setup(y, families, fit_idx)
    class_map = tf._build_class_index_map(class_indices, len(fit_idx))
    X_fit = X[fit_idx]
    _log(log, f"=== V8 生产模型训练（全量 98 家族 + 良性）start threads={threads} seed={seed} ===")
    _log(log, f"[split] 全部 {len(y)} 条；fit={len(fit_idx)} val={len(val_idx)} "
              f"mal={int(y.sum())} benign={int((y == 0).sum())} classes={len(classes)}"
              f"{'（全量训练，无留出早停）' if train_all else ''}")
    _log(log, f"[split] 家族数={len(set(families[y == 1]))}（恶意），class_names 含 benign")

    started = time.time()
    mean = X_fit.mean(axis=0)
    std = X_fit.std(axis=0) + 1e-6
    net = FingerprintEncoder(int(X.shape[1]), hidden=256, dim=128, input_mean=mean, input_std=std)
    _log(log, f"[model] 参数量 {net.param_count:,} dim=128 hidden=256")

    X_val = X[val_idx] if len(val_idx) else None
    val_fams = families[val_idx] if len(val_idx) else None
    if len(val_idx):
        _, val_labels, val_class_indices = tf._class_setup(y, families, val_idx)
        val_class_map = tf._build_class_index_map(val_class_indices, len(val_idx))
    else:
        val_class_indices, val_class_map = [], np.asarray([], dtype=np.int64)
    criterion = MultiProxyAnchorLoss(alpha=16.0, delta=0.05)
    p_classes = min(len(classes), 16)
    batch_size = 256
    k_per_batch = max(2, batch_size // p_classes)
    batches_per_epoch = max(1, math.ceil(len(fit_idx) / max(1, p_classes * k_per_batch)))
    warmup_epochs = 5
    patience = 12

    P, pc = init_proxies(net, X_fit, labels, classes, 1, method="kmeans", seed=seed)
    proxies = torch.tensor(P, requires_grad=True)
    proxy_classes = torch.tensor(pc, dtype=torch.long)
    opt = torch.optim.AdamW(list(net.parameters()) + [proxies], lr=1e-3, weight_decay=1e-4)
    _log(log, f"[phaseA] 每类 1 个均值代理（{len(P)} 个），热身 {warmup_epochs} epochs")

    best_score, best_loss, best_state, best_epoch, bad = float("-inf"), float("inf"), None, -1, 0
    history: list[dict] = []
    for epoch in range(epochs):
        if epoch == warmup_epochs:
            P2, pc2 = init_proxies(net, X_fit, labels, classes, 4, method="kmeans", seed=seed + 99)
            proxies = torch.tensor(P2, requires_grad=True)
            proxy_classes = torch.tensor(pc2, dtype=torch.long)
            opt = torch.optim.AdamW(list(net.parameters()) + [proxies], lr=1e-3, weight_decay=1e-4)
            per = [int(np.sum(pc2 == i)) for i in range(len(classes))]
            _log(log, f"[phaseB] 固定 K=4 重初始化 {len(P2)} 个代理（每类 {min(per)}~{max(per)}）")
            best_score, best_loss, best_state, best_epoch, bad = float("-inf"), float("inf"), None, epoch, 0
        lr_now = tf._lr_at(epoch, epochs, 1e-3)
        for g in opt.param_groups:
            g["lr"] = lr_now
        net.train()
        rng = np.random.default_rng(seed + 10_000 + epoch)
        losses = []
        for _ in range(batches_per_epoch):
            idx = tf._sample_pk(class_indices, p_classes, k_per_batch, rng)
            xb = torch.from_numpy(np.ascontiguousarray(X_fit[idx]))
            lb = torch.from_numpy(class_map[idx])
            emb = net(xb)
            loss = criterion(emb, proxies, proxy_classes, lb)
            opt.zero_grad(set_to_none=True)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(list(net.parameters()) + [proxies], 5.0)
            opt.step()
            losses.append(loss.item())
        if len(val_idx):
            val_loss = tf._val_loss(net, proxies, proxy_classes, criterion, X_val,
                                    val_class_indices, val_class_map, batches=16,
                                    batch_size=batch_size, seed=seed + 777)
            val_gen = tf._val_generalization(
                net, X_val, val_fams, X_fit, families[fit_idx],
                episodes=100, draws=20, seed=seed + 31,
            )
            score = float(val_gen.get("val_generalization", 0.0) or 0.0)
            improved = score > best_score + 1e-5
        else:
            val_loss = float("nan")
            val_gen = {}
            score = float("nan")
            improved = False
        train_loss = float(np.mean(losses)) if losses else float("nan")
        if improved:
            best_score, best_loss, best_epoch, bad = score, val_loss, epoch, 0
            best_state = {"net": {k: v.detach().clone() for k, v in net.state_dict().items()},
                          "proxies": proxies.detach().clone()}
        elif len(val_idx):
            bad += 1
        row = {"epoch": epoch, "train_loss": round(train_loss, 5),
               "val_loss": round(val_loss, 5) if np.isfinite(val_loss) else None,
               "val_retrieval@1": round(float(val_gen.get("val_retrieval@1", float("nan"))), 4),
               "val_5way5shot": round(float(val_gen.get("val_5way5shot", float("nan"))), 4),
               "val_score": round(score, 4) if np.isfinite(score) else None,
               "lr": round(lr_now, 6),
               "sec": round(time.time() - started, 1)}
        history.append(row)
        if len(val_idx):
            _log(log, f"[epoch {epoch:02d}] train={train_loss:.4f} val={val_loss:.4f} "
                      f"val_ret={row['val_retrieval@1']*100:.1f}% val_5shot={row['val_5way5shot']*100:.1f}% "
                      f"best={best_score:.4f}@{best_epoch} bad={bad}")
        else:
            _log(log, f"[epoch {epoch:02d}/{epochs}] train={train_loss:.4f} "
                      f"lr={lr_now:.2e} sec={row['sec']}")
        if len(val_idx) and bad >= patience and epoch >= warmup_epochs:
            _log(log, f"[early-stop] epoch {epoch}: 连续 {patience} 轮不升，回滚 epoch {best_epoch}")
            break
    if not train_all and best_state is not None:
        net.load_state_dict(best_state["net"])
        proxies = best_state["proxies"].detach().clone().requires_grad_(True)
    if train_all:
        # 全量训练不早停：最终 epoch 即交付权重；best_* 仅用于记录（置 None）
        best_epoch = len(history) - 1
        best_score = float("nan")
        best_loss = float("nan")
    net.eval()
    net.set_proxies(proxies.detach().numpy(), proxy_classes.numpy(), classes)
    seconds = time.time() - started
    _log(log, f"[done] train_all={train_all} best_epoch={best_epoch} "
              f"best_val_score={best_score if not train_all else 'n/a'} epochs={len(history)} "
              f"seconds={seconds:.1f}")

    gallery_vec = net.embed_batch(X)  # 生产 gallery 覆盖全部 8,433 条已知样本
    model_meta = {
        "format": 1,
        "role": "production",
        "feature_set": FEATURE_SET_NAME,
        "feature_dim": int(X.shape[1]),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "seed": int(seed),
        "model": {"in_dim": int(X.shape[1]), "hidden": 256, "dim": 128, "residual": False,
                  "param_count": net.param_count},
        "loss": {"type": "MultiProxyAnchorLoss", "alpha": 16.0, "delta": 0.05,
                 "proxies_per_class": 4, "proxy_init": "kmeans", "warmup_epochs": warmup_epochs},
        "train": {"epochs_requested": epochs, "epochs_trained": len(history),
                  "best_epoch": int(best_epoch) if not train_all else None,
                  "best_val_loss": None if train_all else best_loss,
                  "best_val_score": None if train_all else best_score,
                  "train_seconds": round(seconds, 1),
                  "train_all_data": bool(train_all),
                  "early_stop": "disabled (train_all=True)" if train_all else f"patience={patience}",
                  "threads": int(threads), "patience": patience},
        "data": {"n_fit": int(len(fit_idx)), "n_val": int(len(val_idx)),
                 "n_malicious": int(y.sum()), "n_benign": int((y == 0).sum()),
                 "n_families": int(len(set(families[y == 1]))),
                 "classes": classes, "proxy_count": int(len(proxies))},
        "history": history,
    }
    net.save(
        PROD_DIR, proxies=proxies.detach().numpy(), proxy_classes=proxy_classes.numpy(),
        class_names=classes, gallery_emb=gallery_vec, gallery_y=y, gallery_families=families,
        gallery_sha=sha, meta=model_meta, splits=None,
    )
    _log(log, f"[save] {PROD_DIR}（encoder.pt/proxies.npz/gallery.npz/meta.json）")
    return {"model_dir": str(PROD_DIR), "train_seconds": round(seconds, 1),
            "best_epoch": best_epoch, "epochs_trained": len(history),
            "param_count": net.param_count, "classes": classes,
            "n_families": int(len(set(families[y == 1]))), "proxy_count": int(len(proxies))}


# --------------------------------------------------------------------- 原型库
def _labels_for_rows(net: FingerprintEncoder, y: np.ndarray, families: np.ndarray,
                     rows: np.ndarray) -> np.ndarray:
    idx = {name: i for i, name in enumerate(net.class_names)}
    out = np.empty(len(rows), dtype=np.int64)
    for j, r in enumerate(rows):
        key = str(families[r]) if int(y[r]) == 1 else "benign"
        if key not in idx:
            raise RuntimeError(f"类别 {key!r} 不在模型 class_names 中")
        out[j] = idx[key]
    return out


def _proto_meta(role: str, lib: dict, *, n_fit_rows: int, n_classes: int,
                method: str, distance_threshold: float) -> dict:
    return {
        "role": role,
        "n_fit_rows": int(n_fit_rows),
        "n_classes": int(n_classes),
        "method": method,
        "distance_threshold": float(distance_threshold),
        "n_prototypes": int(lib["n_prototypes"]),
        "params": lib["params"],
        "per_class": {
            k: {"n": v.get("n"), "n_prototypes": v.get("n_prototypes"),
                "method": v.get("method")}
            for k, v in (lib.get("per_class") or {}).items()
        },
    }


def build_prototype_library(
    model_dir: Path,
    X: np.ndarray,
    y: np.ndarray,
    families: np.ndarray,
    rows: np.ndarray,
    *,
    method: str,
    distance_threshold: float,
    seed: int,
) -> tuple[dict, dict]:
    net = FingerprintEncoder.load(model_dir)
    labels = _labels_for_rows(net, y, families, rows)
    Z = net.embed_batch(X[rows])
    lib = adaptive_family_prototypes(
        Z, labels, net.class_names, method=method,
        distance_threshold=distance_threshold, dbscan_min_samples=3,
        dbscan_quantile=0.9, seed=seed,
    )
    proto_meta = _proto_meta(
        model_dir.name, lib, n_fit_rows=len(rows), n_classes=len(net.class_names),
        method=method, distance_threshold=distance_threshold)
    prototype_library_save(model_dir / "prototypes.npz", lib, proto_meta)
    return lib, proto_meta


# --------------------------------------------------------------------- 良性阈值校准
def _benign_split(
    shab: np.ndarray,
    seen_shas: set[str],
    *,
    seed: int,
    n_calib: int = 2000,
) -> dict:
    """独立良性切分：校准 2,000 / 其余验证；同时给「全部良性 2,000/17,956」字面切分。"""
    rng = np.random.default_rng(seed)
    keep = np.asarray([str(s) not in seen_shas for s in shab], dtype=bool)
    held = np.where(keep)[0]
    perm = rng.permutation(held)
    n_cal = min(int(n_calib), max(1, len(perm) // 2))
    calib = np.sort(perm[:n_cal])
    val = np.sort(perm[n_cal:])
    # 字面切分：全部良性（可能含模型训练用过的，仅作对照，不作主口径）
    all_idx = np.arange(len(shab))
    perm_all = rng.permutation(all_idx)
    lit_cal = np.sort(perm_all[:n_calib])
    lit_val = np.sort(perm_all[n_calib:])
    return {
        "calib": calib, "val": val,
        "n_calib": int(len(calib)), "n_val": int(len(val)),
        "n_seen_excluded": int((~keep).sum()), "n_total": int(len(shab)),
        "literal_calib": lit_cal, "literal_val": lit_val,
        "seen_excluded": bool(len(calib) > 0),
    }


def _distance_scores(centroids: np.ndarray, Z: np.ndarray) -> np.ndarray:
    sims = l2(np.asarray(Z, dtype=np.float32)) @ l2(np.asarray(centroids, dtype=np.float32)).T
    return np.asarray(1.0 - sims.max(axis=1), dtype=np.float64)


def calibrate_model(
    model_dir: Path,
    *,
    Xb: np.ndarray,
    shab: np.ndarray,
    seen_shas: set[str],
    seed: int,
    target_fpr: float,
    n_calib: int = 2000,
) -> dict:
    """在独立良性上校准距离阈值，并把分位数写回 meta.json。"""
    net = FingerprintEncoder.load(model_dir)
    proto = np.load(model_dir / "prototypes.npz", allow_pickle=True)
    centroids = np.asarray(proto["centroids"], dtype=np.float32)
    split = _benign_split(shab, seen_shas, seed=seed, n_calib=n_calib)
    Z_cal = net.embed_batch(Xb[split["calib"]])
    Z_val = net.embed_batch(Xb[split["val"]])
    d_cal = _distance_scores(centroids, Z_cal)
    d_val = _distance_scores(centroids, Z_val)
    Z_lit = net.embed_batch(Xb[split["literal_calib"]])
    d_lit_cal = _distance_scores(centroids, Z_lit)
    Z_lit_val = net.embed_batch(Xb[split["literal_val"]])
    d_lit_val = _distance_scores(centroids, Z_lit_val)

    def _thr(d: np.ndarray, fpr: float) -> float:
        return float(np.quantile(d, 1.0 - fpr, method="higher"))

    targets = (0.005, 0.01, 0.02)
    thresholds = {f"{t:.3f}": _thr(d_cal, t) for t in targets}
    thr_default = thresholds[f"{target_fpr:.3f}"]
    probs = np.linspace(0.0, 1.0, 201)
    quantiles = np.quantile(d_cal, probs, method="linear")
    quantiles = np.maximum.accumulate(quantiles) + np.arange(len(quantiles)) * 1e-9
    cal = {
        "mode": "heldout-benign（排除模型训练时见过的良性）",
        "score_direction": "distance_to_known >= threshold => novel",
        "calib_n": int(len(d_cal)),
        "val_n": int(len(d_val)),
        "calib_sha256": _hash_sha_list(shab[split["calib"]]),
        "calib_sha256_hash": _hash_sha_list(shab[split["calib"]])[:16],
        "target_fpr": float(target_fpr),
        "threshold": float(thr_default),
        "thresholds_by_target_fpr": thresholds,
        "calib_fpr": float(np.mean(d_cal >= thr_default)),
        "val_fpr": float(np.mean(d_val >= thr_default)),
        "calib_distance_median": float(np.median(d_cal)),
        "calib_distance_p95": float(np.quantile(d_cal, 0.95)),
        "benign_distance_quantiles": [float(v) for v in quantiles],
        "benign_distance_percentiles": [float(v) for v in probs],
        "benign_pool": {
            "total": int(split["n_total"]),
            "seen_by_model_excluded": int(split["n_seen_excluded"]),
            "heldout_used": int(split["n_calib"] + split["n_val"]),
        },
        "val_distance_median": float(np.median(d_val)),
        "val_distance_p95": float(np.quantile(d_val, 0.95)),
        "target_fpr_validation": {
            f"{t:.3f}": {
                "threshold": _thr(d_cal, t),
                "calib_fpr": float(np.mean(d_cal >= _thr(d_cal, t))),
                "val_fpr": float(np.mean(d_val >= _thr(d_cal, t))),
                "val_fp": int(np.sum(d_val >= _thr(d_cal, t))),
                "val_n": int(len(d_val)),
            }
            for t in targets
        },
        "literal_manifest_split": {
            "note": "全部 19,956 条良性按 2,000/17,956 字面切分（可能包含模型训练见过的良性，仅作需求口径对照）",
            "calib_n": int(len(split["literal_calib"])),
            "val_n": int(len(split["literal_val"])),
            "target_fpr": float(target_fpr),
            "threshold": _thr(d_lit_cal, target_fpr),
            "calib_fpr": float(np.mean(d_lit_cal >= _thr(d_lit_cal, target_fpr))),
            "val_fpr": float(np.mean(d_lit_val >= _thr(d_lit_cal, target_fpr))),
            "val_fp": int(np.sum(d_lit_val >= _thr(d_lit_cal, target_fpr))),
            "val_n": int(len(d_lit_val)),
        },
    }
    return cal


# --------------------------------------------------------------------- meta 写入
def write_openset_meta(
    model_dir: Path,
    *,
    role: str,
    eval_source: dict,
    lib_meta: dict,
    calib: dict,
    train_rows: np.ndarray,
    y: np.ndarray,
    families: np.ndarray,
    cache: Path,
    method_compare: dict | None = None,
) -> dict:
    net = FingerprintEncoder.load(model_dir)
    mal_fams = sorted(set(str(f) for f in families[train_rows][y[train_rows] == 1]))
    encoder_sha = _sha256_file(model_dir / "encoder.pt")
    proto_sha = _sha256_file(model_dir / "prototypes.npz")
    meta = {
        "format": 2,
        "model_role": role,
        "feature_set": FEATURE_SET_NAME,
        "feature_dim": int(net.in_dim),
        "embedding_dim": int(net.dim),
        "hidden": int(net.hidden),
        "param_count": int(net.param_count),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "cache": str(Path(cache).relative_to(PROJECT_ROOT)) if Path(cache).is_absolute() else str(cache),
        "training": {
            "n_rows": int(len(train_rows)),
            "n_malicious": int(y[train_rows].sum()),
            "n_benign": int((y[train_rows] == 0).sum()),
            "n_families": len(mal_fams),
            "families": mal_fams,
            "eval_protocol": "v6-fingerprint-family-disjoint-v1" if role == "eval" else "all-98-families-production",
            "eval_source": eval_source,
        },
        "model": {"in_dim": int(net.in_dim), "hidden": int(net.hidden),
                  "dim": int(net.dim), "param_count": int(net.param_count)},
        "prototypes": lib_meta,
        "score": {"topk": 5, "distance": "1 - max cosine similarity to known prototypes"},
        "calibration": calib,
        "artifacts": {
            "encoder": "encoder.pt",
            "encoder_sha256": encoder_sha,
            "prototypes": "prototypes.npz",
            "prototypes_sha256": proto_sha,
            "gallery": "gallery.npz",
            "gallery_sha256": _sha256_file(model_dir / "gallery.npz"),
        },
        "engine_contract": {
            "stage2_fields": ["distance_to_known", "nearest_family", "nearest_similarity",
                              "topk", "novel_flag", "calibrated_score"],
            "monotone": "final_score = max(tree_score, 0.35) only when novel_flag and 0.05<=tree_score<0.75; never lowers",
            "gray_zone": [0.05, 0.75],
            "suspicious_floor": 0.35,
            "malicious_threshold": 0.75,
        },
        "method_compare": method_compare,
        "limits": [
            "评估模型只训练 29 个已知家族（V6 家族隔离切分），A/B 数字只对它成立",
            "生产模型训练过全部 98 家族，因此没有留出家族，不能报零样本 A/B",
            "良性校准排除模型训练见过的良性；字面 2,000/17,956 切分只作对照",
            "PE 编译时间不是到达时间，FARM 的时间切分是家族内时间序（见 docs）",
        ],
    }
    _write_json(model_dir / "meta.json", meta)
    return meta


# --------------------------------------------------------------------- 主流程
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="训练 V8 开集门控（eval/prod 两套权重 + 自适应原型 + 阈值校准）")
    ap.add_argument("--mode", choices=("both", "eval", "prod"), default="both")
    ap.add_argument("--models-root", type=Path, default=OPEN_SET_ROOT)
    ap.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    ap.add_argument("--threads", type=int, default=6, help="torch CPU 线程数（不要抢满机器）")
    ap.add_argument("--seed", type=int, default=20261114)
    ap.add_argument("--train-eval", action="store_true", help="重训评估模型（默认复用 V6 模型）")
    ap.add_argument("--proto-method", choices=("hierarchical", "dbscan", "auto"), default="auto",
                    help="auto=在选型家族上比较两种方法后选优（预注册规则）")
    ap.add_argument("--distance-threshold", type=float, default=0.35,
                    help="层次聚类余弦距离阈值（自适应簇数的唯一超参）")
    ap.add_argument("--target-fpr", type=float, default=0.01, help="默认阈值目标 FPR（独立良性校准集）")
    ap.add_argument("--n-calib", type=int, default=2000, help="良性校准集条数")
    ap.add_argument("--build-benign-cache", action="store_true", help="重建 19,956 条良性特征缓存")
    ap.add_argument("--build-timestamps", action="store_true", help="重建 PE TimeDateStamp 缓存（FARM 用）")
    ap.add_argument("--skip-prod", action="store_true", help="跳过生产模型重训（调试用）")
    args = ap.parse_args(argv)

    global EVAL_DIR, PROD_DIR, BENIGN_CACHE_DIR, BENIGN_CACHE, BENIGN_META, TIMESTAMP_CSV
    EVAL_DIR = Path(args.models_root) / "eval"
    PROD_DIR = Path(args.models_root) / "prod"
    BENIGN_CACHE_DIR = Path(args.models_root) / "cache" / "benign_full"
    BENIGN_CACHE = BENIGN_CACHE_DIR / "features.npz"
    BENIGN_META = BENIGN_CACHE_DIR / "features.meta.json"
    TIMESTAMP_CSV = Path(args.models_root) / "cache" / "timestamps.csv"

    torch.set_num_threads(max(1, int(args.threads)))
    t0 = time.time()
    OPEN_SET_ROOT.mkdir(parents=True, exist_ok=True)

    # ---- 0) 良性缓存
    if args.build_benign_cache or not BENIGN_CACHE.exists():
        print("[benign] 构建 19,956 条良性特征缓存（workers=5）...")
        build_benign_cache(workers=5)
    Xb, shab = load_benign_cache()
    print(f"[benign] 缓存 {Xb.shape} 条")
    if args.build_timestamps or not TIMESTAMP_CSV.exists():
        print("[timestamps] 构建 PE TimeDateStamp 缓存（workers=4）...")
        build_timestamp_cache(workers=4)

    # ---- 1) 数据与切分
    X, y, sha, families = load_feature_cache(args.cache)
    split = build_family_split(y, families, seed=args.seed)
    print(f"[data] X={X.shape} mal={int(y.sum())} benign={int((y == 0).sum())} "
          f"families={len(set(families[y == 1]))}")
    print(f"[split] fit={len(split.fit)} test={len(split.test)} test_families={len(split.test_families)}")

    # ---- 2) eval 模型
    summary: dict = {"cache": str(args.cache), "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                     "seed": int(args.seed), "threads": int(args.threads)}
    # eval 模型 = V6 家族隔离模型；所有 6,559 条缓存良性都算"模型可能见过"，
    # 因此阈值校准只用缓存之外的真实良性（19,956 - 6,559）。
    seen_benign_shas = set(str(sha[i]) for i in np.where(y == 0)[0])
    if args.mode in ("both", "eval"):
        src = prepare_eval_model(train_eval=args.train_eval, threads=args.threads, seed=args.seed)
        net = FingerprintEncoder.load(EVAL_DIR)
        from dreamav.scan.fingerprint import auroc_with_ci

        Z_fit = net.embed_batch(X[split.fit])
        labels_fit = _labels_for_rows(net, y, families, split.fit)
        known_mal = split.known_eval[y[split.known_eval] == 1]
        Z_known = net.embed_batch(X[known_mal])
        Z_sel = net.embed_batch(X[split.select_novel])
        method_compare = None

        def _eval_auroc(lib_m: dict) -> dict:
            sims_k = l2(Z_known) @ l2(np.asarray(lib_m["centroids"])).T
            sims_u = l2(Z_sel) @ l2(np.asarray(lib_m["centroids"])).T
            auc = auroc_with_ci(1.0 - sims_k.max(axis=1), 1.0 - sims_u.max(axis=1),
                                bootstrap=300, seed=args.seed)
            return {"n_prototypes": int(lib_m["n_prototypes"]),
                    "select_auroc": float(auc["auroc"]),
                    "select_auroc_ci": [float(auc["ci_low"]), float(auc["ci_high"])]}

        if args.proto_method == "auto":
            method_compare = {}
            libs: dict[str, dict] = {}
            for m in ("hierarchical", "dbscan"):
                libs[m] = adaptive_family_prototypes(
                    Z_fit, labels_fit, net.class_names, method=m,
                    distance_threshold=args.distance_threshold, dbscan_min_samples=3,
                    dbscan_quantile=0.9, seed=args.seed)
                method_compare[m] = _eval_auroc(libs[m])
            chosen_method = max(("hierarchical", "dbscan"),
                                key=lambda m: (method_compare[m]["select_auroc"], m == "hierarchical"))
            method_compare["rule"] = (
                "max(select_auroc) on select families dataset9/Tab (V6 预注册选型族); ties -> hierarchical"
            )
            method_compare["chosen"] = chosen_method
            lib = libs[chosen_method]
            lib_meta = _proto_meta("eval", lib, n_fit_rows=len(split.fit),
                                   n_classes=len(net.class_names), method=chosen_method,
                                   distance_threshold=args.distance_threshold)
            prototype_library_save(EVAL_DIR / "prototypes.npz", lib, lib_meta)
            print(f"[proto/eval] 方法选择: {chosen_method} "
                  f"(hier AUC={method_compare['hierarchical']['select_auroc']:.4f}, "
                  f"dbscan AUC={method_compare['dbscan']['select_auroc']:.4f})")
        else:
            chosen_method = args.proto_method
            lib = adaptive_family_prototypes(
                Z_fit, labels_fit, net.class_names, method=chosen_method,
                distance_threshold=args.distance_threshold, dbscan_min_samples=3,
                dbscan_quantile=0.9, seed=args.seed)
            lib_meta = _proto_meta("eval", lib, n_fit_rows=len(split.fit),
                                   n_classes=len(net.class_names), method=chosen_method,
                                   distance_threshold=args.distance_threshold)
            prototype_library_save(EVAL_DIR / "prototypes.npz", lib, lib_meta)
        print(f"[proto/eval] {chosen_method}: {lib['n_prototypes']} 个原型 "
              f"（fit {len(split.fit)} 条）")
        calib = calibrate_model(EVAL_DIR, Xb=Xb, shab=shab, seen_shas=seen_benign_shas,
                                seed=args.seed, target_fpr=args.target_fpr, n_calib=args.n_calib)
        meta = write_openset_meta(
            EVAL_DIR, role="eval", eval_source=src, lib_meta=lib_meta, calib=calib,
            train_rows=split.fit, y=y, families=families, cache=args.cache,
            method_compare=method_compare)
        gate = openset.load(EVAL_DIR)
        probe = gate.score(X[split.test[0]])
        print(f"[openset/eval] 自检通过: n_prototypes={gate.n_prototypes} "
              f"threshold={gate.threshold:.4f} probe_novel={probe['novel_flag']} "
              f"calib_fpr={calib['val_fpr']*100:.2f}%")
        summary["eval"] = {"dir": str(EVAL_DIR), "meta": meta, "calib": calib}
        with (EVAL_DIR / "train.log").open("a", encoding="utf-8") as fh:
            fh.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [openset] method={chosen_method} "
                     f"prototypes={lib['n_prototypes']} threshold={calib['threshold']:.6f} "
                     f"calib_n={calib['calib_n']} val_n={calib['val_n']} "
                     f"val_fpr={calib['val_fpr']*100:.3f}% "
                     f"literal_val_fpr={calib['literal_manifest_split']['val_fpr']*100:.3f}%\n")

    # ---- 3) prod 模型
    if args.mode in ("both", "prod") and not args.skip_prod:
        prod_info = train_production_model(threads=args.threads, seed=args.seed, cache=args.cache)
        method = summary.get("eval", {}).get("meta", {}).get("prototypes", {}).get("method")
        if method not in ("hierarchical", "dbscan"):
            method = "hierarchical" if args.proto_method in ("hierarchical", "auto") else "dbscan"
        lib, lib_meta = build_prototype_library(
            PROD_DIR, X, y, families, np.arange(len(X)), method=method,
            distance_threshold=args.distance_threshold, seed=args.seed)
        print(f"[proto/prod] {method}: {lib['n_prototypes']} 个原型（全量 {len(X)} 条）")
        calib = calibrate_model(PROD_DIR, Xb=Xb, shab=shab, seen_shas=seen_benign_shas,
                                seed=args.seed, target_fpr=args.target_fpr, n_calib=args.n_calib)
        meta = write_openset_meta(
            PROD_DIR, role="prod", eval_source={"mode": "production-retrain"},
            lib_meta=lib_meta, calib=calib, train_rows=np.arange(len(X)), y=y,
            families=families, cache=args.cache, method_compare=None)
        gate = openset.load(PROD_DIR)
        probe = gate.score(X[split.test[0]])
        print(f"[openset/prod] 自检通过: n_prototypes={gate.n_prototypes} "
              f"threshold={gate.threshold:.4f} probe_novel={probe['novel_flag']} "
              f"heldout_val_fpr={calib['val_fpr']*100:.2f}%")
        summary["prod"] = {"dir": str(PROD_DIR), "meta": meta, "calib": calib,
                           "train": prod_info}
        with (PROD_DIR / "train.log").open("a", encoding="utf-8") as fh:
            fh.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [openset] method={method} "
                     f"prototypes={lib['n_prototypes']} threshold={calib['threshold']:.6f} "
                     f"calib_n={calib['calib_n']} val_n={calib['val_n']} "
                     f"val_fpr={calib['val_fpr']*100:.3f}%\n")

    summary["elapsed_seconds"] = round(time.time() - t0, 1)
    _write_json(Path(args.models_root) / "summary.json", summary)
    print(f"[done] {time.time() - t0:.1f}s -> data/models/openset/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
