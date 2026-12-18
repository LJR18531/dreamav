"""构建 PE 序列 token 缓存（``data/cache/seq_attn/``）。

流程
----
1. 读 ``data/corpus/manifest_v22_train_1to11.csv`` 拿 locator / 家族；
2. 按 sha 从 ``data/cache/v10/v22/features.npz`` 取标签（标签以既有缓存为准）；
3. 多进程（默认 6）在内存里读样本字节 -> ``dreamav.features.seq_tokenizer``；
4. 分片写 ``parts/part_XXXX.npz``（可 ``--resume`` 续跑），最后合并成
   ``features.npz``（键 = sha，值 = float16 ``(192, 16)``）+ ``meta.json``。

安全约束：只读样本、只在内存解析，绝不执行、绝不写出明文；解析失败返回
全零矩阵并计入 ``failed``，不会中断整批。

用法::

    # 2,000 条 smoke（1,000 恶意 + 1,000 良性，按 sha 排序确定性取样）
    python tools/build_seq_cache.py --smoke --workers 6 --out data/cache/seq_attn_smoke

    # 全量 25,845 条
    python tools/build_seq_cache.py --workers 6
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.data.corpus import Sample, read_sample
from dreamav.features.seq_tokenizer import (
    MAX_READ_BYTES,
    SEQ_LEN,
    TOKEN_DIM,
    tokenize_pe,
    zero_tokens,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = ROOT / "data" / "corpus" / "manifest_v22_train_1to11.csv"
DEFAULT_FEATURES = ROOT / "data" / "cache" / "v10" / "v22" / "features.npz"
DEFAULT_OUT = ROOT / "data" / "cache" / "seq_attn"
DEFAULT_SMOKE_OUT = ROOT / "data" / "cache" / "seq_attn_smoke"
CACHE_VERSION = 1


# ---------------------------------------------------------------- 数据选择
def load_label_map(features_path: Path) -> dict[str, int]:
    z = np.load(features_path, allow_pickle=False)
    return {str(sha): int(label) for sha, label in zip(z["sha"], z["y"])}


def read_manifest_rows(path: Path) -> list[dict]:
    with path.open("r", newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def select_jobs(
    rows: list[dict],
    label_map: dict[str, int],
    smoke: bool,
    per_class: int = 1000,
) -> tuple[list[dict], dict]:
    """按 sha 排序取确定性样本；标签以 features.npz 为准。"""
    kept = [r for r in rows if r["sha256"] in label_map]
    kept.sort(key=lambda r: r["sha256"])
    for r in kept:
        r["label_npz"] = int(label_map[r["sha256"]])
    if smoke:
        pos = [r for r in kept if r["label_npz"] == 1][:per_class]
        neg = [r for r in kept if r["label_npz"] == 0][:per_class]
        kept = sorted(pos + neg, key=lambda r: r["sha256"])
    info = {
        "manifest_rows": len(rows),
        "matched_features": len(rows) - (len(rows) - len([r for r in rows if r["sha256"] in label_map])),
        "selected": len(kept),
        "selected_malicious": int(sum(r["label_npz"] for r in kept)),
        "selected_benign": int(len(kept) - sum(r["label_npz"] for r in kept)),
        "smoke": smoke,
    }
    return [
        {
            "sha256": r["sha256"],
            "label": int(r["label_npz"]),
            "size": int(r["size"]),
            "family": r["family"],
            "kind": r["kind"],
            "locator": r["locator"],
        }
        for r in kept
    ], info


# ---------------------------------------------------------------- worker
def _tokenize_job(job: dict) -> tuple[str, np.ndarray, bool, str, float, bool]:
    """单个样本：只读字节 -> 内存解析。任何异常都转成全零 + 失败，不抛出。"""
    sha = job["sha256"]
    try:
        sample = Sample(
            sha256=sha,
            label=int(job["label"]),
            size=int(job["size"]),
            family=job["family"],
            kind=job["kind"],
            locator=job["locator"],
        )
        data = read_sample(sample, max_bytes=MAX_READ_BYTES)
        result = tokenize_pe(data, declared_size=int(job["size"]))
        return sha, result.tokens, bool(result.ok), result.error, float(result.elapsed_ms), bool(result.truncated)
    except Exception as exc:  # 读文件失败 / 压缩包损坏 / 加密包密码错误 ...
        return sha, zero_tokens(), False, f"{type(exc).__name__}: {exc}"[:200], 0.0, False


# ---------------------------------------------------------------- 分片
def part_path(out: Path, shard_idx: int) -> Path:
    return out / "parts" / f"part_{shard_idx:04d}.npz"


def _read_part(path: Path) -> tuple[dict[str, np.ndarray], dict] | None:
    try:
        z = np.load(path, allow_pickle=False)
        meta = json.loads(str(z["__meta__"].item())) if "__meta__" in z.files else {}
        arrays = {k: z[k] for k in z.files if not k.startswith("__")}
        z.close()
        return arrays, meta
    except Exception:
        return None


def _write_part(path: Path, arrays: dict[str, np.ndarray], meta: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp.npz")
    np.savez(tmp, **arrays, __meta__=np.array(json.dumps(meta, ensure_ascii=False)))
    tmp.replace(path)


def run_shard(
    pool: ProcessPoolExecutor,
    out: Path,
    idx: int,
    jobs: list[dict],
    resume: bool,
) -> dict:
    """处理一个分片；返回该分片的统计（含失败明细）。"""
    expected = [j["sha256"] for j in jobs]
    path = part_path(out, idx)
    if resume and path.exists():
        loaded = _read_part(path)
        if loaded is not None:
            arrays, meta = loaded
            if meta.get("shas") == expected and len(arrays) == len(jobs):
                meta["resumed"] = True
                return meta
    started = time.time()
    arrays: dict[str, np.ndarray] = {}
    failures: list[dict] = []
    ok_count = 0
    truncated = 0
    tok_ms = 0.0
    chunk = 64
    for start in range(0, len(jobs), chunk):
        part = jobs[start : start + chunk]
        for sha, tokens, ok, err, ms, trunc in pool.map(_tokenize_job, part, chunksize=1):
            arrays[sha] = tokens
            tok_ms += ms
            truncated += int(trunc)
            if ok:
                ok_count += 1
            else:
                failures.append({"sha": sha, "error": err[:160]})
    meta = {
        "shard": idx,
        "start": jobs[0]["sha256"] if jobs else "",
        "count": len(jobs),
        "ok": ok_count,
        "failed": len(failures),
        "success_ratio": round(ok_count / max(1, len(jobs)), 4),
        "elapsed_seconds": round(time.time() - started, 2),
        "tokenize_ms_sum": round(tok_ms, 1),
        "truncated": truncated,
        "shas": expected,
        "failures": failures[:200],
    }
    _write_part(path, arrays, meta)
    return meta


# ---------------------------------------------------------------- 主流程
def build(args: argparse.Namespace) -> int:
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    manifest = Path(args.manifest).resolve()
    features = Path(args.features).resolve()
    label_map = load_label_map(features)
    rows = read_manifest_rows(manifest)
    all_jobs, info = select_jobs(rows, label_map, smoke=args.smoke, per_class=args.per_class)
    jobs = all_jobs[: args.limit] if args.limit else all_jobs
    print(
        f"[seq] 清单 {len(rows)} 行 / 缓存标签 {len(label_map)} 个 / 选中 {len(jobs)} "
        f"（恶意 {sum(j['label'] for j in jobs)} / 良性 {len(jobs) - sum(j['label'] for j in jobs)}）",
        flush=True,
    )
    if args.smoke:
        print(f"[seq] smoke 取样：每类 {args.per_class} 条，按 sha 排序", flush=True)

    shard_size = max(1, int(args.shard_size))
    shards = [jobs[i : i + shard_size] for i in range(0, len(jobs), shard_size)]
    started = time.time()
    shard_metas: list[dict] = []
    with ProcessPoolExecutor(max_workers=max(1, int(args.workers))) as pool:
        for idx, shard in enumerate(shards):
            meta = run_shard(pool, out, idx, shard, resume=args.resume)
            shard_metas.append(meta)
            done = sum(m["count"] for m in shard_metas)
            ok = sum(m["ok"] for m in shard_metas)
            elapsed = time.time() - started
            speed = done / elapsed if elapsed > 0 else 0.0
            eta = (len(jobs) - done) / speed if speed > 0 else 0.0
            print(
                f"[seq] 分片 {idx + 1}/{len(shards)}：{done}/{len(jobs)} 条，"
                f"成功 {ok} ({ok / max(1, done) * 100:.2f}%)，"
                f"已用 {elapsed:.0f}s，预计剩余 {eta:.0f}s，速度 {speed:.1f} 样本/s",
                flush=True,
            )

    # 合并
    arrays: dict[str, np.ndarray] = {}
    all_failures: list[dict] = []
    resumed = 0
    for idx, meta in enumerate(shard_metas):
        loaded = _read_part(part_path(out, idx))
        if loaded is None:
            raise RuntimeError(f"分片损坏: {part_path(out, idx)}")
        part_arrays, _ = loaded
        arrays.update(part_arrays)
        resumed += int(meta.get("resumed", False))
        all_failures.extend(meta.get("failures", []))
    order = [j["sha256"] for j in jobs if j["sha256"] in arrays]
    # 只写实际选中的 sha；__shas__ 保留顺序，训练端按此对齐标签
    missing = len(jobs) - len(order)
    final_arrays = {sha: arrays[sha].astype(np.float16) for sha in order}
    npz_path = out / "features.npz"
    tmp = npz_path.with_suffix(".tmp.npz")
    t0 = time.time()
    np.savez_compressed(tmp, **final_arrays, __shas__=np.asarray(order, dtype="<U64"))
    tmp.replace(npz_path)
    merge_seconds = time.time() - t0
    elapsed = time.time() - started

    ok = int(sum(m["ok"] for m in shard_metas))
    if ok > len(order):
        ok = len(order)
    meta = {
        "cache_version": CACHE_VERSION,
        "tool": "tools/build_seq_cache.py",
        "seq_len": SEQ_LEN,
        "token_dim": TOKEN_DIM,
        "dtype": "float16",
        "manifest": str(manifest),
        "features_source": str(features),
        "manifest_rows": info["manifest_rows"],
        "matched_features": info["matched_features"],
        "selected": len(jobs),
        "written": len(order),
        "missing": missing,
        "ok": ok,
        "failed": len(order) - ok,
        "success_ratio": round(ok / max(1, len(order)), 4),
        "malicious": int(sum(j["label"] for j in jobs)),
        "benign": int(len(jobs) - sum(j["label"] for j in jobs)),
        "smoke": bool(args.smoke),
        "workers": int(args.workers),
        "max_read_bytes": MAX_READ_BYTES,
        "elapsed_seconds": round(elapsed, 1),
        "merge_seconds": round(merge_seconds, 1),
        "samples_per_second": round(len(order) / elapsed, 1) if elapsed else 0.0,
        "resumed_shards": resumed,
        "truncated_samples": int(sum(m.get("truncated", 0) for m in shard_metas)),
        "failures_sample": all_failures[:500],
        "shards": [
            {k: v for k, v in m.items() if k != "shas"} for m in shard_metas
        ],
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    print(
        f"[seq] 完成：{len(order)} 条 / 成功 {ok}（{meta['success_ratio'] * 100:.2f}%）"
        f" / 失败 {meta['failed']} / 耗时 {elapsed:.1f}s（{meta['samples_per_second']} 样本/s）",
        flush=True,
    )
    print(f"[seq] 缓存 -> {npz_path}", flush=True)
    if not args.keep_parts:
        shutil.rmtree(out / "parts", ignore_errors=True)
    return 0


def _is_zero(arr: np.ndarray) -> bool:
    return not bool(np.any(arr))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="PE 结构序列 token 缓存构建")
    ap.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    ap.add_argument("--features", default=str(DEFAULT_FEATURES), help="既有特征缓存（取标签）")
    ap.add_argument("--out", default=None, help="输出目录（默认 data/cache/seq_attn）")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--shard-size", type=int, default=2000)
    ap.add_argument("--limit", type=int, default=0, help="只处理前 N 条（调试）")
    ap.add_argument("--smoke", action="store_true", help="每类 1000 条的 smoke 取样")
    ap.add_argument("--per-class", type=int, default=1000)
    ap.add_argument("--resume", action="store_true", help="复用已存在的分片")
    ap.add_argument("--keep-parts", action="store_true", help="合并后保留分片（默认删除）")
    args = ap.parse_args(argv)
    if not args.out:
        args.out = str(DEFAULT_SMOKE_OUT if args.smoke else DEFAULT_OUT)
    return args


if __name__ == "__main__":
    raise SystemExit(build(parse_args()))
