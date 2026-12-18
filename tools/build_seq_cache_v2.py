"""构建 seq_attn v2 token 缓存（192×33 float16）。

输入 ``data/corpus/manifest_v30_attention.csv``（含 label/locator），多进程读取
样本字节 -> ``dreamav.features.seq_tokenizer_v2.tokenize_pe`` -> 分片 npz。
只读样本、只在内存解析，不执行、不落地明文。

用法::

    .venv\\Scripts\\python.exe tools\\build_seq_cache_v2.py --workers 8
    .venv\\Scripts\\python.exe tools\\build_seq_cache_v2.py --resume
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import Sample, read_sample  # noqa: E402
from dreamav.features.seq_tokenizer_v2 import (  # noqa: E402
    MAX_READ_BYTES,
    SEQ_LEN,
    TOKEN_DIM,
    tokenize_pe,
    zero_tokens,
)

DEFAULT_MANIFEST = ROOT / "data" / "corpus" / "manifest_v30_attention.csv"
DEFAULT_OUT = ROOT / "data" / "cache" / "seq_attn_v30"
CACHE_VERSION = 2
SHARD_SIZE = 2000


def read_manifest(path: Path) -> list[dict]:
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def _job(row: dict) -> tuple[str, np.ndarray, bool, str, float, bool]:
    sha = row["sha256"].lower()
    try:
        sample = Sample(
            sha256=sha,
            label=int(row["label"]),
            size=int(row["size"]),
            family=row.get("family", "Unknown"),
            kind=row.get("kind", "file"),
            locator=row["locator"],
        )
        data = read_sample(sample, max_bytes=MAX_READ_BYTES)
        result = tokenize_pe(data, declared_size=int(row["size"]))
        return sha, result.tokens, bool(result.ok), result.error, float(result.elapsed_ms), bool(result.truncated)
    except Exception as exc:
        return sha, zero_tokens(), False, f"{type(exc).__name__}: {exc}"[:200], 0.0, False


def part_path(out: Path, idx: int) -> Path:
    return out / "parts" / f"part_{idx:04d}.npz"


def read_part(path: Path) -> tuple[dict[str, np.ndarray], dict] | None:
    try:
        z = np.load(path, allow_pickle=False)
        meta = json.loads(str(z["__meta__"].item())) if "__meta__" in z.files else {}
        arrays = {k: z[k] for k in z.files if not k.startswith("__")}
        z.close()
        return arrays, meta
    except Exception:
        return None


def write_part(path: Path, arrays: dict[str, np.ndarray], meta: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp.npz")
    np.savez(tmp, **arrays, __meta__=np.array(json.dumps(meta, ensure_ascii=False)))
    tmp.replace(path)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--shard-size", type=int, default=SHARD_SIZE)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    manifest = Path(args.manifest)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = read_manifest(manifest)
    if args.limit:
        rows = rows[: args.limit]
    print(f"[cache] manifest {len(rows)} 条 -> {out}", flush=True)

    started = time.time()
    shards = [rows[i : i + args.shard_size] for i in range(0, len(rows), args.shard_size)]
    arrays_all: dict[str, np.ndarray] = {}
    failures: list[dict] = []
    truncated = 0
    ok_count = 0
    done_count = 0

    with ProcessPoolExecutor(max_workers=max(1, args.workers)) as pool:
        for si, shard in enumerate(shards):
            path = part_path(out, si)
            expected = [r["sha256"].lower() for r in shard]
            if args.resume and path.exists():
                loaded = read_part(path)
                if loaded is not None:
                    arrays, meta = loaded
                    if meta.get("shas") == expected and len(arrays) == len(shard):
                        arrays_all.update(arrays)
                        ok_count += int(meta.get("ok", 0))
                        truncated += int(meta.get("truncated", 0))
                        done_count += len(shard)
                        print(f"[shard {si+1}/{len(shards)}] resume {len(arrays)}", flush=True)
                        continue
            t0 = time.time()
            results = list(pool.map(_job, shard))
            arrays: dict[str, np.ndarray] = {}
            shard_ok = 0
            for sha, tokens, ok, err, ms, trunc in results:
                arrays[sha] = tokens.astype(np.float16, copy=False)
                if ok:
                    shard_ok += 1
                else:
                    if len(failures) < 500:
                        failures.append({"sha": sha, "error": err})
                if trunc:
                    truncated += 1
            write_part(
                path,
                arrays,
                {
                    "shas": expected,
                    "ok": shard_ok,
                    "failed": len(shard) - shard_ok,
                    "truncated": truncated,
                    "seconds": round(time.time() - t0, 2),
                },
            )
            arrays_all.update(arrays)
            ok_count += shard_ok
            done_count += len(shard)
            print(
                f"[shard {si+1}/{len(shards)}] {len(shard)} 条 ok={shard_ok} "
                f"{time.time()-t0:.1f}s 累计 {done_count}/{len(rows)}",
                flush=True,
            )

    # 合并（按 manifest 顺序）
    order = [r["sha256"].lower() for r in rows]
    stack = np.empty((len(order), SEQ_LEN, TOKEN_DIM), dtype=np.float16)
    for i, sha in enumerate(order):
        stack[i] = arrays_all.get(sha, zero_tokens())
    np.savez_compressed(out / "features.npz", **{sha: stack[i] for i, sha in enumerate(order)})
    meta = {
        "cache_version": CACHE_VERSION,
        "tool": "tools/build_seq_cache_v2.py",
        "seq_len": SEQ_LEN,
        "token_dim": TOKEN_DIM,
        "dtype": "float16",
        "manifest": str(manifest),
        "manifest_rows": len(rows),
        "written": len(order),
        "ok": ok_count,
        "failed": len(rows) - ok_count,
        "success_ratio": round(ok_count / max(1, len(rows)), 4),
        "truncated_samples": truncated,
        "workers": args.workers,
        "shard_size": args.shard_size,
        "elapsed_seconds": round(time.time() - started, 1),
        "failures_sample": failures,
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    print(
        f"[done] {len(order)} 条 ok={ok_count} fail={len(rows)-ok_count} "
        f"{meta['elapsed_seconds']}s -> {out/'features.npz'}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
