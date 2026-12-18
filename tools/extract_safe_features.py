"""带超时的特征提取：复用已有缓存，只补缺的样本；病态慢样本跳过并记录。

背景：`featureset.extract_feature_matrix` 的进程池没有单样本超时，少数安装器/
畸形样本会把一个 worker 卡住十几分钟（v11 全量重训两次都卡在这里）。本工具：

1. 读最终 manifest + 已有 base 缓存（v11_12b 的 8,947 条特征），只对缺的样本提特征；
2. 每个子进程处理一小块（默认 64 条），子进程整体超时 → 二分重试；
3. 单条样本仍超时（默认 20s）→ 记入 skip，不阻塞其余样本；
4. 每个成功块立即写入 `parts/*.npz`，中断后重跑会跳过已完成的样本（可断点续传）；
5. 合并 base + 增量，写出可直接训练的 `features.npz`（X/y/sha/ok/families）。

用法：
  python tools/extract_safe_features.py --manifest data/corpus/manifest_v11_train_1to1.2.csv \
      --base data/cache/v10/v11_12b/features.npz \
      --out data/cache/v10/v11_full/features.npz
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest  # noqa: E402
from dreamav.features.pe_features import FEATURE_DIM  # noqa: E402

CHILD = r"""
import json, sys
import numpy as np
sys.path.insert(0, sys.argv[1])
from dreamav.data.corpus import Sample
from dreamav.data.featureset import _extract_one
rows = json.load(open(sys.argv[2], encoding="utf-8"))
X, y, shas, ok, fams = [], [], [], [], []
for r in rows:
    s = Sample(r["sha256"], int(r["label"]), int(r["size"]), r["family"], r["kind"], r["locator"])
    try:
        sha, vec, good, err = _extract_one(s)
    except Exception:
        sha, vec, good = r["sha256"], np.zeros(int(r["dim"]), dtype=np.float32), False
    X.append(vec); y.append(int(r["label"])); shas.append(sha); ok.append(bool(good)); fams.append(r["family"])
np.savez_compressed(sys.argv[3],
    X=np.asarray(X, dtype=np.float32), y=np.asarray(y, dtype=np.int8),
    sha=np.asarray(shas), ok=np.asarray(ok), families=np.asarray(fams))
print(json.dumps({"n": len(rows), "ok": int(sum(ok))}, ensure_ascii=False))
"""


def run_child(rows: list[dict], timeout: float, tmp: Path) -> tuple[np.ndarray, np.ndarray, list[str], np.ndarray, list[str]] | None:
    stamp = f"{os.getpid()}_{time.time_ns()}"
    chunk_json = tmp / f"chunk_{stamp}.json"
    out_npz = tmp / f"chunk_{stamp}.npz"
    chunk_json.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
    try:
        proc = subprocess.run(
            [sys.executable, "-c", CHILD, str(ROOT), str(chunk_json), str(out_npz)],
            capture_output=True, text=True, timeout=timeout,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
        if proc.returncode != 0 or not out_npz.exists():
            return None
        z = np.load(out_npz)
        return (z["X"].astype(np.float32), z["y"].astype(np.int8),
                [str(s).lower() for s in z["sha"]], z["ok"].astype(bool),
                [str(f) for f in z["families"]])
    except subprocess.TimeoutExpired:
        return None
    finally:
        for p in (chunk_json, out_npz):
            try:
                p.unlink()
            except OSError:
                pass


def process_chunk(rows: list[dict], timeout: float, tmp: Path, skipped: list[dict]) -> list[tuple]:
    got = run_child(rows, timeout, tmp)
    if got is not None:
        return [got]
    if len(rows) == 1:
        skipped.append({"sha256": rows[0]["sha256"], "family": rows[0]["family"],
                        "size": rows[0]["size"], "locator": rows[0]["locator"],
                        "reason": f"single-sample timeout >{timeout:.0f}s"})
        return []
    mid = len(rows) // 2
    return process_chunk(rows[:mid], timeout, tmp, skipped) + process_chunk(rows[mid:], timeout, tmp, skipped)


def save_part(parts_dir: Path, block: tuple, index: int) -> None:
    X, y, shas, ok, fams = block
    tag = hashlib.sha256(("|".join(shas) + f"|{index}").encode()).hexdigest()[:20]
    parts_dir.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(parts_dir / f"{tag}.npz",
                        X=X, y=y, sha=np.asarray(shas), ok=ok, families=np.asarray(fams))


def load_parts(parts_dir: Path) -> tuple[dict[str, tuple[np.ndarray, int, bool, str]], list[str]]:
    rows: dict[str, tuple[np.ndarray, int, bool, str]] = {}
    files: list[str] = []
    if not parts_dir.exists():
        return rows, files
    for path in sorted(parts_dir.glob("*.npz")):
        try:
            z = np.load(path)
            X = z["X"].astype(np.float32)
            y = z["y"].astype(np.int8)
            ok = z["ok"].astype(bool)
            fams = z["families"].astype(str)
            shas = [str(s).lower() for s in z["sha"]]
        except Exception:  # noqa: BLE001 - 坏块跳过
            continue
        files.append(path.name)
        for i, sha in enumerate(shas):
            if sha not in rows:
                rows[sha] = (X[i], int(y[i]), bool(ok[i]), str(fams[i]))
    return rows, files


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="data/corpus/manifest_v11_train_1to1.2.csv")
    ap.add_argument("--base", default="data/cache/v10/v11_12b/features.npz")
    ap.add_argument("--out", default="data/cache/v10/v11_full/features.npz")
    ap.add_argument("--chunk", type=int, default=64)
    ap.add_argument("--chunk-timeout", type=float, default=30.0)
    ap.add_argument("--single-timeout", type=float, default=20.0)
    ap.add_argument("--parts-dir", default="")
    ap.add_argument("--parallel", type=int, default=0,
                    help="并行子进程数（每个样本一个子进程，带单样本超时；推荐 8）")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    manifest = Path(args.manifest)
    if not manifest.is_absolute():
        manifest = ROOT / manifest
    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    parts_dir = Path(args.parts_dir) if args.parts_dir else Path(str(out) + ".parts")
    if not parts_dir.is_absolute():
        parts_dir = ROOT / parts_dir

    samples = load_manifest(manifest)
    by_sha = {s.sha256.lower(): s for s in samples}
    print(f"[清单] {len(samples)} 条")

    base_path = Path(args.base)
    if not base_path.is_absolute():
        base_path = ROOT / base_path
    base = np.load(base_path)
    base_X = base["X"]
    base_y = base["y"]
    base_ok = base["ok"] if "ok" in base else None
    base_sha = [str(x).lower() for x in base["sha"]]
    base_map = {h: i for i, h in enumerate(base_sha)}
    print(f"[缓存] {base_path.name}: {len(base_sha)} 条")

    inc_rows, part_files = load_parts(parts_dir)
    print(f"[增量缓存] 已完成 {len(inc_rows)} 条（{len(part_files)} 个块）")
    missing = [s for s in samples if s.sha256.lower() not in base_map and s.sha256.lower() not in inc_rows]
    if args.limit:
        missing = missing[: args.limit]
    print(f"[增量] 还缺 {len(missing)} 条；块 {args.chunk}，块超时 {args.chunk_timeout}s，单样本超时 {args.single_timeout}s")

    skipped: list[dict] = []
    started = time.time()
    tmp = Path(tempfile.mkdtemp(prefix="dreamav-feat-"))
    saved = 0
    if args.parallel and args.parallel > 0 and missing:
        # 并行模式：一个样本一个子进程（都带 timeout）。这比“整块超时再二分”
        # 快得多：病态样本只浪费自己的 20s，不会拖住同块其它样本；子进程原生
        # 崩溃也只是这一条跳过。
        from concurrent.futures import ThreadPoolExecutor, as_completed
        def _one(s):
            row = {"sha256": s.sha256, "label": int(s.label), "size": int(s.size),
                   "family": s.family, "kind": s.kind, "locator": s.locator, "dim": FEATURE_DIM}
            return s, run_child([row], args.single_timeout, tmp)
        done = 0
        with ThreadPoolExecutor(max_workers=int(args.parallel)) as pool:
            futures = [pool.submit(_one, s) for s in missing]
            for fut in as_completed(futures):
                s, got = fut.result()
                done += 1
                if got is None:
                    skipped.append({"sha256": s.sha256, "family": s.family,
                                    "size": int(s.size), "locator": s.locator,
                                    "reason": f"single-sample timeout/crash >{args.single_timeout:.0f}s"})
                else:
                    save_part(parts_dir, got, saved)
                    saved += 1
                    X, y, shas, ok, fams = got
                    for i, sha in enumerate(shas):
                        if sha not in inc_rows:
                            inc_rows[sha] = (X[i], int(y[i]), bool(ok[i]), str(fams[i]))
                if done % 200 == 0 or done == len(missing):
                    print(f"[并行] {done}/{len(missing)}，跳过 {len(skipped)}，{time.time()-started:.0f}s", flush=True)

    for index in range(0, 0 if args.parallel else len(missing), args.chunk):
        chunk = missing[index: index + args.chunk]
        rows = [{"sha256": s.sha256, "label": int(s.label), "size": int(s.size),
                 "family": s.family, "kind": s.kind, "locator": s.locator, "dim": FEATURE_DIM}
                for s in chunk]
        for block in process_chunk(rows, args.single_timeout if len(rows) == 1 else args.chunk_timeout,
                                   tmp, skipped):
            save_part(parts_dir, block, saved)
            saved += 1
            X, y, shas, ok, fams = block
            for i, sha in enumerate(shas):
                if sha not in inc_rows:
                    inc_rows[sha] = (X[i], int(y[i]), bool(ok[i]), str(fams[i]))
        done = min(index + args.chunk, len(missing))
        if done % (args.chunk * 4) == 0 or done == len(missing):
            print(f"[增量] {done}/{len(missing)}，跳过 {len(skipped)}，{time.time()-started:.0f}s", flush=True)

    order = [s.sha256.lower() for s in samples if s.sha256.lower() in base_map or s.sha256.lower() in inc_rows]
    X = np.zeros((len(order), FEATURE_DIM), dtype=np.float32)
    y = np.zeros((len(order),), dtype=np.int8)
    ok = np.zeros((len(order),), dtype=bool)
    fams = np.empty((len(order),), dtype=object)
    for i, h in enumerate(order):
        s = by_sha[h]
        fams[i] = s.family
        if h in base_map:
            j = base_map[h]
            X[i] = base_X[j]
            y[i] = base_y[j]
            ok[i] = bool(base_ok[j]) if base_ok is not None else True
        else:
            vec, label, good, fam = inc_rows[h]
            X[i] = vec
            y[i] = label
            ok[i] = good
    out.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out, X=X, y=y, sha=np.asarray(order), ok=ok, families=np.asarray(fams, dtype=str))
    report = {"manifest": str(manifest), "base": str(base_path), "out": str(out),
              "n_manifest": len(samples), "n_skipped": len(skipped), "skipped": skipped,
              "n_combined": len(order), "parts_dir": str(parts_dir),
              "elapsed_seconds": round(time.time() - started, 1)}
    (ROOT / "data/reports/v11_features_safe.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[输出] {out}（{len(order)} 条，跳过 {len(skipped)} 条，{report['elapsed_seconds']}s）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
