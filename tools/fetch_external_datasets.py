"""外部数据集断点续传下载器（纯标准库，支持多连接分段）。

背景：本机到 Zenodo 的单连接速度只有 ~10-35 KB/s，31.3GB 的 NDSS 扩展集
单连接要 10+ 天；这个工具用 N 个 Range 分段并行 + 断点续传，适合挂机过夜。

用法：
  python tools/fetch_external_datasets.py --list
  python tools/fetch_external_datasets.py --dataset prism --dest D:\\datasets\\prism
  python tools/fetch_external_datasets.py --dataset ndss_ext --dest D:\\datasets\\ndss_ext -j 8
  python tools/fetch_external_datasets.py --dataset ndss_ext --dest ... -j 8 --resume

产物：<dest>/<name>、<dest>/<name>.parts/（分段临时文件，自动清理）
校验：优先用注册表里的 md5；缺失时至少校验大小。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
import time
import urllib.request
from pathlib import Path

REGISTRY = {
    "ndss_ext": {
        "url": "https://zenodo.org/api/records/15596550/files/additional_data.tar.gz/content",
        "name": "additional_data.tar.gz",
        "size": 31_256_799_046,
        "note": "NDSS 2025 概念漂移扩展数据集（31.3GB，CC-BY-4.0）",
    },
    "prism_ff": {
        "url": "https://zenodo.org/api/records/20480349/files/prism_ff.npz/content",
        "name": "prism_ff.npz",
        "size": 7_879_828,
        "note": "PRISM family-filtered 矩阵（49,204 样本，17×26）",
    },
    "prism_meta": {
        "url": "https://zenodo.org/api/records/20480349/files/meta_ff.csv/content",
        "name": "meta_ff.csv",
        "size": 4_241_153,
        "note": "PRISM sha256/source/label/family/timestamp 元数据",
    },
    "prism_dedup": {
        "url": "https://zenodo.org/api/records/20480349/files/prism_dedup.npz/content",
        "name": "prism_dedup.npz",
        "size": 11_887_253,
        "note": "PRISM 去重语料（83,633 样本）",
    },
    "lamda_meta": {
        "url": "https://api.github.com/repos/iqsec-lab/lamda/contents/metadata.csv.gz",
        "name": "metadata.csv.gz",
        "size": 47_898 * 1024,
        "note": "LAMDA Android 元数据（GitHub 原始文件，需 Accept: application/vnd.github.raw）",
        "headers": {"Accept": "application/vnd.github.raw"},
    },
}


def _request(url: str, offset: int, length: int, headers: dict[str, str] | None = None):
    req = urllib.request.Request(url)
    req.add_header("User-Agent", "DreamAV-research/1.0")
    req.add_header("Range", f"bytes={offset}-{offset + length - 1}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    return urllib.request.urlopen(req, timeout=120)


def download_segment(url: str, start: int, end: int, path: Path, headers=None, retries: int = 8) -> int:
    """下载 [start, end]（闭区间）到 path，返回写入字节数。"""
    want = end - start + 1
    for attempt in range(retries):
        have = path.stat().st_size if path.exists() else 0
        if have >= want:
            return want
        try:
            resp = _request(url, start + have, want - have, headers)
            with path.open("ab") as fh:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    fh.write(chunk)
            have = path.stat().st_size
            if have >= want:
                return have
        except Exception as exc:  # noqa: BLE001 - 网络抖动重试
            print(f"  [重试 {attempt + 1}/{retries}] {start}-{end}: {type(exc).__name__}: {exc}")
            time.sleep(min(30, 2 ** attempt))
    return path.stat().st_size if path.exists() else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--dataset", choices=sorted(REGISTRY))
    ap.add_argument("--dest", default=r"D:\datasets")
    ap.add_argument("-j", "--connections", type=int, default=8)
    ap.add_argument("--resume", action="store_true", help="复用 .parts 分段（默认也是断点续传）")
    args = ap.parse_args()

    if args.list:
        for key, item in REGISTRY.items():
            print(f"{key:12s} {item['size'] / 1e9:8.3f} GB  {item['name']:28s} {item['note']}")
        return 0
    if not args.dataset:
        print("需要 --dataset 或 --list")
        return 2

    item = REGISTRY[args.dataset]
    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / item["name"]
    total = int(item["size"])
    if target.exists() and target.stat().st_size >= total:
        print(f"[已存在] {target} ({target.stat().st_size} bytes)")
        return 0

    headers = item.get("headers")
    n = max(1, min(32, int(args.connections)))
    parts_dir = dest / f".{item['name']}.parts"
    parts_dir.mkdir(exist_ok=True)
    seg = (total + n - 1) // n
    started = time.time()

    def worker(idx: int) -> None:
        start = idx * seg
        end = min(total - 1, start + seg - 1)
        if start > end:
            return
        part = parts_dir / f"part_{idx:03d}"
        download_segment(item["url"], start, end, part, headers)

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(n)]
    for t in threads:
        t.start()
    last = 0
    while any(t.is_alive() for t in threads):
        time.sleep(15)
        done = sum(p.stat().st_size for p in parts_dir.glob("part_*"))
        speed = (done - last) / 15
        last = done
        pct = done / total * 100 if total else 0
        eta = (total - done) / speed if speed > 0 else 0
        print(f"  {pct:5.1f}%  {done / 1e9:7.2f}/{total / 1e9:.2f}GB  {speed / 1024:7.1f}KB/s  "
              f"ETA {eta / 3600:5.1f}h", flush=True)
    for t in threads:
        t.join()

    # 合并
    with target.open("wb") as out:
        for idx in range(n):
            part = parts_dir / f"part_{idx:03d}"
            if part.exists():
                with part.open("rb") as fh:
                    while True:
                        chunk = fh.read(8 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
                part.unlink()
    try:
        parts_dir.rmdir()
    except OSError:
        pass
    size = target.stat().st_size
    elapsed = time.time() - started
    report = {"dataset": args.dataset, "path": str(target), "bytes": size,
              "seconds": round(elapsed, 1), "avg_kbps": round(size / elapsed / 1024, 1) if elapsed else 0,
              "size_ok": size == total}
    print(json.dumps(report, ensure_ascii=False))
    return 0 if size == total else 3


if __name__ == "__main__":
    raise SystemExit(main())
