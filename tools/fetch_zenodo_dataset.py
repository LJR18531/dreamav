"""下载 Zenodo 上公开的恶意样本数据集（自带家族标签、可断点续传、并行 Range）。

当前目标：record 3293593 "A malware dataset"（10 个家族 / 8132 个原始 EXE，
CC-BY-4.0，10 个 zip 共约 790MB）。Zenodo 单连接约 10KB/s，用多 Range
并行把总吞吐拉满；每个分片落盘 `.parts/<idx>.part`，中断后只补缺片。

安全纪律：只下载、只解压、只做静态分析；绝不执行样本；样本只落在本机
工作区，不上传任何地方。

用法：
  python tools/fetch_zenodo_dataset.py --record 3293593 --dest data/raw/zenodo_malware
  python tools/fetch_zenodo_dataset.py --record 3293593 --dest data/raw/zenodo_malware --workers 8
  python tools/fetch_zenodo_dataset.py --record 3293593 --dest data/raw/zenodo_malware --only-small
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
REPORTS = PROJECT / "data" / "reports"
API = "https://zenodo.org/api/records/{record}"
UA = "DreamAV-research (malware corpus research; local only)"
CHUNK = 1024 * 1024
RETRIES = 6


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def api_json(url: str, timeout: float = 60.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def range_get(url: str, start: int, end: int, timeout: float = 120.0) -> bytes:
    headers = {"Range": f"bytes={start}-{end}", "User-Agent": UA}
    last: Exception | None = None
    for attempt in range(RETRIES):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                if r.status not in (200, 206):
                    raise RuntimeError(f"http {r.status}")
                data = r.read()
            want = end - start + 1
            if len(data) != want:
                raise RuntimeError(f"short read {len(data)}/{want}")
            return data
        except Exception as exc:  # noqa: BLE001 - 网络抖动重试
            last = exc
            time.sleep(min(30, 3 * (attempt + 1)))
    raise RuntimeError(f"range {start}-{end} failed: {last}")


def md5_file(path: Path) -> str:
    h = hashlib.md5()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


class Progress:
    """全局吞吐统计 + 状态落盘（供轮询）。"""

    def __init__(self, status_path: Path, total_bytes: int):
        self.status_path = status_path
        self.lock = threading.Lock()
        self.total = total_bytes
        self.done = 0
        self.files: dict[str, dict] = {}
        self.started = time.time()
        self._last = 0.0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def register(self, name: str, size: int) -> None:
        with self.lock:
            self.files[name] = {"size": size, "done": 0, "state": "pending"}

    def add(self, name: str, n: int) -> None:
        with self.lock:
            self.done += n
            if name in self.files:
                self.files[name]["done"] += n
                self.files[name]["state"] = "downloading"

    def mark(self, name: str, state: str) -> None:
        with self.lock:
            if name in self.files:
                self.files[name]["state"] = state

    def _loop(self) -> None:
        while not self._stop.wait(10):
            self.dump()

    def dump(self) -> None:
        with self.lock:
            now = time.time()
            rate = (self.done - self._last) / max(1e-9, now - self.started) if self.done >= self._last else 0.0
            eta = (self.total - self.done) / rate if rate > 0 else None
            payload = {
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "elapsed_s": round(now - self.started, 1),
                "total_bytes": self.total,
                "done_bytes": self.done,
                "rate_bps": round(rate, 1),
                "eta_s": round(eta, 1) if eta else None,
                "files": dict(self.files),
            }
        self.status_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.status_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(self.status_path)

    def stop(self) -> None:
        self._stop.set()
        self.dump()


def download_one(url: str, dest: Path, size: int, workers: int, progress: Progress, name: str) -> None:
    parts_dir = dest.parent / (dest.name + ".parts")
    parts_dir.mkdir(parents=True, exist_ok=True)
    nparts = (size + CHUNK - 1) // CHUNK

    def part_path(i: int) -> Path:
        return parts_dir / f"{i:05d}.part"

    def part_done(i: int) -> bool:
        p = part_path(i)
        return p.exists() and p.stat().st_size == min(CHUNK, size - i * CHUNK)

    progress.register(name, size)
    existing = sum(min(CHUNK, size - i * CHUNK) for i in range(nparts) if part_done(i))
    if existing:
        progress.add(name, existing)
    todo = [i for i in range(nparts) if not part_done(i)]
    if todo:
        progress.mark(name, "downloading")

        def work(i: int) -> None:
            start = i * CHUNK
            end = min(size - 1, start + CHUNK - 1)
            data = range_get(url, start, end)
            tmp = part_path(i).with_suffix(".tmp")
            tmp.write_bytes(data)
            tmp.replace(part_path(i))
            progress.add(name, len(data))

        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = [ex.submit(work, i) for i in todo]
            for fut in as_completed(futures):
                fut.result()

    # 合并
    tmp_out = dest.with_suffix(dest.suffix + ".merging")
    with tmp_out.open("wb") as out:
        for i in range(nparts):
            out.write(part_path(i).read_bytes())
    if tmp_out.stat().st_size != size:
        raise RuntimeError(f"{name} 合并尺寸不符 {tmp_out.stat().st_size}/{size}")
    tmp_out.replace(dest)
    progress.mark(name, "done")
    log(f"完成 {name} ({size / 1024 / 1024:.1f}MB)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zenodo 恶意样本数据集并行断点下载")
    ap.add_argument("--record", type=int, default=3293593)
    ap.add_argument("--dest", default=str(PROJECT / "data" / "raw" / "zenodo_malware"))
    ap.add_argument("--workers", type=int, default=8, help="每个文件的分片并发")
    ap.add_argument("--file-workers", type=int, default=1, help="文件级并发（默认按大小升序逐个）")
    ap.add_argument("--only-small", action="store_true", help="只下 <=32MB 的文件（先拿样本）")
    ap.add_argument("--only", default="", help="逗号分隔文件名过滤")
    ap.add_argument("--status", default="", help="进度 JSON 路径（并行下载不同文件时避免互相覆盖）")
    args = ap.parse_args(argv)

    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)
    record = api_json(API.format(record=args.record))
    meta = record.get("metadata", {})
    files = record.get("files", [])
    if not files:
        log("记录没有文件")
        return 1

    manifest = {
        "record": args.record,
        "title": meta.get("title"),
        "doi": record.get("doi"),
        "license": (meta.get("license") or {}).get("id"),
        "downloaded_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "files": [
            {"name": f["key"], "size": f["size"], "checksum": f.get("checksum", "")}
            for f in files
        ],
    }
    (dest / "provenance.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")

    allowed = {x.strip() for x in args.only.split(",") if x.strip()}
    chosen = []
    for f in files:
        name = f["key"]
        if allowed and name not in allowed:
            continue
        if args.only_small and f["size"] > 32 * 1024 * 1024:
            continue
        chosen.append(f)
    chosen.sort(key=lambda f: f["size"])
    total = sum(f["size"] for f in chosen)
    log(f"record {args.record}: {len(chosen)} 个文件 / {total / 1024 / 1024:.1f}MB -> {dest}")

    status_path = Path(args.status) if args.status else REPORTS / f"zenodo_{args.record}_download.json"
    progress = Progress(status_path, total)
    for f in chosen:
        progress.register(f["key"], f["size"])

    try:
        for f in chosen:
            name = f["key"]
            out = dest / name.replace("/", "_")
            if out.exists() and out.stat().st_size == f["size"]:
                progress.add(name, f["size"])
                progress.mark(name, "done")
                log(f"跳过已存在 {name}")
                continue
            url = f"https://zenodo.org/api/records/{args.record}/files/{urllib.parse.quote(name)}/content"
            log(f"开始 {name} {f['size'] / 1024 / 1024:.1f}MB")
            download_one(url, out, f["size"], args.workers, progress, name)
            checksum = f.get("checksum", "")
            if checksum.startswith("md5:"):
                got = md5_file(out)
                if got != checksum[4:].strip().lower():
                    log(f"!! md5 不符 {name}: {got} != {checksum}")
                    return 2
                log(f"md5 校验通过 {name}")
    finally:
        progress.stop()
    log("全部完成")
    return 0


if __name__ == "__main__":
    sys.exit(main())
