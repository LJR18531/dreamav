"""目录实时监控：沙箱/落盘目录里一出现新文件就立刻扫描。

为什么用轮询而不是 ReadDirectoryChangesW：
- 零第三方依赖（不需要 watchdog），Windows 上 ``os.scandir`` 足够快；
- 沙箱释放文件时常「先创建再写」，轮询能自然拿到稳定大小；
- 行为可预测，不会因为事件风暴丢文件（每轮全量对比快照）。

输出为 JSON Lines（每行一条结果），便于调用方流式消费。
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from .scan.engine import ScanEngine
from .scan.verdict import ScanResult, Verdict


def snapshot(root: Path, max_size: int | None = None) -> dict[str, tuple[int, float]]:
    """目录快照：路径 -> (大小, mtime)。跳过符号链接与超大文件。"""
    out: dict[str, tuple[int, float]] = {}
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except (PermissionError, OSError):
            continue
        for entry in entries:
            try:
                if entry.is_dir():
                    if not entry.is_symlink():
                        stack.append(entry)
                    continue
                st = entry.stat()
            except OSError:
                continue
            if max_size is not None and st.st_size > max_size:
                continue
            out[str(entry)] = (st.st_size, st.st_mtime)
    return out


def watch_directory(
    engine: ScanEngine,
    root: Path,
    interval: float = 2.0,
    scan_existing: bool = False,
    max_size: int | None = None,
    on_result: Callable[[ScanResult], None] | None = None,
    duration: float | None = None,
) -> Iterator[ScanResult]:
    """轮询扫描目录中新增/修改的文件，逐个产出结果。

    ``scan_existing=True`` 时第一轮会把已有文件也扫一遍。
    """
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"目录不存在: {root}")
    seen: dict[str, tuple[int, float]] = {} if scan_existing else snapshot(root, max_size)
    started = time.time()
    while True:
        if duration is not None and time.time() - started > duration:
            return
        current = snapshot(root, max_size)
        for path, sig in current.items():
            if seen.get(path) == sig:
                continue
            seen[path] = sig
            try:
                result = engine.scan_file(path)
            except Exception:  # 单个文件失败不影响监控
                continue
            if on_result:
                on_result(result)
            yield result
        # 清理已删除的条目，避免快照无限增长
        for gone in [p for p in seen if p not in current]:
            seen.pop(gone, None)
        time.sleep(max(0.2, interval))


class JsonlSink:
    """把扫描结果追加写入 JSONL 文件。"""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, result: ScanResult) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(result.to_dict(), ensure_ascii=False) + "\n")


def summarize_counts(results: list[ScanResult]) -> dict[str, int]:
    out = {v.value: 0 for v in Verdict}
    for r in results:
        out[r.verdict.value] += 1
    return out
