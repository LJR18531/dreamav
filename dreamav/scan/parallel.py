"""多进程批量扫描。

为什么必须用进程而不是线程：扫描的主要开销是 Python 里的特征提取（解析 PE、
正则、numpy），全程持有 GIL。线程池实测几乎线性无收益；进程池才能吃满多核。

设计：
- 每个 worker 只初始化一次引擎（模型加载约 1 秒），避免按文件重复加载；
- 按块分发，块大小 = 4×进程数，兼顾负载均衡与调度开销；
- 结果以 ``ScanResult.to_dict()`` 回传（纯数据，跨进程无风险）。

V8 性能：worker 启动时**不再无条件加载视觉模型**。``ScanEngine.scan_bytes`` 里只有
``fusion.vision_weight > 0`` 才会真正跑视觉推理（默认权重 0），此时加载 Bitremal
模型只是给每个 worker 白付约 256ms 启动时间（实测 ``_load_vision`` 单项），对判定
没有任何影响。权重 > 0 时照常加载，保证「视觉分支可解释证据」不丢。

> 试过但**已回退**：按字节数均衡切块 + 大文件自动降并发。在真机 1000 文件基准里
> 没有测出收益（该负载 40% 是磁盘 I/O，读盘才是瓶颈），按「没收益就不留在代码里」
> 的原则回退，细节见 docs/V8_PERF.md §8。
"""

from __future__ import annotations

import base64
import json
import os
import tempfile
import uuid
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, as_completed, wait
from concurrent.futures.process import BrokenProcessPool
from typing import Any

# 每个子进程里的引擎实例
_ENGINE: Any = None

_BYTES_TAG = "__dreamav_bytes__"
_TUPLE_TAG = "__dreamav_tuple__"


def _encode_preload(value: Any) -> Any:
    """把预载数据编码为纯 JSON（bytes/tuple 用带标签的对象保留类型）。"""
    if isinstance(value, bytes):
        return {_BYTES_TAG: base64.b64encode(value).decode("ascii")}
    if isinstance(value, tuple):
        return {_TUPLE_TAG: [_encode_preload(item) for item in value]}
    if isinstance(value, list):
        return [_encode_preload(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _encode_preload(item) for key, item in value.items()}
    return value


def _decode_preload(value: Any) -> Any:
    """还原 _encode_preload 编码的预载数据；不使用 pickle，避免反序列化代码执行。"""
    if isinstance(value, dict):
        if len(value) == 1 and _BYTES_TAG in value:
            return base64.b64decode(value[_BYTES_TAG])
        if len(value) == 1 and _TUPLE_TAG in value:
            return tuple(_decode_preload(item) for item in value[_TUPLE_TAG])
        return {key: _decode_preload(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode_preload(item) for item in value]
    return value


def _prepare_worker_options(options: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """把大体积的预载数据落到一次性的临时文件，只把路径传给子进程。

    Windows 的 spawn 通过匿名管道传递 initializer 参数；参数较大时父进程写入
    管道会被阻塞到子进程启动并读走，导致多个 worker 几乎串行启动（实测
    100KB 预载会让每个 worker 晚约 0.3s 启动，抵消掉预载省下的初始化）。
    改成文件后 initargs 只多一个路径字符串，worker 启动仍可并行。
    """
    if not options:
        return options, None
    if "yara_preload" not in options and "peid_preload" not in options:
        return options, None
    payload: dict[str, Any] = {}
    cleaned = dict(options)
    for key in ("yara_preload", "peid_preload"):
        value = cleaned.pop(key, None)
        if value is not None:
            payload[key] = value
    if not payload:
        return cleaned, None
    path = ""
    try:
        fd, path = tempfile.mkstemp(
            prefix=f"dreamav_preload_{os.getpid()}_{uuid.uuid4().hex[:8]}_",
            suffix=".json",
        )
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(_encode_preload(payload), fh)
    except Exception:  # noqa: BLE001 - 临时文件写失败就退回 worker 自行重扫/解析
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
        return cleaned, None
    cleaned["preload_file"] = path
    return cleaned, path


def _remove_preload_file(path: str | None) -> None:
    if not path:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def _load_preload_file(path: Any) -> dict[str, Any]:
    if not path:
        return {}
    try:
        with open(str(path), "r", encoding="utf-8") as fh:
            data = _decode_preload(json.load(fh))
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001 - 预载文件缺失/损坏时 worker 正常冷启动
        return {}


def _init_worker(project_root: str, options: dict[str, Any]) -> None:
    global _ENGINE
    import sys

    if project_root not in sys.path:
        sys.path.insert(0, project_root)
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    yara_preload = options.get("yara_preload")
    peid_preload = options.get("peid_preload")
    if options.get("preload_file"):
        data = _load_preload_file(options.get("preload_file"))
        if yara_preload is None:
            yara_preload = data.get("yara_preload")
        if peid_preload is None:
            peid_preload = data.get("peid_preload")
    cfg = load_config()
    # 模型 A/B：允许调用方指定树模型文件名（data/models/ 下的文件），
    # 并把 verdcit 缓存关掉，避免候选模型命中旧模型的缓存结果。
    if options.get("tree_model"):
        cfg.set("models.tree", str(options["tree_model"]))
    if options.get("tree_meta"):
        cfg.set("models.tree_meta", str(options["tree_meta"]))
    # 辅助树 A/B：与主树独立，常用于「候选新档 vs 生产档」的整引擎对比。
    if options.get("tree_aux"):
        cfg.set("models.tree_aux", str(options["tree_aux"]))
    if options.get("tree_aux_meta"):
        cfg.set("models.tree_aux_meta", str(options["tree_aux_meta"]))
    if options.get("tree_aux_threshold") is not None:
        cfg.set("models.tree_aux_threshold", float(options["tree_aux_threshold"]))
    if options.get("cache") is False:
        cfg.set("cache.enabled", False)
    # 任意配置覆盖：A/B 实验常用（如 fusion.cnn_skip_below_tree=0 强制跑 CNN）。
    for key, value in (options.get("config") or {}).items():
        cfg.set(str(key), value)
    # 视觉分支：默认权重为 0 时引擎根本不会跑视觉推理（scan_bytes 里有 weight>0 的门），
    # 加载模型纯属给每个 worker 白付启动成本。显式传 options["vision"] 时以调用方为准。
    use_vision = options.get("vision")
    if use_vision is None:
        try:
            use_vision = float(cfg.get("fusion.vision_weight", 0.0) or 0.0) > 0.0
        except (TypeError, ValueError):  # 配置坏了按「要加载」处理，别静默丢能力
            use_vision = True
    engines = options.get("engines")
    vision_flag = options.get("vision")
    if vision_flag is None and engines:
        vision_flag = "vision" in list(engines)
    _ENGINE = ScanEngine(
        cfg,
        engines=engines,
        use_cnn=bool(options.get("cnn", True)),
        use_yara=bool(options.get("yara", True)),
        use_enzyme=bool(options.get("enzyme", True)),
        use_tree=bool(options.get("tree", True)),
        # 旧实现漏传 hashes：`scan --no-hashes --processes N` 在子进程里照样加载
        # 哈希名单，与单进程结果不一致（2026-11-21 修）。
        use_hashes=bool(options.get("hashes", True)),
        use_vision=(None if vision_flag is None else bool(vision_flag)),
        yara_preload=yara_preload,
        peid_preload=peid_preload,
    )
    depth = options.get("depth")
    if depth is not None and getattr(_ENGINE, "enzyme", None) is not None:
        try:
            _ENGINE.enzyme.max_depth = int(depth)
        except (TypeError, ValueError):
            pass
    # 磁盘缓存：worker 只读，写由父进程统一做，避免多进程互相覆盖同一个文件。
    # 进程池崩了会在父进程里调用本函数续扫（options["parent"]=True），
    # 那条路径不是 worker，必须允许写缓存，否则后续扫描永远不落盘。
    _ENGINE._cache_write = bool(options.get("parent"))


def _scan_chunk(paths: Sequence[str]) -> list[Any]:
    """扫描一个块，返回 ScanResult 列表（dataclass 可直接跨进程 pickle）。"""
    out: list[Any] = []
    for path in paths:
        try:
            out.append(_ENGINE.scan_file(path))
        except Exception as exc:  # 单个文件失败不影响整块
            from dreamav.scan.verdict import ScanResult, Verdict

            out.append(ScanResult(
                path=path, sha256="", size=0, verdict=Verdict.ERROR, score=0.0,
                engines={}, reasons=[f"{type(exc).__name__}: {exc}"], error=str(exc),
            ))
    return out


def default_processes() -> int:
    """默认进程数：物理核级别，留一个核给界面。"""
    cpus = os.cpu_count() or 4
    return max(1, min(8, cpus - 1))


def scan_files_parallel(
    files: Iterable[str],
    *,
    project_root: str,
    processes: int | None = None,
    options: dict[str, Any] | None = None,
    chunk_size: int | None = None,
    max_tasks_per_child: int = 2000,
    on_chunk: Callable[[list[Any]], None] | None = None,
) -> list[Any]:
    """多进程扫描一批文件，返回 ScanResult 列表（顺序不保证）。"""
    paths = [str(p) for p in files]
    if not paths:
        return []
    workers = max(1, int(processes or default_processes()))
    opts, preload_file = _prepare_worker_options(options or {})
    size = chunk_size or max(8, workers * 4)
    chunks = [paths[i : i + size] for i in range(0, len(paths), size)]

    try:
        if workers == 1 or len(paths) < 16:
            # 小批量没必要付出进程启动成本（这里在父进程里跑，允许写缓存）
            _init_worker(project_root, {**opts, "parent": True})
            results = _scan_chunk(paths)
            if on_chunk:
                on_chunk(results)
            return results

        results: list[Any] = []
        delivered: set[str] = set()

        def _deliver(part: list[Any]) -> None:
            fresh = [item for item in part if getattr(item, "path", None) not in delivered]
            for item in fresh:
                delivered.add(getattr(item, "path", ""))
            results.extend(fresh)
            if fresh and on_chunk:
                on_chunk(fresh)

        def _make_pool(worker_count: int) -> ProcessPoolExecutor:
            try:
                # 3.12：worker 定期回收，避免长时间扫描内存只涨不降
                # 每个 worker 重建会重新加载树/YARA/PEiD（约 1~3s）。200 个任务就回收
                # 在万级扫描上会造成明显锯齿；模型加载后状态基本稳定，默认改为 2000。
                # 仍保留回收，避免极端长扫内存缓慢增长。
                return ProcessPoolExecutor(max_workers=worker_count, initializer=_init_worker,
                                           initargs=(project_root, opts),
                                           max_tasks_per_child=max_tasks_per_child)
            except TypeError:  # 老 Python 没有 max_tasks_per_child
                return ProcessPoolExecutor(max_workers=worker_count, initializer=_init_worker,
                                           initargs=(project_root, opts))

        try:
            with _make_pool(workers) as pool:
                futures = [pool.submit(_scan_chunk, chunk) for chunk in chunks]
                for future in as_completed(futures):
                    _deliver(future.result())
        except BrokenProcessPool as exc:
            # 并行 worker 被 OOM 或原生崩溃终止时，整次扫描不应直接变成
            # BrokenProcessPool 错误页。退回父进程内扫描（不重复已交付的结果），
            # 慢但可用；GUI 会把这条说明写进安全日志。
            import sys
            print(f"[扫描] 并行进程池异常（{type(exc).__name__}），回退为单进程续扫", file=sys.stderr, flush=True)
            _init_worker(project_root, {**opts, "parent": True})
            for chunk in chunks:
                _deliver(_scan_chunk(chunk))
        return results
    finally:
        _remove_preload_file(preload_file)


def _error_results(paths: Sequence[str], exc: BaseException) -> list[Any]:
    """整块 worker 失败时，为块内每个文件补一条 ERROR，避免文件静默消失。"""
    from dreamav.scan.verdict import ScanResult, Verdict

    reason = f"{type(exc).__name__}: {exc}"
    return [ScanResult(str(path), "", 0, Verdict.ERROR, 0.0, reasons=[reason], error=reason)
            for path in paths]


def _chunks(iterable: Iterable[str], size: int) -> Iterator[list[str]]:
    """把路径流切成定长块；不预先物化整个列表，内存只跟块大小有关。"""
    batch: list[str] = []
    for item in iterable:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


def scan_stream(
    files: Iterable[str],
    *,
    project_root: str,
    processes: int | None = None,
    options: dict[str, Any] | None = None,
    chunk_size: int | None = None,
    max_tasks_per_child: int = 2000,
    on_chunk: Callable[[list[Any]], None] | None = None,
    stop: Callable[[], bool] | None = None,
) -> int:
    """流式多进程扫描：边遍历边提交，不预先把全部文件放进列表。

    与 :func:`scan_files_parallel` 的区别：

    * 文件来自生成器（``engine.walk``），**枚举和扫描重叠**，发现第一个文件就能
      开始扫，全盘扫描不必先等几分钟的「正在枚举」；
    * 在途块数量有界（``workers * 2``），百万文件也不会一次性构造两万个 Future；
    * ``stop()`` 返回真时停止提交、取消在途任务并尽快返回（GUI 的「停止」按钮）；
    * 返回已交付的文件数，调用方据此统计。

    进程池崩溃时退回父进程续扫，行为与 :func:`scan_files_parallel` 一致。
    """
    opts, preload_file = _prepare_worker_options(options or {})
    workers = max(1, int(processes or default_processes()))
    size = chunk_size or max(16, workers * 8)
    delivered = 0

    def _emit(part: list[Any]) -> None:
        nonlocal delivered
        delivered += len(part)
        if part and on_chunk:
            on_chunk(part)

    source = iter(files)
    source_chunks = _chunks(source, size)

    if workers == 1:
        # 小任务/单进程：不值得付进程池启动成本，直接在父进程里逐块扫。
        _init_worker(project_root, {**opts, "parent": True})
        try:
            for chunk in source_chunks:
                if stop and stop():
                    break
                _emit(_scan_chunk(chunk))
        finally:
            _close_iter(source)
            _remove_preload_file(preload_file)
        return delivered

    pool: ProcessPoolExecutor | None = None
    pending: dict[Any, list[str]] = {}
    failed_chunks: list[list[str]] = []
    try:
        try:
            pool = ProcessPoolExecutor(max_workers=workers, initializer=_init_worker,
                                       initargs=(project_root, opts),
                                       max_tasks_per_child=max_tasks_per_child)
        except TypeError:  # 老 Python 没有 max_tasks_per_child
            pool = ProcessPoolExecutor(max_workers=workers, initializer=_init_worker,
                                       initargs=(project_root, opts))
        exhausted = False
        while True:
            if stop and stop():
                break
            while not exhausted and len(pending) < workers * 2:
                try:
                    chunk = next(source_chunks)
                except StopIteration:
                    exhausted = True
                    break
                if not chunk:
                    continue
                pending[pool.submit(_scan_chunk, chunk)] = chunk
            if not pending:
                break
            finished, _ = wait(list(pending), return_when=FIRST_COMPLETED)
            for future in finished:
                chunk = pending.pop(future, [])
                try:
                    part = future.result()
                except BrokenProcessPool:
                    # 这一块的文件还没扫描：记下来，下面在父进程里补扫。
                    failed_chunks.append(chunk)
                    raise
                except Exception as exc:  # noqa: BLE001 - 单块异常不能静默丢文件
                    part = _error_results(chunk, exc)
                _emit(part)
    except BrokenProcessPool:
        import sys
        print("[扫描] 并行进程池异常，回退为单进程续扫", file=sys.stderr, flush=True)
        # 在途块 + 失败的块 + 还没提交的块都改在父进程里扫，避免静默漏文件。
        remaining: deque[list[str]] = deque(failed_chunks)
        remaining.extend(pending.values())
        pending.clear()
        remaining.extend(source_chunks)
        _init_worker(project_root, {**opts, "parent": True})
        for chunk in remaining:
            if stop and stop():
                break
            _emit(_scan_chunk(chunk))
    finally:
        if pool is not None:
            for future in pending:
                future.cancel()
            pool.shutdown(wait=False, cancel_futures=True)
        _close_iter(source)
        _remove_preload_file(preload_file)
    return delivered


def _close_iter(source: Iterator[str]) -> None:
    close = getattr(source, "close", None)
    if callable(close):
        try:
            close()
        except Exception:  # noqa: BLE001 - 关闭生成器失败不影响扫描结果
            pass
