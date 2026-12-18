"""多进程 worker 的引擎开关必须和单进程一致（2026-11-21 修）。

回归：`scan --no-hashes --processes N` 时，旧 `_init_worker` 根本没有接收 hashes
选项，子进程照样加载哈希名单；同一批文件单进程/多进程会给出不同判定。
"""
from __future__ import annotations

from pathlib import Path

from dreamav.scan import parallel


class _StubEngine:
    last_kwargs: dict = {}

    def __init__(self, cfg, **kwargs):  # noqa: ANN001 - 测试桩
        type(self).last_kwargs = dict(kwargs)
        self.enzyme = None
        self._cache_write = True


def test_worker_passes_engine_flags_and_cache_write(monkeypatch, tmp_path: Path) -> None:
    import dreamav.scan.engine as engine_module

    monkeypatch.setattr(engine_module, "ScanEngine", _StubEngine)
    monkeypatch.setattr(parallel, "_ENGINE", None)

    parallel._init_worker(str(tmp_path), {
        "hashes": False, "tree": False, "cnn": False, "yara": False, "enzyme": False,
    })
    kwargs = _StubEngine.last_kwargs
    assert kwargs["use_hashes"] is False, "worker 没有收到 --no-hashes"
    assert parallel._ENGINE._cache_write is False, "worker 不应该写磁盘缓存"


def test_parent_fallback_can_write_cache(monkeypatch, tmp_path: Path) -> None:
    import dreamav.scan.engine as engine_module

    monkeypatch.setattr(engine_module, "ScanEngine", _StubEngine)
    monkeypatch.setattr(parallel, "_ENGINE", None)

    # 进程池崩溃后在父进程里续扫：必须允许写缓存，否则之后永远不落盘
    parallel._init_worker(str(tmp_path), {"parent": True})
    assert parallel._ENGINE._cache_write is True
