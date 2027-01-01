"""CLI 在 stderr/stdout 句柄失效时不能崩溃（Windows 冻结包常见）。

回归：窗口化打包/父进程关闭管道时 ``sys.stderr`` 可能指向失效句柄，
``print(..., file=sys.stderr)`` 抛出 ``OSError: [Errno 22] Invalid argument``；
此前 ``cmd_scan`` 的「路径不存在」提示和 ``main`` 的异常兜底日志都会因此崩溃。
"""
from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path

import pytest

from dreamav.cli import __main__ as cli

ROOT = Path(__file__).resolve().parent.parent


class _BrokenStderr:
    closed = False

    def __init__(self) -> None:
        self.attempts = 0

    def write(self, _text: str) -> int:
        self.attempts += 1
        raise OSError(22, "Invalid argument")

    def flush(self) -> None:
        raise OSError(22, "Invalid argument")


def test_log_switches_to_devnull_after_broken_stderr(monkeypatch) -> None:
    broken = _BrokenStderr()
    monkeypatch.setattr(sys, "stderr", broken)
    monkeypatch.setattr(cli, "_FALLBACK_STDERR", None)

    cli._log("[跳过] 路径不存在: Z:\\missing")

    assert broken.attempts == 1
    assert sys.stderr is not broken
    # 后续日志走降级 sink，不再触发坏句柄，也不会抛异常。
    cli._log("second message")
    assert sys.stderr.write("") == 0


def test_log_with_none_stderr_keeps_stdout_clean(capsys, monkeypatch) -> None:
    monkeypatch.setattr(sys, "stderr", None)
    monkeypatch.setattr(cli, "_FALLBACK_STDERR", None)

    cli._log("[错误] 没有可扫描的文件")

    captured = capsys.readouterr()
    assert captured.out == ""
    assert sys.stderr is not None


def test_cmd_scan_missing_path_does_not_crash_on_broken_stderr(tmp_path, monkeypatch) -> None:
    broken = _BrokenStderr()
    monkeypatch.setattr(sys, "stderr", broken)
    monkeypatch.setattr(cli, "_FALLBACK_STDERR", None)

    class _Config:
        def get(self, *_args, **_kwargs):
            return None

    class _StubEngine:
        load_notes: list[str] = []

        def __init__(self, *_args, **_kwargs) -> None:
            pass

        def walk(self, *_args, **_kwargs):
            return []

    stub_module = types.ModuleType("dreamav.scan.engine")
    stub_module.ScanEngine = _StubEngine
    monkeypatch.setitem(sys.modules, "dreamav.scan.engine", stub_module)
    monkeypatch.setattr(cli, "load_config", lambda *_a, **_k: _Config())

    args = cli.build_parser().parse_args(
        ["scan", str(tmp_path / "definitely-missing"), "--json", "-"])
    code = cli.cmd_scan(args)

    assert code == cli.EXIT_ERROR
    assert broken.attempts >= 1
    assert sys.stderr is not broken


def test_main_argparse_error_is_clean_with_broken_stderr(monkeypatch) -> None:
    broken = _BrokenStderr()
    monkeypatch.setattr(sys, "stderr", broken)
    monkeypatch.setattr(cli, "_FALLBACK_STDERR", None)

    with pytest.raises(SystemExit) as info:
        cli.main(["scan", "--no-such-option"])

    assert info.value.code == 2


def test_launcher_safe_print_survives_broken_stdout(monkeypatch) -> None:
    spec = importlib.util.spec_from_file_location(
        "dreamav_launcher_test", ROOT / "packaging" / "dreamav_launcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    broken = _BrokenStderr()
    monkeypatch.setattr(sys, "stdout", broken)
    monkeypatch.setattr(sys, "stderr", _BrokenStderr())

    module._safe_print("banner")

    assert broken.attempts == 1
    assert sys.stdout is not broken