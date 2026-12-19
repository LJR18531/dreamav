"""DreamAV 合作加载器冻结入口（PyInstaller）。

- 正常启动：等价于 ``python -m dreamav.partner.loader``；
- ``--wesp-worker``：由 ``dreamav.wesp.monitor`` 以冻结子进程方式拉起，
  直接进入 WESP 托管 worker；
- 设置 ``DREAMAV_ROOT`` 为 exe 所在目录，使相对路径（驱动安装脚本、包目录、
  默认配置/日志）与发布包目录保持一致。
"""
from __future__ import annotations

import multiprocessing
import os
import sys
from pathlib import Path


def app_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def main() -> int:
    multiprocessing.freeze_support()
    os.environ.setdefault("DREAMAV_ROOT", str(app_root()))
    argv = list(sys.argv[1:])
    if argv and argv[0] == "--wesp-worker":
        from dreamav.wesp.worker import main as wesp_worker

        return int(wesp_worker(argv[1:]))
    from dreamav.partner.loader import main as loader_main

    return int(loader_main(argv))


if __name__ == "__main__":
    raise SystemExit(main())