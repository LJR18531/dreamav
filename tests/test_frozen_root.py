"""发布包根目录只能有一个来源：config.PROJECT_ROOT（受 DREAMAV_ROOT 控制）。

回归 2026-11-21 的缺陷：`packers/installer.py` 用 `Path(__file__).parents[2]` 自己算
根目录，冻结包里 __file__ 位于 `_internal/`，于是它去找
`_internal/tools/unpack_tools`（build.ps1 已把 tools 移到 exe 旁边）→ 发布包永远
「找不到 innoextract」，安装包只能看外壳。这里在子进程里设置 DREAMAV_ROOT，
验证模块级常量跟着走。
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_installer_paths_follow_dreamav_root(tmp_path: Path) -> None:
    code = (
        "import json, os;"
        "from dreamav.config import PROJECT_ROOT;"
        "from dreamav.packers import installer;"
        "from dreamav import logging_setup;"
        "from dreamav.packers import peid;"
        "from dreamav.models import stage2;"
        "print(json.dumps({"
        "'root': str(PROJECT_ROOT),"
        "'installer_root': str(installer.PROJECT_ROOT),"
        "'tools': str(installer.DEFAULT_TOOLS_DIR),"
        "'temp': str(installer.DEFAULT_TEMP_ROOT),"
        "'log': str(logging_setup.LOG_DIR),"
        "'peid': str(peid.DEFAULT_DB),"
        "'stage2': str(stage2.DEFAULT_DIR)}))"
    )
    env = dict(**__import__("os").environ)
    env["DREAMAV_ROOT"] = str(tmp_path)
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), env=env,
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    assert proc.returncode == 0, proc.stderr[-800:]
    import json

    data = json.loads(proc.stdout.strip().splitlines()[-1])
    root = str(tmp_path.resolve())
    assert data["root"] == root, data
    assert data["installer_root"] == root, "installer 又一次自己按 __file__ 算了根目录"
    assert data["tools"].startswith(root), data
    assert data["temp"].startswith(root), data
    assert data["log"].startswith(root), "日志目录不能落到 _internal"
    assert data["peid"].startswith(root), "PEiD 库必须跟着 DREAMAV_ROOT"
    assert data["stage2"].startswith(root), "stage2 模型目录必须跟着 DREAMAV_ROOT"
