"""用 Node VM 离线运行真实 MV3 service-worker，验证白名单/黑名单 DNR 优先级。"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_extension_syncs_live_allowlist_and_never_clears_it_when_offline() -> None:
    result = subprocess.run(
        [shutil.which("node"), str(ROOT / "tests" / "extension_allowlist_harness.js"),
         str(ROOT / "browser-extension" / "service-worker.js")],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
    assert result.returncode == 0, result.stdout + "\n" + result.stderr
    assert "extension-allowlist-runtime-ok" in result.stdout
