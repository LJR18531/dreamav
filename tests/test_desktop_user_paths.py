"""冻结包目录回归：只加载配置与日志模块，所有磁盘操作限于临时目录。"""
from __future__ import annotations

import importlib
import logging
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch


class DesktopUserPathsTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.local = self.base / "Local"
        self.install = self.base / "Program Files" / "梦境"
        self.install.mkdir(parents=True)
        self.other = self.base / "other"
        self.other.mkdir()
        env = {"LOCALAPPDATA": str(self.local), "DREAMAV_ROOT": str(self.other)}
        for stub in (patch.object(os, "environ", env), patch.object(sys, "frozen", True, create=True),
                     patch.object(Path, "cwd", return_value=self.base)):
            stub.start()
            self.addCleanup(stub.stop)

    def _load(self, root: Path):
        # 独立包名：不重载或修改同一测试进程中已导入的 dreamav 模块。
        pkg = types.ModuleType("_desktop_probe")
        pkg.__path__ = [str(Path(__file__).resolve().parents[1] / "dreamav")]
        with patch.dict(sys.modules, {pkg.__name__: pkg}), patch.object(
            sys, "executable", str(root / "DreamAV.exe")
        ):
            config = importlib.import_module("_desktop_probe.config")
            logs = importlib.import_module("_desktop_probe.logging_setup")
        logs.LOGGER_NAME = f"_desktop_probe.{id(logs)}"
        logger = logging.getLogger(logs.LOGGER_NAME)

        def close() -> None:
            for handler in list(logger.handlers):
                logger.removeHandler(handler)
                handler.close()

        self.addCleanup(close)
        return config, logs

    def test_frozen_reads_only_bundled_defaults(self) -> None:
        config, _ = self._load(self.install)
        data = self.install / "data"
        self.assertEqual(config.PROJECT_ROOT, self.install)
        self.assertEqual(config.MODELS_DIR, data / "models")
        self.assertEqual(config.RULES_DIR, data / "rules")
        self.assertEqual(config.EXTERNAL_RULE_DIRS, [data / "rules_external"])
        cwd_config = self.base / "config.json"
        cwd_config.write_text('{"marker": "cwd"}', encoding="utf-8")
        self.assertIsNone(config.load_config().source)
        self.assertEqual(config.load_config(cwd_config).get("marker"), "cwd")
        (self.install / "config.json").write_text('{"marker": "exe"}', encoding="utf-8")
        self.assertEqual(config.load_config().get("marker"), "exe")

    def test_source_keeps_root_override_and_cwd(self) -> None:
        sys.frozen = False
        config, _ = self._load(self.install)
        self.assertEqual(config.PROJECT_ROOT, self.other)
        (self.base / "config.json").write_text('{"marker": "cwd"}', encoding="utf-8")
        self.assertEqual(config.load_config().get("marker"), "cwd")

    def test_writable_install_keeps_portable_log(self) -> None:
        _, logs = self._load(self.install)
        target = logs.setup_logging(console=False)
        self.assertEqual(target, self.install / "data" / "logs" / "dreamav.log")
        self.assertTrue(target.is_file())
        self.assertFalse(self.local.exists())

    def test_read_only_install_falls_back_per_copy(self) -> None:
        first, second = self.install, self.other / self.install.name
        second.mkdir()
        # 一处不能创建目录；另一处已有目录但无法打开日志文件。
        (first / "data").touch()
        (second / "data" / "logs" / "dreamav.log").mkdir(parents=True)
        paths = []
        for root in (first, second):
            config, logs = self._load(root)
            target = logs.setup_logging(console=False)
            self.assertTrue(target.is_relative_to(self.local / "DreamAV"))
            self.assertEqual(logs.setup_logging(console=False), target)
            self.assertEqual(logs.LOG_DIR, target.parent)
            self.assertEqual(logs.LOG_FILE, target)
            self.assertTrue(logs.tail())
            self.assertEqual(config.DATA_DIR, root / "data")
            self.assertEqual(config.QUARANTINE_DIR, root / "data" / "quarantine")
            self.assertEqual(config.Config().tree_model_path.parent, root / "data" / "models")
            paths.append(target)
        self.assertNotEqual(*paths)
        self.assertGreater(logs.clear_log_file(), 0)
        self.assertEqual(logs.tail(), [])
        self.assertGreater(paths[0].stat().st_size, 0)

    def test_both_locations_denied_does_not_abort_or_mask_explicit_errors(self) -> None:
        _, logs = self._load(self.install)
        with patch.object(Path, "mkdir", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                logs.setup_logging(file_path=self.base / "explicit.log", console=False)
            self.assertIsNone(logs.setup_logging(console=False))
            self.assertEqual(logs.tail(), [])
            self.assertEqual(logs.clear_log_file(), 0)


if __name__ == "__main__":
    unittest.main()
