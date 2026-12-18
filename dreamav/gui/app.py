"""GUI 启动入口（供 CLI 的 ``dreamav gui`` 调用）。"""

from __future__ import annotations


def run(initial_path: str | None = None) -> int:
    # 先加载 lightgbm 再加载 PyQt5（顺序反了会让 LightGBM 原生 predict 崩溃）
    try:
        import lightgbm  # noqa: F401
    except Exception:
        pass

    from PyQt5.QtWidgets import QApplication

    from .main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    app.setApplicationName("DreamAV")
    window = MainWindow(initial_path)
    window.show()
    return int(app.exec_())


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(run())
