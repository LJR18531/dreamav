"""离屏渲染 GUI 截图（验收与文档用）。

用法：
    python tools/gui_screenshot.py [输出路径] [页面序号]
页面序号：0 扫描 / 1 隔离区 / 2 信任区 / 3 日志 / 4 关于
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_QPA_FONTDIR", r"C:\Windows\Fonts")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# 与 GUI 入口保持同一导入顺序：lightgbm 必须先于 PyQt5
import lightgbm  # noqa: F401,E402

from PyQt5.QtWidgets import QApplication  # noqa: E402

from dreamav.config import load_config  # noqa: E402
from dreamav.gui.main_window import MainWindow  # noqa: E402
from dreamav.scan.engine import ScanEngine  # noqa: E402
from dreamav.scan.verdict import Verdict  # noqa: E402


def populate(scan_page, limit: int = 26) -> None:
    """用真实扫描结果填充表格（不启动线程，便于稳定截图）。"""
    engine = ScanEngine(load_config(), use_cnn=False)
    targets = sorted(Path(r"C:\Windows\System32").glob("*.dll"))[:limit]
    scan_page.engine = engine
    scan_page.status_label.setText("扫描完成")
    for path in targets:
        result = engine.scan_file(path)
        scan_page.results.append(result)
        scan_page._append_row(result)
    if scan_page.results:
        best = max(range(len(scan_page.results)), key=lambda i: scan_page.results[i].score)
        scan_page.table.selectRow(best)


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/reports/gui_preview.png")
    page = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    out.parent.mkdir(parents=True, exist_ok=True)

    app = QApplication([])
    window = MainWindow()
    window.resize(1280, 800)
    populate(window.scan_page)
    window.switch_page(page)
    window.show()
    app.processEvents()

    pixmap = window.grab()
    ok = pixmap.save(str(out), "PNG")
    print(f"{'已保存' if ok else '保存失败'}: {out}  ({pixmap.width()}x{pixmap.height()})")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
