"""PyQt5 主界面：侧边导航 + 五个功能页。

页面：
    扫描    全盘 / 快速 / 自定义（一次可添加多个目录），结果表 + 详情 + 隔离/信任
    隔离区  支持全选、还原、删除
    信任区  白名单哈希，支持全选、移除、从文件添加
    日志    实时查看 data/logs/dreamav.log
    关于    引擎与模型状态

线程模型：扫描在 QThread 里跑，界面线程只收信号；否则扫描全盘时窗口会假死。
"""

from __future__ import annotations

# ⚠️ 导入顺序不能动：必须先加载 lightgbm，再加载 PyQt5。
# 反过来的话 LightGBM 的原生 predict 会抛 "access violation reading 0x0"
# （PyQt5 的 Qt5 DLL 与 LightGBM 的 OpenMP 运行时冲突，实测可复现）。
try:  # pragma: no cover - 纯粹为了导入顺序
    import lightgbm as _lightgbm_bootstrap  # noqa: F401
except Exception:
    pass

import os
import time
from pathlib import Path
from typing import Any

from PyQt5.QtCore import QThread, QTimer, Qt, pyqtSignal
from PyQt5.QtGui import QColor, QFont, QGuiApplication
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from ..config import MODELS_DIR, REPORTS_DIR, load_config
from ..logging_setup import LOG_FILE, get_logger, tail
from ..scan.engine import ScanEngine
from ..scan.quarantine import Quarantine
from ..scan.verdict import ScanResult, Verdict
from . import theme
from .dialogs import MultiFolderDialog, drives

log = get_logger("gui")


# --------------------------------------------------------------------- 工具
def human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} GB"


def quick_scan_targets() -> list[Path]:
    """快速扫描：只扫最容易落恶意文件的位置。"""
    env = os.environ
    user = Path(env.get("USERPROFILE", str(Path.home())))
    candidates = [
        Path(env.get("TEMP", r"C:\Windows\Temp")),
        Path(env.get("LOCALAPPDATA", user / "AppData" / "Local")),
        Path(env.get("APPDATA", user / "AppData" / "Roaming")),
        user / "Downloads",
        user / "Desktop",
        user / "Documents",
        Path(r"C:\ProgramData"),
        Path(r"C:\Windows\Temp"),
        Path(r"C:\Windows\System32\drivers"),
        Path(r"C:\Windows\System32\Tasks"),
    ]
    startup = Path(env.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    candidates.append(startup)
    seen: set[str] = set()
    result: list[Path] = []
    for path in candidates:
        key = str(path).lower()
        if key in seen or not path.exists():
            continue
        seen.add(key)
        result.append(path)
    return result


def make_card(*widgets, spacing: int = 8) -> QWidget:
    card = QWidget()
    card.setObjectName("Card")
    layout = QVBoxLayout(card)
    layout.setContentsMargins(14, 12, 14, 12)
    layout.setSpacing(spacing)
    for widget in widgets:
        if widget is not None:
            layout.addWidget(widget)
    return card


# --------------------------------------------------------------------- 扫描线程
class ScanWorker(QThread):
    progress = pyqtSignal(object, int, int)      # (结果, 已完成, 总数)
    finished_ok = pyqtSignal(object, dict)       # (结果列表, 引擎信息)
    failed = pyqtSignal(str)
    phase = pyqtSignal(str)

    def __init__(self, engine: ScanEngine, targets: list[Path], parent=None) -> None:
        super().__init__(parent)
        self.engine = engine
        self.targets = targets
        self._stop = False

    def stop(self) -> None:
        self._stop = True

    def run(self) -> None:  # noqa: D401 - Qt 入口
        try:
            self.phase.emit("正在枚举文件…")
            files: list[Path] = []
            for target in self.targets:
                if self._stop:
                    break
                files.extend(self.engine.walk(target))
            if not files:
                self.finished_ok.emit([], self.engine.describe())
                return

            self.phase.emit(f"正在扫描 {len(files)} 个文件…")
            results: list[ScanResult] = []
            for index, result in enumerate(self.engine.scan_paths(files), start=1):
                if self._stop:
                    break
                results.append(result)
                self.progress.emit(result, index, len(files))
            self.finished_ok.emit(results, self.engine.describe())
        except Exception as exc:  # 线程异常必须回传，否则界面无提示
            self.failed.emit(f"{type(exc).__name__}: {exc}")


# --------------------------------------------------------------------- 页面基类
class BasePage(QWidget):
    title = ""

    def on_show(self) -> None:  # 切换页面时刷新
        pass


# --------------------------------------------------------------------- 扫描页
class ScanPage(BasePage):
    title = "扫描"

    MODES = [
        ("full", "全盘扫描", "扫描所有本地磁盘（耗时长）"),
        ("quick", "快速扫描", "常见落毒位置：临时目录、启动项、下载、桌面"),
        ("custom", "自定义扫描", "自己选择目录，可一次添加多个"),
    ]

    def __init__(self, window: "MainWindow") -> None:
        super().__init__()
        self.window = window
        self.engine: ScanEngine | None = None
        self.worker: ScanWorker | None = None
        self.results: list[ScanResult] = []
        self.mode = "quick"
        self.targets: list[Path] = []
        self._build()

    # ------------------------------------------------------------ 布局
    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 12)
        root.setSpacing(12)

        header = QLabel("扫描")
        header.setObjectName("Title")
        root.addWidget(header)
        subtitle = QLabel("双引擎（静态特征 + 字节 CNN）+ YARA + 壳识别/拆解")
        subtitle.setObjectName("Subtitle")
        root.addWidget(subtitle)

        # ---- 模式卡片 ----
        mode_row = QHBoxLayout()
        self.mode_group = QButtonGroup(self)
        self.mode_group.setExclusive(True)
        for key, name, desc in self.MODES:
            btn = QPushButton(f"{name}\n{desc}")
            btn.setCheckable(True)
            btn.setMinimumHeight(64)
            btn.clicked.connect(lambda _=False, k=key: self.set_mode(k))
            self.mode_group.addButton(btn)
            mode_row.addWidget(btn)
            if key == self.mode:
                btn.setChecked(True)
        root.addLayout(mode_row)

        # ---- 目标 + 选项 ----
        row = QHBoxLayout()
        target_card = QWidget()
        target_card.setObjectName("Card")
        tl = QVBoxLayout(target_card)
        tl.setContentsMargins(12, 10, 12, 10)
        tl.addWidget(QLabel("扫描目标"))
        self.target_list = QListWidget()
        self.target_list.setMaximumHeight(96)
        tl.addWidget(self.target_list)
        target_buttons = QHBoxLayout()
        add_btn = QPushButton("添加目录…")
        add_btn.clicked.connect(self.add_folders)
        remove_btn = QPushButton("移除所选")
        remove_btn.clicked.connect(self.remove_selected_targets)
        clear_btn = QPushButton("清空")
        clear_btn.clicked.connect(self.clear_targets)
        for b in (add_btn, remove_btn, clear_btn):
            target_buttons.addWidget(b)
        target_buttons.addStretch(1)
        tl.addLayout(target_buttons)
        row.addWidget(target_card, 3)

        option_card = QWidget()
        option_card.setObjectName("Card")
        ol = QVBoxLayout(option_card)
        ol.setContentsMargins(12, 10, 12, 10)
        ol.addWidget(QLabel("引擎选项"))
        self.enable_enzyme = QCheckBox("盘古 拆解（识别到壳后尝试拆出内层）")
        self.enable_enzyme.setChecked(True)
        self.enable_enzyme.toggled.connect(self._sync_enzyme_depth)
        ol.addWidget(self.enable_enzyme)
        depth_row = QHBoxLayout()
        depth_row.addWidget(QLabel("拆解深度"))
        self.enzyme_depth = QSpinBox()
        self.enzyme_depth.setRange(0, 4)
        self.enzyme_depth.setValue(2)
        depth_row.addWidget(self.enzyme_depth)
        depth_row.addStretch(1)
        ol.addLayout(depth_row)
        self.enable_cnn = QCheckBox("启用 CNN 引擎")
        self.enable_cnn.setChecked(True)
        ol.addWidget(self.enable_cnn)
        self.enable_yara = QCheckBox("启用 YARA 规则")
        self.enable_yara.setChecked(True)
        ol.addWidget(self.enable_yara)
        ol.addStretch(1)
        row.addWidget(option_card, 2)
        root.addLayout(row)

        # ---- 操作 ----
        action_row = QHBoxLayout()
        self.start_btn = QPushButton("开始扫描")
        self.start_btn.setObjectName("Primary")
        self.start_btn.clicked.connect(self.start_scan)
        self.stop_btn = QPushButton("停止")
        self.stop_btn.setObjectName("Danger")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_scan)
        action_row.addWidget(self.start_btn)
        action_row.addWidget(self.stop_btn)
        action_row.addStretch(1)
        self.status_label = QLabel("就绪")
        self.status_label.setObjectName("Subtitle")
        action_row.addWidget(self.status_label)
        root.addLayout(action_row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        root.addWidget(self.progress)

        # ---- 结果 + 详情 ----
        splitter = QSplitter(Qt.Horizontal)

        table_card = QWidget()
        table_card.setObjectName("Card")
        tbl = QVBoxLayout(table_card)
        tbl.setContentsMargins(8, 8, 8, 8)
        tools = QHBoxLayout()
        self.select_all = QCheckBox("全选")
        self.select_all.toggled.connect(self._toggle_select_all)
        tools.addWidget(self.select_all)
        tools.addStretch(1)
        self.quarantine_btn = QPushButton("隔离选中")
        self.quarantine_btn.setObjectName("Danger")
        self.quarantine_btn.clicked.connect(self.quarantine_selected)
        self.trust_btn = QPushButton("加入信任")
        self.trust_btn.clicked.connect(self.trust_selected)
        tools.addWidget(self.quarantine_btn)
        tools.addWidget(self.trust_btn)
        tbl.addLayout(tools)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["判定", "分数", "文件", "大小", "耗时(ms)", "壳"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(False)
        self.table.itemSelectionChanged.connect(self.show_selected_detail)
        header_view = self.table.horizontalHeader()
        header_view.setSectionResizeMode(2, QHeaderView.Stretch)
        for column, width in ((0, 64), (1, 72), (3, 88), (4, 78), (5, 170)):
            self.table.setColumnWidth(column, width)
        tbl.addWidget(self.table, 1)
        splitter.addWidget(table_card)

        detail_card = QWidget()
        detail_card.setObjectName("Card")
        dl = QVBoxLayout(detail_card)
        dl.setContentsMargins(8, 8, 8, 8)
        self.detail = QTextBrowser()
        self.detail.setHtml(self._welcome_html())
        dl.addWidget(self.detail)
        splitter.addWidget(detail_card)
        splitter.setSizes([720, 420])
        root.addWidget(splitter, 1)

        self.set_mode(self.mode)

    # ------------------------------------------------------------ 模式
    def set_mode(self, mode: str) -> None:
        self.mode = mode
        for key, *_ in self.MODES:
            pass
        self.status_label.setText(f"模式：{dict((k, n) for k, n, _ in self.MODES)[mode]}")
        if mode == "quick":
            self.targets = quick_scan_targets()
            self._refresh_targets()
        elif mode == "full":
            self.targets = drives()
            self._refresh_targets()
        else:
            self._refresh_targets()

    def _refresh_targets(self) -> None:
        self.target_list.clear()
        for path in self.targets:
            item = QListWidgetItem(str(path))
            item.setToolTip(str(path))
            self.target_list.addItem(item)

    def add_folders(self) -> None:
        dialog = MultiFolderDialog(initial=[str(p) for p in self.targets], parent=self)
        if dialog.exec_() == dialog.Accepted:
            chosen = [Path(p) for p in dialog.selected_paths() if Path(p).exists()]
            self.targets = list(dict.fromkeys(self.targets + chosen))
            self._refresh_targets()
            self.status_label.setText(f"已添加 {len(chosen)} 个目录")

    def remove_selected_targets(self) -> None:
        for item in self.target_list.selectedItems():
            path = Path(item.text())
            if path in self.targets:
                self.targets.remove(path)
        self._refresh_targets()

    def clear_targets(self) -> None:
        self.targets.clear()
        self._refresh_targets()

    def _sync_enzyme_depth(self, enabled: bool) -> None:
        self.enzyme_depth.setEnabled(enabled)

    # ------------------------------------------------------------ 扫描
    def _ensure_engine(self) -> ScanEngine:
        if self.engine is None:
            config = load_config()
            config.set("unpack.enabled", self.enable_enzyme.isChecked())
            config.set("unpack.max_depth", int(self.enzyme_depth.value()))
            self.status_label.setText("正在加载引擎…")
            QGuiApplication.processEvents()
            self.engine = ScanEngine(
                config,
                use_cnn=self.enable_cnn.isChecked(),
                use_yara=self.enable_yara.isChecked(),
                use_enzyme=self.enable_enzyme.isChecked(),
            )
            for note in self.engine.load_notes:
                log.info("引擎: %s", note)
        else:
            # 选项变了就重建引擎（拆解深度/CNN 开关属于加载期参数）
            config = self.engine.config
            if (config.get("unpack.max_depth") != int(self.enzyme_depth.value())
                    or bool(config.get("unpack.enabled")) != self.enable_enzyme.isChecked()):
                self.engine = None
                return self._ensure_engine()
        return self.engine

    def start_scan(self) -> None:
        targets = [p for p in self.targets if p.exists()]
        if not targets:
            QMessageBox.information(self, "提示", "请先选择扫描目标（自定义模式可添加多个目录）。")
            return
        try:
            engine = self._ensure_engine()
        except Exception as exc:
            QMessageBox.critical(self, "引擎加载失败", f"{type(exc).__name__}: {exc}")
            return

        self.results.clear()
        self.table.setRowCount(0)
        self.table.setSortingEnabled(False)
        self.progress.setValue(0)
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.status_label.setText("开始扫描…")

        self.worker = ScanWorker(engine, targets, self)
        self.worker.phase.connect(lambda text: self.status_label.setText(text))
        self.worker.progress.connect(self.on_progress)
        self.worker.finished_ok.connect(self.on_finished)
        self.worker.failed.connect(self.on_failed)
        self.worker.start()
        log.info("开始扫描 %d 个目标", len(targets))

    def stop_scan(self) -> None:
        if self.worker is not None:
            self.worker.stop()
            self.status_label.setText("正在停止…")
            log.info("用户停止扫描")

    def on_progress(self, result: ScanResult, done: int, total: int) -> None:
        self.results.append(result)
        self._append_row(result)
        if total:
            self.progress.setValue(int(done * 100 / total))
        malicious = sum(1 for r in self.results if r.verdict is Verdict.MALICIOUS)
        self.status_label.setText(f"已扫描 {done}/{total} · 恶意 {malicious}")

    def _append_row(self, r: ScanResult) -> None:
        row = self.table.rowCount()
        self.table.insertRow(row)
        packer = (r.packer or {}).get("name") or ""
        values = [
            r.verdict.label_zh,
            f"{r.score:.4f}",
            r.path,
            human_size(r.size),
            f"{r.elapsed_ms:.0f}",
            packer,
        ]
        for col, text in enumerate(values):
            item = QTableWidgetItem(text)
            if col == 0:
                color = theme.VERDICT_COLORS.get(r.verdict.value, theme.COLORS["text"])
                item.setForeground(QColor(color))
                font = QFont()
                font.setBold(True)
                item.setFont(font)
            if col in (1, 4):
                item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table.setItem(row, col, item)

    def on_finished(self, results: list[ScanResult], engine_info: dict) -> None:
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.table.setSortingEnabled(True)
        self.progress.setValue(100)
        counts = {v: sum(1 for r in results if r.verdict is v) for v in Verdict}
        self.status_label.setText(
            f"完成：{len(results)} 个文件 · 恶意 {counts[Verdict.MALICIOUS]} · 可疑 {counts[Verdict.SUSPICIOUS]}"
        )
        self.detail.setHtml(self._summary_html(results, engine_info))
        log.info("扫描完成: %d 个文件, 恶意 %d, 可疑 %d",
                 len(results), counts[Verdict.MALICIOUS], counts[Verdict.SUSPICIOUS])

    def on_failed(self, message: str) -> None:
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        QMessageBox.critical(self, "扫描失败", message)
        self.status_label.setText("扫描失败")
        log.error("扫描失败: %s", message)

    # ------------------------------------------------------------ 详情
    def _welcome_html(self) -> str:
        return (
            "<h3>DreamAV</h3>"
            "<p>选择扫描模式后开始扫描。结果会实时出现在左侧，选中任意一行可查看判定依据。</p>"
            "<p style='color:#9aa0a6'>全盘扫描耗时较长；快速扫描覆盖常见落毒位置；"
            "自定义扫描可以一次添加多个目录。</p>"
        )

    def _summary_html(self, results: list[ScanResult], engine_info: dict) -> str:
        counts = {v: sum(1 for r in results if r.verdict is v) for v in Verdict}
        notes = "".join(f"<li>{n}</li>" for n in engine_info.get("notes", []))
        return (
            f"<h3>扫描完成</h3><p>共 {len(results)} 个文件</p><ul>"
            f"<li style='color:{theme.COLORS['malicious']}'>恶意 {counts[Verdict.MALICIOUS]}</li>"
            f"<li style='color:{theme.COLORS['suspicious']}'>可疑 {counts[Verdict.SUSPICIOUS]}</li>"
            f"<li style='color:{theme.COLORS['clean']}'>安全 {counts[Verdict.CLEAN]}</li>"
            f"<li>错误 {counts[Verdict.ERROR]}</li></ul>"
            f"<h4>引擎</h4><ul>{notes}</ul>"
        )

    def _selected_rows(self) -> list[int]:
        model = self.table.selectionModel()
        if model is None:
            return []
        return [index.row() for index in model.selectedRows()]

    def _toggle_select_all(self, checked: bool) -> None:
        if checked:
            self.table.selectAll()
        else:
            self.table.clearSelection()

    def show_selected_detail(self) -> None:
        rows = self._selected_rows()
        if not rows or rows[0] >= len(self.results):
            return
        r = self.results[rows[0]]
        color = theme.VERDICT_COLORS.get(r.verdict.value, theme.COLORS["text"])
        engines = "".join(
            f"<tr><td>{k}</td><td>{('%.4f' % v) if isinstance(v, float) else v}</td></tr>"
            for k, v in r.engines.items()
        )
        reasons = "".join(f"<li>{x}</li>" for x in r.reasons) or "<li>无</li>"
        packer_html = ""
        if r.packer:
            matches = "、".join(m.get("name", "") for m in (r.packer.get("matches") or [])[:3])
            packer_html = (
                f"<h4>壳识别</h4><p>{r.packer.get('name')}"
                f"<br><span style='color:#9aa0a6'>来源 {r.packer.get('source')}"
                f"{(' · ' + matches) if matches else ''}</span></p>"
            )
        unpack_html = ""
        if r.unpacked:
            items = r.unpacked.get("candidates") or []
            notes = "、".join(r.unpacked.get("notes") or [])
            if items:
                rows_html = "".join(
                    f"<li>{c.get('kind')} · {human_size(int(c.get('size', 0)))} · 深度 {c.get('depth')} · {c.get('note', '')}</li>"
                    for c in items
                )
                unpack_html = f"<h4>盘古 拆解</h4><ul>{rows_html}</ul>"
            elif notes:
                unpack_html = f"<h4>盘古 拆解</h4><p style='color:#9aa0a6'>{notes}</p>"
        yara_html = ""
        if r.yara_hits:
            yara_html = "<h4>YARA 命中</h4><ul>" + "".join(
                f"<li>{h.get('rule')}（{','.join(h.get('tags') or [])}）</li>" for h in r.yara_hits[:6]
            ) + "</ul>"

        self.detail.setHtml(
            f"<h3 style='color:{color}'>{r.verdict.label_zh} · {r.score:.4f}</h3>"
            f"<p style='word-break:break-all;color:#9aa0a6'>{r.path}</p>"
            f"<p>大小 {human_size(r.size)} · 耗时 {r.elapsed_ms:.0f} ms"
            f"{' · 命中缓存' if r.cached else ''}</p>"
            f"<h4>各引擎分数</h4><table border='0' cellpadding='3'>{engines}</table>"
            + packer_html + unpack_html
            + f"<h4>判定依据</h4><ul>{reasons}</ul>{yara_html}"
            f"<h4>SHA256</h4><p style='font-family:Consolas;font-size:11px'>{r.sha256}</p>"
            + (f"<p style='color:{theme.COLORS['danger']}'>错误：{r.error}</p>" if r.error else "")
        )

    # ------------------------------------------------------------ 批量动作
    def quarantine_selected(self) -> None:
        rows = [i for i in self._selected_rows() if i < len(self.results)]
        if not rows:
            QMessageBox.information(self, "提示", "请先选中要隔离的文件。")
            return
        q = Quarantine()
        count, errors = 0, []
        for index in rows:
            r = self.results[index]
            if r.verdict is not Verdict.MALICIOUS:
                continue
            if not Path(r.path).is_file():
                continue
            try:
                q.add(r.path, r.sha256, r.verdict.value, r.score, r.reasons)
                count += 1
            except OSError as exc:
                errors.append(f"{r.path}: {exc}")
        log.info("隔离 %d 个文件", count)
        message = f"已隔离 {count} 个文件到 {q.root}"
        if errors:
            message += "\n失败：\n" + "\n".join(errors[:5])
        QMessageBox.information(self, "隔离", message)
        self.window.refresh_quarantine()

    def trust_selected(self) -> None:
        rows = [i for i in self._selected_rows() if i < len(self.results)]
        if not rows:
            QMessageBox.information(self, "提示", "请先选中要加入信任的文件。")
            return
        from ..rules.hashes import HashFilter

        filters = HashFilter.from_files()
        for index in rows:
            filters.add_white(self.results[index].sha256)
        filters.save()
        log.info("加入信任 %d 个文件", len(rows))
        QMessageBox.information(self, "信任区", f"已将 {len(rows)} 个文件加入信任区。")
        self.window.refresh_trust()


# --------------------------------------------------------------------- 隔离区
class QuarantinePage(BasePage):
    title = "隔离区"

    def __init__(self, window: "MainWindow") -> None:
        super().__init__()
        self.window = window
        self.entries: list[dict[str, Any]] = []
        self._build()

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 12)
        title = QLabel("隔离区")
        title.setObjectName("Title")
        layout.addWidget(title)
        self.summary = QLabel("")
        self.summary.setObjectName("Subtitle")
        layout.addWidget(self.summary)

        tools = QHBoxLayout()
        self.select_all = QCheckBox("全选")
        self.select_all.toggled.connect(self._toggle_all)
        tools.addWidget(self.select_all)
        tools.addStretch(1)
        refresh = QPushButton("刷新")
        refresh.clicked.connect(self.reload)
        restore = QPushButton("还原选中")
        restore.clicked.connect(self.restore_selected)
        delete = QPushButton("删除选中")
        delete.setObjectName("Danger")
        delete.clicked.connect(self.delete_selected)
        for b in (refresh, restore, delete):
            tools.addWidget(b)
        layout.addLayout(tools)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["", "判定", "隔离时间", "原始路径", "SHA256"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        layout.addWidget(self.table, 1)

    def on_show(self) -> None:
        self.reload()

    def reload(self) -> None:
        q = Quarantine()
        self.entries = q.list_entries()
        self.table.setRowCount(0)
        for entry in self.entries:
            row = self.table.rowCount()
            self.table.insertRow(row)
            check = QTableWidgetItem("")
            check.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
            check.setCheckState(Qt.Unchecked)
            self.table.setItem(row, 0, check)
            self.table.setItem(row, 1, QTableWidgetItem(str(entry.get("verdict", ""))))
            self.table.setItem(row, 2, QTableWidgetItem(str(entry.get("quarantined_at", ""))))
            self.table.setItem(row, 3, QTableWidgetItem(str(entry.get("original_path", ""))))
            self.table.setItem(row, 4, QTableWidgetItem(str(entry.get("sha256", ""))[:32]))
        self.summary.setText(f"共 {len(self.entries)} 条，占用 {q.total_size() / 1024:.0f} KB · 位置 {q.root}")

    def _toggle_all(self, checked: bool) -> None:
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item:
                item.setCheckState(Qt.Checked if checked else Qt.Unchecked)

    def _checked_entries(self) -> list[dict[str, Any]]:
        selected = []
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item and item.checkState() == Qt.Checked and row < len(self.entries):
                selected.append(self.entries[row])
        return selected

    def restore_selected(self) -> None:
        entries = self._checked_entries()
        if not entries:
            QMessageBox.information(self, "提示", "请先勾选要还原的条目。")
            return
        q = Quarantine()
        restored, failed = 0, []
        for entry in entries:
            try:
                q.restore(entry["sha256"])
                restored += 1
            except Exception as exc:
                failed.append(f"{entry.get('original_path')}: {exc}")
        log.info("还原 %d 个隔离文件", restored)
        message = f"已还原 {restored} 个文件"
        if failed:
            message += "\n失败：" + "\n".join(failed[:5])
        QMessageBox.information(self, "还原", message)
        self.reload()

    def delete_selected(self) -> None:
        entries = self._checked_entries()
        if not entries:
            QMessageBox.information(self, "提示", "请先勾选要删除的条目。")
            return
        if QMessageBox.question(self, "确认", f"确定永久删除 {len(entries)} 个隔离条目？") != QMessageBox.Yes:
            return
        q = Quarantine()
        for entry in entries:
            q.remove(entry["sha256"])
        log.info("删除 %d 个隔离条目", len(entries))
        self.reload()


# --------------------------------------------------------------------- 信任区
class TrustPage(BasePage):
    title = "信任区"

    def __init__(self, window: "MainWindow") -> None:
        super().__init__()
        self.window = window
        self.hashes: list[str] = []
        self._build()

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 12)
        title = QLabel("信任区")
        title.setObjectName("Title")
        layout.addWidget(title)
        hint = QLabel("白名单里的文件永不判恶意（SHA256 匹配）")
        hint.setObjectName("Subtitle")
        layout.addWidget(hint)

        tools = QHBoxLayout()
        self.select_all = QCheckBox("全选")
        self.select_all.toggled.connect(self._toggle_all)
        tools.addWidget(self.select_all)
        tools.addStretch(1)
        refresh = QPushButton("刷新")
        refresh.clicked.connect(self.reload)
        add_file = QPushButton("从文件添加…")
        add_file.clicked.connect(self.add_from_file)
        remove = QPushButton("移除选中")
        remove.setObjectName("Danger")
        remove.clicked.connect(self.remove_selected)
        for b in (refresh, add_file, remove):
            tools.addWidget(b)
        layout.addLayout(tools)

        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(["", "SHA256"])
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        layout.addWidget(self.table, 1)

    def on_show(self) -> None:
        self.reload()

    def reload(self) -> None:
        from ..rules.hashes import HashFilter

        filters = HashFilter.from_files()
        self.hashes = sorted(filters.whitelist)
        self.table.setRowCount(0)
        for sha in self.hashes:
            row = self.table.rowCount()
            self.table.insertRow(row)
            check = QTableWidgetItem("")
            check.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
            check.setCheckState(Qt.Unchecked)
            self.table.setItem(row, 0, check)
            self.table.setItem(row, 1, QTableWidgetItem(sha))

    def _toggle_all(self, checked: bool) -> None:
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item:
                item.setCheckState(Qt.Checked if checked else Qt.Unchecked)

    def _checked(self) -> list[str]:
        result = []
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item and item.checkState() == Qt.Checked and row < len(self.hashes):
                result.append(self.hashes[row])
        return result

    def add_from_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "选择要信任的文件")
        if not path:
            return
        from dreamav.data.corpus import sha256_file
        from ..rules.hashes import HashFilter

        digest = sha256_file(path)
        filters = HashFilter.from_files()
        filters.add_white(digest)
        filters.save()
        log.info("加入信任: %s", path)
        QMessageBox.information(self, "信任区", f"已加入信任：\n{digest}")
        self.reload()

    def remove_selected(self) -> None:
        checked = self._checked()
        if not checked:
            QMessageBox.information(self, "提示", "请先勾选要移除的条目。")
            return
        from ..rules.hashes import HashFilter

        filters = HashFilter.from_files()
        for sha in checked:
            filters.whitelist.discard(sha)
        filters.save()
        log.info("移除信任 %d 条", len(checked))
        self.reload()


# --------------------------------------------------------------------- 日志
class LogPage(BasePage):
    title = "日志"

    def __init__(self, window: "MainWindow") -> None:
        super().__init__()
        self.window = window
        self._build()
        self.timer = QTimer(self)
        self.timer.setInterval(2000)
        self.timer.timeout.connect(self.refresh)
        self.timer.start()

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 12)
        title = QLabel("日志")
        title.setObjectName("Title")
        layout.addWidget(title)
        hint = QLabel(f"实时读取 {LOG_FILE}")
        hint.setObjectName("Subtitle")
        layout.addWidget(hint)

        tools = QHBoxLayout()
        tools.addWidget(QLabel("显示行数"))
        self.line_count = QComboBox()
        self.line_count.addItems(["200", "500", "1000", "3000"])
        self.line_count.setCurrentText("500")
        self.line_count.currentTextChanged.connect(lambda _: self.refresh())
        tools.addWidget(self.line_count)
        tools.addStretch(1)
        refresh = QPushButton("刷新")
        refresh.clicked.connect(self.refresh)
        clear = QPushButton("清空日志")
        clear.setObjectName("Danger")
        clear.clicked.connect(self.clear_log)
        tools.addWidget(refresh)
        tools.addWidget(clear)
        layout.addLayout(tools)

        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        self.view.setStyleSheet("font-family: Consolas, 'Cascadia Mono', monospace; font-size: 12px;")
        layout.addWidget(self.view, 1)

    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        lines = int(self.line_count.currentText())
        content = "".join(tail(lines=lines))
        if self.view.toPlainText() != content:
            self.view.setPlainText(content)
            self.view.verticalScrollBar().setValue(self.view.verticalScrollBar().maximum())

    def clear_log(self) -> None:
        if QMessageBox.question(self, "确认", "确定清空日志文件？") != QMessageBox.Yes:
            return
        try:
            LOG_FILE.write_text("", encoding="utf-8")
        except OSError as exc:
            QMessageBox.warning(self, "失败", str(exc))
        self.refresh()


# --------------------------------------------------------------------- 关于
class AboutPage(BasePage):
    title = "关于"

    def __init__(self, window: "MainWindow") -> None:
        super().__init__()
        self.window = window
        self._build()

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 12)
        title = QLabel("DreamAV")
        title.setObjectName("Title")
        layout.addWidget(title)
        self.text = QTextBrowser()
        self.text.setHtml("<p>加载中…</p>")
        layout.addWidget(self.text, 1)

    def on_show(self) -> None:
        from .. import __version__
        from ..features.pe_features import FEATURE_DIM, FEATURE_SET_NAME

        engine = self.window.scan_page.engine
        notes = engine.load_notes if engine else ["引擎尚未加载（先到「扫描」页开始一次扫描）"]
        rows = "".join(f"<li>{n}</li>" for n in notes)
        self.text.setHtml(
            f"<h3>DreamAV {__version__}</h3>"
            f"<p>PE 静态特征（{FEATURE_DIM} 维，特征集 <code>{FEATURE_SET_NAME}</code>）"
            f" + 字节级 CNN + 加权融合，叠加 YARA 与哈希名单，支持壳识别与 盘古 拆解。</p>"
            f"<h4>引擎状态</h4><ul>{rows}</ul>"
            f"<p style='color:#9aa0a6'>报告目录：{REPORTS_DIR}<br>"
            f"模型目录：{MODELS_DIR}</p>"
        )


# --------------------------------------------------------------------- 主窗口
class MainWindow(QMainWindow):
    def __init__(self, initial_path: str | None = None) -> None:
        super().__init__()
        self.setWindowTitle("DreamAV · 机器学习杀毒扫描引擎")
        self.resize(1280, 800)
        self.setStyleSheet(theme.QSS)

        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(190)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(12, 18, 12, 18)
        side_layout.setSpacing(6)

        logo = QLabel("DreamAV")
        logo.setObjectName("Title")
        side_layout.addWidget(logo)
        tagline = QLabel("机器学习杀毒引擎")
        tagline.setObjectName("Subtitle")
        side_layout.addWidget(tagline)
        side_layout.addSpacing(16)

        self.stack = QStackedWidget()
        self.scan_page = ScanPage(self)
        self.quarantine_page = QuarantinePage(self)
        self.trust_page = TrustPage(self)
        self.log_page = LogPage(self)
        self.about_page = AboutPage(self)
        self.pages: list[BasePage] = [
            self.scan_page, self.quarantine_page, self.trust_page, self.log_page, self.about_page
        ]
        for page in self.pages:
            self.stack.addWidget(page)

        self.nav_buttons: list[QPushButton] = []
        for index, page in enumerate(self.pages):
            button = QPushButton(page.title)
            button.setObjectName("NavButton")
            button.setCheckable(True)
            button.clicked.connect(lambda _=False, i=index: self.switch_page(i))
            side_layout.addWidget(button)
            self.nav_buttons.append(button)
        side_layout.addStretch(1)

        version = QLabel("v" + __import__("dreamav").__version__)
        version.setObjectName("Subtitle")
        side_layout.addWidget(version)

        root.addWidget(sidebar)
        root.addWidget(self.stack, 1)
        self.setCentralWidget(central)

        self.statusBar().showMessage("就绪")
        self.switch_page(0)
        if initial_path:
            path = Path(initial_path)
            if path.exists():
                self.scan_page.set_mode("custom")
                self.scan_page.targets = [path]
                self.scan_page._refresh_targets()

    def switch_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        for i, button in enumerate(self.nav_buttons):
            button.setChecked(i == index)
        self.pages[index].on_show()
        self.statusBar().showMessage(f"{self.pages[index].title}")

    def refresh_quarantine(self) -> None:
        self.quarantine_page.reload()

    def refresh_trust(self) -> None:
        self.trust_page.reload()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt 命名
        worker = self.scan_page.worker
        if worker is not None and worker.isRunning():
            worker.stop()
            worker.wait(3000)
        super().closeEvent(event)


def run(initial_path: str | None = None) -> int:
    from PyQt5.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    app.setApplicationName("DreamAV")
    window = MainWindow(initial_path)
    window.show()
    return int(app.exec_())
