"""自定义对话框控件。

为什么要自己写「多目录选择」：Qt 原生 QFileDialog 在选择**目录**时只允许单选
（多选仅对文件生效）。而用户需要「一次添加多个文件夹」，所以用 QTreeWidget +
复选框做一个懒加载的目录树。

懒加载是必须的：全盘目录树如果一次性展开会卡死（几十万节点）。
"""

from __future__ import annotations

import os
import string
from pathlib import Path

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
)

_LOADED_MARK = "loaded"


def drives() -> list[Path]:
    """枚举本机盘符（含已挂载的网络盘）。"""
    found: list[Path] = []
    try:
        for name in os.listdrives():  # Python 3.12+
            found.append(Path(name))
    except (AttributeError, OSError):
        for letter in string.ascii_uppercase:
            root = Path(f"{letter}:\\")
            if root.exists():
                found.append(root)
    return found


def _list_subdirs(path: Path) -> list[Path]:
    try:
        return sorted((p for p in path.iterdir() if p.is_dir() and not p.is_symlink()),
                      key=lambda p: p.name.lower())
    except (PermissionError, OSError):
        return []


class MultiFolderDialog(QDialog):
    """勾选多个目录的对话框（懒加载树 + 已选列表）。"""

    def __init__(self, initial: list[str] | None = None, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("添加扫描目录（可多选）")
        self.resize(760, 560)
        self._checked: dict[str, QTreeWidgetItem] = {}

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("勾选一个或多个文件夹，支持逐级展开；勾选父目录不会自动勾选子目录。"))

        row = QHBoxLayout()
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["目录"])
        self.tree.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.tree.itemExpanded.connect(self._on_expand)
        self.tree.itemChanged.connect(self._on_item_changed)
        row.addWidget(self.tree, 3)

        right = QVBoxLayout()
        right.addWidget(QLabel("已选目录："))
        self.chosen = QListWidget()
        right.addWidget(self.chosen, 1)
        remove_btn = QPushButton("移除所选")
        remove_btn.clicked.connect(self._remove_selected)
        right.addWidget(remove_btn)
        row.addLayout(right, 2)
        layout.addLayout(row, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("添加")
        buttons.button(QDialogButtonBox.Cancel).setText("取消")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        self._build_roots()
        for path in initial or []:
            self._add_chosen(path)

    # ------------------------------------------------------------ 构建
    def _build_roots(self) -> None:
        for drive in drives():
            item = QTreeWidgetItem([str(drive)])
            item.setData(0, Qt.UserRole, str(drive))
            item.setFlags(item.flags() | Qt.ItemIsUserCheckable | Qt.ItemIsSelectable | Qt.ItemIsEnabled)
            item.setCheckState(0, Qt.Unchecked)
            self.tree.addTopLevelItem(item)
            if _list_subdirs(drive):
                item.addChild(QTreeWidgetItem(["…"]))  # 占位，展开时再加载

    def _on_expand(self, item: QTreeWidgetItem) -> None:
        if item.data(0, Qt.UserRole + 1) == _LOADED_MARK:
            return
        path = Path(item.data(0, Qt.UserRole) or "")
        if not path.exists():
            return
        item.setData(0, Qt.UserRole + 1, _LOADED_MARK)
        item.takeChildren()
        for sub in _list_subdirs(path):
            child = QTreeWidgetItem([sub.name])
            child.setData(0, Qt.UserRole, str(sub))
            child.setFlags(child.flags() | Qt.ItemIsUserCheckable | Qt.ItemIsSelectable | Qt.ItemIsEnabled)
            child.setCheckState(0, Qt.Unchecked)
            item.addChild(child)
            if _list_subdirs(sub):
                child.addChild(QTreeWidgetItem(["…"]))

    # ------------------------------------------------------------ 勾选
    def _on_item_changed(self, item: QTreeWidgetItem, column: int) -> None:
        if column != 0:
            return
        path = item.data(0, Qt.UserRole)
        if not path:
            return
        if item.checkState(0) == Qt.Checked:
            self._checked[path] = item
            self._add_chosen(path, refresh_only=True)
        else:
            self._checked.pop(path, None)
            self._remove_chosen(path)

    def _add_chosen(self, path: str, refresh_only: bool = False) -> None:
        existing = {self.chosen.item(i).data(Qt.UserRole) for i in range(self.chosen.count())}
        if path in existing:
            return
        entry = QListWidgetItem(path)
        entry.setData(Qt.UserRole, path)
        self.chosen.addItem(entry)
        if not refresh_only:
            self._checked[path] = None  # 外部传入的初始值

    def _remove_chosen(self, path: str) -> None:
        for i in range(self.chosen.count() - 1, -1, -1):
            if self.chosen.item(i).data(Qt.UserRole) == path:
                self.chosen.takeItem(i)

    def _remove_selected(self) -> None:
        for item in self.chosen.selectedItems():
            path = item.data(Qt.UserRole)
            self._checked.pop(path, None)
            self.chosen.takeItem(self.chosen.row(item))

    def selected_paths(self) -> list[str]:
        return [self.chosen.item(i).data(Qt.UserRole) for i in range(self.chosen.count())]
