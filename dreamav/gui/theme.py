"""GUI 主题：深色风格（对齐 VS/JetBrains 的观感）。

为什么集中成一份 QSS 而不是各处 setStyleSheet：
- 全局一致性（同一个按钮在扫描页和隔离区长得一样）；
- 改配色只改这一个文件；
- 避免每处 setStyleSheet 触发整棵树的重绘，拖慢大列表滚动。
"""

from __future__ import annotations

COLORS = {
    "bg": "#1e1f22",
    "panel": "#2b2d30",
    "panel_alt": "#26282b",
    "border": "#3c3f41",
    "text": "#dfe1e5",
    "muted": "#9aa0a6",
    "accent": "#3574f0",
    "accent_hover": "#4a84f5",
    "danger": "#e5484d",
    "warn": "#f5a524",
    "ok": "#2ea043",
    "malicious": "#e5484d",
    "suspicious": "#f5a524",
    "clean": "#2ea043",
    "error": "#8b949e",
}

VERDICT_COLORS = {
    "malicious": COLORS["malicious"],
    "suspicious": COLORS["suspicious"],
    "clean": COLORS["clean"],
    "error": COLORS["error"],
}

QSS = f"""
* {{
    font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif;
    font-size: 13px;
}}
QMainWindow, QDialog {{
    background-color: {COLORS['bg']};
}}
QWidget {{
    color: {COLORS['text']};
    background-color: transparent;
}}
QWidget#Sidebar {{
    background-color: {COLORS['panel_alt']};
    border-right: 1px solid {COLORS['border']};
}}
QWidget#Card {{
    background-color: {COLORS['panel']};
    border: 1px solid {COLORS['border']};
    border-radius: 10px;
}}
QLabel#Title {{
    font-size: 20px;
    font-weight: 600;
}}
QLabel#Subtitle {{
    color: {COLORS['muted']};
}}
QLabel#CardTitle {{
    font-size: 14px;
    font-weight: 600;
}}

/* 侧边导航 */
QPushButton#NavButton {{
    text-align: left;
    padding: 10px 14px;
    border: none;
    border-radius: 8px;
    color: {COLORS['muted']};
    background: transparent;
}}
QPushButton#NavButton:hover {{
    background: {COLORS['panel']};
    color: {COLORS['text']};
}}
QPushButton#NavButton:checked {{
    background: {COLORS['accent']};
    color: white;
    font-weight: 600;
}}

/* 普通按钮 */
QPushButton {{
    background-color: {COLORS['panel']};
    border: 1px solid {COLORS['border']};
    border-radius: 6px;
    padding: 6px 14px;
}}
QPushButton:hover {{
    border-color: {COLORS['accent']};
    color: white;
}}
QPushButton:pressed {{
    background-color: {COLORS['bg']};
}}
QPushButton:disabled {{
    color: #5f6368;
    border-color: #33363a;
}}
QPushButton#Primary {{
    background-color: {COLORS['accent']};
    border: 1px solid {COLORS['accent']};
    color: white;
    font-weight: 600;
}}
QPushButton#Primary:hover {{
    background-color: {COLORS['accent_hover']};
}}
QPushButton#Danger {{
    border-color: {COLORS['danger']};
    color: {COLORS['danger']};
}}
QPushButton#Danger:hover {{
    background-color: rgba(229, 72, 77, 0.15);
}}

/* 输入框 */
QLineEdit, QComboBox, QSpinBox {{
    background-color: {COLORS['panel_alt']};
    border: 1px solid {COLORS['border']};
    border-radius: 6px;
    padding: 5px 9px;
    selection-background-color: {COLORS['accent']};
}}
QLineEdit:focus, QComboBox:focus {{
    border-color: {COLORS['accent']};
}}

/* 表格 */
QTableWidget {{
    background-color: {COLORS['panel']};
    alternate-background-color: {COLORS['panel_alt']};
    border: 1px solid {COLORS['border']};
    border-radius: 8px;
    gridline-color: {COLORS['border']};
    selection-background-color: rgba(53, 116, 240, 0.35);
}}
QTableWidget::item {{
    padding: 4px 6px;
}}
QHeaderView::section {{
    background-color: {COLORS['panel_alt']};
    color: {COLORS['muted']};
    border: none;
    border-bottom: 1px solid {COLORS['border']};
    padding: 6px;
    font-weight: 600;
}}
QTableCornerButton::section {{
    background-color: {COLORS['panel_alt']};
    border: none;
}}

/* 进度条 */
QProgressBar {{
    background-color: {COLORS['panel_alt']};
    border: 1px solid {COLORS['border']};
    border-radius: 6px;
    text-align: center;
    height: 18px;
}}
QProgressBar::chunk {{
    background-color: {COLORS['accent']};
    border-radius: 5px;
}}

/* 文本区 */
QTextBrowser, QTextEdit, QPlainTextEdit {{
    background-color: {COLORS['panel']};
    border: 1px solid {COLORS['border']};
    border-radius: 8px;
    padding: 8px;
}}

/* 列表 */
QListWidget {{
    background-color: {COLORS['panel']};
    border: 1px solid {COLORS['border']};
    border-radius: 8px;
}}
QListWidget::item:selected {{
    background-color: rgba(53, 116, 240, 0.35);
}}

/* 滚动条 */
QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{
    background: #4b4f55;
    border-radius: 5px;
    min-height: 30px;
}}
QScrollBar::handle:vertical:hover {{
    background: #5d6269;
}}
QScrollBar::add-line, QScrollBar::sub-line {{
    height: 0;
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 10px;
    margin: 2px;
}}
QScrollBar::handle:horizontal {{
    background: #4b4f55;
    border-radius: 5px;
    min-width: 30px;
}}

/* 分组框 / 分割条 */
QGroupBox {{
    border: 1px solid {COLORS['border']};
    border-radius: 8px;
    margin-top: 10px;
    padding-top: 8px;
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    left: 10px;
    color: {COLORS['muted']};
}}
QSplitter::handle {{
    background: {COLORS['border']};
}}
QCheckBox::indicator {{
    width: 15px;
    height: 15px;
    border-radius: 3px;
    border: 1px solid {COLORS['border']};
    background: {COLORS['panel_alt']};
}}
QCheckBox::indicator:checked {{
    background: {COLORS['accent']};
    border-color: {COLORS['accent']};
}}
QToolTip {{
    background-color: {COLORS['panel']};
    color: {COLORS['text']};
    border: 1px solid {COLORS['border']};
}}
QStatusBar {{
    background: {COLORS['panel_alt']};
    color: {COLORS['muted']};
}}
"""

# ---------------------------------------------------------------------------
# 浅色主题（与 WebView2 主界面同一套设计变量）
#
# 说明：旧深色 COLORS / QSS 保持不变，PyQt5 版仍使用深色主题；这里新增浅色常量，
# 供需要浅色外观的窗口 / 对话框按需引用，避免改深色常量把旧界面配色打乱。
# 设计规范：主背景 #FFFFFF、分区 #F5F6F8、主色 #4F46E5、圆角 12px、
# 1px 浅灰描边、系统字体 "Microsoft YaHei UI" / "Segoe UI"。
# ---------------------------------------------------------------------------
LIGHT_COLORS = {
    "bg": "#FFFFFF",
    "panel": "#FFFFFF",
    "panel_alt": "#F5F6F8",
    "panel_soft": "#F9FAFB",
    "border": "#E7E9EE",
    "border_strong": "#D7DAE2",
    "text": "#14161A",
    "text_secondary": "#475467",
    "muted": "#667085",
    "faint": "#98A1B0",
    "accent": "#4F46E5",
    "accent_hover": "#4338CA",
    "accent_soft": "#EEF0FF",
    "danger": "#B42318",
    "danger_soft": "#FEF3F2",
    "warn": "#B54708",
    "warn_soft": "#FFFAEB",
    "ok": "#067647",
    "ok_soft": "#ECFDF3",
    "malicious": "#B42318",
    "suspicious": "#B54708",
    "clean": "#067647",
    "error": "#667085",
}

LIGHT_VERDICT_COLORS = {
    "malicious": LIGHT_COLORS["malicious"],
    "suspicious": LIGHT_COLORS["suspicious"],
    "clean": LIGHT_COLORS["clean"],
    "error": LIGHT_COLORS["error"],
}

LIGHT_QSS = f"""
* {{
    font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif;
    font-size: 13px;
}}
QMainWindow, QDialog {{
    background-color: {LIGHT_COLORS['bg']};
}}
QWidget {{
    color: {LIGHT_COLORS['text']};
    background-color: transparent;
}}
QWidget#Sidebar {{
    background-color: {LIGHT_COLORS['panel_alt']};
    border-right: 1px solid {LIGHT_COLORS['border']};
}}
QWidget#Card {{
    background-color: {LIGHT_COLORS['panel']};
    border: 1px solid {LIGHT_COLORS['border']};
    border-radius: 12px;
}}
QLabel#Title {{
    font-size: 20px;
    font-weight: 600;
    color: {LIGHT_COLORS['text']};
}}
QLabel#Subtitle {{
    color: {LIGHT_COLORS['muted']};
}}
QLabel#CardTitle {{
    font-size: 14px;
    font-weight: 600;
    color: {LIGHT_COLORS['text']};
}}

/* 侧边导航 */
QPushButton#NavButton {{
    text-align: left;
    padding: 10px 14px;
    border: none;
    border-radius: 9px;
    color: {LIGHT_COLORS['muted']};
    background: transparent;
}}
QPushButton#NavButton:hover {{
    background: {LIGHT_COLORS['panel_soft']};
    color: {LIGHT_COLORS['text']};
}}
QPushButton#NavButton:checked {{
    background: {LIGHT_COLORS['accent_soft']};
    color: {LIGHT_COLORS['accent']};
    font-weight: 600;
}}

/* 普通按钮 */
QPushButton {{
    background-color: {LIGHT_COLORS['panel']};
    border: 1px solid {LIGHT_COLORS['border_strong']};
    border-radius: 9px;
    padding: 6px 14px;
    color: {LIGHT_COLORS['text_secondary']};
}}
QPushButton:hover {{
    background-color: {LIGHT_COLORS['panel_soft']};
    border-color: {LIGHT_COLORS['accent']};
    color: {LIGHT_COLORS['accent']};
}}
QPushButton:pressed {{
    background-color: {LIGHT_COLORS['accent_soft']};
}}
QPushButton:disabled {{
    color: {LIGHT_COLORS['faint']};
    border-color: {LIGHT_COLORS['border']};
}}
QPushButton#Primary {{
    background-color: {LIGHT_COLORS['accent']};
    border: 1px solid {LIGHT_COLORS['accent']};
    color: white;
    font-weight: 600;
}}
QPushButton#Primary:hover {{
    background-color: {LIGHT_COLORS['accent_hover']};
}}
QPushButton#Danger {{
    border-color: #F4CFCB;
    color: {LIGHT_COLORS['danger']};
}}
QPushButton#Danger:hover {{
    background-color: {LIGHT_COLORS['danger_soft']};
}}

/* 输入框 */
QLineEdit, QComboBox, QSpinBox {{
    background-color: {LIGHT_COLORS['panel']};
    border: 1px solid {LIGHT_COLORS['border_strong']};
    border-radius: 8px;
    padding: 5px 9px;
    selection-background-color: {LIGHT_COLORS['accent']};
}}
QLineEdit:focus, QComboBox:focus {{
    border-color: {LIGHT_COLORS['accent']};
}}

/* 表格 */
QTableWidget {{
    background-color: {LIGHT_COLORS['panel']};
    alternate-background-color: {LIGHT_COLORS['panel_soft']};
    border: 1px solid {LIGHT_COLORS['border']};
    border-radius: 10px;
    gridline-color: {LIGHT_COLORS['border']};
    selection-background-color: rgba(79, 70, 229, 0.12);
    selection-color: {LIGHT_COLORS['text']};
}}
QTableWidget::item {{
    padding: 5px 7px;
}}
QHeaderView::section {{
    background-color: {LIGHT_COLORS['panel_soft']};
    color: {LIGHT_COLORS['muted']};
    border: none;
    border-bottom: 1px solid {LIGHT_COLORS['border']};
    padding: 7px;
    font-weight: 600;
}}
QTableCornerButton::section {{
    background-color: {LIGHT_COLORS['panel_soft']};
    border: none;
}}

/* 进度条 */
QProgressBar {{
    background-color: {LIGHT_COLORS['panel_alt']};
    border: 1px solid {LIGHT_COLORS['border']};
    border-radius: 6px;
    text-align: center;
    height: 18px;
    color: {LIGHT_COLORS['text_secondary']};
}}
QProgressBar::chunk {{
    background-color: {LIGHT_COLORS['accent']};
    border-radius: 5px;
}}

/* 文本区 */
QTextBrowser, QTextEdit, QPlainTextEdit {{
    background-color: {LIGHT_COLORS['panel_soft']};
    border: 1px solid {LIGHT_COLORS['border']};
    border-radius: 10px;
    padding: 8px;
    color: {LIGHT_COLORS['text_secondary']};
}}

/* 列表 */
QListWidget {{
    background-color: {LIGHT_COLORS['panel']};
    border: 1px solid {LIGHT_COLORS['border']};
    border-radius: 10px;
}}
QListWidget::item:selected {{
    background-color: rgba(79, 70, 229, 0.12);
    color: {LIGHT_COLORS['text']};
}}

/* 滚动条 */
QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{
    background: #D9DEE7;
    border-radius: 5px;
    min-height: 30px;
}}
QScrollBar::handle:vertical:hover {{
    background: #C7CDD8;
}}
QScrollBar::add-line, QScrollBar::sub-line {{
    height: 0;
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 10px;
    margin: 2px;
}}
QScrollBar::handle:horizontal {{
    background: #D9DEE7;
    border-radius: 5px;
    min-width: 30px;
}}

/* 分组框 / 分割条 */
QGroupBox {{
    border: 1px solid {LIGHT_COLORS['border']};
    border-radius: 10px;
    margin-top: 10px;
    padding-top: 8px;
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    left: 10px;
    color: {LIGHT_COLORS['muted']};
}}
QSplitter::handle {{
    background: {LIGHT_COLORS['border']};
}}
QCheckBox::indicator {{
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid {LIGHT_COLORS['border_strong']};
    background: {LIGHT_COLORS['panel']};
}}
QCheckBox::indicator:checked {{
    background: {LIGHT_COLORS['accent']};
    border-color: {LIGHT_COLORS['accent']};
}}
QToolTip {{
    background-color: #16181D;
    color: #FFFFFF;
    border: none;
    padding: 5px 8px;
}}
QStatusBar {{
    background: {LIGHT_COLORS['panel_soft']};
    color: {LIGHT_COLORS['muted']};
}}
"""
