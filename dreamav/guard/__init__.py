"""DreamAV 主动防御（R3 / 用户态）完整实现。

对外入口：

- :class:`dreamav.guard.core.Guard`：启动/停止、状态、事件、规则、询问。
- :func:`default_dirs`：默认文件监控目录。
- :func:`parse_autostart_command`：自启动命令行解析（兼容旧接口）。

能力边界见 ``docs/ACTIVE_DEFENSE.md``：这是用户态「观察 + 事后处置」，不是内核
过滤驱动，做不到打开前拦截。界面与文档都按 R3 标注。
"""

from __future__ import annotations

from ..config import DATA_DIR
from .api_defense import DEFAULT_API_DEFENSE_POLICY, ApiDefenseManager
from .core import STARTUP_DIRS, Guard, default_dirs
from .protect import parse_autostart_command

__all__ = [
           "DATA_DIR",
           "DEFAULT_API_DEFENSE_POLICY",
           "STARTUP_DIRS",
           "ApiDefenseManager",
           "Guard",
           "default_dirs",
           "parse_autostart_command",
]
