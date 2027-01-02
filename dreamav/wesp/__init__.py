"""WESP (Windows Endpoint Security Platform) 接入层。

本包只做用户态 espclient.dll 动态绑定；不包含、不替换 wesp.sys。
"""

from .api import WespApi, WespError
from .probe import probe

__all__ = ["WespApi", "WespError", "probe"]
