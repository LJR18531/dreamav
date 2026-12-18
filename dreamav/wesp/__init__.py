"""WESP (Windows Endpoint Security Platform) 接入层。

本包只做用户态 espclient.dll 动态绑定；不包含、不替换 wesp.sys。
"""

from .probe import probe
from .api import WespApi, WespError

__all__ = ["probe", "WespApi", "WespError"]
