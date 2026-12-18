"""DreamAV R0 user-mode bridge.

This package only talks to the optional DreamAVKernel.sys control device. It
does not load, sign, or silently enable the driver. If the device is absent,
``probe()`` reports that honestly instead of pretending kernel protection is on.
"""

from .client import (
    DEFAULT_DEVICE,
    R0Client,
    R0Error,
    current_user_sid,
    dos_to_native_path,
    native_registry_path,
)
from .filter_client import FilterClient, FilterError, native_to_dos_path, probe_filter

__all__ = [
    "DEFAULT_DEVICE",
    "FilterClient",
    "FilterError",
    "R0Client",
    "R0Error",
    "current_user_sid",
    "dos_to_native_path",
    "native_registry_path",
    "native_to_dos_path",
    "probe_filter",
]
