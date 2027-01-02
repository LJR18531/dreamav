"""漏洞驱动拦截（BYOVD）：把驱动白/黑名单同步给 R0 注册表回调。

为什么在注册表回调里拦
----------------------
攻击者用易受攻击的签名驱动做提权（BYOVD）时，标准路径是：
1. 把 `.sys` 释放到用户可写目录；
2. `sc create` 或直接写 `HKLM\\SYSTEM\\CurrentControlSet\\Services\\<name>`
   的 `ImagePath`；
3. `NtLoadDriver` 加载。
`PsSetLoadImageNotifyRoutine` 只能看到“已经加载”的映像，来不及拒绝。因此
DreamAVKernel 0.13.11 在 `RegNtPreSetValueKey` 的 `ImagePath` 写入处直接
返回 `STATUS_ACCESS_DENIED`，驱动加载器拿不到路径，映像不会进入内核。

策略
----
- 名单内 basename（已知易受攻击驱动）→ 拒绝；
- `ImagePath` 指向 `System32\\drivers` / `DriverStore` 之外的绝对路径
  （Temp/AppData/下载目录等）→ 拒绝；
- 例外名单 basename → 放行（给企业合法驱动/测试用）；
- 裸文件名（只写 `foo.sys`）由内核在 drivers 目录解析，按名单判断；
- 策略独立于全局 monitor/block 模式，开启驱动拦截不会顺带打开其它阻断。

名单维护
--------
内置名单是已知 BYOVD 样本的基名（不依赖联网）。更新时可以调用
``VulnerableDriverGuard.set_lists()`` 再 ``apply()``；也可通过配置
``vulnerable_driver_extra`` / ``vulnerable_driver_allow`` 追加。
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "BUILTIN_BLOCKED_DRIVERS",
    "DEFAULT_ALLOWED_DRIVERS",
    "VulnerableDriverGuard",
]

# 已知被恶意软件滥用做 BYOVD 的驱动文件基名（小写比较）。
BUILTIN_BLOCKED_DRIVERS: tuple[str, ...] = (
    "dbutil_2_3.sys",      # Dell BIOS utility
    "gdrv.sys",            # Gigabyte
    "rtcore64.sys",        # MSI Afterburner
    "iqvw64e.sys",         # Intel Network Adapter Diagnostic
    "ene.sys",             # ASUS Aura
    "asio.sys",            # ASUS
    "asupio.sys",          # ASUS
    "winring0.sys",        # OpenLibSys
    "winring0x64.sys",     # OpenLibSys
    "winio.sys",
    "winio32.sys",
    "winio64.sys",
    "speedfan.sys",
    "msio64.sys",
    "msio32.sys",
    "cpuz141.sys",
    "cpuz149.sys",
    "cpuz_x32.sys",
    "cpuz_x64.sys",
    "gmer64.sys",
    "mhyprot2.sys",        # Genshin anti-cheat
    "mhyprot3.sys",
    "nvflash.sys",
    "ntiolib.sys",
    "physmem.sys",
    "inpoutx64.sys",
    "inpout32.sys",
    "dlportio.sys",
    "hwinterface.sys",
    "appid.sys",           # AppID driver (CVE-2024-...)
    "lha.sys",
    "amdppm.sys",          # 曾用于 MSI 竞态
    "mtkwecx.sys",
    "stdcdrv.sys",
    "nvpciflt.sys",
)

# 默认例外：这里保持为空，由管理员按企业环境追加。
DEFAULT_ALLOWED_DRIVERS: tuple[str, ...] = ()


@dataclass
class VulnerableDriverGuard:
    """把驱动拦截策略同步到 DreamAVKernel 0.13.12+。"""

    client: Any = None
    enabled: bool = True
    block_names: tuple[str, ...] = field(default_factory=lambda: tuple(BUILTIN_BLOCKED_DRIVERS))
    allow_names: tuple[str, ...] = field(default_factory=lambda: tuple(DEFAULT_ALLOWED_DRIVERS))
    hashes: tuple[bytes, ...] = ()
    error: str = ""

    def _client(self) -> Any:
        if self.client is None:
            from ..r0.client import R0Client

            self.client = R0Client().open()
        return self.client

    def apply(self) -> dict[str, Any]:
        """下发当前策略；返回驱动侧状态（失败时保留 error，不抛出）。"""
        try:
            client = self._client()
            status = client.set_driver_policy(
                list(self.block_names), list(self.allow_names), self.enabled)
            hash_error = ""
            try:
                if self.hashes:
                    status = client.set_driver_hashes(list(self.hashes))
                else:
                    status = client.clear_driver_hashes()
            except Exception as exc:  # noqa: BLE001 - 旧驱动不支持哈希时只报告
                hash_error = f"{type(exc).__name__}: {exc}"
            self.error = hash_error
            return {"ok": not hash_error, "hash_error": hash_error, **status}
        except Exception as exc:  # noqa: BLE001 - 驱动不可用时只报告
            self.error = f"{type(exc).__name__}: {exc}"
            return {"ok": False, "error": self.error, "enabled": False}

    def set_lists(self, block_names: Iterable[str] | None = None,
                  allow_names: Iterable[str] | None = None) -> None:
        if block_names is not None:
            self.block_names = tuple(str(item).strip().lower()
                                     for item in block_names if str(item).strip())
        if allow_names is not None:
            self.allow_names = tuple(str(item).strip().lower()
                                     for item in allow_names if str(item).strip())

    def set_hashes(self, hashes: Iterable[bytes]) -> dict[str, Any]:
        self.hashes = tuple(bytes(item) for item in (hashes or ()))
        return self.apply()

    def set_allow(self, allow_names: Iterable[str]) -> dict[str, Any]:
        self.set_lists(allow_names=allow_names)
        return self.apply()

    def status(self) -> dict[str, Any]:
        base = {
            "supported": False,
            "enabled": bool(self.enabled),
            "block_count": len(self.block_names),
            "allow_count": len(self.allow_names),
            "requested_hashes": len(self.hashes),
            "error": self.error,
        }
        try:
            client = self._client()
            status = client.driver_policy()
            return {**base, "supported": True, **status, "error": ""}
        except Exception as exc:  # noqa: BLE001
            return {**base, "error": f"{type(exc).__name__}: {exc}"}

    def clear(self) -> dict[str, Any]:
        """关闭策略（驱动继续运行，但不再拦截）。"""
        self.enabled = False
        return self.apply()
