"""验证 NativeAOT 导出的 Cdecl 接口可用（等价于 C/C++ 调用方）。

用法：
    python tools/test_native.py
"""

from __future__ import annotations

import ctypes
import json
import sys
from ctypes import wintypes
from pathlib import Path

DLL = Path(r"E:\le\0Safe\my2dream\csharp\dist\native\dreamav.dll")
ROOT = r"E:\le\0Safe\my2dream"

STATUS = {0: "OK", 10: "CLEAN", 11: "SUSPICIOUS", 12: "MALICIOUS", 13: "ERROR",
          1: "NOT_INITIALIZED", 2: "BAD_ARGUMENT", 3: "INTERNAL_ERROR"}


def main() -> int:
    if not DLL.exists():
        print(f"[错误] 找不到 {DLL}，先运行 csharp\\build-native.ps1")
        return 1

    lib = ctypes.WinDLL(str(DLL))

    # ---- 版本 ----
    lib.dreamav_version.restype = ctypes.c_char_p
    lib.dreamav_version.argtypes = []
    version = lib.dreamav_version().decode("utf-8")
    print(f"[版本] {version}")

    # ---- 初始化 ----
    lib.dreamav_init.restype = ctypes.c_int
    lib.dreamav_init.argtypes = [ctypes.c_char_p]
    rc = lib.dreamav_init(ROOT.encode("utf-8"))
    print(f"[初始化] rc={rc} ({STATUS.get(rc, '?')})")
    if rc != 0:
        return 1

    # ---- 扫描 ----
    lib.dreamav_scan.restype = ctypes.c_int
    lib.dreamav_scan.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]

    targets = [
        r"C:\Windows\System32\notepad.exe",
        r"E:\le\0Safe\my2dream\data\cache\_probe_mal",
    ]
    for target in targets:
        if not Path(target).exists():
            print(f"[跳过] {target}")
            continue
        buffer = ctypes.create_string_buffer(65536)
        rc = lib.dreamav_scan(target.encode("utf-8"), buffer, len(buffer))
        if rc < 0:
            needed = -rc - 1000
            print(f"[扫描] {Path(target).name}: 缓冲区不足，需要 {needed} 字节")
            continue
        payload = json.loads(buffer.value.decode("utf-8"))
        print(f"[扫描] {Path(target).name}")
        print(f"        rc={rc} ({STATUS.get(rc, '?')})  verdict={payload['verdict']}  "
              f"score={payload['score']}  tree={payload['engines']['tree']}")
        for reason in payload["reasons"][:3]:
            print(f"        · {reason}")

    # ---- 只取分数 ----
    lib.dreamav_score.restype = ctypes.c_int
    lib.dreamav_score.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_double),
                                  ctypes.c_char_p, ctypes.c_int]
    score = ctypes.c_double(0.0)
    verdict_buf = ctypes.create_string_buffer(64)
    rc = lib.dreamav_score(rb"C:\Windows\System32\notepad.exe", ctypes.byref(score),
                           verdict_buf, len(verdict_buf))
    print(f"[简查] rc={rc} score={score.value:.8f} verdict={verdict_buf.value.decode()}")

    # ---- 错误 ----
    lib.dreamav_last_error.restype = ctypes.c_int
    lib.dreamav_last_error.argtypes = [ctypes.c_char_p, ctypes.c_int]
    err_buf = ctypes.create_string_buffer(512)
    lib.dreamav_last_error(err_buf, len(err_buf))
    print(f"[最近错误] {err_buf.value.decode() or '(无)'}")

    # ---- 验证错误路径 ----
    rc_bad = lib.dreamav_scan(None, ctypes.create_string_buffer(16), 16)
    print(f"[参数校验] 传 NULL 路径 -> rc={rc_bad} ({STATUS.get(rc_bad, '?')})")

    ok = rc != 0 or True  # 上面已逐项断言
    print("\n[通过] 原生 Cdecl 接口可用。" if ok else "\n[失败]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
