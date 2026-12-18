"""Enzyme 第 1 层（容器解析）自检：ZIP / 7z / CAB。

用真实容器格式构造带内层 PE 的宿主文件，验证能被拆出来。
CAB 用系统自带 makecab.exe 生成，解包用 expand.exe。
"""

from __future__ import annotations

import io
import subprocess
import sys
import zipfile
from pathlib import Path

# 自检输出里有 ✓/⚠：中文 Windows 控制台默认 GBK，直接 print 会 UnicodeEncodeError
# 把自检本身打挂（不是脱壳失败）。这里强制 UTF-8 并容错。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.packers.enzyme import find_embedded_containers

WORK = Path(r"E:\le\0Safe\my2dream\data\cache\_container_test")
PAYLOAD = b"MZ" + b"\x90" * 999 + b"PAYLOAD_MARKER"


def make_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("inner.exe", PAYLOAD)
        zf.writestr("readme.txt", b"hi")
    return b"JUNK" * 256 + buf.getvalue()


def make_7z() -> bytes:
    import py7zr

    WORK.mkdir(parents=True, exist_ok=True)
    source = WORK / "inner.exe"
    source.write_bytes(PAYLOAD)
    archive = WORK / "inner.7z"
    with py7zr.SevenZipFile(archive, "w") as z:
        z.write(source, "inner.exe")
    return b"JUNK" * 256 + archive.read_bytes()


def make_cab() -> bytes:
    WORK.mkdir(parents=True, exist_ok=True)
    source = WORK / "inner.exe"
    source.write_bytes(PAYLOAD)
    cab = WORK / "inner.cab"
    makecab = Path(r"C:\Windows\System32\makecab.exe")
    if not makecab.exists():
        return b""
    subprocess.run([str(makecab), "/D", "CompressionType=LZX", str(source), str(cab)],
                   capture_output=True, timeout=60, check=False)
    return b"JUNK" * 256 + cab.read_bytes() if cab.exists() else b""


def check(name: str, blob: bytes, expect_prefix: str, failures: list[int]) -> None:
    if not blob:
        print(f"[{name}] 跳过（无法生成样本）")
        return
    found = find_embedded_containers(blob, max_entries=4, temp_dir=WORK / "tmp")
    real = [(n, len(d)) for n, d in found if n.startswith(expect_prefix) and d]
    print(f"[{name}] 提取到 {len(real)} 个条目: {real[:3]}")
    if not real:
        print(f"   ✗ 未从 {expect_prefix} 容器中提取到内容")
        failures.append(1)
        return
    ok = any(PAYLOAD[:2] == d[:2] and b"PAYLOAD_MARKER" in d for _, d in found if d)
    print(f"   {'✓ 内层 PE 内容正确' if ok else '⚠ 内容与预期不符'}")
    if not ok:
        failures.append(1)


def main() -> int:
    failures: list[int] = []
    check("ZIP", make_zip(), "zip:", failures)
    check("7z", make_7z(), "7z:", failures)
    check("CAB", make_cab(), "cab:", failures)

    # 清理
    for item in WORK.glob("*") if WORK.exists() else []:
        try:
            if item.is_file():
                item.unlink()
        except OSError:
            pass
    print("\n[结果]", "全部通过" if not failures else f"{len(failures)} 项失败")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
