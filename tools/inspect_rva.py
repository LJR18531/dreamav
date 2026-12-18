"""查看某个 RVA 对应的文件偏移与字节内容，排查导入名读取失败。"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pefile

path = Path(sys.argv[1])
data = path.read_bytes()
pe = pefile.PE(data=data, fast_load=True)
print("节区表:")
for s in pe.sections:
    print(f"  {s.Name!r:12s} VA=0x{s.VirtualAddress:08x} VS=0x{s.Misc_VirtualSize:08x} "
          f"RAW=0x{s.SizeOfRawData:08x} PTR=0x{s.PointerToRawData:08x}")
print(f"SizeOfHeaders=0x{pe.OPTIONAL_HEADER.SizeOfHeaders:x} 文件长度={len(data)}")

for rva in (0x11467, 0x1147C, 0x11498):
    try:
        off = pe.get_offset_from_rva(rva)
    except Exception as exc:
        off = f"ERR {exc}"
    print(f"\nRVA 0x{rva:x} -> pefile off={off}")
    if isinstance(off, int) and 0 <= off < len(data):
        print("  bytes:", data[off : off + 40])
        name = data[off + 2 : data.find(b"\x00", off + 2, off + 80)]
        print("  hint+name:", name)
pe.close()
