"""打印某 PE 的导入描述符原始字段，用于排查 RVA 映射差异。"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pefile


def main() -> int:
    path = Path(sys.argv[1])
    data = path.read_bytes()
    pe = pefile.PE(data=data, fast_load=True)
    oh = pe.OPTIONAL_HEADER
    is64 = int(oh.Magic) == 0x20B
    import_dir = oh.DATA_DIRECTORY[1]
    off = pe.get_offset_from_rva(import_dir.VirtualAddress)
    print(f"文件 {path.name} is64={is64} import_dir rva=0x{import_dir.VirtualAddress:x} size={import_dir.Size} off=0x{off:x}")

    cursor = off
    for i in range(64):
        raw = data[cursor : cursor + 20]
        if len(raw) < 20:
            break
        oft, ts, fwd, name_rva, ft = (
            int.from_bytes(raw[0:4], "little"),
            int.from_bytes(raw[4:8], "little"),
            int.from_bytes(raw[8:12], "little"),
            int.from_bytes(raw[12:16], "little"),
            int.from_bytes(raw[16:20], "little"),
        )
        if oft == 0 and name_rva == 0 and ft == 0:
            print("  <结束>")
            break
        name_off = pe.get_offset_from_rva(name_rva) if name_rva else None
        name = data[name_off : data.find(b"\x00", name_off, name_off + 128)].decode("latin-1", "ignore") if name_off else "?"
        thunk = oft or ft
        try:
            thunk_off = pe.get_offset_from_rva(thunk) if thunk else None
        except Exception as exc:
            thunk_off = f"ERR({exc})"
        first = None
        if isinstance(thunk_off, int):
            first = int.from_bytes(data[thunk_off : thunk_off + (8 if is64 else 4)], "little")
        print(f"  [{i}] {name:24s} OFT=0x{oft:08x} FT=0x{ft:08x} thunk_off={thunk_off} first={first if first is None else hex(first)}")
        cursor += 20
    pe.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
