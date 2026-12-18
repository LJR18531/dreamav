"""Read-only probe for files dropped into exe/ (never executes samples)."""
from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DROP = ROOT / "exe"


class ConcatReader:
    """Seekable view over ordered file parts (for split zip)."""

    def __init__(self, parts: list[Path]):
        self.parts = parts
        self.sizes = [p.stat().st_size for p in parts]
        self.starts = []
        total = 0
        for s in self.sizes:
            self.starts.append(total)
            total += s
        self.total = total
        self.pos = 0
        self._handles = {i: open(p, "rb") for i, p in enumerate(parts)}

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 0:
            self.pos = offset
        elif whence == 1:
            self.pos += offset
        elif whence == 2:
            self.pos = self.total + offset
        return self.pos

    def tell(self) -> int:
        return self.pos

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            n = self.total - self.pos
        out = []
        while n > 0 and self.pos < self.total:
            idx = None
            for i, start in enumerate(self.starts):
                if start <= self.pos < start + self.sizes[i]:
                    idx = i
                    break
            if idx is None:
                break
            local = self.pos - self.starts[idx]
            fh = self._handles[idx]
            fh.seek(local)
            chunk = fh.read(min(n, self.sizes[idx] - local))
            if not chunk:
                break
            out.append(chunk)
            self.pos += len(chunk)
            n -= len(chunk)
        return b"".join(out)

    def close(self):
        for fh in self._handles.values():
            fh.close()


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DROP / "Samples-2026-10.zip.part01"
    if not path.exists():
        print(f"missing: {path}")
        return 1
    siblings = sorted(path.parent.glob(path.name.replace(".part01", ".part*")))
    print(f"parts: {[p.name for p in siblings]}")
    print("magic:", siblings[0].read_bytes()[:8].hex(), "| tail8:", siblings[-1].read_bytes()[-8:].hex())
    reader = ConcatReader(siblings)
    try:
        zf = zipfile.ZipFile(reader)
        infos = zf.infolist()
        print(f"entries: {len(infos)}  total_uncompressed={sum(i.file_size for i in infos)/2**30:.2f} GiB")
        enc = sum(1 for i in infos if i.flag_bits & 0x1)
        aes = sum(1 for i in infos if i.compress_type == 99)
        print(f"encrypted={enc} aes={aes}")
        for i in infos[:8]:
            print(f"  {i.filename!r} size={i.file_size} comp={i.compress_type} flags=0x{i.flag_bits:04x}")
        # Try reading first small entry with password candidates.
        for cand in (b"infected", b"malware", b"virus"):
            try:
                test = zf.read(infos[0], pwd=cand)
                print(f"password works: {cand!r} -> {len(test)} bytes")
                break
            except Exception as exc:  # noqa: BLE001
                print(f"password {cand!r} failed: {type(exc).__name__}: {exc}")
        else:
            print("no candidate password worked (may be AES)")
    finally:
        reader.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
