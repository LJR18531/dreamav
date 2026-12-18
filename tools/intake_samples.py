"""样本入库（只读源文件、只在内存解压、绝不执行任何样本）。

用户把下载好的包丢进 ``exe/``（工作区内）后运行本工具：
  * 按**文件内容**识别类型（不依赖扩展名）：PE、zip、7z、rar、文本、不完整下载；
  * 分卷 zip（``*.zip.part01`` + ``part02`` ...）用 ConcatReader 流式拼接，不额外落盘；
  * Live-Malware-DB 的嵌套包（外层 zip → 每个样本一个 AES 加密 zip + json）
    用 pyzipper 在内存解密，只把通过 PE 校验的二进制写到语料目录；
  * 普通 zip/7z 递归一层取 PE（Sysinternals、Notepad++ 这类白文件同样按 PE 校验）；
  * 单个 PE 文件直接收；
  * sha256 与现有全部 corpus manifest 去重；
  * 写 ``data/corpus/manifest_incoming_mal.csv`` / ``manifest_incoming_benign.csv``
    和 ``data/reports/intake_*.json``。

安全纪律：
  * 本文件没有 subprocess / os.startfile / ShellExecute 调用；
  * 只读取字节、只做 PE 头校验、只在工作区 data/raw 下写文件；
  * 不把样本复制到 exe/ 之外的非工作区路径。

用法：
  python tools/intake_samples.py --drop exe            # 全量入库
  python tools/intake_samples.py --drop exe --dry-run  # 只看统计
  python tools/intake_samples.py --drop exe --only Samples-2026-10
"""
from __future__ import annotations

import argparse
import bisect
import csv
import hashlib
import io
import json
import os
import re
import shutil
import struct
import sys
import tarfile
import time
import zipfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DROP = ROOT / "exe"
RAW = ROOT / "data" / "raw"
CORPUS = ROOT / "data" / "corpus"
REPORTS = ROOT / "data" / "reports"
MAL_DIR = RAW / "incoming_mal"
BEN_DIR = RAW / "incoming_benign"
MAL_MANIFEST = CORPUS / "manifest_incoming_mal.csv"
BEN_MANIFEST = CORPUS / "manifest_incoming_benign.csv"

MZ = b"MZ"
PE = b"PE\x00\x00"
ZIP_MAGIC = b"PK\x03\x04"
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"
RAR_MAGIC = b"Rar!\x1a\x07"
PASSWORDS = (b"infected", b"malware", b"virus", b"thezoo")
MIN_BYTES = 4096
MAX_SINGLE = 48 * 1024 * 1024
MAX_NESTED = 64 * 1024 * 1024
MAX_MEMBERS = 8

MANIFEST_FIELDS = ["sha256", "label", "size", "family", "kind", "locator"]
BAD_CHARS = re.compile(r'[\\/:*?"<>|\r\n\t]+')


# ---------------------------------------------------------------- 基础工具
class ConcatReader:
    """把按序分卷拼成一个可随机读的二进制流（不落盘）。"""

    def __init__(self, parts: list[Path]):
        self.parts = list(parts)
        self.sizes = [p.stat().st_size for p in self.parts]
        self.starts: list[int] = []
        total = 0
        for size in self.sizes:
            self.starts.append(total)
            total += size
        self.total = total
        self.pos = 0
        self._handles = {i: p.open("rb") for i, p in enumerate(self.parts)}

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
        if n is None or n < 0:
            n = self.total - self.pos
        out: list[bytes] = []
        while n > 0 and self.pos < self.total:
            idx = bisect.bisect_right(self.starts, self.pos) - 1
            if idx < 0:
                break
            local = self.pos - self.starts[idx]
            remaining = self.sizes[idx] - local
            if remaining <= 0:
                self.pos = self.starts[idx] + self.sizes[idx]
                continue
            handle = self._handles[idx]
            handle.seek(local)
            chunk = handle.read(min(n, remaining))
            if not chunk:
                break
            out.append(chunk)
            self.pos += len(chunk)
            n -= len(chunk)
        return b"".join(out)

    def close(self) -> None:
        for handle in self._handles.values():
            try:
                handle.close()
            except OSError:
                pass


def log(message: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {message}", flush=True)


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def valid_pe(blob: bytes) -> bool:
    """MZ + 合法 e_lfanew 指向 PE\\0\\0 + PE32/PE32+ 头。不执行。"""
    if len(blob) < MIN_BYTES or blob[:2] != MZ:
        return False
    try:
        offset = struct.unpack("<I", blob[0x3C:0x40])[0]
    except struct.error:
        return False
    if not (0x40 <= offset <= 0x400 and offset + 0x18 <= len(blob)):
        return False
    if blob[offset : offset + 4] != PE:
        return False
    magic = struct.unpack("<H", blob[offset + 0x18 : offset + 0x1A])[0]
    return magic in (0x10B, 0x20B)


def magic_of(data: bytes) -> str:
    if data[:2] == MZ:
        return "pe"
    if data[:4] == ZIP_MAGIC:
        return "zip"
    if data[:6] == SEVENZ_MAGIC:
        return "7z"
    if data[:6] == RAR_MAGIC:
        return "rar"
    return "other"


def sanitize(name: str, fallback: str = "sample") -> str:
    cleaned = BAD_CHARS.sub("_", name).strip(" .")
    return cleaned or fallback


def safe_stem(name: str) -> tuple[str, str]:
    """返回 (主名, 扩展名)，扩展名只保留 1-10 个字母数字。"""
    p = Path(name.replace("\\", "/").split("/")[-1])
    suffix = p.suffix if re.fullmatch(r"\.[A-Za-z0-9]{1,10}", p.suffix or "") else ""
    stem = p.stem if suffix else p.name
    return sanitize(stem)[:80], suffix.lower()


def load_known_hashes() -> set[str]:
    known: set[str] = set()
    for path in sorted(CORPUS.glob("manifest*.csv")):
        try:
            with path.open(newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    value = (row.get("sha256") or "").strip().lower()
                    if len(value) == 64:
                        known.add(value)
        except OSError:
            continue
    return known


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_sidecar_hashes(parts: list[Path]) -> dict[str, str]:
    first = parts[0].name
    stem = re.sub(r"\.(?:part0*\d+|\d{3,})$", "", first)
    sidecar = parts[0].parent / (stem + ".sha256")
    if not sidecar.exists():
        return {}
    out: dict[str, str] = {}
    for line in sidecar.read_text(encoding="utf-8", errors="ignore").splitlines():
        bits = line.split()
        if len(bits) >= 2 and len(bits[0]) == 64:
            out[bits[-1].lstrip("*")] = bits[0].lower()
    return out


def volume_index(name: str, base: str) -> int | None:
    suffix = name[len(base) + 1 :] if name.startswith(base + ".") else ""
    match = re.fullmatch(r"part0*(\d+)", suffix) or re.fullmatch(r"(\d{3,})", suffix)
    return int(match.group(1)) if match else None


# ---------------------------------------------------------------- 收集器
class DirArchive:
    """把解压后的目录包装成 zipfile 风格，复用 Live-Malware 的 ingest 逻辑。"""

    def __init__(self, root: Path, names: list[str]):
        self.root = root
        self._names = names

    def namelist(self) -> list[str]:
        return self._names

    def read(self, name: str) -> bytes:
        return (self.root / name).read_bytes()


class Intake:
    def __init__(self, dry_run: bool = False) -> None:
        self.dry_run = dry_run
        self.known = load_known_hashes()
        self.rows: list[dict] = []
        self.stats: Counter = Counter()
        self.sources: dict[str, Counter] = {}
        self.families: Counter = Counter()
        self.errors: list[str] = []
        self.incomplete: list[str] = []

    # -- 写盘 --
    def save(self, blob: bytes, *, label: int, source: str, family: str, original: str) -> bool:
        digest = sha256_bytes(blob)
        if digest in self.known:
            self.stats["duplicate"] += 1
            return False
        size = len(blob)
        if not (MIN_BYTES <= size <= MAX_SINGLE):
            self.stats["oversize"] += 1
            return False
        self.known.add(digest)
        stem, suffix = safe_stem(original)
        directory = (MAL_DIR if label == 1 else BEN_DIR) / sanitize(source, "unknown")
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / f"{digest[:12]}_{stem}{suffix or '.bin'}"
        if target.exists():
            target = directory / f"{digest[:12]}_{stem}_{size:x}{suffix or '.bin'}"
        if not self.dry_run:
            target.write_bytes(blob)
        self.rows.append(
            {
                "sha256": digest,
                "label": label,
                "size": size,
                "family": sanitize(family, "unknown"),
                "kind": "file",
                "locator": str(target),
            }
        )
        tag = "mal" if label == 1 else "ben"
        bucket = self.sources.setdefault(source, Counter())
        bucket[f"{tag}_accepted"] += 1
        if label == 1:
            self.families[sanitize(family, "unknown")] += 1
        return True

    # -- 内存解包 --
    def _read_zip_member(self, zf, info) -> bytes | None:
        try:
            with zf.open(info.filename, "r") as fh:
                return fh.read()
        except RuntimeError:
            for password in PASSWORDS:
                try:
                    with zf.open(info.filename, "r", pwd=password) as fh:
                        return fh.read()
                except RuntimeError:
                    continue
        return None

    def expand(self, blob: bytes, *, label: int, source: str, family: str, original: str, depth: int) -> None:
        """把容器里能找到的 PE 都收下；depth 限制避免 zip 炸弹递归。"""
        kind = magic_of(blob)
        if kind == "pe" and valid_pe(blob):
            self.save(blob, label=label, source=source, family=family, original=original)
            return
        if depth <= 0:
            return
        if kind == "zip":
            try:
                import pyzipper

                zf = pyzipper.AESZipFile(io.BytesIO(blob))
            except Exception:
                try:
                    zf = zipfile.ZipFile(io.BytesIO(blob))
                except Exception as exc:  # noqa: BLE001
                    self.stats["bad_zip"] += 1
                    self.errors.append(f"{original}: {type(exc).__name__}")
                    return
            try:
                members = [i for i in zf.infolist() if not i.is_dir()][:40]
                for info in members:
                    if info.file_size < MIN_BYTES or info.file_size > MAX_SINGLE:
                        continue
                    try:
                        data = self._read_zip_member(zf, info)
                    except Exception as exc:  # noqa: BLE001 - 单个坏成员跳过，继续同包其余成员
                        self.stats["bad_inner_member"] += 1
                        if self.stats["bad_inner_member"] <= 5:
                            self.errors.append(f"{original}::{info.filename}: {type(exc).__name__}: {exc}")
                        continue
                    if not data or len(data) > MAX_SINGLE:
                        continue
                    self.expand(
                        data,
                        label=label,
                        source=source,
                        family=family,
                        original=f"{original}::{info.filename}",
                        depth=depth - 1,
                    )
            finally:
                try:
                    zf.close()
                except Exception:  # noqa: BLE001
                    pass
        elif kind == "7z":
            try:
                import py7zr

                with py7zr.SevenZipFile(io.BytesIO(blob)) as zf:
                    for name, bio in zf.readall().items():
                        data = bio.read() if hasattr(bio, "read") else bytes(bio)
                        self.expand(
                            data,
                            label=label,
                            source=source,
                            family=family,
                            original=f"{original}::{name}",
                            depth=depth - 1,
                        )
            except Exception as exc:  # noqa: BLE001
                self.stats["bad_7z"] += 1
                self.errors.append(f"{original}: {type(exc).__name__}")
        elif kind == "rar":
            self.stats["rar_unsupported"] += 1

    # -- 数据源 --
    def ingest_live_malware(self, zf: zipfile.ZipFile, source: str) -> None:
        names = set(zf.namelist())
        jsons = sorted(n for n in names if n.endswith(".json"))
        log(f"{source}: {len(jsons)} 个样本包（嵌套 AES zip）")
        meta_types: Counter = Counter()
        for index, entry in enumerate(jsons, 1):
            try:
                meta = json.loads(zf.read(entry))
            except Exception as exc:  # noqa: BLE001
                self.stats["bad_json"] += 1
                if self.stats["bad_json"] <= 3:
                    import traceback

                    self.errors.append(f"{entry}: {type(exc).__name__}: {exc}\n{traceback.format_exc()[:600]}")
                else:
                    self.errors.append(f"{entry}: {type(exc).__name__}: {exc}")
                continue
            meta_types[str(meta.get("file_type") or "?")] += 1
            inner_name = entry[:-5] + ".zip"
            if inner_name not in names:
                self.stats["missing_inner"] += 1
                continue
            try:
                inner_blob = zf.read(inner_name)
            except Exception as exc:  # noqa: BLE001
                self.stats["read_inner_failed"] += 1
                self.errors.append(f"{inner_name}: {type(exc).__name__}")
                continue
            if len(inner_blob) > MAX_NESTED:
                self.stats["inner_too_big"] += 1
                continue
            family = sanitize(str(meta.get("signature") or ""))
            if not family or family.lower() in {"unknown", "none", "nan"}:
                # 布局：Binaries/<日期>/<家族>/<引擎判定>/<sha>.json
                parts = [p for p in entry.split("/") if p]
                family = sanitize(parts[2] if len(parts) > 3 else "unknown")
            original = str(meta.get("file_name") or Path(inner_name).stem)
            try:
                self.expand(
                    inner_blob,
                    label=1,
                    source=source,
                    family=family,
                    original=original,
                    depth=2,
                )
            except Exception as exc:  # noqa: BLE001 - 单条样本坏包不能中断整月
                self.stats["expand_failed"] += 1
                if self.stats["expand_failed"] <= 5:
                    self.errors.append(f"{original}: {type(exc).__name__}: {exc}")
            if index % 250 == 0:
                log(f"  进度 {index}/{len(jsons)} 接受 {self.sources.get(source, Counter()).get('mal_accepted', 0)}")
        log(f"{source}: 文件类型 {meta_types.most_common(8)}")

    def ingest_zip(self, path: Path, label: int, source: str) -> None:
        try:
            zf = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, OSError) as exc:
            self.stats["bad_zip"] += 1
            self.errors.append(f"{path.name}: {type(exc).__name__}")
            return
        with zf:
            self.ingest_open_zip(zf, label, source)

    def ingest_open_zip(self, zf: zipfile.ZipFile, label: int, source: str) -> None:
        names = zf.namelist()
        if label == 1 and any(n.startswith("Binaries/") and n.endswith(".json") for n in names):
            self.ingest_live_malware(zf, source)
            return
        log(f"{source}: 普通压缩包 {len(names)} 条目")
        for info in zf.infolist():
            if info.is_dir() or info.file_size < MIN_BYTES or info.file_size > MAX_SINGLE:
                continue
            data = self._read_zip_member(zf, info)
            if not data:
                continue
            self.expand(
                data,
                label=label,
                source=source,
                family=source,
                original=info.filename,
                depth=2,
            )

    def ingest_7z(self, path: Path, label: int, source: str) -> None:
        try:
            import py7zr

            with py7zr.SevenZipFile(path) as zf:
                log(f"{source}: 7z 压缩包")
                for name, bio in zf.readall().items():
                    data = bio.read() if hasattr(bio, "read") else bytes(bio)
                    self.expand(data, label=label, source=source, family=source, original=name, depth=2)
        except Exception as exc:  # noqa: BLE001
            self.stats["bad_7z"] += 1
            self.errors.append(f"{path.name}: {type(exc).__name__}")

    def ingest_pe(self, path: Path, label: int, source: str) -> None:
        try:
            data = path.read_bytes()
        except OSError as exc:
            self.errors.append(f"{path.name}: {type(exc).__name__}")
            return
        if valid_pe(data):
            self.save(data, label=label, source=source, family=source, original=path.name)
        else:
            self.stats["pe_invalid"] += 1

    # -- 汇总 --
    def write_manifests(self) -> None:
        if self.dry_run:
            return
        for label, target in ((1, MAL_MANIFEST), (0, BEN_MANIFEST)):
            merged: dict[str, dict] = {}
            if target.exists():
                with target.open(newline="", encoding="utf-8") as fh:
                    for row in csv.DictReader(fh):
                        key = (row.get("sha256") or "").lower()
                        if len(key) == 64:
                            merged[key] = dict(row)
            for row in self.rows:
                if row["label"] == label:
                    merged[row["sha256"].lower()] = row
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("w", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=MANIFEST_FIELDS)
                writer.writeheader()
                writer.writerows(sorted(merged.values(), key=lambda r: r["locator"]))
            log(f"{target.name}: {len(merged)} 条")


def classify_label(name: str) -> tuple[int, str] | None:
    low = name.lower()
    white_hints = ("white", "benign", "goodware", "clean_", "白", "良性", "干净", "normal_")
    if any(h in low for h in white_hints):
        return 0, sanitize(Path(name).stem.split(".")[0])
    if "sysinternals" in low:
        return 0, "sysinternals"
    if "notepad" in low or low.startswith("npp"):
        return 0, "notepadpp"
    if "rufus" in low:
        return 0, "rufus"
    if low.startswith("7z") or "7zip" in low:
        return 0, "7zip"
    if "samples" in low or "malware" in low or "vera" in low or "dike" in low or "thezoo" in low:
        return 1, sanitize(Path(name).stem.split(".")[0].lower() + "_source")
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="exe/ 丢包 -> PE 语料入库（不执行样本）")
    ap.add_argument("--drop", default=str(DROP))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--only", default="", help="只处理文件名含该子串的顶层文件")
    ap.add_argument("--no-verify", action="store_true", help="跳过分卷 sidecar 的 sha256 校验")
    ap.add_argument(
        "--label",
        choices=["auto", "mal", "ben"],
        default="auto",
        help="分卷/未知包默认标签：auto=按文件名（白样本关键词/恶意来源）判断，未知默认良性",
    )
    args = ap.parse_args(argv)

    drop = Path(args.drop)
    if not drop.is_absolute():
        drop = ROOT / drop
    if not drop.exists():
        log(f"丢包目录不存在: {drop}")
        return 2

    intake = Intake(dry_run=args.dry_run)
    log(f"已知 sha256 {len(intake.known)} 条；开始扫描 {drop}")

    # 分卷分组：*.part01 / *.part1 / *.001 / *.01
    groups: dict[str, list[Path]] = {}
    plain: list[Path] = []
    for path in sorted(drop.iterdir()):
        if not path.is_file():
            continue
        name = path.name
        match = re.match(r"^(?P<base>.+?)\.part0*1$", name) or re.match(r"^(?P<base>.+?)\.0*1$", name)
        if match:
            base = match.group("base")
            parts = [
                p
                for p in drop.iterdir()
                if p.is_file()
                and p.name.startswith(base + ".")
                and re.fullmatch(r"part\d+|\d{3,}", p.name[len(base) + 1 :])
            ]
            groups[base] = sorted(parts)
            continue
        if re.search(r"\.part\d+$|\.\d{3,}$", name):
            continue  # 分卷的后续卷由 part01 分组处理
        plain.append(path)

    def choose_group_label(base: str) -> tuple[int, str]:
        if args.label == "mal":
            return 1, sanitize(base)
        if args.label == "ben":
            return 0, sanitize(base)
        mapped = classify_label(base)
        if mapped:
            return mapped
        # 未知来源默认按良性收（宁可少收黑，也不把白样本污染进恶意语料）
        return 0, sanitize(base)

    for base, parts in groups.items():
        if args.only and args.only.lower() not in base.lower():
            continue
        if not parts:
            intake.incomplete.append(base)
            continue
        indexed = {volume_index(p.name, base): p for p in parts}
        indexed = {i: p for i, p in indexed.items() if i is not None}
        if not indexed:
            intake.incomplete.append(f"{base} 分卷编号无法识别")
            continue
        top = max(indexed)
        missing = [i for i in range(1, top + 1) if i not in indexed]
        if missing:
            text = ", ".join(f"{i:03d}" for i in missing)
            intake.incomplete.append(f"{base} 缺分卷: {text}")
            log(f"!! {base} 缺分卷 {text}（已跳过，补齐后再跑）")
            continue
        ordered = [indexed[i] for i in range(1, top + 1)]
        if not args.no_verify:
            expected = parse_sidecar_hashes(ordered)
            bad = False
            for part in ordered:
                want = expected.get(part.name)
                if not want:
                    continue
                got = sha256_file(part)
                if got != want:
                    bad = True
                    intake.incomplete.append(f"{part.name} sha256 不匹配")
                    log(f"!! {part.name} sha256 不匹配（期望 {want[:12]}... 实际 {got[:12]}...）")
            if bad:
                continue
        label, source = choose_group_label(base)
        log(f"分卷 {base}: {len(ordered)} 卷 合计 {sum(p.stat().st_size for p in ordered)/2**30:.2f} GiB "
            f"-> {'恶意' if label else '良性'}")
        try:
            head = ordered[0].read_bytes()[:6]
            if head[:2] == b"\x1f\x8b":
                # tar.gz 分卷（Live-Malware 2026-02/03）：先落临时完整包，再解到临时目录。
                import tempfile

                tmp_dir = RAW / "_tmp_tar"
                tmp_dir.mkdir(parents=True, exist_ok=True)
                safe_base = sanitize(base)
                tmp_gz = tmp_dir / f"{safe_base}.tar.gz"
                tmp_root = tmp_dir / safe_base
                with tmp_gz.open("wb") as out:
                    for part in ordered:
                        with part.open("rb") as fh:
                            for chunk in iter(lambda: fh.read(1 << 20), b""):
                                out.write(chunk)
                try:
                    with tarfile.open(tmp_gz, "r:gz") as tf:
                        tf.extractall(tmp_root, filter="data")
                    names = [
                        str(p.relative_to(tmp_root)).replace("\\", "/")
                        for p in tmp_root.rglob("*")
                        if p.is_file()
                    ]
                    log(f"{base}: tar.gz 解出 {len(names)} 个成员")
                    if any(n.startswith("Binaries/") and n.endswith(".json") for n in names):
                        intake.ingest_live_malware(DirArchive(tmp_root, names), source)
                    else:
                        for name in names:
                            data = (tmp_root / name).read_bytes()
                            intake.expand(data, label=label, source=source, family=source,
                                          original=name, depth=2)
                finally:
                    tmp_gz.unlink(missing_ok=True)
                    shutil.rmtree(tmp_root, ignore_errors=True)
            elif head == SEVENZ_MAGIC:
                # 7z 分卷：py7zr 需要可 seek 的完整文件，只能落一份临时副本（用后删除）
                import tempfile

                tmp_dir = RAW / "_tmp"
                tmp_dir.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(prefix="split7z-", suffix=".7z", dir=tmp_dir)
                with os.fdopen(fd, "wb") as out:
                    for part in ordered:
                        with part.open("rb") as fh:
                            for chunk in iter(lambda: fh.read(1 << 20), b""):
                                out.write(chunk)
                try:
                    intake.ingest_7z(Path(tmp_name), label, source)
                finally:
                    Path(tmp_name).unlink(missing_ok=True)
            else:
                reader = ConcatReader(ordered)
                try:
                    zf = zipfile.ZipFile(reader)
                    intake.ingest_open_zip(zf, label, source)
                finally:
                    reader.close()
        except Exception as exc:  # noqa: BLE001
            # 有些「.005」其实是独立压缩包（不是真分卷）：拼接失败时再按单卷试一次。
            salvaged = False
            for part in ordered:
                try:
                    with zipfile.ZipFile(part) as zf:
                        intake.ingest_open_zip(zf, label, source)
                    salvaged = True
                except Exception:
                    continue
            if not salvaged:
                intake.errors.append(f"{base}: {type(exc).__name__}: {exc}")
                log(f"!! {base} 处理失败: {type(exc).__name__}: {exc}")

    grouped_names = {p.name for parts in groups.values() for p in parts}
    for path in drop.iterdir():
        if (
            path.is_file()
            and path.name not in grouped_names
            and re.search(r"\.part\d+$|\.\d{3,}$", path.name)
        ):
            intake.incomplete.append(f"{path.name} 缺少 001 卷，无法拼接")

    for path in plain:
        if args.only and args.only.lower() not in path.name.lower():
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size == 0:
            intake.incomplete.append(f"{path.name} 空文件")
            continue
        head = path.read_bytes()[:4096]
        kind = magic_of(head)
        low = path.name.lower()
        if kind == "pe":
            mapped = classify_label(path.name)
            if args.label == "mal":
                label, source = 1, sanitize(path.stem)
            elif args.label == "ben":
                label, source = 0, sanitize(path.stem)
            else:
                label, source = mapped if mapped else (0, "unknown_benign")
            intake.ingest_pe(path, label, source)
        elif kind == "zip":
            mapped = classify_label(path.name)
            if args.label == "mal":
                label, source = 1, sanitize(path.parent.name or path.stem)
            elif args.label == "ben":
                label, source = 0, sanitize(path.parent.name or path.stem)
            else:
                label, source = mapped if mapped else (0, sanitize(path.stem))
            intake.ingest_zip(path, label, source)
        elif kind == "7z":
            mapped = classify_label(path.name)
            if args.label == "mal":
                label, source = 1, sanitize(path.stem)
            elif args.label == "ben":
                label, source = 0, sanitize(path.stem)
            else:
                label, source = mapped if mapped else (0, sanitize(path.stem))
            intake.ingest_7z(path, label, source)
        elif low.endswith(".sha256") or low.endswith(".txt") or low.endswith(".md"):
            intake.stats["sidecar"] += 1
        elif kind == "rar":
            intake.stats["rar_unsupported"] += 1
            log(f"跳过 rar（需要 unrar，未安装）: {path.name}")
        else:
            intake.stats["unknown"] += 1
            log(f"未识别类型，跳过: {path.name} ({size/2**20:.2f} MiB)")

    intake.write_manifests()
    report = {
        "intake_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "drop": str(drop),
        "dry_run": args.dry_run,
        "accepted_total": len(intake.rows),
        "accepted_mal": sum(1 for r in intake.rows if r["label"] == 1),
        "accepted_ben": sum(1 for r in intake.rows if r["label"] == 0),
        "families": intake.families.most_common(40),
        "sources": {k: dict(v) for k, v in intake.sources.items()},
        "stats": dict(intake.stats),
        "incomplete": intake.incomplete,
        "errors": intake.errors[:50],
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    report_path = REPORTS / f"intake_{time.strftime('%Y%m%d_%H%M%S')}.json"
    if not args.dry_run:
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        log(f"报告: {report_path}")
    log(json.dumps({k: report[k] for k in ("accepted_total", "accepted_mal", "accepted_ben",
                                          "stats", "incomplete")}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
