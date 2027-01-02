"""样本清单与语料读取。

安全设计（重要）
----------------
恶意样本**始终以压缩包形式保存在磁盘上**，训练/扫描时由 :func:`read_sample`
在内存中解压读取字节，绝不把明文 exe 写到磁盘。这样既避免误双击执行，也
避免本机安全软件实时扫描误删语料。良性样本只读引用系统文件，不复制。

清单（manifest.csv）记录每个样本的定位方式：
    kind=file -> locator 为绝对路径
    kind=zip  -> locator 为 "压缩包绝对路径::包内条目名"
"""

from __future__ import annotations

import csv
import hashlib
import random
import zipfile
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..config import CORPUS_DIR
from ..features.utils import looks_like_pe

MANIFEST_NAME = "manifest.csv"
MANIFEST_COLUMNS = ["sha256", "label", "size", "family", "kind", "locator"]

PE_SUFFIXES = {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".com", ".drv", ".efi"}
# 允许把无后缀文件也当做候选（部分样本丢了扩展名）
MAX_BENIGN_DEPTH = 6

# theZoo 的样本包统一用这个密码加密（仓库约定），读取时在内存解密，不落盘明文
ZIP_PASSWORDS = (b"infected",)

# 这些目录动辄十几万文件（VS、WinSxS、商店应用），遍历它们会让清单构建从
# 一分钟变成一小时，而且里面基本是同一批文件的多副本，对训练没有增益。
SKIP_DIR_NAMES = {
    "winsxs", "windowsapps", "installer", "$patchcache$", "package cache",
    "microsoft visual studio", "microsoft sql server", "microsoft sdks",
    "windows kits", "dotnet", "node_modules", ".git", "assembly",
    "driverstore", "servicing", "catroot", "catroot2", "softwaredistribution",
}


@dataclass(frozen=True)
class Sample:
    """一条样本记录。label: 1=恶意, 0=良性。"""

    sha256: str
    label: int
    size: int
    family: str
    kind: str
    locator: str

    @property
    def path(self) -> Path:
        return Path(self.locator.split("::", 1)[0])

    @property
    def entry(self) -> str | None:
        parts = self.locator.split("::", 1)
        return parts[1] if len(parts) > 1 else None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ 读取
_ZIP_CACHE: dict[str, zipfile.ZipFile] = {}


def _get_zip(path: str) -> zipfile.ZipFile:
    zf = _ZIP_CACHE.get(path)
    if zf is None:
        zf = zipfile.ZipFile(path, "r")
        _ZIP_CACHE[path] = zf
    return zf


def close_zips() -> None:
    for zf in _ZIP_CACHE.values():
        try:
            zf.close()
        except Exception:  # pragma: no cover
            pass
    _ZIP_CACHE.clear()


def read_sample(sample: Sample, max_bytes: int | None = None) -> bytes:
    """读取样本原始字节。zip 内的样本在内存中解压/解密，不落盘。"""
    if sample.kind == "zip":
        entry = sample.entry
        if entry is None:
            raise ValueError(f"zip 样本缺少条目名: {sample.locator}")
        zf = _get_zip(str(sample.path))
        try:
            with zf.open(entry, "r") as fh:
                return fh.read(max_bytes) if max_bytes else fh.read()
        except RuntimeError:
            # 加密包（theZoo 约定密码 "infected"）：内存解密，绝不写出明文
            for password in ZIP_PASSWORDS:
                try:
                    with zf.open(entry, "r", pwd=password) as fh:
                        return fh.read(max_bytes) if max_bytes else fh.read()
                except RuntimeError:
                    continue
            raise
    with Path(sample.locator).open("rb") as fh:
        return fh.read(max_bytes) if max_bytes else fh.read()


# ------------------------------------------------------------------ 收集
def iter_files(
    root: Path,
    suffixes: set[str] | None = None,
    max_depth: int = MAX_BENIGN_DEPTH,
    max_files: int | None = 30000,
) -> Iterator[Path]:
    """递归遍历文件（有深度上限 + 巨型目录黑名单 + 文件数上限）。"""
    root = Path(root)
    base_depth = len(root.parts)
    stack: list[Path] = [root]
    yielded = 0
    while stack:
        if max_files is not None and yielded >= max_files:
            return
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except (PermissionError, OSError):
            continue
        for entry in entries:
            try:
                if entry.is_dir():
                    if (
                        len(entry.parts) - base_depth < max_depth
                        and not entry.is_symlink()
                        and entry.name.lower() not in SKIP_DIR_NAMES
                    ):
                        stack.append(entry)
                    continue
            except OSError:
                continue
            if suffixes is None or entry.suffix.lower() in suffixes:
                yield entry
                yielded += 1
                if max_files is not None and yielded >= max_files:
                    return


def _read_zip_entry(zf: zipfile.ZipFile, name: str) -> bytes:
    """读取压缩包条目，必要时用约定密码解密（theZoo 等加密语料）。"""
    try:
        with zf.open(name, "r") as fh:
            return fh.read()
    except RuntimeError:
        for password in ZIP_PASSWORDS:
            try:
                with zf.open(name, "r", pwd=password) as fh:
                    return fh.read()
            except RuntimeError:
                continue
        raise


def _zip_family(zpath: Path) -> str:
    """theZoo 文件名为 ``<家族>__<原名>.zip``；其它语料用文件名做家族。"""
    stem = zpath.stem
    return stem.split("__", 1)[0] if "__" in stem else stem


def build_manifest(
    benign_roots: Sequence[Path],
    malware_zip_dir: Path | Sequence[Path] | None,
    out_path: Path | None = None,
    min_size: int = 512,
    max_size: int = 64 * 1024 * 1024,
    max_benign: int | None = None,
    max_malware: int | None = None,
    seed: int = 20261114,
) -> list[Sample]:
    """扫描良性目录 + 恶意压缩包，生成去重后的样本清单。

    支持多个恶意语料目录（Zenodo 分卷包 + theZoo 加密包），
    加密包在内存中解密读取，绝不落盘明文。

    良性样本**按目录轮流均衡抽样**：否则 ``System32`` 会独占配额，导致良性侧
    全是 64 位微软签名二进制，模型会走「是不是 64 位 / 有没有微软签名」的捷径，
    学不到恶意行为特征（实测踩过这个坑）。
    """
    out_path = Path(out_path) if out_path else CORPUS_DIR / MANIFEST_NAME
    out_path.parent.mkdir(parents=True, exist_ok=True)
    samples: list[Sample] = []
    seen: set[str] = set()

    # ---- 良性：先按目录分桶收集 ----
    per_root: list[list[Sample]] = []
    for root in benign_roots:
        root = Path(root)
        bucket: list[Sample] = []
        if root.exists():
            for path in iter_files(root, PE_SUFFIXES):
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                if not (min_size <= size <= max_size):
                    continue
                try:
                    digest = sha256_file(path)
                except OSError:
                    continue
                if digest in seen:
                    continue
                seen.add(digest)
                bucket.append(Sample(digest, 0, size, "benign", "file", str(path)))
        per_root.append(bucket)

    # 均衡抽样：各目录轮流取，直到达到上限
    benign: list[Sample] = []
    if max_benign is None:
        benign = [s for bucket in per_root for s in bucket]
    else:
        rng = random.Random(seed)
        for bucket in per_root:
            rng.shuffle(bucket)
        cursors = [0] * len(per_root)
        while len(benign) < max_benign:
            progressed = False
            for i, bucket in enumerate(per_root):
                if len(benign) >= max_benign:
                    break
                if cursors[i] < len(bucket):
                    benign.append(bucket[cursors[i]])
                    cursors[i] += 1
                    progressed = True
            if not progressed:
                break
    samples.extend(benign)

    # ---- 恶意（zip 内条目）----
    zip_dirs: list[Path] = []
    if malware_zip_dir is not None:
        if isinstance(malware_zip_dir, (str, Path)):
            zip_dirs = [Path(malware_zip_dir)]
        else:
            zip_dirs = [Path(d) for d in malware_zip_dir]

    mal_count = 0
    skipped_non_pe = 0
    for directory in zip_dirs:
        if not directory.exists():
            continue
        for zpath in sorted(directory.glob("*.zip")):
            family = _zip_family(zpath)
            try:
                with zipfile.ZipFile(zpath, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        if max_malware is not None and mal_count >= max_malware:
                            break
                        if not (min_size <= info.file_size <= max_size):
                            continue
                        # 压缩包里常混着 .DS_Store、README、macOS 资源叉、脚本等。
                        # 我们的特征是 PE 专用的，把非 PE 当样本训练/评估只会污染数据
                        # （实测: 347 个「样本」里有一大半是 .DS_Store）。
                        try:
                            data = _read_zip_entry(zf, info.filename)
                        except Exception:
                            continue
                        if not looks_like_pe(data):
                            skipped_non_pe += 1
                            continue
                        digest = sha256_bytes(data)
                        if digest in seen:
                            continue
                        seen.add(digest)
                        samples.append(
                            Sample(digest, 1, len(data), family, "zip", f"{zpath}::{info.filename}")
                        )
                        mal_count += 1
            except (zipfile.BadZipFile, OSError) as exc:
                print(f"[WARN] 跳过压缩包 {zpath.name}: {exc}")
    if skipped_non_pe:
        print(f"[清单] 跳过非 PE 条目 {skipped_non_pe} 个（.DS_Store/文档/脚本等）")

    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=MANIFEST_COLUMNS)
        writer.writeheader()
        for s in samples:
            writer.writerow(
                {
                    "sha256": s.sha256,
                    "label": s.label,
                    "size": s.size,
                    "family": s.family,
                    "kind": s.kind,
                    "locator": s.locator,
                }
            )
    n_mal = sum(1 for s in samples if s.label == 1)
    print(f"[清单] {out_path}")
    print(f"[清单] 良性 {len(samples) - n_mal} 条 / 恶意 {n_mal} 条 / 合计 {len(samples)} 条")
    return samples


def load_manifest(path: Path | None = None) -> list[Sample]:
    path = Path(path) if path else CORPUS_DIR / MANIFEST_NAME
    if not path.exists():
        raise FileNotFoundError(f"样本清单不存在: {path}（先运行 build_manifest）")
    out: list[Sample] = []
    with path.open("r", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            out.append(
                Sample(
                    sha256=row["sha256"],
                    label=int(row["label"]),
                    size=int(row["size"]),
                    family=row["family"],
                    kind=row["kind"],
                    locator=row["locator"],
                )
            )
    return out


def stratified_split(
    samples: Iterable[Sample], test_ratio: float = 0.2, seed: int = 20261114
) -> tuple[list[Sample], list[Sample]]:
    """按标签分层切分训练/测试集，保证两侧恶意率一致。"""
    rng = random.Random(seed)
    pos = [s for s in samples if s.label == 1]
    neg = [s for s in samples if s.label == 0]
    rng.shuffle(pos)
    rng.shuffle(neg)

    def _cut(items: list[Sample]) -> tuple[list[Sample], list[Sample]]:
        k = int(round(len(items) * test_ratio))
        return items[:k], items[k:]

    pos_test, pos_train = _cut(pos)
    neg_test, neg_train = _cut(neg)
    return pos_train + neg_train, pos_test + neg_test


def summarize(samples: Sequence[Sample]) -> dict[str, int]:
    out = {"total": len(samples), "malicious": 0, "benign": 0, "families": 0}
    families: set[str] = set()
    for s in samples:
        if s.label == 1:
            out["malicious"] += 1
            families.add(s.family)
        else:
            out["benign"] += 1
    out["families"] = len(families)
    return out
