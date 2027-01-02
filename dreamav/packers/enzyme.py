"""Enzyme 拆解引擎：检测到壳之后，尝试把里面的东西拆出来再扫一遍。

能力边界（必须说清楚，不做虚假宣传）
------------------------------------
这里**不是**通用脱壳：没有指令级模拟器，也不重建 IAT。它做的是四件事：

1. **UPX 去壳**：调用官方 upx.exe 的 ``-d``，对 UPX 及其兼容变体有效；
2. **容器解析**（第 1 层）：ZIP / 7z / CAB；
3. **安装包解析**（第 1 层扩展）：MSI（``msiexec /a``）、NSIS / 7z / RAR / ZIP / CAB
   自解压（7z.exe）、Inno Setup（innoextract）、InstallShield（7z + CAB 回退），
   实现在 :mod:`dreamav.packers.installer`；
4. **嵌套 PE 提取**：在文件里（覆盖层、资源、附加数据）寻找内嵌的完整 PE
   镜像并按节表算出真实大小切出来——很多 dropper 就是这么藏载荷的；
5. **通用模拟脱壳**（第 3.5 层，V8.5 新增）：对经典非 VM 壳（FSG / NSPack /
   ASPack / PECompact / Upack / Armadillo 等）用 unicorn 进程内模拟解压 stub，
   在 OEP 处 dump 并重建 PE 镜像；解不出来就如实记 0 候选；
6. **递归拆解**：对拆出来的东西再来一遍，直到 ``max_depth`` 用完。

对 VMProtect / Themida / 自定义壳这类需要动态执行才能还原的，**拆不出来就是
拆不出来**，会在结果里如实标注 "unpack_failed"，而不是假装成功。
"""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path


def _child_temp_env(temp_dir: Path) -> dict[str, str]:
    """子进程（7z/expand/upx）的 TEMP/TMP 指向工作目录，避免临时文件落到 %TEMP%。"""
    env = dict(os.environ)
    env["TEMP"] = str(temp_dir)
    env["TMP"] = str(temp_dir)
    return env

try:  # 安装包解析是可选能力，导入失败时 Enzyme 其余部分仍然可用
    from .installer import detect_installer, unpack_installer_bytes
except Exception:  # pragma: no cover - 仅在文件被裁剪/损坏时触发
    detect_installer = None
    unpack_installer_bytes = None

UPX_HINTS = ("upx", "nrv", "lzma")

# 拆解器的内部预算（保留：防止一个几百 MB 的容器条目把内存打爆）。
# 预算只作用于「单个拆出来的载荷」，不改变主扫描的 256MB 读取口径；
# 任何因预算没拿全/没拿到的载荷都必须显式标 truncated，绝不静默剪一半当完整载荷。
CONTAINER_ENTRY_MAX_BYTES = 32 * 1024 * 1024
ZIP_ENTRY_MAX_BYTES = 16 * 1024 * 1024
# 通用模拟脱壳只处理「经典非 VM 壳」；输入越大模拟越慢，超过 16MB 不跑。
GENERIC_MAX_INPUT_BYTES = 16 * 1024 * 1024
EXTRA_MAX_INPUT_BYTES = 16 * 1024 * 1024


@dataclass
class UnpackCandidate:
    kind: str            # "upx" | "container" | "installer" | "embedded-pe"
    data: bytes
    depth: int
    note: str
    # 载荷本身被拆解预算截断（只拿到前 N 字节 / 没拿到）
    truncated: bool = False

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "size": len(self.data),
            "depth": self.depth,
            "note": self.note,
            "truncated": bool(self.truncated),
        }


@dataclass
class EnzymeReport:
    attempted: bool = False
    candidates: list[UnpackCandidate] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    failed: bool = False
    installers: list[dict] = field(default_factory=list)
    # 送进来的字节本身被截断（原文件 > scan.max_file_bytes）
    input_truncated: bool = False
    # 拆解器内部预算导致的截断说明（载荷没拿全 / 没拿到）
    budget_truncated: list[str] = field(default_factory=list)
    # 通用模拟脱壳（第 3.5 层）的真实执行信息：attempted/elapsed_ms/insns/
    # api_calls/stopped_reason/candidates/error，失败时也保留原因
    generic: dict = field(default_factory=dict)
    # 额外壳家族（第 3.7 层：ACProtect/Petite/MPRESS/ASProtect/Themida...）执行信息
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "attempted": self.attempted,
            "failed": self.failed,
            "notes": self.notes,
            "candidates": [c.to_dict() for c in self.candidates],
            "installers": self.installers,
            "generic": self.generic,
            "extra": self.extra,
            # 截断口径：input=送进来的字节本身被截断；budget_entries=拆解器内部预算
            # 导致载荷没拿全/没拿到。两者都为真时，报告里的候选只能当「部分证据」看。
            "truncated": {
                "input": bool(self.input_truncated),
                "budget_entries": list(self.budget_truncated),
            },
        }


def find_embedded_pes(
    data: bytes,
    max_candidates: int = 4,
    truncated_notes: list[str] | None = None,
    cut_offsets: list[int] | None = None,
) -> list[tuple[int, bytes]]:
    """在字节流里找内嵌的完整 PE 镜像，返回 (偏移, 镜像字节)。

    尺寸按节表算：``max(PointerToRawData + SizeOfRawData)``（含头部），
    这样切出来的不是「到文件末尾」的一大坨垃圾，而是一个能独立解析的 PE。

    如果按节表算出的镜像超出了实际读到的字节（外层文件被截断 / 只读了前 N 字节），
    切出来的镜像是**不完整**的：偏移记进 ``cut_offsets``、说明记进
    ``truncated_notes``，调用方据此标 truncated，绝不当作完整载荷。
    """
    found: list[tuple[int, bytes]] = []
    cursor = 0
    while len(found) < max_candidates:
        index = data.find(b"MZ", cursor)
        if index < 0 or index + 0x40 > len(data):
            break
        cursor = index + 2
        if index == 0:
            continue  # 0 处就是本体，不需要「提取自己」
        image_size = _pe_image_size(data, index)
        if image_size is None or image_size < 512:
            continue
        wanted = index + image_size
        if wanted > len(data):
            if cut_offsets is not None:
                cut_offsets.append(index)
            if truncated_notes is not None:
                truncated_notes.append(
                    f"内嵌 PE @0x{index:x} 按节表需要 {image_size} 字节，"
                    f"但只读到 {len(data) - index} 字节（truncated）"
                )
        end = min(len(data), wanted)
        found.append((index, data[index:end]))
    return found


@dataclass
class _ContainerPayload:
    """容器里拆出来的一个载荷（内部结构，带截断标记）。"""

    name: str            # 容器类型:条目名，例如 "zip:inner.exe"
    data: bytes
    truncated: bool = False
    note: str = ""


def _seven_path():
    """定位 7z.exe（安装包解析已经在用同一套工具探测）。"""
    try:
        from .installer import resolve_tools

        tools = resolve_tools()
        return Path(tools.seven) if tools.seven else None
    except Exception:  # noqa: BLE001
        return None


def _extract_with_7z(
    blob: bytes,
    temp_dir: Path | None,
    max_entries: int,
    budget_truncated: list[str] | None,
    label: str,
    suffix: str,
) -> list[_ContainerPayload]:
    """用 7z.exe 解 RAR / zstd / ISO / UDF / WIM：写临时文件 → 解到目录 → 读回即毁。

    这些格式没有可靠的纯 Python 解码库，7z 的 RAR/Zstd/ISO/UDF/WIM 解码器是上游
    成熟实现；工具缺失或解码失败时如实记 note，不假装拆开。
    """
    notes = budget_truncated if budget_truncated is not None else []
    seven = _seven_path()
    if seven is None:
        notes.append(f"发现 {label} 容器，但未找到 7z.exe（无法解包）")
        return []
    base = Path(temp_dir) if temp_dir else Path(tempfile.gettempdir()) / "dreamav-enzyme"
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError:
        return []
    stamp = hashlib.sha256(blob[:4096]).hexdigest()[:12]
    src = base / f"{stamp}.{suffix}"
    out_dir = base / f"{stamp}_{label}"
    results: list[_ContainerPayload] = []
    try:
        src.write_bytes(blob)
        out_dir.mkdir(parents=True, exist_ok=True)
        completed = subprocess.run(
            [str(seven), "x", str(src), f"-o{out_dir}", "-y", "-bso0", "-bsp0"],
            capture_output=True, timeout=90, check=False, env=_child_temp_env(base),
        )
        for file in sorted(path for path in out_dir.rglob("*") if path.is_file()):
            if len(results) >= max_entries:
                break
            try:
                size = file.stat().st_size
                if size <= 0:
                    continue
                with file.open("rb") as handle:
                    payload = handle.read(CONTAINER_ENTRY_MAX_BYTES)
            except OSError:
                continue
            truncated = size > CONTAINER_ENTRY_MAX_BYTES
            name = file.relative_to(out_dir).as_posix()
            note = f"{label}:{name}"
            if truncated:
                note += (
                    f"（只读前 {CONTAINER_ENTRY_MAX_BYTES / 1048576:.0f}MB / 共 "
                    f"{size / 1048576:.1f}MB，truncated）"
                )
                notes.append(
                    f"{label} 条目 {name} 大小 {size / 1048576:.1f}MB > 内部预算"
                )
            results.append(_ContainerPayload(f"{label}:{name}", payload,
                                             truncated=truncated, note=note))
        if not results and completed.returncode != 0:
            notes.append(f"{label} 解包失败（7z 退出码 {completed.returncode}）")
    except (OSError, subprocess.SubprocessError) as exc:
        notes.append(f"{label} 解包失败：{type(exc).__name__}: {exc}")
    finally:
        try:
            shutil.rmtree(out_dir, ignore_errors=True)
        except OSError:
            pass
        try:
            src.unlink()
        except OSError:
            pass
    return results


def _collect_containers(
    data: bytes,
    max_entries: int = 6,
    temp_dir: Path | None = None,
    budget_truncated: list[str] | None = None,
) -> list[_ContainerPayload]:
    """Enzyme 第 1 层：容器解析（内部实现，返回带截断标记的载荷）。

    支持四种容器：
    - **ZIP**：纯内存解包（自解压安装包最常见）；
    - **7z**：py7zr 解包（需要可 seek 的流，用 BytesIO）；
    - **CAB**：Win32 自带 ``expand.exe``，只能落临时文件再读回，用完立刻删除；
    - **RAR**：没有可靠的纯 Python 库，只做识别不做解包（如实标注，不假装支持）。

    ``budget_truncated`` 非空时，因内部预算没解出/只解出一部分的条目会追加说明，
    调用方把它写进报告的 truncated 字段（不静默丢弃）。
    """
    notes = budget_truncated if budget_truncated is not None else []
    results: list[_ContainerPayload] = []

    # ---------- ZIP ----------
    index = data.find(b"PK\x03\x04")
    if index >= 0:
        try:
            with zipfile.ZipFile(io.BytesIO(data[index:])) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    if info.file_size > ZIP_ENTRY_MAX_BYTES:
                        notes.append(
                            f"ZIP 条目 {info.filename} 大小 {info.file_size / 1048576:.1f}MB > "
                            f"内部预算 {ZIP_ENTRY_MAX_BYTES / 1048576:.0f}MB"
                            "（truncated：未解出，内容未分析）"
                        )
                        continue
                    try:
                        with zf.open(info) as handle:
                            entry = handle.read()
                    except (RuntimeError, zipfile.BadZipFile):
                        continue
                    results.append(_ContainerPayload(f"zip:{info.filename}", entry))
                    if len(results) >= max_entries:
                        return results
        except (zipfile.BadZipFile, OSError):
            pass

    # ---------- 7z ----------
    index7 = data.find(b"7z\xbc\xaf\x27\x1c")
    if index7 >= 0:
        entries = _extract_7z(data[index7:], max_entries, notes)
        if entries:
            results.extend(entries)
        else:
            results.append(_ContainerPayload("container:7z", b""))

    # ---------- CAB（expand.exe）----------
    index_cab = data.find(b"MSCF")
    if index_cab >= 0:
        extracted = _expand_cab(data[index_cab:], temp_dir, max_entries, notes)
        if extracted:
            results.extend(extracted)
        else:
            results.append(_ContainerPayload("container:cab", b""))

    # ---------- RAR / zstd / ISO / UDF / WIM（7z 解码器，写临时文件后即毁）----------
    rar_at = data.find(b"Rar!\x1a\x07")
    if rar_at >= 0 and len(results) < max_entries:
        results.extend(_extract_with_7z(data[rar_at:], temp_dir, max_entries - len(results),
                                        notes, "rar", "rar"))
    zstd_at = data.find(b"\x28\xb5\x2f\xfd")
    if zstd_at >= 0 and len(results) < max_entries:
        results.extend(_extract_with_7z(data[zstd_at:], temp_dir, max_entries - len(results),
                                        notes, "zstd", "zst"))
    if len(data) > 32774 and data[32769:32774] == b"CD001" and len(results) < max_entries:
        results.extend(_extract_with_7z(data, temp_dir, max_entries - len(results),
                                        notes, "iso", "iso"))
    if len(data) > 32774 and data[32769:32774] == b"BEA01" and len(results) < max_entries:
        results.extend(_extract_with_7z(data, temp_dir, max_entries - len(results),
                                        notes, "udf", "iso"))
    wim_at = data.find(b"MSWIM\x00")
    if wim_at >= 0 and len(results) < max_entries:
        results.extend(_extract_with_7z(data[wim_at:], temp_dir, max_entries - len(results),
                                        notes, "wim", "wim"))

    # ---------- Electron ASAR ----------
    # Electron 恶意样本的逻辑在 app.asar 里（main.js/preload.js/*.node）。不拆就只能
    # 当二进制扫，脚本启发式完全看不到。优先拆入口脚本与原生模块。
    try:
        from .asar import extract_asar, looks_like_asar

        asar_payloads = extract_asar(data, max_entries=max_entries, note=notes)
        if asar_payloads:
            results.extend(_ContainerPayload(name, blob) for name, blob in asar_payloads)
        elif looks_like_asar(data):
            results.append(_ContainerPayload("container:asar", b""))
    except Exception:  # noqa: BLE001 - 拆 asar 失败不能影响其它容器
        pass

    # ---------- tar / gzip / bzip2 / xz（纯 Python，可嵌套在安装包/邮件附件里）----------
    try:
        from .archives import extract_archives

        for name, payload in extract_archives(data, max_entries=max_entries, note=notes):
            results.append(_ContainerPayload(name, payload))
            if len(results) >= max_entries:
                break
    except Exception:  # noqa: BLE001
        pass

    return results[:max_entries + 2]


def find_embedded_containers(
    data: bytes, max_entries: int = 6, temp_dir: Path | None = None
) -> list[tuple[str, bytes]]:
    """兼容旧接口：``[(容器类型:条目名, 字节)]``。

    需要截断标记时用 :func:`_collect_containers`（返回 _ContainerPayload）。
    """
    return [(p.name, p.data) for p in _collect_containers(data, max_entries, temp_dir)]


def _extract_7z(
    blob: bytes, max_entries: int, budget_truncated: list[str] | None = None
) -> list[_ContainerPayload]:
    """用 py7zr 在内存中解 7z（1.x 的 API 是 extract + BytesIOFactory）。

    单条目解包预算是 ``CONTAINER_ENTRY_MAX_BYTES``（内存保护，保留）。超过预算的条目
    **不解出**并显式记进 ``budget_truncated``；解出但短于预期大小的条目标 truncated
    （旧行为是 py7zr 静默截断成半个载荷，等于把不完整内容当完整载荷分析）。

    注意 py7zr 1.1 已经移除了 read()/readall()，只能通过 factory 拿到字节；
    这里做了兼容：优先用 factory，失败再退回 readall（旧版本）。
    """
    notes = budget_truncated if budget_truncated is not None else []
    try:
        import py7zr
    except ImportError:
        return []
    try:
        with py7zr.SevenZipFile(io.BytesIO(blob), mode="r") as archive:
            names = archive.getnames()[:max_entries]
            if not names:
                return []
            expected: dict[str, int] = {}
            try:
                for info in archive.list():
                    expected[str(getattr(info, "filename", ""))] = int(
                        getattr(info, "uncompressed", 0) or 0
                    )
            except Exception:
                expected = {}
            allowed: list[str] = []
            for name in names:
                size = expected.get(name, 0)
                if size > CONTAINER_ENTRY_MAX_BYTES:
                    notes.append(
                        f"7z 条目 {name} 大小 {size / 1048576:.1f}MB > "
                        f"内部预算 {CONTAINER_ENTRY_MAX_BYTES / 1048576:.0f}MB"
                        "（truncated：未解出，内容未分析）"
                    )
                    continue
                allowed.append(name)
            if not allowed:
                return []
            try:
                from py7zr.io import BytesIOFactory

                results: list[_ContainerPayload] = []
                # 注意 py7zr 1.1 的 BytesIOFactory 不是上下文管理器，直接 new。
                factory = BytesIOFactory(limit=CONTAINER_ENTRY_MAX_BYTES)
                archive.extract(targets=allowed, factory=factory)
                for name in allowed:
                    try:
                        stream = factory.get(name)
                    except Exception:
                        continue
                    if stream is None:
                        continue
                    try:
                        stream.seek(0)
                        entry = stream.read()
                    except Exception:
                        entry = b""
                    if not entry:
                        continue
                    want = expected.get(name, 0)
                    if want:
                        truncated = bool(len(entry) < want)
                    else:
                        # 拿不到条目声明大小时，至少用「达到预算上限」作为截断信号
                        truncated = bool(len(entry) >= CONTAINER_ENTRY_MAX_BYTES)
                    note = f"7z:{name}"
                    if truncated:
                        note += (
                            f"（只解出 {len(entry) / 1048576:.1f}MB / 应有 "
                            f"{want / 1048576:.1f}MB，truncated）"
                        )
                        notes.append(
                            f"7z 条目 {name} 只解出 {len(entry)}/{want} 字节（truncated）"
                        )
                    results.append(
                        _ContainerPayload(f"7z:{name}", entry, truncated=truncated, note=note)
                    )
                return results
            except Exception:
                # 老版本 py7zr 提供 readall()
                payload = getattr(archive, "readall", dict)()
                return [
                    _ContainerPayload(f"7z:{name}", handle.read())
                    for name, handle in list(payload.items())[:max_entries]
                ]
    except Exception:
        return []


def _expand_cab(
    blob: bytes,
    temp_dir: Path | None,
    max_entries: int,
    budget_truncated: list[str] | None = None,
    max_bytes: int = CONTAINER_ENTRY_MAX_BYTES,
) -> list[_ContainerPayload]:
    """用系统自带的 expand.exe 解 CAB。临时文件用后即毁。"""
    import subprocess
    import tempfile

    notes = budget_truncated if budget_truncated is not None else []
    base = Path(temp_dir) if temp_dir else Path(tempfile.gettempdir()) / "dreamav-enzyme"
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError:
        return []
    stamp = hashlib.sha256(blob[:4096]).hexdigest()[:12]
    cab = base / f"{stamp}.cab"
    out_dir = base / f"{stamp}_cab"
    results: list[_ContainerPayload] = []
    try:
        cab.write_bytes(blob)
        out_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            # -I：按 CAB 内部文件名展开并忽略目录结构，避免恶意 CAB 的 ..\ 路径逃逸
            ["expand.exe", "-I", str(cab), "-F:*", str(out_dir)],
            capture_output=True, timeout=30, check=False, env=_child_temp_env(base),
        )
        for file in list(out_dir.iterdir())[:max_entries]:
            try:
                size = file.stat().st_size
                with file.open("rb") as handle:
                    payload = handle.read(max_bytes)
                truncated = size > max_bytes
                note = f"cab:{file.name}"
                if truncated:
                    note += f"（只读前 {max_bytes / 1048576:.0f}MB / 共 {size / 1048576:.1f}MB，truncated）"
                    notes.append(
                        f"CAB 条目 {file.name} 大小 {size / 1048576:.1f}MB > 内部预算 "
                        f"{max_bytes / 1048576:.0f}MB（truncated）"
                    )
                results.append(_ContainerPayload(f"cab:{file.name}", payload,
                                                 truncated=truncated, note=note))
            except OSError:
                continue
    except (OSError, subprocess.SubprocessError):
        return []
    finally:
        try:
            for file in out_dir.glob("*") if out_dir.exists() else []:
                with file.open("wb") as handle:
                    handle.write(b"\x00" * min(file.stat().st_size, 1 << 20))
                file.unlink()
            if out_dir.exists():
                out_dir.rmdir()
            if cab.exists():
                cab.unlink()
        except OSError:
            pass
    return results


def _pe_image_size(data: bytes, base: int) -> int | None:
    try:
        e_lfanew = int.from_bytes(data[base + 0x3C : base + 0x40], "little")
        pe_off = base + e_lfanew
        if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
            return None
        num_sections = int.from_bytes(data[pe_off + 6 : pe_off + 8], "little")
        opt_size = int.from_bytes(data[pe_off + 20 : pe_off + 22], "little")
        if not (1 <= num_sections <= 96) or opt_size < 60 or opt_size > 4096:
            return None
        opt_off = pe_off + 24
        size_of_headers = int.from_bytes(data[opt_off + 60 : opt_off + 64], "little")
        section_off = opt_off + opt_size
        end = size_of_headers
        for i in range(num_sections):
            entry = section_off + i * 40
            if entry + 40 > len(data):
                return None
            raw_size = int.from_bytes(data[entry + 16 : entry + 20], "little")
            raw_ptr = int.from_bytes(data[entry + 20 : entry + 24], "little")
            end = max(end, raw_ptr + raw_size)
        if end < 512 or end > len(data) - base + (1 << 20):
            return None
        return end
    except (IndexError, ValueError):
        return None


def _installer_note(info: dict) -> str:
    """把安装包解包结果压成一行可读说明（成功和失败都不粉饰）。"""
    label = info.get("label") or info.get("format") or "安装包"
    if info.get("failed"):
        return f"安装包 {label}：解包失败（{info.get('reason') or '未知原因'}）"
    action = "部分解包" if info.get("partial") else "解出"
    return (
        f"安装包 {label}：{action} {int(info.get('entries') or 0)} 个条目"
        f"（PE {int(info.get('pe_entries') or 0)}，"
        f"{float(info.get('total_bytes') or 0) / 1048576:.1f}MB，"
        f"{int(info.get('elapsed_ms') or 0)}ms）"
    )


class EnzymeEngine:
    """按需启用、深度可配的拆解引擎。"""

    def __init__(
        self,
        upx_path: str | Path | None = None,
        max_depth: int = 2,
        max_candidates: int = 4,
        temp_dir: str | Path | None = None,
        timeout_seconds: float = 60.0,
        enable_installers: bool = True,
        installer_timeout_seconds: float = 120.0,
        installer_max_entries: int = 2000,
        installer_max_bytes: int = 256 * 1024 * 1024,
        installer_scan_candidates: int = 0,
        installer_candidate_max_bytes: int = 0,
        installer_candidate_total_bytes: int = 0,
        installer_allow_msiexec: bool = True,
        enable_generic: bool = True,
        generic_max_seconds: float = 1.5,
        enable_extra: bool = True,
        extra_max_seconds: float = 2.0,
    ) -> None:
        self.upx_path = Path(upx_path) if upx_path else None
        self.max_depth = max(0, int(max_depth))
        self.max_candidates = max(1, int(max_candidates))
        self.timeout_seconds = timeout_seconds
        env_toggle = os.environ.get("DREAMAV_INSTALLER_UNPACK", "").strip().lower()
        self.enable_installers = bool(enable_installers) and env_toggle not in ("0", "false", "off", "no")
        msi_env = os.environ.get("DREAMAV_INSTALLER_MSIEXEC", "").strip().lower()
        self.installer_allow_msiexec = bool(installer_allow_msiexec) and msi_env not in ("0", "false", "off", "no")
        self.installer_timeout_seconds = max(1.0, float(installer_timeout_seconds))
        self.installer_max_entries = max(0, int(installer_max_entries))
        self.installer_max_bytes = max(0, int(installer_max_bytes))
        # 安装包内层要扫多少条候选：0 = 不限（全部扫描）；引擎路径改由 worker
        # 逐文件喂模型，这里保留给 oneclick/测试等直接使用 EnzymeEngine 的调用方。
        self.installer_scan_candidates = max(0, int(installer_scan_candidates))
        # 字节上限 0 = 不限；引擎路径已不再经管道搬运内层字节，这两个只约束
        # 「把 candidate.data 回传」的直接调用方。
        self.installer_candidate_max_bytes = max(0, int(installer_candidate_max_bytes))
        self.installer_candidate_total_bytes = max(0, int(installer_candidate_total_bytes))
        env_generic = os.environ.get("DREAMAV_GENERIC_UNPACK", "").strip().lower()
        self.enable_generic = bool(enable_generic) and env_generic not in ("0", "false", "off", "no")
        self.generic_max_seconds = max(0.5, float(generic_max_seconds))
        env_extra = os.environ.get("DREAMAV_EXTRA_UNPACK", "").strip().lower()
        self.enable_extra = bool(enable_extra) and env_extra not in ("0", "false", "off", "no")
        self.extra_max_seconds = max(0.5, float(extra_max_seconds))
        base = Path(temp_dir) if temp_dir else Path(tempfile.gettempdir()) / "dreamav-enzyme"
        self.temp_dir = base
        try:
            self.temp_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            self.temp_dir = Path(tempfile.gettempdir())

    @property
    def upx_available(self) -> bool:
        return self.upx_path is not None and self.upx_path.exists()

    def unpack(
        self,
        data: bytes,
        hint: str | None = None,
        *,
        truncated: bool = False,
        filename: str | None = None,
        allow_generic: bool = True,
    ) -> EnzymeReport:
        """拆解入口。``hint`` 是壳识别给出的名字（如 "UPX 3.96"）。

        ``truncated=True``：``data`` 只是原文件前 N 字节（原文件 > 单文件分析上限）。
        报告里会标 input_truncated，并且拆解结果只能当「部分证据」看。
        """
        report = EnzymeReport(attempted=True, input_truncated=bool(truncated))
        if truncated:
            report.notes.append(
                "输入字节已被截断（原文件超过单文件分析上限）：拆解只覆盖前 "
                f"{len(data) / 1048576:.1f}MB，结果标 input_truncated"
            )
        if self.max_depth <= 0:
            report.notes.append("Enzyme 深度为 0，未做拆解")
            return report

        pending: list[tuple[bytes, int]] = [(data, 0)]
        seen: set[str] = {hashlib.sha256(data).hexdigest()}

        while pending and len(report.candidates) < self.max_candidates:
            blob, depth = pending.pop(0)
            produced = 0

            # --- 1. UPX ---
            # hint 只对最外层（原始文件）有效：拆出来的东西若还是 UPX 会自己带节区特征，
            # 不能沿用外层的判定，否则会「对已还原的文件再拆一次」并误报失败。
            looks_upx = (depth == 0 and bool(hint) and any(h in str(hint).lower() for h in UPX_HINTS)) \
                or _has_upx_sections(blob)
            if looks_upx:
                if not self.upx_available:
                    report.notes.append("识别为 UPX，但未找到 upx.exe（无法去壳）")
                else:
                    unpacked = self._run_upx(blob)
                    if unpacked:
                        candidate = UnpackCandidate("upx", unpacked, depth + 1, "UPX 官方 -d 去壳")
                        if candidate.sha256 not in seen:
                            seen.add(candidate.sha256)
                            report.candidates.append(candidate)
                            pending.append((candidate.data, depth + 1))
                            produced += 1
                    else:
                        report.notes.append("UPX 去壳失败（可能是变体或被二次加壳）")
                        report.failed = True

            # --- 1.5 安装包解析（第 1 层扩展）---
            installer_parsed = False
            if self.enable_installers and detect_installer is not None and unpack_installer_bytes is not None:
                # 文件名只对最外层有效：MSI/MSP 的扩展名是结构化识别的重要线索
                fmt = detect_installer(blob, filename if depth == 0 else None)
                if fmt is not None:
                    info, entries = self._run_installer(blob, fmt, filename if depth == 0 else None)
                    report.installers.append(info)
                    installer_parsed = bool(info.get("entries"))
                    report.notes.append(_installer_note(info))
                    if info.get("failed"):
                        report.failed = True
                    if info.get("partial") or int(info.get("skipped") or 0) > 0:
                        # 安装包解包达到条目/字节预算：这是拆解器内部截断，必须显式记录
                        report.budget_truncated.append(
                            _installer_note(info)
                            + f"（安装包解包预算：partial={bool(info.get('partial'))}，"
                            f"跳过 {int(info.get('skipped') or 0)} 个条目）"
                        )
                    cand_bytes = 0
                    for entry in entries:
                        size = len(entry.data)
                        if self.installer_candidate_max_bytes and size > self.installer_candidate_max_bytes:
                            report.budget_truncated.append(
                                f"安装包内层条目 {entry.name} 过大（{size:,} 字节 > 单条上限 "
                                f"{self.installer_candidate_max_bytes:,}），未送引擎复扫"
                            )
                            continue
                        if (self.installer_candidate_total_bytes
                                and cand_bytes + size > self.installer_candidate_total_bytes):
                            report.budget_truncated.append(
                                f"安装包内层候选累计超过 {self.installer_candidate_total_bytes:,} 字节，"
                                f"后续条目未送引擎复扫"
                            )
                            break
                        candidate = UnpackCandidate(
                            "installer", entry.data, depth + 1, f"{fmt.label} → {entry.name}",
                            truncated=bool(getattr(entry, "truncated", False)),
                        )
                        if candidate.sha256 in seen:
                            continue
                        seen.add(candidate.sha256)
                        report.candidates.append(candidate)
                        cand_bytes += size
                        produced += 1
                        if depth + 1 < self.max_depth:
                            pending.append((candidate.data, depth + 1))
                        # 0 = 不限：完整扫描所有内层条目
                        if self.installer_scan_candidates and len(report.candidates) >= self.installer_scan_candidates:
                            break

            # --- 1.6 容器解析（Enzyme 第 1 层）---
            # 安装包本身也是容器；如果安装包已经成功解出文件，就不重复走通用容器
            # 路径，避免同一批载荷被解两遍（MSI 的 CAB、Inno 内嵌的 7z 会由内层递归覆盖）。
            if not installer_parsed:
                budget_notes: list[str] = []
                for payload in _collect_containers(
                    blob, self.max_candidates, self.temp_dir, budget_notes
                ):
                    if not payload.data:
                        report.notes.append(
                            f"发现 {payload.name.split(':')[-1].upper()} 容器（无解包库，仅标记）"
                        )
                        continue
                    candidate = UnpackCandidate(
                        "container", payload.data, depth + 1,
                        payload.note or payload.name, truncated=payload.truncated,
                    )
                    if candidate.sha256 in seen:
                        continue
                    seen.add(candidate.sha256)
                    report.candidates.append(candidate)
                    produced += 1
                    if depth + 1 < self.max_depth:
                        pending.append((payload.data, depth + 1))
                    if len(report.candidates) >= self.max_candidates:
                        break
                for note in budget_notes:
                    if note not in report.notes:
                        report.notes.append(note)
                    if note not in report.budget_truncated:
                        report.budget_truncated.append(note)

            # --- 2. 嵌套 PE ---
            cut_offsets: list[int] = []
            embedded_notes: list[str] = []
            for offset, image in find_embedded_pes(
                blob, self.max_candidates, embedded_notes, cut_offsets
            ):
                candidate = UnpackCandidate(
                    "embedded-pe", image, depth + 1, f"内嵌 PE @0x{offset:x}",
                    truncated=offset in cut_offsets,
                )
                if candidate.sha256 in seen:
                    continue
                seen.add(candidate.sha256)
                report.candidates.append(candidate)
                if depth + 1 < self.max_depth:
                    pending.append((image, depth + 1))
                produced += 1
                if len(report.candidates) >= self.max_candidates:
                    break
            for note in embedded_notes:
                if note not in report.notes:
                    report.notes.append(note)
                if note not in report.budget_truncated:
                    report.budget_truncated.append(note)

            # --- 1.7 通用模拟脱壳（第 3.5 层，经典非 VM 壳）---
            # 触发门槛刻意保守：PEiD 命中已知壳名，或节区名带 FSG/NSP/ASPACK/UPACK 等；
            # 不按「可执行节高熵」触发（正常高熵文件太多，3s/文件会拖垮整盘扫描）。
            if (
                self.enable_generic
                and allow_generic
                and depth == 0
                and not truncated
                and produced == 0
                and len(blob) <= GENERIC_MAX_INPUT_BYTES
            ):
                why_text = ""
                try:
                    from .generic import generic_suspicion, generic_unpack_detailed

                    worth, why = generic_suspicion(blob, hint)
                    why_text = "；".join(why)
                    worth = bool(worth) and ("hint=" in why_text or "壳节区名" in why_text)
                except Exception as exc:  # 通用脱壳是可选能力，导入/门槛失败不影响其它层
                    worth = False
                    why_text = f"{type(exc).__name__}: {exc}"
                if worth:
                    started = time.perf_counter()
                    try:
                        gres = generic_unpack_detailed(
                            blob,
                            hint=hint,
                            budget={"max_seconds": self.generic_max_seconds},
                            name=filename or "sample.exe",
                            deep=True,
                            max_candidates=2,
                        )
                        report.generic = {
                            "attempted": True,
                            "gate": why_text,
                            "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
                            "arch": gres.arch,
                            "insns": int(gres.insns),
                            "api_calls": int(gres.api_calls),
                            "stopped_reason": gres.stopped_reason,
                            "reasons": list(gres.reasons)[:6],
                            "candidates": [
                                c.to_dict() if hasattr(c, "to_dict") else {"size": len(c.data)}
                                for c in gres.candidates
                            ],
                        }
                        for gcand in gres.candidates:
                            candidate = UnpackCandidate(
                                "generic-memory",
                                gcand.data,
                                depth + 1,
                                getattr(gcand, "note", "") or "通用模拟脱壳候选",
                            )
                            if candidate.sha256 in seen:
                                continue
                            seen.add(candidate.sha256)
                            report.candidates.append(candidate)
                            pending.append((candidate.data, depth + 1))
                            produced += 1
                            if len(report.candidates) >= self.max_candidates:
                                break
                        if produced:
                            report.notes.append(
                                f"通用模拟脱壳：{produced} 个候选"
                                f"（{gres.arch}，{gres.insns} 指令，"
                                f"{report.generic['elapsed_ms']:.0f}ms）"
                            )
                        elif gres.reasons:
                            report.notes.append("通用模拟脱壳未解出：" + "；".join(gres.reasons[:2]))
                    except Exception as exc:
                        report.generic = {
                            "attempted": True,
                            "gate": why_text,
                            "error": f"{type(exc).__name__}: {exc}",
                            "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
                        }

            # --- 3.7 额外壳家族（ACProtect/Petite/Safeguard/MEW/MPRESS/
            #     Crinkler/ASProtect/Themida/EXECryptor）：PEiD 命中这些家族
            #     且前面没有产出时才尝试。候选必须过 packer_expand 的
            #     strict-OEP / 结构校验，不伪造解包。
            if (
                self.enable_extra
                and depth == 0
                and produced == 0
                and len(blob) <= EXTRA_MAX_INPUT_BYTES
            ):
                try:
                    from .packer_expand import (
                        extra_unpack_detailed,
                        looks_like_extra_packer,
                    )

                    if looks_like_extra_packer(blob, hint):
                        started_extra = time.perf_counter()
                        xres = extra_unpack_detailed(
                            blob,
                            hint=hint,
                            budget={"max_seconds": self.extra_max_seconds},
                            name=filename or "sample.exe",
                            deep=True,
                            max_candidates=2,
                        )
                        report.extra = {
                            "attempted": True,
                            "strategy": xres.strategy,
                            "elapsed_ms": round((time.perf_counter() - started_extra) * 1000, 1),
                            "insns": int(xres.insns),
                            "api_calls": int(xres.api_calls),
                            "stopped_reason": xres.stopped_reason,
                            "reasons": list(xres.reasons)[:6],
                            "candidates": [
                                {"kind": c.kind, "size": len(c.data), "note": c.note[:160]}
                                for c in xres.candidates
                            ],
                        }
                        for xcand in xres.candidates:
                            candidate = UnpackCandidate(
                                xcand.kind,
                                xcand.data,
                                depth + 1,
                                xcand.note or "额外壳家族候选（需复核）",
                            )
                            if candidate.sha256 in seen:
                                continue
                            seen.add(candidate.sha256)
                            report.candidates.append(candidate)
                            pending.append((candidate.data, depth + 1))
                            produced += 1
                            if len(report.candidates) >= self.max_candidates:
                                break
                        if produced:
                            report.notes.append(
                                f"额外壳家族脱壳：{produced} 个候选（{xres.strategy}，"
                                f"{report.extra['elapsed_ms']:.0f}ms）"
                            )
                        elif xres.reasons:
                            report.notes.append("额外壳家族未解出：" + "；".join(xres.reasons[:2]))
                except Exception as exc:
                    report.extra = {
                        "attempted": True,
                        "error": f"{type(exc).__name__}: {exc}",
                    }

            if produced == 0 and depth == 0:
                report.notes.append("未发现可拆解内容")
                # 不要覆盖前面安装包/UPX 已记录的失败状态
                report.failed = report.failed or looks_upx

        if depth_exceeded(report, self.max_depth):
            report.notes.append(f"已达到最大深度 {self.max_depth}，停止继续拆解")
        return report

    def _run_installer(self, data: bytes, fmt, filename: str | None = None) -> tuple[dict, list]:
        """把内存样本交给 installer 模块解包；异常一律转成 failed 报告。"""
        base = {
            "format": fmt.key,
            "label": fmt.label,
            "evidence": fmt.evidence,
            "attempted": True,
            "failed": False,
            "partial": False,
            "reason": "",
            "tool": "",
            "entries": 0,
            "pe_entries": 0,
            "total_bytes": 0,
            "elapsed_ms": 0,
            "skipped": 0,
        }
        if unpack_installer_bytes is None:
            base.update(failed=True, reason="安装包模块不可用")
            return base, []
        suffix = ".msi" if fmt.key == "msi" else ".exe"
        try:
            result = unpack_installer_bytes(
                data,
                suffix=suffix,
                max_entries=self.installer_max_entries,
                max_total_bytes=self.installer_max_bytes,
                timeout=self.installer_timeout_seconds,
                temp_dir=self.temp_dir,
                allow_msiexec=self.installer_allow_msiexec,
                filename=filename,
            )
        except Exception as exc:  # 外部工具/磁盘异常等
            base.update(failed=True, reason=f"{type(exc).__name__}: {exc}")
            return base, []
        base.update(
            attempted=result.attempted,
            failed=result.failed,
            partial=result.partial,
            reason=result.reason,
            tool=result.tool,
            entries=len(result.entries) or len(result.entry_files),
            pe_entries=result.pe_count,
            total_bytes=result.total_bytes,
            elapsed_ms=result.elapsed_ms,
            skipped=result.skipped,
            entry_list=result.to_dict(entry_list_limit=300).get("entry_list", []),
        )
        return base, result.entries

    def _run_upx(self, data: bytes) -> bytes | None:
        """把样本写到临时文件交给 upx，成功后读回并立刻删除两边。"""
        if not self.upx_available:
            return None
        stamp = hashlib.sha256(data).hexdigest()[:16]
        packed = self.temp_dir / f"{stamp}.packed"
        output = self.temp_dir / f"{stamp}.unpacked"
        try:
            packed.write_bytes(data)
            result = subprocess.run(
                [str(self.upx_path), "-d", "-q", "-f", "-o", str(output), str(packed)],
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
                env=_child_temp_env(self.temp_dir),
            )
            if result.returncode != 0 or not output.exists():
                return None
            return output.read_bytes()
        except (OSError, subprocess.SubprocessError):
            return None
        finally:
            for path in (packed, output):
                try:
                    if path.exists():
                        # 先清内容再删，减少明文在磁盘上的存活时间
                        with path.open("wb") as handle:
                            handle.write(b"\x00" * min(path.stat().st_size, 1 << 20))
                        path.unlink()
                except OSError:
                    pass


def depth_exceeded(report: EnzymeReport, max_depth: int) -> bool:
    """是否因为达到深度上限而停止（用于给出诚实说明）。"""
    return bool(report.candidates) and max((c.depth for c in report.candidates), default=0) >= max_depth


def _has_upx_sections(data: bytes) -> bool:
    """粗判：PE 节区名里出现 UPX0/UPX1 等。"""
    lowered = data[:4096].lower()
    return b"upx0" in lowered or b"upx1" in lowered or b"upx2" in lowered
