"""安装包拆解（Enzyme 第 1 层扩展）：MSI / NSIS / Inno Setup / InstallShield / 自解压 EXE。

能力定位
--------
只做「解包 + 提取内层文件」，**不执行安装逻辑、不运行解出来的任何程序**。
外部工具一律带超时，超时用 ``taskkill /T`` 杀进程树；临时目录在
``data/cache/installers`` 下，``finally`` 里删除。所有解包都受三重上限约束：
``max_entries`` / ``max_total_bytes`` / ``max_entry_bytes``，绝不无限展开。

格式与工具
----------
============  =========================================  ==========================
格式          识别依据                                    解包方式
============  =========================================  ==========================
MSI           CFB/OLE 魔数 ``D0CF11E0A1B11AE1``（+ 扩展名） Windows 自带 ``msiexec /a``
NSIS          PE + ``0xDEADBEEF`` + ``NullsoftInst``       官方 ``7z.exe``（带 Nsis 解码器）
Inno Setup    PE + ``Inno Setup Setup Data`` / ``rDlPtS02`` ``innoextract.exe``
InstallShield PE EXE + 前 512KB 的 ``InstallShield`` 字符串 7z 尝试 + 内嵌 CAB 回退
7z SFX        非 DLL PE + overlay + ``7z\\xBC\\xAF'\\x1C`` + 头校验 7z.exe
RAR SFX       非 DLL PE + overlay + ``Rar!\\x1A\\x07``       7z.exe（完整版含 Rar 解码器）
ZIP SFX       非 DLL PE + overlay + ``PK\\x03\\x04`` + EOCD 校验 zipfile / 7z.exe
CAB SFX       非 DLL PE + overlay + ``MSCF`` + CAB 头校验   系统 ``expand.exe -I`` / 7z.exe
PyInstaller   文件尾 88 字节 ``MEI`` cookie + TOC 校验     进程内解析 CArchive（zlib）
============  =========================================  ==========================

识别阶段会拒绝 DLL、要求自解压载荷位于 PE overlay，并对归档头做结构校验；
这是为了避免把 ``kernel32.dll`` 里的安装包兼容性字符串表误判成安装包。
``idska`` 单独出现不采信（kernel32 里就有 ``idska32``），只在与 Inno 上下文同窗时采信。

工具下载见 ``tools/fetch_unpack_tools.py``。MSI 路径依赖 Windows 自带的
``msiexec.exe``；对不受信任样本可用 ``allow_msiexec=False`` 或环境变量
``DREAMAV_INSTALLER_MSIEXEC=0`` 禁用 msiexec，退回 7z 拆流 / expand 拆 CAB。
其它工具缺失时如实返回失败原因。
"""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import struct
import subprocess
import tempfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from ..config import PROJECT_ROOT  # 发布包必须用 DREAMAV_ROOT 解析的根目录

DEFAULT_TEMP_ROOT = PROJECT_ROOT / "data" / "cache" / "installers"
DEFAULT_TOOLS_DIR = PROJECT_ROOT / "tools" / "unpack_tools"

DEFAULT_MAX_ENTRIES = 2000
DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024
DEFAULT_TIMEOUT = 120.0

# 「完整扫完」仍需要一道物理安全网（防 zip 炸弹/病态归档把磁盘写满），
# 这是安全上限而不是业务上限：正常安装包远到不了。0 = 调用方要求不限。
HARD_MAX_ENTRIES = 500_000
HARD_MAX_TOTAL_BYTES = 8 * 1024 * 1024 * 1024

# 7z/innoextract 之外的常见安装器：没有专用解包器，但 7z 往往能开。
# 命中标记后走 generic-sfx（7z → cab 回退），避免「认不出就完全不解」。
GENERIC_INSTALLER_MARKERS: tuple[tuple[bytes, str, str], ...] = (
    (b"Wise Installation", "wise", "Wise Installer"),
    (b"WiseInstall", "wise", "Wise Installer"),
    (b"Setup Factory", "setup-factory", "Setup Factory"),
    (b"Indigo Rose", "setup-factory", "Setup Factory"),
    (b"InstallAware", "installaware", "InstallAware"),
    (b"Advanced Installer", "advanced-installer", "Advanced Installer"),
    (b"WixBundle", "wix-burn", "WiX Burn"),
    (b"wixburn", "wix-burn", "WiX Burn"),
    (b"Microsoft.Deployment.WindowsInstaller", "wix-burn", "WiX Burn"),
    (b"Squirrel", "squirrel", "Squirrel/Electron 安装器"),
    (b"--squirrel-install", "squirrel", "Squirrel/Electron 安装器"),
    # 以下为常见但没有专用解析器的安装器：命中后走 7z → CAB 回退，
    # 能拆出多少算多少，拆不出如实记失败（不假装支持）。
    (b"Qt Installer Framework", "qt-ifw", "Qt Installer Framework"),
    (b"installerframework", "qt-ifw", "Qt Installer Framework"),
    (b"InstallAnywhere", "installanywhere", "InstallAnywhere"),
    (b"Zero G Registry", "installanywhere", "InstallAnywhere"),
    (b"Smart Install Maker", "sim", "Smart Install Maker"),
    (b"SetupBuilder", "setupbuilder", "SetupBuilder"),
    (b"InstallScript", "installshield", "InstallShield (InstallScript)"),
)
APPX_SUFFIXES = {".msix", ".appx", ".msixbundle", ".appxbundle", ".msixupload"}

# 单文件识别窗口：结构化标记都在安装包头部的引导器里。
HEADER_SCAN_BYTES = 16 * 1024 * 1024
# 通用安装器（Wise/Setup Factory/InstallAware/Advanced Installer/WiX Burn）标记
# 只在 stub 前 256KB 里找，控制误报和扫描成本。
GENERIC_SCAN_BYTES = 256 * 1024
NSIS_SCAN_BYTES = 4 * 1024 * 1024
# InstallShield 的引导器字符串在前几百 KB；窗口放小是为了避开 kernel32.dll 里
# Windows 安装包兼容性字符串表（"NullsoftInst" / "idska32" / "InstallShield.Setup"）
# 造成的误报。
INSTALLSHIELD_SCAN_BYTES = 512 * 1024
# 自解压包的归档头都在 PE 引导器后面（通常在前几 MB）；尾部窗口用于处理
# “PE + 追加归档” 的样式。只扫头尾两个窗口，避免对大文件做 4 次全量扫描。
SFX_SCAN_BYTES = 8 * 1024 * 1024
# 文件级识别：超过这个大小就不再全量读入做结构校验，退化为头/尾签名扫描。
FILE_FULL_DETECT_BYTES = 512 * 1024 * 1024

CFB_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
SEVENZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
RAR_MAGIC = b"Rar!\x1a\x07"
ZIP_MAGIC = b"PK\x03\x04"
CAB_MAGIC = b"MSCF"
NSIS_SIGNATURES = (
    b"\xef\xbe\xad\xdeNullsoftInst",
    b"\xef\xbe\xad\xdeNullSoftInst",
)
INNO_MARKERS = (b"Inno Setup Setup Data", b"rDlPtS02")
INNO_WEAK_MARKER = b"idska"
INSTALLSHIELD_MARKERS = (b"InstallShield", b"ISSetup", b"InstallShield Software")
MSI_TEXT_MARKERS = (b"Windows Installer", b"Microsoft Installer")
# PyInstaller 单文件包（onefile）：PE 引导器 + 追加的 CArchive，归档末尾 88 字节 cookie
# 以 "MEI\x0c\x0b\x0a\x0b\x0e" 开头。这是 Python 打包应用最常见的形态（白样本多、
# 也被恶意样本用来夹带载荷），必须能拆开看里面。
PYINSTALLER_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
PYINSTALLER_COOKIE_SIZE = 88
# PyInstaller 归档里单个条目的解压上限保护（防 zip 炸弹把内存吃光）。真正的条目
# 预算由 _collect_entries 的 max_entry_bytes/max_total_bytes 统一裁决。
PYINSTALLER_MAX_INFLATE = 512 * 1024 * 1024

PE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".com", ".drv", ".efi",
    ".msi", ".msp", ".msm", ".pif",
}
# 安装包展开后的载荷排序：EXE 类（直接可执行）优先于 DLL/PYD（需要宿主加载）
EXE_LIKE_EXTENSIONS = {".exe", ".scr", ".cpl", ".com", ".msi", ".msp", ".msm", ".pif", ".bat", ".cmd"}
DLL_LIKE_EXTENSIONS = {".dll", ".sys", ".ocx", ".drv", ".efi", ".pyd", ".so", ".dylib"}
ARCHIVE_EXTENSIONS = {".zip", ".7z", ".rar", ".cab", ".tar", ".gz", ".bz2", ".xz", ".iso"}
SCRIPT_EXTENSIONS = {".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf", ".sh", ".py"}
TEXT_EXTENSIONS = {".txt", ".ini", ".cfg", ".conf", ".xml", ".json", ".log", ".md", ".csv", ".htm", ".html", ".nsi", ".iss", ".inf", ".reg"}

MSI_SUFFIXES = {".msi", ".msp", ".msm"}


# --------------------------------------------------------------------------- 数据结构


@dataclass
class UnpackedEntry:
    """从安装包里解出的一个文件。``data`` 已在内存里，可直接送检测引擎。"""

    name: str
    data: bytes
    detected_type: str = "binary"

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def inner_path(self) -> str:
        """安装包内部路径（去掉 ``format:`` 前缀）。"""
        text = str(self.name or "")
        return text.split(":", 1)[1] if ":" in text else text

    def to_dict(self) -> dict:
        return {"name": self.name, "inner_path": self.inner_path,
                "size": self.size, "detected_type": self.detected_type}


@dataclass
class EntryFile:
    """解包目录里的一个内层文件（只记路径，不读进内存）。"""

    name: str
    path: Path
    size: int
    detected_type: str = "binary"

    @property
    def inner_path(self) -> str:
        text = str(self.name or "")
        return text.split(":", 1)[1] if ":" in text else text

    def to_dict(self) -> dict:
        return {"name": self.name, "inner_path": self.inner_path,
                "extracted_path": str(self.path), "size": self.size,
                "detected_type": self.detected_type}


@dataclass(frozen=True)
class InstallerFormat:
    key: str
    label: str
    evidence: str
    offset: int
    extractor: str

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "label": self.label,
            "evidence": self.evidence,
            "offset": self.offset,
            "extractor": self.extractor,
        }


@dataclass
class InstallerReport:
    path: str = ""
    format: str = ""
    label: str = ""
    evidence: str = ""
    tool: str = ""
    attempted: bool = False
    failed: bool = False
    partial: bool = False
    reason: str = ""
    elapsed_ms: int = 0
    detect_ms: int = 0
    files_on_disk: int = 0
    skipped: int = 0
    notes: list[str] = field(default_factory=list)
    entries: list[UnpackedEntry] = field(default_factory=list)
    # 只记路径的模式（完整扫描用）：把解包目录留在磁盘上，引擎/worker 逐个文件看，
    # 避免把几百 MB 内层载荷全部读进内存再经管道搬运。
    workdir: str = ""
    entry_files: list[EntryFile] = field(default_factory=list)

    @property
    def total_bytes(self) -> int:
        if self.entry_files:
            return sum(item.size for item in self.entry_files)
        return sum(entry.size for entry in self.entries)

    @property
    def pe_count(self) -> int:
        if self.entry_files:
            return sum(1 for item in self.entry_files if item.detected_type == "pe")
        return sum(1 for entry in self.entries if entry.detected_type == "pe")

    def to_dict(self, entry_list_limit: int = 100) -> dict:
        source = self.entries or self.entry_files
        return {
            "path": self.path,
            "workdir": self.workdir,
            "format": self.format,
            "label": self.label,
            "evidence": self.evidence,
            "tool": self.tool,
            "attempted": self.attempted,
            "failed": self.failed,
            "partial": self.partial,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
            "detect_ms": self.detect_ms,
            "files_on_disk": self.files_on_disk,
            "entries": len(source),
            "pe_entries": self.pe_count,
            "total_bytes": self.total_bytes,
            "skipped": self.skipped,
            "notes": self.notes,
            "entry_list": [entry.to_dict() for entry in source[: max(0, entry_list_limit)]],
        }


@dataclass
class Toolset:
    seven: Path | None = None
    seven_version: str = ""
    inno: Path | None = None
    inno_version: str = ""
    msiexec: Path | None = None

    def to_dict(self) -> dict:
        return {
            "7z": {"path": str(self.seven) if self.seven else "", "available": self.seven is not None, "version": self.seven_version},
            "innoextract": {"path": str(self.inno) if self.inno else "", "available": self.inno is not None, "version": self.inno_version},
            "msiexec": {"path": str(self.msiexec) if self.msiexec else "", "available": self.msiexec is not None},
        }


# --------------------------------------------------------------------------- 格式识别


def _looks_like_pe(data: bytes) -> bool:
    """便宜的 PE 判断：MZ + e_lfanew 指向 PE00。不解析节表。"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    try:
        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
    except ValueError:
        return False
    if not 0 < pe_offset < min(len(data), 1 << 20):
        return False
    return data[pe_offset : pe_offset + 4] == b"PE\x00\x00"


def _pe_file_characteristics(data: bytes) -> int | None:
    if not _looks_like_pe(data):
        return None
    pe_offset = int.from_bytes(data[0x3C:0x40], "little")
    if pe_offset + 24 > len(data):
        return None
    return int.from_bytes(data[pe_offset + 22 : pe_offset + 24], "little")


def _pe_is_dll(data: bytes) -> bool:
    """安装包引导器都是 EXE；DLL 里出现安装包字符串多半是兼容性字符串表。"""
    characteristics = _pe_file_characteristics(data)
    return bool(characteristics is not None and characteristics & 0x2000)


def _pe_overlay_start(data: bytes) -> int | None:
    """PE 镜像末尾（节表原始数据/头部最大者），自解压载荷应从这里开始。"""
    if not _looks_like_pe(data):
        return None
    try:
        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
        if pe_offset + 24 > len(data):
            return None
        section_count = int.from_bytes(data[pe_offset + 6 : pe_offset + 8], "little")
        optional_size = int.from_bytes(data[pe_offset + 20 : pe_offset + 22], "little")
        if not (1 <= section_count <= 96) or not (60 <= optional_size <= 4096):
            return None
        optional = pe_offset + 24
        headers_size = int.from_bytes(data[optional + 60 : optional + 64], "little")
        end = headers_size
        section_start = optional + optional_size
        for index in range(section_count):
            entry = section_start + index * 40
            if entry + 40 > len(data):
                return None
            raw_size = int.from_bytes(data[entry + 16 : entry + 20], "little")
            raw_ptr = int.from_bytes(data[entry + 20 : entry + 24], "little")
            end = max(end, raw_ptr + raw_size)
        return end if 0 < end <= len(data) else None
    except (IndexError, ValueError):
        return None


def _find_marker(data: bytes, markers: tuple[bytes, ...], limit: int | None = None) -> tuple[int, bytes] | None:
    view = data if limit is None else data[: min(len(data), limit)]
    best: tuple[int, bytes] | None = None
    for marker in markers:
        index = view.find(marker)
        if index >= 0 and (best is None or index < best[0]):
            best = (index, marker)
    return best


# ---------------------------------------------------------------- PyInstaller
def _parse_pyinstaller_cookie(tail: bytes, file_size: int) -> dict | None:
    """解析 PyInstaller CArchive 尾部 cookie，返回包元信息；不合法返回 None。

    cookie 布局（88 字节，大端整数）：
        magic[8] | lengthofPackage[u32] | toc[u32] | tocLen[u32] | pyvers[u32] | pylibname[64]
    包起点 = 文件大小 - lengthofPackage；toc 是相对包起点的偏移。
    """
    if len(tail) != PYINSTALLER_COOKIE_SIZE or not tail.startswith(PYINSTALLER_MAGIC):
        return None
    try:
        lengthof_package, toc, toc_len, pyvers = struct.unpack("!IIII", tail[8:24])
    except struct.error:
        return None
    # 包体下限只做「明显不像 CArchive」的防误判：一个最小 onefile 也要包含
    # 脚本条目 + TOC + 88 字节 cookie。上限不能超过整个文件。
    if not (128 <= lengthof_package <= file_size):
        return None
    if toc < 0 or not (0 < toc_len < lengthof_package):
        return None
    if toc + toc_len > lengthof_package:
        return None
    pylib = tail[24:88].split(b"\x00")[0].decode("latin1", "replace")
    return {
        "package_start": file_size - lengthof_package,
        "package_size": lengthof_package,
        "toc_offset": toc,
        "toc_len": toc_len,
        "pyvers": pyvers,
        "pylib": pylib,
    }


def _pyinstaller_format(meta: dict) -> InstallerFormat:
    pyvers = int(meta.get("pyvers") or 0)
    pyver_text = f"{pyvers // 100}.{pyvers % 100}" if 200 < pyvers < 400 else str(pyvers)
    return InstallerFormat(
        "pyinstaller",
        "PyInstaller 单文件包",
        f"MEI cookie @EOF（包体 {meta['package_size']:,} 字节，条目表 {meta['toc_len']:,} 字节，"
        f"Python {pyver_text}，{meta['pylib']}）",
        meta["package_start"],
        "pyinstaller",
    )


def _detect_pyinstaller(data: bytes) -> InstallerFormat | None:
    """识别 PyInstaller onefile：只读尾部 cookie，O(1)，不受文件大小影响。"""
    if len(data) < PYINSTALLER_COOKIE_SIZE:
        return None
    meta = _parse_pyinstaller_cookie(data[-PYINSTALLER_COOKIE_SIZE:], len(data))
    return _pyinstaller_format(meta) if meta is not None else None


def _detect_structured(data: bytes, filename: str | None) -> InstallerFormat | None:
    """只检查头部区域的结构化标记（MSI / NSIS / Inno / InstallShield）。"""
    suffix = Path(filename).suffix.lower() if filename else ""
    if data.startswith(CFB_MAGIC):
        # 扩展名最可靠；没有扩展名时再看 MSI 数据库里的典型字符串。
        if suffix in MSI_SUFFIXES:
            return InstallerFormat("msi", "MSI (Windows Installer)", "扩展名 + CFB/OLE 魔数 D0CF11E0", 0, "msiexec")
        for marker in MSI_TEXT_MARKERS:
            index = data.find(marker)
            if index >= 0:
                return InstallerFormat("msi", "MSI (Windows Installer)", f"CFB/OLE 魔数 + '{marker.decode()}' @0x{index:x}", 0, "msiexec")
            wide = marker.decode("ascii").encode("utf-16-le")
            index = data.find(wide)
            if index >= 0:
                return InstallerFormat("msi", "MSI (Windows Installer)", f"CFB/OLE 魔数 + UTF-16 '{marker.decode()}' @0x{index:x}", 0, "msiexec")
        return None

    if data.startswith(ZIP_MAGIC) and (
        suffix in APPX_SUFFIXES
        or b"AppxManifest.xml" in data[: min(len(data), 1024 * 1024)]
    ):
        return InstallerFormat("appx", "MSIX/APPX 包", "PK 魔数 + AppxManifest", 0, "zipfile")

    if not _looks_like_pe(data):
        return None
    if _pe_is_dll(data):
        return None

    nsis = _find_nsis(data)
    if nsis is not None:
        return nsis

    inno = _find_marker(data, INNO_MARKERS, HEADER_SCAN_BYTES)
    if inno:
        return InstallerFormat("inno", "Inno Setup", f"'{inno[1].decode()}' @0x{inno[0]:x}", inno[0], "innoextract")
    # "idska" 单独出现不够：kernel32.dll 的兼容性字符串表里就有 "idska32"。
    # 只有它和 Inno 专属标记出现在同一小窗口内才采信。
    weak = data.find(INNO_WEAK_MARKER, 0, HEADER_SCAN_BYTES)
    if weak >= 0:
        window = data[max(0, weak - 4096) : weak + 4096]
        if b"Inno Setup" in window or b"InnoSetupLdr" in window or b"rDlPtS02" in window:
            return InstallerFormat(
                "inno", "Inno Setup", f"'idska' + Inno 上下文 @0x{weak:x}", weak, "innoextract"
            )

    shield = _find_marker(data, INSTALLSHIELD_MARKERS, INSTALLSHIELD_SCAN_BYTES)
    if shield:
        return InstallerFormat("installshield", "InstallShield", f"'{shield[1].decode()}' @0x{shield[0]:x}", shield[0], "7z/cab")

    # Wise / Setup Factory / InstallAware / Advanced Installer / WiX Burn 等没有专用
    # 解包器，但 7z 往往能打开；命中标记就交给 generic-sfx 去试，避免「认不出就完全
    # 不解包」。只扫前 256KB（标记在安装器 stub 的 .data/.rsrc 里），控制误报与耗时。
    generic = _find_generic_installer(data)
    if generic is not None:
        return generic

    return None


def _find_generic_installer(data: bytes) -> InstallerFormat | None:
    view = data[: min(len(data), GENERIC_SCAN_BYTES)]
    for marker, key, label in GENERIC_INSTALLER_MARKERS:
        index = view.find(marker)
        if index >= 0:
            return InstallerFormat(
                "generic-sfx", label,
                f"安装器标记 '{marker.decode('latin1')}' @0x{index:x}（无专用解包器，7z/cab 尝试）",
                index, "7z/cab",
            )
    return None


def _find_nsis(data: bytes) -> InstallerFormat | None:
    """NSIS 的第一头是 0xDEADBEEF + NullsoftInst/NullSoftInst，两者必须连续。"""
    view = data[: min(len(data), NSIS_SCAN_BYTES)]
    best: tuple[int, bytes] | None = None
    for signature in NSIS_SIGNATURES:
        index = view.find(signature)
        if index >= 0 and (best is None or index < best[0]):
            best = (index, signature)
    if best is None:
        return None
    index, signature = best
    marker = signature[4:].decode("latin1")
    return InstallerFormat(
        "nsis", "NSIS", f"NSIS 头 0xDEADBEEF + '{marker}' @0x{index + 4:x}", index + 4, "7z"
    )


_SFX_SIGNATURES: tuple[tuple[bytes, str, str, str], ...] = (
    (SEVENZIP_MAGIC, "7z-sfx", "7z 自解压", "7z"),
    (RAR_MAGIC, "rar-sfx", "RAR 自解压", "7z"),
    (ZIP_MAGIC, "zip-sfx", "ZIP 自解压", "zipfile/7z"),
    (CAB_MAGIC, "cab-sfx", "CAB 自解压", "expand/7z"),
)


def _sfx_from_signature(index: int, magic: bytes, key: str, label: str, extractor: str) -> InstallerFormat:
    shown = magic.hex()
    return InstallerFormat(key, label, f"内嵌 {label} 魔数 {shown} @0x{index:x}", index, extractor)


def _valid_7z_at(data: bytes, offset: int) -> bool:
    if offset + 32 > len(data):
        return False
    if data[offset : offset + 6] != SEVENZIP_MAGIC:
        return False
    if data[offset + 6] != 0 or data[offset + 7] > 9:  # 7z 格式版本 0.y
        return False
    next_offset = int.from_bytes(data[offset + 12 : offset + 20], "little")
    next_size = int.from_bytes(data[offset + 20 : offset + 28], "little")
    if not (4 <= next_size <= 1 << 30):  # 小体积自解压包的编码头可以只有 20 字节
        return False
    # 7z 起始头的 NextHeaderOffset 是**相对起始头结束后**的偏移，必须加 32；
    # 旧实现漏了 32，小体积自解压包会被判无效（大包恰好越界检查不触发而误通过）。
    end = offset + 32 + next_offset + next_size
    return offset + 32 <= end <= len(data)


def _valid_rar_at(data: bytes, offset: int) -> bool:
    return data[offset : offset + 7] == b"Rar!\x1a\x07\x00" or data[
        offset : offset + 8
    ] == b"Rar!\x1a\x07\x01\x00"


def _valid_cab_at(data: bytes, offset: int) -> bool:
    if offset + 36 > len(data) or data[offset : offset + 4] != CAB_MAGIC:
        return False
    if int.from_bytes(data[offset + 4 : offset + 8], "little") != 0:
        return False
    cabinet_size = int.from_bytes(data[offset + 8 : offset + 12], "little")
    folders = int.from_bytes(data[offset + 26 : offset + 28], "little")
    files = int.from_bytes(data[offset + 28 : offset + 30], "little")
    return 36 <= cabinet_size <= len(data) - offset and folders <= 4096 and files <= 65535


def _valid_zip_at(data: bytes, offset: int) -> bool:
    if offset + 30 > len(data):
        return False
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if eocd < 0 or eocd + 22 > len(data):
        return False
    cd_offset = int.from_bytes(data[eocd + 16 : eocd + 20], "little")
    cd_size = int.from_bytes(data[eocd + 12 : eocd + 16], "little")
    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:  # ZIP64，先按结构存在处理
        return True
    target = offset + cd_offset
    return (
        target > offset
        and target + 4 <= len(data)
        and data[target : target + 4] == b"PK\x01\x02"
        and cd_size > 0
    )


def _valid_sfx_at(data: bytes, offset: int, key: str) -> bool:
    overlay = _pe_overlay_start(data)
    if overlay is None or offset < overlay:
        return False
    if key == "7z-sfx":
        return _valid_7z_at(data, offset)
    if key == "rar-sfx":
        return _valid_rar_at(data, offset)
    if key == "zip-sfx":
        return _valid_zip_at(data, offset)
    if key == "cab-sfx":
        return _valid_cab_at(data, offset)
    return False


def _sfx_from_windows(head: bytes, tail: bytes, tail_offset: int) -> InstallerFormat | None:
    """超大文件的退化路径：只找魔数，不做结构校验。"""
    for magic, key, label, extractor in _SFX_SIGNATURES:
        offset = head.find(magic)
        if tail:
            tail_index = tail.find(magic)
            if tail_index >= 0:
                candidate = tail_offset + tail_index
                if offset < 0 or candidate < offset:
                    offset = candidate
        if offset >= 0:
            return _sfx_from_signature(offset, magic, key, label, extractor)
    return None


def _detect_sfx_bytes(data: bytes) -> InstallerFormat | None:
    windows: list[tuple[int, bytes]] = [(0, data[:SFX_SCAN_BYTES])]
    tail_offset = max(SFX_SCAN_BYTES, len(data) - SFX_SCAN_BYTES)
    if tail_offset < len(data):
        windows.append((tail_offset, data[tail_offset:]))
    for magic, key, label, extractor in _SFX_SIGNATURES:
        for base, window in windows:
            cursor = 0
            while True:
                index = window.find(magic, cursor)
                if index < 0:
                    break
                offset = base + index
                if _valid_sfx_at(data, offset, key):
                    return _sfx_from_signature(offset, magic, key, label, extractor)
                cursor = index + 1
    return None


def detect_installer(data: bytes, filename: str | None = None) -> InstallerFormat | None:
    """识别 ``data`` 是不是安装包。返回 ``None`` 表示不是受支持格式。

    优先级：MSI → NSIS → Inno Setup → InstallShield → 7z/RAR/ZIP/CAB 自解压。
    自解压格式要求文件本身是 PE（避免把普通 zip/7z 文件误判为安装包，
    那些交给 Enzyme 现有容器解析更高效），并且魔数要能通过结构校验。
    """
    if not data:
        return None
    # PyInstaller 的 cookie 在文件尾，比头部结构化标记更确定，先判它。
    pyinstaller = _detect_pyinstaller(data)
    if pyinstaller is not None:
        return pyinstaller
    structured = _detect_structured(data, filename)
    if structured is not None:
        return structured
    if not _looks_like_pe(data) or _pe_is_dll(data):
        return None
    return _detect_sfx_bytes(data)


def _detect_sfx_file(path: Path) -> InstallerFormat | None:
    """超大文件（>512MB）的退化识别：只读头/尾窗口，不做结构校验。"""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            head = handle.read(SFX_SCAN_BYTES)
            if _pe_is_dll(head):
                return None
            if size > SFX_SCAN_BYTES:
                tail_offset = max(SFX_SCAN_BYTES, size - SFX_SCAN_BYTES)
                handle.seek(tail_offset, os.SEEK_SET)
                tail = handle.read(SFX_SCAN_BYTES)
            else:
                tail, tail_offset = b"", 0
    except OSError:
        return None
    return _sfx_from_windows(head, tail, tail_offset)


def detect_installer_file(path: str | Path) -> InstallerFormat | None:
    """按文件识别安装包：头部结构化标记优先，其次做（带结构校验的）自解压识别。"""
    p = Path(path)
    try:
        with p.open("rb") as handle:
            head = handle.read(HEADER_SCAN_BYTES)
        size = p.stat().st_size
    except OSError:
        return None
    if size >= PYINSTALLER_COOKIE_SIZE:
        try:
            with p.open("rb") as handle:
                handle.seek(-PYINSTALLER_COOKIE_SIZE, os.SEEK_END)
                cookie = handle.read(PYINSTALLER_COOKIE_SIZE)
            meta = _parse_pyinstaller_cookie(cookie, size)
            if meta is not None:
                return _pyinstaller_format(meta)
        except OSError:
            pass
    structured = _detect_structured(head, p.name)
    if structured is not None:
        return structured
    if not _looks_like_pe(head) or _pe_is_dll(head):
        return None
    if size <= FILE_FULL_DETECT_BYTES:
        try:
            return _detect_sfx_bytes(p.read_bytes())
        except OSError:
            return None
    return _detect_sfx_file(p)


# --------------------------------------------------------------------------- 工具定位


def _run_tool(
    cmd: list[str], timeout: float, encoding: str = "utf-8", temp_dir: Path | None = None
) -> tuple[int, str, str, bool]:
    """跑外部工具，返回 (退出码, stdout, stderr, 是否超时)。超时杀进程树。

    temp_dir 非空时把子进程的 TEMP/TMP 也指到工作目录下（BrewTotal 平台版要求
    扫描期提取物全部落在安装目录内，msiexec/7z/expand 自身的临时文件同理）。
    """
    env = None
    if temp_dir is not None:
        env = dict(os.environ)
        env["TEMP"] = str(temp_dir)
        env["TMP"] = str(temp_dir)
    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding=encoding,
            errors="replace",
            env=env,
        )
    except OSError as exc:
        return -1, "", f"无法启动 {cmd[0]}：{exc}", False
    try:
        stdout, stderr = process.communicate(timeout=max(1.0, float(timeout)))
        return process.returncode or 0, stdout or "", stderr or "", False
    except subprocess.TimeoutExpired:
        _kill_tree(process.pid)
        try:
            stdout, stderr = process.communicate(timeout=15)
        except Exception:
            stdout, stderr = "", ""
        return -9, stdout or "", (stderr or "") + f"\n超时（{timeout:g}s），已杀进程树", True


def _kill_tree(pid: int) -> None:
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=20,
                check=False,
            )
        else:
            os.kill(pid, 9)
    except (OSError, subprocess.SubprocessError):
        pass


def _version_of(cmd: list[str], timeout: float = 30.0, encoding: str = "utf-8") -> str:
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, encoding=encoding, errors="replace", timeout=timeout, check=False
        )
        text = ((result.stdout or "") + (result.stderr or "")).strip()
        return text.splitlines()[0].strip() if text else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _msiexec_path() -> Path | None:
    """定位 msiexec：Windows 固定位于 System32，避免每次扫完整条 PATH。"""
    if os.name == "nt":
        root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        candidate = Path(root) / "System32" / "msiexec.exe"
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            pass
    found = shutil.which("msiexec.exe") or shutil.which("msiexec")
    return Path(found) if found else None


@lru_cache(maxsize=8)
def _resolve_tools_cached(base: str) -> Toolset:
    tools_dir = Path(base)
    seven = None
    for candidate in (
        Path(os.environ.get("DREAMAV_7Z", "")),
        tools_dir / "7z" / "7z.exe",
        tools_dir / "7z" / "7za.exe",
    ):
        if candidate and candidate.is_file():
            seven = candidate
            break
    inno = None
    for candidate in (
        Path(os.environ.get("DREAMAV_INNOEXTRACT", "")),
        tools_dir / "innoextract" / "innoextract.exe",
    ):
        if candidate and candidate.is_file():
            inno = candidate
            break
    msiexec = _msiexec_path()
    return Toolset(
        seven=seven,
        seven_version=_version_of([str(seven), "i"]) if seven else "",
        inno=inno,
        inno_version=_version_of([str(inno), "--version"]) if inno else "",
        msiexec=msiexec,
    )


def resolve_tools(tools_dir: str | Path | None = None) -> Toolset:
    """定位工具：``tools/unpack_tools`` 优先，其次环境变量覆盖。"""
    base = Path(tools_dir or os.environ.get("DREAMAV_UNPACK_TOOLS") or DEFAULT_TOOLS_DIR)
    return _resolve_tools_cached(str(base.resolve()))


def tool_status(tools_dir: str | Path | None = None) -> dict:
    """给文档/自检用的真实工具状态。"""
    return resolve_tools(tools_dir).to_dict()


def tools_available(tools_dir: str | Path | None = None) -> dict:
    """只查文件是否存在，**不起子进程**（引擎启动/state 路径专用）。

    ``tool_status()`` 会跑 ``7z i`` 与 ``innoextract --version`` 拿版本号，
    每次约 50~100ms；多进程扫描时每个 worker 都付一遍没有意义。这里只做
    stat，给引擎写「解包能力」提示用。
    """
    base = Path(tools_dir or os.environ.get("DREAMAV_UNPACK_TOOLS") or DEFAULT_TOOLS_DIR)
    seven = None
    for candidate in (
        Path(os.environ.get("DREAMAV_7Z", "")),
        base / "7z" / "7z.exe",
        base / "7z" / "7za.exe",
    ):
        if candidate and candidate.is_file():
            seven = candidate
            break
    inno = None
    for candidate in (
        Path(os.environ.get("DREAMAV_INNOEXTRACT", "")),
        base / "innoextract" / "innoextract.exe",
    ):
        if candidate and candidate.is_file():
            inno = candidate
            break
    return {
        "dir": str(base),
        "7z": {"available": seven is not None, "path": str(seven) if seven else ""},
        "innoextract": {"available": inno is not None, "path": str(inno) if inno else ""},
        "msiexec": {"available": _msiexec_path() is not None},
    }


# --------------------------------------------------------------------------- 临时目录


def _temp_root(temp_dir: str | Path | None) -> Path:
    explicit = temp_dir or os.environ.get("DREAMAV_INSTALLER_TEMP")
    if explicit:
        # 显式指定的临时目录（BrewTotal 平台版 = 安装目录下 data/tmp）：只在那里
        # 创建，绝不静默回落到 %TEMP%（扫描期提取物放外部目录会被平台拦截）。
        base = Path(explicit)
        base.mkdir(parents=True, exist_ok=True)
        return base
    base = DEFAULT_TEMP_ROOT
    try:
        base.mkdir(parents=True, exist_ok=True)
        return base
    except OSError:
        fallback = Path(tempfile.gettempdir()) / "dreamav-installers"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def _new_workdir(temp_dir: str | Path | None) -> Path:
    return Path(tempfile.mkdtemp(prefix="dreamav-installer-", dir=str(_temp_root(temp_dir))))


def _clamp_budget(value: int, hard_limit: int) -> int:
    """预算归一化：``<=0`` 表示「不限」，但仍受物理安全上限兜底。"""
    number = int(value)
    if number <= 0:
        return hard_limit
    return min(number, hard_limit)


# --------------------------------------------------------------------------- 解包器


def _tail(text: str, limit: int = 1200) -> str:
    text = " ".join(line.strip() for line in (text or "").splitlines() if line.strip())
    return text[-limit:] if len(text) > limit else text


def _read_text_tail(path: Path, limit: int = 262144) -> str:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > limit:
                handle.seek(-limit, os.SEEK_END)
            data = handle.read()
        return data.decode("utf-8", "replace")
    except OSError:
        return ""


def _last_msi_error(log_text: str, return_code: int) -> str:
    interesting: list[str] = []
    for line in log_text.splitlines():
        lowered = line.lower()
        if "note:" in lowered:
            continue
        if "error" in lowered or "return value 3" in lowered or "failed" in lowered:
            interesting.append(line.strip())
    if interesting:
        return _tail("；".join(interesting[-3:]))
    return f"msiexec 退出码 {return_code}，日志里没有成功标记"


def _extract_msi(source: Path, out: Path, tools: Toolset, timeout: float) -> tuple[bool, str, str]:
    if tools.msiexec is None:
        return False, "msiexec", "未找到 msiexec.exe（Windows 自带组件缺失）"
    out.mkdir(parents=True, exist_ok=True)
    log_path = out.parent / "msi_admin.log"
    command = [
        str(tools.msiexec),
        "/a",
        str(source),
        "/qn",
        f"TARGETDIR={out}",
        "/l*v",
        str(log_path),
        "/norestart",
    ]
    return_code, stdout, stderr, timed_out = _run_tool(command, timeout, temp_dir=out.parent)
    log_text = _read_text_tail(log_path)
    succeeded = "installation operation completed successfully" in log_text.lower()
    has_files = any(path.is_file() for path in out.rglob("*"))
    if timed_out:
        return False, "msiexec", f"msiexec 超时（{timeout:g}s）"
    if (succeeded or return_code == 0) and has_files:
        return True, "msiexec", ""
    if succeeded and not has_files:
        return False, "msiexec", "msiexec 报告成功但目标目录为空"
    error = _last_msi_error(log_text, return_code)
    if not error and stderr.strip():
        error = _tail(stderr)
    if not error and stdout.strip():
        error = _tail(stdout)
    return False, "msiexec", error or f"msiexec 未解出文件（退出码 {return_code}）"


def _pe_section_names(path: Path, limit: int = 1 << 20) -> set[str]:
    """只读 PE 头，返回小写节区名集合（解析不了返回空集合）。"""
    try:
        with path.open("rb") as handle:
            data = handle.read(limit)
    except OSError:
        return set()
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return set()
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            return set()
        count = int.from_bytes(data[e_lfanew + 6 : e_lfanew + 8], "little")
        opt_size = int.from_bytes(data[e_lfanew + 20 : e_lfanew + 22], "little")
        offset = e_lfanew + 24 + opt_size
        names: set[str] = set()
        for index in range(min(count, 96)):
            base = offset + index * 40
            if base + 40 > len(data):
                break
            raw = data[base : base + 8].split(b"\x00", 1)[0].strip()
            if raw:
                names.add(raw.decode("latin-1", "replace").lower())
        return names
    except (IndexError, ValueError, OverflowError):
        return set()


def _seven_pe_metadata_dump(out: Path, source: Path) -> tuple[bool, list[str]]:
    """判断 7z 是不是把外层 PE 当「PE 格式」拆了，而不是打开了安装包归档。

    7z 在找不到可识别归档时，会对 PE 走 PE 格式解析，输出就是节区名
    （``.data``/``.text``/``.reus``/``fothk``…）加资源目录（``.rsrc/ICON/…``）。
    这些既不是安装树也不是载荷：当成解包结果会让报告声称「已解出 N 个条目」，
    引擎再拿节区/资源当内层文件扫（纯噪声），用户在结果里看到的就是
    ``.data``、``.reus`` 这类名字。
    """
    sections = _pe_section_names(source)
    if len(sections) < 2 or not out.exists():
        return False, []
    try:
        names = {path.name.lower() for path in out.iterdir()}
    except OSError:
        return False, []
    matched = sorted(name for name in names if name in sections)
    need = min(3, len(sections))
    return (len(matched) >= need), matched


def _extract_7z(source: Path, out: Path, tools: Toolset, timeout: float) -> tuple[bool, str, str]:
    if tools.seven is None:
        return False, "7z", "未找到 7z.exe（先运行 tools/fetch_unpack_tools.py）"
    out.mkdir(parents=True, exist_ok=True)
    command = [str(tools.seven), "x", str(source), f"-o{out}", "-y", "-bso0", "-bsp0",
               "-mmt=on"]
    return_code, stdout, stderr, timed_out = _run_tool(command, timeout, temp_dir=out.parent)
    if timed_out:
        return False, "7z", f"7z 超时（{timeout:g}s）"
    if return_code in (0, 1):
        return True, "7z", "" if return_code == 0 else "7z 有非致命警告（退出码 1）"
    return False, "7z", _tail(stderr or stdout) or f"7z 退出码 {return_code}"


def _extract_msi_stream(
    source: Path, out: Path, tools: Toolset, timeout: float, reason: str
) -> tuple[bool, str, str]:
    """msiexec 不可用/管理安装失败时的退路：7z 拆 CFB 流（不是安装树）。

    管理安装失败在真实样本里很常见（二进制表里没有文件、缺 AdminExecuteSequence、
    CustomAction 条件不满足、1603/1619 等）。失败不等于没证据：Binary 表里的
    自定义动作 DLL、内嵌 CAB、`!_StringData` 里的命令行都能被 7z 拆出来再扫，
    比「0 条目」有用得多，但语义上必须标成部分解包。
    """
    ok, tool, error = _extract_7z(source, out, tools, timeout)
    has_files = out.exists() and any(path.is_file() for path in out.rglob("*"))
    if ok and has_files:
        return True, "7z-msi-stream", f"{reason}；已回退 7z 拆流（不是完整安装树）"
    if not ok:
        return False, tool, f"{reason}；7z 回退失败：{error}"
    return False, tool, f"{reason}；7z 拆流后目录里没有文件"


def _extract_inno(source: Path, out: Path, tools: Toolset, timeout: float) -> tuple[bool, str, str]:
    if tools.inno is None:
        return False, "innoextract", "未找到 innoextract.exe（先运行 tools/fetch_unpack_tools.py）"
    out.mkdir(parents=True, exist_ok=True)
    command = [str(tools.inno), "-e", "-s", "-d", str(out), "-T", "none", str(source)]
    return_code, stdout, stderr, timed_out = _run_tool(command, timeout, temp_dir=out.parent)
    if timed_out:
        return False, "innoextract", f"innoextract 超时（{timeout:g}s）"
    if return_code == 0:
        return True, "innoextract", ""
    return False, "innoextract", _tail(stderr or stdout) or f"innoextract 退出码 {return_code}"


def _extract_zip_python(source: Path, out: Path, max_entry_bytes: int) -> tuple[bool, str, str]:
    """没有 7z 时的 ZIP-SFX 回退：在字节流里找可打开的 zip 偏移。"""
    try:
        if source.stat().st_size > 512 * 1024 * 1024:
            return False, "zipfile", "文件超过 512MB，跳过纯 Python ZIP 回退"
        blob = source.read_bytes()
    except OSError as exc:
        return False, "zipfile", f"读取失败：{exc}"
    cursor = 0
    while True:
        index = blob.find(ZIP_MAGIC, cursor)
        if index < 0:
            return False, "zipfile", "没有找到可打开的 ZIP 结构"
        cursor = index + 4
        try:
            with zipfile.ZipFile(io.BytesIO(blob[index:])) as archive:
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    relative = _safe_relative(info.filename)
                    if relative is None or info.file_size > max_entry_bytes:
                        continue
                    target = out.joinpath(*relative.parts)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(info) as handle:
                        payload = handle.read(max_entry_bytes + 1)
                    if len(payload) > max_entry_bytes:
                        continue
                    target.write_bytes(payload)
                return True, "zipfile", ""
        except (zipfile.BadZipFile, OSError):
            continue


def _extract_cab_python(source: Path, out: Path, timeout: float) -> tuple[bool, str, str]:
    """内嵌 CAB 回退：切出 CAB 头部交给系统 expand.exe。"""
    expand = shutil.which("expand.exe") or shutil.which("expand")
    if not expand:
        return False, "expand", "未找到 expand.exe"
    try:
        if source.stat().st_size > 512 * 1024 * 1024:
            return False, "expand", "文件超过 512MB，跳过 CAB 回退"
        blob = source.read_bytes()
    except OSError as exc:
        return False, "expand", f"读取失败：{exc}"
    index = blob.find(CAB_MAGIC)
    if index < 0:
        return False, "expand", "没有找到内嵌 CAB"
    cab_path = out.parent / "payload.cab"
    cab_path.write_bytes(blob[index:])
    out.mkdir(parents=True, exist_ok=True)
    # -I：按 CAB 内部文件名展开（不加会以 .cab 文件名写出内容），同时忽略目录结构，
    # 避免恶意 CAB 里的 ..\ 路径写出临时目录。
    return_code, stdout, stderr, timed_out = _run_tool(
        [str(expand), "-I", str(cab_path), "-F:*", str(out)], timeout, temp_dir=out.parent
    )
    if timed_out:
        return False, "expand", f"expand 超时（{timeout:g}s）"
    if return_code != 0:
        return False, "expand", _tail(stderr or stdout) or f"expand 退出码 {return_code}"
    return True, "expand", ""


def _extract_pyinstaller(source: Path, out: Path, max_entry_bytes: int) -> tuple[bool, str, str]:
    """进程内拆 PyInstaller CArchive；只读文件、不执行任何 Python 字节码。

    TOC 每条固定 18 字节头 + 名字：
        entry_len[u32] entry_pos[u32] data_len[u32] ulen[u32] flag[u8] type[c]
    名字长度 = entry_len - 18；entry_pos 相对包起点；flag=1 表示 zlib 压缩。
    解压用 ``decompressobj(max_length=ulen+1)`` 封顶，条目再受 ``max_entry_bytes`` 约束，
    双重上限防 zip 炸弹（恶意样本可以伪造 ulen 让解压无限膨胀）。
    """
    try:
        size = source.stat().st_size
        with source.open("rb") as handle:
            handle.seek(-PYINSTALLER_COOKIE_SIZE, os.SEEK_END)
            meta = _parse_pyinstaller_cookie(handle.read(PYINSTALLER_COOKIE_SIZE), size)
            if meta is None:
                return False, "pyinstaller", "PyInstaller cookie 结构校验失败"
            handle.seek(meta["package_start"] + meta["toc_offset"])
            toc_blob = handle.read(meta["toc_len"])
            entries: list[tuple[str, int, int, int, int, str]] = []
            offset = 0
            while offset + 18 <= len(toc_blob):
                entry_len, entry_pos, data_len, ulen, flag, type_char = struct.unpack(
                    "!IIIIBc", toc_blob[offset : offset + 18]
                )
                if entry_len < 18 or offset + entry_len > len(toc_blob):
                    break
                raw_name = toc_blob[offset + 18 : offset + entry_len].split(b"\x00")[0]
                name = raw_name.decode("utf-8", "replace") or f"entry_{len(entries)}"
                entries.append((name, entry_pos, data_len, ulen, flag, type_char.decode("latin1")))
                offset += entry_len
            if not entries:
                return False, "pyinstaller", "TOC 为空（不是标准 PyInstaller 归档）"

            out.mkdir(parents=True, exist_ok=True)
            written = skipped = total_bytes = 0
            type_hist: dict[str, int] = {}
            for index, (name, entry_pos, data_len, ulen, flag, type_char) in enumerate(entries):
                expected = ulen if (flag and ulen > 0) else data_len
                if expected <= 0 or expected > max_entry_bytes or expected > PYINSTALLER_MAX_INFLATE:
                    skipped += 1
                    continue
                handle.seek(meta["package_start"] + entry_pos)
                blob = handle.read(data_len)
                if len(blob) != data_len:
                    skipped += 1
                    continue
                if flag:
                    try:
                        stream = zlib.decompressobj()
                        chunk = stream.decompress(blob, expected + 1)
                        if stream.unconsumed_tail:
                            raise zlib.error("解压超出声明长度（疑似伪造 ulen）")
                    except zlib.error:
                        skipped += 1
                        continue
                    if len(chunk) != expected:
                        # 声明长度与实际不符：保留实际内容，不因一个坏条目放弃整包
                        if not chunk:
                            skipped += 1
                            continue
                else:
                    chunk = blob
                relative = _safe_relative(name)
                if relative is None:
                    relative = Path(f"entry_{index:04d}")
                # 前缀序号防止同名覆盖（TOC 名字理论上唯一，但恶意包可以伪造重名）
                relative = relative.parent / f"{index:04d}_{relative.name}"
                target = out / relative
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(chunk)
                except OSError:
                    skipped += 1
                    continue
                written += 1
                total_bytes += len(chunk)
                type_hist[type_char] = type_hist.get(type_char, 0) + 1
            if written <= 0:
                return False, "pyinstaller", f"TOC {len(entries)} 条但全部超出预算/损坏"
            note = (
                f"PyInstaller 归档：TOC {len(entries)} 条，写出 {written} 个（{total_bytes:,} 字节），"
                f"跳过 {skipped} 个；条型 {dict(sorted(type_hist.items()))}"
            )
            return True, "pyinstaller", note
    except OSError as exc:
        return False, "pyinstaller", f"读取归档失败：{exc}"
    except Exception as exc:  # noqa: BLE001 - 解包器异常不能吞样本扫描
        return False, "pyinstaller", f"{type(exc).__name__}: {exc}"


def _extract_dispatch(
    fmt: InstallerFormat,
    source: Path,
    out: Path,
    tools: Toolset,
    timeout: float,
    max_entry_bytes: int,
    allow_msiexec: bool = True,
) -> tuple[bool, str, str]:
    if fmt.key == "pyinstaller":
        return _extract_pyinstaller(source, out, max_entry_bytes)
    if fmt.key == "msi":
        if allow_msiexec:
            ok, tool, error = _extract_msi(source, out, tools, timeout)
            if ok:
                return ok, tool, error
            # 管理安装失败不代表包里没东西：退到 7z 拆流，保住 Binary 表/CAB 证据。
            return _extract_msi_stream(
                source, out, tools, timeout, f"msiexec 管理安装失败（{error}）"
            )
        # 安全开关：不运行 msiexec（恶意 MSI 的 CustomAction 可能在管理安装里执行），
        # 退到 7z 提取 CFB 流/内嵌 CAB。语义是“拆流”，不是完整安装树。
        return _extract_msi_stream(source, out, tools, timeout, "msiexec 已禁用")
    if fmt.key == "inno":
        ok, tool, error = _extract_inno(source, out, tools, timeout)
        if ok:
            return ok, tool, error
        # 老版本/魔改 Inno（innoextract 报 Unexpected setup loader revision）：
        # 7z 有时能打开，作为回退；都失败就如实返回失败原因。
        if tools.seven is not None:
            ok2, tool2, error2 = _extract_7z(source, out, tools, timeout)
            if ok2 and any(path.is_file() for path in out.rglob("*")):
                # 7z 对 PE 只能提取节区/资源（Type=PE），不是安装树：必须标记为
                # 「部分解包」，否则引擎 §6.7 会把资料文件当内层清白，放过魔改 Inno。
                dump, matched = _seven_pe_metadata_dump(out, source)
                detail = (
                    "7z 只能提取 PE 节区/资源（" + "、".join(matched[:3]) + "）"
                    if dump else "7z 解出的是外层归档内容"
                )
                return True, "7z-pe-metadata", (
                    f"innoextract 失败（{error}）；{detail}，不是安装树，按部分解包处理"
                )
        return False, tool, error
    if fmt.key in ("nsis", "7z-sfx", "rar-sfx"):
        if tools.seven is None:
            return False, fmt.extractor, "未找到 7z.exe（先运行 tools/fetch_unpack_tools.py）"
        ok, tool, error = _extract_7z(source, out, tools, timeout)
        if ok:
            dump, matched = _seven_pe_metadata_dump(out, source)
            if dump:
                # 内嵌归档打不开时 7z 会退化成 PE 格式提取：清掉假条目并如实失败，
                # 不能把「外层 PE 的节区/资源」当成安装包载荷。
                shutil.rmtree(out, ignore_errors=True)
                return False, "7z", (
                    "7z 未能打开内嵌归档，退化成按 PE 格式拆节区/资源（"
                    + "、".join(matched[:4])
                    + "），不是安装树：按解包失败如实报告"
                )
        return ok, tool, error
    if fmt.key == "zip-sfx":
        # zipfile 从内嵌 ZIP 起点精确解析；7z 打不开时再退到 7z.exe。
        ok, tool, error = _extract_zip_python(source, out, max_entry_bytes)
        if ok:
            return ok, tool, error
        if tools.seven is not None:
            ok, seven_tool, seven_error = _extract_7z(source, out, tools, timeout)
            if ok:
                dump, matched = _seven_pe_metadata_dump(out, source)
                if not dump:
                    return ok, seven_tool, error or seven_error
                shutil.rmtree(out, ignore_errors=True)
                return False, seven_tool, (
                    f"zipfile: {error}；7z: 只拆出 PE 节区/资源（"
                    + "、".join(matched[:3]) + "），不是安装树"
                )
            return False, seven_tool, f"zipfile: {error}；7z: {seven_error}"
        return ok, tool, error
    if fmt.key == "cab-sfx":
        ok, tool, error = _extract_cab_python(source, out, timeout)
        if ok:
            return ok, tool, error
        if tools.seven is not None:
            ok, seven_tool, seven_error = _extract_7z(source, out, tools, timeout)
            if ok:
                dump, matched = _seven_pe_metadata_dump(out, source)
                if not dump:
                    return ok, seven_tool, error or seven_error
                shutil.rmtree(out, ignore_errors=True)
                return False, seven_tool, (
                    f"expand: {error}；7z: 只拆出 PE 节区/资源（"
                    + "、".join(matched[:3]) + "），不是安装树"
                )
            return False, seven_tool, f"expand: {error}；7z: {seven_error}"
        return ok, tool, error
    if fmt.key == "installshield":
        # InstallShield 没有可靠的通用解包器：先让 7z 试，再回退内嵌 CAB。
        errors: list[str] = []
        if tools.seven is not None:
            ok, tool, error = _extract_7z(source, out, tools, timeout)
            if ok and any(path.is_file() for path in out.rglob("*")):
                dump, matched = _seven_pe_metadata_dump(out, source)
                if not dump:
                    return True, tool, error
                # 只拆到 PE 节区/资源：清掉假条目，继续 CAB 回退
                shutil.rmtree(out, ignore_errors=True)
                errors.append(
                    "7z: 只拆出 PE 节区/资源（" + "、".join(matched[:3]) + "），不是安装树"
                )
            else:
                errors.append(f"7z: {error or '没有解出文件'}")
        ok, tool, error = _extract_cab_python(source, out, timeout)
        if ok:
            return True, tool, "；".join(errors)
        errors.append(f"expand: {error}")
        return False, "7z/cab", "InstallShield 无专用解包器；回退也失败：" + "；".join(errors)
    if fmt.key == "generic-sfx":
        # Wise / Setup Factory / InstallAware / Advanced Installer / WiX Burn：
        # 没有专用解包器，7z 优先、CAB 回退；失败要如实说「未能拆开」，不假装成功。
        errors = []
        if tools.seven is not None:
            ok, tool, error = _extract_7z(source, out, tools, timeout)
            if ok and any(path.is_file() for path in out.rglob("*")):
                dump, matched = _seven_pe_metadata_dump(out, source)
                if not dump:
                    return True, tool, error
                # 普通 PE + 安装器标记字符串会走到这里：7z 的 PE 格式提取不是安装树
                shutil.rmtree(out, ignore_errors=True)
                errors.append(
                    "7z: 只拆出 PE 节区/资源（" + "、".join(matched[:3]) + "），不是安装树"
                )
            else:
                errors.append(f"7z: {error or '没有解出文件'}")
        else:
            errors.append("7z: 未找到 7z.exe")
        ok, tool, error = _extract_cab_python(source, out, timeout)
        if ok and any(path.is_file() for path in out.rglob("*")):
            return True, tool, "；".join(errors)
        errors.append(f"expand: {error}")
        return False, "7z/cab", "无专用解包器，回退也失败：" + "；".join(errors)
    if fmt.key == "appx":
        # MSIX/APPX 本质是 ZIP：zipfile 从 0 精确解析，失败再退 7z。
        ok, tool, error = _extract_zip_python(source, out, max_entry_bytes)
        if ok:
            return ok, tool, error
        if tools.seven is not None:
            ok2, tool2, error2 = _extract_7z(source, out, tools, timeout)
            if ok2:
                return ok2, tool2, error or error2
        return False, tool, f"zipfile 失败（{error}），7z 不可用或也失败"
    return False, fmt.extractor, f"未知安装包格式：{fmt.key}"


# --------------------------------------------------------------------------- 条目收集


def _safe_relative(name: str) -> Path | None:
    text = name.replace("\\", "/")
    if text.startswith("/") or (len(text) > 1 and text[1] == ":"):
        return None
    parts = [part for part in text.split("/") if part not in ("", ".", "..")]
    if not parts:
        return None
    return Path(*parts)


def _mostly_text(data: bytes) -> bool:
    sample = data[:4096]
    if not sample:
        return False
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\x00" in sample:
        return False
    printable = sum(1 for byte in sample if 9 <= byte <= 13 or 32 <= byte <= 126 or byte >= 0x80)
    return printable / len(sample) > 0.92


def _detect_entry_type(name: str, data: bytes) -> str:
    if _looks_like_pe(data):
        return "pe"
    if data.startswith(ZIP_MAGIC):
        return "zip"
    if data.startswith(SEVENZIP_MAGIC):
        return "7z"
    if data.startswith(CAB_MAGIC):
        return "cab"
    if data.startswith(RAR_MAGIC):
        return "rar"
    if data.startswith(CFB_MAGIC):
        return "cfb"
    suffix = Path(name).suffix.lower()
    if suffix in SCRIPT_EXTENSIONS:
        return "script"
    if suffix in TEXT_EXTENSIONS or _mostly_text(data):
        return "text"
    return "binary"


def _entry_rank(relative: str) -> tuple[int, str]:
    """条目优先级：EXE 类载荷最先，其次 DLL/PYD，再次归档、脚本，最后数据文件。

    安装包内层的恶意载荷绝大多数是 EXE 或 DLL/PYD；_collect_entries 先按
    ``(优先级, 体积, 名字)`` 排序再套体积预算，保证「预算花在载荷上」，而不是
    先被几百个 20KB 的 api-ms-win 转发 DLL 吃满。
    """
    suffix = Path(relative).suffix.lower()
    if suffix in EXE_LIKE_EXTENSIONS:
        priority = 0
    elif suffix in DLL_LIKE_EXTENSIONS:
        priority = 1
    elif suffix in ARCHIVE_EXTENSIONS:
        priority = 2
    elif suffix in SCRIPT_EXTENSIONS:
        priority = 3
    else:
        priority = 4
    return priority, relative.lower()


def _collect_entries(
    out: Path,
    prefix: str,
    max_entries: int,
    max_total_bytes: int,
    max_entry_bytes: int,
    notes: list[str],
) -> tuple[list[UnpackedEntry], int, int]:
    """从解包目录读回文件，PE/可执行文件优先，严格受条目/体积上限约束。"""
    files: list[Path] = []
    for path in out.rglob("*"):
        try:
            if path.is_file() and not path.is_symlink():
                files.append(path)
        except OSError:
            continue
    def _rank_key(path: Path) -> tuple:
        relative = str(path.relative_to(out)).replace("\\", "/")
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        priority, name = _entry_rank(relative)
        return priority, size, name

    files.sort(key=_rank_key)
    entries: list[UnpackedEntry] = []
    skipped = 0
    total_bytes = 0
    note_limit = 24

    def _note(message: str) -> None:
        # 预算截断的条目可能上千条，笔记必须封顶，否则报告 JSON 会被刷爆
        if len(notes) < note_limit:
            notes.append(message)
        elif len(notes) == note_limit:
            notes.append("（被预算截断的条目过多，其余不再逐条列出）")

    for path in files:
        if len(entries) >= max_entries:
            skipped += len(files) - len(entries)
            _note(f"达到条目上限 {max_entries}，其余 {skipped} 个文件未读取")
            break
        try:
            size = path.stat().st_size
        except OSError:
            continue
        relative = str(path.relative_to(out)).replace("\\", "/")
        if size <= 0:
            skipped += 1
            continue
        if size > max_entry_bytes:
            skipped += 1
            _note(f"跳过超大条目 {relative}（{size:,} 字节 > 单条上限 {max_entry_bytes:,}）")
            continue
        if total_bytes + size > max_total_bytes:
            skipped += 1
            _note(f"跳过 {relative}（{size:,} 字节）：会超过总体积上限 {max_total_bytes:,}")
            continue
        try:
            data = path.read_bytes()
        except OSError:
            skipped += 1
            continue
        total_bytes += len(data)
        entries.append(UnpackedEntry(f"{prefix}:{relative}", data, _detect_entry_type(relative, data)))
    return entries, skipped, total_bytes


def _sniff_file_type(path: Path, name: str) -> str:
    """按内容（前 8KB）+ 扩展名判断条目类型，不需要把整个文件读进内存。"""
    try:
        with path.open("rb") as fh:
            head = fh.read(8192)
    except OSError:
        return "binary"
    return _detect_entry_type(name, head)


def _collect_entry_files(
    out: Path,
    prefix: str,
    max_entries: int,
    max_total_bytes: int,
    max_entry_bytes: int,
    notes: list[str],
) -> tuple[list[EntryFile], int, int]:
    """只登记解包目录里的文件路径（不读内容），供「完整扫描」逐文件喂模型。"""
    files: list[Path] = []
    for path in out.rglob("*"):
        try:
            if path.is_file() and not path.is_symlink():
                files.append(path)
        except OSError:
            continue

    def _rank_key(path: Path) -> tuple:
        relative = str(path.relative_to(out)).replace("\\", "/")
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        priority, name = _entry_rank(relative)
        return priority, size, name

    files.sort(key=_rank_key)
    entry_files: list[EntryFile] = []
    skipped = 0
    total_bytes = 0
    note_limit = 24

    def _note(message: str) -> None:
        if len(notes) < note_limit:
            notes.append(message)
        elif len(notes) == note_limit:
            notes.append("（被预算截断的条目过多，其余不再逐条列出）")

    for path in files:
        if max_entries and len(entry_files) >= max_entries:
            skipped += len(files) - len(entry_files)
            _note(f"达到条目上限 {max_entries}，其余 {skipped} 个文件未登记")
            break
        try:
            size = path.stat().st_size
        except OSError:
            continue
        relative = str(path.relative_to(out)).replace("\\", "/")
        if size <= 0:
            skipped += 1
            continue
        if max_entry_bytes and size > max_entry_bytes:
            skipped += 1
            _note(f"跳过超大条目 {relative}（{size:,} 字节 > 单条上限 {max_entry_bytes:,}）")
            continue
        if max_total_bytes and total_bytes + size > max_total_bytes:
            skipped += 1
            _note(f"跳过 {relative}（{size:,} 字节）：会超过总体积上限 {max_total_bytes:,}")
            continue
        entry_files.append(EntryFile(f"{prefix}:{relative}", path, size, _sniff_file_type(path, relative)))
        total_bytes += size
    return entry_files, skipped, total_bytes


# --------------------------------------------------------------------------- 主入口


def _work_on_path(
    source: Path,
    work: Path,
    fmt: InstallerFormat | None,
    max_entries: int,
    max_total_bytes: int,
    max_entry_bytes: int,
    timeout: float,
    tools_dir: str | Path | None,
    allow_msiexec: bool = True,
    files_mode: bool = False,
) -> InstallerReport:
    report = InstallerReport(path=str(source), elapsed_ms=0)
    started = time.perf_counter()
    if fmt is None:
        report.format = ""
        report.label = "未识别"
        report.reason = "未识别为受支持的安装包格式（MSI/NSIS/Inno/InstallShield/PyInstaller/自解压 EXE）"
        report.elapsed_ms = int((time.perf_counter() - started) * 1000)
        return report

    report.format = fmt.key
    report.label = fmt.label
    report.evidence = fmt.evidence
    report.attempted = True
    tools = resolve_tools(tools_dir)
    out = work / "files"
    try:
        ok, tool, error = _extract_dispatch(
            fmt, source, out, tools, timeout, max_entry_bytes, allow_msiexec=allow_msiexec
        )
        report.tool = tool
        if ok and error:
            report.notes.append(error)
        if tool == "7z-pe-metadata":
            report.partial = True
            report.reason = "Inno 头损坏/伪造：7z 只提取 PE 节区/资源，不是安装树"
        if tool == "7z-msi-stream":
            # 拆流不是安装树：条目数、内层扫描都有效，但必须标部分解包
            report.partial = True
            report.reason = report.reason or "MSI 用 7z 拆流（不是完整安装树）"
        if tools.seven is not None and tool == "7z":
            report.tool = f"7z（{tools.seven_version.split(' : ')[0]}）"
        elif tool == "7z-msi-stream" and tools.seven is not None:
            report.tool = f"7z-msi-stream（{tools.seven_version.split(' : ')[0]}）"
        elif tool == "innoextract" and tools.inno_version:
            report.tool = tools.inno_version
        files_on_disk = sum(1 for path in out.rglob("*") if path.is_file()) if out.exists() else 0
        report.files_on_disk = files_on_disk
        if files_on_disk:
            if files_mode:
                # 完整扫描模式：只登记路径，不把内容读进内存
                entry_files, skipped, total_bytes = _collect_entry_files(
                    out, fmt.key, max_entries, max_total_bytes, max_entry_bytes, report.notes
                )
                report.entry_files = entry_files
                report.workdir = str(work)
                report.notes.append(
                    f"磁盘上 {files_on_disk} 个文件，登记 {len(entry_files)} 个（{total_bytes:,} 字节），"
                    f"跳过 {skipped} 个"
                )
            else:
                entries, skipped, total_bytes = _collect_entries(
                    out, fmt.key, max_entries, max_total_bytes, max_entry_bytes, report.notes
                )
                report.entries = entries
                report.notes.append(
                    f"磁盘上 {files_on_disk} 个文件，读入 {len(entries)} 个（{total_bytes:,} 字节），跳过 {skipped} 个"
                )
            report.skipped = skipped
            if not ok:
                report.partial = True
                report.reason = f"部分解包：{error}" if error else "部分解包"
        else:
            report.failed = True
            report.reason = error or "解包完成但目录里没有文件"
        if not report.failed:
            if files_mode and not report.entry_files:
                report.failed = True
                report.reason = report.reason or "解包后没有可读取的文件"
            elif not files_mode and not report.entries:
                report.failed = True
                report.reason = report.reason or "解包后没有可读取的文件"
    except Exception as exc:  # 任何意外都要如实失败，不能吞掉
        report.failed = True
        report.reason = f"{type(exc).__name__}: {exc}"
    finally:
        report.elapsed_ms = int((time.perf_counter() - started) * 1000)
    return report


def unpack_installer_report(
    path: str | Path,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    timeout: float = DEFAULT_TIMEOUT,
    temp_dir: str | Path | None = None,
    tools_dir: str | Path | None = None,
    max_entry_bytes: int | None = None,
    format_hint: InstallerFormat | str | None = None,
    allow_msiexec: bool = True,
) -> InstallerReport:
    """解包安装包并返回完整报告（含 failed/reason/耗时/工具）。

    ``allow_msiexec=False`` 时不运行 msiexec（恶意 MSI 的 CustomAction 可能在
    管理安装里执行），改用 7z 提取 CFB 流/内嵌 CAB，语义是「拆流」而非完整安装树。
    """
    source = Path(path)
    max_entries = _clamp_budget(max_entries, HARD_MAX_ENTRIES)
    max_total_bytes = _clamp_budget(max_total_bytes, HARD_MAX_TOTAL_BYTES)
    max_entry_bytes = (
        max_total_bytes if max_entry_bytes is None
        else _clamp_budget(max_entry_bytes, HARD_MAX_TOTAL_BYTES)
    )
    if not source.is_file():
        report = InstallerReport(path=str(source), attempted=False, failed=True, reason="文件不存在")
        return report

    fmt: InstallerFormat | None
    detect_started = time.perf_counter()
    if isinstance(format_hint, InstallerFormat):
        fmt = format_hint
    elif isinstance(format_hint, str) and format_hint:
        fmt = next((item for item in _ALL_FORMATS if item.key == format_hint), None)
    else:
        fmt = detect_installer_file(source)
    detect_ms = int((time.perf_counter() - detect_started) * 1000)
    work = _new_workdir(temp_dir)
    try:
        report = _work_on_path(
            source.resolve(),
            work,
            fmt,
            max_entries,
            max_total_bytes,
            max_entry_bytes,
            float(timeout),
            tools_dir,
            allow_msiexec=allow_msiexec,
        )
        report.detect_ms = detect_ms
        return report
    finally:
        shutil.rmtree(work, ignore_errors=True)


def unpack_installer(
    path: str | Path,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    timeout: float = DEFAULT_TIMEOUT,
    temp_dir: str | Path | None = None,
    tools_dir: str | Path | None = None,
    max_entry_bytes: int | None = None,
    format_hint: InstallerFormat | str | None = None,
    allow_msiexec: bool = True,
) -> list[UnpackedEntry]:
    """统一接口：解包安装包，返回解出的内层文件列表。失败时返回空列表。

    需要失败原因时用 :func:`unpack_installer_report`（会带 ``failed``/``reason``）。
    """
    return unpack_installer_report(
        path,
        max_entries=max_entries,
        max_total_bytes=max_total_bytes,
        timeout=timeout,
        temp_dir=temp_dir,
        tools_dir=tools_dir,
        max_entry_bytes=max_entry_bytes,
        format_hint=format_hint,
        allow_msiexec=allow_msiexec,
    ).entries


def unpack_installer_bytes(
    data: bytes,
    suffix: str = ".exe",
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    timeout: float = DEFAULT_TIMEOUT,
    temp_dir: str | Path | None = None,
    tools_dir: str | Path | None = None,
    max_entry_bytes: int | None = None,
    filename: str | None = None,
    allow_msiexec: bool = True,
) -> InstallerReport:
    """内存字节版：给 Enzyme 用。写完源文件、解包、读回，最后连源文件一起删。"""
    entries_budget = _clamp_budget(max_entries, HARD_MAX_ENTRIES)
    total_budget = _clamp_budget(max_total_bytes, HARD_MAX_TOTAL_BYTES)
    entry_budget = (
        total_budget if max_entry_bytes is None
        else _clamp_budget(max_entry_bytes, HARD_MAX_TOTAL_BYTES)
    )
    work = _new_workdir(temp_dir)
    try:
        safe_suffix = suffix if suffix.startswith(".") else f".{suffix}"
        source = work / f"source{safe_suffix}"
        source.write_bytes(data)
        detect_started = time.perf_counter()
        fmt = detect_installer(data, filename or source.name)
        detect_ms = int((time.perf_counter() - detect_started) * 1000)
        report = _work_on_path(
            source,
            work,
            fmt,
            entries_budget,
            total_budget,
            entry_budget,
            float(timeout),
            tools_dir,
            allow_msiexec=allow_msiexec,
        )
        report.detect_ms = detect_ms
        return report
    finally:
        shutil.rmtree(work, ignore_errors=True)


def unpack_installer_bytes_tree(
    data: bytes,
    suffix: str = ".exe",
    max_entries: int = 0,
    max_total_bytes: int = 0,
    timeout: float = DEFAULT_TIMEOUT,
    temp_dir: str | Path | None = None,
    tools_dir: str | Path | None = None,
    max_entry_bytes: int | None = None,
    filename: str | None = None,
    allow_msiexec: bool = True,
) -> tuple[InstallerReport, list[EntryFile]]:
    """完整扫描用：解包到磁盘目录并保留，只返回文件路径清单。

    ``max_entries`` / ``max_total_bytes`` 传 0 表示不限（仍有 ``HARD_MAX_*`` 安全网）。
    调用方负责用 :func:`cleanup_installer_workdir` 删除 ``report.workdir``。
    """
    entries_budget = _clamp_budget(max_entries, HARD_MAX_ENTRIES)
    total_budget = _clamp_budget(max_total_bytes, HARD_MAX_TOTAL_BYTES)
    entry_budget = (
        total_budget if max_entry_bytes is None
        else _clamp_budget(max_entry_bytes, HARD_MAX_TOTAL_BYTES)
    )
    work = _new_workdir(temp_dir)
    try:
        safe_suffix = suffix if suffix.startswith(".") else f".{suffix}"
        source = work / f"source{safe_suffix}"
        source.write_bytes(data)
        detect_started = time.perf_counter()
        fmt = detect_installer(data, filename or source.name)
        detect_ms = int((time.perf_counter() - detect_started) * 1000)
        report = _work_on_path(
            source,
            work,
            fmt,
            entries_budget,
            total_budget,
            entry_budget,
            float(timeout),
            tools_dir,
            allow_msiexec=allow_msiexec,
            files_mode=True,
        )
        report.detect_ms = detect_ms
        report.workdir = str(work)
        return report, report.entry_files
    except Exception:
        shutil.rmtree(work, ignore_errors=True)
        raise


def unpack_installer_tree(
    path: str | Path,
    max_entries: int = 0,
    max_total_bytes: int = 0,
    timeout: float = DEFAULT_TIMEOUT,
    temp_dir: str | Path | None = None,
    tools_dir: str | Path | None = None,
    max_entry_bytes: int | None = None,
    format_hint: InstallerFormat | str | None = None,
    allow_msiexec: bool = True,
) -> tuple[InstallerReport, list[EntryFile]]:
    """按路径版完整解包：目录保留在磁盘上，返回路径清单，语义同 bytes_tree。"""
    source = Path(path)
    if not source.is_file():
        report = InstallerReport(path=str(source), attempted=False, failed=True, reason="文件不存在")
        return report, []
    fmt: InstallerFormat | None = None
    if isinstance(format_hint, InstallerFormat):
        fmt = format_hint
    elif isinstance(format_hint, str) and format_hint:
        fmt = next((item for item in _ALL_FORMATS if item.key == format_hint), None)
    else:
        fmt = detect_installer_file(source)
    entries_budget = _clamp_budget(max_entries, HARD_MAX_ENTRIES)
    total_budget = _clamp_budget(max_total_bytes, HARD_MAX_TOTAL_BYTES)
    entry_budget = (
        total_budget if max_entry_bytes is None
        else _clamp_budget(max_entry_bytes, HARD_MAX_TOTAL_BYTES)
    )
    work = _new_workdir(temp_dir)
    try:
        report = _work_on_path(
            source.resolve(),
            work,
            fmt,
            entries_budget,
            total_budget,
            entry_budget,
            float(timeout),
            tools_dir,
            allow_msiexec=allow_msiexec,
            files_mode=True,
        )
        report.workdir = str(work)
        return report, report.entry_files
    except Exception:
        shutil.rmtree(work, ignore_errors=True)
        raise


def cleanup_installer_workdir(report: InstallerReport) -> None:
    """删除完整解包保留的临时目录（调用方扫描完必须调一次）。"""
    if report.workdir:
        shutil.rmtree(report.workdir, ignore_errors=True)
        report.workdir = ""


_ALL_FORMATS: tuple[InstallerFormat, ...] = (
    InstallerFormat("msi", "MSI (Windows Installer)", "CFB/OLE 魔数 D0CF11E0", 0, "msiexec"),
    InstallerFormat("nsis", "NSIS", "0xDEADBEEF + NullsoftInst", 0, "7z"),
    InstallerFormat("inno", "Inno Setup", "Inno Setup Setup Data / rDlPtS02", 0, "innoextract"),
    InstallerFormat("installshield", "InstallShield", "InstallShield（前 512KB）", 0, "7z/cab"),
    InstallerFormat("7z-sfx", "7z 自解压", "overlay + 7z 魔数", 0, "7z"),
    InstallerFormat("rar-sfx", "RAR 自解压", "overlay + Rar! 魔数", 0, "7z"),
    InstallerFormat("zip-sfx", "ZIP 自解压", "overlay + PK 魔数", 0, "zipfile/7z"),
    InstallerFormat("cab-sfx", "CAB 自解压", "overlay + MSCF 魔数", 0, "expand/7z"),
    InstallerFormat("pyinstaller", "PyInstaller 单文件包", "尾部 MEI cookie", 0, "pyinstaller"),
    InstallerFormat("appx", "MSIX/APPX 包", "PK 魔数 + AppxManifest", 0, "zipfile"),
    InstallerFormat("generic-sfx", "其他安装器（7z 尝试）", "Wise/SetupFactory/InstallAware/Advanced/WiX 标记", 0, "7z/cab"),
)
