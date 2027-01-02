"""烛龙对象类型识别引擎。

火绒 Cobra 的第一层能力是「对象类型识别引擎」：先根据文件内容（而不是只看扩展名）
识别扫描对象，再把静态属性交给核心调度器决定跑哪些扫描核心。本模块不依赖外部命令，
只读字节，解析失败时保守回落到 binary/text，绝不抛出异常中断扫描。
"""
from __future__ import annotations

import io
import math
import struct
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = ["ObjectIdentity", "find_embedded_pe_offsets", "identify_object", "pe_layout_info"]

_PE_MACHINE = {
    0x014C: "i386",
    0x8664: "amd64",
    0x01C0: "arm",
    0x01C4: "armv7",
    0xAA64: "arm64",
    0x0200: "ia64",
}

_SCRIPT_EXTS = {".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse",
                ".wsf", ".wsh", ".hta", ".sh", ".bash", ".py", ".pl", ".rb"}
_ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".cab", ".gz", ".tar", ".tgz", ".bz2", ".xz"}
_OFFICE_EXTS = {".doc", ".docx", ".docm", ".dot", ".dotm", ".xls", ".xlsx", ".xlsm",
                ".xlsb", ".xlt", ".xltm", ".ppt", ".pptx", ".pptm", ".pot", ".potm"}
_PE_EXTS = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".efi"}
_ELF_EXTS = {".elf", ".so", ".o", ".ko"}
_TEXT_EXTS = {".txt", ".log", ".md", ".json", ".xml", ".csv", ".ini", ".cfg", ".yaml", ".yml"}
_HTML_EXTS = {".html", ".htm", ".xhtml", ".shtml", ".hta"}

_EXT_FAMILY: dict[str, str] = {}
for _ext in _PE_EXTS:
    _EXT_FAMILY[_ext] = "pe"
for _ext in _OFFICE_EXTS:
    _EXT_FAMILY[_ext] = "office"
for _ext in _SCRIPT_EXTS:
    _EXT_FAMILY[_ext] = "script"
for _ext in _ARCHIVE_EXTS:
    _EXT_FAMILY[_ext] = "archive"
for _ext in _ELF_EXTS:
    _EXT_FAMILY[_ext] = "elf"
for _ext in _HTML_EXTS:
    _EXT_FAMILY[_ext] = "html"
for _ext in _TEXT_EXTS:
    _EXT_FAMILY[_ext] = "text"
_EXT_FAMILY.update({
    ".rtf": "rtf", ".pdf": "pdf", ".lnk": "lnk", ".apk": "apk",
    ".dex": "dex", ".class": "java", ".jar": "archive",
})

_KIND_FAMILY = {
    "pe32": "pe", "pe64": "pe", "dotnet": "pe", "elf32": "elf", "elf64": "elf",
    "macho32": "macho", "macho64": "macho",
    "ooxml": "office", "ooxml_macro": "office", "ole2": "office",
    "rtf": "rtf", "pdf": "pdf", "lnk": "lnk", "html": "html", "hta": "html",
    "script_bat": "script", "script_ps1": "script", "script_vbs": "script",
    "script_js": "script", "script_shell": "script", "script_python": "script",
    "script": "script",
    "archive_zip": "archive", "archive_rar": "archive", "archive_7z": "archive",
    "archive_cab": "archive", "archive_gzip": "archive", "apk": "apk",
    "dex": "dex", "class": "java", "text": "text", "binary": "binary",
}

_KIND_LABEL = {
    "pe32": "PE32 可执行文件",
    "pe64": "PE64 可执行文件",
    "dotnet": ".NET PE 程序集",
    "elf32": "ELF32 可执行文件",
    "elf64": "ELF64 可执行文件",
    "macho32": "Mach-O 32 位可执行文件",
    "macho64": "Mach-O 64 位可执行文件",
    "ooxml": "OOXML 办公文档",
    "ooxml_macro": "OOXML 宏文档",
    "ole2": "OLE/CFB 复合文档（Office 97-2003）",
    "rtf": "RTF 富文本文档",
    "pdf": "PDF 文档",
    "lnk": "Windows 快捷方式",
    "html": "HTML 页面",
    "hta": "HTML 应用程序（HTA）",
    "script_bat": "批处理脚本（BAT/CMD）",
    "script_ps1": "PowerShell 脚本",
    "script_vbs": "VBScript 脚本",
    "script_js": "JavaScript 脚本",
    "script_shell": "Shell 脚本",
    "script_python": "Python 脚本",
    "script": "脚本文件",
    "archive_zip": "ZIP 压缩包",
    "archive_rar": "RAR 压缩包",
    "archive_7z": "7-Zip 压缩包",
    "archive_cab": "CAB 压缩包",
    "archive_gzip": "GZip 压缩包",
    "apk": "Android APK 安装包",
    "dex": "Dalvik DEX 字节码",
    "class": "Java Class 字节码",
    "text": "纯文本",
    "binary": "未知二进制",
    "empty": "空文件",
}

_PLATFORM = {
    "pe32": "windows", "pe64": "windows", "dotnet": "windows", "lnk": "windows",
    "hta": "windows", "script_bat": "windows", "script_ps1": "windows",
    "script_vbs": "windows", "script_js": "windows",
    "elf32": "linux", "elf64": "linux", "script_shell": "linux",
    "macho32": "macos", "macho64": "macos",
    "ooxml": "document", "ooxml_macro": "document", "ole2": "document",
    "rtf": "document", "pdf": "document", "html": "web", "apk": "android",
    "dex": "android", "class": "java",
}


@dataclass
class ObjectIdentity:
    kind: str = "binary"
    label: str = ""
    platform: str = "unknown"
    confidence: float = 0.5
    executable: bool = False
    script: bool = False
    macro_capable: bool = False
    container: bool = False
    dispatch: list[str] = field(default_factory=list)
    attributes: dict[str, Any] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "label": self.label or _KIND_LABEL.get(self.kind, self.kind),
            "platform": self.platform,
            "confidence": round(float(self.confidence), 3),
            "executable": bool(self.executable),
            "script": bool(self.script),
            "macro_capable": bool(self.macro_capable),
            "container": bool(self.container),
            "dispatch": list(self.dispatch),
            "attributes": dict(self.attributes),
            "reasons": list(self.reasons[:8]),
        }


def _u16(data: bytes, off: int) -> int | None:
    if off < 0 or off + 2 > len(data):
        return None
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int | None:
    if off < 0 or off + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, off)[0]


def _entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    if len(sample) >= 2048:
        try:
            import numpy as np

            counts = np.bincount(np.frombuffer(sample, dtype=np.uint8), minlength=256)
            nz = counts[counts > 0].astype(np.float64)
            probs = nz / float(len(sample))
            return float(-np.sum(probs * np.log2(probs)))
        except Exception:  # noqa: BLE001 - 缺 numpy 时退回纯 Python
            pass
    counts = Counter(sample)
    total = len(sample)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def pe_layout_info(data: bytes) -> dict[str, Any] | None:
    """轻量解析 PE 头与节表，不依赖 pefile；解析失败返回 None。"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = _u32(data, 0x3C)
    if not e_lfanew or e_lfanew < 0x40 or e_lfanew + 24 > len(data):
        return None
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    coff = e_lfanew + 4
    machine = _u16(data, coff) or 0
    num_sections = _u16(data, coff + 2) or 0
    opt_size = _u16(data, coff + 16) or 0
    characteristics = _u16(data, coff + 18) or 0
    opt = coff + 20
    if opt + 2 > len(data):
        return None
    magic = _u16(data, opt)
    if magic not in (0x10B, 0x20B):
        return None
    is64 = magic == 0x20B
    if opt + (112 if is64 else 96) > len(data):
        return None
    entry_rva = _u32(data, opt + 16) or 0
    subsystem = _u16(data, opt + 68) or 0
    num_rva = _u32(data, opt + (108 if is64 else 92)) or 0
    dir_table = opt + (112 if is64 else 96)
    dirs: list[tuple[int, int]] = []
    for idx in range(min(int(num_rva), 16)):
        off = dir_table + idx * 8
        if off + 8 > len(data):
            break
        dirs.append((_u32(data, off) or 0, _u32(data, off + 4) or 0))
    clr = dirs[14] if len(dirs) > 14 else (0, 0)
    security = dirs[4] if len(dirs) > 4 else (0, 0)
    sec_table = opt + opt_size
    sections: list[dict[str, Any]] = []
    max_raw_end = 0
    max_entropy = 0.0
    high_entropy = 0
    for i in range(min(int(num_sections), 96)):
        off = sec_table + i * 40
        if off + 40 > len(data):
            break
        name = data[off:off + 8].split(b"\x00", 1)[0].decode("latin1", "replace")
        vsize = _u32(data, off + 8) or 0
        vaddr = _u32(data, off + 12) or 0
        raw_size = _u32(data, off + 16) or 0
        raw_ptr = _u32(data, off + 20) or 0
        raw_end = raw_ptr + raw_size
        if raw_size and raw_ptr < len(data):
            chunk = data[raw_ptr:min(raw_ptr + raw_size, raw_ptr + 65536, len(data))]
            ent = _entropy(chunk)
            max_entropy = max(max_entropy, ent)
            if ent >= 7.2:
                high_entropy += 1
            max_raw_end = max(max_raw_end, min(raw_end, len(data)))
        sections.append({
            "name": name,
            "vsize": int(vsize),
            "vaddr": int(vaddr),
            "raw_size": int(raw_size),
            "raw_ptr": int(raw_ptr),
            "executable": bool(_u32(data, off + 36) and (_u32(data, off + 36) & 0x20000000)),
            "entropy": round(ent, 3) if raw_size and raw_ptr < len(data) else 0.0,
        })
    security_end = security[0] + security[1] if security[0] and security[1] else 0
    overlay_start = max(max_raw_end, min(security_end, len(data)) if security_end else 0)
    overlay_size = max(0, len(data) - overlay_start) if overlay_start and overlay_start < len(data) else 0
    return {
        "machine": _PE_MACHINE.get(machine, f"0x{machine:04x}"),
        "is64": is64,
        "is_dll": bool(characteristics & 0x2000),
        "is_driver": subsystem == 1 and bool(characteristics & 0x2000),
        "characteristics": int(characteristics),
        "entry_rva": int(entry_rva),
        "subsystem": int(subsystem),
        "num_sections": int(num_sections),
        "sections": sections,
        "dotnet": bool(clr[0] or clr[1]),
        "security_dir": [int(security[0]), int(security[1])],
        "has_authenticode": bool(security[0] and security[1]),
        "overlay_offset": int(overlay_start) if overlay_size else 0,
        "overlay_size": int(overlay_size),
        "section_entropy_max": round(float(max_entropy), 3),
        "high_entropy_sections": int(high_entropy),
    }


def _valid_pe_at(data: bytes, offset: int) -> bool:
    if offset < 0 or offset + 0x40 > len(data) or data[offset:offset + 2] != b"MZ":
        return False
    e_lfanew = _u32(data, offset + 0x3C)
    if not e_lfanew or e_lfanew < 0x40:
        return False
    sig = offset + e_lfanew
    return sig + 24 <= len(data) and data[sig:sig + 4] == b"PE\x00\x00"


def find_embedded_pe_offsets(data: bytes, *, limit: int = 8, skip_start: int = 0) -> list[int]:
    """在文件内容里定位内嵌 PE 的偏移（不执行、不递归展开）。"""
    offsets: list[int] = []
    pos = max(1, int(skip_start))
    scan_limit = min(len(data), 16 * 1024 * 1024)
    while pos < scan_limit and len(offsets) < limit:
        idx = data.find(b"MZ", pos, scan_limit)
        if idx < 0:
            break
        if _valid_pe_at(data, idx):
            offsets.append(int(idx))
        pos = idx + 2
    return offsets


def _mostly_text(data: bytes) -> tuple[bool, str]:
    sample = data[: min(len(data), 65536)]
    if not sample:
        return False, ""
    if sample.startswith(b"\xef\xbb\xbf"):
        sample = sample[3:]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = sample.decode("utf-16", "ignore")
        except Exception:
            text = ""
    else:
        if b"\x00" in sample[:2048] and not sample.lstrip().startswith((b"\x00", b"\x01")):
            # 含 NUL 的二进制（UTF-16 之外）不当作文本
            nul_ratio = sample.count(b"\x00") / max(1, len(sample))
            if nul_ratio > 0.08:
                return False, ""
        text = sample.decode("utf-8", "ignore")
        if not text:
            text = sample.decode("latin1", "ignore")
    if not text:
        return False, ""
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / max(1, len(text))) >= 0.88, text


def _script_kind(text: str, suffix: str) -> str | None:
    low = text[: 128 * 1024].lower()
    ext = suffix.lower()
    if ext in (".bat", ".cmd") or low.lstrip().startswith("@echo off") or re_lines_have(low, ("@echo off", "cmd /c", "setlocal")):
        return "script_bat"
    if ext in (".ps1", ".psm1") or "powershell" in low or "invoke-expression" in low or "iex(" in low:
        if ext in (".ps1", ".psm1") or "invoke-" in low or "add-type" in low or "encodedcommand" in low or "$pshome" in low:
            return "script_ps1"
    if ext in (".vbs", ".vbe") or ("createobject(" in low and ("wscript" in low or "scripting." in low)):
        return "script_vbs"
    if ext in (".js", ".jse", ".wsf", ".wsh"):
        return "script_js"
    if "wscript.shell" in low or "activexobject" in low or "adodb.stream" in low:
        return "script_js"
    if ext in (".sh", ".bash"):
        return "script_shell"
    if ext in (".py",) or low.startswith("#!/usr/bin/env python") or low.startswith("#!/usr/bin/python"):
        return "script_python"
    if low.startswith("#!/bin/sh") or low.startswith("#!/bin/bash"):
        return "script_shell"
    return None


def re_lines_have(low: str, needles: tuple[str, ...]) -> bool:
    head = "\n".join(low.splitlines()[:6])
    return any(n in head for n in needles)


def _zip_kind(data: bytes, suffix: str) -> tuple[str, dict[str, Any]]:
    attrs: dict[str, Any] = {}
    names: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = [n for n in zf.namelist()][:4000]
            attrs["zip_entries"] = len(names)
            attrs["zip_valid"] = True
            lower_names = [n.replace("\\", "/").lower() for n in names]
            vba = [n for n in names if "vbaproject.bin" in n.replace("\\", "/").lower()
                   or "vbadata.xml" in n.replace("\\", "/").lower()]
            if vba:
                attrs["vba_entries"] = vba[:12]
            interesting = [
                n for n in names
                if Path(n).suffix.lower() in (_PE_EXTS | _SCRIPT_EXTS | {".lnk"})
            ]
            if interesting:
                attrs["container_executables"] = interesting[:20]
            if "[Content_Types].xml" in names and any(
                n.startswith(("word/", "xl/", "ppt/")) for n in lower_names
            ):
                attrs["ooxml"] = True
                return ("ooxml_macro" if vba else "ooxml"), attrs
            if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names):
                return "apk", attrs
            if any(n.endswith("META-INF/MANIFEST.MF") for n in names) and any(n.endswith(".class") for n in names):
                attrs["java_jar"] = True
                return "archive_zip", attrs
            attrs["container_executables"] = interesting[:20]
            return "archive_zip", attrs
    except Exception as exc:  # noqa: BLE001
        attrs["zip_valid"] = False
        attrs["zip_error"] = type(exc).__name__
        if suffix in (".jar", ".apk", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"):
            return ("apk" if suffix == ".apk" else "archive_zip"), attrs
        if suffix in (".docm", ".xlsm", ".pptm"):
            return "ooxml_macro", attrs
        return "archive_zip", attrs


def _static_dispatch(kind: str, attrs: dict[str, Any]) -> list[str]:
    family = _KIND_FAMILY.get(kind, "binary")
    out: list[str] = ["object_id"]
    if family == "pe":
        out += ["packer", "hvm", "dna"]
        if attrs.get("has_embedded_pe"):
            out.append("embedded_pe")
    elif kind in ("ooxml", "ooxml_macro", "ole2", "rtf"):
        out += ["macro", "dna"]
        if kind == "ooxml_macro" or attrs.get("vba_entries"):
            out.append("clean_macro")
    elif family == "script" or kind in ("hta", "lnk"):
        out += ["script", "dna"]
    elif kind in ("html", "pdf"):
        out += ["format", "dna"]
    elif family == "archive" or kind == "apk":
        out += ["container", "dna"]
    else:
        out.append("dna")
    return out


def identify_object(data: bytes, name: str = "") -> ObjectIdentity:
    """根据内容优先识别对象类型并给出调度计划。"""
    suffix = Path(str(name or "")).suffix.lower()
    ext_family = _EXT_FAMILY.get(suffix, "")
    if not data:
        return ObjectIdentity(
            kind="empty", label=_KIND_LABEL["empty"], confidence=1.0,
            dispatch=["object_id"], attributes={"size": 0},
            reasons=["空文件（0 字节）"],
        )
    size = len(data)
    head = data[: 64 * 1024]
    attrs: dict[str, Any] = {
        "size": int(size),
        "declared_extension": suffix,
        "magic": data[:16].hex(),
        "entropy": round(_entropy(head[: min(len(head), 1024 * 1024)]), 3),
        "has_embedded_pe": False,
    }
    kind = "binary"
    confidence = 0.55
    reasons: list[str] = []
    macro_capable = False
    executable = False
    script = False
    container = False
    platform = "unknown"

    # 1) 可执行 / 文档 / 容器魔数
    pe = pe_layout_info(data)
    if pe is not None:
        kind = "dotnet" if pe["dotnet"] else ("pe64" if pe["is64"] else "pe32")
        confidence = 0.99
        executable = True
        platform = "windows"
        attrs.update({
            "pe_machine": pe["machine"],
            "pe_is64": bool(pe["is64"]),
            "pe_is_dll": bool(pe["is_dll"]),
            "pe_is_driver": bool(pe["is_driver"]),
            "dotnet": bool(pe["dotnet"]),
            "section_count": int(pe["num_sections"]),
            "section_entropy_max": float(pe["section_entropy_max"]),
            "high_entropy_sections": int(pe["high_entropy_sections"]),
            "has_overlay": bool(pe["overlay_size"]),
            "overlay_offset": int(pe["overlay_offset"]),
            "overlay_size": int(pe["overlay_size"]),
            "has_authenticode": bool(pe["has_authenticode"]),
            "entry_rva": int(pe["entry_rva"]),
        })
        reasons.append(f"PE 头与节表校验通过：{pe['machine']}，{pe['num_sections']} 个节区")
    elif data.startswith(b"MZ"):
        embedded = find_embedded_pe_offsets(data)
        if embedded:
            attrs["has_embedded_pe"] = True
            attrs["embedded_pe_offsets"] = embedded[:8]
            kind = "binary"
            confidence = 0.7
            reasons.append(f"起始 MZ 头无效，但在偏移 {embedded[0]} 发现内嵌 PE")
        else:
            kind = "binary"
            confidence = 0.6
            reasons.append("存在 MZ 文件头但 PE 签名无效（疑似损坏或伪装）")
    elif data.startswith(b"\x7fELF"):
        bits = 64 if len(data) > 4 and data[4] == 2 else 32
        kind = f"elf{bits}"
        confidence = 0.98
        executable = True
        platform = "linux"
        reasons.append(f"ELF{bits} 魔数")
    elif data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe"):
        kind = "macho32"
        confidence = 0.96
        executable = True
        platform = "macos"
        reasons.append("Mach-O 32 位魔数")
    elif data[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        if data[:4] == b"\xca\xfe\xba\xbe":
            kind = "class"
            platform = "java"
            confidence = 0.85
            reasons.append("Java Class 魔数（或通用 Mach-O fat 头）")
        else:
            kind = "macho64"
            executable = True
            platform = "macos"
            confidence = 0.96
            reasons.append("Mach-O 64 位魔数")
    elif data.startswith(b"%PDF-"):
        kind = "pdf"
        confidence = 0.98
        platform = "document"
        reasons.append("PDF 文件头")
    elif data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        kind = "ole2"
        confidence = 0.97
        macro_capable = True
        container = True
        platform = "document"
        reasons.append("OLE/CFB 复合文档（Office 97-2003 或封装对象）")
    elif data.startswith(b"{\\rtf"):
        kind = "rtf"
        confidence = 0.96
        platform = "document"
        low = head.lower()
        if b"objupdate" in low or b"word.document" in low or b"objclass" in low:
            macro_capable = True
            attrs["rtf_embedded_object"] = True
        reasons.append("RTF 文件头")
    elif data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        container = True
        kind, zattrs = _zip_kind(data, suffix)
        attrs.update(zattrs)
        confidence = 0.95 if zattrs.get("zip_valid") else 0.65
        if kind.startswith("ooxml"):
            platform = "document"
            macro_capable = kind == "ooxml_macro" or bool(attrs.get("vba_entries"))
            reasons.append("OOXML 容器" + ("（含 VBA 宏部件）" if attrs.get("vba_entries") else ""))
        elif kind == "apk":
            platform = "android"
            executable = True
            reasons.append("APK 容器（AndroidManifest.xml + DEX）")
        else:
            reasons.append("ZIP 容器" + ("" if zattrs.get("zip_valid") else "（中央目录解析失败）"))
    elif data[:4] == b"Rar!":
        kind = "archive_rar"
        container = True
        confidence = 0.97
        reasons.append("RAR 魔数")
    elif data.startswith(b"7z\xbc\xaf\x27\x1c"):
        kind = "archive_7z"
        container = True
        confidence = 0.97
        reasons.append("7-Zip 魔数")
    elif data.startswith(b"MSCF"):
        kind = "archive_cab"
        container = True
        confidence = 0.94
        reasons.append("Microsoft CAB 魔数")
    elif data.startswith(b"\x1f\x8b"):
        kind = "archive_gzip"
        container = True
        confidence = 0.93
        reasons.append("GZip 魔数")
    elif data.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        kind = "lnk"
        confidence = 0.96
        executable = True
        platform = "windows"
        reasons.append("Windows 快捷方式（LNK）魔数")
    elif data.startswith(b"dex\n"):
        kind = "dex"
        confidence = 0.95
        executable = True
        platform = "android"
        reasons.append("Dalvik DEX 魔数")
    else:
        ok_text, text = _mostly_text(data)
        if ok_text:
            low = text[: 128 * 1024].lower()
            head_txt = text.lstrip()[: 2048].lower()
            if suffix == ".hta" or "<hta:application" in low or "mshta" in low[:4096]:
                kind = "hta"
                script = True
                executable = True
                platform = "windows"
                confidence = 0.9
                reasons.append("HTML 应用程序（含 HTA/mshta 特征）")
            elif ("<html" in head_txt or "<!doctype html" in head_txt
                  or ("<script" in head_txt and "<body" in low[:8192])):
                kind = "html"
                script = True
                platform = "web"
                confidence = 0.86
                reasons.append("HTML 文档结构")
            else:
                sk = _script_kind(text, suffix)
                if sk:
                    kind = sk
                    script = True
                    executable = True
                    platform = "windows" if sk in ("script_bat", "script_ps1", "script_vbs", "script_js") else _PLATFORM.get(sk, "unknown")
                    confidence = 0.9 if suffix in _SCRIPT_EXTS else 0.78
                    reasons.append("脚本文本特征" + (f"（扩展名 {suffix}）" if suffix else ""))
                elif suffix in _HTML_EXTS and ("<" in text and ">" in text):
                    kind = "html"
                    script = True
                    confidence = 0.8
                    reasons.append("HTML 扩展名 + 标签文本")
                else:
                    kind = "text"
                    platform = "document"
                    confidence = 0.82
                    attrs["printable_ratio"] = round(len(text.strip()) / max(1, len(text)), 3)

    # 2) 扩展名与内容错配（例如 .pdf 实际是 PE / .docx 实际是 ZIP 压缩包）
    family = _KIND_FAMILY.get(kind, "binary")
    if ext_family and family and ext_family != family:
        # 脚本扩展名 + 文本/脚本内容不报错配；文本扩展名配任意文本也不算错配
        if not (ext_family == "script" and family in ("script", "text")):
            if not (ext_family == "text" and family == "text"):
                attrs["extension_mismatch"] = True
                attrs["extension_family"] = ext_family
                attrs["content_family"] = family
                confidence = min(confidence, 0.9)
                reasons.append(f"扩展名 {suffix} 声明为 {ext_family}，实际内容为 {family}")

    # 3) 内嵌 PE（除有效 PE 自身外）与高熵提示
    if pe is None and not attrs.get("has_embedded_pe") and size >= 64:
        offsets = find_embedded_pe_offsets(data)
        if offsets:
            attrs["has_embedded_pe"] = True
            attrs["embedded_pe_offsets"] = offsets[:8]
            reasons.append(f"发现内嵌 PE（偏移 {offsets[0]}）")
    if family == "pe" and attrs.get("overlay_size") and pe is not None:
        overlay = data[pe["overlay_offset"]: pe["overlay_offset"] + min(pe["overlay_size"], 512 * 1024)]
        low_overlay = overlay.lower()
        script_marks = [m for m in (b"<script", b"powershell", b"wscript", b"createobject",
                                    b"autoopen", b"document_open", b"eval(", b"cmd.exe")
                        if m in low_overlay]
        if len(script_marks) >= 2:
            attrs["overlay_script_markers"] = [m.decode("latin1") for m in script_marks[:6]]
        if b"MZ" in overlay[:4096]:
            sub = find_embedded_pe_offsets(overlay, limit=3)
            if sub:
                attrs["overlay_embedded_pe"] = True
                attrs["has_embedded_pe"] = True
                reasons.append("PE 附加数据中带有内嵌 PE（疑似感染/捆绑载荷）")
        elif attrs.get("overlay_script_markers"):
            reasons.append("PE 附加数据含多项脚本/宏特征（疑似感染型附加载荷）")

    attrs["content_family"] = family
    attrs["high_entropy"] = bool(attrs.get("entropy", 0.0) >= 7.2)
    ident = ObjectIdentity(
        kind=kind,
        label=_KIND_LABEL.get(kind, kind),
        platform=platform,
        confidence=confidence,
        executable=executable,
        script=script,
        macro_capable=macro_capable,
        container=container,
        dispatch=_static_dispatch(kind, attrs),
        attributes=attrs,
        reasons=reasons,
    )
    return ident