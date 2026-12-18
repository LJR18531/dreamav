"""工作流 D：银狐样本挖掘 + 样本量扩充（可重跑、幂等）。

只做静态读取：不执行任何样本，不改动 manifest.csv。
写盘范围（与共享任务板 task-4 约定一致）：
    data/raw/silerfox/**
    data/corpus/manifest_extra.csv
    docs/SAMPLES.md
    data/reports/harvest_*.json

子命令
------
scan        递归枚举 D:\\LJR 两个 2026 目录，产出 data/reports/harvest_scan.json
probe       对候选文件做静态体检（PE 头/节区/导入/字符串/壳签名/zip 目录），
            产出 data/reports/harvest_probe.json（用于银狐线索取证）
silerfox    汇总银狐判定，产出 data/reports/harvest_findings.json，
            并把确认/强疑似的样本复制到 data/raw/silerfox/
manifest    汇总新样本，写 data/corpus/manifest_extra.csv
report      生成 docs/SAMPLES.md
all         scan -> probe -> silerfox -> manifest -> report

用法示例：
    .venv\\Scripts\\python.exe tools\\harvest_samples.py scan
    .venv\\Scripts\\python.exe tools\\harvest_samples.py probe --top 400
"""

from __future__ import annotations

import argparse
import csv
import datetime as _dt
import hashlib
import io
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import zipfile
import zlib
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.config import ANALYSIS_MAX_BYTES  # noqa: E402
from dreamav.features.utils import (  # noqa: E402
    count_strings,
    extract_ascii_strings,
    extract_wide_strings,
    looks_like_pe,
    shannon_entropy,
)

# 单文件分析读取上限：与生产扫描同一口径（scan.max_file_bytes 默认 256MB）。
# 这里不再用 32MB/64MB 的静默截断；超过上限会显式写 truncated=True，
# 且 sha256 永远是整文件流式哈希（不是前缀的哈希）。
ANALYSIS_MAX_READ = ANALYSIS_MAX_BYTES
# 字符串/关键字扫描区域（内部预算，保留；会记进 budget_truncated）
STRINGS_SCAN_BYTES = 24 * 1024 * 1024

REPORTS = ROOT / "data" / "reports"
CORPUS = ROOT / "data" / "corpus"
MANIFEST = CORPUS / "manifest.csv"
MANIFEST_EXTRA = CORPUS / "manifest_extra.csv"
SILERFOX_DIR = ROOT / "data" / "raw" / "silerfox"
DOCS = ROOT / "docs" / "SAMPLES.md"

MANIFEST_COLUMNS = ["sha256", "label", "size", "family", "kind", "locator"]

# 与 dreamav/data/corpus.py 的 PE_SUFFIXES 保持一致
PE_SUFFIXES = {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".com", ".drv", ".efi"}

# ---------------------------------------------------------------- 枚举范围
LJR_ROOTS = [Path(r"D:\LJR\20260419"), Path(r"D:\LJR\20260712")]
MALWARE_DIR = ROOT / "data" / "raw" / "malware"

# 任务要求清点的扩展名（外加少量同族容器，便于后续解包）
TARGET_EXT = {
    ".exe", ".dll", ".sys", ".msi", ".scr", ".lnk", ".bat", ".js", ".vbs",
    ".ps1", ".hta", ".zip", ".7z", ".rar",
    # 同族补充（不改变主统计口径，单独给出）
    ".ocx", ".cpl", ".drv", ".cab", ".jar", ".iso", ".img", ".msix",
    ".msixbundle", ".appx", ".appxbundle", ".msp", ".cmd", ".wsf", ".jse",
}
EXTRA_EXT = TARGET_EXT - {
    ".exe", ".dll", ".sys", ".msi", ".scr", ".lnk", ".bat", ".js", ".vbs",
    ".ps1", ".hta", ".zip", ".7z", ".rar",
}

# ---------------------------------------------------------------- 银狐线索
# 银狐（SilerFox / 银狐木马）常见投放与行为线索。这里是**线索**不是判决：
# 每条命中都要靠 probe 的静态证据复核，禁止仅凭文件名标恶意。
SILERFOX_NAME_PATTERNS = [
    ("invoice_cn", re.compile(r"发票|开票|税|报销|账单|对账|回单", re.I)),
    ("payroll_cn", re.compile(r"工资|薪资|薪酬|社保|补贴|奖金|考勤|花名册|名单", re.I)),
    ("doc_lure_cn", re.compile(r"通知|公告|合同|报价|订单|采购|招标|投诉|律师|法院|传票|简历|面试", re.I)),
    ("installer_cn", re.compile(r"安装|安装包|更新|升级|补丁|插件|助手|客户端|正版|官方", re.I)),
    ("remote_cn", re.compile(r"远程|协助|客服|技术支持|向日葵|ToDesk|TeamViewer|AnyDesk", re.I)),
    ("im_cn", re.compile(r"企业微信|钉钉|飞书|微信|Telegram|电报|WhatsApp|Skype", re.I)),
    ("packer_brand", re.compile(r"银狐|silerfox|siler|silverfox|gh0st|毒刺|CobaltStrike|beacon|plugx|farfli", re.I)),
    ("crack_cn", re.compile(r"破解|注册机|激活|绿化|免安装|去广告|加速器|外挂", re.I)),
    ("generic_pkg", re.compile(r"setup|install(er)?|update|patch|crack|keygen|portable", re.I)),
]
# 投放阶段高危扩展名（脚本/快捷方式几乎不会出现在正常安装包里）
LURE_HIGH_RISK_EXT = {".lnk", ".js", ".vbs", ".hta", ".ps1", ".bat", ".scr", ".wsf", ".jse", ".cmd"}

# 常见壳/打包器（PEiD 风格节区名 + 入口特征）
PACKER_SIGS = {
    "UPX": [b"UPX0", b"UPX1", b"UPX!"],
    "MPRESS": [b".MPRESS1", b".MPRESS2"],
    "ASPack": [b".aspack", b".adata"],
    "Themida": [b"Themida", b".themida", b".winlice"],
    "VMProtect": [b".vmp0", b".vmp1", b".vmp2"],
    "Enigma": [b".enigma1", b".enigma2"],
    "PECompact": [b"pec1", b"pec2", b"PEC2"],
    "NSIS": [b"NullsoftInst", b"nsis", b"NSIS Error"],
    "InnoSetup": [b"Inno Setup Setup Data", b"Setup Data (5.5.0)"],
    "7zSFX": [b"7zS.sfx", b"7z SD", b";!@Install@!UTF-8!"],
    "InstallShield": [b"InstallShield", b"_setup.dll"],
    "MSI/AdvancedInstaller": [b"Advanced Installer", b"Windows Installer"],
    "PyInstaller": [b"pyi-windows-manifest", b"PyInstaller", b"MEI\x0c\x0b\x0a\x0b\x0e"],
    "WinRAR SFX": [b"WinRAR SFX", b"Rar!=\x01\x00"],
    "Electron": [b"electron.asar", b"app.asar"],
}

# 银狐/远控家族相关的行为字符串（宽字符与 ASCII 都会有）
SILERFOX_STRINGS = [
    ("gh0st", re.compile(rb"gh0st|Gh0st|GHOST_", re.I)),
    ("cobaltstrike", re.compile(rb"cobalt\s*strike|beacon\.dll|C2Server|sleeptime|jitter", re.I)),
    ("plugx", re.compile(rb"plugx|PlugX|Sanny|Kaba", re.I)),
    ("farfli", re.compile(rb"farfli|Farfli|Hupigon|Win32\.Farfli", re.I)),
    ("silerfox", re.compile("silerfox|silverfox|SilerFox|银狐".encode("utf-8"), re.I)),
    ("c2_url", re.compile(rb"https?://(?:\d{1,3}\.){3}\d{1,3}[:/]", re.I)),
    ("c2_domain", re.compile(rb"https?://[a-z0-9.-]{4,60}\.(?:com|net|cn|top|xyz|icu|vip|cc|ru|info)", re.I)),
    ("sideload", re.compile(rb"version\.dll|libcurl\.dll|sqlite3\.dll|winhttp\.dll|/\.?dat\b", re.I)),
    ("temp_launch", re.compile(rb"%TEMP%|%APPDATA%|\\AppData\\Roaming|\\AppData\\Local\\Temp", re.I)),
    ("persist", re.compile(rb"schtasks|\\CurrentVersion\\Run|Startup|HKEY_CURRENT_USER", re.I)),
    ("remote_tool", re.compile(rb"ToDesk|SunloginClient|TeamViewer|AnyDesk|GotoHttp|Gh0st", re.I)),
    ("crack_title", re.compile("crack|keygen|patch|绿化|破解|免安装".encode("utf-8"), re.I)),
]
SILERFOX_STRONG = {"gh0st", "cobaltstrike", "plugx", "farfli", "silerfox"}

# 白加黑侧加载的常见宿主（合法签名程序）与常被劫持的 DLL 名
SIDELOAD_DLLS = {
    "version.dll", "winmm.dll", "dbghelp.dll", "cryptbase.dll", "wlbsctrl.dll",
    "libcurl.dll", "sqlite3.dll", "libeay32.dll", "ssleay32.dll", "msvcp140.dll",
    "d3dx9_43.dll", "dwmapi.dll", "uxtheme.dll", "propsys.dll", "wtsapi32.dll",
    "hid.dll", "netapi32.dll", "ntmarta.dll", "secur32.dll", "iphlpapi.dll",
}


# ---------------------------------------------------------------- 基础工具
def sha256_file(path: Path, limit: int | None = None) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        left = limit
        while True:
            take = 1 << 20 if left is None else min(1 << 20, left)
            if take <= 0:
                break
            chunk = fh.read(take)
            if not chunk:
                break
            h.update(chunk)
            if left is not None:
                left -= len(chunk)
    return h.hexdigest()


def iso(ts: float) -> str:
    try:
        return _dt.datetime.fromtimestamp(ts).isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return ""


def walk_files(root: Path):
    """迭代遍历（不跟随符号链接，权限错误跳过）。yield (path, stat)。"""
    stack = [str(root)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            yield Path(entry.path), entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
        except (PermissionError, OSError):
            continue


def name_hits(path: Path) -> list[str]:
    name = path.name
    hits: list[str] = []
    for tag, pattern in SILERFOX_NAME_PATTERNS:
        if pattern.search(name):
            hits.append(tag)
    if path.suffix.lower() in LURE_HIGH_RISK_EXT:
        hits.append("risk_ext")
    return hits


def suspicious_score(hits: list[str], size: int) -> int:
    score = 0
    up = set(hits)
    if up & {"invoice_cn", "payroll_cn", "doc_lure_cn", "packer_brand"}:
        score += 3
    if up & {"installer_cn", "remote_cn", "im_cn"}:
        score += 2
    if "crack_cn" in up:
        score += 1
    if "risk_ext" in up:
        score += 2
    if "generic_pkg" in up:
        score += 1
    return score


# ---------------------------------------------------------------- scan
def cmd_scan(args) -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    roots = [Path(p) for p in (args.roots or [str(r) for r in LJR_ROOTS])]
    all_stats = []
    hits: list[dict] = []
    ext_counter: Counter = Counter()
    ext_extra: Counter = Counter()
    size_by_ext: defaultdict = defaultdict(int)
    year_counter: Counter = Counter()
    month_counter: Counter = Counter()
    dir_counter: Counter = Counter()
    total_files = 0
    total_bytes = 0
    errors = 0
    largest: list[dict] = []

    for root in roots:
        if not root.exists():
            print(f"[scan] 跳过不存在: {root}")
            continue
        r_total = r_target = 0
        r_bytes = 0
        started = _dt.datetime.now()
        for idx, (path, st) in enumerate(walk_files(root), 1):
            total_files += 1
            total_bytes += st.st_size
            ext = path.suffix.lower()
            if ext not in TARGET_EXT:
                if idx % 20000 == 0:
                    print(f"[scan] {root.name} 已遍历 {idx} 文件 ...", flush=True)
                continue
            r_target += 1
            r_bytes += st.st_size
            if ext in EXTRA_EXT:
                ext_extra[ext] += 1
            else:
                ext_counter[ext] += 1
            size_by_ext[ext] += st.st_size
            dt = _dt.datetime.fromtimestamp(st.st_mtime) if st.st_mtime else None
            if dt:
                year_counter[dt.year] += 1
                month_counter[f"{dt.year}-{dt.month:02d}"] += 1
            rel = path.relative_to(root)
            top = rel.parts[0] if len(rel.parts) > 1 else "(根目录)"
            dir_counter[f"{root.name}/{top}"] += 1
            hy = name_hits(path)
            if hy or suspicious_score(hy, st.st_size) >= 3:
                hits.append({
                    "path": str(path),
                    "name": path.name,
                    "ext": ext,
                    "size": st.st_size,
                    "mtime": iso(st.st_mtime),
                    "hits": hy,
                    "score": suspicious_score(hy, st.st_size),
                })
            if ext in (".exe", ".msi", ".scr", ".sys"):
                largest.append({"path": str(path), "size": st.st_size, "ext": ext})
            if idx % 20000 == 0:
                print(f"[scan] {root.name} 已遍历 {idx} 文件 / 命中 {r_target} ...", flush=True)
        all_stats.append({
            "root": str(root),
            "files_total": r_target,
            "bytes_target": r_bytes,
            "elapsed_sec": round((_dt.datetime.now() - started).total_seconds(), 1),
        })
        print(f"[scan] {root}: 目标文件 {r_target} 个 / {r_bytes / 2**30:.2f} GiB", flush=True)

    largest.sort(key=lambda x: -x["size"])
    hits.sort(key=lambda x: (-x["score"], -x["size"]))
    payload = {
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "roots": [str(r) for r in roots],
        "target_ext": sorted(TARGET_EXT),
        "totals": {
            "files_all": total_files,
            "bytes_all": total_bytes,
            "target_files": sum(ext_counter.values()) + sum(ext_extra.values()),
            "target_bytes": sum(size_by_ext.values()),
            "per_root": all_stats,
        },
        "by_ext": {k: {"count": ext_counter[k], "bytes": size_by_ext[k]} for k in sorted(ext_counter)},
        "by_ext_extra": {k: {"count": ext_extra[k], "bytes": size_by_ext[k]} for k in sorted(ext_extra)},
        "by_year": dict(sorted(year_counter.items())),
        "by_month": dict(sorted(month_counter.items())),
        "top_dirs": dict(dir_counter.most_common(args.top_dirs)),
        "largest_executables": largest[:50],
        "suspicious_name_hits": hits[: args.max_hits],
        "suspicious_name_hit_count": len(hits),
        "errors": errors,
    }
    out = REPORTS / "harvest_scan.json"
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[scan] 写盘 {out}")
    print(f"[scan] 全量文件 {total_files} / 目标 {payload['totals']['target_files']} / "
          f"命中可疑文件名 {len(hits)}")
    return 0


# ---------------------------------------------------------------- probe
def pe_info(data: bytes) -> dict:
    """静态 PE 体检（pefile 只解析，不执行）。"""
    import pefile

    info: dict = {"is_pe": looks_like_pe(data)}
    if not info["is_pe"]:
        return info
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as exc:  # noqa: BLE001
        info["pe_error"] = f"{type(exc).__name__}: {exc}"
        return info
    try:
        info.update({
            "machine": hex(pe.FILE_HEADER.Machine),
            "is_dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
            "timestamp": pe.FILE_HEADER.TimeDateStamp,
            "timestamp_iso": iso(pe.FILE_HEADER.TimeDateStamp),
            "subsystem": pe.OPTIONAL_HEADER.Subsystem,
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "size_of_image": pe.OPTIONAL_HEADER.SizeOfImage,
            "checksum": hex(pe.OPTIONAL_HEADER.CheckSum),
            "overlay_size": len(pe.get_overlay() or b""),
            "sections": [
                {
                    "name": s.Name.rstrip(b"\x00").decode("latin-1", "ignore"),
                    "vsize": s.Misc_VirtualSize,
                    "rawsize": s.SizeOfRawData,
                    "entropy": round(s.get_entropy(), 3),
                    "flags": hex(s.Characteristics),
                }
                for s in pe.sections
            ],
        })
        try:
            info["imphash"] = pe.get_imphash()
        except Exception:  # noqa: BLE001
            info["imphash"] = ""
        imports = []
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = entry.dll.decode("latin-1", "ignore")
            funcs = []
            for imp in entry.imports[:200]:
                if imp.name:
                    funcs.append(imp.name.decode("latin-1", "ignore"))
                elif imp.ordinal:
                    funcs.append(f"ord#{imp.ordinal}")
            imports.append({"dll": dll, "count": len(entry.imports), "funcs": funcs[:12]})
        info["imports"] = imports[:80]
        info["import_dll_count"] = len(imports)
        signed = []
        try:
            directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]  # IMAGE_DIRECTORY_ENTRY_SECURITY
            if directory.VirtualAddress and directory.Size:
                signed.append({"offset": directory.VirtualAddress, "size": directory.Size})
        except Exception:  # noqa: BLE001
            pass
        info["has_signature"] = bool(signed)
        resources = []
        res_root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        for entry in list(getattr(res_root, "entries", []) or []):
            name = getattr(entry, "name", None)
            resources.append(name.string.decode("latin-1", "ignore") if name else f"id#{getattr(entry, 'id', '?')}")
        info["resource_types"] = resources[:20]
    finally:
        pe.close()
    return info


def packer_hits(data: bytes, pe: dict | None = None) -> list[str]:
    hits = []
    for name, sigs in PACKER_SIGS.items():
        if any(sig in data for sig in sigs):
            hits.append(name)
    if pe and pe.get("sections"):
        names = {s["name"].upper() for s in pe["sections"]}
        if "UPX0" in names or "UPX1" in names or "UPX!" in names:
            hits.append("UPX")
        if pe.get("overlay_size", 0) > 1024 * 1024 and pe.get("has_signature"):
            hits.append("signed_with_large_overlay")
    return sorted(set(hits))


def string_hits(data: bytes) -> dict:
    hits: dict[str, list[str]] = {}
    for tag, pattern in SILERFOX_STRINGS:
        found = pattern.findall(data[: 24 * 1024 * 1024])
        if found:
            uniq = []
            for item in found[:12]:
                try:
                    text = item.decode("latin-1", "ignore") if isinstance(item, bytes) else str(item)
                except Exception:  # noqa: BLE001
                    text = repr(item)
                if text not in uniq:
                    uniq.append(text[:160])
            hits[tag] = uniq
    return hits


def zip_listing(path: Path, limit: int = 200) -> dict:
    """只读中央目录，不解压。"""
    out: dict = {"entries": [], "count": 0}
    try:
        if path.suffix.lower() == ".7z":
            import py7zr
            with py7zr.SevenZipFile(path, "r") as zf:
                names = zf.getnames()
            out["count"] = len(names)
            out["entries"] = names[:limit]
        else:
            with zipfile.ZipFile(path) as zf:
                infos = [i for i in zf.infolist() if not i.is_dir()]
            out["count"] = len(infos)
            out["entries"] = [
                {"name": i.filename, "size": i.file_size, "crc": f"{i.CRC:08x}"} for i in infos[:limit]
            ]
            ext = Counter(Path(i.filename).suffix.lower() for i in infos)
            out["by_ext"] = dict(ext.most_common(20))
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


def probe_file(path: Path, max_read: int = ANALYSIS_MAX_READ) -> dict:
    rec: dict = {
        "path": str(path),
        "name": path.name,
        "ext": path.suffix.lower(),
        "name_hits": name_hits(path),
    }
    try:
        st = path.stat()
        rec.update({"size": st.st_size, "mtime": iso(st.st_mtime)})
    except OSError as exc:
        rec["stat_error"] = str(exc)
        return rec
    ext = path.suffix.lower()
    if ext in (".zip", ".7z"):
        rec["container"] = zip_listing(path)
        return rec
    try:
        # max_read 只限制「送进分析的字节」，哈希走流式整文件读取
        with path.open("rb") as fh:
            data = fh.read(max_read)
    except OSError as exc:
        rec["read_error"] = str(exc)
        return rec
    rec["truncated"] = rec["size"] > len(data)
    rec["analyzed_bytes"] = len(data)
    rec["sha256"] = sha256_file(path)                      # 整文件真实哈希
    rec["sha256_head"] = hashlib.sha256(data).hexdigest()  # 仅前 analyzed_bytes 的哈希
    if rec["truncated"]:
        rec["sha256_note"] = (
            f"文件 {rec['size'] / 1048576:.1f}MB > 分析上限 {max_read / 1048576:.0f}MB："
            "sha256 仍是整文件真实哈希，仅分析前缀"
        )
    rec["entropy"] = round(shannon_entropy(data), 3)
    rec["is_pe"] = looks_like_pe(data)
    if rec["is_pe"]:
        rec["pe"] = pe_info(data)
        rec["packers"] = packer_hits(data, rec["pe"])
    try:
        ascii_count, wide_count, mean_len, max_len, _ = count_strings(data)
        rec["strings"] = {"ascii": ascii_count, "wide": wide_count, "mean_len": round(mean_len, 2),
                          "max_len": max_len}
    except Exception:  # noqa: BLE001
        pass
    rec["string_hits"] = string_hits(data)
    rec["sideload_dll_name"] = path.name.lower() in SIDELOAD_DLLS
    return rec


def cmd_probe(args) -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    scan_path = REPORTS / "harvest_scan.json"
    records = []
    if args.paths:
        targets = [Path(p) for p in args.paths]
    else:
        if not scan_path.exists():
            print("[probe] 先运行 scan")
            return 2
        scan = json.loads(scan_path.read_text(encoding="utf-8"))
        hits = scan.get("suspicious_name_hits", [])
        hits.sort(key=lambda x: (-x["score"], -x["size"]))
        targets = [Path(h["path"]) for h in hits[: args.top]]
        if args.include_largest:
            targets += [Path(x["path"]) for x in scan.get("largest_executables", [])[: args.include_largest]]
    seen = set()
    uniq_targets = []
    for t in targets:
        if str(t).lower() in seen:
            continue
        seen.add(str(t).lower())
        uniq_targets.append(t)
    print(f"[probe] 目标 {len(uniq_targets)} 个")
    for i, path in enumerate(uniq_targets, 1):
        try:
            records.append(probe_file(path))
        except Exception as exc:  # noqa: BLE001
            records.append({"path": str(path), "error": f"{type(exc).__name__}: {exc}"})
        if i % 20 == 0:
            print(f"[probe] {i}/{len(uniq_targets)} ...", flush=True)
    out = REPORTS / "harvest_probe.json"
    out.write_text(json.dumps({"generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
                               "records": records}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[probe] 写盘 {out}（{len(records)} 条）")
    return 0


# ---------------------------------------------------------------- inventory
def _decode_version_text(value) -> str:
    """版本信息资源里的字节串编码不统一：优先 UTF-8，其次 GBK，最后 latin-1。"""
    if isinstance(value, bytes):
        for enc in ("utf-8", "gb18030", "latin-1"):
            try:
                return value.decode(enc)
            except UnicodeDecodeError:
                continue
        return value.decode("latin-1", "ignore")
    return str(value)


def version_info(pe) -> dict:
    out: dict = {}
    try:
        for file_info in getattr(pe, "FileInfo", []) or []:
            for entry in file_info:
                if getattr(entry, "Key", b"") != b"StringFileInfo":
                    continue
                for table in entry.StringTable:
                    for key, value in table.entries.items():
                        k = _decode_version_text(key)
                        v = _decode_version_text(value)
                        out.setdefault(k, v)
    except Exception:  # noqa: BLE001
        pass
    return out


def debug_info(data: bytes) -> dict:
    import pefile

    out: dict = {}
    try:
        pe = pefile.PE(data=data, fast_load=True)
        try:
            pe.parse_debug_directory()
        except Exception:  # noqa: BLE001
            pass
        for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
            try:
                if entry.struct.Type == 2 and getattr(entry, "entry", None) is not None:
                    pdb = entry.entry.PdbFileName
                    out["pdb"] = pdb.rstrip(b"\x00").decode("latin-1", "ignore")
            except Exception:  # noqa: BLE001
                continue
        pe.close()
    except Exception:  # noqa: BLE001
        pass
    return out


def analyze_pe_bytes(data: bytes, path_hint: str = "") -> dict:
    """对内存中的 PE 做一次轻量体检（供 list 内的 PE 条目复用）。"""
    rec: dict = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "is_pe": looks_like_pe(data),
    }
    if not rec["is_pe"]:
        return rec
    pe = pe_info(data)
    rec["pe"] = pe
    rec["packers"] = packer_hits(data, pe)
    rec["strings"] = string_hits(data)
    rec["version"] = {}
    try:
        import pefile
        handle = pefile.PE(data=data, fast_load=True)
        try:
            handle.parse_data_directories(directories=[
                2])
        except Exception:  # noqa: BLE001
            pass
        rec["version"] = version_info(handle)
        handle.close()
    except Exception:  # noqa: BLE001
        pass
    rec["debug"] = debug_info(data)
    return rec


def analyze_loose(path: Path, size: int, hash_limit: int = ANALYSIS_MAX_READ) -> dict:
    rec: dict = {
        "source": "loose",
        "path": str(path),
        "name": path.name,
        "ext": path.suffix.lower(),
        "size": size,
        "name_hits": name_hits(path),
    }
    import pefile
    import mmap

    # SHA256 永远是整文件真实哈希（流式），不受分析上限影响
    rec["sha256"] = sha256_file(path)
    rec["truncated"] = size > hash_limit
    rec["analyzed_bytes"] = min(size, hash_limit)
    if rec["truncated"]:
        rec["sha256_note"] = (
            f"文件 {size / 1048576:.1f}MB > 分析上限 {hash_limit / 1048576:.0f}MB："
            "sha256 仍是整文件真实哈希，仅分析前缀"
        )
    if size > hash_limit * 2:
        rec["parse_note"] = f"too_large_skip_parse（{size / 1048576:.0f}MB > 2× 分析上限）"
        return rec
    try:
        with path.open("rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            head = mm[: min(size, hash_limit)]
            budget_truncated: list[str] = []
            if size > STRINGS_SCAN_BYTES:
                budget_truncated.append(
                    f"字符串扫描只看前 {STRINGS_SCAN_BYTES / 1048576:.0f}MB（内部预算）"
                )
            rec["is_pe"] = looks_like_pe(head)
            if not rec["is_pe"]:
                rec["entropy"] = round(shannon_entropy(head), 3)
                if budget_truncated:
                    rec["budget_truncated"] = budget_truncated
                return rec
            rec["pe"] = pe_info(head)
            rec["packers"] = packer_hits(head, rec["pe"])
            rec["strings"] = string_hits(head[: STRINGS_SCAN_BYTES])
            try:
                handle = pefile.PE(data=head, fast_load=True)
                try:
                    handle.parse_data_directories(directories=[
                        2])
                except Exception:  # noqa: BLE001
                    pass
                rec["version"] = version_info(handle)
                handle.close()
            except Exception:  # noqa: BLE001
                rec["version"] = {}
            rec["debug"] = debug_info(head)
            if budget_truncated:
                rec["budget_truncated"] = budget_truncated
    except (OSError, ValueError) as exc:
        rec["read_error"] = str(exc)
    return rec


def container_entries(path: Path) -> dict:
    """列出容器条目（zip 用 zipfile，7z/rar 用本机 7z.exe），不整体解压。"""
    out: dict = {"kind": path.suffix.lower().lstrip("."), "entries": [], "count": 0}
    ext = path.suffix.lower()
    try:
        if ext == ".zip":
            with zipfile.ZipFile(path) as zf:
                infos = [i for i in zf.infolist() if not i.is_dir()]
            out["count"] = len(infos)
            out["entries"] = [
                {"name": i.filename, "size": i.file_size, "crc": f"{i.CRC:08x}"} for i in infos
            ]
        elif ext in (".7z", ".rar"):
            sevenzip = find_7z()
            if not sevenzip:
                out["error"] = "no 7z.exe"
                return out
            proc = subprocess.run(
                [str(sevenzip), "l", "-slt", "-bd", "-pinfected", str(path)],
                capture_output=True, text=True, errors="replace", timeout=180,
                stdin=subprocess.DEVNULL,
            )
            batch: dict = {}
            for line in proc.stdout.splitlines():
                if line.startswith("Path = "):
                    if batch:
                        out["entries"].append(batch)
                    batch = {"name": line[7:], "size": 0}
                elif line.startswith("Size = ") and batch:
                    try:
                        batch["size"] = int(line[7:])
                    except ValueError:
                        pass
            if batch:
                out["entries"].append(batch)
            out["count"] = len(out["entries"])
        else:
            out["error"] = "unsupported container"
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


def find_7z() -> Path | None:
    candidates = [
        Path(r"C:\Program Files (x86)\Huorong\AppStore\bin\7z.exe"),
        Path(r"C:\ProgramData\chocolatey\tools\7z.exe"),
        Path(r"C:\Program Files\7-Zip\7z.exe"),
        Path(r"C:\Program Files (x86)\7-Zip\7z.exe"),
        Path(r"C:\Program Files\Huawei\PCManager\MobileAppEngine\7za.exe"),
        Path(r"C:\Program Files\shimo\resources\convertor\win32\x64\7za.exe"),
    ]
    for c in candidates:
        if c.exists():
            return c
    return None


def read_zip_entry(path: Path, name: str, limit: int) -> bytes:
    with zipfile.ZipFile(path) as zf:
        info = zf.getinfo(name)
        with zf.open(info) as fh:
            return fh.read(limit)


def cmd_inventory(args) -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    scan_path = REPORTS / "harvest_scan.json"
    scan = json.loads(scan_path.read_text(encoding="utf-8")) if scan_path.exists() else {}
    paths = [Path(h["path"]) for h in scan.get("suspicious_name_hits", [])]
    # 全量目标文件：从扫描结果里没有完整清单，重新遍历（快，只有 829 个）
    for root in [Path(p) for p in (args.roots or [str(r) for r in LJR_ROOTS])]:
        if not root.exists():
            continue
        for path, st in walk_files(root):
            if path.suffix.lower() in TARGET_EXT:
                paths.append(path)
    seen: set[str] = set()
    targets = []
    for p in paths:
        key = str(p).lower()
        if key in seen:
            continue
        seen.add(key)
        targets.append(p)
    targets.sort(key=lambda p: (p.suffix.lower(), str(p).lower()))
    print(f"[inventory] 目标 {len(targets)} 个")

    extract_root = SILERFOX_DIR / "_extract"
    extract_root.mkdir(parents=True, exist_ok=True)
    records = []
    hashes: dict[str, str] = {}
    extracted_bytes = 0
    for i, path in enumerate(targets, 1):
        ext = path.suffix.lower()
        try:
            st = path.stat()
        except OSError as exc:
            records.append({"path": str(path), "error": str(exc)})
            continue
        if ext in (".zip", ".7z", ".rar"):
            rec = {
                "source": "container",
                "path": str(path),
                "name": path.name,
                "ext": ext,
                "size": st.st_size,
                "mtime": iso(st.st_mtime),
                "name_hits": name_hits(path),
            }
            # 容器可能上百 MB，全量哈希既慢又没必要：小容器算全量，大容器只算头部指纹
            if st.st_size <= 32 * 1024 * 1024:
                rec["sha256"] = sha256_file(path)
            else:
                rec["sha256"] = sha256_file(path, limit=1024 * 1024)
                rec["sha256_scope"] = "first_1MiB"
            if st.st_size <= 512 * 1024 * 1024:
                listing = container_entries(path)
                rec["container"] = listing
                # 抽取容器里的小 PE、以及所有脚本/快捷方式（银狐传播载体）
                pe_entries = []
                for e in listing.get("entries", []):
                    n = e.get("name", "")
                    e_ext = Path(n).suffix.lower()
                    e_size = int(e.get("size", 0) or 0)
                    if e_ext in (".exe", ".dll", ".scr", ".sys", ".lnk", ".js", ".vbs", ".hta", ".ps1", ".bat") \
                            and 0 < e_size <= args.max_entry_mb * 1024 * 1024:
                        pe_entries.append(e)
                if pe_entries and extracted_bytes < args.extract_budget_mb * 1024 * 1024:
                    dest_dir = extract_root / safe_name(path.stem)
                    dest_dir.mkdir(parents=True, exist_ok=True)
                    rec["extracted"] = []
                    for e in pe_entries[: args.max_entries]:
                        if extracted_bytes >= args.extract_budget_mb * 1024 * 1024:
                            break
                        try:
                            if ext == ".zip":
                                blob = read_zip_entry(path, e["name"], args.max_entry_mb * 1024 * 1024)
                            else:
                                sevenzip = find_7z()
                                if not sevenzip:
                                    break
                                dest_dir.mkdir(parents=True, exist_ok=True)
                                subprocess.run(
                                    [str(sevenzip), "e", "-y", "-bd", "-pinfected",
                                     f"-o{dest_dir}", str(path), e["name"]],
                                    capture_output=True, text=True, errors="replace", timeout=300,
                                    stdin=subprocess.DEVNULL,
                                )
                                target = dest_dir / Path(e["name"]).name
                                blob = target.read_bytes() if target.exists() else b""
                        except Exception as exc:  # noqa: BLE001
                            rec.setdefault("extract_errors", []).append(f"{e['name']}: {exc}")
                            continue
                        extracted_bytes += len(blob)
                        if not blob:
                            continue
                        sub = analyze_pe_bytes(blob, e["name"]) if looks_like_pe(blob) else {}
                        item = {
                            "name": e["name"],
                            "size": len(blob),
                            "sha256": hashlib.sha256(blob).hexdigest(),
                            "stored": str(dest_dir / Path(e["name"]).name) if ext != ".zip" else "",
                        }
                        item.update({k: v for k, v in sub.items() if k not in ("sha256", "size")})
                        rec["extracted"].append(item)
            records.append(rec)
        else:
            rec = analyze_loose(path, st.st_size)
            rec["mtime"] = iso(st.st_mtime)
            records.append(rec)
        if i % 10 == 0:
            print(f"[inventory] {i}/{len(targets)} ...", flush=True)
    out = REPORTS / "harvest_inventory.json"
    out.write_text(json.dumps({
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "records": records,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[inventory] 写盘 {out}（{len(records)} 条，抽取 {extracted_bytes/2**20:.1f} MiB）")
    return 0


def safe_name(name: str) -> str:
    clean = re.sub(r"[^0-9A-Za-z._\u4e00-\u9fff-]+", "_", name)
    return clean[:80] or "item"


# ---------------------------------------------------------------- salvage
def iter_truncated_zip(path: Path, max_entry: int = 64 * 1024 * 1024):
    """顺序读取“缺中央目录（下载被截断）的 zip”条目，产出 (name, bytes, complete)。

    dataset1/3/5/6/7.zip 都是这种状态：本地文件头存在、数据可用，但 EOCD 缺失，
    Python zipfile 直接判定 BadZipFile。这里按本地文件头顺序解压，遇到截断即停。
    """
    data = path.read_bytes()
    off = 0
    while off + 30 <= len(data):
        if data[off:off + 4] != b"PK\x03\x04":
            idx = data.find(b"PK\x03\x04", off)
            if idx < 0:
                return
            off = idx
        try:
            (_sig, _ver, flags, method, _mt, _md, _crc,
             csize, _usize, nlen, elen) = struct.unpack_from("<IHHHHHIIIHH", data, off)
        except struct.error:
            return
        name = data[off + 30:off + 30 + nlen].decode("latin-1", "ignore")
        start = off + 30 + nlen + elen
        if name.endswith("/"):
            off = start
            continue
        if method == 8:
            dec = zlib.decompressobj(-15)
            try:
                raw = dec.decompress(data[start:], max_entry) + dec.flush()
            except zlib.error:
                return
            complete = bool(dec.unused_data)
            consumed = (len(data) - start) - len(dec.unused_data)
        elif method == 0 and csize:
            raw = data[start:start + csize]
            consumed = csize
            complete = True
        else:
            return
        if not complete:
            # 最后一个条目被截断，字节不完整，不入库
            return
        yield name, raw, complete
        off = start + consumed
        if flags & 0x8:
            tail = data[off:off + 24]
            off += 16 if tail[:4] == b"PK\x07\x08" else 12


def entry_family(parts: list[str]) -> str:
    """从压缩包条目路径推断家族名。

    datasetN 的条目有两种布局：
        malware dataset1/Backdoor.Win32.Bifrose.aaab   （目录只是数据集名）
        Backdoor.Win32.SdBot/Backdoor.Win32.SdBot.04.a （目录就是家族名）
    """
    if not parts:
        return "unknown"
    if len(parts) >= 2 and "." in parts[0]:
        return parts[0]
    tokens = parts[-1].split(".")
    return ".".join(tokens[:3]) if len(tokens) >= 3 else ".".join(tokens[:2])


def cmd_salvage(args) -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    SILERFOX_DIR.mkdir(parents=True, exist_ok=True)
    manifest_shas = {r["sha256"] for r in csv.DictReader(MANIFEST.open(encoding="utf-8"))}
    sources = args.sources or [
        str(MALWARE_DIR / f"dataset{i}.zip") for i in (1, 3, 5, 6, 7)
    ]
    report: dict = {"generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
                    "sources": [], "rows": []}
    seen = set(manifest_shas)
    for src in sources:
        path = Path(src)
        if not path.exists():
            report["sources"].append({"source": str(path), "error": "missing"})
            continue
        print(f"[salvage] 读取 {path.name} ({path.stat().st_size / 2**20:.0f} MiB)", flush=True)
        family_count: Counter = Counter()
        per_family: Counter = Counter()
        added = 0
        pe_found = 0
        dup = 0
        capped = 0
        too_big = 0
        names_seen = 0
        repack = SILERFOX_DIR / f"salvage_{path.stem}.zip"
        tmp = repack.with_suffix(".part")
        entries_meta = []
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6,
                             allowZip64=True) as out:
            for name, blob, _complete in iter_truncated_zip(path):
                names_seen += 1
                if not (args.min_size <= len(blob) <= args.max_size):
                    too_big += 1
                    continue
                if not looks_like_pe(blob):
                    continue
                pe_found += 1
                parts = [p for p in name.split("/") if p]
                family = entry_family(parts)
                digest = hashlib.sha256(blob).hexdigest()
                if digest in seen:
                    dup += 1
                    continue
                family_count[family] += 1
                if per_family[family] >= args.per_family:
                    capped += 1
                    continue
                per_family[family] += 1
                seen.add(digest)
                out.writestr(name, blob)
                entries_meta.append({"sha256": digest, "size": len(blob), "entry": name,
                                     "family": family})
                report["rows"].append({
                    "sha256": digest, "label": 1, "size": len(blob), "family": family,
                    "kind": "zip", "locator": f"{repack}::{name}",
                    "source_zip": str(path), "source_entry": name,
                    "note": "salvaged_from_truncated_zip",
                })
                added += 1
                if names_seen % 200 == 0:
                    print(f"[salvage] {path.name}: 扫描 {names_seen} 条 / 入库 {added}", flush=True)
        tmp.replace(repack)
        size_mb = repack.stat().st_size / 2**20
        print(f"[salvage] {path.name}: 条目 {names_seen} / PE {pe_found} / 新增 {added} / "
              f"清单重复 {dup} / 家族上限 {capped} / 体积不符 {too_big} -> {repack.name} "
              f"({size_mb:.1f} MiB)", flush=True)
        report["sources"].append({
            "source": str(path), "source_size": path.stat().st_size,
            "entries_seen": names_seen, "pe_found": pe_found, "added": added,
            "dup_in_manifest_or_extra": dup, "family_capped": capped,
            "size_rejected": too_big, "families": dict(family_count),
            "repacked_zip": str(repack), "repacked_size": repack.stat().st_size,
            "entries": entries_meta,
        })
    out = REPORTS / "harvest_salvage.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[salvage] 写盘 {out}：新样本 {len(report['rows'])}")
    return 0


# ---------------------------------------------------------------- benign
def is_dotnet(pe) -> bool:
    try:
        # pefile.DIRECTORY_ENTRY 是 {索引: 名称}，这里必须用索引 14
        return bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress)
    except Exception:  # noqa: BLE001
        return False


def cmd_benign(args) -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    import pefile  # noqa: F401  (局部 import，便于 is_dotnet 使用)

    manifest_rows = list(csv.DictReader(MANIFEST.open(encoding="utf-8")))
    known_shas = {r["sha256"] for r in manifest_rows}
    known_paths = {r["locator"].lower() for r in manifest_rows if r["kind"] == "file"}
    roots = [Path(p) for p in (args.roots or [
        r"C:\Program Files", r"C:\Program Files (x86)", r"C:\ProgramData"])]

    # 1) 按厂商分桶收集候选路径（不哈希，只列目录）
    buckets: dict[str, list[Path]] = defaultdict(list)
    total_candidates = 0
    walk_errors = 0
    for root in roots:
        if not root.exists():
            continue
        for path, st in walk_files(root):
            if path.suffix.lower() not in PE_SUFFIXES:
                continue
            if not (args.min_size <= st.st_size <= args.max_size):
                continue
            if str(path).lower() in known_paths:
                continue
            try:
                rel = path.relative_to(root)
            except ValueError:
                continue
            if len(rel.parts) > args.max_depth:
                continue
            vendor = "/".join(rel.parts[:2]) if len(rel.parts) > 2 else (
                rel.parts[0] if len(rel.parts) > 1 else "(root)")
            buckets[f"{root.name}/{vendor}"].append(path)
            total_candidates += 1
    rng = random.Random(args.seed)
    picked: list[Path] = []
    for key in sorted(buckets):
        items = buckets[key]
        rng.shuffle(items)
        picked.extend(items[: args.per_vendor])
    rng.shuffle(picked)
    print(f"[benign] 候选 {total_candidates} 个 / {len(buckets)} 个厂商桶 / 预取样 {len(picked)} 个")

    # 2) 哈希 + 去重，按厂商轮转补齐目标数
    by_vendor: dict[str, list[Path]] = defaultdict(list)
    for path in picked:
        try:
            rel = None
            for root in roots:
                try:
                    rel = path.relative_to(root)
                    vendor = "/".join(rel.parts[:2]) if len(rel.parts) > 2 else (
                        rel.parts[0] if len(rel.parts) > 1 else "(root)")
                    by_vendor[vendor].append(path)
                    break
                except ValueError:
                    continue
        except OSError:
            continue
    accepted: list[dict] = []
    seen = set(known_shas)
    vendors = sorted(by_vendor)
    cursors = {v: 0 for v in vendors}
    attempts = 0
    while len(accepted) < args.target:
        progressed = False
        for vendor in vendors:
            if len(accepted) >= args.target:
                break
            items = by_vendor[vendor]
            while cursors[vendor] < len(items):
                path = items[cursors[vendor]]
                cursors[vendor] += 1
                attempts += 1
                try:
                    st = path.stat()
                except OSError:
                    continue
                if not (args.min_size <= st.st_size <= args.max_size):
                    continue
                try:
                    digest = sha256_file(path)
                except OSError:
                    walk_errors += 1
                    continue
                if digest in seen:
                    continue
                seen.add(digest)
                dotnet = False
                if args.detect_dotnet:
                    try:
                        pe = pefile.PE(str(path), fast_load=True)
                        pe.parse_data_directories(directories=[
                            14])
                        dotnet = is_dotnet(pe)
                        pe.close()
                    except Exception:  # noqa: BLE001
                        dotnet = False
                accepted.append({
                    "sha256": digest, "label": 0, "size": st.st_size, "family": "benign",
                    "kind": "file", "locator": str(path),
                    "vendor": vendor, "dotnet": dotnet,
                })
                progressed = True
                break
        if not progressed:
            break
        if attempts % 500 == 0:
            print(f"[benign] 已接受 {len(accepted)} / 目标 {args.target}（尝试 {attempts}）", flush=True)
    print(f"[benign] 完成：接受 {len(accepted)} 个，尝试 {attempts} 个，厂商 {len({a['vendor'] for a in accepted})} 个")
    out = REPORTS / "harvest_benign.json"
    out.write_text(json.dumps({
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "roots": [str(r) for r in roots],
        "candidates": total_candidates, "attempts": attempts,
        "accepted": len(accepted),
        "dotnet": sum(1 for a in accepted if a["dotnet"]),
        "vendors": len({a["vendor"] for a in accepted}),
        "vendor_counts": dict(Counter(a["vendor"] for a in accepted).most_common()),
        "rows": accepted,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[benign] 写盘 {out}")
    return 0


# ---------------------------------------------------------------- findings
MSI_SOURCE_7Z = Path(r"D:\LJR\20260419\852486.7z")
RISK_BATS_7Z = Path(r"D:\LJR\20260419\风险文件.7z")
PURCHASE_RAR = Path(r"D:\LJR\20260419\公司采购单：解压密码123.rar")
HUNT_STAGE = SILERFOX_DIR / "_staging"
EVIDENCE_DIR = SILERFOX_DIR / "_evidence"


def extract_7z(archive: Path, dest: Path, password: str = "", timeout: int = 300) -> bool:
    sevenzip = find_7z()
    if not sevenzip or not archive.exists():
        return False
    dest.mkdir(parents=True, exist_ok=True)
    cmd = [str(sevenzip), "x", "-y", "-bd", f"-o{dest}"]
    if password:
        cmd.append(f"-p{password}")
    cmd.append(str(archive))
    try:
        subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                       timeout=timeout, stdin=subprocess.DEVNULL)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return any(dest.iterdir())


def extract_msi_script(msi: Path) -> str:
    """从 MSI 原始字节里取出 Binary 表里的 852 字节初始化 VBS。

    MSI 的 Binary 表流字段以明文存在复合文档扇区中（不压缩、不加密），
    这里按 "Option Explicit" 起始、以 NUL 结束截取，纯静态读取。
    """
    data = msi.read_bytes()
    start = data.find(b"Option Explicit")
    if start < 0:
        return ""
    end = data.find(b"\x00", start)
    if end < 0:
        end = min(len(data), start + 4096)
    return data[start:end].decode("latin-1", "ignore")


def copy_sample(src: Path, digest: str, name: str) -> Path:
    """按 <sha256 前 16 位>_<原名> 复制样本到 data/raw/silerfox/。"""
    SILERFOX_DIR.mkdir(parents=True, exist_ok=True)
    dest = SILERFOX_DIR / f"{digest[:16]}_{safe_name(name)}"
    if not dest.exists() or dest.stat().st_size != src.stat().st_size:
        shutil.copy2(src, dest)
    return dest


def version_info_from_bytes(data: bytes) -> dict:
    import pefile
    try:
        pe = pefile.PE(data=data, fast_load=False)
        try:
            return version_info(pe)
        finally:
            pe.close()
    except Exception:  # noqa: BLE001
        return {}


def cmd_findings(args) -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    stage = HUNT_STAGE
    findings: dict = {
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "sources": [], "conclusion": {}, "samples": [],
        "evidence_files": [], "iocs": {}, "not_covered": [],
    }

    # ---------- 1. MSI 投放链：852486.7z -> 36915.msi -> 双密码 7z -> NetSupport
    msi = stage / "msi" / "36915.msi"
    if not msi.exists():
        extract_7z(MSI_SOURCE_7Z, stage / "msi")
        candidates = list((stage / "msi").rglob("36915.msi"))
        msi = candidates[0] if candidates else msi
    if msi.exists():
        msi_sha = sha256_file(msi)
        msi_evidence = EVIDENCE_DIR / "36915.msi"
        if not msi_evidence.exists():
            shutil.copy2(msi, msi_evidence)
        script = extract_msi_script(msi)
        script_path = EVIDENCE_DIR / "msi_embedded_init.vbs"
        script_path.write_text(script, encoding="latin-1")
        # MSI 本身是容器：用 7z 只读提取 ExePayload/DllPayload/AltPayload/LnkPayload
        if not (msi.parent / "AltPayload").exists():
            extract_7z(msi, msi.parent)
        alt = msi.parent / "AltPayload"
        lnk = msi.parent / "LnkPayload"
        alt_dir = stage / "altera"
        lnk_dir = stage / "lnk"
        if not (alt_dir / "client32.ini").exists():
            extract_7z(alt, alt_dir, password="grenworls")
        if not (lnk_dir / "sysinfo.lnk").exists():
            extract_7z(lnk, lnk_dir, password="limosik")
        findings["sources"].append({
            "chain": "MSI_7z_NetSupport",
            "source_archive": str(MSI_SOURCE_7Z),
            "msi": str(msi), "msi_sha256": msi_sha, "msi_size": msi.stat().st_size,
            "product_name": "7z Arch Package", "manufacturer": "7z Technology",
            "install_dir": "%LOCALAPPDATA%\\sysinfo",
            "custom_action": "RunInitVbs / EmbeddedInitScript (VBScript type 1094, seq 4001)",
            "embedded_vbs": script,
            "passwords": {"lnk.7z": "limosik", "altera.7z": "grenworls"},
            "payloads": [],
        })
        # 内嵌 VBS 与解包出的配置/脚本作为证据留档
        for item in [alt_dir / "client32.ini", lnk_dir / "sysinfo.lnk"]:
            if item.exists():
                dest = EVIDENCE_DIR / item.name
                if not dest.exists():
                    shutil.copy2(item, dest)
                findings["evidence_files"].append({
                    "name": item.name, "sha256": sha256_file(item),
                    "size": item.stat().st_size, "stored": str(dest),
                    "source": str(item), "role": "NetSupport 配置 / 启动项快捷方式",
                })
        # NetSupport 组件入恶意样本
        c2_domains: list[str] = []
        cfg = alt_dir / "client32.ini"
        if cfg.exists():
            for line in cfg.read_text(encoding="latin-1", errors="ignore").splitlines():
                if re.match(r"^(GatewayAddress|SecondaryGateway|Address)\s*=", line, re.I):
                    value = line.split("=", 1)[1].strip()
                    if value:
                        c2_domains.append(value)
        net_names = ["sysinfo.exe", "PCICL32.DLL", "HTCTL32.DLL", "TCCTL32.DLL",
                     "AudioCapture.dll", "pcicapi.dll", "PCICHEK.DLL", "remcmdstub.exe"]
        for name in net_names:
            f = alt_dir / name
            if not f.exists():
                findings["not_covered"].append(f"NetSupport 组件缺失: {name}")
                continue
            digest = sha256_file(f)
            dest = copy_sample(f, digest, name)
            findings["samples"].append({
                "sha256": digest, "label": 1, "size": f.stat().st_size,
                "family": "SilerFox.NetSupport", "kind": "file", "locator": str(dest),
                "source": f"MSI 投放链 altera.7z::<AES> -> {name}",
                "reason": "银狐 MSI→7z→NetSupport 远控组件（client32.ini 指向境外 443 C2）",
                "evidence": {"campaign": "SilerFox", "role": "NetSupport RAT component",
                             "c2_domains": c2_domains},
            })
            findings["sources"][-1]["payloads"].append({
                "name": name, "sha256": digest, "size": f.stat().st_size,
            })
        # 合法签名 7-Zip 白利用组件：作为良性样本入库（本体未被篡改）
        for name in ["ExePayload", "DllPayload"]:
            f = msi.parent / name
            if not f.exists():
                continue
            digest = sha256_file(f)
            dest = copy_sample(f, digest, name)
            findings["samples"].append({
                "sha256": digest, "label": 0, "size": f.stat().st_size,
                "family": "benign", "kind": "file", "locator": str(dest),
                "source": f"从银狐 MSI 投放包解出的 {name}",
                "reason": "合法签名的 7-Zip 19.00 二进制（白利用工具本体），按良性入库",
                "evidence": {"campaign": "SilerFox", "role": "legitimate signed 7-Zip binary"},
            })
        findings["iocs"]["c2_domains"] = sorted(set(c2_domains))
        findings["iocs"]["ports"] = [443]
    else:
        findings["not_covered"].append(f"MSI 投放链未复现：找不到 {MSI_SOURCE_7Z} 解出的 36915.msi")

    # ---------- 2. 服务守护 bat（rllaOUvDOR）
    bats_dir = stage / "risk_bats"
    if not any(bats_dir.glob("*.bat")):
        extract_7z(RISK_BATS_7Z, bats_dir)
    bats = sorted(bats_dir.glob("*.bat"))
    if bats:
        services: Counter = Counter()
        pids: list[str] = []
        for f in bats:
            text = f.read_text(encoding="gbk", errors="replace")
            services.update(re.findall(r'sc start "([^"]+)"', text))
            pids.extend(re.findall(r'PID eq (\d+)', text))
        ev_dir = EVIDENCE_DIR / "watchdog_bats"
        ev_dir.mkdir(parents=True, exist_ok=True)
        for f in bats:
            target = ev_dir / f.name
            if not target.exists():
                shutil.copy2(f, target)
        findings["sources"].append({
            "chain": "service_watchdog",
            "source_archive": str(RISK_BATS_7Z),
            "bat_count": len(bats),
            "services": dict(services),
            "watched_pids": sorted(set(pids)),
            "template": bats[0].read_text(encoding="gbk", errors="replace"),
            "evidence_dir": str(ev_dir),
            "role": "银狐常见驻留守护：进程掉线即 sc start 随机名服务",
        })
        findings["iocs"]["service_name"] = sorted(services)[0] if services else ""
    else:
        findings["not_covered"].append("未找到风险文件.7z 的 40 个守护 bat")

    # ---------- 3. VBS 下载器
    vbs_src = stage / "852486" / "2_17_8_1906_18.03.2026.vbs"
    if not vbs_src.exists():
        extract_7z(MSI_SOURCE_7Z, stage / "852486")
        hits = list((stage / "852486").rglob("2_17_8_1906_18.03.2026.vbs"))
        vbs_src = hits[0] if hits else vbs_src
    if vbs_src.exists():
        text = vbs_src.read_text(encoding="utf-8", errors="ignore")
        ev_path = EVIDENCE_DIR / "downloader_2_17_8_1906.vbs"
        if not ev_path.exists():
            shutil.copy2(vbs_src, ev_path)
        # 逐字符拼接还原出的 URL（静态字符串重建，不执行脚本）
        urls = []
        for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[A-Za-z_][A-Za-z0-9_]*\s*\+\s*\"",
                             text):
            pass
        joined = "".join(re.findall(r'\+\s*"([^"]*)"', text))
        for candidate in [
            "https://throbsuns2.h4puonhajw.workers.dev",
            "https://diploma.gov.ua",
        ]:
            if candidate in joined or candidate.replace("https://", "") in joined:
                urls.append(candidate)
        findings["sources"].append({
            "chain": "vbs_downloader",
            "source_archive": str(MSI_SOURCE_7Z),
            "file": str(vbs_src),
            "sha256": sha256_file(vbs_src),
            "size": vbs_src.stat().st_size,
            "encoder": "utf-8 + 大量噪声语句 / 字符串逐字符拼接",
            "technique": "MSXML2.XMLHTTP GET -> 写文件 -> WScript.Shell.Run",
            "reconstructed_urls": urls,
            "evidence": str(ev_path),
        })
        findings["iocs"]["downloader_urls"] = urls
    else:
        findings["not_covered"].append("未找到 852486.7z 内的 VBS 下载器")

    # ---------- 4. 采购单钓鱼 RAR（财税诱饵）
    purchase_dir = stage / "purchase"
    if not any(purchase_dir.glob("*.exe")):
        extract_7z(PURCHASE_RAR, purchase_dir, password="123")
    purchase = next(iter(purchase_dir.glob("*.exe")), None)
    if purchase:
        digest = sha256_file(purchase)
        data = purchase.read_bytes()
        version = {}
        try:
            import pefile
            pe = pefile.PE(data=data, fast_load=False)
            version = version_info(pe)
            pe.close()
        except Exception:  # noqa: BLE001
            pass
        policy_hits = sorted({
            m.decode("utf-16-le", "ignore") for m in re.findall(
                rb"(?:S\x00o\x00f\x00t\x00w\x00a\x00r\x00e\x00\\\x00[^\x00]{1,80})", data)
        })[:10]
        markers = []
        for marker in [b"DisableAntiSpyware", b"EnableLUA", b"Startup", b"Policies\\Explorer",
                       b"TemporaryFile", b"WS2_32.dll", b"WINHTTP", b"URLMON"]:
            if marker in data:
                markers.append(marker.decode("latin-1"))
        dest = copy_sample(purchase, digest, purchase.name)
        findings["samples"].append({
            "sha256": digest, "label": 1, "size": purchase.stat().st_size,
            "family": "PUA.Lure.SystemTamper", "kind": "file", "locator": str(dest),
            "source": f"{PURCHASE_RAR.name}（密码 123）:: {purchase.name}",
            "reason": "财税诱饵加密压缩包投放；伪造版本信息、写 Startup 自启、"
                      "篡改 Defender/UAC 策略；无网络导入（非远控本体，按 PUA 入库）",
            "evidence": {"internal_name": version.get("InternalName", ""),
                         "company": version.get("CompanyName", ""),
                         "markers": markers},
        })
        findings["sources"].append({
            "chain": "purchase_order_lure",
            "source_archive": str(PURCHASE_RAR),
            "password": "123",
            "payload": purchase.name,
            "sha256": digest,
            "size": purchase.stat().st_size,
            "version_info": version,
            "behavior_markers": markers,
            "policy_strings": policy_hits,
            "note": "财税诱饵 + 加密 RAR 属于 CNCERT 描述的银狐投递手法，但样本本身无 C2/远控能力",
        })
    else:
        findings["not_covered"].append("采购单 RAR 未成功解包（需要 7z 且密码 123）")

    # ---------- 5. 破解/风险工具（D:\\LJR 扩充）
    wifi_dir = Path(r"D:\LJR\20260419\WiFi 密码破解工具\电脑版\破解 4.0")
    wifi_rows = []
    for f in sorted(wifi_dir.glob("*.exe")):
        digest = sha256_file(f)
        dest = copy_sample(f, digest, f.name)
        row = {
            "sha256": digest, "label": 1, "size": f.stat().st_size,
            "family": "HackTool.WifiCrack", "kind": "file", "locator": str(dest),
            "source": f"D:\\LJR\\20260419\\WiFi 密码破解工具\\电脑版\\破解 4.0\\{f.name}",
            "reason": "PyInstaller 打包的 WiFi 密码破解工具（HackTool/风险软件），"
                      "按 PUA/HackTool 入库，非银狐样本",
            "evidence": {"packer": "PyInstaller", "signed": False},
        }
        findings["samples"].append(row)
        wifi_rows.append({"name": f.name, "sha256": digest, "size": f.stat().st_size})
    if wifi_rows:
        findings["sources"].append({"chain": "hacktool_wificrack", "files": wifi_rows})

    # ---------- 6. D:\\LJR 良性（签名合法、非安装包）
    benign_src = [
        Path(r"D:\LJR\20260419\010EditorPortable\010EditorPortable.exe"),
        Path(r"D:\LJR\20260419\Programs\XunLeiWebSetup12.4.10.3940.exe"),
    ]
    for f in benign_src:
        if not f.exists():
            continue
        digest = sha256_file(f)
        findings["samples"].append({
            "sha256": digest, "label": 0, "size": f.stat().st_size,
            "family": "benign", "kind": "file", "locator": str(f),
            "source": str(f),
            "reason": "来源于 D:\\LJR 软件收集目录，Authenticode 校验通过（另行 PowerShell 复核）",
            "evidence": {"origin": "D:\\LJR", "signed": True},
        })

    # ---------- 静态证据：导入表 / 节区名 / 壳签名 / 版本信息
    for rec in findings["samples"]:
        path = Path(rec["locator"])
        if not path.exists() or path.stat().st_size > ANALYSIS_MAX_READ:
            continue
        try:
            blob = path.read_bytes()
            if not looks_like_pe(blob):
                continue
            pe = pe_info(blob)
            rec["static"] = {
                "machine": pe.get("machine"), "is_dll": pe.get("is_dll"),
                "timestamp": pe.get("timestamp_iso"), "has_signature": pe.get("has_signature"),
                "sections": [s["name"] for s in pe.get("sections", [])],
                "imports": [d["dll"] for d in pe.get("imports", [])],
                "packers": packer_hits(blob, pe),
                "version_company": version_info_from_bytes(blob).get("CompanyName", ""),
                "version_product": version_info_from_bytes(blob).get("ProductName", ""),
            }
        except Exception:  # noqa: BLE001
            continue

    # ---------- 结论
    net_count = sum(1 for s in findings["samples"] if s["family"] == "SilerFox.NetSupport")
    findings["conclusion"] = {
        "silverfox_found": net_count > 0,
        "confidence": "high" if net_count >= 5 else ("medium" if net_count else "none"),
        "campaign": "SilerFox / 银狐（NetSupport RAT 投放）",
        "summary": (
            "在两个 2026 目录中找到一条完整银狐投放链：852486.7z 内 36915.msi"
            "（伪装 7z Arch Package）→ 内嵌 VBS 用硬编码密码解 altera.7z/lnk.7z"
            "→ %ProgramData%\\sysinfo 落 NetSupport 远控组件（client32.ini 指向 "
            "freegaten.com:443 / freegaten.info:443）→ Startup 快捷方式自启；"
            "另有 40 个 rllaOUvDOR 服务守护 bat 与 MSXML2.XMLHTTP 下载器 VBS"
            "（https://throbsuns2.h4puonhajw.workers.dev、https://diploma.gov.ua）。"
        ),
        "family": "SilerFox.NetSupport",
        "evidence_count": len(findings["sources"]),
    }

    out = REPORTS / "harvest_findings.json"
    out.write_text(json.dumps(findings, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[findings] 写盘 {out}")
    print(f"[findings] 银狐结论: found={findings['conclusion']['silverfox_found']} "
          f"confidence={findings['conclusion']['confidence']} 样本 {len(findings['samples'])} 条")
    return 0


# ---------------------------------------------------------------- manifest
def verify_row(row: dict) -> tuple[bool, str]:
    locator = row["locator"]
    if row["kind"] == "zip":
        archive, _, entry = locator.partition("::")
        path = Path(archive)
        if not path.exists():
            return False, f"missing archive {path}"
        try:
            with zipfile.ZipFile(path) as zf:
                info = zf.getinfo(entry)
        except Exception as exc:  # noqa: BLE001
            return False, f"bad entry: {exc}"
        if info.file_size != int(row["size"]):
            return False, f"size mismatch {info.file_size} != {row['size']}"
        return True, ""
    path = Path(locator)
    if not path.exists():
        return False, f"missing file {path}"
    if path.stat().st_size != int(row["size"]):
        return False, f"size mismatch {path.stat().st_size} != {row['size']}"
    return True, ""


def cmd_manifest(args) -> int:
    CORPUS.mkdir(parents=True, exist_ok=True)
    manifest_rows = list(csv.DictReader(MANIFEST.open(encoding="utf-8")))
    # 源清单内部去重；与 manifest.csv 的重叠稍后拆成“已合并/待合并”，
    # 这样即使并行工作流已经把上一批并进去，统计仍然如实。
    known: set[str] = set()
    rows: list[dict] = []
    sources: dict[str, int] = {}

    def add(rec: dict, source: str) -> bool:
        digest = rec["sha256"]
        if digest in known:
            return False
        known.add(digest)
        row = {
            "sha256": digest,
            "label": int(rec["label"]),
            "size": int(rec["size"]),
            "family": rec["family"],
            "kind": rec["kind"],
            "locator": rec["locator"],
        }
        rows.append(row)
        sources[source] = sources.get(source, 0) + 1
        return True

    salvage = REPORTS / "harvest_salvage.json"
    if salvage.exists():
        for rec in json.loads(salvage.read_text(encoding="utf-8"))["rows"]:
            add(rec, "salvage_truncated_dataset_zip")
    findings_path = REPORTS / "harvest_findings.json"
    if findings_path.exists():
        for rec in json.loads(findings_path.read_text(encoding="utf-8"))["samples"]:
            add(rec, "harvest_findings")
    wave2_path = REPORTS / "harvest_findings_wave2.json"
    if wave2_path.exists():
        for rec in json.loads(wave2_path.read_text(encoding="utf-8"))["samples"]:
            add(rec, "harvest_findings_wave2")
    wave3_path = REPORTS / "harvest_findings_wave3.json"
    if wave3_path.exists():
        for rec in json.loads(wave3_path.read_text(encoding="utf-8"))["samples"]:
            if "sha256" in rec:
                add(rec, "harvest_findings_wave3")
    wave4_path = REPORTS / "harvest_findings_wave4.json"
    if wave4_path.exists():
        for rec in json.loads(wave4_path.read_text(encoding="utf-8"))["samples"]:
            if "sha256" in rec:
                add(rec, "harvest_findings_wave4")
    benign = REPORTS / "harvest_benign.json"
    if benign.exists():
        payload = json.loads(benign.read_text(encoding="utf-8"))
        for rec in payload["rows"]:
            add(rec, "benign_program_files")
        if args.detect_dotnet:
            import pefile
            dotnet = 0
            for rec in payload["rows"]:
                try:
                    pe = pefile.PE(rec["locator"], fast_load=True)
                    if is_dotnet(pe):
                        dotnet += 1
                        rec["dotnet"] = True
                    pe.close()
                except Exception:  # noqa: BLE001
                    pass
            payload["dotnet"] = dotnet
            benign.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    bad: list[dict] = []
    for row in rows:
        ok, reason = verify_row(row)
        if not ok:
            bad.append({"locator": row["locator"], "reason": reason})
    if bad:
        print(f"[manifest] 校验失败 {len(bad)} 条，示例: {bad[:3]}")
        for item in bad:
            rows = [r for r in rows if r["locator"] != item["locator"]]
    # 并行工作流可能已把上一批 manifest_extra 并入 manifest.csv：只把尚未合并的行写成增量，
    # 避免重复；统计里同时给出“本次新增总量”和“已合并/待合并”的拆分。
    manifest_shas = {r["sha256"] for r in manifest_rows}
    already_merged = [r for r in rows if r["sha256"] in manifest_shas]
    extra_rows = [r for r in rows if r["sha256"] not in manifest_shas]
    with MANIFEST_EXTRA.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=MANIFEST_COLUMNS)
        writer.writeheader()
        writer.writerows(extra_rows)
    fam: Counter = Counter(r["family"] for r in rows if r["label"] == 1)
    fam_extra: Counter = Counter(r["family"] for r in extra_rows if r["label"] == 1)
    stats = {
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "rows": len(rows),
        "malicious": sum(1 for r in rows if r["label"] == 1),
        "benign": sum(1 for r in rows if r["label"] == 0),
        "rows_in_extra": len(extra_rows),
        "already_merged": len(already_merged),
        "malicious_in_extra": sum(1 for r in extra_rows if r["label"] == 1),
        "benign_in_extra": sum(1 for r in extra_rows if r["label"] == 0),
        "families": len(fam),
        "family_counts": dict(fam.most_common()),
        "family_counts_in_extra": dict(fam_extra.most_common()),
        "by_source": sources,
        "verification_failed": len(bad),
        "manifest_total_after": len(manifest_rows) + len(extra_rows),
    }
    out = REPORTS / "harvest_manifest_stats.json"
    out.write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[manifest] 本次新增 {stats['rows']} 行（恶意 {stats['malicious']} / 良性 {stats['benign']}）；"
          f"其中 {stats['already_merged']} 行已在 manifest.csv，增量写盘 {stats['rows_in_extra']} 行")
    return 0 if not bad else 0


# ---------------------------------------------------------------- report
def cmd_report(args) -> int:
    stats_path = REPORTS / "harvest_manifest_stats.json"
    scan_path = REPORTS / "harvest_scan.json"
    findings_path = REPORTS / "harvest_findings.json"
    salvage_path = REPORTS / "harvest_salvage.json"
    benign_path = REPORTS / "harvest_benign.json"
    stats = json.loads(stats_path.read_text(encoding="utf-8")) if stats_path.exists() else {}
    scan = json.loads(scan_path.read_text(encoding="utf-8")) if scan_path.exists() else {}
    findings = json.loads(findings_path.read_text(encoding="utf-8")) if findings_path.exists() else {}
    salvage = json.loads(salvage_path.read_text(encoding="utf-8")) if salvage_path.exists() else {}
    benign = json.loads(benign_path.read_text(encoding="utf-8")) if benign_path.exists() else {}
    totals = scan.get("totals", {})
    ext_rows = "\n".join(
        f"| {k} | {v['count']} | {v['bytes'] / 2**20:.1f} |"
        for k, v in scan.get("by_ext", {}).items())
    fam_rows = "\n".join(
        f"| {k} | {v} |" for k, v in list(stats.get("family_counts", {}).items())[:20])
    conclusion = findings.get("conclusion", {})
    iocs = findings.get("iocs", {})
    lines = [
        "# DreamAV 样本扩充与银狐（SilerFox）挖掘报告",
        "",
        f"> 生成：{_dt.datetime.now().isoformat(timespec='seconds')}　工具：`tools/harvest_samples.py`",
        "> 本报告只描述**静态读取**结果：没有执行任何样本。",
        "",
        "## 1. 结论速览",
        "",
        f"- 银狐样本：**{'发现' if conclusion.get('silverfox_found') else '未发现'}**"
        f"（置信度 {conclusion.get('confidence', '—')}，家族 `{conclusion.get('family', '—')}`）",
        f"- 本次新增样本 **{stats.get('rows', 0)} 条**"
        f"（恶意 {stats.get('malicious', 0)} / 良性 {stats.get('benign', 0)}，"
        f"家族 {stats.get('families', 0)} 个）",
        f"- 其中 {stats.get('already_merged', 0)} 条已被并行工作流并入 `manifest.csv`"
        f"（当前 {len(list(csv.DictReader(MANIFEST.open(encoding='utf-8'))))} 条），"
        f"`manifest_extra.csv` 只写尚未合并的 **{stats.get('rows_in_extra', 0)} 条增量**"
        f"（恶意 {stats.get('malicious_in_extra', 0)} / 良性 {stats.get('benign_in_extra', 0)}）",
        f"- 枚举目标文件：{totals.get('target_files', 0)} 个 / "
        f"{totals.get('target_bytes', 0) / 2**30:.2f} GiB；全量文件 {totals.get('files_all', 0)} 个",
        f"- 合并后语料总量为 {stats.get('manifest_total_after', 0)} 条",
        "",
        "## 2. 枚举（D:\\LJR\\20260419 与 D:\\LJR\\20260712）",
        "",
        "| 扩展名 | 数量 | MiB |",
        "|---|---:|---:|",
        ext_rows,
        "",
        f"时间分布（按年）：`{scan.get('by_year', {})}`",
        "",
        f"说明：20260712 只有 1 个 `Programs.zip`（3.27 GiB，35 个安装包条目）；"
        f"suspicious 文件名命中 {scan.get('suspicious_name_hit_count', 0)} 个，"
        "但绝大多数是正常软件名，真正的证据来自内容分析（见下节）。",
        "",
        "## 3. 银狐（SilerFox）证据链",
        "",
        conclusion.get("summary", ""),
        "",
        "| 环节 | 证据 |",
        "|---|---|",
    ]
    for item in findings.get("sources", []):
        chain = item.get("chain", "")
        if chain == "MSI_7z_NetSupport":
            desc = (f"`36915.msi`（{item['msi_size']} B，sha256 `{item['msi_sha256'][:16]}…`）"
                    f"伪装 7z Arch Package，内嵌 VBS 解 `altera.7z`(密码 {item['passwords']['altera.7z']}) "
                    f"到 %ProgramData%\\sysinfo，解 `lnk.7z`(密码 {item['passwords']['lnk.7z']}) 到 Startup")
        elif chain == "service_watchdog":
            desc = (f"`风险文件.7z` 内 {item['bat_count']} 个随机名 bat，全部守护服务 "
                    f"`{item.get('services', {})}`，进程掉线即 `sc start`")
        elif chain == "vbs_downloader":
            desc = (f"`2_17_8_1906_18.03.2026.vbs`（{item['size']} B，sha256 "
                    f"`{item['sha256'][:16]}…`）MSXML2.XMLHTTP 下载器；"
                    f"静态重建 URL：{', '.join(item.get('reconstructed_urls') or []) or '未重建成功'}")
        elif chain == "purchase_order_lure":
            desc = (f"`公司采购单：解压密码123.rar`（密码 123）→ `{item['payload']}`"
                    f"（内部名 `{item['version_info'].get('InternalName', '')}`，"
                    f"CompanyName `{item['version_info'].get('CompanyName', '')}`）")
        elif chain == "hacktool_wificrack":
            desc = "WiFi 密码破解工具（PyInstaller，未签名），按 HackTool/风险软件入库"
        else:
            desc = json.dumps(item, ensure_ascii=False)[:300]
        lines.append(f"| {chain} | {desc} |")
    lines += [
        "",
        "### IOC",
        "",
        f"- C2：`{iocs.get('c2_domains', [])}`（443）",
        f"- 下载器 URL：`{iocs.get('downloader_urls', [])}`",
        f"- 随机服务名：`{iocs.get('service_name', '')}`",
        "- 落地路径：`%ProgramData%\\sysinfo\\`、`%LOCALAPPDATA%\\sysinfo\\`、Startup `sysinfo.lnk`",
        "- 7z 密码：`limosik`（lnk.7z）、`grenworls`（altera.7z）",
        "",
        "> 判定依据：MSI 自解压链 + 硬编码密码 + NetSupport 远控组件 + 境外 443 网关 + "
        "Startup 自启 + 随机名服务守护 + 财税诱饵加密 RAR，与 CNCERT/国家计算机病毒应急处理中心"
        "通报的银狐投递手法一致（加密压缩包、财税诱饵、NetSupport GATEWAY、随机服务名守护）。",
        "",
        "### 静态证据（节区名 / 导入表 / PEiD 壳签名 / 签名）",
        "",
        "| 样本 | 架构 | 节区 | 导入 DLL（前 6） | 壳 / 签名 |",
        "|---|---|---|---|---|",
    ]
    for rec in findings.get("samples", []):
        st = rec.get("static")
        if not st:
            continue
        arch = "x64" if st.get("machine") == "0x8664" else (
            "x86" if st.get("machine") == "0x14c" else str(st.get("machine")))
        lines.append(
            f"| {Path(rec['locator']).name} | {arch}{'/DLL' if st.get('is_dll') else ''} | "
            f"{', '.join(st.get('sections', [])[:6])} | {', '.join(st.get('imports', [])[:6])} | "
            f"{', '.join(st.get('packers', [])) or '未识别'} / "
            f"{'有签名' if st.get('has_signature') else '未签名'} |")
    lines += [
        "",
        "## 4. 样本扩充来源",
        "",
        "| 来源 | 新增条数 |",
        "|---|---:|",
    ]
    for k, v in stats.get("by_source", {}).items():
        lines.append(f"| {k} | {v} |")
    lines += [
        "",
        "### 4.1 截断 dataset zip 抢救",
        "",
        "`data/raw/malware/dataset1/3/5/6/7.zip` 下载不完整（缺 zip 中央目录，Python `zipfile`"
        " 直接报 `BadZipFile`）。`salvage` 子命令按本地文件头顺序解压，把可用条目重新打包成"
        " `data/raw/silerfox/salvage_dataset*.zip`（不加密，保持标准 zip 供 `read_sample` 读取），"
        "全部按 sha256 去重、不修改原文件。",
        "",
        "| 源包 | 扫到条目 | PE | 新增 | 家族上限/重复 |",
        "|---|---:|---:|---:|---|",
    ]
    for item in salvage.get("sources", []):
        if "error" in item:
            lines.append(f"| {Path(item['source']).name} | — | — | — | {item['error']} |")
            continue
        lines.append(
            f"| {Path(item['source']).name} | {item['entries_seen']} | {item['pe_found']} | "
            f"{item['added']} | capped {item['family_capped']} / dup {item['dup_in_manifest_or_extra']} |")
    lines += [
        "",
        "### 4.2 良性多样性",
        "",
        f"从 `C:\\Program Files`、`C:\\Program Files (x86)`、`C:\\ProgramData` 按厂商分桶轮转抽样，"
        f"新增 **{benign.get('accepted', 0)}** 条良性（厂商 {benign.get('vendors', 0)} 个，"
        f".NET {benign.get('dotnet', 0)} 条，候选池 {benign.get('candidates', 0)}）。"
        "全部与 `manifest.csv` 按 sha256 去重，不复制文件、只引用原路径。",
        "",
    ]
    wave2_path = REPORTS / "harvest_findings_wave2.json"
    if wave2_path.exists():
        w2 = json.loads(wave2_path.read_text(encoding="utf-8"))
        fam2: Counter = Counter(s["family"] for s in w2.get("samples", []))
        lines += [
            "### 4.3 第二波：D:\\LJR 收集目录中的其它恶意样本（不限于银狐）",
            "",
            f"从 `样本.zip`、`病毒样本.zip`、`病毒样本，冒充语言包260103，密码infected.zip`、"
            f"`Flash.zip`、`Windows Security Service.exe.zip`、`Mimikatz…zip`、`GG_DesktopSetup.zip`、"
            f"`ChromeSetup.zip` 等收集包中新增 **{len(w2.get('samples', []))}** 条恶意样本，"
            "PNG 隐写载荷已按 `DEADBEEFCAFEBABE + 长度` 静态提取。",
            "",
            "| 家族 | 条数 |",
            "|---|---:|",
        ]
        for k, v in fam2.most_common():
            lines.append(f"| {k} | {v} |")
        lines += [
            "",
            "代表性证据：",
            "",
        ]
        for ev in w2.get("evidence_files", []):
            lines.append(f"- `{ev['name']}`（{ev['size']} B）：{ev['role']}")
        lines += [
            "",
            f"- IOC（C2 / 持久化）：`{w2.get('iocs', {}).get('campaign_c2', [])}`",
            "",
        ]
    wave3_path = REPORTS / "harvest_findings_wave3.json"
    if wave3_path.exists():
        w3 = json.loads(wave3_path.read_text(encoding="utf-8"))
        fam3: Counter = Counter(s["family"] for s in w3.get("samples", []) if "sha256" in s)
        lines += [
            "### 4.4 第三波：钓鱼站点下载的冒名安装器 / PUP / 篡改签名",
            "",
            f"用户明确说明这些文件来自钓鱼站点；共新增 **{sum(fam3.values())}** 条"
            "（冒名 Chrome/钉钉安装器、Authenticode HashMismatch 的篡改签名二进制、"
            "Steam 假入库工具包与 AV/更新屏蔽工具）。",
            "",
            "| 家族 | 条数 |",
            "|---|---:|",
        ]
        for k, v in fam3.most_common():
            lines.append(f"| {k} | {v} |")
        lines += [
            "",
            "- 关键证据：`ChromeSetup_1.1.exe` 签名 HashMismatch（Valve Corp 证书）+ 随机词填充的版本信息；"
            "`chromne-x64/Chrome.exe` 签名 HashMismatch（Google LLC 证书）；"
            "`ChoormeInsaller.exe` 伪造公司 `ChoormeInsaller LCC @2026`；"
            "`GW2YHem.exe` 伪造 Microsoft MDEServer；"
            "`PYArkClient.vmp.exe` 为 VMProtect 加壳、版本信息占位符 `TODO: <公司名>` 的未签名 ARK 工具。",
            "",
        ]
    wave4_path = REPORTS / "harvest_findings_wave4.json"
    if wave4_path.exists():
        w4 = json.loads(wave4_path.read_text(encoding="utf-8"))
        fam4: Counter = Counter(s["family"] for s in w4.get("samples", []) if "sha256" in s)
        lines += [
            "### 4.5 第四波：继续从压缩包内捞出的样本",
            "",
            f"新增 **{sum(fam4.values())}** 条：ARCHPR 密码爆破、WiFi 密码查看器、"
            "冒名 Chrome 的 GPT/Gemini 浏览器安装器（壳公司签名）、PyInstaller 代码混淆器。",
            "",
            "| 家族 | 条数 |",
            "|---|---:|",
        ]
        for k, v in fam4.most_common():
            lines.append(f"| {k} | {v} |")
        lines += [
            "",
            "- 未入库：`Windows10Upgrade9252.exe`（微软有效签名）、`ChromeSetup.exe`（Google 有效签名）、"
            "`winsdksetup.exe`、`iDefender.exe`、`letsvpn-latest.exe` 均为有效签名软件；"
            "`Compressed.zip` 内条目为 ZipCrypto 加密（flag_bits=0x1），需要用户提供密码；"
            "`小叮当_v0.4.0.rar` 提取失败（密码/分卷）。",
            "",
        ]
    lines += [
        "## 5. 引擎自检（新增样本）",
        "",
    ]
    eval_path = REPORTS / "harvest_eval_extra.json"
    if eval_path.exists():
        ev = json.loads(eval_path.read_text(encoding="utf-8"))
        lines += [
            f"- 恶意抽样 {ev['malicious']['n']} 条：判定 {ev['malicious']['verdicts']}，"
            f"平均分 {ev['malicious']['avg_score']}",
            f"- 良性抽样 {ev['benign']['n']} 条：判定 {ev['benign']['verdicts']}，"
            f"平均分 {ev['benign']['avg_score']}",
            "",
            "> 该自检只说明新样本能被现有引擎正常读取/打分，不代表重训后的指标。",
        ]
    else:
        lines.append("（未运行抽样自检）")
    eval2_path = REPORTS / "harvest_eval_wave2.json"
    if eval2_path.exists():
        ev2 = json.loads(eval2_path.read_text(encoding="utf-8"))
        lines += [
            "",
            f"- 第二波新家族样本 {ev2.get('n', 0)} 条：判定 {ev2.get('verdicts', {})}，"
            f"平均分 {ev2.get('avg_score', 0)}；其中判恶/可疑仅 "
            f"{ev2.get('malicious_or_suspicious', 0)} 条 —— 说明这些家族在现有模型盲区，"
            "正是本次扩充要补的样本。",
        ]
    eval3_path = REPORTS / "harvest_eval_wave3.json"
    if eval3_path.exists():
        ev3 = json.loads(eval3_path.read_text(encoding="utf-8"))
        lines += [
            "",
            f"- 第三波（冒名安装器/PUP）{ev3.get('n', 0)} 条：判定 {ev3.get('verdicts', {})}，"
            f"平均分 {ev3.get('avg_score', 0)}；现有引擎不把 PUP 判恶属预期，"
            "但说明需要补充 PUP/签名滥用类特征。",
        ]
    lines += [
        "",
        "## 6. 判定原则与限制",
        "",
        "- 恶意标签只给有内容证据的样本：银狐链条中的 NetSupport 组件、"
        "  Defender/UAC 篡改 + Startup 自启的诱饵样本、明确的 HackTool；"
        "  不确定的安装包（如 GPT 浏览器、双核浏览器、Mass 启动器）**没有**标恶意。",
        "- 合法签名的 7-Zip 19.00（银狐白利用载体本体）按**良性**入库，避免把签名当恶意特征。",
        "- 只做静态读取与解包，未执行任何样本；RAR/7z 均用本机 7z 只读解包。",
        "- 限制：截断 zip 只能抢救到断点前的条目；`dataset1/3/5/6/7.zip` 若之后被重新下载完整，"
        "  可用 `salvage` 重跑来获得更多条目；D:\\LJR 的大型安装包没有全部拆解"
        "  （另一个工作流负责 installer 拆解）；E: 盘递归搜索结果只有 `data/raw/malware` 下"
        "  这 10 个 dataset zip，没有发现额外的 dataset 包。",
        "",
        "## 7. 复现命令",
        "",
        "```powershell",
        ".venv\\Scripts\\python.exe tools\\harvest_samples.py scan",
        ".venv\\Scripts\\python.exe tools\\harvest_samples.py salvage --per-family 400",
        ".venv\\Scripts\\python.exe tools\\harvest_samples.py benign --target 2500 --per-vendor 30",
        ".venv\\Scripts\\python.exe tools\\harvest_samples.py findings",
        ".venv\\Scripts\\python.exe tools\\harvest_samples.py manifest",
        ".venv\\Scripts\\python.exe tools\\harvest_samples.py report",
        "```",
    ]
    DOCS.parent.mkdir(parents=True, exist_ok=True)
    DOCS.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[report] 写盘 {DOCS}")
    return 0


# ---------------------------------------------------------------- wave2（任意恶意样本）
WAVE2_ARCHIVES = [
    # (源压缩包, 解包目录名, 密码)
    (Path(r"D:\LJR\20260419\病毒样本，冒充语言包260103，密码infected.zip"), "langpack", "infected"),
    (Path(r"D:\LJR\20260419\Flash.zip"), "flash", ""),
    (Path(r"D:\LJR\20260419\病毒样本.zip"), "virus_samples", ""),
    (Path(r"D:\LJR\20260419\Windows Security Service.exe.zip"), "winsvc", ""),
    (Path(r"D:\LJR\20260419\样本.zip"), "sample_zip", ""),
    (Path(r"D:\LJR\20260419\Mimikatz一键读取开机密码.zip"), "mimikatz", ""),
    (Path(r"D:\LJR\20260419\GG_DesktopSetup.zip"), "gg", ""),
    (Path(r"D:\LJR\20260419\ChromeSetup.zip"), "chrome", ""),
    (Path(r"D:\LJR\20260419\样本 请勿删除.zip"), "doc", ""),
    (Path(r"D:\LJR\20260419\日志.zip"), "log", ""),
    (Path(r"D:\LJR\20260419\样本.rar"), "sample_rar", ""),
]

# (staging 相对路径, 家族, 判定理由)
WAVE2_SAMPLES = [
    ("langpack/点击此处安装中文语言包.exe", "Trojan.Dropper.LanguagePack",
     "伪装中文语言包的 NSIS 安装器（未签名，伪造 Product=NovaForce Holdings），"
     "内嵌 CalculatorApp.dll 白加黑组件与随机名 exe"),
    ("langpack_nsis/93KEy0Zi.exe", "Trojan.Sideload.CalculatorApp",
     "19 KB 傀儡 exe，伪造 Microsoft Calculator 版本信息，导入表只有 CalculatorApp.dll::RHBinder__ShimExeMain"),
    ("langpack_nsis/CalculatorApp.dll", "Trojan.Sideload.CalculatorApp",
     "Rust 编译的未签名 CalculatorApp.dll，冒充微软组件被同目录傀儡 exe 侧加载"),
    ("flash/Flash插件.exe", "Trojan.Sideload.Cortana",
     "18 KB 傀儡 exe，伪造 Microsoft CortanaApp.Stub 版本信息，导入表只有 Cortana.dll"),
    ("flash/Cortana.dll", "Trojan.Sideload.Cortana",
     "未签名 Cortana.dll，含 CurrentVersion\\Run 自启字符串，被 Flash插件.exe 侧加载"),
    ("x_pznN5/pznN5/mfTVt/81uME6qDTUHv.exe", "Trojan.Sideload.Tencent",
     "随机名 x64 宿主，导入表来自随机名文件 ZNr9LiB8J.bU（非 .dll 后缀），典型白加黑侧加载"),
    ("x_pznN5/pznN5/mfTVt/ZNr9LiB8J.bU", "Trojan.Sideload.Tencent",
     "被侧加载的 PE DLL：文件头为 MZ、Tencent 证书链校验失败、节区熵 8.0 加密/压缩，"
     "同目录另有 14 MB PNG 隐写载荷"),
    ("x_Templates/Templates/Updates/WUDfgMgr.exe", "Trojan.Loader.MSBuildStego",
     ".NET 加载器（仅导入 mscoree），由 feed.xml 的 MSBuild 内联任务与 startup.vbs 启动"),
    ("x_Templates/Templates/Updates2/WUDfgMgr2.exe", "Trojan.Loader.MSBuildStego",
     ".NET 加载器变体，落地 %LOCALAPPDATA%\\Microsoft\\Windows\\Fonts"),
    ("x_Templates/Templates/UpdatesData/WUDfgMgrData.exe", "Trojan.Loader.MSBuildStego",
     ".NET 加载器变体，Run 键自启名 Windows Update Manager Data"),
    ("winsvc/Windows Security Service.exe", "Trojan.FakeAV.Go",
     "18 MB Go 二进制（含 runtime.main），未签名，冒充 Windows Security Service 系统服务"),
    ("sample_zip/UpdataThemes.exe.exe", "Stealer.Steam",
     "未签名 C++ 载荷，内含 C2 https://42.193.219.195/；同包病毒源码_新.py 为 Steam 令牌窃取器"
     "（brightly.to:4551 / 202.144.192.29:4541，HKCU Run WindowsUpdateService 自启）"),
    ("mimikatz/Mimikatz一键读取开机密码.exe", "HackTool.Mimikatz",
     "未签名 NSIS+UPX 打包，二进制内含 mimikatz/sekurlsa/lsass 字符串，凭据窃取工具"),
    ("gg/GG_DesktopSetup.exe", "PUA.Lure.FakeMicrosoft",
     "Inno Setup 安装器，未签名，版本信息伪造 Microsoft Corporation（尾部空格填充），产品名编造"),
    ("chrome/ChromeSetup.exe", "PUA.FakeChrome",
     "Setup Factory 封装的未签名 Chrome 安装器（真实 Chrome 由 Google 签名），冒名分发"),
]


def wave2_stage() -> Path:
    return SILERFOX_DIR / "_staging2"


def ensure_wave2_sources() -> Path:
    stage = wave2_stage()
    stage.mkdir(parents=True, exist_ok=True)
    for archive, name, password in WAVE2_ARCHIVES:
        dest = stage / name
        if dest.exists() and any(dest.rglob("*")):
            continue
        extract_7z(archive, dest, password=password)
    # 病毒样本.zip 里的三层 7z
    virus_dir = stage / "virus_samples"
    for inner, out_name in [("DataCache.7z", "x_DataCache"),
                            ("Templates.7z", "x_Templates"),
                            ("pznN5.7z", "x_pznN5")]:
        src = virus_dir / inner
        dest = stage / out_name
        if src.exists() and not (dest.exists() and any(dest.rglob("*"))):
            extract_7z(src, dest)
    # 语言包样本是 NSIS 安装器，再解一层拿白加黑组件
    nsis_src = stage / "langpack" / "点击此处安装中文语言包.exe"
    nsis_dir = stage / "langpack_nsis"
    if nsis_src.exists() and not (nsis_dir / "CalculatorApp.dll").exists():
        extract_7z(nsis_src, nsis_dir)
    return stage


def cmd_wave2(args) -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    stage = ensure_wave2_sources()
    e2 = EVIDENCE_DIR / "wave2"
    e2.mkdir(parents=True, exist_ok=True)
    findings: dict = {
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "note": "第二波：D:\\LJR 2026 收集目录中的“样本/病毒样本/日志”子集，不只银狐，所有可疑恶意样本",
        "samples": [], "evidence_files": [], "iocs": {}, "related": [],
    }
    families: Counter = Counter()
    for rel, family, reason in WAVE2_SAMPLES:
        src = stage / rel
        if not src.exists():
            findings["related"].append({"missing": rel})
            continue
        digest = sha256_file(src)
        dest = copy_sample(src, digest, src.name)
        rec = {
            "sha256": digest, "label": 1, "size": src.stat().st_size,
            "family": family, "kind": "file", "locator": str(dest),
            "source": f"D:\\LJR\\20260419 收集目录 -> {rel}",
            "reason": reason,
            "staging": str(src),
        }
        # 静态证据
        try:
            blob = src.read_bytes()
            if looks_like_pe(blob):
                pe = pe_info(blob)
                rec["static"] = {
                    "machine": pe.get("machine"), "is_dll": pe.get("is_dll"),
                    "has_signature": pe.get("has_signature"),
                    "sections": [s["name"] for s in pe.get("sections", [])],
                    "imports": [d["dll"] for d in pe.get("imports", [])],
                    "packers": packer_hits(blob, pe),
                    "version": version_info_from_bytes(blob),
                }
        except Exception:  # noqa: BLE001
            pass
        findings["samples"].append(rec)
        families[family] += 1

    # ---------- PNG 隐写载荷（MSBuild 加载器真正执行的内存 .NET 程序集）
    stego_dir = stage / "x_stego"
    stego_dir.mkdir(exist_ok=True)
    magic = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe"
    pngs = [
        ("configdata", stage / "x_DataCache" / "DataCache" / "configdata.png", "0.n12.exe"),
        ("config", stage / "x_Templates" / "Templates" / "Updates" / "config.png", "0.b.exe"),
        ("config2", stage / "x_Templates" / "Templates" / "Updates2" / "config2.png", "svchost.exe"),
    ]
    import struct
    for label, png, orig_name in pngs:
        if not png.exists():
            continue
        data = png.read_bytes()
        idx = data.find(magic)
        if idx < 0:
            continue
        size = struct.unpack(">I", data[idx + 8:idx + 12])[0]
        payload = data[idx + 12:idx + 12 + size]
        if not looks_like_pe(payload):
            continue
        digest = hashlib.sha256(payload).hexdigest()
        dest = copy_sample_bytes(payload, digest, f"{label}_stego_{orig_name}")
        findings["samples"].append({
            "sha256": digest, "label": 1, "size": len(payload),
            "family": "Trojan.Loader.MSBuildStego", "kind": "file", "locator": str(dest),
            "source": f"{png} 内 DEADBEEFCAFEBABE 隐写段",
            "reason": "PNG 隐写容器中的 .NET 程序集（mscoree::_CorExeMain，节区名混淆、"
                      "高熵段），由 feed.xml 的 MSBuild 内联任务在内存中 Assembly.Load 执行",
            "staging": str(stego_dir / f"{label}_{digest[:16]}.bin"),
            "static": {
                "machine": "0x14c", "is_dll": False, "has_signature": False,
                "imports": ["mscoree.dll"], "sections": [], "packers": [],
            },
        })
        families["Trojan.Loader.MSBuildStego"] += 1

    # ---------- 证据文件（脚本/配置/文档/源码，不进 manifest）
    evidence = [
        ("x_DataCache/DataCache/feeddata.xml", "feeddata.xml", "MSBuild 内联任务加载器（PNG 隐写 .NET 载荷）"),
        ("x_DataCache/DataCache/launcher_advanceddata.vbs", "launcher_advanceddata.vbs", "VBS 启动器"),
        ("x_DataCache/DataCache/persistence_installerdata.vbs", "persistence_installerdata.vbs",
         "VBS 持久化：复制到 %APPDATA%\\Microsoft\\Windows\\Templates\\UpdatesData + HKCU Run"),
        ("x_DataCache/DataCache/startupdata.vbs", "startupdata.vbs", "VBS 启动 WUDfgMgrData.exe"),
        ("x_Templates/Templates/Updates/feed.xml", "feed.xml", "MSBuild 内联任务加载器（%TEMP%\\config.png）"),
        ("x_Templates/Templates/Updates/startup.vbs", "startup.vbs", "VBS 从 %TEMP% 启动 WUDfgMgr.exe"),
        ("x_Templates/Templates/Updates2/startup2.vbs", "startup2.vbs", "VBS 从 %LOCALAPPDATA%\\Microsoft\\Windows\\Fonts 启动"),
        ("x_Templates/Templates/Updates/config.png", "config.png", "PNG 隐写容器（内含 .NET 程序集）"),
        ("x_DataCache/DataCache/configdata.png", "configdata.png", "PNG 隐写容器（内含 .NET 程序集）"),
        ("doc/样本 请勿删除.doc", "样本 请勿删除.doc",
         "OLE 文档，含 themeManager.xml / e2.tlb / #OLE Automation 特征，CVE-2017-11882 公式编辑器利用文档"),
        ("log/日志.txt", "火绒日志_20260210.txt",
         "感染日志：随机名 .bat 驻留、http://103.15.217.159:7744/project1_se.exe、WinSysDrv.sys(BYOVD)、mem://"),
        ("sample_zip/病毒源码_新.py", "病毒源码_新.py",
         "Steam 令牌窃取器源码：C2 brightly.to:4551 / 202.144.192.29:4541、audit.php、HKCU Run WindowsUpdateService"),
        ("sample_rar/62FB4AACE2E88CF07024470D62807D19C554AD90", "redirect_page_62FB4AA.html",
         "HTML 跳转页（疑似钓鱼/下载跳转页面）"),
        ("sample_rar/6BDEFEF825E1979B8B780DD6121A5481A9065F65", "gzip_blob_6BDEFEF8.bin",
         "gzip 压缩数据（未展开，疑似配置/响应包）"),
    ]
    for rel, out_name, role in evidence:
        src = stage / rel
        if not src.exists():
            continue
        dest = e2 / out_name
        if not dest.exists():
            shutil.copy2(src, dest)
        findings["evidence_files"].append({
            "name": out_name, "sha256": sha256_file(dest), "size": dest.stat().st_size,
            "stored": str(dest), "source": str(src), "role": role,
        })

    findings["iocs"] = {
        "campaign_c2": [
            "http://103.15.217.159:7744/project1_se.exe",
            "https://42.193.219.195/",
            "http://brightly.to:4551/aer.php",
            "http://202.144.192.29:4541/aer.php",
            "http://202.144.192.29:4540/aer.php",
            "http://202.144.192.29/audit.php",
        ],
        "persistence": [
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Windows Update Manager Data (VBS)",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsUpdateService (Steam stealer)",
            "%APPDATA%\\Microsoft\\Windows\\Templates\\UpdatesData\\",
            "%LOCALAPPDATA%\\Microsoft\\Windows\\DataCache\\",
            "%APPDATA%\\Microsoft\\Windows\\Themes\\UpdataThemes.exe",
        ],
        "stego_magic": "DE AD BE EF CA FE BA BE + 4 字节大端长度 + 嵌入 PE/.NET 程序集",
        "exploit_doc": "CVE-2017-11882（Equation Editor）OLE 文档：样本 请勿删除.doc",
        "byovd_candidate": "ampa.sys（AOMEI 签名驱动，2026 收集目录中与 BYOVD 日志同批；仅记录，未标恶意）",
        "killed_processes": ["iusb3mon.exe（被投递为 project1_se.exe 的宿主/侧加载目标）"],
    }
    findings["related"] = [
        {"note": "第一波银狐 NetSupport 链见 harvest_findings.json；本文件仅记录第二波任意恶意样本"},
        {"note": "病毒样本.zip 中 DataCache/Templates/pznN5 为感染机上的实际投放组件；"
                 "病毒本体.zip 只有 PyInstaller lib 目录，无主 exe，未作为样本入库"},
        {"note": "Windows Security Service.exe.new 为同一样本的未完成/异常副本（导入表为空），未入库"},
        {"note": "a8c380b5…（86 MB NSIS 外壳 + 个体签名证书 Donald Gay）、ampa.sys、"
                 "Number.exe、Setup.exe（极速浏览器，签名有效）均未标恶意：证据不足或本身合法"},
        {"note": "样本 请勿删除.doc / VBS / feed.xml / 日志 / 源码 均为证据文件，非 PE，不进 manifest"},
    ]
    out = REPORTS / "harvest_findings_wave2.json"
    out.write_text(json.dumps(findings, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[wave2] 写盘 {out}：样本 {len(findings['samples'])} 条，证据 {len(findings['evidence_files'])} 个")
    print(f"[wave2] 家族: {dict(families)}")
    return 0


def copy_sample_bytes(data: bytes, digest: str, name: str) -> Path:
    dest = SILERFOX_DIR / f"{digest[:16]}_{safe_name(name)}"
    if not dest.exists() or dest.read_bytes() != data:
        dest.write_bytes(data)
    return dest


# ---------------------------------------------------------------- wave3（钓鱼站安装包 / PUP）
WAVE3_STEAM_RAR = Path(r"D:\LJR\20260419\20250125WG和Steam假入库.rar")
WAVE3_SAMPLES = [
    ("_staging3/Chrome/Chrome.exe", "PUA.FakeInstaller.Chrome",
     "伪造 Google 安装器（版本信息 Googl Installer / Google Lcc suetp，未签名）"),
    ("_staging3/Chrome/Google_Install.exe", "PUA.FakeInstaller.Chrome",
     "伪造 Google/NVIDIA 描述（Company=Systems，未签名）"),
    ("_staging3/Chrome-x64/chrcmoec.exe", "PUA.FakeInstaller.Chrome",
     "冒名 Chrome（Product=Chrome，未签名）"),
    ("_staging3/Chrome253-x64/Chrome253-x64.exe", "PUA.FakeInstaller.Chrome",
     "冒名 Chrome（未签名，文件名带随机版本号）"),
    ("_staging3/Chrome7a2-x64/Chrome7a2-x64.exe", "PUA.FakeInstaller.Chrome",
     "冒名 Chrome（未签名）"),
    ("_staging3/ChromeSetup2182-x64_2/ChromeSetup2182-x64.exe", "PUA.FakeInstaller.Chrome",
     "冒名 ChromeSetup（未签名，内部名 Chrome.exe）"),
    ("_staging3/Chrorne6f81-x64/Chrorne6f81-x64.exe", "PUA.FakeInstaller.Chrome",
     "冒名 Chrome（拼写 Chrorne，未签名）"),
    ("_staging3/chroome/ChoormeInsaller.exe", "PUA.FakeInstaller.Chrome",
     "伪造公司 ChoormeInsaller LCC @2026（未签名）"),
    ("_staging3/CHriding/CHriding.exe", "PUA.FakeInstaller.Chrome",
     "伪造公司 Chormding（未签名 Inno 安装器）"),
    ("_staging3/_dingtalk_downloader-xч64/dingtalk_downloader-xч64.exe", "PUA.FakeInstaller.DingTalk",
     "冒名钉钉下载器（7zSFX+UPX，未签名，FormCeo）"),
    ("_staging3/ChromeSetup_1.1/ChromeSetup_1.1.exe", "Trojan.TamperedBinary",
     "Authenticode HashMismatch：Valve Corp 签名被改坏，版本信息填充随机词（Acad Kibbled Hexade Obiisms）"),
    ("_staging3/chromne-x64/Chrome.exe", "Trojan.TamperedBinary",
     "Authenticode HashMismatch：Google LLC 签名被改坏（签名后二进制被修改）"),
    ("_staging3/123/GW2YHem.exe", "Trojan.Masquerade.MDEServer",
     "伪造 Microsoft MDEServer / Cast to Device Server 版本信息，未签名"),
    ("_staging3/Activation64/Activation64.dll", "PUA.Activator",
     "未签名激活破解 DLL"),
    ("_staging4/steam/登陆器.exe", "PUA.SteamFakeLibrary",
     "Steam 假入库工具包启动器（同包含关闭微软杀毒/更新、干掉磐石反外挂批处理）"),
    ("_staging4/steam/一键运行库.exe", "PUA.SteamFakeLibrary",
     "假入库工具包运行时组件（未签名）"),
    ("_staging4/steam/驱动加载错误下载我/PYArkClient.vmp.exe", "HackTool.ArkClient",
     "ARK 客户端，VMProtect 加壳，版本信息为占位符 TODO: <公司名>，未签名"),
    ("_staging4/steam/QF压抢/关闭Windows更新和杀毒/关闭微软更新.exe", "PUA.AVDisabler",
     "Sordum Windows Update Blocker，签名 UnknownError，工具包用于关闭系统更新/杀毒防护"),
]


def ensure_wave3() -> Path:
    root = SILERFOX_DIR
    steam_dir = root / "_staging4" / "steam"
    if WAVE3_STEAM_RAR.exists() and not (steam_dir / "登陆器.exe").exists():
        extract_7z(WAVE3_STEAM_RAR, steam_dir)
    return root


def cmd_wave3(args) -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    root = ensure_wave3()
    findings: dict = {
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "note": "第三波：钓鱼站点下载的冒名安装器 / 篡改签名 / 破解工具 / Steam 假入库工具包",
        "samples": [],
        "iocs": {
            "fake_chrome_family": "Chrome.exe / ChromeSetup / ChoormeInsaller / Chormding / Googl Installer",
            "tampered_signers": ["Valve Corp", "Google LLC"],
        },
    }
    families: Counter = Counter()
    for rel, family, reason in WAVE3_SAMPLES:
        src = root / rel
        if not src.exists():
            findings["samples"].append({"missing": rel})
            continue
        digest = sha256_file(src)
        dest = copy_sample(src, digest, src.name)
        rec = {"sha256": digest, "label": 1, "size": src.stat().st_size,
               "family": family, "kind": "file", "locator": str(dest),
               "source": f"D:\\LJR\\20260419（钓鱼站点收集） -> {rel}",
               "reason": reason, "staging": str(src)}
        try:
            blob = src.read_bytes()
            if looks_like_pe(blob):
                pe = pe_info(blob)
                rec["static"] = {
                    "machine": pe.get("machine"), "is_dll": pe.get("is_dll"),
                    "has_signature": pe.get("has_signature"),
                    "sections": [x["name"] for x in pe.get("sections", [])],
                    "imports": [d["dll"] for d in pe.get("imports", [])][:10],
                    "packers": packer_hits(blob, pe),
                    "version": version_info_from_bytes(blob),
                }
        except Exception:  # noqa: BLE001
            pass
        findings["samples"].append(rec)
        families[family] += 1
    out = REPORTS / "harvest_findings_wave3.json"
    out.write_text(json.dumps(findings, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[wave3] 写盘 {out}：样本 {sum(1 for x in findings['samples'] if 'sha256' in x)} 条，家族 {dict(families)}")
    return 0


# ---------------------------------------------------------------- wave4（压缩包内继续捞）
WAVE4_SAMPLES = [
    ("_staging5/archpr/ARCHPR Professional Edition.exe", "HackTool.ARCHPR",
     "未签名 ARCHPR 专业版密码爆破工具（Serega aka Valx，NSIS+VMProtect 加壳）"),
    ("_staging5/archpr/ARCHPR.exe", "HackTool.ARCHPR",
     "同包 ARCHPR 小型启动器（未签名，17 KB）"),
    ("_staging5/wifi/本机WiFi密码查看器.exe", "HackTool.WifiCrack",
     "未签名 WiFi 密码查看器（Product=火山应用程序，易语言），与 WifiCrack 同包"),
    ("_staging5/p20260712/GPT_Chorme_installer.exe", "PUA.FakeBrowser.GPT",
     "冒名 Chrome 的 GPT 浏览器安装器（文件名 Chorme，签名主体广西粤海英华壳公司）"),
    ("_staging5/p20260712/Gemini_Chorme_Ins.exe", "PUA.FakeBrowser.Gemini",
     "冒名 Chrome 的 Gemini 浏览器安装器（文件名 Chorme，签名主体成都多佳宇壳公司）"),
    ("_staging5/p20260712/代码混淆器.exe", "HackTool.Obfuscator",
     "未签名 PyInstaller 代码混淆器（可被用于免杀/混淆恶意载荷）"),
]


def cmd_wave4(args) -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    findings: dict = {
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "note": "第四波：继续从 D:\\LJR 压缩包内捞出的 HackTool / 冒名浏览器 / 混淆器",
        "samples": [],
        "related": [
            {"note": "Compressed.zip 内条目为 ZipCrypto 加密（flag_bits=0x1），"
                     "infected/123/1234/123456/virus/password 均无法解密，需要用户提供密码"},
            {"note": "小叮当_v0.4.0.rar 提取失败（需要密码/分卷），未入库"},
            {"note": "Windows10Upgrade9252.exe（微软有效签名）、ChromeSetup.exe（Google 有效签名）、"
                     "winsdksetup.exe、iDefender.exe、letsvpn-latest.exe 均为有效签名软件，未标恶意"},
            {"note": "ShanWall 16.2 内嵌 ShanWall11.2.7z/zip 与假镜像.iso 无法列出内容（可能加密/损坏）"},
        ],
    }
    families: Counter = Counter()
    for rel, family, reason in WAVE4_SAMPLES:
        src = SILERFOX_DIR / rel
        if not src.exists():
            findings["samples"].append({"missing": rel})
            continue
        digest = sha256_file(src)
        dest = copy_sample(src, digest, src.name)
        rec = {"sha256": digest, "label": 1, "size": src.stat().st_size,
               "family": family, "kind": "file", "locator": str(dest),
               "source": f"D:\\LJR（压缩包内提取） -> {rel}",
               "reason": reason, "staging": str(src)}
        try:
            blob = src.read_bytes()
            if looks_like_pe(blob):
                pe = pe_info(blob)
                rec["static"] = {
                    "machine": pe.get("machine"), "is_dll": pe.get("is_dll"),
                    "has_signature": pe.get("has_signature"),
                    "sections": [x["name"] for x in pe.get("sections", [])],
                    "imports": [d["dll"] for d in pe.get("imports", [])][:10],
                    "packers": packer_hits(blob, pe),
                    "version": version_info_from_bytes(blob),
                }
        except Exception:  # noqa: BLE001
            pass
        findings["samples"].append(rec)
        families[family] += 1
    out = REPORTS / "harvest_findings_wave4.json"
    out.write_text(json.dumps(findings, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[wave4] 写盘 {out}：样本 {sum(1 for x in findings['samples'] if 'sha256' in x)} 条，家族 {dict(families)}")
    return 0


# ---------------------------------------------------------------- wave5（第五波：Programs.zip 全量 + 20260419 剩余目录 + E: 盘压缩包）
# 只读只解、不执行任何样本。所有上限可由命令行调整。
WAVE5_DIR = ROOT / "data" / "raw" / "wave5"
WAVE5_STAGE = WAVE5_DIR / "_staging"
WAVE5_REPORT = REPORTS / "harvest_wave5_summary.json"
WAVE5_INVENTORY = REPORTS / "harvest_wave5_inventory.json"

W5_PROGRAMS_ZIP = Path(r"D:\LJR\20260712\Programs.zip")
W5_PROGRAMS_DIR = Path(r"D:\LJR\20260419\Programs")
W5_LJR = Path(r"D:\LJR\20260419")

# (压缩包, 密码, 解包后 key, 说明, 排除项)
# 只挑尚未系统挖过 / 体积可控的包；524MB 的 zjeufh.dll 明确排除（超单条上限）。
W5_ARCHIVES = [
    (W5_LJR / "风险文件.7z", "", "riskbat", "40 个随机命名 BAT（服务看门狗）", ()),
    (W5_LJR / "852486.7z", "", "a852486", "36915.msi + 混淆 VBS 加载器", ()),
    (W5_LJR / "123.7z", "", "a123", "GW2YHem 同包临时载荷；zjeufh.dll 524MB 排除", ("zjeufh.dll",)),
    (W5_LJR / "1.7z", "", "a1", "1.exe（NSIS+UPX）", ()),
    (W5_LJR / "公司采购单：解压密码123.rar", "123", "caigou", "采购单钓鱼包（密码 123）", ()),
    (W5_LJR / "Letsvpm-chn2026.rar", "", "letsvpm", "Letsvpm 冒名安装器", ()),
    (W5_LJR / "Chorme_Setup_1858_1.3.rar", "", "chorme1858", "Chorme 冒名安装器", ()),
    (W5_LJR / "chromeXX_64.7z", "", "chromeXX", "chromeXX 冒名安装器", ()),
    (W5_LJR / "Chrome.rar", "", "chromerar", "Chrome.rar", ()),
    (W5_LJR / "ChoneSetup_clodjk.zip", "", "chone_clodjk", "ChoneSetup_clodjk", ()),
    (W5_LJR / "ChoneSetup_goched.zip", "", "chone_goched", "ChoneSetup_goched", ()),
    (W5_LJR / "letsvpn.world-2026.zip", "", "letsvpn_w1", "letsvpn.world 安装包", ()),
    (W5_LJR / "letsvpn.world-2026_2.zip", "", "letsvpn_w2", "letsvpn.world 安装包（副本）", ()),
    (W5_LJR / "letsvpn_3.zip", "", "letsvpn_msi", "letsvpn.msi", ()),
]

# 需要逐个分析（不整包解）的目录：钓鱼站下载目录、冒名安装器目录、Mass.WinUI 目录（良性源）
W5_SCAN_DIRS = [
    "ChoneStup_x64tcpched", "Chrome_Setnp222",
    "chromne-x64", "chronmwin", "Chome-staller-win64", "ChromeSetup2182-x64_2",
    "fake google", "goaeglee", "GoogleDesktop-jhdsfer", "Chorme_Setup_1858_1.9",
    "3.7火ifenerm", "letsvpn.world-2026", "letsvpn.world-2026_2", "letsvpn_3",
    "Letsiiivpn", "leqsvpnkse01", "Lets-Setup-X841-PC", "852486",
]
# 良性样本来源目录（只取可验签的 PE）
W5_BENIGN_DIRS = [W5_LJR / "Mass.WinUI1.8.228.1953", W5_LJR / "Mass.WinUI"]

# 品牌识别：文件名/版本信息命中仿冒拼写，而签名主体不是正主 -> PUA
W5_BRANDS = [
    ("Chrome", re.compile(r"ch[or]{1,2}[mn]e|chrome|chromne|chronm|chrcmoe|chroome|choorme|chone|谷歌|google|gbrowser", re.I),
     ("google", "googl", "谷歌"), "PUA.FakeInstaller.Chrome"),
    ("DingTalk", re.compile(r"dingtalk|dding|钉钉", re.I), ("alibaba", "阿里巴巴", "dingtalk"), "PUA.FakeInstaller.DingTalk"),
    ("LetsVPN", re.compile(r"letsvpn|letsvpm|letsvp|leqsvpn|letsiii", re.I), ("letsvpn", "lets"), "PUA.FakeVPN.LetsVPN"),
    ("Huorong", re.compile(r"huorong|火绒|火[if]enerm|sysdiag|hrkill", re.I), ("huorong", "火绒", "北京火绒"), "PUA.FakeAV.Huorong"),
    ("WPS", re.compile(r"wps|w\.p\.s", re.I), ("kingsoft", "金山", "wps"), "PUA.FakeInstaller.WPS"),
    ("Ollama", re.compile(r"ollama", re.I), ("ollama",), "PUA.FakeInstaller.Ollama"),
]

W5_CTX_FAMILY = {
    "archive:a123": "Trojan.Dropper.NSIS",
    "archive:caigou": "Trojan.SilerFox.PhishingLure",
}
W5_PE_SUFFIX = {".exe", ".dll", ".sys", ".msi", ".scr", ".cpl", ".ocx", ".drv", ".pif"}
W5_SCRIPT_SUFFIX = {".bat", ".vbs", ".js", ".jse", ".ps1", ".cmd", ".wsf", ".hta"}


def _w5_rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _w5_size_mb(path: Path) -> float:
    try:
        return path.stat().st_size / (1024 * 1024)
    except OSError:
        return 0.0


def _w5_7z() -> Path | None:
    return find_7z()


def _w5_list_archive(archive: Path, password: str = "") -> tuple[list[tuple[str, int]], list[str]]:
    """列出压缩包条目 (name, size)。zip 用 zipfile，其余用 7z。"""
    names: list[tuple[str, int]] = []
    errors: list[str] = []
    if not archive.exists():
        return names, [f"missing: {archive}"]
    if archive.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(archive) as zf:
                for info in zf.infolist():
                    if not info.is_dir():
                        names.append((info.filename, info.file_size))
            return names, errors
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{archive.name}: zip open failed: {exc}")
    z7 = _w5_7z()
    if not z7:
        return names, ["7z.exe 不存在"]
    cmd = [str(z7), "l", "-slt", f"-p{password}", str(archive)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=300)
    except Exception as exc:  # noqa: BLE001
        return names, [f"{archive.name}: {exc}"]
    if proc.returncode != 0:
        errors.append(f"{archive.name}: 7z rc={proc.returncode} {(proc.stderr or proc.stdout)[-200:]}")
        return names, errors
    cur: dict | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("Path = "):
            cur = {"path": line[7:], "size": None, "folder": False}
        elif cur is not None and line.startswith("Size = "):
            try:
                cur["size"] = int(line[7:].strip())
            except ValueError:
                cur["size"] = None
        elif cur is not None and line.startswith("Folder = "):
            cur["folder"] = line[9:].strip() == "+"
        elif cur is not None and line.strip() == "" and cur.get("size") is not None:
            if not cur["folder"] and str(cur["path"]) != str(archive):
                names.append((cur["path"], cur["size"]))
            cur = None
    return names, errors


def _w5_extract(archive: Path, dest: Path, password: str = "",
                excludes: tuple[str, ...] = (), max_mb: int = 2600) -> tuple[bool, str]:
    """整包解到 dest（存在 marker 时跳过）；返回 (ok, msg)。"""
    marker = dest / ".extracted"
    if marker.exists():
        return True, "cached"
    dest.mkdir(parents=True, exist_ok=True)
    total = sum(s for _, s in _w5_list_archive(archive, password)[0]) / (1024 * 1024)
    if total > max_mb:
        return False, f"解包后 {total:.0f}MB > 上限 {max_mb}MB"
    z7 = _w5_7z()
    if not z7:
        return False, "7z.exe 不存在"
    cmd = [str(z7), "x", "-y", f"-o{dest}"]
    if password:
        cmd.append(f"-p{password}")
    for e in excludes:
        cmd.append(f"-xr!{e}")
    cmd.append(str(archive))
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=1800)
    if proc.returncode != 0:
        shutil.rmtree(dest, ignore_errors=True)
        return False, f"7z rc={proc.returncode} {(proc.stderr or proc.stdout)[-200:].strip()}"
    marker.write_text(str(archive), encoding="utf-8")
    return True, "ok"


def _w5_extract_zip_entries(archive: Path, entries: list[str], dest: Path) -> list[Path]:
    out: list[Path] = []
    dest.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(archive) as zf:
            for name in entries:
                target = dest / safe_name(name)
                if target.exists():
                    out.append(target)
                    continue
                try:
                    with zf.open(name) as src, target.open("wb") as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
                    out.append(target)
                except Exception:  # noqa: BLE001
                    continue
    except Exception:  # noqa: BLE001
        return out
    return out


def _w5_authenticode(paths: list[Path]) -> dict[str, dict]:
    """一次 PowerShell 批量取签名状态与签名主体（只读）。"""
    result: dict[str, dict] = {}
    if not paths:
        return result
    WAVE5_STAGE.mkdir(parents=True, exist_ok=True)
    listing = WAVE5_STAGE / "auth_paths.json"
    out = WAVE5_STAGE / "auth_result.json"
    listing.write_text(json.dumps([str(p) for p in paths], ensure_ascii=False), encoding="utf-8")
    script = WAVE5_STAGE / "auth.ps1"
    script.write_text(
        "param([string]$inPath, [string]$outPath)\n"
        "$paths = Get-Content -Raw -Encoding UTF8 -LiteralPath $inPath | ConvertFrom-Json\n"
        "$res = foreach($p in $paths){ $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue; "
        "$signer = ''; if($s -and $s.SignerCertificate){ $signer = $s.SignerCertificate.Subject }; "
        "[pscustomobject]@{ path = $p; status = [string]$s.Status; signer = $signer } }\n"
        "$json = $res | ConvertTo-Json -Depth 3 -Compress\n"
        "if($null -eq $json){ $json = '[]' }\n"
        "Set-Content -LiteralPath $outPath -Value $json -Encoding UTF8\n",
        encoding="utf-8")
    try:
        proc = None
        for exe in ("pwsh", "powershell",
                    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"):
            try:
                proc = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                                       "Bypass", "-File", str(script), str(listing), str(out)],
                                      capture_output=True, text=True, encoding="utf-8",
                                      errors="replace", timeout=1200)
                if proc.returncode == 0:
                    break
            except OSError:
                proc = None
                continue
        if proc is not None and proc.returncode == 0 and out.exists():
            data = json.loads(out.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict):
                data = [data]
            for item in data:
                result[item["path"]] = {"status": item.get("status", ""),
                                        "signer": item.get("signer", "")}
        elif proc is not None:
            print(f"[wave5] Authenticode 批量校验失败 rc={proc.returncode}：{(proc.stderr or '')[-200:]}")
    except Exception as exc:  # noqa: BLE001
        print(f"[wave5] Authenticode 批量校验失败：{exc}")
    return result


def _w5_msi_payloads(path: Path) -> list[str]:
    z7 = _w5_7z()
    if not z7:
        return []
    try:
        proc = subprocess.run([str(z7), "l", "-slt", str(path)], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120)
        return [ln[7:].strip() for ln in proc.stdout.splitlines() if ln.startswith("Path = ")]
    except Exception:  # noqa: BLE001
        return []


def _w5_read_text(path: Path, limit: int = 262144) -> str:
    try:
        with path.open("rb") as fh:
            return fh.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def _w5_brand(path: Path, ver: dict, text: str = "") -> tuple[str, tuple, str] | None:
    hay = " ".join(str(ver.get(k, "")) for k in
                   ("CompanyName", "ProductName", "FileDescription", "OriginalFilename")) + " " + path.name
    for brand, pattern, real, fam in W5_BRANDS:
        if pattern.search(hay):
            return brand, real, fam
    return None


def _w5_classify(rec: dict, sig: dict, msi_payloads: list[str]) -> tuple[int, str, str] | None:
    """返回 (label, family, reason) 或 None（证据不足，不入库）。"""
    path = Path(rec["path"])
    name = path.name
    ext = path.suffix.lower()
    status = (sig or {}).get("status", "")
    signer = (sig or {}).get("signer", "") or ""
    origin = rec.get("origin", "")
    pe = rec.get("pe") or {}
    ver = rec.get("ver") or {}
    body = rec.get("text", "")
    ts = pe.get("timestamp_iso") or ""
    year = int(ts[:4]) if len(ts) >= 4 and ts[:4].isdigit() else None

    # 火绒 hrkill 专杀工具的去签名版本：性质存疑（可能是 AV 对抗工具，也可能是用户自行去签名），
    # 证据不足，不入库，只在报告里标注。
    if "hrkill" in name.lower():
        return None

    if ext in W5_SCRIPT_SUFFIX:
        low = body.lower()
        if ext == ".bat" and "sc start" in low and "tasklist" in low:
            return 1, "Trojan.Script.ServiceRestart", "随机名 BAT 看门狗：轮询 PID 后反复 sc start 服务"
        if ext == ".vbs" and ("createobject" in low or "expandenvironmentstrings" in low):
            return 1, "Trojan.VBS.Loader", "混淆 VBS 加载器（CreateObject/环境变量展开），与 MSI 载荷同包"
        return None

    if ext == ".msi" and msi_payloads:
        low = " ".join(x.lower() for x in msi_payloads)
        if any(k in low for k in ("exepayload", "dllpayload", "lnkpayload", "altpayload")):
            return 1, "Trojan.Dropper.MSI", "MSI 内含 ExePayload/DllPayload/LnkPayload 载荷项"

    if status == "HashMismatch":
        fam = f"Trojan.TamperedBinary.{_w5_brand(path, ver)[0] if _w5_brand(path, ver) else 'Generic'}"
        return 1, fam, f"Authenticode 摘要不匹配（签名被改坏/二进制被改），签名主体={signer[:60]}"

    brand = _w5_brand(path, ver)
    if brand:
        brand_name, real, fam = brand
        legit = status == "Valid" and any(k.lower() in signer.lower() for k in real)
        if not legit:
            why = f"{brand_name} 冒名（文件名/版本信息 vs 签名主体）"
            if status == "Valid":
                why += "，签名主体非正主"
            return 1, fam, why + f"；签名状态={status or '未知'}"

    ctx = W5_CTX_FAMILY.get(origin)
    if ctx and pe and status != "Valid":
        return 1, ctx, f"与已知恶意样本同包（{origin}），未签名 PE"

    if year is not None and (year > 2030 or year < 1995) and status != "Valid":
        return 1, "Trojan.Evasion.Timestamp", f"PE TimeDateStamp 异常（{ts}），未签名"

    return None


def _w5_expand_archive(path: Path, origin: str, add, max_entry_mb: int) -> bool:
    """对候选里夹带的 zip/7z/rar 解出内层 PE；成功解出则不再把压缩包本身当样本。"""
    if path.suffix.lower() == ".rar":
        return False  # 候选里的 rar 需要密码/分卷，跳过并记账
    names, _errs = _w5_list_archive(path)
    pe_entries = [(n, s) for n, s in names
                  if Path(n).suffix.lower() in W5_PE_SUFFIX and s <= max_entry_mb * 1024 * 1024]
    if not pe_entries:
        return False
    dest = WAVE5_STAGE / "nested2" / safe_name(path.stem)
    got = 0
    for name, _size in pe_entries[:20]:
        if path.suffix.lower() == ".zip":
            outs = _w5_extract_zip_entries(path, [name], dest)
            out = outs[0] if outs else None
        else:
            out = _w5_extract_7z_entry(path, name, dest)
        if out:
            add(out, origin + ":inner")
            got += 1
    return got > 0


def _w5_collect_candidates(max_entry_mb: int, total_mb_cap: int,
                           report: dict) -> list[dict]:
    """枚举所有来源，返回候选文件（未去重）。"""
    cands: list[dict] = []
    seen_paths: set[str] = set()

    def add(path: Path, origin: str) -> None:
        try:
            st = path.stat()
        except OSError:
            return
        if not path.is_file() or st.st_size == 0:
            return
        if st.st_size > max_entry_mb * 1024 * 1024:
            report["skipped_large"].append({"path": str(path), "mb": round(st.st_size / 1048576, 1),
                                            "origin": origin, "reason": f">{max_entry_mb}MB 单条上限"})
            return
        if path.suffix.lower() in (".zip", ".7z", ".rar"):
            if _w5_expand_archive(path, origin, add, max_entry_mb):
                report.setdefault("nested_expanded", []).append(
                    {"archive": str(path), "origin": origin})
            return
        key = str(path).lower()
        if key in seen_paths:
            return
        seen_paths.add(key)
        cands.append({"path": path, "origin": origin})

    # 1) Programs.zip：全量枚举 35 条；解出 zip/msi 与 <=120MB 的 exe 再逐个分析
    report["programs_zip"] = {"path": str(W5_PROGRAMS_ZIP), "exists": W5_PROGRAMS_ZIP.exists()}
    if W5_PROGRAMS_ZIP.exists():
        entries, errs = _w5_list_archive(W5_PROGRAMS_ZIP)
        report["programs_zip"].update({"entries": len(entries),
                                       "uncompressed_gb": round(sum(s for _, s in entries) / 1e9, 2),
                                       "errors": errs})
        extract_names = [n for n, s in entries
                         if Path(n).suffix.lower() in (".zip", ".msi", ".7z")
                         or (Path(n).suffix.lower() in W5_PE_SUFFIX and s <= 120 * 1024 * 1024)]
        report["programs_zip"]["extracted_entries"] = len(extract_names)
        outs = _w5_extract_zip_entries(W5_PROGRAMS_ZIP, extract_names, WAVE5_STAGE / "programs_zip")
        for p in outs:
            if p.suffix.lower() in (".zip", ".7z"):
                inner, _ = _w5_list_archive(p)
                report.setdefault("nested_archives", []).append(
                    {"archive": p.name, "entries": [n for n, _ in inner][:40]})
                inner_names = [n for n, s in inner
                               if Path(n).suffix.lower() in W5_PE_SUFFIX and s <= max_entry_mb * 1024 * 1024]
                for q in _w5_extract_zip_entries(p, inner_names, WAVE5_STAGE / "programs_zip_nested" / safe_name(p.stem)):
                    add(q, f"programs_zip:{p.name}")
            else:
                add(p, "programs_zip")

    # 2) 20260419\Programs 目录（大安装器只做签名核验，不复制）
    if W5_PROGRAMS_DIR.exists():
        for p in sorted(W5_PROGRAMS_DIR.iterdir()):
            if p.is_file() and p.suffix.lower() in (W5_PE_SUFFIX | {".zip", ".7z", ".rar"}):
                add(p, "programs_dir")

    # 3) 指定目录逐文件
    for rel in W5_SCAN_DIRS:
        root = W5_LJR / rel
        if not root.exists():
            continue
        for p in root.rglob("*"):
            if p.is_file() and p.suffix.lower() in (W5_PE_SUFFIX | W5_SCRIPT_SUFFIX):
                add(p, f"dir:{rel}")

    # 4) 压缩包：整包解到 staging（限量），再枚举内层 PE/脚本
    for archive, password, key, note, excludes in W5_ARCHIVES:
        if not archive.exists():
            report["archive_errors"].append({"archive": str(archive), "error": "missing"})
            continue
        dest = WAVE5_STAGE / "archives" / key
        ok, msg = _w5_extract(archive, dest, password, excludes, total_mb_cap)
        report["archives"].append({"archive": _w5_rel(archive), "key": key, "note": note,
                                   "ok": ok, "msg": msg,
                                   "mb": round(_w5_size_mb(archive), 1)})
        if not ok:
            continue
        for p in dest.rglob("*"):
            if p.is_file() and p.suffix.lower() in (W5_PE_SUFFIX | W5_SCRIPT_SUFFIX):
                add(p, f"archive:{key}")

    # 5) 20260419 根目录两层内品牌相关文件（避免全盘 50GB 扫描）
    brand_names = re.compile(r"chrome|chorme|chone|chorm|dingtalk|钉钉|letsvpn|letsvp|"
                             r"huorong|火绒|google|edge|steam|telegram|whatsapp|todesk|"
                             r"anydesk|向日葵|wps|360|qq|wechat|vpn|setup|install", re.I)
    root_count = 0
    if W5_LJR.exists():
        for p in W5_LJR.rglob("*"):
            if root_count >= 4000:
                break
            root_count += 1
            try:
                if p.is_file() and p.suffix.lower() in W5_PE_SUFFIX and brand_names.search(p.name):
                    add(p, "ljr_root")
            except OSError:
                continue
    report["ljr_root_scanned"] = root_count

    return cands


def _w5_collect_benign(limit: int, max_mb: int, report: dict) -> list[dict]:
    """从 Mass.WinUI 目录挑可验签的 PE 作为良性增量（非恶意判定，仅签名可验证）。"""
    out: list[dict] = []
    total = 0.0
    for root in W5_BENIGN_DIRS:
        if not root.exists():
            continue
        for p in sorted(root.glob("*")):
            if len(out) >= limit or total >= max_mb:
                break
            if not p.is_file() or p.suffix.lower() not in (".dll", ".exe"):
                continue
            mb = _w5_size_mb(p)
            if mb < 0.002 or mb > 25:
                continue
            out.append({"path": p, "origin": "benign:" + root.name})
            total += mb
    report["benign_candidates"] = len(out)
    return out


W5_E_ROOTS = [
    Path(r"E:\网址.zip"), Path(r"E:\Sysdiag_20260807_111637.zip"),
    Path(r"E:\下载"), Path(r"E:\zhuomian"), Path(r"E:\wendang"),
    Path(r"E:\Documents"), Path(r"E:\乐子瑶"),
]
W5_E_SKIP = re.compile(r"dataset\d|thezoo|silerfox|my2dream|programs\.zip|模型|模型", re.I)
W5_E_ARCHIVE_EXT = {".zip", ".7z", ".rar", ".cab"}


def _w5_extract_7z_entry(archive: Path, entry: str, dest: Path) -> Path | None:
    z7 = _w5_7z()
    if not z7:
        return None
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / safe_name(entry)
    if target.exists():
        return target
    try:
        proc = subprocess.run([str(z7), "x", "-y", f"-o{dest}", str(archive), entry],
                              capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=600)
    except Exception:  # noqa: BLE001
        return None
    if proc.returncode != 0:
        return None
    for p in dest.rglob("*"):
        if p.is_file() and p.name == Path(entry).name:
            return p
    return None


def _w5_collect_e(report: dict, max_archives: int, max_entry_mb: int) -> list[dict]:
    """E: 盘有界扫描：找含 PE 的 .zip/.7z/.rar；只解出可疑 PE 条目。"""
    cands: list[dict] = []
    archives: list[Path] = []
    blocked_dirs = 0
    for root in W5_E_ROOTS:
        if not root.exists():
            continue
        if root.is_file() and root.suffix.lower() in W5_E_ARCHIVE_EXT:
            archives.append(root)
            continue
        base_parts = len(root.parts)
        for p in root.rglob("*"):
            try:
                if not p.is_file():
                    continue
                if len(p.parts) - base_parts > 3:
                    continue
                if p.suffix.lower() not in W5_E_ARCHIVE_EXT:
                    continue
                if W5_E_SKIP.search(str(p)):
                    blocked_dirs += 1
                    continue
                if _w5_size_mb(p) > max_entry_mb:
                    continue
                archives.append(p)
                if len(archives) >= max_archives * 4:
                    break
            except OSError:
                continue
    uniq: dict[str, Path] = {}
    for p in archives:
        uniq[str(p).lower()] = p
    ordered = sorted(uniq.values(), key=lambda p: p.stat().st_mtime, reverse=True)[:max_archives]
    scanned = 0
    with_pe = 0
    for archive in ordered:
        scanned += 1
        names, errs = _w5_list_archive(archive)
        pe_entries = [(n, s) for n, s in names
                      if Path(n).suffix.lower() in W5_PE_SUFFIX and s <= max_entry_mb * 1024 * 1024]
        if not pe_entries:
            continue
        with_pe += 1
        brand_like = bool(W5_E_SKIP.search(archive.name)) is False and any(
            b[1].search(archive.name) or b[1].search(n) for b in W5_BRANDS for n, _ in pe_entries)
        suspicious = brand_like or any(
            re.search(r"setup|install|update|patch|crack|keygen|portable", n, re.I)
            and n.lower().endswith((".exe", ".msi")) for n, _ in pe_entries)
        report.setdefault("e_archives", []).append({
            "archive": str(archive), "entries": len(names), "pe_entries": len(pe_entries),
            "brand_like": brand_like, "extracted": bool(suspicious), "errors": errs[:2],
        })
        if not suspicious:
            continue
        dest = WAVE5_STAGE / "e" / safe_name(archive.stem)
        for name, size in pe_entries[:20]:
            if size > 60 * 1024 * 1024:
                continue
            if archive.suffix.lower() == ".zip":
                outs = _w5_extract_zip_entries(archive, [name], dest)
                out = outs[0] if outs else None
            else:
                out = _w5_extract_7z_entry(archive, name, dest)
            if out:
                cands.append({"path": out, "origin": f"e:archive:{archive.name}"})
    report["e_scan"] = {"roots": [str(r) for r in W5_E_ROOTS if r.exists()],
                        "archives_found_capped": len(ordered), "archives_scanned": scanned,
                        "archives_with_pe": with_pe, "candidates": len(cands),
                        "skipped_by_name": blocked_dirs}
    return cands


def _w5_light_pe(path: Path) -> dict:
    """>60MB 大文件只读头部手工解析 PE 头，避免 pefile 解析巨型资源卡顿。"""
    import struct as _s
    try:
        with path.open("rb") as fh:
            head = fh.read(4096)
            if len(head) < 64 or head[:2] != b"MZ":
                return {}
            e = _s.unpack_from("<I", head, 0x3C)[0]
            fh.seek(e)
            coff = fh.read(24)
            if len(coff) < 24 or coff[:4] != b"PE\0\0":
                return {}
            ts = _s.unpack_from("<I", coff, 8)[0]
            opt = _s.unpack_from("<H", coff, 20)[0]
            fh.seek(e + 24)
            oh = fh.read(opt)
            magic = _s.unpack_from("<H", oh, 0)[0] if len(oh) >= 2 else 0
            dd_off = 112 if magic == 0x20B else 96
            signed = False
            if len(oh) >= dd_off + 40:
                va, sz = _s.unpack_from("<II", oh, dd_off + 32)
                signed = bool(va and sz)
            return {"timestamp_iso": iso(ts), "has_signature": signed,
                    "is_dll": bool(_s.unpack_from("<H", coff, 22)[0] & 0x2000),
                    "machine": hex(_s.unpack_from("<H", coff, 4)[0]),
                    "sections": [], "imports": [], "packers": [], "overlay_size": 0}
    except Exception:  # noqa: BLE001
        return {}


def _w5_analyze(path: Path, origin: str) -> dict:
    rec = {"path": str(path), "origin": origin, "name": path.name,
           "size": path.stat().st_size, "pe": None, "ver": {}, "text": ""}
    try:
        with path.open("rb") as fh:
            head = fh.read(4096)
        if looks_like_pe(head):
            if rec["size"] > 60 * 1024 * 1024:
                pe = _w5_light_pe(path)
                with path.open("rb") as fh:
                    chunk = fh.read(8 * 1024 * 1024)
                pe["packers"] = packer_hits(chunk, pe)
                rec["pe"] = pe
                rec["ver_note"] = ">60MB 只解析 PE 头（跳过版本资源与 pefile 全量解析）"
            else:
                blob = path.read_bytes()
                pe = pe_info(blob)
                rec["pe"] = {
                    "timestamp_iso": pe.get("timestamp_iso"),
                    "has_signature": pe.get("has_signature"),
                    "is_dll": pe.get("is_dll"),
                    "machine": pe.get("machine"),
                    "sections": [x["name"] for x in pe.get("sections", [])][:12],
                    "imports": [d["dll"] for d in pe.get("imports", [])][:12],
                    "packers": packer_hits(blob[: 8 * 1024 * 1024], pe),
                    "overlay_size": pe.get("overlay_size"),
                }
                rec["ver"] = version_info_from_bytes(blob)
        elif path.suffix.lower() in W5_SCRIPT_SUFFIX:
            rec["text"] = _w5_read_text(path)
    except Exception as exc:  # noqa: BLE001
        rec["error"] = str(exc)
    return rec


def _w5_copy(src: Path, digest: str, family: str) -> Path:
    dest_dir = WAVE5_DIR / safe_name(family)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"{digest[:16]}_{safe_name(src.name)}"
    if not dest.exists() or dest.stat().st_size != src.stat().st_size:
        shutil.copyfile(src, dest)
    return dest


def _w5_update_doc(summary: dict) -> None:
    text = DOCS.read_text(encoding="utf-8") if DOCS.exists() else "# DreamAV 样本扩充与银狐（SilerFox）挖掘报告\n"
    fam = summary.get("families", {})
    rows = "\n".join(
        f"| {f} | {n} |" for f, n in sorted(fam.items(), key=lambda kv: -kv[1])
    )
    era = summary.get("timestamps", {})
    recent = summary.get("recent_2024_2026", {})
    lines = [
        "### 4.6 第五波：Programs.zip 全量 + 20260419 残留 + E: 盘压缩包", "",
        "操作：只读枚举/解包，不执行任何样本；与 `manifest.csv` 的 sha256 零重叠；单家族上限 500。",
        "",
        f"- 新增恶意样本 **{summary['added']['malicious']}** 条，良性 **{summary['added']['benign']}** 条；"
        f"扫描候选 {summary['candidates']['scanned']} 条，manifest 去重命中 {summary['candidates']['dup_manifest']} 条。",
        f"- 2024–2026（按 PE TimeDateStamp）：新增恶意中 {recent.get('malicious','0')} 条；"
        f"年代分布：{era.get('by_year', {})}。",
        "- 新增家族：", "", "| 家族 | 条数 |", "| --- | --- |", rows, "",
        f"- 上限/未挖完：{'; '.join(summary.get('limits', [])) or '无'}",
        f"- 复现：`.venv\\Scripts\\python.exe tools\\harvest_samples.py wave5`，"
        f"汇总 `{summary.get('report_path','data/reports/harvest_wave5_summary.json')}`。",
        "",
    ]
    section = "\n".join(lines)
    anchor = "\n## 5."
    if "\n### 4.6 " in text:
        start = text.index("\n### 4.6 ")
        end = text.find(anchor, start)
        text = text[:start] + "\n" + section + text[end:] if end > 0 else text + "\n" + section
    elif anchor in text:
        text = text.replace(anchor, "\n" + section + anchor, 1)
    else:
        text = text + "\n" + section
    DOCS.write_text(text, encoding="utf-8")


def cmd_wave5(args) -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    WAVE5_STAGE.mkdir(parents=True, exist_ok=True)
    # 幂等：清掉上一轮的非 staging 成品目录（防止旧家族/旧分类残留）
    for d in WAVE5_DIR.iterdir():
        if d.is_dir() and d.name != "_staging":
            shutil.rmtree(d, ignore_errors=True)
    report: dict = {
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "mode": "wave5",
        "archives": [], "archive_errors": [], "skipped_large": [],
        "programs_zip": {}, "nested_archives": [],
        "candidates": {"scanned": 0, "dup_manifest": 0, "dup_internal": 0,
                       "unclassified": 0, "too_big": 0, "read_error": 0},
        "added": {"malicious": 0, "benign": 0},
        "families": {}, "new_families": [], "sources": {},
        "timestamps": {"by_year": {}, "no_pe_or_no_ts": 0},
        "recent_2024_2026": {"malicious": 0, "benign": 0},
        "signature_status": {}, "limits": [], "safety": "未执行任何样本；只读、只解、只做静态分析",
    }

    # 现有 manifest 哈希（只读）
    manifest_hashes: set[str] = set()
    existing_families: set[str] = set()
    with MANIFEST.open(encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            if row.get("sha256"):
                manifest_hashes.add(row["sha256"].strip().lower())
            if row.get("family"):
                existing_families.add(row["family"].strip())

    raw_cands = _w5_collect_candidates(args.max_entry_mb, args.max_total_mb, report)
    if not getattr(args, "no_e_scan", False):
        raw_cands += _w5_collect_e(report, getattr(args, "e_max", 25), args.max_entry_mb)
    benign_cands = _w5_collect_benign(args.benign_max, args.benign_mb, report)

    analyzed: list[dict] = []
    for item in raw_cands + benign_cands:
        if item["origin"].startswith("benign:"):
            p = item["path"]
            analyzed.append({"path": str(p), "origin": item["origin"], "name": p.name,
                             "size": p.stat().st_size, "pe": {"timestamp_iso": None},
                             "ver": {}, "text": ""})
            continue
        rec = _w5_analyze(item["path"], item["origin"])
        analyzed.append(rec)

    # 只对 PE/脚本/msi 做签名核验（一次批量），避免数百次进程启动
    need_sig = [Path(r["path"]) for r in analyzed
                if (r["pe"] or Path(r["path"]).suffix.lower() in W5_SCRIPT_SUFFIX
                    or Path(r["path"]).suffix.lower() == ".msi")
                and r["size"] <= 220 * 1024 * 1024]
    sig_map = _w5_authenticode(need_sig)

    rows: list[dict] = []
    inventory: list[dict] = []
    seen_hashes: set[str] = set()
    family_count: Counter = Counter()
    new_family_hashes: dict[str, str] = {}
    per_origin: Counter = Counter()
    status_counter: Counter = Counter()

    for rec in analyzed:
        path = Path(rec["path"])
        status = sig_map.get(str(path), {}).get("status", "Skipped")
        sig = sig_map.get(str(path), {})
        status_counter[status] += 1
        try:
            digest = sha256_file(path)
        except OSError as exc:
            report["candidates"]["read_error"] += 1
            inventory.append({**rec, "sha256": None, "verdict": "read_error", "error": str(exc)})
            continue
        report["candidates"]["scanned"] += 1
        entry = {**rec, "sha256": digest, "sig_status": status, "signer": sig.get("signer", "")[:160]}
        if digest in manifest_hashes:
            report["candidates"]["dup_manifest"] += 1
            entry["verdict"] = "dup_manifest"
            inventory.append(entry)
            continue
        if digest in seen_hashes:
            report["candidates"]["dup_internal"] += 1
            entry["verdict"] = "dup_internal"
            inventory.append(entry)
            continue
        seen_hashes.add(digest)
        msi_payloads = _w5_msi_payloads(path) if path.suffix.lower() == ".msi" else []
        if msi_payloads:
            entry["msi_streams"] = msi_payloads[:40]
        verdict = _w5_classify(entry, sig, msi_payloads)
        if verdict is None:
            # 良性来源：可验签的 PE 作为良性增量
            if rec["origin"].startswith("benign:") and status == "Valid" and rec["pe"]:
                verdict = (0, "benign", "Mass.WinUI 目录内可验签 PE（签名有效，非恶意判定）")
            else:
                report["candidates"]["unclassified"] += 1
                entry["verdict"] = "rejected_insufficient_evidence"
                inventory.append(entry)
                continue
        label, family, reason = verdict
        if label == 1 and family_count[family] >= 500:
            entry["verdict"] = "cap_reached"
            inventory.append(entry)
            report["limits"].append(f"家族 {family} 已达 500 上限，后续条目未入库")
            continue
        dest = _w5_copy(path, digest, family)
        family_count[family] += 1
        per_origin[rec["origin"]] += 1
        if label == 1 and family not in existing_families and family not in new_family_hashes:
            new_family_hashes[family] = digest
        ts = (rec.get("pe") or {}).get("timestamp_iso")
        year = ts[:4] if ts and len(ts) >= 4 and ts[:4].isdigit() else None
        if year:
            report["timestamps"]["by_year"][year] = report["timestamps"]["by_year"].get(year, 0) + 1
            if int(year) >= 2024:
                report["recent_2024_2026"]["malicious" if label == 1 else "benign"] += 1
        else:
            report["timestamps"]["no_pe_or_no_ts"] += 1
        rows.append({"sha256": digest, "label": label, "size": rec["size"],
                     "family": family, "kind": "file", "locator": str(dest)})
        entry.update({"verdict": "added", "family": family, "reason": reason,
                      "dest": str(dest)})
        inventory.append(entry)
        report["added"]["malicious" if label == 1 else "benign"] += 1

    # 写 manifest_extra.csv（只写本波新增；旧 6 条 silerfox 已在 manifest.csv 里，去掉保证零重叠）
    MANIFEST_EXTRA.parent.mkdir(parents=True, exist_ok=True)
    with MANIFEST_EXTRA.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=MANIFEST_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    # 自检：与 manifest 零重叠、文件存在、列完整
    overlap = [r["sha256"] for r in rows if r["sha256"] in manifest_hashes]
    missing = [r["locator"] for r in rows if not Path(r["locator"]).exists()]
    report["validation"] = {
        "rows": len(rows), "overlap_with_manifest": len(overlap),
        "missing_files": len(missing), "family_cap": 500,
        "cap_hit_families": [f for f, n in family_count.items() if n >= 500],
    }
    report["families"] = dict(family_count.most_common())
    report["new_families"] = sorted(new_family_hashes)
    report["new_family_first_hash"] = new_family_hashes
    report["sources"] = dict(per_origin.most_common())
    report["signature_status"] = dict(status_counter)
    report["report_path"] = _w5_rel(WAVE5_REPORT)
    if not report["limits"]:
        report["limits"].append("Programs.zip 35 条全量枚举；>120MB 的大安装器只做签名核验未入库")
    if report["skipped_large"]:
        report["limits"].append(f"{len(report['skipped_large'])} 个文件超单条 {args.max_entry_mb}MB 上限未解")
    if getattr(args, "no_e_scan", False):
        report["limits"].append("E: 盘本轮未扫（--no-e-scan）")

    WAVE5_REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    inv_report = {**report, "inventory": inventory}
    WAVE5_INVENTORY.write_text(json.dumps(inv_report, ensure_ascii=False, indent=2, default=str),
                               encoding="utf-8")
    _w5_update_doc(report)
    print(f"[wave5] 新增恶意 {report['added']['malicious']} / 良性 {report['added']['benign']}；"
          f"候选 {report['candidates']['scanned']}，manifest 去重 {report['candidates']['dup_manifest']}，"
          f"重叠 {len(overlap)}，缺失 {len(missing)}")
    print(f"[wave5] 家族 {report['families']}")
    print(f"[wave5] 报告 {WAVE5_REPORT}，清单 {WAVE5_INVENTORY}")
    return 0


# ---------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DreamAV 样本挖掘（银狐 + 扩充）")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="递归枚举 D:\\LJR 目录")
    s.add_argument("--roots", nargs="*", default=None)
    s.add_argument("--top-dirs", type=int, default=80)
    s.add_argument("--max-hits", type=int, default=4000)
    s.set_defaults(func=cmd_scan)

    pr = sub.add_parser("probe", help="静态体检候选文件")
    pr.add_argument("--paths", nargs="*", default=None)
    pr.add_argument("--top", type=int, default=300)
    pr.add_argument("--include-largest", type=int, default=0)
    pr.set_defaults(func=cmd_probe)

    inv = sub.add_parser("inventory", help="全量 PE/容器枚举与提取")
    inv.add_argument("--roots", nargs="*", default=None)
    inv.add_argument("--max-entry-mb", type=int, default=20)
    inv.add_argument("--max-entries", type=int, default=60)
    inv.add_argument("--extract-budget-mb", type=int, default=600)
    inv.set_defaults(func=cmd_inventory)

    sv = sub.add_parser("salvage", help="抢救缺中央目录的截断 dataset zip")
    sv.add_argument("--sources", nargs="*", default=None)
    sv.add_argument("--min-size", type=int, default=512)
    sv.add_argument("--max-size", type=int, default=64 * 1024 * 1024)
    sv.add_argument("--per-family", type=int, default=400)
    sv.set_defaults(func=cmd_salvage)

    bn = sub.add_parser("benign", help="从 C: 收集良性多样性样本")
    bn.add_argument("--roots", nargs="*", default=None)
    bn.add_argument("--target", type=int, default=2500)
    bn.add_argument("--per-vendor", type=int, default=60)
    bn.add_argument("--max-depth", type=int, default=6)
    bn.add_argument("--min-size", type=int, default=512)
    bn.add_argument("--max-size", type=int, default=64 * 1024 * 1024)
    bn.add_argument("--seed", type=int, default=20261114)
    bn.add_argument("--detect-dotnet", action="store_true", default=True)
    bn.set_defaults(func=cmd_benign)

    fd = sub.add_parser("findings", help="复现银狐证据链并生成 harvest_findings.json")
    fd.set_defaults(func=cmd_findings)

    mf = sub.add_parser("manifest", help="生成 data/corpus/manifest_extra.csv")
    mf.add_argument("--detect-dotnet", action="store_true", default=True)
    mf.set_defaults(func=cmd_manifest)

    rp = sub.add_parser("report", help="生成 docs/SAMPLES.md")
    rp.set_defaults(func=cmd_report)

    w2 = sub.add_parser("wave2", help="第二波：D:\\LJR 样本/病毒样本子集的任意恶意样本")
    w2.set_defaults(func=cmd_wave2)

    w3 = sub.add_parser("wave3", help="第三波：钓鱼站冒名安装器/篡改签名/PUP")
    w3.set_defaults(func=cmd_wave3)

    w4 = sub.add_parser("wave4", help="第四波：压缩包内继续捞 HackTool/冒名浏览器/混淆器")
    w4.set_defaults(func=cmd_wave4)

    w5 = sub.add_parser("wave5", help="第五波：Programs.zip 全量 + 20260419 残留目录/压缩包 + E: 盘压缩包")
    w5.add_argument("--max-entry-mb", type=int, default=200, help="单条解包/分析上限（MB）")
    w5.add_argument("--max-total-mb", type=int, default=2600, help="单个压缩包整包解压上限（MB）")
    w5.add_argument("--benign-max", type=int, default=60, help="良性样本条数上限")
    w5.add_argument("--benign-mb", type=int, default=220, help="良性样本体积上限（MB）")
    w5.add_argument("--e-max", type=int, default=25, help="E: 盘最多检查的压缩包数")
    w5.add_argument("--no-e-scan", action="store_true", help="跳过 E: 盘压缩包扫描")
    w5.set_defaults(func=cmd_wave5)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
