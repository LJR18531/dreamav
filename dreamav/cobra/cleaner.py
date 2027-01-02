"""烛龙宏 / 感染型病毒「清除副本」能力。

火绒 Cobra 强调「清除而不是删除」：删掉病毒代码后尽量保留文档可用性。
DreamAV 这里采用保守策略——**绝不改原文件**，只在单独的清理目录生成一份可验证副本：

* OOXML 宏文档（docm/xlsm/pptm）→ 剥离 ``vbaProject.bin``/``vbaData.xml`` 及关系/类型引用，
  保留正文、样式、图片等其余部件原样（逐字节校验），Word/Excel 打开后文档内容仍在；
* PE 感染型病毒 → 静态识别入口/导入/TLS 劫持与末节扩展，清除注入代码并还原被劫持的调用、thunk、
  TLS 回调及末节原始边界，保留宿主可执行，重算头部校验和（原 overlay 被覆盖时如实报告）；
* 带可疑附加数据、但未命中感染劫持特征的 PE → 剥离尾部 overlay，保留原始 PE 本体（要求本体 PE 结构有效、
  无 Authenticode 证书目录、overlay 命中内嵌 PE 或多项脚本/宏特征），逐字节校验前缀一致；
* 其余情形（OLE/CFB 老式宏文档等）不冒险改写，明确返回不支持并建议走隔离区。
"""
from __future__ import annotations

import hashlib
import io
import os
import re
import zipfile
from pathlib import Path
from typing import Any

from .object_id import find_embedded_pe_offsets, identify_object, pe_layout_info
from .pe_infection import clean_pe_infection_copy, inspect_pe_infection

__all__ = [
    "clean_copy",
    "clean_file",
    "clean_ooxml_macro_copy",
    "clean_pe_infection_copy",
    "clean_pe_overlay_copy",
    "default_clean_dir",
    "inspect_pe_infection",
]

_VBA_NAME_RE = re.compile(r"(?:^|/)(?:vbaproject\.bin|vbadata\.xml|vbaprojectsignature\.bin)$", re.IGNORECASE)
_CT_RE = re.compile(
    rb"<Override\b[^>]*(?:vbaProject\.bin|vbaData\.xml|vbaProjectSignature\.bin)[^>]*/>",
    re.IGNORECASE,
)
_REL_RE = re.compile(
    rb"<Relationship\b[^>]*(?:vbaProject\.bin|vbaData\.xml|vbaProjectSignature\.bin)[^>]*/>",
    re.IGNORECASE,
)

_OVERLAY_MARKERS: tuple[tuple[str, bytes], ...] = (
    ("script_tag", b"<script"),
    ("powershell", b"powershell"),
    ("wscript", b"wscript"),
    ("createobject", b"createobject"),
    ("autoopen", b"autoopen"),
    ("document_open", b"document_open"),
    ("eval_call", b"eval("),
    ("cmd_exe", b"cmd.exe"),
)


def default_clean_dir(root: Path | str | None = None) -> Path:
    if root is None:
        try:
            from ..config import DATA_DIR

            root = DATA_DIR
        except Exception:
            root = Path.cwd() / "data"
    return Path(root) / "cobra" / "cleaned"


def _unique_path(out_dir: Path, stem: str, suffix: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    candidate = out_dir / f"{stem}.cleaned{suffix}"
    if not candidate.exists():
        return candidate
    for idx in range(2, 1000):
        candidate = out_dir / f"{stem}.cleaned.{idx}{suffix}"
        if not candidate.exists():
            return candidate
    return out_dir / f"{stem}.cleaned.{os.getpid()}{suffix}"


def _is_vba_entry(name: str) -> bool:
    rel = name.replace("\\", "/")
    return bool(_VBA_NAME_RE.search(rel))


def _copy_zipinfo(info: zipfile.ZipInfo) -> zipfile.ZipInfo:
    out = zipfile.ZipInfo(info.filename, date_time=info.date_time)
    out.compress_type = info.compress_type
    out.comment = info.comment
    out.extra = info.extra
    out.create_system = info.create_system
    out.external_attr = info.external_attr
    out.internal_attr = info.internal_attr
    out.flag_bits = info.flag_bits
    return out


def clean_ooxml_macro_copy(
    data: bytes, name: str, out_dir: Path | str
) -> dict[str, Any]:
    """剥离 OOXML 文档中的 VBA 宏部件，生成不覆盖原文件的干净副本。"""
    out_root = Path(out_dir)
    try:
        zin = zipfile.ZipFile(io.BytesIO(data))
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "strategy": "strip-ooxml-vba", "reason": f"不是有效 ZIP/OOXML 容器: {type(exc).__name__}",
                "reasons": ["不是有效 ZIP/OOXML 容器"]}
    with zin:
        infos = zin.infolist()
        names = [i.filename for i in infos]
        if "[Content_Types].xml" not in names:
            return {"ok": False, "strategy": "strip-ooxml-vba", "reason": "缺少 [Content_Types].xml，不是 OOXML 办公文档",
                    "reasons": ["缺少 [Content_Types].xml，不是 OOXML 办公文档"]}
        vba_entries = [n for n in names if _is_vba_entry(n)]
        if not vba_entries:
            return {"ok": False, "strategy": "strip-ooxml-vba", "reason": "未发现 VBA 宏部件（vbaProject.bin/vbaData.xml）",
                    "reasons": ["未发现 VBA 宏部件"]}
        kept_payloads: list[tuple[zipfile.ZipInfo, bytes]] = []
        removed_entries: list[str] = []
        removed_bytes = 0
        ct_removed = 0
        rel_removed = 0
        original_map: dict[str, bytes] = {}
        try:
            for info in infos:
                raw = zin.read(info.filename)
                original_map[info.filename] = raw
                if _is_vba_entry(info.filename):
                    removed_entries.append(info.filename)
                    removed_bytes += len(raw)
                    continue
                low = info.filename.lower()
                if low == "[content_types].xml":
                    new_raw, n = _CT_RE.subn(b"", raw)
                    ct_removed += n
                    raw = new_raw
                elif low.endswith(".rels"):
                    new_raw, n = _REL_RE.subn(b"", raw)
                    rel_removed += n
                    raw = new_raw
                kept_payloads.append((info, raw))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "strategy": "strip-ooxml-vba", "reason": f"读取 OOXML 部件失败: {type(exc).__name__}",
                    "reasons": [f"读取 OOXML 部件失败: {type(exc).__name__}"]}

    src_name = Path(str(name or "document.docm"))
    suffix = src_name.suffix or ".docm"
    stem = src_name.stem or "document"
    out_path = _unique_path(out_root, stem, suffix)
    try:
        tmp_path = out_path.with_name(f".{out_path.name}.tmp-{os.getpid()}")
        with zipfile.ZipFile(tmp_path, "w") as zout:
            for info, payload in kept_payloads:
                zout.writestr(_copy_zipinfo(info), payload)
        os.replace(tmp_path, out_path)
    except Exception as exc:  # noqa: BLE001
        try:
            tmp_path.unlink(missing_ok=True)  # type: ignore[possibly-undefined]
        except Exception:
            pass
        return {"ok": False, "strategy": "strip-ooxml-vba", "reason": f"写出清理副本失败: {type(exc).__name__}",
                "reasons": [f"写出清理副本失败: {type(exc).__name__}"]}

    # 验证：ZIP 完整、宏部件消失、其余未改动部件与原文件逐字节一致
    verification: dict[str, Any] = {"zip_valid": False, "macro_removed": False,
                                    "preserved_byte_exact": False, "preserved_entries": 0}
    try:
        with zipfile.ZipFile(out_path) as zout:
            verification["zip_valid"] = zout.testzip() is None
            out_names = set(zout.namelist())
            verification["macro_removed"] = all(n not in out_names for n in removed_entries)
            preserved_ok = True
            preserved_count = 0
            for info, payload in kept_payloads:
                if info.filename not in out_names:
                    preserved_ok = False
                    break
                if zout.read(info.filename) != payload:
                    preserved_ok = False
                    break
                # 非 .rels / [Content_Types].xml 的部件必须与原文件完全一致
                low = info.filename.lower()
                if low != "[content_types].xml" and not low.endswith(".rels"):
                    if original_map.get(info.filename) == payload:
                        preserved_count += 1
                    else:
                        preserved_ok = False
            verification["preserved_entries"] = preserved_count
            verification["preserved_byte_exact"] = preserved_ok
    except Exception as exc:  # noqa: BLE001
        verification["error"] = f"{type(exc).__name__}: {exc}"
    ok = bool(verification["zip_valid"] and verification["macro_removed"]
              and verification["preserved_byte_exact"])
    report = {
        "ok": ok,
        "strategy": "strip-ooxml-vba",
        "output_path": str(out_path),
        "output_size": int(out_path.stat().st_size) if out_path.exists() else 0,
        "output_sha256": _sha256_file(out_path) if out_path.exists() else "",
        "removed_entries": removed_entries[:32],
        "removed_bytes": int(removed_bytes),
        "preserved_entries": len(kept_payloads),
        "removed_content_type_refs": int(ct_removed),
        "removed_rel_refs": int(rel_removed),
        "verification": verification,
        "reasons": [
            f"已剥离 {len(removed_entries)} 个 VBA 宏部件（{removed_bytes} 字节），"
            f"保留 {len(kept_payloads)} 个文档部件；正文/样式/媒体部件逐字节校验通过"
        ] if ok else ["清理副本未通过完整性校验，请丢弃该副本"],
        "source_unchanged": True,
    }
    return report


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 256), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def clean_pe_overlay_copy(
    data: bytes, name: str, out_dir: Path | str
) -> dict[str, Any]:
    """剥离带可疑载荷的 PE overlay，生成可验证的干净副本（不改原文件）。"""
    layout = pe_layout_info(data)
    if layout is None:
        return {"ok": False, "strategy": "strip-overlay-copy", "reason": "不是有效 PE，无法做 overlay 清理",
                "reasons": ["不是有效 PE"]}
    if layout.get("has_authenticode"):
        return {"ok": False, "strategy": "strip-overlay-copy",
                "reason": "PE 带 Authenticode 证书目录，剥离 overlay 会破坏签名，已拒绝",
                "reasons": ["PE 带 Authenticode 证书目录，已拒绝清理"]}
    overlay_size = int(layout.get("overlay_size") or 0)
    overlay_offset = int(layout.get("overlay_offset") or 0)
    if overlay_size < 64 or overlay_offset <= 0 or overlay_offset >= len(data):
        return {"ok": False, "strategy": "strip-overlay-copy", "reason": "未发现足够大的 PE 附加数据（overlay）",
                "reasons": ["未发现可疑 PE 附加数据"]}
    overlay = data[overlay_offset: min(len(data), overlay_offset + 512 * 1024)]
    evidence: list[str] = []
    embedded = find_embedded_pe_offsets(overlay, limit=3)
    if embedded:
        evidence.append(f"overlay 内嵌 PE（相对偏移 {embedded[0]}）")
    low = overlay.lower()
    marker_hits = [name for name, marker in _OVERLAY_MARKERS if marker in low]
    if len(marker_hits) >= 2:
        evidence.append("overlay 含脚本/宏特征: " + ", ".join(marker_hits[:6]))
    if not embedded and len(marker_hits) < 2:
        return {"ok": False, "strategy": "strip-overlay-copy",
                "reason": "overlay 未命中内嵌 PE 或多项脚本/宏特征，拒绝误伤正常附加数据",
                "reasons": ["overlay 未见明确恶意特征，已拒绝清理"]}
    base = data[:overlay_offset]
    base_layout = pe_layout_info(base)
    if base_layout is None:
        return {"ok": False, "strategy": "strip-overlay-copy",
                "reason": "剥离后的 PE 本体结构校验失败", "reasons": ["PE 本体校验失败"]}

    src_name = Path(str(name or "sample.exe"))
    suffix = src_name.suffix or ".exe"
    stem = src_name.stem or "sample"
    out_root = Path(out_dir)
    out_path = _unique_path(out_root, stem, suffix)
    tmp_path = out_path.with_name(f".{out_path.name}.tmp-{os.getpid()}")
    try:
        tmp_path.write_bytes(base)
        os.replace(tmp_path, out_path)
    except Exception as exc:  # noqa: BLE001
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        return {"ok": False, "strategy": "strip-overlay-copy",
                "reason": f"写出清理副本失败: {type(exc).__name__}",
                "reasons": [f"写出清理副本失败: {type(exc).__name__}"]}
    verification = {
        "pe_valid": pe_layout_info(out_path.read_bytes()) is not None,
        "prefix_byte_exact": out_path.read_bytes() == base,
        "size_matches": out_path.stat().st_size == overlay_offset,
        "overlay_removed": overlay_offset < len(data),
    }
    ok = all(verification.values())
    return {
        "ok": ok,
        "strategy": "strip-overlay-copy",
        "output_path": str(out_path),
        "output_size": int(out_path.stat().st_size),
        "output_sha256": _sha256_file(out_path),
        "overlay_offset": overlay_offset,
        "removed_bytes": int(len(data) - overlay_offset),
        "evidence": evidence,
        "verification": verification,
        "reasons": [
            f"已剥离 {len(data) - overlay_offset} 字节可疑 overlay（{'；'.join(evidence)}），"
            "PE 本体逐字节保留并通过结构校验"
        ] if ok else ["清理副本未通过校验，请丢弃该副本"],
        "source_unchanged": True,
    }


def clean_copy(data: bytes, name: str, out_dir: Path | str) -> dict[str, Any]:
    """按对象类型选择清理策略；永远只写新副本，不改原文件。"""
    ident = identify_object(data, name)
    kind = ident.kind
    if kind in ("ooxml", "ooxml_macro"):
        return clean_ooxml_macro_copy(data, name, out_dir)
    if kind in ("pe32", "pe64", "dotnet"):
        # 优先：识别并修复感染型病毒（入口/导入/TLS 劫持 + 末节扩展），清除病毒代码、还原宿主。
        try:
            infection = inspect_pe_infection(data)
        except Exception:  # noqa: BLE001 - 识别异常时回退原有 overlay 策略
            infection = {}
        if infection.get("detected"):
            return clean_pe_infection_copy(data, name, out_dir)
        return clean_pe_overlay_copy(data, name, out_dir)
    if kind in ("ole2", "rtf"):
        return {
            "ok": False, "strategy": "unsupported",
            "reason": f"{ident.label} 的宏清除需要重写复合/富文本容器，当前版本不冒险改写；请先隔离该文件",
            "reasons": ["老式 OLE/RTF 宏清除暂不支持自动改写，已保留原文件；建议隔离"],
        }
    return {
        "ok": False, "strategy": "unsupported",
        "reason": f"对象类型「{ident.label}」没有可用的清除策略",
        "reasons": [f"对象类型「{ident.label}」没有可用清除策略"],
    }


def clean_file(path: str | Path, out_dir: Path | str | None = None,
               *, max_bytes: int = 128 * 1024 * 1024) -> dict[str, Any]:
    src = Path(path)
    if not src.is_file():
        return {"ok": False, "strategy": "none", "reason": "文件不存在或不是普通文件",
                "reasons": ["文件不存在或不是普通文件"]}
    try:
        st = src.stat()
        if st.st_size > max_bytes:
            return {"ok": False, "strategy": "none", "reason": f"文件超过清理上限 {max_bytes} 字节",
                    "reasons": ["文件过大，已拒绝清理"]}
        data = src.read_bytes()
    except OSError as exc:
        return {"ok": False, "strategy": "none", "reason": f"读取文件失败: {type(exc).__name__}",
                "reasons": [f"读取文件失败: {type(exc).__name__}"]}
    target_dir = Path(out_dir) if out_dir is not None else default_clean_dir()
    report = clean_copy(data, src.name, target_dir)
    report["source_path"] = str(src)
    report["source_sha256"] = hashlib.sha256(data).hexdigest()
    if report.get("output_path"):
        try:
            if Path(report["output_path"]).resolve() == src.resolve():
                report["ok"] = False
                report["reason"] = "内部保护：输出路径与原文件相同，已拒绝"
        except OSError:
            pass
    return report