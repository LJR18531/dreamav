"""烛龙核心调度器（内部模块/类名兼容 cobra）。

把一个扫描对象先交给「对象类型识别引擎」，再按对象类型调度：
宏扫描、脚本/格式链、PE 壳识别与 HVM 虚拟脱壳、自适应 DNA 匹配，以及清理副本建议。
调度器复用主扫描器已经跑过的结果（macro/format/script/unpacked），避免同一文件重复拆包；
也可以独立调用（API/测试）自行补跑需要的核心。

判定口径保持保守：烛龙的 DNA/脚本/格式证据最高把安全抬到「可疑」（≤0.74），
只有宏引擎明确判定恶意时才给出恶意分；HVM 只负责还原内存候选，不伪造脱壳成功。
"""
from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .cleaner import clean_copy
from .dna import DNADatabase, dna_default_path
from .hvm import hvm_capabilities, hvm_suspicion, summarize_vm_unpack
from .object_id import identify_object
from .pe_infection import inspect_pe_infection

__all__ = ["COBRA_VERSION", "CobraEngine"]

COBRA_VERSION = "1.0"


def _short_macro(info: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(info, dict):
        return {}
    return {
        "attempted": bool(info.get("attempted")),
        "kind": str(info.get("kind") or ""),
        "verdict": str(info.get("verdict") or "skip"),
        "score": round(float(info.get("score") or 0.0), 4),
        "has_macro": bool(info.get("has_macro")),
        "has_xlm": bool(info.get("has_xlm")),
        "autoexec": list(info.get("autoexec") or [])[:6],
        "risk": list(info.get("risk") or [])[:8],
        "reasons": list(info.get("reasons") or [])[:4],
    }


def _short_format(info: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(info, dict):
        return {}
    return {
        "kind": str(info.get("kind") or ""),
        "verdict": str(info.get("verdict") or "clean"),
        "score": round(float(info.get("score") or 0.0), 4),
        "signals": list(info.get("signals") or [])[:8],
        "reasons": list(info.get("reasons") or [])[:4],
    }


def _short_script(info: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(info, dict):
        return {}
    return {
        "kind": str(info.get("kind") or ""),
        "score": round(float(info.get("score") or 0.0), 4),
        "signals": list(info.get("signals") or [])[:8],
        "reasons": list(info.get("reasons") or [])[:4],
    }


def _extract_candidate_bytes(raw: Any) -> list[bytes]:
    out: list[bytes] = []
    if not isinstance(raw, dict):
        return out
    for cand in (raw.get("_candidates") or [])[:4]:
        data = cand.get("data") if isinstance(cand, dict) else getattr(cand, "data", None)
        if isinstance(data, (bytes, bytearray)) and data:
            out.append(bytes(data))
    return out


class CobraEngine:
    """烛龙引擎门面（类名沿用 CobraEngine 兼容）：对象类型识别 + 核心调度 + DNA 库 + HVM 摘要 + 清理建议。"""

    def __init__(
        self,
        *,
        dna_path: Path | str | None = None,
        include_builtin_dna: bool = True,
        clean_dir: Path | str | None = None,
    ) -> None:
        self.dna_path = Path(dna_path) if dna_path is not None else dna_default_path()
        try:
            self.dna = DNADatabase(self.dna_path, include_builtin=include_builtin_dna)
            self.dna_error = ""
        except Exception as exc:  # noqa: BLE001
            self.dna = DNADatabase(Path(dna_path or dna_default_path()).with_suffix(".fallback.json"),
                                   include_builtin=include_builtin_dna)
            self.dna_error = f"{type(exc).__name__}: {exc}"
        self.clean_dir = Path(clean_dir) if clean_dir is not None else None

    # ------------------------------------------------------------ 能力与查询
    def capabilities(self) -> dict[str, Any]:
        hvm = hvm_capabilities()
        dna_stats = self.dna.stats()
        if self.dna_error:
            dna_stats["error"] = self.dna_error
        return {
            "display_name": "烛龙",
            "version": COBRA_VERSION,
            "object_id": {
                "ready": True,
                "scope": "PE/ELF/Mach-O/Office/RTF/PDF/LNK/脚本/HTML/ZIP/APK 等 30+ 类型",
                "outputs": "对象类型、平台、可执行/脚本/宏/容器属性、扩展名错配、内嵌 PE、调度计划",
            },
            "dispatcher": {
                "ready": True,
                "cores": ["object_id", "macro", "script", "format", "packer", "hvm", "infection", "dna", "repair"],
            },
            "stream": {
                "ready": True,
                "max_buffer_bytes": 8 * 1024 * 1024,
                "codecs": ["gzip", "zlib", "base64", "hex"],
                "plugin_registration": True,
            },
            "hvm": hvm,
            "dna": dna_stats,
            "cleaner": {
                "ready": True,
                "strategies": [
                    {"key": "repair-pe-infection", "label": "PE 感染型病毒清除与宿主修复（还原入口/导入/TLS 劫持、剥离重定位节载荷扩展 A/B/C，或剥离 .rsrc 尾部载荷 / 移除追加同名 .rsrc 节 D/E，生成可执行副本）"},
                    {"key": "strip-ooxml-vba", "label": "OOXML 宏文档清毒副本（剥离 VBA 部件，保留正文）"},
                    {"key": "strip-overlay-copy", "label": "PE 附加数据清毒副本（剥离可疑 overlay，保留本体）"},
                ],
                "note": "永远只生成新副本，不改原文件；PE 感染型优先清除病毒代码并修复宿主，OLE/RTF 老式容器暂不冒险改写",
            },
        }

    def list_families(self) -> list[dict[str, Any]]:
        return self.dna.list_families()

    def stats(self) -> dict[str, Any]:
        return self.dna.stats()

    def learn_bytes(self, data: bytes, family: str, *, name: str = "", note: str = "") -> dict[str, Any]:
        return self.dna.learn(data, family, name=name, note=note, source="manual")

    def learn_file(self, path: str | Path, family: str, *, note: str = "") -> dict[str, Any]:
        p = Path(path)
        if not p.is_file():
            raise FileNotFoundError(f"文件不存在: {p}")
        data = p.read_bytes()
        return self.learn_bytes(data, family, name=p.name, note=note)

    def remove_family(self, family: str) -> bool:
        return self.dna.remove(family)

    def clean_bytes(self, data: bytes, name: str) -> dict[str, Any]:
        target = self.clean_dir if self.clean_dir is not None else None
        if target is None:
            from .cleaner import default_clean_dir

            target = default_clean_dir()
        return clean_copy(data, name, target)

    # ------------------------------------------------------------ 调度主入口
    def analyze(
        self,
        data: bytes,
        name: str = "<memory>",
        *,
        macro_info: dict[str, Any] | None = None,
        format_info: dict[str, Any] | None = None,
        script_info: dict[str, Any] | None = None,
        unpacked_info: dict[str, Any] | None = None,
        hint: str = "",
        hvm_runner: Callable[[bytes, str], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        ident = identify_object(data, name)
        ident_dict = ident.to_dict()
        dispatch: list[dict[str, Any]] = []
        cores: dict[str, Any] = {}
        reasons: list[str] = []
        verdict = "clean"
        score = 0.0
        # 烛龙自有证据（DNA/HVM 内存候选/PE overlay/感染修复/独立运行的核心）单独记账。
        # 仅复用主扫描器已有的宏/脚本/格式结论时，不能把检测名抢成 Zhulong。
        native_verdict = "clean"
        native_score = 0.0

        def add_dispatch(core: str, status: str, detail: str = "", **extra: Any) -> None:
            row = {"core": core, "status": status, "detail": detail[:240]}
            if extra:
                row.update(extra)
            dispatch.append(row)

        def lift(new_verdict: str, new_score: float, reason: str, *, native: bool = False) -> None:
            nonlocal verdict, score, native_verdict, native_score
            order = {"clean": 0, "suspicious": 1, "malicious": 2}
            if order.get(new_verdict, 0) > order.get(verdict, 0):
                verdict = new_verdict
            score = max(score, float(new_score))
            if native:
                if order.get(new_verdict, 0) > order.get(native_verdict, 0):
                    native_verdict = new_verdict
                native_score = max(native_score, float(new_score))
            if reason:
                reasons.append(reason)

        add_dispatch("object_id", "ran", f"{ident.label}（{ident.kind}，置信度 {ident.confidence:.2f}）")
        cores["object_id"] = ident_dict

        # ---- 宏核心（OOXML/OLE/RTF：复用主扫描器结果或自行扫描）----
        macro_summary: dict[str, Any] = {}
        if ident.macro_capable:
            status = "shared"
            if macro_info is None:
                try:
                    from ..scan.macro import scan_macro_bytes

                    macro_info = scan_macro_bytes(data, str(name)).to_dict()
                    status = "ran"
                except Exception as exc:  # noqa: BLE001
                    status = "error"
                    add_dispatch("macro", status, f"宏扫描失败: {type(exc).__name__}")
                    macro_summary = {"attempted": False, "error": type(exc).__name__}
            macro_summary = _short_macro(macro_info)
            if status != "error":
                cores["macro"] = macro_summary
                add_dispatch("macro", status, f"宏判定 {macro_summary.get('verdict', 'skip')}")
            if macro_summary.get("verdict") == "malicious":
                lift("malicious", 0.9,
                     "烛龙宏核心: 自动执行入口 + 高危宏 API（"
                     + ", ".join(macro_summary.get("autoexec", [])[:3]) + "）",
                     native=(status == "ran"))
            elif macro_summary.get("verdict") == "suspicious":
                lift("suspicious", max(0.5, float(macro_summary.get("score") or 0.5)),
                     "烛龙宏核心: " + ("；".join(macro_summary.get("reasons", [])[:2]) or "存在宏/内嵌对象"),
                     native=(status == "ran"))
        else:
            add_dispatch("macro", "skipped", "对象不是宏容器")

        # ---- 脚本 / 格式核心 ----
        script_summary: dict[str, Any] = {}
        if ident.script:
            if script_info is not None:
                script_summary = _short_script(script_info)
                add_dispatch("script", "shared",
                             f"脚本检测 score={script_summary.get('score', 0.0):.2f}")
            else:
                try:
                    from ..scan.scripts import SCRIPT_EXTENSIONS
                    from ..scan.scripts import analyze as script_analyze

                    suffix = Path(str(name or "")).suffix.lower()
                    if ident.kind == "hta" or suffix in SCRIPT_EXTENSIONS or ident.script:
                        sres = script_analyze(data, str(name))
                        if sres is not None and getattr(sres, "applicable", False):
                            script_summary = {
                                "kind": str(getattr(sres, "kind", "") or ""),
                                "score": round(float(getattr(sres, "score", 0.0) or 0.0), 4),
                                "signals": list(getattr(sres, "signals", []) or [])[:8],
                                "reasons": list(getattr(sres, "reasons", []) or [])[:4],
                            }
                            add_dispatch("script", "ran",
                                         f"脚本检测 score={script_summary.get('score', 0.0):.2f}")
                        else:
                            add_dispatch("script", "skipped", "脚本链不适用（对象类型/内容闸门）")
                    else:
                        add_dispatch("script", "skipped", "脚本链不适用（对象类型/内容闸门）")
                except Exception as exc:  # noqa: BLE001
                    add_dispatch("script", "error", f"脚本链失败: {type(exc).__name__}")
            if script_summary:
                cores["script"] = script_summary
                try:
                    from ..scan.scripts import SUSPICIOUS_THRESHOLD

                    threshold = float(SUSPICIOUS_THRESHOLD)
                except Exception:
                    threshold = 0.45
                if float(script_summary.get("score") or 0.0) >= threshold:
                    detail = "、".join(script_summary.get("signals", [])[:4]) or "证据组合"
                    lift("suspicious", min(0.74, float(script_summary.get("score") or 0.5)),
                         f"烛龙脚本核心: {detail}（评分 {script_summary.get('score', 0):.2f}）",
                         native=(script_info is None))
        else:
            add_dispatch("script", "skipped", "对象不是脚本")

        format_summary: dict[str, Any] = {}
        pe_kinds = ("pe32", "pe64", "dotnet")
        if ident.kind not in pe_kinds and ident.kind not in ("archive_zip", "archive_rar", "archive_7z",
                                                             "archive_cab", "archive_gzip", "apk", "dex",
                                                             "class", "text", "binary", "empty"):
            if format_info is not None:
                format_summary = _short_format(format_info)
                add_dispatch("format", "shared", f"格式链[{format_summary.get('kind', '')}] {format_summary.get('verdict', '')}")
            else:
                try:
                    from ..scan.formats import analyze as format_analyze

                    fres = format_analyze(data, str(name))
                    if fres is not None:
                        format_summary = _short_format(fres.to_dict())
                        add_dispatch("format", "ran",
                                     f"格式链[{format_summary.get('kind', '')}] {format_summary.get('verdict', '')}")
                    else:
                        add_dispatch("format", "skipped", "格式规则未命中/不适用")
                except Exception as exc:  # noqa: BLE001
                    add_dispatch("format", "error", f"格式链失败: {type(exc).__name__}")
            if format_summary:
                cores["format"] = format_summary
                if format_summary.get("verdict") == "malicious":
                    lift("malicious", 0.9,
                         f"烛龙格式核心[{format_summary.get('kind', '')}]: "
                         + ("；".join(format_summary.get("reasons", [])[:2]) or "强执行证据"),
                         native=(format_info is None))
                elif format_summary.get("verdict") == "suspicious":
                    lift("suspicious", min(0.74, float(format_summary.get("score") or 0.5)),
                         f"烛龙格式核心[{format_summary.get('kind', '')}]: "
                         + ("；".join(format_summary.get("reasons", [])[:2]) or "可疑结构化证据"),
                         native=(format_info is None))
        else:
            add_dispatch("format", "skipped", "非结构化格式核心适用对象")

        # ---- PE 壳识别 + HVM 虚拟脱壳 ----
        hvm_summary: dict[str, Any] = {
            "attempted": False, "unpacked": False, "candidates": [], "candidate_count": 0,
            "notes": [], "error": "", "stopped_reason": "", "reused": False,
        }
        candidate_bytes: list[bytes] = []
        if ident.kind in pe_kinds:
            shared = summarize_vm_unpack(unpacked_info)
            if shared.get("attempted"):
                shared["reused"] = True
                hvm_summary = shared
                add_dispatch("hvm", "shared" if not shared.get("error") else "error",
                             f"HVM 结果来自 Enzyme：候选 {shared.get('candidate_count', 0)} 个"
                             + (f"，{shared['error']}" if shared.get("error") else ""))
            elif hvm_runner is not None:
                suspect, sus_reasons = hvm_suspicion(data, hint or None)
                if suspect:
                    try:
                        raw = hvm_runner(data, hint or "")
                        hvm_summary = summarize_vm_unpack(None, raw)
                        candidate_bytes = _extract_candidate_bytes(raw)
                        if hvm_summary.get("error"):
                            add_dispatch("hvm", "error", f"HVM 模拟失败: {hvm_summary['error']}")
                        else:
                            add_dispatch("hvm", "ran",
                                         f"HVM 模拟结束：候选 {hvm_summary.get('candidate_count', 0)} 个"
                                         + (f"（{hvm_summary.get('stopped_reason')}）"
                                            if hvm_summary.get("stopped_reason") else ""))
                    except Exception as exc:  # noqa: BLE001
                        hvm_summary = {**hvm_summary, "attempted": True, "error": f"{type(exc).__name__}: {exc}"}
                        add_dispatch("hvm", "error", f"HVM 模拟异常: {type(exc).__name__}")
                else:
                    add_dispatch("hvm", "skipped", "未命中强壳/VM 壳门槛（" + ("；".join(sus_reasons[:2]) or "普通 PE") + "）")
            else:
                caps = hvm_capabilities()
                add_dispatch("hvm", "skipped",
                             "未启用隔离 HVM 模拟（仅勾选烛龙且命中强壳门槛时才会调用）"
                             if not caps.get("available") else "本轮未提供 HVM 运行器（可在 Enzyme 拆包或独立烛龙扫描中启用）")
            cores["hvm"] = hvm_summary
        else:
            add_dispatch("hvm", "skipped", "对象不是 PE，无需虚拟脱壳")

        # ---- 自适应病毒 DNA 数据库 ----
        try:
            dna_res = self.dna.match(data)
            status = "matched" if dna_res.get("matched") else "ran"
            add_dispatch("dna", status,
                         f"DNA 片段 {dna_res.get('fragments_total', 0)} 个，比对 {dna_res.get('evaluated_families', 0)} 个家族")
            if candidate_bytes:
                cand_matches: list[dict[str, Any]] = []
                cand_infections: list[dict[str, Any]] = []
                for idx, blob in enumerate(candidate_bytes[:3]):
                    m = self.dna.match(blob)
                    if m.get("matched"):
                        cand_matches.append({"candidate": idx, "size": len(blob),
                                             "families": m.get("families", [])[:3],
                                             "score": m.get("score", 0.0)})
                    # HVM 内存候选再用 PE 感染修复核心复核一次：强壳释放的载荷里若
                    # 还藏着入口劫持/末节扩展的感染体，也属于明确恶意证据。
                    try:
                        inf = inspect_pe_infection(blob)
                        if inf.get("detected"):
                            cand_infections.append({
                                "candidate": idx,
                                "size": len(blob),
                                "hook_type": str(inf.get("hook_type") or ""),
                                "hook_label": str(inf.get("hook_label") or "PE 感染型代码劫持"),
                                "cleanable": bool(inf.get("cleanable")),
                            })
                    except Exception:  # noqa: BLE001 - 候选复核失败不影响 DNA 路径
                        pass
                if cand_matches:
                    dna_res["candidate_matches"] = cand_matches
                if cand_infections:
                    dna_res["candidate_infections"] = cand_infections
                    hvm_summary["infected_candidates"] = cand_infections
                    hvm_summary["unpacked"] = True
            cores["dna"] = dna_res
            if dna_res.get("matched"):
                fam = (dna_res.get("families") or [{}])[0]
                lift("suspicious", float(dna_res.get("score") or 0.5),
                     f"烛龙 DNA 核心: 命中家族 {fam.get('family', '未知')}（{fam.get('hits', 0)} 片段，"
                     f"置信度 {fam.get('confidence', 0):.2f}）", native=True)
            elif dna_res.get("candidate_matches"):
                top_c = dna_res["candidate_matches"][0]
                lift("suspicious", min(0.74, max(0.5, float(top_c.get("score") or 0.5))),
                     f"烛龙 DNA 核心: HVM 内存候选命中家族 {top_c['families'][0].get('family', '未知')}",
                     native=True)
            if dna_res.get("candidate_infections"):
                ci0 = dna_res["candidate_infections"][0]
                lift("malicious", 0.93,
                     f"烛龙 HVM 核心: 内存候选 #{ci0.get('candidate', 0)} 发现 PE 感染型代码劫持"
                     f"（{ci0.get('hook_label', '感染型')}）", native=True)
        except Exception as exc:  # noqa: BLE001
            cores["dna"] = {"matched": False, "error": f"{type(exc).__name__}: {exc}"}
            add_dispatch("dna", "error", f"DNA 匹配失败: {type(exc).__name__}")

        # ---- 感染型附加数据（PE overlay）静态证据 ----
        if ident.kind in pe_kinds:
            overlay_emb = bool(ident.attributes.get("overlay_embedded_pe"))
            overlay_marks = list(ident.attributes.get("overlay_script_markers") or [])
            if overlay_emb or overlay_marks:
                if overlay_emb:
                    overlay_ev = "PE 附加数据含内嵌 PE"
                else:
                    overlay_ev = "PE 附加数据含脚本/宏特征（" + " / ".join(overlay_marks[:4]) + "）"
                lift("suspicious", 0.62,
                     f"烛龙对象识别: {overlay_ev}，疑似感染型或捆绑载荷（可生成剥离副本）", native=True)

        # ---- 感染型病毒静态修复证据（PE 代码劫持 + 末节扩展）----
        infection_info: dict[str, Any] = {}
        if ident.kind in pe_kinds:
            try:
                infection_info = inspect_pe_infection(data)
            except Exception as exc:  # noqa: BLE001
                infection_info = {"detected": False, "error": f"{type(exc).__name__}: {exc}"}
            if infection_info.get("detected"):
                hook_label = str(infection_info.get("hook_label") or "PE 感染型代码劫持")
                variant = str(infection_info.get("variant") or "")
                variant_label = str(infection_info.get("variant_label") or "")
                repair_mode = str(infection_info.get("repair_mode") or "")
                section_plan = infection_info.get("section_repair") or {}
                cleanable = bool(infection_info.get("cleanable"))
                if repair_mode == "truncate_reloc_payload":
                    mode_text = "重定位节尾部载荷扩展，保留合法重定位块前缀"
                    dispatch_detail = (
                        f"{hook_label}，可剥离载荷 {section_plan.get('truncated_bytes', 0)} 字节"
                        f"（{'可剥离载荷并修复宿主' if cleanable else '检出但需人工复核'}）"
                    )
                    effect_text = f"末节扩展 {section_plan.get('truncated_bytes', 0)} 字节"
                    clean_target = "剥离病毒代码并修复宿主"
                elif repair_mode == "truncate_rsrc_payload":
                    mode_text = ".rsrc 资源节尾部载荷扩展，按资源目录树边界恢复资源节"
                    dispatch_detail = (
                        f"{hook_label}，可剥离 .rsrc 尾部载荷 "
                        f"{section_plan.get('payload_removed_bytes', section_plan.get('truncated_bytes', 0))} 字节"
                        f"（{'可剥离载荷并修复宿主' if cleanable else '检出但需人工复核'}）"
                    )
                    effect_text = (
                        f".rsrc 尾部载荷 "
                        f"{section_plan.get('payload_removed_bytes', section_plan.get('truncated_bytes', 0))} 字节"
                    )
                    clean_target = "剥离 .rsrc 载荷并修复宿主"
                elif repair_mode == "remove_appended_rsrc_section":
                    mode_text = "追加同名可写 .rsrc 节，移除追加节并恢复原节表"
                    dispatch_detail = (
                        f"{hook_label}，可移除追加 .rsrc 节 "
                        f"{section_plan.get('old_raw_size', section_plan.get('truncated_bytes', 0))} 字节"
                        f"（{'可移除载荷节并修复宿主' if cleanable else '检出但需人工复核'}）"
                    )
                    effect_text = (
                        f"追加 .rsrc 节 "
                        f"{section_plan.get('old_raw_size', section_plan.get('truncated_bytes', 0))} 字节"
                    )
                    clean_target = "移除追加 .rsrc 节并修复宿主"
                else:
                    mode_text = "入口/导入/TLS 被改指病毒代码"
                    dispatch_detail = (
                        f"{hook_label}，末节可恢复 {section_plan.get('truncated_bytes', 0)} 字节"
                        f"（{'可清除并修复宿主' if cleanable else '检出但需人工复核'}）"
                    )
                    effect_text = f"末节扩展 {section_plan.get('truncated_bytes', 0)} 字节"
                    clean_target = "剥离病毒代码并修复宿主"
                add_dispatch("infection", "detected", dispatch_detail)
                cores["infection"] = {
                    "detected": True,
                    "cleanable": cleanable,
                    "family": str(infection_info.get("family") or ""),
                    "hook_type": str(infection_info.get("hook_type") or ""),
                    "hook_label": hook_label,
                    "variant": variant,
                    "variant_label": variant_label,
                    "repair_mode": repair_mode,
                    "architecture": str(infection_info.get("architecture") or ""),
                    "repairs": list(infection_info.get("repairs") or [])[:8],
                    "section_repair": section_plan,
                    "reasons": list(infection_info.get("reasons") or [])[:6],
                }
                lift("malicious", 0.93,
                     f"烛龙感染修复: {hook_label}（{mode_text}，{effect_text}；"
                     f"{'可生成' + clean_target + '的副本' if cleanable else '可检出但暂无法安全自动修复'}）",
                     native=True)
            else:
                cores["infection"] = {"detected": False}
                add_dispatch("infection", "not_needed", "未发现 PE 感染型代码劫持")

        # ---- 清理副本建议（只给建议，不在扫描过程中自动改动任何文件）----
        repair: dict[str, Any] = {"available": False, "strategy": "", "auto_applied": False, "reasons": []}
        if ident.kind in ("ooxml", "ooxml_macro") and (
            ident.kind == "ooxml_macro" or ident.attributes.get("vba_entries") or macro_summary
        ):
            if ident.kind == "ooxml_macro" or ident.attributes.get("vba_entries"):
                repair = {
                    "available": True,
                    "strategy": "strip-ooxml-vba",
                    "label": "清除宏并生成干净副本",
                    "auto_applied": False,
                    "reasons": ["检测到 VBA 宏部件：可显式执行清理副本（原文件不变）"],
                }
        elif ident.kind in pe_kinds and infection_info.get("detected"):
            section_plan = infection_info.get("section_repair") or {}
            cleanable = bool(infection_info.get("cleanable"))
            hook_label = str(infection_info.get("hook_label") or "PE 感染型代码劫持")
            repair_mode = str(infection_info.get("repair_mode") or "")
            if repair_mode == "remove_appended_rsrc_section":
                repair_label = "移除追加同名 .rsrc 节并修复宿主（生成副本）" if cleanable else "PE 感染型载荷变种（暂不可安全自动修复）"
            elif repair_mode in ("truncate_reloc_payload", "truncate_rsrc_payload"):
                repair_label = "剥离感染载荷并修复宿主（生成副本）" if cleanable else "PE 感染型载荷变种（暂不可安全自动修复）"
            else:
                repair_label = "清除感染代码并修复宿主（生成副本）" if cleanable else "PE 感染型（暂不可安全自动修复）"
            repair = {
                "available": cleanable,
                "strategy": "repair-pe-infection",
                "label": repair_label,
                "auto_applied": False,
                "hook_type": str(infection_info.get("hook_type") or ""),
                "hook_label": hook_label,
                "variant": str(infection_info.get("variant") or ""),
                "variant_label": str(infection_info.get("variant_label") or ""),
                "repair_mode": repair_mode,
                "reloc_blocks_preserved": int(section_plan.get("reloc_blocks") or infection_info.get("reloc_blocks") or 0),
                "resource_leaves_preserved": int(
                    section_plan.get("resource_leaves") or infection_info.get("resource_leaves") or 0
                ),
                "removed_section_name": str(section_plan.get("removed_section_name") or ""),
                "cleanable": cleanable,
                "section_name": str(section_plan.get("section_name_after") or ""),
                "truncated_bytes": int(section_plan.get("truncated_bytes") or 0),
                "payload_removed_bytes": int(
                    section_plan.get("payload_removed_bytes") or section_plan.get("truncated_bytes") or 0
                ),
                "remaining_sections": int(section_plan.get("remaining_sections") or 0),
                "reasons": list(infection_info.get("reasons") or [])[:6],
            }
        elif ident.kind in pe_kinds and (
            ident.attributes.get("overlay_embedded_pe") or ident.attributes.get("overlay_script_markers")
        ):
            repair = {
                "available": True,
                "strategy": "strip-overlay-copy",
                "label": "剥离感染 overlay 并生成干净副本",
                "auto_applied": False,
                "reasons": [
                    "PE 附加数据中带内嵌 PE/脚本特征：可显式执行清理副本（原文件不变）"
                ],
            }
        cores["repair"] = repair
        add_dispatch("repair", "available" if repair.get("available") else "not_needed",
                     repair.get("label") or "无需清理副本")

        if self.dna_error:
            reasons.append(f"烛龙 DNA 库初始化异常（已降级）: {self.dna_error}")
        if verdict == "clean":
            score = 0.0
        return {
            "engine": "cobra",
            "display_name": "烛龙",
            "version": COBRA_VERSION,
            "object": ident_dict,
            "dispatch": dispatch,
            "cores": cores,
            "repair": {k: v for k, v in repair.items() if k != "reasons"} | {"reasons": repair.get("reasons", [])},
            "verdict": verdict,
            "score": round(float(score), 4),
            "native_verdict": native_verdict,
            "native_score": round(float(native_score), 4),
            "reasons": list(dict.fromkeys(reasons))[:8],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }

    def scan_stream(self, chunks: Any, *, name: str = "<stream>", **kwargs: Any) -> dict[str, Any]:
        """有界流式扫描入口：接收分块字节，插件 codec 展开后交给烛龙引擎。"""
        from .stream import scan_stream as _scan_stream
        return _scan_stream(chunks, self, name=name, **kwargs)

    def analyze_clean(self, data: bytes, name: str) -> dict[str, Any]:
        """扫描对象并仅在内存里生成清理副本报告（不落盘，供预览/测试）。"""
        ident = identify_object(data, name)
        result = self.analyze(data, name)
        result["object"] = ident.to_dict()
        result["clean_preview"] = {"available": bool(result.get("repair", {}).get("available"))}
        return result