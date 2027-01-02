"""烛龙反病毒综合引擎（DreamAV 第七引擎；对外品牌名「烛龙」，内部包名/API key/类名兼容 cobra）。

结构对齐火绒 Cobra 的公开设计：
* 核心调度器（dispatcher）：按对象类型调度宏/脚本/格式/壳/HVM/DNA 等核心；
* 对象类型识别引擎（object_id）：内容优先识别对象并输出静态属性；
* 虚拟脱壳引擎（hvm）：复用 unicorn 指令沙盘做 HVM 虚拟执行脱壳；
* 自适应病毒 DNA 数据库（dna）：细粒度片段提取、家族聚合与重组复用；
* 宏/感染型病毒清除（cleaner）：剥离 VBA 宏 / 清除 PE 感染代码并修复宿主 / 剥离可疑 overlay，
  生成可验证的干净副本（不改原文件）。
"""
from __future__ import annotations

from .cleaner import (
    clean_copy,
    clean_file,
    clean_ooxml_macro_copy,
    clean_pe_infection_copy,
    clean_pe_overlay_copy,
    inspect_pe_infection,
)
from .dispatcher import COBRA_VERSION, CobraEngine
from .dna import BUILTIN_FAMILIES, DNADatabase, dna_default_path, extract_dna_fragments
from .hvm import hvm_capabilities, hvm_suspicion, hvm_unpack, summarize_vm_unpack
from .object_id import ObjectIdentity, identify_object, pe_layout_info
from .pe_infection import repair_pe_infection_bytes
from .stream import (
    StreamScanError,
    StreamScanSession,
    decode_candidates,
    list_codecs,
    register_codec,
    scan_stream,
    unregister_codec,
)

__all__ = [
    "BUILTIN_FAMILIES",
    "COBRA_VERSION",
    "CobraEngine",
    "DNADatabase",
    "ObjectIdentity",
    "StreamScanError",
    "StreamScanSession",
    "clean_copy",
    "clean_file",
    "clean_ooxml_macro_copy",
    "clean_pe_infection_copy",
    "clean_pe_overlay_copy",
    "decode_candidates",
    "dna_default_path",
    "extract_dna_fragments",
    "hvm_capabilities",
    "hvm_suspicion",
    "hvm_unpack",
    "identify_object",
    "inspect_pe_infection",
    "list_codecs",
    "pe_layout_info",
    "register_codec",
    "repair_pe_infection_bytes",
    "scan_stream",
    "summarize_vm_unpack",
    "unregister_codec",
]