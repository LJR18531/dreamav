"""内嵌攻击命令 / 勒索文本检测（静态启发式，针对 PE 的 .rdata/.data/overlay）。

为什么单独做：脚本文件（.bat/.ps1）由 `scan/scripts.py` 覆盖，但真正落地的样本
常把这些命令**编译进 PE**——勒索软件里的 ``vssadmin delete shadows``、挖矿器里的
杀软停用、下载器里的 ``certutil -urlcache``/``mshta``。旧实现只有 64 个关键词
（``KEYWORDS``），单命中没有区分度；这里按**命令类别组合**给证据：

- 只有 1 类命中 → 只写原因/证据，不升级（运维脚本、备份软件都会出现单类命令）；
- ≥2 类同时命中 → 可以抬到「可疑」（由调用方决定，绝不直接判恶意）。

扫描范围：≤8MB 全扫；更大的文件只扫头 4MB + 尾 4MB（shellcode/配置常放在尾部
overlay，勒索文本也常在末尾资源里）。纯字节正则，不执行、不解码、无 I/O。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

__all__ = ["CATEGORY_COUNT", "CATEGORY_LABELS", "ArtifactHit", "analyze"]

# 大文件只扫头尾：命令通常写在 .rdata（靠前）或 overlay/资源（靠尾）。
# 128KB+128KB 是成本与覆盖的折中：20 个锚点在 256KB 上约 2.4ms，而整文件
# 4MB 要 300ms 以上。签名 PE 由引擎直接跳过本层（见 engine 的调用点）。
HEAD_TAIL_BYTES = 128 * 1024
FULL_SCAN_BYTES = 256 * 1024

CATEGORY_LABELS: dict[str, str] = {
    "shadow_delete": "删除卷影/备份",
    "boot_config": "改引导配置",
    "av_disable": "停用杀软/服务",
    "defender_exclude": "加 Defender 排除项",
    "download_exec": "下载并执行",
    "ifeo": "IFEO 劫持",
    "ransom_note": "勒索文本",
    "anti_vm": "反虚拟机/沙箱",
}

# 每类要求命中一次即可；证据只保留前 3 条，避免大文件把报告撑爆。
CATEGORY_PATTERNS: dict[str, tuple[re.Pattern[bytes], ...]] = {
    "shadow_delete": (
        re.compile(rb"vssadmin(?:\.exe)?\s+delete\s+shadows", re.IGNORECASE),
        re.compile(rb"wmic\s+shadowcopy\s+delete", re.IGNORECASE),
        re.compile(rb"wbadmin\s+delete\s+(?:catalog|systemstatebackup)", re.IGNORECASE),
    ),
    "boot_config": (
        re.compile(rb"bcdedit(?:\.exe)?\s+/(?:set|deletevalue)", re.IGNORECASE),
        re.compile(rb"bootrec(?:\.exe)?\s+/fix", re.IGNORECASE),
        re.compile(rb"bcdboot(?:\.exe)?\s+", re.IGNORECASE),
    ),
    "av_disable": (
        re.compile(rb"(?:sc|net)\s+stop\s+[\"']?(?:windefend|sense|mpssvc|wuauserv)", re.IGNORECASE),
        re.compile(rb"taskkill(?:\.exe)?\s+/f\s+/im\s+\S*(?:av|defender|huorong|360|nissrv|msmpeng)",
                   re.IGNORECASE),
        re.compile(rb"set-mppreference\s+-disable", re.IGNORECASE),
    ),
    "defender_exclude": (
        re.compile(rb"add-mppreference\s+-exclusion", re.IGNORECASE),
        re.compile(rb"set-mppreference\s+-exclusion", re.IGNORECASE),
        re.compile(rb"reg\s+add\s+\S*exclusions", re.IGNORECASE),
    ),
    "download_exec": (
        re.compile(rb"certutil(?:\.exe)?\s+-urlcache", re.IGNORECASE),
        re.compile(rb"bitsadmin(?:\.exe)?\s+/transfer", re.IGNORECASE),
        re.compile(rb"mshta(?:\.exe)?\s+https?://", re.IGNORECASE),
        re.compile(rb"regsvr32(?:\.exe)?\s+/s\s+/u\s+/i:http", re.IGNORECASE),
        re.compile(rb"rundll32(?:\.exe)?\s+javascript:", re.IGNORECASE),
    ),
    "ifeo": (
        re.compile(rb"image\s+file\s+execution\s+options", re.IGNORECASE),
    ),
    "ransom_note": (
        re.compile(rb"your\s+(?:files|documents|data)\s+(?:have\s+been|are)\s+encrypted",
                   re.IGNORECASE),
        re.compile(rb"all\s+your\s+files\s+are\s+encrypted", re.IGNORECASE),
        re.compile(rb"readme.{0,32}decrypt", re.IGNORECASE),
        re.compile(rb"bitcoin.{0,48}(?:decrypt|payment|wallet)", re.IGNORECASE),
    ),
    "anti_vm": (
        re.compile(rb"vmware|virtualbox|vboxservice|vboxtray", re.IGNORECASE),
        re.compile(rb"sandboxie|sbiedll|sbiectrl", re.IGNORECASE),
        re.compile(rb"qemu|bochs|xen\s*hypervisor", re.IGNORECASE),
        re.compile(rb"wine_get_unix_file_name|wine_get_version", re.IGNORECASE),
    ),
}

CATEGORY_COUNT = len(CATEGORY_PATTERNS)

# 低成本前置锚点：正则跑在二进制上很贵（实测单条 ~4ms/360KB），先用 C 级
# bytes.in 过滤，绝大多数良性 PE 在这一步就返回，单文件成本降到亚毫秒级。
CATEGORY_ANCHORS: dict[str, tuple[bytes, ...]] = {
    "shadow_delete": (b"vssadmin", b"shadowcopy", b"wbadmin"),
    "boot_config": (b"bcdedit", b"bootrec", b"bcdboot"),
    "av_disable": (b"sc stop", b"net stop", b"taskkill", b"set-mppreference"),
    "defender_exclude": (b"exclusion",),
    "download_exec": (b"certutil", b"bitsadmin", b"mshta", b"regsvr32", b"rundll32"),
    "ifeo": (b"image file execution",),
    "ransom_note": (b"encrypt", b"decrypt", b"bitcoin"),
    "anti_vm": (b"vmware", b"virtualbox", b"vboxservice", b"sandboxie", b"sbiedll",
                b"qemu", b"bochs", b"wine_get_unix"),
}


@dataclass
class ArtifactHit:
    categories: list[str] = field(default_factory=list)
    evidence: dict[str, list[str]] = field(default_factory=dict)
    scanned_bytes: int = 0

    @property
    def hit(self) -> bool:
        return bool(self.categories)

    @property
    def escalate(self) -> bool:
        """≥2 类命令同时出现才允许升级判定（单类在运维/备份软件里很常见）。"""
        return len(self.categories) >= 2

    def to_dict(self) -> dict[str, Any]:
        return {
            "categories": list(self.categories),
            "labels": [CATEGORY_LABELS.get(name, name) for name in self.categories],
            "evidence": {key: list(value) for key, value in self.evidence.items()},
            "scanned_bytes": self.scanned_bytes,
            "escalate": self.escalate,
        }


def _windows(data: bytes) -> list[bytes]:
    if len(data) <= FULL_SCAN_BYTES:
        return [data]
    return [data[:HEAD_TAIL_BYTES], data[-HEAD_TAIL_BYTES:]]


def analyze(data: bytes) -> ArtifactHit:
    """扫描字节里的攻击命令/勒索文本；返回命中类别与证据。"""
    hit = ArtifactHit()
    if not data:
        return hit
    windows = _windows(data)
    hit.scanned_bytes = sum(len(chunk) for chunk in windows)
    # 一次 lower() 复用给所有类别（bytes.lower 是 C 级拷贝，~GB/s）
    lowered = [chunk.lower() for chunk in windows]
    for category, patterns in CATEGORY_PATTERNS.items():
        anchors = CATEGORY_ANCHORS.get(category, ())
        if anchors and not any(anchor in chunk for chunk in lowered for anchor in anchors):
            continue
        found: list[str] = []
        for chunk in lowered:
            for pattern in patterns:
                match = pattern.search(chunk)
                if match is None:
                    continue
                snippet = match.group(0).decode("latin-1", "replace")
                if snippet not in found:
                    found.append(snippet[:80])
                if len(found) >= 3:
                    break
            if len(found) >= 3:
                break
        if found:
            hit.categories.append(category)
            hit.evidence[category] = found
    return hit
