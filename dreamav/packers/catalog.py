"""壳目录：把 PEiD 的 5591 条签名归一化成「壳家族」，并标注是否有解壳配方。

为什么要归一化：PEiD 的一个壳会有几十条变体签名，例如
``UPX v3.9x - DLL (VRV2E/LZMA)``、``UPX v0.89.6 - v1.02``、``x64 - UPX exe - NRV2E/7``
本质都是 UPX。统计"能识别多少种壳"必须按家族算，否则把版本号当新壳会虚高。

配方（recipe）是真正能落地的部分：有配方的壳才谈得上"破壳"。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# 顺序敏感：先匹配更具体的名字
#
# 配方（recipe）只写**真实跑测验证过**的破壳路径，不写「理论上能解」：
# - 判据：在该壳的真实恶意样本上解出候选，候选是合法 PE、与原镜像有实质差异、
#   且用 ScanEngine(use_cnn=False) 复扫仍判 malicious（证据见 data/reports/
#   _generic_unpack_eval.md 与 _extra_packers_eval.md）。
# - 没达到判据的壳（NSPack/ASPack/Upack 仍在加固、MPRESS/MEW/Safeguard/Crinkler/
#   ASProtect/Themida/EXECryptor 未达门槛）一律留空，不虚报种类。
_RULES: tuple[tuple[str, str, str], ...] = (
    # (正则, 家族名, 配方)
    (r"upx", "UPX", "upx-d"),
    (r"aspack", "ASPack", ""),
    (r"asprotect|aspr", "ASProtect", ""),
    (r"themida|winlicense", "Themida", ""),
    (r"vmprotect|\bvmp\b", "VMProtect", "vm-memory"),
    (r"enigma", "Enigma", ""),
    (r"mpress", "MPRESS", ""),
    (r"pecompact", "PECompact", "generic-memory+seh"),
    (r"petite", "Petite", ""),
    (r"fsg", "FSG", "generic-memory"),
    (r"nspack|npack", "NsPack", ""),
    (r"armadillo", "Armadillo", "generic-memory"),
    (r"obsidium", "Obsidium", ""),
    (r"molebox", "MoleBox", "extra-memory"),
    (r"thinstall", "Thinstall", ""),
    (r"pelock", "PELock", ""),
    (r"telock|tElock", "tElock", ""),
    (r"kkrunchy", "kkrunchy", ""),
    (r"mew\b", "MEW", ""),
    (r"yoda", "Yoda", ""),
    (r"morphine", "Morphine", ""),
    (r"svkp", "SVKP", ""),
    (r"exestealth", "ExeStealth", ""),
    (r"pklite", "PKLite", ""),
    (r"shrink", "Shrinker", ""),
    (r"crypt", "Cryptor", ""),
    (r"obsidium", "Obsidium", ""),
    (r"packman", "PackMan", ""),
    (r"neolite", "NeoLite", ""),
    # 冷门保护器 / 壳（PEiD 库里数量不多但确实存在）
    (r"acprotect", "ACProtect", "extra-memory"),
    (r"vprotector|vprotect", "VProtector", ""),
    (r"noobyprotect", "NoobyProtect", ""),
    (r"sdprotector", "SDProtector", ""),
    (r"slvc0deprotector", "SLVC0deProtector", ""),
    (r"zprotect", "ZProtect", ""),
    (r"\bvcasm\b", "VCasm", ""),
    (r"anticrack", "AntiCrack", ""),
    (r"pseudosigner", "PseudoSigner", ""),
    (r"ahteam", "AHTEAM", ""),
    (r"starforce", "StarForce", ""),
    (r"azprotect", "AzProtect", ""),
    (r"apex", "Apex", ""),
    (r"xtreme", "Xtreme-Protector", ""),
    (r"dotfix", "DotFix", ""),
    (r"\bpex\b", "PEX", ""),
    (r"arm\b", "ARM Protector", ""),
    (r"ghf", "GHF Protector", ""),
)

_COMPILED = tuple((re.compile(pattern, re.IGNORECASE), family, recipe) for pattern, family, recipe in _RULES)

# 容器类"壳"：自解压安装包、压缩包
CONTAINER_RECIPES = {
    "ZIP": "container-zip",
    "CAB": "",
    "7Z": "",
    "RAR": "",
}


@dataclass(frozen=True)
class PackerFamily:
    name: str
    recipe: str
    sample_signature: str = ""


def normalize(signature_name: str) -> PackerFamily | None:
    """把一条 PEiD 签名名归一化成壳家族；识别不了返回 None。"""
    for pattern, family, recipe in _COMPILED:
        if pattern.search(signature_name):
            return PackerFamily(family, recipe, signature_name)
    return None


class PackerCatalog:
    """统计「能识别多少个壳家族」以及「多少个有解壳配方」。"""

    def __init__(self) -> None:
        self.families: dict[str, PackerFamily] = {}
        self.unmatched = 0

    def add(self, signature_name: str) -> PackerFamily | None:
        family = normalize(signature_name)
        if family is None:
            self.unmatched += 1
            return None
        existing = self.families.get(family.name)
        if existing is None or (not existing.recipe and family.recipe):
            self.families[family.name] = family
        return family

    def build_from_matcher(self, matcher) -> "PackerCatalog":
        for sig in getattr(matcher, "signatures", []):
            self.add(sig.name)
        return self

    @property
    def recognized(self) -> int:
        return len(self.families)

    @property
    def with_recipe(self) -> int:
        return sum(1 for f in self.families.values() if f.recipe)

    def recipe_for(self, family: str | None) -> str:
        if not family:
            return ""
        entry = self.families.get(family)
        return entry.recipe if entry else ""

    def family_for(self, signature_name: str | None) -> str | None:
        """从一条 PEiD 签名名直接取壳家族名（用于检测命名 @UPX）。"""
        if not signature_name:
            return None
        family = normalize(signature_name)
        return family.name if family else None

    def to_dict(self) -> dict:
        return {
            "recognized_families": self.recognized,
            "with_recipe": self.with_recipe,
            "families": [
                {"name": f.name, "recipe": f.recipe, "signature": f.sample_signature}
                for f in sorted(self.families.values(), key=lambda x: x.name.lower())
            ],
        }
