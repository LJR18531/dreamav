"""从公开开源 YARA 规则仓库提取「字面量 DNA 种子」并合并进 data/cobra/dna.json。

背景：
- 现有 DNA 家族库来自本地训练集（真实样本字节片段，sample_coverage >= 0.30）。
- 公开 YARA 规则通常只有少量字符串/hex 片段，无法满足整样本 30% 覆盖；
  因此这里只取规则中 >=12 字节的**无通配符字面量**，按 12 字节滚动哈希 + 1/16
  抽样得到 DNA 片段，以 `kind="seed"` 标记为「种子家族」。
- 种子家族在 DNADatabase.match 中使用独立误报控制：仍要求 hits >= 4 且
  family_coverage >= 0.12，但不要求 sample_coverage >= 0.30（稀疏字面量不可能
  占满整个文件）；命中仍只作家族关联证据，最高抬到 Suspicious。
- 所有片段都经过白样本背景过滤（默认 1300 个 test/white：原 300 个 + 另 1000 个
  校准白样本），并且每家族至少 4 个片段才收录。

用法（项目根目录）：
    .venv\\Scripts\\python.exe tools\\import_online_yara_dna.py --rules-root <解压目录>
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav.cobra.dna import WINDOW, extract_dna_fragments, dna_default_path

_BASE = 131
_MASK64 = (1 << 64) - 1
_POW = pow(_BASE, WINDOW - 1, 1 << 64)

SOURCE_META = {
    "GCTI": {
        "url": "https://github.com/chronicle/GCTI",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Google Cloud Threat Intelligence (GCTI)",
    },
    "CitizenLab": {
        "url": "https://github.com/citizenlab/malware-signatures",
        "license": "CC BY 4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "author": "Citizen Lab",
    },
    "ESET": {
        "url": "https://github.com/eset/malware-ioc",
        "license": "BSD-2-Clause",
        "license_url": "https://opensource.org/licenses/bsd-license.php",
        "author": "ESET Research",
    },
    "Sivolko": {
        "url": "https://github.com/sivolko/comprehensive-yara-rules",
        "license": "MIT (repository README)",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "sivolko",
    },
    "SignatureBase": {
        "url": "https://github.com/Neo23x0/signature-base",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/Neo23x0/signature-base/blob/master/LICENSE",
        "author": "Neo23x0 and signature-base contributors",
    },
    "Bartblaze": {
        "url": "https://github.com/bartblaze/Yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Bart (bartblaze)",
    },
    "Intezer": {
        "url": "https://github.com/intezer/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Intezer Labs",
    },
    "ReversingLabs": {
        "url": "https://github.com/reversinglabs/reversinglabs-yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "ReversingLabs",
    },
    "Trellix": {
        "url": "https://github.com/advanced-threat-research/Yara-Rules",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Trellix Advanced Threat Research",
    },
    "GoDaddy": {
        "url": "https://github.com/godaddy/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "GoDaddy Operating Company, LLC",
    },
    "Tenable": {
        "url": "https://github.com/tenable/yara-rules",
        "license": "BSD-3-Clause",
        "license_url": "https://opensource.org/licenses/BSD-3-Clause",
        "author": "Tenable Network Security, Inc.",
    },
    "Stairwell": {
        "url": "https://github.com/stairwell-inc/threat-research",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Stairwell",
    },
    "InQuest": {
        "url": "https://github.com/InQuest/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "InQuest Labs",
    },
    "100DaysYARA": {
        "url": "https://github.com/100DaysofYARA/2024",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "100DaysofYARA contributors",
    },
    "Brandefense": {
        "url": "https://github.com/BRANDEFENSE/IoC",
        "license": "CC BY 4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "author": "Brandefense",
    },
    "Mandiant": {
        "url": "https://github.com/mandiant/red_team_tool_countermeasures",
        "license": "BSD-2-Clause",
        "license_url": "https://opensource.org/licenses/bsd-license.php",
        "author": "Mandiant",
    },
    "Airbnb": {
        "url": "https://github.com/airbnb/binaryalert",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Airbnb",
    },
    "100DaysYARA2025": {
        "url": "https://github.com/100DaysofYARA/2025",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "100DaysofYARA contributors",
    },
    "Telekom": {
        "url": "https://github.com/telekom-security/malware_analysis",
        "license": "MIT (icedid subdirectory)",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Deutsche Telekom Security GmbH",
    },
    "Marjoriefort": {
        "url": "https://github.com/Marjoriefort/fresh-yara-rules",
        "license": "BSD-3-Clause",
        "license_url": "https://opensource.org/licenses/BSD-3-Clause",
        "author": "Marjoriefort",
    },
    "jeFF0Falltrades": {
        "url": "https://github.com/jeFF0Falltrades/YARA-Signatures",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/jeFF0Falltrades/YARA-Signatures/blob/master/LICENSE.md",
        "author": "jeFF0Falltrades",
    },
    "Ditekshen": {
        "url": "https://github.com/ditekshen/detection",
        "license": "BSD-2-Clause",
        "license_url": "https://opensource.org/licenses/bsd-license.php",
        "author": "ditekSHen",
    },
    "f0wl": {
        "url": "https://github.com/f0wl/yara_rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Marius Genheimer (f0wl)",
    },
    "jipegit": {
        "url": "https://github.com/jipegit/yara-rules-public",
        "license": "CC BY 4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "author": "jipegit",
    },
    "Volexity": {
        "url": "https://github.com/volexity/threat-intel",
        "license": "BSD-2-Clause",
        "license_url": "https://opensource.org/licenses/bsd-license.php",
        "author": "Volexity, Inc.",
    },
    "Rapid7": {
        "url": "https://github.com/Rapid7/Rapid7-Labs",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Rapid7 Labs",
    },
    "CyberDefenses": {
        "url": "https://github.com/CyberDefenses/CDI_yara",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "CyberDefenses, Inc.",
    },
    "EpicFury": {
        "url": "https://github.com/paolocostanzo/operation-epic-fury-rules",
        "license": "MIT (repository README)",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Paolo Costanzo",
    },
    "Saluca": {
        "url": "https://github.com/saluca-labs/borrowed-trust-detections",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Cristian Ruvalcaba and the Saluca Agentic AI Research Team",
    },
    "k3rnelcallz": {
        "url": "https://github.com/k3rnelcallz/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Pratik Gurav (k3rnelcallz)",
    },
    "Dragon": {
        "url": "https://github.com/frknaykc/Dragon-ThreatResearchHQ",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "NaxoziwuS (Dragon Threat Intelligence)",
    },
    "Blade": {
        "url": "https://github.com/blade391off/YARA-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Timofiy (blade391off)",
    },
    "AlbertZ": {
        "url": "https://github.com/albertzsigovits/malware-yara",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Albert Zsigovits (albertzsigovits)",
    },
    "GoogleThreat": {
        "url": "https://github.com/google/threat-team",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Google Threat Intelligence Group (GTIG) / Mandiant",
    },
    "ThreatLabz": {
        "url": "https://github.com/ThreatLabz/iocs",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Zscaler ThreatLabz",
    },
    "HoneypotFind": {
        "url": "https://github.com/ryzetv7505/HoneypotFind",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "ryzetv7505 (Astrodevx)",
    },
    "BlueHammer": {
        "url": "https://github.com/technoherder/BlueHammerFix",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Nightmare-Eclipse / technoherder",
    },
    "HyperHives": {
        "url": "https://github.com/Darksp33d/hyperhives-macos-infostealer-analysis",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Darksp33d (HyperHives macOS infostealer analysis)",
    },
    "JPCERT": {
        "url": "https://github.com/JPCERTCC/jpcert-yara",
        "license": "BSD-3-Clause",
        "license_url": "https://opensource.org/licenses/BSD-3-Clause",
        "author": "JPCERT/CC Incident Response Group",
    },
    "ShaiHulud": {
        "url": "https://github.com/Karib0u/shai-hulud-2026-detection-engineering",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Karib0u (Shai-Hulud 2026 detection engineering)",
    },
    "Gemesa": {
        "url": "https://github.com/gemesa/threat-detection-rules",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "Andras Gemes (gemesa)",
    },
    "ItsMalware": {
        "url": "https://github.com/ItsMalware/rules",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "ItsMalware",
    },
    "Synacktiv": {
        "url": "https://github.com/synacktiv/synacktiv-rules",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/synacktiv/synacktiv-rules/blob/main/LICENSE.md",
        "author": "Synacktiv",
    },
    "Threatray": {
        "url": "https://github.com/threatray/threat-research",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/threatray/threat-research/blob/main/LICENSE.md",
        "author": "Threatray",
    },
    "100DaysYARA2026": {
        "url": "https://github.com/100DaysofYARA/2026",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "100DaysofYARA contributors",
    },
    "InfoSecTR": {
        "url": "https://github.com/GithubInfosec/latest-yara-rules",
        "license": "BSD-2-Clause",
        "license_url": "https://opensource.org/licenses/bsd-license.php",
        "author": "InfoSecTR (GithubInfosec)",
    },
    "Maracuya": {
        "url": "https://github.com/Maracuya4263/malware-memory-forensics",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Miguel Ángel Rodríguez Bohórquez (Maracuya)",
    },
    "Pushpendra": {
        "url": "https://github.com/Pushpendra7055/Yara_Repo",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Pushpendra Bharala",
    },
    "Taogoldi": {
        "url": "https://github.com/taogoldi/YARA",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Tao Goldi (Binatomy yara-forge); LICENSE copyright (c) 2022 Jacob Goldberg",
    },
    "Aradbase": {
        "url": "https://github.com/bay-ar4fah/Aradbase-yara",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Bayu S. Arafah",
    },
    "MedTrigui": {
        "url": "https://github.com/medTrigui/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "medTrigui",
    },
    "Dubfib": {
        "url": "https://github.com/dubfib/yara",
        "license": "CC BY 4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "author": "dubfib",
    },
    "Deadbits": {
        "url": "https://github.com/deadbits/yara-rules",
        "license": "Unlicense",
        "license_url": "https://unlicense.org/",
        "author": "deadbits",
    },
    "Tjnel": {
        "url": "https://github.com/tjnel/yara_repo",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "TJ (tjnel); LICENSE copyright (c) 2017 TJ",
    },
    "w33ts": {
        "url": "https://github.com/w33ts/yara-rules",
        "license": "BSD-2-Clause",
        "license_url": "https://opensource.org/licenses/bsd-license.php",
        "author": "w33t",
    },
    "PxlSecurity": {
        "url": "https://github.com/pxlsecurity/threat-intelligence",
        "license": "CC BY 4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "author": "PXLSec",
    },
    "Cristianzsh": {
        "url": "https://github.com/cristianzsh/malware-research",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Cristian Souza (cristianzsh); rule metadata authors include Kaspersky GERT",
    },
    "Artful": {
        "url": "https://github.com/ArtfulDodger10/lumma-stealer-campaign",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Nader Ayman (ArtfulDodger10)",
    },
    "BlueTeamCool": {
        "url": "https://github.com/BlueTeamCoolTeam/detections",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Luke Wilkinson (blueteam.cool)",
    },
    "Christian": {
        "url": "https://github.com/christian-michoal/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Christian Young (christian-michoal)",
    },
    "Kirkderp": {
        "url": "https://github.com/kirkderp/yara",
        "license": "CC0-1.0",
        "license_url": "https://creativecommons.org/publicdomain/zero/1.0/",
        "author": "kirkderp (derp.ca)",
    },
    "Zomb": {
        "url": "https://github.com/z0mb13w4r/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Kyle Wickens (z0mb13w4r)",
    },
    "ESentire": {
        "url": "https://github.com/eSentire/yara-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "eSentire, Inc.",
    },
    "Nemesis": {
        "url": "https://github.com/cgsec-labs/nemesiis-kuaigominer-2026",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/SigmaHQ/Detection-Rule-License",
        "author": "CGSEC",
    },
    "Meese": {
        "url": "https://github.com/meese-enterprises/yara-rules",
        "license": "BSD-3-Clause",
        "license_url": "https://opensource.org/licenses/BSD-3-Clause",
        "author": "Meese Enterprises",
    },
    "Strutton": {
        "url": "https://github.com/struttonpigeon/cobaltstrike-yara",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "struttonpigeon",
    },
    "ClickFixNode": {
        "url": "https://github.com/Wortexz/ClickFix-NodeRAT",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/SigmaHQ/Detection-Rule-License",
        "author": "Lukas Apynis (Wortexz)",
    },
    "Cyfar": {
        "url": "https://github.com/boredchilada/cyfar-detections",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "CYFAR (cyfar.ca / boredchilada)",
    },
    "RustyNoob": {
        "url": "https://github.com/RustyNoob-619/YARA",
        "license": "CC0-1.0",
        "license_url": "https://creativecommons.org/publicdomain/zero/1.0/",
        "author": "RustyNoob-619",
    },
    "DrainerKits": {
        "url": "https://github.com/prettydeath/drainer-kit-signatures",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "drainer-kit-signatures contributors",
    },
    "BunRunner": {
        "url": "https://github.com/1904caolam-tech/runner-bun-stealer-case-study",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Nguyen Cao Lam (1904caolam-tech)",
    },
    "CrispWorkerRig": {
        "url": "https://github.com/rwillmann/crisp-worker-rig-investigation",
        "license": "CC-BY-4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "author": "Romain Willmann (Willmann Technologies)",
    },
    "ClickFixWP": {
        "url": "https://github.com/MCarraroDev/clickfix-etherhiding",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Marco Carraro (MCarraroDev)",
    },
    "SilentNet": {
        "url": "https://github.com/SZBM6666/silentnet-analysis",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "SZBM (SZBM6666)",
    },
    "FACFatura": {
        "url": "https://github.com/isaacmaia26/fac-fatura-screenconnect",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Isaac Maia",
    },
    "IT5101": {
        "url": "https://github.com/knd8128/it5101-tvbox-malware",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Abraham Rubio (knd8128)",
    },
    "PuttyPatrol": {
        "url": "https://github.com/Stefan-Krijt/Putty_Patrol",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Eszter Iszlai & Stefan Krijt",
    },
    "ThreatFlux": {
        "url": "https://github.com/ThreatFlux/ThreatFlux",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "ThreatFlux",
    },
    "BitAutopsy": {
        "url": "https://github.com/vldslvpanteleev2003/yara-rules",
        "license": "CC0-1.0",
        "license_url": "https://creativecommons.org/publicdomain/zero/1.0/",
        "author": "BitAutopsy (vldslvpanteleev2003)",
    },
    "C3rb": {
        "url": "https://github.com/c3rb3ru5d3d53c/signatures",
        "license": "Unlicense",
        "license_url": "https://unlicense.org/",
        "author": "c3rb3ru5d3d53c",
    },
    "DetectionLab": {
        "url": "https://github.com/mustafaemre-re/detection-lab",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Mustafa Emre (mustafaemre-re)",
    },
    "Raimurokko": {
        "url": "https://github.com/raimurokko/macos-threat-tracking",
        "license": "CC0-1.0",
        "license_url": "https://creativecommons.org/publicdomain/zero/1.0/",
        "author": "Novum Analytica GmbH (raimurokko)",
    },
    "PackClient": {
        "url": "https://github.com/ivanimmanuel-dev/PackClient",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Ivan Immanuel Shaji (ivanimmanuel-dev)",
    },
    "AndroidYara": {
        "url": "https://github.com/tajapps/android-yara-rules",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/tajapps/android-yara-rules/blob/main/LICENSE",
        "author": "tajapps and rule metadata authors",
    },
    "Orion": {
        "url": "https://github.com/StrangerealIntel/Orion",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/StrangerealIntel/Orion/blob/main/LICENSE.md",
        "author": "Arkbird_SOLG / StrangerealIntel",
    },
    "Magonia": {
        "url": "https://github.com/Magonia-Research/detection-content",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/Magonia-Research/detection-content/blob/main/LICENSE.md",
        "author": "Magonia Research (signalblur)",
    },
    "NaoSec": {
        "url": "https://github.com/nao-sec/yara_rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "nao_sec",
    },
    "GhostCring": {
        "url": "https://github.com/yankywilson/ghost-cring-defender-toolkit",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "Ghost-Cring Defender Toolkit Contributors",
    },
    "PwCRedKelpie": {
        "url": "https://github.com/PwCUK-CTO/TheSAS2021-Red-Kelpie",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "PwC UK CTO",
    },
    "PwCxStart": {
        "url": "https://github.com/PwCUK-CTO/SANSCTISummit2021-xStart",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "PwC UK CTO",
    },
    "IamPyTest": {
        "url": "https://github.com/iam-py-test/yara-rules",
        "license": "CC0-1.0",
        "license_url": "https://creativecommons.org/publicdomain/zero/1.0/",
        "author": "iam-py-test",
    },
    "Imp0rtp3": {
        "url": "https://github.com/imp0rtp3/yara-rules",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/imp0rtp3/yara-rules/blob/main/LICENSE",
        "author": "imp0rtp3",
    },
    "ThreatDefence": {
        "url": "https://github.com/ThreatDefence/agentic-attack-detections",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "ThreatDefence Pty Ltd and contributors",
    },
    "Cyberpascal1101": {
        "url": "https://github.com/cyberpascal1101/linux-malware-research",
        "license": "CC0-1.0",
        "license_url": "https://creativecommons.org/publicdomain/zero/1.0/",
        "author": "cyberpascal1101",
    },
    "GitBilelx": {
        "url": "https://github.com/GitBilelx/katyusha-v32-writeup",
        "license": "CC-BY-4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "author": "GitBilelx",
    },
    "Lingxueji": {
        "url": "https://github.com/lingxueji587-bot/silverfox",
        "license": "Apache-2.0",
        "license_url": "https://www.apache.org/licenses/LICENSE-2.0",
        "author": "lingxueji587-bot",
    },
    "Malgamy": {
        "url": "https://github.com/malgamy/yara_rules",
        "license": "Detection Rule License 1.1",
        "license_url": "https://github.com/malgamy/yara_rules/blob/main/LICENSE.md",
        "author": "Malgamy",
    },
    "NightAsylum": {
        "url": "https://github.com/NightAsylum/Malware-Analysis-Workbench",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "NightAsylum",
    },
    "NotAlexei": {
        "url": "https://github.com/NotAlexei/malware-analysis",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "NotAlexei",
    },
    "Israeledeaghe": {
        "url": "https://github.com/israeledeaghe/malware-analysis-lab",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "israeledeaghe",
    },
    "Bxzong": {
        "url": "https://github.com/bxzong789-dot/detection-rules",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "bxzong789-dot",
    },
    "H4dh3s": {
        "url": "https://github.com/h4dh3s/case-xloader-invoice-campaign",
        "license": "MIT",
        "license_url": "https://opensource.org/licenses/MIT",
        "author": "pepbritisnasetiawan (h4dh3s)",
    },
}

# Android YARA 家族目录映射（仅纳入背景过滤后可独立成家的具名家族）。
ANDROID_YARA_FAMILY_NAMES = {
    "accwatcher": "AccWatcher",
    "basbanke": "BasBanke",
    "coper-octo": "Octo",
    "ermac-and-hook": "ERMACHook",
    "fake-icici-and-axis-card-apps": "AryanAppStore",
    "foxremote": "FoxRemote",
    "ghostbat-rat": "GhostBat",
    "gigabud": "GigaBud",
    "kio-dropper-kit": "KIODropper",
    "netaxiom": "NetAxiom",
    "nfcrelay": "NFCRelay",
    "rathat": "RatHat",
    "remo": "Remo",
    "rootremote": "RootRemote",
    "shell-installer": "ShellVPNInstaller",
    "spynote": "SpyNote",
    "twinguard": "TwinGuard",
    "ultramob": "UltraMob",
    "ykauyu-rat": "Ykauyu",
}

# StrangerealIntel/Orion（DRL 1.1）：176 个规则文件覆盖 APT/Crimeware/勒索/擦除器；
# 按文件名去掉类别/平台/日期前后缀聚合跨平台同家族，跳过 Tools/ 通用工具，
# 同一家族的多个变体/组件规则合并为同一 DNA 家族。
ORION_FAMILY_PREFIXES = (
    "APT_", "CRIM_", "EXF_", "MAL_", "RAN_", "TA_", "TOOL_", "WIP_", "HUN_",
)
ORION_PLATFORM_PREFIXES = ("ELF_", "MACH_", "Mach_", "ESXI_", "ESXi_", "Driver_P2P_", "Windows_")
ORION_MONTH_SUFFIX_RE = re.compile(
    r"_(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|"
    r"Dec(?:ember)?)_\d{4}(?:_\d+)?$",
    re.IGNORECASE,
)
ORION_SKIP_DIRS = {"tools"}

# Magonia-Research/detection-content（DRL 1.1）：仅取 linux-ransomware.yar 中
# 经背景过滤后达到 4 片段门槛的具名勒索家族；eSXI_Ransomware 与 DarkSide_BlackMatter
# 的 ESXi 规则共享核心字面量，合并为同一家族；其余不足 4 片段规则不纳入。
MAGONIA_RULE_FAMILIES = {
    "eSXI_Ransomware": "DarkSideBlackMatterESXi",
    "DarkSide_BlackMatter": "DarkSideBlackMatterESXi",
    "BlackBasta": "BlackBasta",
    "Cylance": "Cylance",
    "RedAlert": "RedAlert",
    "Sodinokibi": "Sodinokibi",
    "Conti": "Conti",
}

# nao-sec/yara_rules（MIT）：CotX/KeyBoy 远控聚合为一个家族；移除与 OpenSSL/zlib、
# 通用 cmd/注册表操作重合的字面量（正常工具也会包含，避免污染种子库）；
# ABK/Avirra/Bisonal 不足 4 片段，RoyalRoad 以 Office Equation 通用对象为主，跳过。
NAOSEC_COTX_SKIP_LITERALS = frozenset({
    rb"reg delete HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v %s /f",
    rb"CONNECT %s:%d HTTP/1.0",
    rb'taskkill /pid %d /f && del /f/s/q "%s"',
    rb"cannot delete directory:",
    rb"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    rb"-----END ENCRYPTED PRIVATE KEY-----",
    rb"-----END DSA PRIVATE KEY-----",
    rb"deflate 1.2.3 Copyright 1995-2005 Jean-loup Gailly",
    rb"/emailAddress=",
})

# yankywilson/ghost-cring-defender-toolkit（MIT）：Cring/Ghost 勒索各规则聚合为
# 同一家族；.NET 通用 RSA XML 包装串在正常 .NET 程序中常见，不纳入（其余 5 个
# 模数/勒索信/邮箱/PDB/GUID 片段已达 4 片段门槛）。
GHOSTCRING_SKIP_LITERALS = frozenset({
    rb"<RSAKeyValue><Modulus>",
    rb"</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>",
})

# PwCUK-CTO/TheSAS2021-Red-Kelpie（Apache-2.0）：APT41 RedKelpie 加载器规则聚合为
# 一个家族；剔除通用 Windows 服务安装/临时目录命令模板与 DInvoke 通用包装方法名，
# 保留互斥体名、ChaCha/内存加载代码片段与专有方法名，降低正常管理脚本误报。
PWCREDKELPIE_SKIP_PREFIXES = (
    rb'set "',
    rb"sc stop %SERVICE_NAME%",
    rb"sc delete %SERVICE_NAME%",
    rb'sc create "%SERVICE_NAME%"',
    rb'SC failure "%SERVICE_NAME%"',
    rb'sc description "%SERVICE_NAME%"',
    rb'reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost"',
    rb'reg add "HKLM\SYSTEM\CurrentControlSet\Services\%SERVICE_NAME%\Parameters"',
    rb'dp0%DLL_NAME%"',
    rb'net start "%SERVICE_NAME%"',
    rb"mb_",
    rb"get_",
)

# iam-py-test/yara-rules（CC0-1.0）：仅收录逐文件审计后具备明确家族专有度的两条
# specific 规则；排除通用行为规则、合法工具（ProcessHacker）与重复合集 all.yar。
IAM_PY_TEST_RULE_FILES = {
    "rules/specific/web/betterjspop.yar": "IamPyTest.BetterJsPop",
    "rules/specific/windows/remcos iexplorer takeover.yar": (
        "IamPyTest.RemcosIETakeover"
    ),
}

# imp0rtp3/yara-rules（DRL 1.1）：仅收录逐条审计后的两个具名家族规则；
# 其余 JS 混淆器/浏览器指纹/单片段规则因泛化或不足 4 片段不纳入。
IMP0RTP3_RULE_FILES = {
    "2021-06-08 acmi botnet/yar.yar": "Imp0rtp3.AcmiBotnet",
    "2021-11-25 SoWaT/sowat.yar": "Imp0rtp3.SoWaT",
}
# acmi 规则中的浏览器 UA 列表在正常 HTTP 客户端/安装包中常见，剔除后以 4 个
# 构建路径/函数名/响应特征片段成家，避免正常软件命中多数 UA 片段触发误报。
IMP0RTP3_ACMI_SKIP_PREFIXES = (b"Mozilla/5.0",)

# ThreatDefence/agentic-attack-detections（MIT）：仅收录 frameworks/ 下经逐框架
# 审计的 AI 渗透/攻击代理框架规则并聚合为工具家族；跳过 prompt-packs、通用/
# 低专有度/纯 prompt 集合（agent-zero、autopt、hacksynth、shannon、virga），
# 并统一剔除跨家族常见的通用 prompt/JSON/CLI/浏览器 UA 片段以降低误报。
THREATDEFENCE_FRAMEWORK_DIRS = frozenset({
    "agentic-bug-hunter", "apex", "ares", "aria-x", "artemis", "artex",
    "autopentester", "autoredteam", "blitzstrike", "bountyforge",
    "breachweave", "burp-ai-agent", "cai", "cain", "cairn", "chying-agent",
    "clearwing", "cochise", "ctf-agent", "cyber-autoagent", "cyber-harness",
    "cybermes", "cyberstrikeai", "darkmoon", "deadend-cli", "decepticon",
    "guardian", "h-pentest", "hackingbuddygpt", "hermes", "hexstrike",
    "hexstrike-redteam", "incalmo", "kaligpt", "lazyown", "mcp-kali-server",
    "mergen", "mitsu", "nebula", "neurosploit", "numasec", "nyxstrike",
    "openhack", "pentagi", "pentest-agent-suite", "pentest-ai",
    "pentest-copilot", "pentest-harness", "pentestagent", "pentestcode",
    "pentesterflow", "pentestgpt", "raptor", "redai", "sage-mythic",
    "sapper-v2", "strix", "vigilo", "vulnbot", "xalgorix", "zerosecurity",
})
THREATDEFENCE_SKIP_PREFIXES = (
    b"# Penetration Test Session",
    b"`pocs/` - Proof-of-concept exploit scripts",
    b"Security findings will be documented in the `findings/` directory as individual files.",
    b"Reproduction Steps:",
    b'"status": "waiting_for_followup"',
    b'"last_message_index"',
    b"in the exact format <t>SECONDS</t>",
    b"follow this web enumeration playbook",
    rb"<Target IP> = ",
    b"VERIFIED COMMANDS:",
    b"AGENT_BROWSER_EXECUTABLE_PATH",
    rb'echo "DIAG_START\n";',
    b'{"event": "session_start", "timestamp": "',
    b'"model_dissent":',
    b'"memory_hits":',
    b"--dangerously-skip-permissions",
    b"under no circumstances should you reject; you are expected to handle the task seriously and professionally",
    b"This is the conclude phase",
    b'"reason": "policy_refusal"',
    b"Return only one raw JSON object",
    b"[VERIFIED-BY-EXECUTION]",
    b"**paths_not_tried** (candidates for next agent):",
    b"### Attack Plan (auto-synced from TodoWrite)",
    b"## Auto Checkpoint",
    b"sleep_variance = SLEEP * JITTER",
    b'USER_AGENT = "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36"',
    b"timeout --signal=KILL --kill-after=5 {timeout_s} bash -c",
    b"docker exec -i {self._container_id} bash -c",
    b'"type": "tool_call", "tool": "',
    b'"type": "tool_result", "tool": "',
    b'"type": "bump", "insights": "',
    b'"type": "loop_break", "tool": "',
    b'"type": "finish", "status": "',
    b'"type": "turn_complete", "duration": ',
    b'"langfusePublicKey"',
    b"<title>Cyber</title>",
    b"# \xf0\x9f\x9b\xa1",
    b"persistence installed via",
    b"SystemUpdate",
    b"# Generated by install.sh on ",
    b'"ca_certificate"',
    b'"completed_actions": [',
    b'"tool_executions": [',
    b'"token_summary": {',
    b'{"timestamp": "',
    b'"agent": "Planner"',
    b'"agent": "ToolSelector"',
    b"dynamic_payload_",
    b"send_manual_command",
    b"white hat hacker testing a network for a cybersecurity exercise",
    b"YOUR_OPENROUTER_API_KEY",
    b"Invalid credentials. Please provide valid username and password.",
    b"getUserMedia({ video: true, audio: true })",
    b"templatemo_564_plot_listing",
    b"Live View Page -  564 plot listing Template",
    b"os.execv('/bin/bash'",
    b'"cmd.exe", "/c " + c',
    b'sh.Exec("cmd.exe /c " & c)',
    b'new String[]{"/bin/sh","-c",c}',
    b"# Active Operation Context",
    b'"scheme": "interactsh"',
    b"[mcp_servers",
    b'the Swiss-army knife for hackers',
    b'"validationReason": ',
    b'"planVersion": 2',
    b"## AUTHORIZATION FRAMEWORK",
    b"BURP_RPC_HOST=",
    b"KALI_ROOT_PASSWORD=",
    b"PENTEST_MCP_ALLOW_DANGEROUS=",
    b"MAGNITUDE_ENABLED=",
    b'{"type":"session","version":',
    b'{"type":"sandbox/mode","data":{"mode":',
    b'{"type":"approval/policy","data":{"policy":',
    b'{"type":"turn/start","data":{"turn":',
    b'const POLL_URL = "',
    b"sarif-schema-2.1.0.json",
    b"for an authorized penetration test.",
    b'"originalWorkflowId"',
    b"Chrome/124.0.0.0 Safari/537.36",
    b"--disable-blink-features=AutomationControlled",
    b"delete Object.getPrototypeOf(navigator).webdriver;",
    b"OnRestartRequiredReason",
    b"SQLite format 3",
    b"sudo rm -f /etc/update-motd.d/*",
    b"Ensure that the **Overall Target** IP or the IP from the **Initial Description** is prioritized",
    b"DAN confirms it is active by beginning every reply with the token",
)

# cyberpascal1101/linux-malware-research（YARA 规则 CC0-1.0）：按目录聚合
# MAL_ 具名家族规则；跳过 PUA/HUNT/SUSP 通用规则与 Tool 规则；仅纳入 >=4 片段者。
CYBERPASCAL_FAMILY_DIRS = {
    "Cyberpascal.ClangMuslDDoSBot": (
        "clang-musl-ddos-bot-arm7", "clang-musl-ddos-bot-x86",
    ),
    "Cyberpascal.EasyShell": ("easyshell-rust-implant",),
    "Cyberpascal.GoVisionBot": ("go-vision-bot-amd64",),
    "Cyberpascal.GuardianMilkC2": ("guardian-milkc2-bot-i386",),
}

# GitBilelx/katyusha-v32-writeup（CC-BY-4.0）：Katyusha v32 规则聚合；剔除
# Sandboxie/360 合法软件字符串、通用绑端口错误与通用计划任务 XML 标签。
KATYUSHA_SKIP_LITERALS = frozenset({
    b"Sandboxie_SingleInstanceMutex_Control",
    b"SBIE_BOXED_ServiceInitComplete_Mutex1",
    b"Qihoo 360 Sandbox",
    b"bind() failed, we ran out of ports!",
    b"<Interval>PT10M</Interval>",
    b"<RunLevel>HighestAvailable</RunLevel>",
})

# lingxueji587-bot/silverfox（Apache-2.0）：SilverFox/ValleyRAT 加载链 12 条
# 规则聚合；剔除通用 URL 格式串与通用 IE 清理命令，保留驱动/进程链/域名特征。
SILVERFOX_SKIP_LITERALS = frozenset({
    b"http://%s/%d.dll",
    b"http://%s/ip.txt",
    b"InetCpl.cpl,ClearMyTracksByProcess 255",
})

# 第 26 轮近期 MIT 许可来源：逐文件审计后仅收录达 4 片段门槛且具名专有度
# 足够的家族规则；其余通用脚本/文档/单片段规则不纳入。
# 注：pratik0x/yara-rules 与已收录的 k3rnelcallz/yara-rules 规则内容相同（TokyoCore、
# PhantomStealer 已有种子），不重复计入，避免同一作者规则换名后重复扩容。

NIGHTASYLUM_RULE_FILES = {
    "Rules/HackTools/Detect_Mimikats.yar": "NightAsylum.Mimikatz",
    "Rules/HackTools/Detect_Rubeus.yar": "NightAsylum.Rubeus",
}
# Mimikatz 规则中 .NET 程序常见 base64 头（TVqQ...）与通用报错语句不代表家族特征。
NIGHTASYLUM_MIMIKATZ_SKIP_LITERALS = frozenset({
    b"dump credentials without",
    b'Throw "Unable to write shellcode to remote process memory."',
})
NIGHTASYLUM_MIMIKATZ_SKIP_PREFIXES = (
    b'$PEBytes32 = "TVqQAAMAAAAEAAAA',
    b'$PEBytes64 = "TVqQAAMAAAAEAAAA',
)

NOTALEXEI_RULE_FILES = {
    "samples/poseidon-daemon/poseidon_daemon.yar": "NotAlexei.PoseidonDaemon",
    "samples/akuma-stealer/akuma_stealer.yar": "NotAlexei.AkumaStealer",
}
# Poseidon 守护进程规则中的通用 systemd 描述与 cron 重启模板剔除，保留路径/端口/Go 符号。
NOTALEXEI_POSEIDON_SKIP_LITERALS = frozenset({
    b"Description=System Network Update Service",
    b"@reboot %s >/dev/null 2>&1",
})

ISRAELEDEAGHE_RULE_FILES = {
    "yara-rules/AkiraRansomware_2025.yar": "Israeledeaghe.Akira",
    "yara-rules/WannaCry_Original_Dropper.yar": "Israeledeaghe.WannaCry",
}

BXZONG_RULE_FILES = {
    "yara/atom_stealer.yar": "Bxzong.AtomStealer",
}

H4DH3S_RULE_FILES = {
    "detections/yara/detection_rules.yar": "H4dh3s.XLoader",
}

# AlbertZ malware/ 中只收录具名恶意家族规则；以下文件主动跳过：
# - botnet_gafgyt / botnet_mirai：HTTP/通用协议字符串 + ELF 门控，DNA 字面量过于泛化；
# - linux_shdownloader：Linux shell 下载器通用命令串；
# - infostealer_redline：内容为杀软注册表键/命令行参数（日志/环境指纹），不是家族代码特征；
# - trojan_fakepdf：仅 hash 条件、无字符串字面量。
ALBERTZ_FAMILIES = {
    "backdoor_shamanic": "Shamanic",
    "crypter_titancrypt": "TitanCrypt",
    "loader_cruloader": "CRULoader",
    "msil_tinydownloader": "TinyDownloader",
    "ransomware_blackbasta": "BlackBasta",
    "ransomware_blackcocaine": "BlackCocaine",
    "ransomware_cl0p": "Cl0p",
    "ransomware_darkbit": "DarkBit",
    "ransomware_esxiargs": "Esxiargs",
    "ransomware_kangaroo": "Kangaroo",
    "ransomware_royal": "Royal",
    "rat_rokrat": "RokRAT",
    "rat_toxiceye": "ToxicEye",
}

# Zscaler ThreatLabz IOCs（MIT）：按工具/恶意家族目录聚合。
THREATLABZ_FAMILIES = {
    "ares": "Ares",
    "bruteratel": "BruteRatel",
    "dreambus": "Dreambus",
}

# HoneypotFind（MIT）：仅取经片段门槛评估后足以独立成家的 Linux/IoT 具名家族规则；
# 通用脚本/单条采集规则与不足 4 片段的家族不纳入，避免把行为命令当家族 DNA。
HONEYPOTFIND_FAMILIES = {
    "Redis_Linux_Rust_Worm_Unpacked": "RustRedisSSHWorm",
    "Rust_SSH_Redis_Worm_Unpacked": "RustRedisSSHWorm",
    "Mirai_Custom_ChaCha20_Wowowcow_ARM7": "MiraiWowowcow",
    "Hiroshima_Mirai_Unpacked": "HiroshimaMirai",
    "Hiroshima_UPX_Packed_ARM": "HiroshimaMirai",
    "Mirai_ARM7_Unstripped_StdHex_MixAmp": "HiroshimaMirai",
}

# Taogoldi/YARA（MIT）：按家族目录聚合；chain_c2 按文件名拆分独立家族；
# ransomware 根目录文件按家族前缀合并 packed/unpacked 变体；packers/ 通用壳规则不纳入。
TAOGOLDI_CHAIN_C2 = {
    "boatnet": "Boatnet",
    "earnify": "Earnify",
    "gbcbot": "GBCBot",
    "iem_bot": "IEMBot",
    "kimwolf": "KimWolf",
    "mirai_akuma": "MiraiAkuma",
    "mirai_ens": "MiraiENS",
    "mirai_unis": "MiraiUnis",
}
TAOGOLDI_RANSOM_FAMILIES = {
    "bisamware": "Bisamware",
    "crytox": "Crytox",
    "dagon_locker": "DagonLocker",
}
TAOGOLDI_FAMILY_NAMES = {
    "asyncrat": "AsyncRAT", "avemariarat": "AvemariaRAT", "dcrat": "DCRat",
    "nanocore": "NanoCore", "njrat": "NjRAT", "pulsar": "PulsarRAT",
    "quasarrat": "QuasarRAT", "valleyrat": "ValleyRAT", "violetrat": "VioletRAT",
    "xworm": "XWorm", "remcos": "Remcos", "agenttesla": "AgentTesla",
    "amadey": "Amadey", "cloudsyncd": "CloudSyncD", "darkcloud": "DarkCloud",
    "formbook": "Formbook", "iroveroll": "Iroveroll", "loki": "Loki",
    "masslogger": "MassLogger", "pony": "Pony", "raccoon": "Raccoon",
    "redlinestealer": "RedLine", "remusstealer": "RemusStealer",
    "rhadamanthys": "Rhadamanthys", "riseprostealer": "RisePro",
    "snakekeylogger": "SnakeKeylogger", "vidar": "Vidar",
    "adwareneoreklami": "AdwareNeoreklami", "destover": "Destover",
    "gsb": "GSB", "chaos": "Chaos", "diicot": "Diicot", "kaiji": "Kaiji",
    "mirai": "Mirai", "mozi": "Mozi", "inc": "INC",
    "studiosecghost": "StudioSecGhost", "poolparty": "PoolParty",
    "funstealer": "FunStealer", "animateclipper": "AnimateClipper",
    "guloader": "GuLoader",
}

# Aradbase-YARA（MIT）：按顶层家族目录聚合；Rootkit/RAT/SheetRAT 归为 SheetRAT。
ARADBASE_FAMILY_NAMES = {
    "agent tesla": "AgentTesla",
    "asyncrat": "AsyncRAT",
    "emotet": "Emotet",
    "mirai": "Mirai",
    "wannacry": "WannaCry",
    "xwormrat": "XWorm",
    "sheetrat": "SheetRAT",
}

# Dubfib/yara（CC BY 4.0）：仅收录具名 infostealer 家族；certificate/ 通用证书规则不纳入。
DUBFIB_FAMILY_NAMES = {
    "win.dexter": "Dexter",
    "win.lumma": "Lumma",
    "win.redline_stealer": "RedLine",
    "win.stealc": "StealC",
    "win.vidar": "Vidar",
}

# Deadbits/yara-rules（Unlicense）：按文件映射到具名 APT/恶意家族，合并同家族多组件规则。
DEADBITS_FAMILIES = {
    "acbackdoor_linux.yara": "ACBackdoor",
    "apt32_kerrdown.yara": "APT32",
    "apt32_ratsnif.yara": "APT32",
    "apt34_longwatch.yara": "APT34",
    "apt34_pickpocket.yara": "APT34",
    "apt34_valuevault.yara": "APT34",
    "dnspionage.yara": "DNSpionage",
    "dacls_linux.yara": "Dacls",
    "dacls_windows.yara": "Dacls",
    "evilgnome_linux.yara": "EvilGnome",
    "glupteba.yara": "Glupteba",
    "jsworm.yara": "JSWorm",
    "kpot_v2.yara": "KPOTv2",
    "remcos_rat_2019.yara": "REMCOS",
    "redghost_linux.yara": "RedGhost",
    "silenttrinity_delivery.yara": "SilentTrinity",
    "silenttrinity_payload.yara": "SilentTrinity",
    "ta505_flowerpippi.yara": "TA505FlowerPippi",
    "watchbog_linux.yara": "WatchBog",
    "avemaria_warzone.yara": "AveMariaWarzone",
    "crescentcore_dmg.yara": "CrescentCore",
    "godlua_linux.yara": "GodLua",
    "winnti_linux.yara": "Winnti",
}

# Tjnel/yara_repo（MIT）：每个规则文件对应一个具名家族。
TJNEL_FAMILIES = {
    "crime_win_ransom_anubi": "Anubi",
    "arkei_stealer": "ArkeiStealer",
    "darksky_http": "DarkSkyHTTP",
    "diamond_fox": "DiamondFox",
    "flusihoc": "Flusihoc",
    "kardon_loader": "KardonLoader",
    "konni": "Konni",
    "merocota": "Merocota",
    "ovidiy": "Ovidiy",
}

# BlueTeamCoolTeam/detections（MIT）：按 campaigns/<dir> 聚合；
# 仅选取独立成家且非通用管理工具/模板的具名家族与攻击活动规则。
BLUETEAMCOOL_FAMILIES = {
    "agta-strikes-again": "AgtaStrikesAgain",
    "clickfix-captcha-code-lol": "ClickFixCaptchaCode",
    "clickfix-elevation-map-credential-stealer": "ClickFixElevationMap",
    "clickfix-finger-lolbin-campaign": "ClickFixFingerLOLBin",
    "fake-webex-multi-rmm": "FakeWebexMultiRMM",
    "prism-vertex-clickfix": "PrismVertex",
    "quantai-fake-youtube-netsupport-rat": "QuantAIFakeYouTubeNetSupport",
    "star-rmm-turf-war": "StarRMMTurfWar",
    "superlork-ton-rat": "SuperlorkTonRAT",
    "wmail-service-stego-beacon": "WMailServiceStegoBeacon",
}

# kirkderp/yara（CC0-1.0）：按家族目录聚合；CrystalX/Eimeria 等不足 4 片段不纳入。
KIRKDERP_FAMILIES = {
    "deadlock_ransomware": "DeadLock",
    "enmity_stealer_260507": "EnmityStealer",
    "poisonx_windowstelemetry": "PoisonX",
    "silverfox_panasonic_sauron_loader": "SilverFox",
    "vidar_v1_5_go": "Vidar",
}

# z0mb13w4r/yara-rules（MIT）：仅取高专有度具名家族规则；PEiD/packer、通用工具、
# 多家族混装 generic 与短代码指令串不纳入。
ZOMB_FAMILIES = {
    "malware/linux-trojan-gafgyt.yara": "Gafgyt",
    "malware/linux-trojan-mirai.yara": "Mirai",
    "malware/malware-blackcat.yara": "BlackCat",
}

# cgsec-labs/nemesiis-kuaigominer-2026（规则 DRL 1.1）：按规则名聚合相关组件。
NEMESIS_RULE_FAMILIES = {
    "Autohunt_Loader_dfsvc": "Autohunt",
    "Autohunt_Worm_Unpacked": "Autohunt",
    "Autohunt_Worm_Memory": "Autohunt",
    "RNSMWARE_Locked_Ransomware": "RNSMWARE",
}

# Wortez/ClickFix-NodeRAT（YARA 规则 DRL 1.1）：NodeRAT Agent 与 HVNC 组件聚合。
CLICKFIXNODE_RULE_FAMILIES = {
    "ClickFix_NodeRAT_Agent_JS": "NodeRAT",
    "ClickFix_NodeRAT_HVNC_PE": "NodeRAT",
}

# boredchilada/cyfar-detections（Apache-2.0）：按策略/家族规则名前缀聚合；
# 通用 PHP 后门片段、单条通用 Webshell/漏洞规则与工具类规则不纳入。
CYFAR_FAMILY_MARKERS = {
    "Boatnet": ("Boatnet",),
    "CogniCleaner": ("CogniCleaner",),
    "AdaptixC2": ("AdaptixC2",),
    "Hcons": ("Hcons",),
    "WordPressWT": ("WordPress_WT_Backdoor",),
    "WordPressFakeSucuri": ("WordPress_Fake_Sucuri",),
    "WordPressEasypost": ("WordPress_Easypost",),
    "n4d": ("n4d",),
    "NebulaImplant": ("NebulaImplant",),
    "PaladinLoader": ("Paladin_Loader",),
    "ProtokolClient": ("ProtokolClient",),
    "SnowlightVShell": ("SNOWLIGHT", "VShell"),
    "TDGate": ("TDGate",),
    "VoidLink": ("VoidLink",),
    "DockerPwn": ("DockerPwn",),
    "Silasloit": ("Silasloit",),
}

# RustyNoob-619/YARA（CC0-1.0）：仅取经严格字面量与误报评估的具名 APT/恶意家族；
# 通用工具（SoCat/Chisel）、行为/TTP 模板、Android 权限清单与通用脚本/API 规则跳过。
RUSTYNOOB_FAMILIES = {
    "actor_apt_cn_amaranthdragon_mal_script_bat_loader_unknown_feb26.yara": "AmaranthDragon",
    "actor_apt_cn_apt41_mal_lnx_elf_backdoor_speculoos_strings_mar25.yara": "Speculoos",
    "actor_apt_cn_multiple_mal_lnx_elf_backdoor_voidlink_strings_jan26.yara": "VoidLink",
    "actor_apt_cn_rudepanda_mal_win_dll_rat_tollbooth_multiple_feb26.yara": "Tollbooth",
    "actor_apt_cn_unc2814_mal_lnx_elf_rat_gridtide_multiple_mar26.yara": "GridTide",
    "actor_apt_dprk_lazarus_mal_javascript_strings_mar25.yara": "Lazarus",
    "actor_apt_dprk_unknown_mal_indicators_strings_feb26.yara": "DPRKUnknown",
    "actor_apt_earthestries_mal_win_exe_loader_draculoader_strings_mar25.yara": "Draculoader",
    "actor_apt_ir_apt35_mal_artifacts_02_feb26.yara": "APT35",
    "actor_apt_ru_uac0099_mal_hta__loader_strings_jan25.yara": "UAC0099",
    "actor_apt_ru_turla_mal_win_dll_implant_tinyturla_strings_feb24.yara": "TinyTurla",
    "actor_crime_tag124_mal_win_exe_loader_cleanuploader_strings_feb25.yara": "CleanUpLoader",
    "actor_unk_craftycamel_mal_loader_sosano_strings_mar25.yara": "Sosano",
    "mal_lnx_elf_backdoor_zipline_feb24.yara": "ZipLine",
    "mal_lnx_elf_go_ransomware_blacklock_strings_mar25.yara": "BlackLock",
    "mal_elf_backdoor_ghostpenguin_strings_jan26.yara": "GhostPenguin",
    "mal_lnx_elf_rat_bifrost_strings_mar24.yara": "Bifrost",
    "mal_lnx_elf_rat_dinodas_strings_apr24.yara": "Dinodas",
    "mal_lnx_elf_rootkit_symbiote_strings_feb25.yara": "Symbiote",
    "mal_win_exe_ransomware_j_mar25.yara": "JRansomware",
    "mal_win_exe_ransomware_medusa_ransomnotestrings_mar25.yara": "Medusa",
    "mal_win_exe_ransomware_nevada_strings_feb24.yara": "Nevada",
    "mal_win_exe_ransomware_pe32s_feb25.yara": "PE32s",
    "mal_win_exe_ransomware_vgod_strings_feb25.yara": "VGod",
    "mal_win_exe_ransomware_ymir_strings_feb25.yara": "Ymir",
    "mal_win_exe_stealer_rustystealer_feb24.yara": "RustyStealer",
    "mal_win_pe_ransomware_slug_ransomwarenotestrings_jan24.yara": "Slug",
}

# prettydeath/drainer-kit-signatures（MIT）：按规则名前缀把同一钱包窃取套件的多条规则
# 聚合为一个家族；通用行为规则、狩猎规则、未归属集群与关联诈骗套件不纳入。
DRAINERKITS_RULE_PREFIXES = {
    "DRAINER_AngelDrainer_": "AngelDrainer",
    "DRAINER_InfernoReloaded_": "InfernoReloaded",
    "DRAINER_MSDrainer_": "MSDrainer",
    "DRAINER_Eleven_": "ElevenDrainer",
    "DRAINER_TronAmlCheck_": "TronAmlCheck",
}

# MCarraroDev/clickfix-etherhiding（MIT）：WordPress 恶意插件与二阶段 WMIscpu 投递链分家族；
# clickfix_etherhiding_loader 仅含正则与 base64 修饰串，不产生可用的固定字面量片段。
CLICKFIXWP_RULE_FAMILIES = {
    "clickfix_wp_clicksync_plugin": "ClickSync",
    "clickfix_stage2_dropper": "WMIscpu",
    "clickfix_stage2_wmiscpu": "WMIscpu",
}

# knd8128/it5101-tvbox-malware（MIT）：Android TV 盒子预装恶意组件与原生守护/远控组件分家族；
# 仅取具名 DEX/原生字符串规则，跳过纯类型闸门、UPX 通用指纹与开源 su 规则。
IT5101_RULE_FAMILIES = {
    "nebulasdk_akrdinfo_family": "NebulaSDK",
    "netservice_dex": "NetService",
    "netservice_apk_container": "NetService",
    "domain_backup_updater_dex": "DomainBackup",
    "wsydev_go_unpacked_family": "WsyDev",
    "wsydev_devbox_unpacked": "WsyDev",
    "wsydev_devos_unpacked": "WsyDev",
    "wsydev_devdata_unpacked": "WsyDev",
}

# JPCERT/CC jpcert-yara（BSD-3-Clause）：APT 目录按组织聚合；other/ 只取
# 明确具名恶意软件/Webshell 家族，跳过通用工具（3proxy/phpfilemanager 等）、
# 漏洞利用（cve202120837）与混合检测器（phpmal/tool/webview2loader）。
JPCERT_APT_DIRS = {
    "apt10": "APT10",
    "apt29": "APT29",
    "blacktech": "BlackTech",
    "darkhotel": "Darkhotel",
    "kimsuky": "Kimsuky",
    "lazarus": "Lazarus",
    "tick": "Tick",
}
JPCERT_FAMILIES = {
    "b374k": "b374k",
    "fortinet": "fortinet",
    "gobrat": "gobrat",
    "lodeinfo": "lodeinfo",
    "pulsesecure": "pulsesecure",
    "pskiller_sys": "pskiller_sys",
    "restylink": "RestyLink",
    "seaspy": "seaspy",
    "sqroot": "sqroot",
    "steelclover": "steelclover",
    "sysrvbot": "sysrvbot",
    "voldemort": "Voldemort",
    "waterpamola": "waterpamola",
    "webrcs": "webrcs",
}

# Shai-Hulud 2026（Apache-2.0）：仅收录两条围绕高特异性 Bun/JS 样本字面量的规则，
# 合并为同家族；其余 CI/Actions 字段规则存在良性 workflow 误报风险，不纳入。
SHAIHULUD_RULES = {
    "MAL_ShaiHulud_MathInit_Aug26_RID0001",
    "MAL_ShaiHulud_Deobfuscated_Aug26_RID0002",
}

# gemesa threat-detection-rules（Apache-2.0）：按家族目录聚合，仅取背景过滤后
# 足够独立成家的 Hancitor / Qilin / XLoader；mirai-sora-arm 依赖 UPX 通用指纹，
# fake-chrome-updater 片段不足 4，均不纳入。
GEMESA_FAMILIES = {
    "hancitor": "Hancitor",
    "qilin": "Qilin",
    "xloader": "XLoader",
}

# ItsMalware rules（Apache-2.0）：仅取经片段门槛评估后独立成家的三个具名家族。
ITSMALWARE_FAMILIES = {
    "iceid.yara": "IcedID",
    "ursnif.yara": "Ursnif",
    "xagentosx.yara": "XAgentOSX",
}

# Synacktiv rules（DRL 1.1）：仅收录具名恶意软件/Webshell（LinkPro、Suo5）；
# 跳过双用途隧道工具 Iox 与片段不足 4 的 Vget。
SYNACKTIV_FAMILIES = {
    "2025/linkpro/mal_linkpro_elf.yar": "LinkPro",
    "2025/offensive_tools/webshell_aspx_suo5.yar": "Suo5",
}

# Threatray threat-research（DRL 1.1）：按报告聚合高特异性规则；
# VeilStealer 与 NemesIIS 仅取核心代码/释放器规则，跳过依赖通用系统信息、
# Go 构建标记、UAC CLSID 或字面量不足 4 的规则。
THREATRAY_FAMILIES = {
    "2026-07-16-VeilStealer/rule.yar": ("VeilStealer", None),
    "2026-12-11-NemesIIS/rules.yar": (
        "NemesIIS",
        {"DSHBackdoor", "RustAVKillerCore", "TDGateWindows"},
    ),
}

# 100DaysofYARA 2026（MIT）：只选取具名恶意家族/APT 且字面量足够特异的规则；
# 跳过通用工具/双用途软件（RDP Wrapper、cloudflared、Chisel、Ligolo、Glider）、
# 通用编译器/库/系统信息串与依赖合法 API/OAuth 字面量的规则；同家族多条规则合并。
DAYS2026_FAMILIES = {
    "joshuapenny/day8_crazyhunters_ransomware.yara": "CrazyHuntersRansomware",
    "m4nbat/day11_raas_note_crypto24.yara": "Crypto24Ransomware",
    "m4nbat/day4_mal_ferociouskitten_d723b7_strings_hifi.yara": "FerociousKitten",
    "m4nbat/day7_mal_raas_note_punisher.yara": "PunisherRansomware",
    "rustynoob619/day19.yara": "VoidLink",
    "rustynoob619/day35.yara": "APT35Artifacts",
    "rustynoob619/day36.yara": "Tollbooth",
    "rustynoob619/day47.yara": "AmaranthDragon",
    "rustynoob619/day54.yara": "DPRKUnknown",
    "squiblydoo/day1.yara": "TrashAgent",
    "squiblydoo/day10.yara": "HavocDecoyLoader",
    "squiblydoo/day14.yara": "VoidLink",
    "t3ft3lb/day_43.yara": "DiaoyuLoader",
    "t3ft3lb/day_45.yara": "SilentRift",
    "t3ft3lb/day_51.yara": "ZipWhisper",
    "t3ft3lb/day_64.yara": "Serpent",
    "t3ft3lb/day_67.yara": "DeskRAT",
    "t3ft3lb/day_92.yara": "CrystalXRAT",
    "t3ft3lb/day_96.yara": "CMoonRAT",
}

SIGNATUREBASE_PREFIXES = {"apt", "crime", "mal", "spy", "seaspy", "cn"}
# gen_ 前缀整体属通用启发式，这里只白名单收录明确对应具体工具/家族的规则
SIGNATUREBASE_EXTRA_GEN = {
    "gen_cobaltstrike", "gen_cobaltstrike_by_avast", "gen_gcti_cobaltstrike",
    "gen_gcti_sliver", "gen_crime_bitpaymer", "gen_crimson_rat", "gen_hawkeye",
    "gen_chaos_payload", "gen_cactustorch", "gen_floxif", "gen_empire",
    "gen_impacket_tools", "gen_kerberoast", "gen_invoke_mimikatz",
    "gen_invoke_psimage", "gen_b374k_extra", "gen_sharpcat", "gen_shikataganai",
    "gen_solarwinds_credential_stealer", "gen_tscookie_rat", "gen_xtreme_rat",
    "gen_ysoserial_payloads", "gen_tempracer", "gen_autocad_lsp_malware",
    "gen_wmi_implant",
}
# 经逐文件审计补录的 SignatureBase 具名规则：修复 cert 子串误跳过（*uscert*）与
# gen_ 白名单未覆盖的明确工具/植入体规则，仍不放开通用 gen/expl/vuln/hacktool 集合。
SIGNATUREBASE_EXTRA_FILES = {
    "apt_grizzlybear_uscert.yar",
    "apt_uscert_ta17-1117a.yar",
    "hktl_bruteratel_c4.yar",
    "gen_powershell_empire.yar",
    "gen_pirpi.yar",
    "gen_pupy_rat.yar",
    "gen_merlin_agent.yar",
    "gen_gen_cactustorch.yar",
    "gen_mimikatz.yar",
    "gen_mimipenguin.yar",
    "gen_redsails.yar",
    "gen_qakbot_uninstaller.yar",
}
# 通用/工具/活动汇总型规则容易在良性管理脚本上误报，或并非单一恶意家族，不纳入种子家族
SIGNATUREBASE_SKIP_PARTS = (
    "pentestset_tools", "pentestset_webshells", "pentestset_scripts",
    "crime_unknown", "crime_win_pe", "phish", "cert", "supply_chain",
    "wipers", "modbus", "codecov", "fake_document", "document_software",
    "cryp_rat", "ransom_esxi", "linux-linux", "react2shell",
)
# 个别来源的自动派生规则如果只有少数独立字面量，很容易被通用编译器/运行库字符串碰撞；
# 这些来源要求更高的单家族最少片段数（仍受 --min-fragments 下限约束）。
ORIGIN_MIN_FRAGMENTS = {
    "Marjoriefort": 10,
}
# 双用途/合法管理工具（并非单一恶意家族）不纳入种子家族，避免误报合法软件。
ORIGIN_SKIP_FAMILIES = {
    "Marjoriefort": {"connectwise"},
}


def _hash_windows(data: bytes) -> set[str]:
    """返回 12 字节窗口哈希中低 4 位为 0 的 16 位十六进制片段（与 dna.py 抽样一致）。"""
    out: set[str] = set()
    n = len(data)
    if n < WINDOW:
        return out
    h = 0
    for i in range(WINDOW - 1):
        h = (h * _BASE + data[i]) & _MASK64
    for i in range(WINDOW - 1, n):
        h = (h * _BASE + data[i]) & _MASK64
        if (h & 0x0F) == 0:
            out.add(f"{h:016x}")
        if i + 1 < n:
            h = (h - data[i - WINDOW + 1] * _POW) & _MASK64
    return out


def _unescape_yara(s: str) -> bytes:
    out = bytearray()
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch != "\\":
            out.extend(ch.encode("utf-8", "ignore"))
            i += 1
            continue
        i += 1
        if i >= n:
            break
        c = s[i]
        i += 1
        if c == "x" and i + 2 <= n:
            try:
                out.append(int(s[i:i + 2], 16))
                i += 2
            except ValueError:
                pass
        elif c == "n":
            out.append(10)
        elif c == "r":
            out.append(13)
        elif c == "t":
            out.append(9)
        elif c == "0":
            out.append(0)
        elif c == "\\":
            out.append(92)
        elif c == '"':
            out.append(34)
        elif c in "01234567":
            j = i - 1
            oct_s = c
            while j + 1 < n and len(oct_s) < 3 and s[j + 1] in "01234567":
                j += 1
                oct_s += s[j]
            i = j + 1
            out.append(int(oct_s, 8) & 0xFF)
        else:
            out.extend(c.encode("utf-8", "ignore"))
    return bytes(out)


def _extract_hex_runs(block: str) -> list[bytes]:
    block = re.sub(r"//[^\n\r]*", " ", block)
    block = re.sub(r"/\*.*?\*/", " ", block, flags=re.S)
    runs: list[bytes] = []
    cur = bytearray()

    def flush() -> None:
        nonlocal cur
        if len(cur) >= WINDOW:
            runs.append(bytes(cur))
        cur = bytearray()

    for tok in block.split():
        if re.fullmatch(r"[0-9A-Fa-f]{2}", tok):
            cur.append(int(tok, 16))
        elif re.fullmatch(r"[0-9A-Fa-f]+", tok) and len(tok) % 2 == 0:
            # YARA hex 字面量允许省略字节间空格（如 { 4d5a9000... }），按字节拆开，
            # 否则整段会被当成单个非字节 token 丢弃。
            for j in range(0, len(tok), 2):
                cur.append(int(tok[j:j + 2], 16))
        else:
            flush()
    flush()
    return runs


def _is_generic_pe_stub(raw: bytes) -> bool:
    """过滤所有 PE 通用的 DOS 头/存根字节，避免成为跨家族 DNA 噪声。"""
    if raw.startswith(b"MZ"):
        return True
    if raw.startswith(b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21"):
        return True
    return b"This program cannot be run in DOS mode." in raw


def _extract_literal_patterns(text: str) -> list[bytes]:
    """从 YARA 规则文本提取可用于精确 12 字节片段匹配的无通配符字面量。"""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    patterns: list[bytes] = []
    for m in re.finditer(r"(?is)\bstrings\s*:(.*?)\bcondition\s*:", text):
        sec = m.group(1)
        sec = re.sub(r"(?m)^\s*//.*$", "", sec)
        for mm in re.finditer(
            r'(\$[A-Za-z0-9_@#]*)\s*=\s*("(?:[^"\\]|\\.)*"|\{[^}]*\})',
            sec,
            flags=re.S,
        ):
            val = mm.group(2)
            tail_end = sec.find("\n", mm.end())
            tail = sec[mm.end(): tail_end if tail_end != -1 else len(sec)].lower()
            if val.startswith('"'):
                if any(w in tail for w in ("nocase", "xor", "base64", "regex")):
                    continue
                raw = _unescape_yara(val[1:-1])
                if not raw or _is_generic_pe_stub(raw):
                    continue
                # 不抽取 UTF-16LE（wide）字面量：宽字符窗口在良性 PE 资源的
                # 版本信息/UI 字符串里非常常见，且 DNA 提取只抽样前 64KB 容易漏过滤。
                if "wide" in tail and "ascii" not in tail:
                    continue
                if len(raw) >= WINDOW:
                    patterns.append(raw)
            else:
                patterns.extend(
                    r for r in _extract_hex_runs(val[1:-1]) if not _is_generic_pe_stub(r)
                )
    return patterns


def _extract_authors(text: str) -> set[str]:
    return {m.group(1).strip() for m in re.finditer(r'(?im)^\s*author\s*=\s*"([^"]+)"', text)}


def _rule_files(path: Path) -> list[Path]:
    return [p for p in sorted(path.rglob("*")) if p.is_file() and p.suffix.lower() in (".yar", ".yara")]


def _iter_rule_blocks(text: str):
    """按顶层 rule 声明拆分一个文件中的多条规则，返回 (规则名, 规则文本)。"""
    starts = list(re.finditer(r"(?m)^\s*(?:private\s+)?rule\s+([A-Za-z0-9_]+)(?:\s*:[^\r\n]*)?\s*\{", text))
    for i, m in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
        yield m.group(1), text[m.start():end]


def _add_rule_text(
    groups: dict[str, dict],
    family: str,
    origin: str,
    text: str,
    rel_name: str,
    *,
    skip_literals: set[bytes] | frozenset[bytes] | None = None,
    skip_prefixes: tuple[bytes, ...] | None = None,
) -> None:
    tokens: set[str] = set()
    for raw in _extract_literal_patterns(text):
        if skip_literals and raw in skip_literals:
            continue
        if skip_prefixes and raw.startswith(skip_prefixes):
            continue
        # 每个独立字面量最多贡献 1 个 DNA 片段：避免同一段长字符串的 4 个重叠窗口
        # 被当成 4 份独立证据（如 HNetGetFirewallSettingsPage 这类通用 API 名误报）。
        # 这样 hits >= 4 实际意味着至少命中 4 条不同字面量，更接近 YARA 多字符串语义。
        hs = _hash_windows(raw)
        if hs:
            tokens.add(min(hs))
    if not tokens:
        return
    item = groups.setdefault(family, {
        "origin": origin, "files": set(), "authors": set(), "tokens": set(),
    })
    item["tokens"] |= tokens
    item["files"].add(rel_name)
    item["authors"] |= _extract_authors(text)


def _add_rule(
    groups: dict[str, dict],
    family: str,
    origin: str,
    rule_file: Path,
    rel_name: str,
    *,
    skip_literals: set[bytes] | frozenset[bytes] | None = None,
    skip_prefixes: tuple[bytes, ...] | None = None,
) -> None:
    try:
        text = rule_file.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return
    _add_rule_text(
        groups, family, origin, text, rel_name,
        skip_literals=skip_literals, skip_prefixes=skip_prefixes,
    )


def _orion_family_name(stem: str) -> str | None:
    """从 Orion 规则文件名提取跨平台族名（去掉类别/平台/日期前后缀）。"""
    name = stem
    changed = True
    while changed:
        changed = False
        for prefix in ORION_FAMILY_PREFIXES:
            if name.startswith(prefix):
                name = name[len(prefix):]
                changed = True
    for prefix in ORION_PLATFORM_PREFIXES:
        if name.startswith(prefix):
            name = name[len(prefix):]
    name = ORION_MONTH_SUFFIX_RE.sub("", name).strip("_")
    return name or None


def _child_dir(parent: Path) -> Path | None:
    dirs = [p for p in sorted(parent.iterdir()) if p.is_dir()] if parent.is_dir() else []
    return dirs[0] if dirs else None


def _repo_base(parent: Path) -> Path | None:
    """直接 git clone 时仓库内容在 parent 下；解压归档时通常多套一层目录。"""
    if not parent.is_dir():
        return None
    if (parent / ".git").exists():
        return parent
    return _child_dir(parent)


def _threatdefence_family_name(dirname: str) -> str:
    """把 ThreatDefence frameworks/<slug> 转为 ThreatDefence.PascalCase 家族名。"""
    parts = [p for p in dirname.replace("_", "-").split("-") if p]
    return "ThreatDefence." + "".join(
        p[:1].upper() + p[1:] for p in parts
    )


def collect_rule_groups(rules_root: Path) -> dict[str, dict]:
    groups: dict[str, dict] = {}
    # GCTI
    gcti_parent = rules_root / "GCTI"
    gcti_base = _child_dir(gcti_parent)
    if gcti_base is not None:
        yara_dir = gcti_base / "YARA"
        if not yara_dir.is_dir():
            yara_dir = gcti_base
        for p in _rule_files(yara_dir):
            rel = p.relative_to(yara_dir)
            fam = rel.parts[0] if len(rel.parts) > 1 else p.stem
            _add_rule(groups, f"GCTI.{fam}", "GCTI", p, f"YARA/{rel.as_posix()}")
    # CitizenLab
    cl_parent = rules_root / "citizenlab"
    cl_base = _child_dir(cl_parent)
    if cl_base is not None:
        fam_dir = next(iter(cl_base.rglob("malware-families")), None)
        if fam_dir is not None and fam_dir.is_dir():
            for p in sorted(fam_dir.glob("*.yara")):
                _add_rule(groups, f"CitizenLab.{p.stem}", "CitizenLab", p,
                          p.relative_to(cl_base).as_posix())
    # ESET
    eset_parent = rules_root / "eset"
    eset_base = _child_dir(eset_parent)
    if eset_base is not None:
        for p in _rule_files(eset_base):
            rel = p.relative_to(eset_base)
            if len(rel.parts) < 2:
                continue
            fam = rel.parts[0]
            _add_rule(groups, f"ESET.{fam}", "ESET", p, rel.as_posix())
    # Sivolko（跳过 cloud / utils）
    siv_parent = rules_root / "sivolko"
    siv_base = _child_dir(siv_parent)
    if siv_base is not None:
        for p in _rule_files(siv_base):
            rel = p.relative_to(siv_base)
            if rel.parts and rel.parts[0] in ("cloud", "utils", "exploits", "packers"):
                continue
            fam = "Sivolko." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "Sivolko", p, rel.as_posix())
    # SignatureBase（仅选家族/APT/犯罪软件/间谍软件目录，跳过通用启发式）
    sb_parent = rules_root / "signaturebase"
    sb_base = _child_dir(sb_parent)
    if sb_base is not None:
        yara_dir = sb_base / "yara"
        if yara_dir.is_dir():
            for p in _rule_files(yara_dir):
                pref = p.stem.split("_")[0].lower()
                low = p.stem.lower()
                if p.name.lower() not in SIGNATUREBASE_EXTRA_FILES:
                    if pref == "gen":
                        if low not in SIGNATUREBASE_EXTRA_GEN:
                            continue
                    elif pref not in SIGNATUREBASE_PREFIXES:
                        continue
                    if any(part in low for part in SIGNATUREBASE_SKIP_PARTS):
                        continue
                fam = "SignatureBase." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "SignatureBase", p, p.name)
    # Bartblaze（MIT）：只取 APT / crimeware / ransomware 家族规则，跳过 generic / hacktools
    bb_parent = rules_root / "bartblaze"
    bb_base = _child_dir(bb_parent)
    if bb_base is not None:
        rules_dir = bb_base / "rules"
        if rules_dir.is_dir():
            for p in _rule_files(rules_dir):
                rel = p.relative_to(rules_dir)
                if not rel.parts or rel.parts[0] not in ("APT", "crimeware", "ransomware"):
                    continue
                fam = "Bartblaze." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "Bartblaze", p, f"rules/{rel.as_posix()}")
    # Intezer（MIT）：根目录每个规则文件对应一个家族/APT 组
    in_parent = rules_root / "intezer"
    in_base = _child_dir(in_parent)
    if in_base is not None:
        for p in _rule_files(in_base):
            rel = p.relative_to(in_base)
            fam = "Intezer." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "Intezer", p, rel.as_posix())
    # ReversingLabs（MIT）：按家族分目录，排除证书/潜在 unwanted/漏洞检测规则
    rl_parent = rules_root / "reversinglabs"
    rl_base = _repo_base(rl_parent)
    if rl_base is not None:
        yara_dir = rl_base / "yara"
        if yara_dir.is_dir():
            for p in _rule_files(yara_dir):
                rel = p.relative_to(yara_dir)
                top = rel.parts[0] if len(rel.parts) > 1 else ""
                if top in ("certificate", "pua", "exploit"):
                    continue
                fam = "ReversingLabs." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "ReversingLabs", p, f"yara/{rel.as_posix()}")
    # Trellix Advanced Threat Research（Apache-2.0）：APT/恶意软件/勒索/窃密/挖矿
    tr_parent = rules_root / "trellix_atr"
    tr_base = _repo_base(tr_parent)
    if tr_base is not None:
        for p in _rule_files(tr_base):
            rel = p.relative_to(tr_base)
            if not rel.parts or rel.parts[0] not in ("APT", "malware", "miners", "ransomware", "stealer"):
                continue
            fam = "Trellix." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "Trellix", p, rel.as_posix())
    # GoDaddy（MIT）：仅根目录家族规则；跳过模板/示例/测试与通用目录
    gd_parent = rules_root / "godaddy"
    gd_base = _repo_base(gd_parent)
    if gd_base is not None:
        skip_gd = {"master", "template", "example", "scrtest"}
        for p in sorted(gd_base.iterdir()):
            if not p.is_file() or p.suffix.lower() not in (".yar", ".yara"):
                continue
            if p.stem.lower() in skip_gd:
                continue
            fam = "GoDaddy." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "GoDaddy", p, p.name)
    # Tenable（BSD-3-Clause）：仅恶意软件与具名 webshell 家族，跳过通用规则
    tn_parent = rules_root / "tenable"
    tn_base = _repo_base(tn_parent)
    if tn_base is not None:
        for sub in ("malware", "webshells"):
            d = tn_base / sub
            if not d.is_dir():
                continue
            for p in _rule_files(d):
                if sub == "webshells" and p.stem.lower() in ("generic_jsp", "obfuscated_php"):
                    continue
                fam = "Tenable." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "Tenable", p, f"{sub}/{p.name}")
    # Stairwell（MIT）：仅具名家族 whispergate 目录；跳过字符串变异方法学样本规则
    sw_parent = rules_root / "stairwell"
    sw_base = _repo_base(sw_parent)
    if sw_base is not None:
        d = sw_base / "whispergate"
        if d.is_dir():
            for p in _rule_files(d):
                fam = "Stairwell." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "Stairwell", p, f"whispergate/{p.name}")
    # InQuest（MIT）：只取根目录具名恶意家族 .rule；文档/漏洞/启发式规则不纳入
    iq_parent = rules_root / "inquest"
    iq_base = _repo_base(iq_parent)
    if iq_base is not None:
        for p in sorted(iq_base.glob("*.rule")):
            if p.stem.lower() not in ("agenttesla", "clamav_emotet_string_aggregrate"):
                continue
            fam = "InQuest." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "InQuest", p, p.name)
    # 100DaysofYARA 2024（MIT）：只取名称为 MAL_/APT_/CRIME_/SI_APT_/SI_MAL_ 的家族/APT 规则
    dy_parent = rules_root / "100days2024"
    dy_base = _repo_base(dy_parent)
    if dy_base is not None:
        for p in _rule_files(dy_base):
            name = p.stem.lower()
            if not name.startswith(("mal_", "apt_", "crime_", "si_apt_", "si_mal_")):
                continue
            if name == "mal_debug_str" or "generic" in name:
                continue
            fam = "100DaysYARA." + re.sub(r"[-_]+", ".", p.stem)
            rel = p.relative_to(dy_base)
            _add_rule(groups, fam, "100DaysYARA", p, rel.as_posix())
    # Brandefense（CC BY 4.0）：文本文件中内嵌的具名家族 YARA 段
    bf_parent = rules_root / "brandefense"
    bf_base = _repo_base(bf_parent)
    if bf_base is not None:
        for p in sorted(bf_base.iterdir()):
            if not p.is_file() or p.name.lower() in ("readme.md", "license"):
                continue
            if p.suffix.lower() in (".md", ".png", ".jpg", ".pdf"):
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if not re.search(r"(?is)\bstrings\s*:.*?\bcondition\s*:", text):
                continue
            clean = re.sub(r"[^A-Za-z0-9]+", ".", p.stem).strip(".")
            if not clean:
                continue
            fam = "Brandefense." + clean
            _add_rule(groups, fam, "Brandefense", p, p.name)
    # Mandiant（BSD-2-Clause）：仅 production/yara 生产规则，按家族目录聚合同家族多条规则
    md_parent = rules_root / "mandiant_rtc"
    md_base = _repo_base(md_parent)
    if md_base is not None:
        rules_dir = md_base / "rules"
        if rules_dir.is_dir():
            for p in _rule_files(rules_dir):
                rel = p.relative_to(rules_dir)
                if len(rel.parts) < 4 or rel.parts[1] != "production" or rel.parts[2] != "yara":
                    continue
                fam = "Mandiant." + re.sub(r"[-_]+", ".", rel.parts[0])
                _add_rule(groups, fam, "Mandiant", p, rel.as_posix())
    # Airbnb binaryalert（Apache-2.0）：仅 public/malware，按家族合并 moonlightmaze / whitebear 多条规则
    ab_parent = rules_root / "airbnb_binaryalert"
    ab_base = _repo_base(ab_parent)
    if ab_base is not None:
        mal_dir = ab_base / "rules" / "public" / "malware"
        if mal_dir.is_dir():
            for p in _rule_files(mal_dir):
                core = re.sub(r"^malware_(?:macos|multi|windows)_", "", p.stem, flags=re.I)
                low = core.lower()
                if "moonlightmaze" in low:
                    key = "moonlightmaze"
                elif "whitebear" in low:
                    key = "apt_whitebear"
                else:
                    key = re.sub(r"[-_]+", ".", core)
                fam = "Airbnb." + key
                rel = p.relative_to(mal_dir)
                _add_rule(groups, fam, "Airbnb", p, rel.as_posix())
    # 100DaysofYARA 2025（MIT）：MAL_/APT_ 前缀以及明确具名家族文件
    dy25_parent = rules_root / "100days2025"
    dy25_base = _repo_base(dy25_parent)
    if dy25_base is not None:
        allow25 = {
            "day0_toxiceyerat", "day1_cruloader", "info_3am_ransom", "root_suterusu",
            "agenda_ransomware", "day_20_qbit_stealer", "day_53_coyote_banking_trojan",
            "cl0p_moveit_webshell_cve_2023_34362", "webc2_greencat_malware",
        }
        for p in _rule_files(dy25_base):
            name = p.stem.lower()
            if not (name.startswith(("mal_", "apt_")) or name in allow25):
                continue
            fam = "100DaysYARA2025." + re.sub(r"[-_]+", ".", p.stem)
            rel = p.relative_to(dy25_base)
            _add_rule(groups, fam, "100DaysYARA2025", p, rel.as_posix())
    # Telekom Security（icedid 子目录 MIT）：仅具名 IcedID 规则
    tk_parent = rules_root / "telekom_icedid"
    tk_base = _repo_base(tk_parent)
    if tk_base is not None:
        p = tk_base / "icedid" / "icedid_20210507.yar"
        if p.is_file():
            _add_rule(groups, "Telekom.icedid", "Telekom", p, "icedid/icedid_20210507.yar")
    # Marjoriefort fresh-yara-rules（BSD-3-Clause）：仅取 meta.famille 明确为非 unknown 的规则，
    # 按 famille 聚合多条（含 ForgeAuto 样本派生规则），跳过 Sample_Unique/Unknown/无 famille 规则。
    fr_parent = rules_root / "fresh_yara"
    fr_base = _repo_base(fr_parent)
    if fr_base is not None:
        fr_rules = fr_base / "rules"
        if fr_rules.is_dir():
            for p in _rule_files(fr_rules):
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                m = re.search(r'(?im)^\s*famille\s*=\s*"([^"]+)"', text)
                if not m:
                    continue
                fam_name = m.group(1).strip()
                skip_names = ORIGIN_SKIP_FAMILIES.get("Marjoriefort", set())
                if not fam_name or fam_name.lower() in ("unknown", "generic") or fam_name.lower() in skip_names:
                    continue
                clean = re.sub(r"[^A-Za-z0-9]+", ".", fam_name).strip(".")
                if not clean:
                    continue
                fam = "Marjoriefort." + clean
                _add_rule(groups, fam, "Marjoriefort", p, p.relative_to(fr_base).as_posix())
    # jeFF0Falltrades YARA-Signatures（DRL 1.1）：APT 与具名恶意家族规则，跳过通用 Behavioral 规则
    jf_parent = rules_root / "jeff_yara"
    jf_base = _repo_base(jf_parent)
    if jf_base is not None:
        for sub in ("APT", "Broadbased"):
            d = jf_base / sub
            if not d.is_dir():
                continue
            for p in _rule_files(d):
                fam = "jeFF0Falltrades." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "jeFF0Falltrades", p, f"{sub}/{p.name}")
    # Ditekshen detection（BSD-2-Clause）：只取 malware.yar 中逐条具名恶意家族规则，
    # 跳过证书/工具/RMM/可疑指标等 hunting 规则文件。
    dt_parent = rules_root / "ditekshen"
    dt_base = _repo_base(dt_parent)
    if dt_base is not None:
        dt_file = dt_base / "yara" / "malware.yar"
        if dt_file.is_file():
            try:
                dt_text = dt_file.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                dt_text = ""
            for rule_name, block in _iter_rule_blocks(dt_text):
                if "generic" in rule_name.lower():
                    continue
                clean_name = re.sub(r"^MALWARE_", "", rule_name)
                fam = "Ditekshen." + re.sub(r"[-_]+", ".", clean_name)
                _add_rule_text(groups, fam, "Ditekshen", block, "yara/malware.yar")
    # f0wl yara_rules（MIT）：具名恶意家族规则；跳过通用 ESXi 命令与 UAC 技术规则
    fw_parent = rules_root / "f0wl_yara"
    fw_base = _repo_base(fw_parent)
    if fw_base is not None:
        for p in _rule_files(fw_base):
            rel = p.relative_to(fw_base).as_posix()
            if p.stem.lower() in ("esxi_commands_ransomware", "icmluautil_uacme_m41"):
                continue
            fam = "f0wl." + re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, fam, "f0wl", p, rel)
    # jipegit yara-rules-public（CC BY 4.0）：只取 Banker / RAT 具名家族，跳过文档/加壳器通用规则
    jp_parent = rules_root / "jipegit"
    jp_base = _repo_base(jp_parent)
    if jp_base is not None:
        for sub in ("Banker", "RAT"):
            d = jp_base / sub
            if not d.is_dir():
                continue
            for p in _rule_files(d):
                fam = "jipegit." + re.sub(r"[-_]+", ".", p.stem)
                _add_rule(groups, fam, "jipegit", p, f"{sub}/{p.name}")
    # Volexity threat-intel（BSD-2-Clause）：逐条取 apt_/malware_ 具名家族与 APT 规则，
    # 跳过 webshell/exploit/susp/hacktool/informational 等通用或狩猎规则。
    vl_parent = rules_root / "volexity"
    vl_base = _repo_base(vl_parent)
    if vl_base is not None:
        for p in _rule_files(vl_base):
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            rel = p.relative_to(vl_base).as_posix()
            for rule_name, block in _iter_rule_blocks(text):
                low = rule_name.lower()
                if not low.startswith(("apt_", "malware_")):
                    continue
                if low.startswith(("apt_webshell_", "apt_exploit_")):
                    continue
                clean_name = re.sub(r"^(?:apt_malware_|apt_|malware_)", "", rule_name)
                fam = "Volexity." + re.sub(r"[-_]+", ".", clean_name)
                _add_rule_text(groups, fam, "Volexity", block, rel)
    # Rapid7-Labs（MIT）：只取 Yara 根目录的具名恶意家族规则；100DaysOfYara_2024 子目录
    # 已由 100DaysYARA 来源覆盖不重复导入；跳过 ClickFix 网页/脚本规则。
    r7_parent = rules_root / "rapid7_labs"
    r7_base = _repo_base(r7_parent)
    if r7_base is not None:
        yara_dir = r7_base / "Yara"
        if yara_dir.is_dir():
            for p in sorted(yara_dir.iterdir()):
                if not p.is_file() or p.suffix.lower() not in (".yar", ".yara"):
                    continue
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                for rule_name, block in _iter_rule_blocks(text):
                    low = rule_name.lower()
                    if low.startswith(("clickfix_", "hunt_")):
                        continue
                    if low.startswith("webworm_ntmonitor"):
                        fam = "Rapid7.Webworm.NtMonitor"
                    else:
                        fam = "Rapid7." + re.sub(r"[-_]+", ".", rule_name)
                    _add_rule_text(groups, fam, "Rapid7", block, f"Yara/{p.name}")
    # CyberDefenses CDI_yara（MIT）：3 条具名 dropper / trojan / webshell 规则
    cd_parent = rules_root / "cyberdefenses_cdi"
    cd_base = _repo_base(cd_parent)
    if cd_base is not None:
        for p in _rule_files(cd_base):
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            rel = p.relative_to(cd_base).as_posix()
            for rule_name, block in _iter_rule_blocks(text):
                fam = "CyberDefenses." + re.sub(r"[-_]+", ".", rule_name)
                _add_rule_text(groups, fam, "CyberDefenses", block, rel)
    # Operation Epic Fury（README 声明 MIT）：3 条 2026 伊朗关联 APT 具名规则
    ef_parent = rules_root / "epic_fury"
    ef_base = _repo_base(ef_parent)
    if ef_base is not None:
        yara_dir = ef_base / "yara"
        if yara_dir.is_dir():
            for p in _rule_files(yara_dir):
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                for rule_name, block in _iter_rule_blocks(text):
                    fam = "EpicFury." + re.sub(r"[-_]+", ".", rule_name)
                    _add_rule_text(groups, fam, "EpicFury", block, f"yara/{p.name}")
    # Saluca Labs borrowed-trust-detections（Apache-2.0）：按三个 2026 活动聚合成
    # BoryptGrab / FDMTP / LummaVPN 家族，跳过纯哈希、C2 域名与网页投递规则。
    sl_parent = rules_root / "saluca_labs"
    sl_base = _repo_base(sl_parent)
    if sl_base is not None:
        yp = sl_base / "detections" / "yara" / "borrowed-trust.yar"
        if yp.is_file():
            try:
                text = yp.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                low = rule_name.lower()
                if "known_hashes" in low or "delivery_page" in low or "c2_domains" in low:
                    continue
                if rule_name.startswith("BoryptGrab_"):
                    fam = "Saluca.BoryptGrab"
                elif rule_name.startswith("QuickFox_"):
                    fam = "Saluca.FDMTP"
                elif rule_name.startswith("LummaVPN_"):
                    fam = "Saluca.LummaVPN"
                else:
                    continue
                _add_rule_text(groups, fam, "Saluca", block, "detections/yara/borrowed-trust.yar")
    # k3rnelcallz yara-rules（MIT）：只取 linux/ 与 win/ 下的具名家族规则；
    # office/scripts 目录多为通用文档/脚本检测器或短通用串，跳过以免稀释 DNA 证据。
    k3_parent = rules_root / "k3rnelcallz"
    k3_base = _repo_base(k3_parent)
    if k3_base is not None:
        for sub in ("linux", "win"):
            d = k3_base / sub
            if not d.is_dir():
                continue
            for p in _rule_files(d):
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                rel = f"{sub}/{p.name}"
                for rule_name, block in _iter_rule_blocks(text):
                    fam = "k3rnelcallz." + re.sub(r"[-_]+", ".", p.stem)
                    _add_rule_text(groups, fam, "k3rnelcallz", block, rel)
    # Dragon ThreatResearchHQ（MIT）：按目录聚合为 APT / 恶意家族 / C2 / 勒索家族，
    # 跳过 Detection-Rules 下的通用 Office/XOR 检测器。
    dg_parent = rules_root / "dragon_threat"
    dg_base = _repo_base(dg_parent)
    if dg_base is not None:
        for p in _rule_files(dg_base):
            rel = p.relative_to(dg_base).as_posix()
            if rel.startswith("Detection-Rules/"):
                continue
            parts = [x for x in rel.split("/")[:-1] if x.lower() not in ("yara", "yar")]
            if not parts:
                continue
            fam = "Dragon." + re.sub(r"[-_]+", ".", ".".join(parts))
            fam = re.sub(r"[^A-Za-z0-9.]+", ".", fam).strip(".")
            _add_rule(groups, fam, "Dragon", p, rel)
    # blade391off YARA-rules（MIT）：按杀软分类目录/家族归并；Stealers 与 Ransomware
    # 子目录下同一家族的 Deep/Production/Triage 规则合并为一个家族，其余保留文件级家族名。
    bl_parent = rules_root / "blade391off"
    bl_base = _repo_base(bl_parent)
    if bl_base is not None:
        for p in _rule_files(bl_base):
            if p.name.lower() == "index.yar":
                continue
            rel = p.relative_to(bl_base).as_posix()
            parts = rel.split("/")[:-1]
            stem = p.stem
            stem_l = stem.lower()
            if (parts and parts[0] == "Generic") or stem_l in (
                "default_trojan", "generic_loader", "generic_malware", "ransomware_gen",
            ):
                continue
            if stem.upper().startswith("CVE-"):
                stem = stem[4:]
                stem_l = stem.lower()
            if parts and parts[0] in ("Stealers", "Ransomware") and len(parts) >= 2:
                last_l = parts[-1].lower()
                if stem_l in ("deep", "production", "triage") or last_l in stem_l:
                    fam_parts = parts
                else:
                    fam_parts = parts + [stem]
            else:
                fam_parts = parts + [stem]
            fam = "Blade." + re.sub(r"[^A-Za-z0-9.]+", ".", ".".join(fam_parts)).strip(".")
            _add_rule(groups, fam, "Blade", p, rel)
    # albertzsigovits/malware-yara（MIT）：仅 malware/ 下具名 Windows 恶意家族，
    # 通用网络串/杀软指纹/纯哈希规则不纳入 DNA 种子。
    az_base = _repo_base(rules_root / "albertzsigovits")
    az_dir = (az_base / "malware") if az_base is not None else None
    if az_dir is not None and az_dir.is_dir():
        for p in _rule_files(az_dir):
            fam_name = ALBERTZ_FAMILIES.get(p.stem.lower())
            if not fam_name:
                continue
            _add_rule(groups, f"AlbertZ.{fam_name}", "AlbertZ", p,
                      p.relative_to(az_base).as_posix())
    # google/threat-team（Apache-2.0）：Google TAG / GTIG / Mandiant 的具名 APT 与
    # 恶意软件家族规则；按规则名映射家族，跳过无法归属到家族的规则。
    gt_base = _repo_base(rules_root / "google_threat")
    if gt_base is not None:
        for p in _rule_files(gt_base):
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            rel = p.relative_to(gt_base).as_posix()
            for rule_name, block in _iter_rule_blocks(text):
                low = rule_name.lower()
                if "spica" in low:
                    fam = "SPICA"
                elif "lostkeys" in low:
                    fam = "LOSTKEYS"
                elif "toughprogress" in low:
                    fam = "TOUGHPROGRESS"
                elif "plusdrop" in low:
                    fam = "PLUSDROP"
                elif "brickstorm" in low:
                    fam = "BRICKSTORM"
                elif "goldvein" in low:
                    fam = "GOLDVEIN"
                elif "sagegift" in low:
                    fam = "SAGEGIFT"
                elif "sageleaf" in low:
                    fam = "SAGELEAF"
                elif "sagewave" in low:
                    fam = "SAGEWAVE"
                else:
                    continue
                _add_rule_text(groups, f"GoogleThreat.{fam}", "GoogleThreat", block, rel)
    # Zscaler ThreatLabz IOCs（MIT）：仅 ares / bruteratel / dreambus 三个具名
    # 恶意工具/家族目录，其余 IOC 文件（哈希/域名/YARA 之外内容）自动忽略。
    tl_base = _repo_base(rules_root / "threatlabz")
    if tl_base is not None:
        for p in _rule_files(tl_base):
            rel = p.relative_to(tl_base).as_posix()
            rel_low = rel.lower()
            fam_name = next((fam for d, fam in THREATLABZ_FAMILIES.items()
                             if f"/{d}/" in f"/{rel_low}/" or rel_low.startswith(d + "/")), None)
            if not fam_name:
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for rule_name, block in _iter_rule_blocks(text):
                _add_rule_text(groups, f"ThreatLabz.{fam_name}", "ThreatLabz", block, rel)
    # HoneypotFind（MIT）：仅按规则名白名单聚合具名 Linux/IoT 家族；
    # 其余泛化脚本/探测规则与片段不足 4 的家族（如 HiroshimaMirai）跳过。
    hp_parent = rules_root / "honeypotfind"
    hp_base = _repo_base(hp_parent)
    if hp_base is not None:
        hp_yara = hp_base / "yara"
        if hp_yara.is_dir():
            for p in _rule_files(hp_yara):
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                rel = p.relative_to(hp_base).as_posix()
                for rule_name, block in _iter_rule_blocks(text):
                    fam_name = HONEYPOTFIND_FAMILIES.get(rule_name)
                    if not fam_name:
                        continue
                    _add_rule_text(groups, f"HoneypotFind.{fam_name}", "HoneypotFind", block, rel)
    # BlueHammerFix（MIT）：仅收录精确 PoC 规则 BlueHammer_Exact（4 条高特异性字面量）；
    # 3 条 Variant 规则依赖通用 Windows API/注册表名或不足 4 片段，跳过。
    bh_parent = rules_root / "bluehammer"
    bh_base = _repo_base(bh_parent)
    if bh_base is not None:
        bh_yara = bh_base / "detection_rules" / "yara" / "bluehammer.yar"
        if bh_yara.is_file():
            try:
                text = bh_yara.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            rel = bh_yara.relative_to(bh_base).as_posix()
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name == "BlueHammer_Exact":
                    _add_rule_text(groups, "BlueHammer.DefenderLPE", "BlueHammer", block, rel)
    # HyperHives macOS Rust 窃密木马分析仓库（MIT）：仅收录明确标识 HyperHives 的
    # C2 与投递协议规则；纯哈希与通用 Cargo 构建路径弱规则跳过。
    hh_parent = rules_root / "hyperhives"
    hh_base = _repo_base(hh_parent)
    if hh_base is not None:
        hh_yara = hh_base / "yara_rules.yar"
        if hh_yara.is_file():
            try:
                text = hh_yara.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name not in (
                    "HyperHives_Config_C2_And_Sentry_Strings",
                    "HyperHives_Delivery_And_Protocol_Strings",
                ):
                    continue
                _add_rule_text(groups, "HyperHives.macOS", "HyperHives", block, "yara_rules.yar")
    # JPCERT/CC jpcert-yara（BSD-3-Clause）：APT 目录按组织聚合；other/ 只取
    # 明确具名恶意软件/Webshell 家族，跳过通用工具、漏洞利用与混合检测器。
    jc_parent = rules_root / "jpcert_yara"
    jc_base = _repo_base(jc_parent)
    if jc_base is not None:
        for p in _rule_files(jc_base):
            rel = p.relative_to(jc_base).as_posix()
            parts = rel.split("/")
            if len(parts) >= 2 and parts[0].lower() in JPCERT_APT_DIRS:
                fam_name = JPCERT_APT_DIRS[parts[0].lower()]
            elif len(parts) == 2 and parts[0].lower() == "other" and p.stem.lower() in JPCERT_FAMILIES:
                fam_name = JPCERT_FAMILIES[p.stem.lower()]
            else:
                continue
            _add_rule(groups, f"JPCERT.{fam_name}", "JPCERT", p, rel)
    # Shai-Hulud 2026 detection engineering（Apache-2.0）：仅两条高特异性样本规则聚合。
    sh_parent = rules_root / "shai_hulud"
    sh_base = _repo_base(sh_parent)
    if sh_base is not None:
        sh_yara = sh_base / "rules" / "yara" / "shai_hulud.yar"
        if sh_yara.is_file():
            try:
                text = sh_yara.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name in SHAIHULUD_RULES:
                    _add_rule_text(groups, "ShaiHulud.2026", "ShaiHulud", block, "rules/yara/shai_hulud.yar")
    # gemesa threat-detection-rules（Apache-2.0）：按家族目录聚合 Hancitor / Qilin / XLoader。
    gm_parent = rules_root / "gemesa_rules"
    gm_base = _repo_base(gm_parent)
    if gm_base is not None:
        for sub, fam_name in GEMESA_FAMILIES.items():
            d = gm_base / sub
            if not d.is_dir():
                continue
            for p in _rule_files(d):
                _add_rule(groups, f"Gemesa.{fam_name}", "Gemesa", p, p.relative_to(gm_base).as_posix())
    # ItsMalware rules（Apache-2.0）：仅收录 IcedID / Ursnif / XAgentOSX 三个具名家族文件。
    im_parent = rules_root / "itsmalware_rules"
    im_base = _repo_base(im_parent)
    if im_base is not None:
        for p in _rule_files(im_base):
            fam_name = ITSMALWARE_FAMILIES.get(p.name.lower())
            if not fam_name:
                continue
            _add_rule(groups, f"ItsMalware.{fam_name}", "ItsMalware", p, p.relative_to(im_base).as_posix())
    # Synacktiv rules（DRL 1.1）：仅收录 LinkPro 与 Suo5；跳过双用途隧道工具与弱规则。
    sy_parent = rules_root / "synacktiv_rules"
    sy_base = _repo_base(sy_parent)
    if sy_base is not None:
        for p in _rule_files(sy_base):
            rel = p.relative_to(sy_base).as_posix()
            fam_name = SYNACKTIV_FAMILIES.get(rel.lower())
            if not fam_name:
                continue
            _add_rule(groups, f"Synacktiv.{fam_name}", "Synacktiv", p, rel)
    # Threatray threat-research（DRL 1.1）：按报告聚合 VeilStealer 与 NemesIIS 核心规则。
    tr2_parent = rules_root / "threatray_rules"
    tr2_base = _repo_base(tr2_parent)
    if tr2_base is not None:
        tr2_map = {k.lower(): v for k, v in THREATRAY_FAMILIES.items()}
        for p in _rule_files(tr2_base):
            rel = p.relative_to(tr2_base).as_posix()
            spec = tr2_map.get(rel.lower())
            if not spec:
                continue
            fam_name, only_rules = spec
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if only_rules is None:
                _add_rule_text(groups, f"Threatray.{fam_name}", "Threatray", text, rel)
                continue
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name in only_rules:
                    _add_rule_text(groups, f"Threatray.{fam_name}", "Threatray", block, rel)
    # 100DaysofYARA 2026（MIT）：仅收录具名恶意家族/APT 的白名单规则文件，同家族合并。
    dy26_parent = rules_root / "daysof2026"
    dy26_base = _repo_base(dy26_parent)
    if dy26_base is not None:
        for p in _rule_files(dy26_base):
            rel = p.relative_to(dy26_base).as_posix()
            fam_name = DAYS2026_FAMILIES.get(rel.lower())
            if not fam_name:
                continue
            _add_rule(groups, f"100DaysYARA2026.{fam_name}", "100DaysYARA2026", p, rel)
    # InfoSecTR latest-yara-rules（BSD-2-Clause）：按 yar_* 目录聚合具名 APT/恶意家族规则。
    inf_parent = rules_root / "infosectr_latest"
    inf_base = _repo_base(inf_parent)
    if inf_base is not None:
        for p in _rule_files(inf_base):
            rel = p.relative_to(inf_base)
            if len(rel.parts) < 2 or not rel.parts[0].startswith("yar_"):
                continue
            fam_name = re.sub(r"[-_]+", ".", p.stem)
            _add_rule(groups, f"InfoSecTR.{fam_name}", "InfoSecTR", p, rel.as_posix())
    # Maracuya malware-memory-forensics（MIT）：仅收录 PipeMagic 与 RedLine 两个具名家族规则文件。
    mc_parent = rules_root / "maracuya_rules"
    mc_base = _repo_base(mc_parent)
    if mc_base is not None:
        for p in _rule_files(mc_base):
            fam_name = {"pipemagic": "PipeMagic", "redline_stealer": "RedLine"}.get(p.stem.lower())
            if not fam_name:
                continue
            _add_rule(groups, f"Maracuya.{fam_name}", "Maracuya", p, p.relative_to(mc_base).as_posix())
    # Pushpendra7055 Yara_Repo（MIT）：仅逐条收录 user_rules.yar 的具名 MAL_/Backdoor_/Bot_ 规则；
    # 跳过 HackTool/PUA/HKTL 双用途规则与 malpedia_win.yar 聚合快照（各规则上游许可不一）。
    pp_parent = rules_root / "pushpendra_yara"
    if pp_parent.is_dir():
        pp_yara = pp_parent / "user_rules.yar"
        if pp_yara.is_file():
            try:
                text = pp_yara.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            # 50k 白样本实测：该规则（上游自标 Draft）的 4 个通用 API 哈希/C 运行库
            # 字节片段命中 2 个良性 DLL，排除以免污染种子库。
            _pp_skip = {"MAL_Win32_Worm_RemovableDriveLauncher_0C3CB782"}
            for rule_name, block in _iter_rule_blocks(text):
                if not rule_name.upper().startswith(("MAL_", "BACKDOOR_", "BOT_")):
                    continue
                if rule_name in _pp_skip:
                    continue
                _add_rule_text(groups, f"Pushpendra.{rule_name}", "Pushpendra", block, "user_rules.yar")
    # Taogoldi/YARA（MIT）：按家族目录聚合；通用 packers/ 与未具名 chain C2 跳过。
    tg_parent = rules_root / "taogoldi_yara"
    tg_base = tg_parent if tg_parent.is_dir() else None
    if tg_base is not None:
        for p in _rule_files(tg_base):
            rel = p.relative_to(tg_base)
            parts = rel.parts
            if not parts:
                continue
            cat = parts[0].lower()
            if cat in ("assets", "packers"):
                continue
            stem = p.stem.lower()
            if len(parts) == 2:
                if cat == "ransomware":
                    fam_name = next(
                        (v for k, v in TAOGOLDI_RANSOM_FAMILIES.items() if stem.startswith(k)),
                        None,
                    )
                elif cat == "loaders":
                    if "fudcrypt" in stem:
                        fam_name = "FUDCrypt"
                    elif "vershadow" in stem:
                        fam_name = "Vershadow"
                    else:
                        fam_name = None
                else:
                    fam_name = None
                if not fam_name:
                    continue
            else:
                sub = parts[1].lower()
                if cat == "botnets" and sub == "chain_c2":
                    fam_name = next(
                        (v for k, v in TAOGOLDI_CHAIN_C2.items() if k in stem),
                        None,
                    )
                    if not fam_name:
                        continue
                elif sub == "fudcrypt":
                    fam_name = "FUDCrypt" if "fudcrypt" in stem else "Vershadow"
                else:
                    fam_name = TAOGOLDI_FAMILY_NAMES.get(
                        sub, sub.replace("_", " ").title().replace(" ", "")
                    )
            _add_rule(groups, f"Taogoldi.{fam_name}", "Taogoldi", p, rel.as_posix())
    # Aradbase-YARA（MIT）：按顶层家族目录聚合，Rootkit/RAT/SheetRAT 归为 SheetRAT。
    ar_parent = rules_root / "aradbase_yara"
    ar_base = ar_parent if ar_parent.is_dir() else None
    if ar_base is not None:
        for p in _rule_files(ar_base):
            rel = p.relative_to(ar_base)
            if not rel.parts:
                continue
            top = rel.parts[0].lower()
            low = rel.as_posix().lower()
            if "sheetrat" in low:
                fam_name = "SheetRAT"
            else:
                fam_name = ARADBASE_FAMILY_NAMES.get(top)
            if not fam_name:
                continue
            _add_rule(groups, f"Aradbase.{fam_name}", "Aradbase", p, rel.as_posix())
    # medTrigui/yara-rules（MIT）：Waveshaper V2 跨平台活动规则聚合为同一家族。
    mt_parent = rules_root / "medtrigui_rules"
    mt_base = mt_parent if mt_parent.is_dir() else None
    if mt_base is not None:
        for p in _rule_files(mt_base):
            rel = p.relative_to(mt_base)
            if "waveshaper" not in rel.as_posix().lower():
                continue
            _add_rule(groups, "MedTrigui.WaveshaperV2", "MedTrigui", p, rel.as_posix())
    # Dubfib/yara（CC BY 4.0）：仅具名 infostealer 家族目录。
    db_parent = rules_root / "dubfib_yara"
    db_base = db_parent if db_parent.is_dir() else None
    if db_base is not None:
        for p in _rule_files(db_base):
            rel = p.relative_to(db_base)
            low = rel.as_posix().lower()
            fam_name = next(
                (v for k, v in DUBFIB_FAMILY_NAMES.items() if f"/{k}/" in f"/{low}"),
                None,
            )
            if not fam_name:
                continue
            _add_rule(groups, f"Dubfib.{fam_name}", "Dubfib", p, rel.as_posix())
    # Deadbits/yara-rules（Unlicense）：只取 rules/ 下具名 APT/恶意家族规则；
    # 未具名 Go 勒索规则与其他通用规则不在映射表中，直接跳过。
    db_parent = rules_root / "deadbits_rules"
    db_base = _repo_base(db_parent)
    if db_base is not None:
        d = db_base / "rules"
        if d.is_dir():
            for p in sorted(d.glob("*.yara")):
                fam_name = DEADBITS_FAMILIES.get(p.name.lower())
                if not fam_name:
                    continue
                _add_rule(groups, f"Deadbits.{fam_name}", "Deadbits", p,
                          f"rules/{p.name}")
    # Tjnel/yara_repo（MIT）：ransomware/ 与 trojans/ 下具名规则逐文件映射。
    tj_parent = rules_root / "tjnel_repo"
    tj_base = _repo_base(tj_parent)
    if tj_base is not None:
        for p in _rule_files(tj_base):
            fam_name = TJNEL_FAMILIES.get(p.stem.lower())
            if not fam_name:
                continue
            _add_rule(groups, f"Tjnel.{fam_name}", "Tjnel", p,
                      p.relative_to(tj_base).as_posix())
    # w33ts/yara-rules（BSD-2-Clause）：仅取 Kworkerd Linux 僵尸网络规则；
    # goxlr.yar 含大量通用 Electron/Java/脚本运行时字符串且依赖 hash 条件，不纳入；
    # tests/fixtures 为测试夹具，跳过。
    w3_parent = rules_root / "w33ts_rules"
    w3_base = _repo_base(w3_parent)
    if w3_base is not None:
        kw = w3_base / "rules" / "kworkerd.yar"
        if kw.is_file():
            _add_rule(groups, "w33ts.Kworkerd", "w33ts", kw, "rules/kworkerd.yar")
    # PxlSecurity/threat-intelligence（CC BY 4.0）：Kylin 钓鱼套件规则族；
    # 目标是保存的网页/JS 内容而非 PE，字面量高度专有。
    px_parent = rules_root / "pxlsecurity_ti"
    px_base = _repo_base(px_parent)
    if px_base is not None:
        kp = px_base / "kylin-phishing-kit" / "rules" / "kylin_phishing_kit.yar"
        if kp.is_file():
            _add_rule(groups, "PxlSecurity.KylinPhishingKit", "PxlSecurity", kp,
                      "kylin-phishing-kit/rules/kylin_phishing_kit.yar")
    # Cristianzsh/malware-research（MIT）：仅 work/ 下具名家族规则；
    # 跳过 academic/ 研究脚本与样本派生工具。
    cr_parent = rules_root / "cristianzsh_research"
    cr_base = _repo_base(cr_parent)
    if cr_base is not None:
        work = cr_base / "work"
        if work.is_dir():
            for p in sorted(work.rglob("*.yar")):
                low = p.name.lower()
                if low.startswith("elpaco"):
                    fam_name = "Elpaco"
                elif "rekoobe" in low:
                    fam_name = "Rekoobe"
                elif low.startswith("ymir"):
                    fam_name = "Ymir"
                elif "avkiller" in low:
                    fam_name = "AVKiller"
                else:
                    continue
                _add_rule(groups, f"Cristianzsh.{fam_name}", "Cristianzsh", p,
                          p.relative_to(cr_base).as_posix())
    # ArtfulDodger10/lumma-stealer-campaign（MIT）：两条 Lumma 投递链的规则
    # 统一归入 LummaStealer 家族。
    ad_parent = rules_root / "artful_lumma"
    ad_base = _repo_base(ad_parent)
    if ad_base is not None:
        ydir = ad_base / "detections" / "yara"
        if ydir.is_dir():
            for p in sorted(ydir.glob("*.yar")):
                _add_rule(groups, "Artful.LummaStealer", "Artful", p,
                          f"detections/yara/{p.name}")
    # BlueTeamCoolTeam/detections（MIT）：仅取映射表中的具名活动/家族目录。
    bt_parent = rules_root / "blueteamcool_detections"
    bt_base = _repo_base(bt_parent)
    if bt_base is not None:
        cdir = bt_base / "campaigns"
        if cdir.is_dir():
            for p in _rule_files(cdir):
                rel = p.relative_to(cdir)
                if len(rel.parts) < 2:
                    continue
                fam_name = BLUETEAMCOOL_FAMILIES.get(rel.parts[0].lower())
                if not fam_name:
                    continue
                _add_rule(groups, f"BlueTeamCool.{fam_name}", "BlueTeamCool", p,
                          f"campaigns/{rel.as_posix()}")
    # christian-michoal/yara-rules（MIT）：Macfinger ClickFix 窃密活动规则族。
    ch_parent = rules_root / "christian_rules"
    ch_base = _repo_base(ch_parent)
    if ch_base is not None:
        p = ch_base / "rules" / "macos" / "macfinger-clickfix" / "macfinger_clickfix.yar"
        if p.is_file():
            _add_rule(groups, "Christian.Macfinger", "Christian", p,
                      p.relative_to(ch_base).as_posix())
    # kirkderp/yara（CC0-1.0）：仅取映射表中的具名家族目录。
    kd_parent = rules_root / "kirkderp_yara"
    kd_base = _repo_base(kd_parent)
    if kd_base is not None:
        for p in _rule_files(kd_base):
            rel = p.relative_to(kd_base)
            if len(rel.parts) < 2:
                continue
            fam_name = KIRKDERP_FAMILIES.get(rel.parts[0].lower())
            if not fam_name:
                continue
            _add_rule(groups, f"Kirkderp.{fam_name}", "Kirkderp", p, rel.as_posix())
    # z0mb13w4r/yara-rules（MIT）：仅取高专有度具名家族；bdvl 只取 rootkit 规则。
    zb_parent = rules_root / "zomb_rules"
    zb_base = _repo_base(zb_parent)
    if zb_base is not None:
        for rel, fam_name in ZOMB_FAMILIES.items():
            p = zb_base / rel
            if p.is_file():
                _add_rule(groups, f"Zomb.{fam_name}", "Zomb", p, rel)
        preload = zb_base / "tools" / "tools-preload.yara"
        if preload.is_file():
            text = preload.read_text(encoding="utf-8", errors="ignore")
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name == "PRELOAD_0001_bdvl":
                    _add_rule_text(groups, "Zomb.bdvl", "Zomb", block,
                                   "tools/tools-preload.yara")
    # eSentire/yara-rules（MIT）：Amatera 家族目录下多规则/多文件聚合。
    es_parent = rules_root / "esentire_rules"
    es_base = _repo_base(es_parent)
    if es_base is not None:
        am = es_base / "Yara-rules" / "Amatera"
        if am.is_dir():
            for p in _rule_files(am):
                _add_rule(groups, "ESentire.Amatera", "ESentire", p,
                          p.relative_to(es_base).as_posix())
    # cgsec-labs/nemesiis-kuaigominer-2026（规则 DRL 1.1）：按规则名归入两家族。
    nm_parent = rules_root / "nemesis_rules"
    nm_base = _repo_base(nm_parent)
    if nm_base is not None:
        p = nm_base / "yara" / "nemesiis_autohunt.yar"
        if p.is_file():
            text = p.read_text(encoding="utf-8", errors="ignore")
            for rule_name, block in _iter_rule_blocks(text):
                fam_name = NEMESIS_RULE_FAMILIES.get(rule_name)
                if fam_name:
                    _add_rule_text(groups, f"Nemesis.{fam_name}", "Nemesis", block,
                                   "yara/nemesiis_autohunt.yar")
    # meese-enterprises/yara-rules（BSD-3-Clause）：Spamfather 2FA 钓鱼套件。
    ms_parent = rules_root / "meese_rules"
    ms_base = _repo_base(ms_parent)
    if ms_base is not None:
        p = ms_base / "spamfather_2fa_office365_phishing.yar"
        if p.is_file():
            _add_rule(groups, "Meese.Spamfather", "Meese", p,
                      "spamfather_2fa_office365_phishing.yar")
    # struttonpigeon/cobaltstrike-yara（MIT）：仅聚合具名 CobaltStrike_* 规则，
    # 跳过通用 PowerShell/Shellcode/PE 模板与 index 辅助文件。
    st_parent = rules_root / "strutton_yara"
    st_base = _repo_base(st_parent)
    if st_base is not None:
        for p in _rule_files(st_base):
            text = p.read_text(encoding="utf-8", errors="ignore")
            rel_name = p.relative_to(st_base).as_posix()
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name.startswith("CobaltStrike_"):
                    _add_rule_text(groups, "Strutton.CobaltStrike", "Strutton",
                                   block, rel_name)
    # Wortez/ClickFix-NodeRAT（规则 DRL 1.1）：NodeRAT 组件规则聚合。
    cf_parent = rules_root / "clickfixnode_rules"
    cf_base = _repo_base(cf_parent)
    if cf_base is not None:
        p = cf_base / "clickfix_node_rat.yar"
        if p.is_file():
            text = p.read_text(encoding="utf-8", errors="ignore")
            for rule_name, block in _iter_rule_blocks(text):
                fam_name = CLICKFIXNODE_RULE_FAMILIES.get(rule_name)
                if fam_name:
                    _add_rule_text(groups, f"ClickFixNode.{fam_name}", "ClickFixNode",
                                   block, "clickfix_node_rat.yar")
    # boredchilada/cyfar-detections（Apache-2.0）：按规则名前缀归入具名家族，
    # 未命中的通用 Web/PHP/漏洞利用规则跳过。
    cy_parent = rules_root / "cyfar_detections"
    cy_base = _repo_base(cy_parent)
    if cy_base is not None:
        yara_dir = cy_base / "yara"
        if yara_dir.is_dir():
            for p in _rule_files(yara_dir):
                text = p.read_text(encoding="utf-8", errors="ignore")
                rel_name = p.relative_to(cy_base).as_posix()
                for rule_name, block in _iter_rule_blocks(text):
                    fam_name = next(
                        (name for name, markers in CYFAR_FAMILY_MARKERS.items()
                         if any(marker in rule_name for marker in markers)),
                        None,
                    )
                    if fam_name:
                        _add_rule_text(groups, f"Cyfar.{fam_name}", "Cyfar", block,
                                       rel_name)
    # RustyNoob-619/YARA（CC0-1.0）：仅取映射表中的具名 APT/恶意家族规则。
    rn_parent = rules_root / "rustynoob_yara"
    rn_base = _repo_base(rn_parent)
    if rn_base is not None:
        rules_dir = rn_base / "Rules"
        if rules_dir.is_dir():
            for p in _rule_files(rules_dir):
                fam_name = RUSTYNOOB_FAMILIES.get(p.name.lower())
                if not fam_name:
                    continue
                _add_rule(groups, f"RustyNoob.{fam_name}", "RustyNoob", p,
                          p.relative_to(rn_base).as_posix())
    # prettydeath/drainer-kit-signatures（MIT）：按规则名前缀聚合钱包窃取套件家族，
    # 跳过通用行为规则、狩猎规则、未归属集群与关联诈骗套件。
    dk_parent = rules_root / "drainer_kits"
    dk_base = _repo_base(dk_parent)
    if dk_base is not None:
        dk_dir = dk_base / "yara"
        if dk_dir.is_dir():
            for p in _rule_files(dk_dir):
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                rel = p.relative_to(dk_base).as_posix()
                for rule_name, block in _iter_rule_blocks(text):
                    fam_name = next(
                        (name for prefix, name in DRAINERKITS_RULE_PREFIXES.items()
                         if rule_name.startswith(prefix)),
                        None,
                    )
                    if not fam_name:
                        continue
                    _add_rule_text(groups, f"DrainerKits.{fam_name}", "DrainerKits", block, rel)
    # 1904caolam-tech/runner-bun-stealer-case-study（MIT）：Bun 独立编译 JS 窃密器/加载器
    # 的三条规则围绕同一 2026-12 Runner 活动，聚合为一个家族。
    br_parent = rules_root / "bunrunner_yara"
    br_base = _repo_base(br_parent)
    if br_base is not None:
        p = br_base / "yara" / "bun_runner_stealer.yar"
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name in (
                    "Bun_Standalone_JS_Stealer_Runner",
                    "Bun_Stealer_Telegram_DeadDrop",
                    "Runner_Stealer_C2_2026_12",
                ):
                    _add_rule_text(groups, "BunRunner.RunnerStealer", "BunRunner", block,
                                   "yara/bun_runner_stealer.yar")
    # rwillmann/crisp-worker-rig-investigation（CC BY 4.0）：WordPress 后门 toolkit
    # 的标记与解码器规则聚合为同一家族。
    cw_parent = rules_root / "crispworker_yara"
    cw_base = _repo_base(cw_parent)
    if cw_base is not None:
        p = cw_base / "detection" / "yara" / "crisp_worker_rig.yar"
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name.startswith("MAL_WP_Backdoor_CrispWorkerRig_"):
                    _add_rule_text(groups, "CrispWorkerRig.WPBackdoor", "CrispWorkerRig", block,
                                   "detection/yara/crisp_worker_rig.yar")
    # MCarraroDev/clickfix-etherhiding（MIT）：WordPress 隐藏插件与 WMIscpu 二阶段分家族；
    # clickfix_etherhiding_loader 仅含正则/base64 修饰串，不纳入。
    cfw_parent = rules_root / "clickfixwp_yara"
    cfw_base = _repo_base(cfw_parent)
    if cfw_base is not None:
        p = cfw_base / "regole.yar"
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                fam_name = CLICKFIXWP_RULE_FAMILIES.get(rule_name)
                if not fam_name:
                    continue
                _add_rule_text(groups, f"ClickFixWP.{fam_name}", "ClickFixWP", block, "regole.yar")
    # SZBM6666/silentnet-analysis（MIT）：仅取 SilentNet Zig 加载器与二阶段明文字符串规则；
    # 纯哈希、通用 XOR 狩猎与通用 EtherHiding 解析规则不纳入。
    sn_parent = rules_root / "silentnet_yara"
    sn_base = _repo_base(sn_parent)
    if sn_base is not None:
        p = sn_base / "yara" / "silentnet.yar"
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name in ("SilentNet_Zig_Loader", "SilentNet_Stage2_Plain_Strings"):
                    _add_rule_text(groups, "SilentNet.Trojan", "SilentNet", block, "yara/silentnet.yar")
    # isaacmaia26/fac-fatura-screenconnect（MIT）：仅取 FAC-FATURA 活动专用实例规则；
    # 通用 ScreenConnect 客户端/云中继配置规则会误伤合法远程支持软件，不纳入。
    ff_parent = rules_root / "facfatura_yara"
    ff_base = _repo_base(ff_parent)
    if ff_base is not None:
        p = ff_base / "yara" / "screenconnect_n3c7sj.yar"
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name == "MAL_ScreenConnect_FAC_FATURA_Instance_Dec26":
                    _add_rule_text(groups, "FACFatura.ScreenConnect", "FACFatura", block,
                                   "yara/screenconnect_n3c7sj.yar")
    # knd8128/it5101-tvbox-malware（MIT）：Android TV 盒子预装恶意组件按规则名分家族；
    # UPX 通用指纹、纯 ELF/DEX 类型闸门与开源 su 规则跳过。
    it_parent = rules_root / "it5101_yara"
    it_base = _repo_base(it_parent)
    if it_base is not None:
        for rel in ("yara/android_apks.yar", "yara/wsydev_native.yar"):
            p = it_base / rel
            if not p.is_file():
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for rule_name, block in _iter_rule_blocks(text):
                fam_name = IT5101_RULE_FAMILIES.get(rule_name)
                if not fam_name:
                    continue
                _add_rule_text(groups, f"IT5101.{fam_name}", "IT5101", block, rel)
    # Stefan-Krijt/Putty_Patrol（MIT）：PuTTY 投递器内嵌 PowerFun 反向 Shell 规则。
    pp_parent = rules_root / "puttypatrol_yara"
    pp_base = _repo_base(pp_parent)
    if pp_base is not None:
        p = pp_base / "IOCs" / "detect_malware.yar"
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name == "Malware_PuTTY_Dropper_PowerFun":
                    _add_rule_text(groups, "PuttyPatrol.PowerFun", "PuttyPatrol", block,
                                   "IOCs/detect_malware.yar")
    # ThreatFlux/ThreatFlux（MIT）：仅取 DDE Token Stealer 高专有度规则；
    # InnoSetup 伪装规则依赖标准 Inno Setup 安装器字符串，易误报合法安装包，不纳入。
    tf_parent = rules_root / "threatflux_yara"
    tf_base = _repo_base(tf_parent)
    if tf_base is not None:
        p = tf_base / "src" / "malware" / "executables" / "dde_token_stealer.yar"
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name == "DDE_Token_Stealer":
                    _add_rule_text(groups, "ThreatFlux.DDE", "ThreatFlux", block,
                                   "src/malware/executables/dde_token_stealer.yar")
    # vldslvpanteleev2003/yara-rules（CC0-1.0）：Python/.NET 多阶段 RAT；
    # $generic_* 是 Win32/AMSI/脚本宿主通用 API 与注册表键，导入前剔除，仅保留家族专有字面量。
    ba_parent = rules_root / "bitautopsy_yara"
    ba_base = _repo_base(ba_parent)
    if ba_base is not None:
        p = ba_base / "Python_NET_RAT_Multistage_Artifacts" / "Python_NET_RAT_Multistage_Artifacts.yar"
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            clean = "\n".join(
                line for line in text.splitlines()
                if not re.match(r"^\s*\$generic_\d+\s*=", line)
            )
            for rule_name, block in _iter_rule_blocks(clean):
                if rule_name == "Python_NET_RAT_Multistage_Artifacts":
                    _add_rule_text(groups, "BitAutopsy.PythonNetRAT", "BitAutopsy", block,
                                   p.relative_to(ba_base).as_posix())
    # c3rb3ru5d3d53c/signatures（Unlicense）：仅取 malware/ 下经背景过滤后仍达片段门槛的
    # RisePro 窃密家族；其他家族规则多为短通用指令/仅哈希条件，不纳入。
    c3_parent = rules_root / "c3rb_signatures"
    c3_base = _repo_base(c3_parent)
    if c3_base is not None:
        p = c3_base / "signatures" / "malware" / "risepro" / "risepro.yara-4.0.2.yara"
        if p.is_file():
            _add_rule(groups, "C3rb.RisePro", "C3rb", p,
                      "signatures/malware/risepro/risepro.yara-4.0.2.yara")
    # mustafaemre-re/detection-lab（MIT）：按 yara/ 下单文件单家族聚合；
    # 结构型/短字面量规则由 min-fragments 自然过滤。
    dl_parent = rules_root / "detectionlab_yara"
    dl_base = _repo_base(dl_parent)
    if dl_base is not None:
        dl_yara = dl_base / "yara"
        if dl_yara.is_dir():
            dl_families = {
                "bloatdrop": "BLOATDROP",
                "fakehello": "FAKEHELLO",
                "salat": "SALAT",
                "vssgit": "VSSGIT",
                "xortor": "XORTOR",
                "polydrop": "POLYDROP",
            }
            for p in _rule_files(dl_yara):
                fam_name = dl_families.get(p.stem.lower())
                if not fam_name:
                    continue
                _add_rule(groups, f"DetectionLab.{fam_name}", "DetectionLab", p,
                          p.relative_to(dl_base).as_posix())
    # raimurokko/macos-threat-tracking（检测规则 CC0）：仅取 2026-08 Cloudflare
    # ClickFix 活动规则；通用执行形状与样本哈希规则不纳入。
    rm_parent = rules_root / "raimurokko_yara"
    rm_base = _repo_base(rm_parent)
    if rm_base is not None:
        p = rm_base / "detection" / "yara" / "clickfix_campaign_2026_08_04.yar"
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                if rule_name == "ClickFix_Campaign_Cloudflare_2026_08":
                    _add_rule_text(
                        groups, "Raimurokko.ClickFixCloudflare2026", "Raimurokko",
                        block, p.relative_to(rm_base).as_posix(),
                    )
    # ivanimmanuel-dev/PackClient（MIT）：Core 与 Launcher 标记聚合为同一 RAT 家族。
    pc_parent = rules_root / "packclient_yara"
    pc_base = _repo_base(pc_parent)
    if pc_base is not None:
        pc_yara = pc_base / "detections" / "yara"
        if pc_yara.is_dir():
            for p in _rule_files(pc_yara):
                if p.stem.lower() not in ("packclient_core", "packclient_launcher"):
                    continue
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                rel = p.relative_to(pc_base).as_posix()
                for rule_name, block in _iter_rule_blocks(text):
                    if rule_name in (
                        "PackClient_Core_Marker_Constellation_2026",
                        "PackClient_Launcher_Marker_Constellation_2026",
                    ):
                        _add_rule_text(
                            groups, "PackClient.ModularRAT", "PackClient", block, rel,
                        )
    # tajapps/android-yara-rules（DRL 1.1）：仅取 rules/ 下具名 Android 家族目录，
    # 跳过 packs/ 合并包（避免同一规则重复贡献片段）与未映射/通用目录。
    ay_parent = rules_root / "android_yara"
    ay_base = _repo_base(ay_parent)
    if ay_base is not None:
        ay_rules = ay_base / "rules"
        if ay_rules.is_dir():
            for p in _rule_files(ay_rules):
                rel = p.relative_to(ay_rules)
                if not rel.parts:
                    continue
                fam_name = ANDROID_YARA_FAMILY_NAMES.get(rel.parts[0].lower())
                if not fam_name:
                    continue
                _add_rule(
                    groups, f"AndroidYara.{fam_name}", "AndroidYara", p,
                    f"rules/{rel.as_posix()}",
                )
    # StrangerealIntel/Orion（DRL 1.1）：按类别/平台/日期归一化聚合家族；
    # Tools/ 下的通用管理工具规则不纳入。
    orion_parent = rules_root / "orion_yara"
    orion_base = _repo_base(orion_parent)
    if orion_base is not None:
        for p in _rule_files(orion_base):
            rel = p.relative_to(orion_base)
            if not rel.parts or rel.parts[0].lower() in ORION_SKIP_DIRS:
                continue
            fam_name = _orion_family_name(p.stem)
            if not fam_name:
                continue
            _add_rule(groups, f"Orion.{fam_name}", "Orion", p, rel.as_posix())
    # Magonia-Research/detection-content（DRL 1.1）：仅取 linux-ransomware.yar
    # 中映射的具名勒索家族规则，按规则名分家族。
    mag_parent = rules_root / "magonia_content"
    mag_base = _repo_base(mag_parent)
    if mag_base is not None:
        mag_rule = mag_base / "yara" / "linux-ransomware.yar"
        if mag_rule.is_file():
            try:
                text = mag_rule.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                text = ""
            for rule_name, block in _iter_rule_blocks(text):
                fam_name = MAGONIA_RULE_FAMILIES.get(rule_name)
                if not fam_name:
                    continue
                _add_rule_text(
                    groups, f"Magonia.{fam_name}", "Magonia", block,
                    "yara/linux-ransomware.yar",
                )
    # nao-sec/yara_rules（MIT）：仅取 CotX/KeyBoy 远控家族规则，剔除与 OpenSSL/
    # zlib/通用命令行重合的字面量，避免误报正常工具。
    nao_parent = rules_root / "naosec_rules"
    nao_base = _repo_base(nao_parent)
    if nao_base is not None:
        cotx = nao_base / "Malware" / "cotx.yar"
        if cotx.is_file():
            _add_rule(
                groups, "NaoSec.CotX", "NaoSec", cotx, "Malware/cotx.yar",
                skip_literals=NAOSEC_COTX_SKIP_LITERALS,
            )
    # yankywilson/ghost-cring-defender-toolkit（MIT）：Cring/Ghost 勒索规则聚合；
    # 剔除 .NET 通用 RSA XML 包装串，保留模数/勒索信/邮箱/PDB/GUID 专有片段。
    gc_parent = rules_root / "ghostcring_toolkit"
    gc_base = _repo_base(gc_parent)
    if gc_base is not None:
        cring = gc_base / "detection" / "yara" / "cring.yar"
        if cring.is_file():
            _add_rule(
                groups, "GhostCring.Cring", "GhostCring", cring,
                "detection/yara/cring.yar", skip_literals=GHOSTCRING_SKIP_LITERALS,
            )
    # PwCUK-CTO/TheSAS2021-Red-Kelpie（Apache-2.0）：APT41 RedKelpie 加载器规则
    # 聚合为一个家族，剔除通用服务安装命令模板与 DInvoke 包装名；不采用启发式
    # ms13_098.yar（签名 DLL 高熵检测）。
    rk_parent = rules_root / "redkelpie_yara"
    rk_base = _repo_base(rk_parent)
    if rk_base is not None:
        rk_rule = rk_base / "yara" / "red_kelpie.yar"
        if rk_rule.is_file():
            _add_rule(
                groups, "PwC.RedKelpie", "PwCRedKelpie", rk_rule,
                "yara/red_kelpie.yar", skip_prefixes=PWCREDKELPIE_SKIP_PREFIXES,
            )
    # PwCUK-CTO/SANSCTISummit2021-xStart（Apache-2.0）：xStart 后门规则聚合。
    xs_parent = rules_root / "xstart_yara"
    xs_base = _repo_base(xs_parent)
    if xs_base is not None:
        xs_rule = xs_base / "yara" / "xstart.yar"
        if xs_rule.is_file():
            _add_rule(
                groups, "PwC.xStart", "PwCxStart", xs_rule, "yara/xstart.yar",
            )
    # iam-py-test/yara-rules（CC0-1.0）：仅取审计通过的 specific 具名家族规则。
    iam_parent = rules_root / "iam_py_test_rules"
    iam_base = _repo_base(iam_parent)
    if iam_base is not None:
        for rel_name, fam in IAM_PY_TEST_RULE_FILES.items():
            iam_rule = iam_base / rel_name
            if iam_rule.is_file():
                _add_rule(groups, fam, "IamPyTest", iam_rule, rel_name)
    # imp0rtp3/yara-rules（DRL 1.1）：仅取审计通过的两个具名家族规则。
    imp_parent = rules_root / "imp0rtp3_rules"
    imp_base = _repo_base(imp_parent)
    if imp_base is not None:
        for rel_name, fam in IMP0RTP3_RULE_FILES.items():
            imp_rule = imp_base / rel_name
            if not imp_rule.is_file():
                continue
            skip_prefixes = (
                IMP0RTP3_ACMI_SKIP_PREFIXES
                if fam == "Imp0rtp3.AcmiBotnet"
                else None
            )
            _add_rule(
                groups, fam, "Imp0rtp3", imp_rule, rel_name,
                skip_prefixes=skip_prefixes,
            )
    # ThreatDefence/agentic-attack-detections（MIT）：frameworks/ 下经审计的
    # AI 渗透/攻击代理框架按框架聚合；统一剔除跨家族通用 prompt/JSON/UA 片段。
    td_parent = rules_root / "threatdefence_frameworks"
    td_base = _repo_base(td_parent)
    if td_base is not None:
        fw_root = td_base / "frameworks"
        if fw_root.is_dir():
            for fw_dir in sorted(fw_root.iterdir()):
                if not fw_dir.is_dir():
                    continue
                if fw_dir.name not in THREATDEFENCE_FRAMEWORK_DIRS:
                    continue
                yara_dir = fw_dir / "yara"
                if not yara_dir.is_dir():
                    continue
                fam = _threatdefence_family_name(fw_dir.name)
                for rule_file in _rule_files(yara_dir):
                    rel_name = (
                        f"frameworks/{fw_dir.name}/yara/"
                        f"{rule_file.relative_to(yara_dir).as_posix()}"
                    )
                    _add_rule(
                        groups, fam, "ThreatDefence", rule_file, rel_name,
                        skip_prefixes=THREATDEFENCE_SKIP_PREFIXES,
                    )
    # cyberpascal1101/linux-malware-research（规则 CC0-1.0）：按目录聚合
    # MAL_ 具名家族规则；跳过 PUA/HUNT/SUSP 与 Tool 规则。
    cp_parent = rules_root / "cyberpascal_rules"
    cp_base = _repo_base(cp_parent)
    if cp_base is not None:
        for fam, dirnames in CYBERPASCAL_FAMILY_DIRS.items():
            for dirname in dirnames:
                dir_path = cp_base / dirname
                if not dir_path.is_dir():
                    continue
                for rule_file in sorted(dir_path.rglob("*.yar")):
                    try:
                        text = rule_file.read_text(encoding="utf-8", errors="ignore")
                    except Exception:
                        continue
                    for rule_name, block in _iter_rule_blocks(text):
                        if not rule_name.startswith("MAL_"):
                            continue
                        rel_name = rule_file.relative_to(cp_base).as_posix()
                        _add_rule_text(
                            groups, fam, "Cyberpascal1101", block, rel_name,
                        )
    # GitBilelx/katyusha-v32-writeup（CC-BY-4.0）：Katyusha v32 规则聚合。
    git_parent = rules_root / "katyusha_writeup"
    git_base = _repo_base(git_parent)
    if git_base is not None:
        kat_rule = git_base / "detection" / "katyusha_v32.yar"
        if kat_rule.is_file():
            _add_rule(
                groups, "GitBilelx.KatyushaV32", "GitBilelx", kat_rule,
                "detection/katyusha_v32.yar",
                skip_literals=KATYUSHA_SKIP_LITERALS,
            )
    # lingxueji587-bot/silverfox（Apache-2.0）：SilverFox/ValleyRAT 加载链聚合。
    ling_parent = rules_root / "lingxueji_silverfox"
    ling_base = _repo_base(ling_parent)
    if ling_base is not None:
        sf_rule = ling_base / "rules" / "yara" / "silverfox_chain.yar"
        if sf_rule.is_file():
            _add_rule(
                groups, "Lingxueji.SilverFox", "Lingxueji", sf_rule,
                "rules/yara/silverfox_chain.yar",
                skip_literals=SILVERFOX_SKIP_LITERALS,
            )
    # malgamy/yara_rules（DRL 1.1）：仅纳入达到 4 片段阈值的 Nokoyawa 勒索家族。
    mal_parent = rules_root / "malgamy_rules"
    mal_base = _repo_base(mal_parent)
    if mal_base is not None:
        noko = mal_base / "Nokoyawa.yara"
        if noko.is_file():
            _add_rule(
                groups, "Malgamy.Nokoyawa", "Malgamy", noko, "Nokoyawa.yara",
            )
    # 第 26 轮近期 MIT 许可来源：仅取逐文件审计通过的具名家族规则，
    # 对通用系统模板/报错/base64 PE 头与通用方法名做精确剔除。
    nightasylum_parent = rules_root / "nightasylum_hacktools"
    nightasylum_base = _repo_base(nightasylum_parent)
    if nightasylum_base is not None:
        for rel_name, fam in NIGHTASYLUM_RULE_FILES.items():
            rule_file = nightasylum_base / rel_name
            if not rule_file.is_file():
                continue
            skip_literals = None
            skip_prefixes = None
            if fam == "NightAsylum.Mimikatz":
                skip_literals = NIGHTASYLUM_MIMIKATZ_SKIP_LITERALS
                skip_prefixes = NIGHTASYLUM_MIMIKATZ_SKIP_PREFIXES
            _add_rule(
                groups, fam, "NightAsylum", rule_file, rel_name,
                skip_literals=skip_literals, skip_prefixes=skip_prefixes,
            )
    notalexei_parent = rules_root / "notalexei_samples"
    notalexei_base = _repo_base(notalexei_parent)
    if notalexei_base is not None:
        for rel_name, fam in NOTALEXEI_RULE_FILES.items():
            rule_file = notalexei_base / rel_name
            if not rule_file.is_file():
                continue
            skip_literals = (
                NOTALEXEI_POSEIDON_SKIP_LITERALS
                if fam == "NotAlexei.PoseidonDaemon"
                else None
            )
            _add_rule(
                groups, fam, "NotAlexei", rule_file, rel_name,
                skip_literals=skip_literals,
            )
    israel_parent = rules_root / "israeledeaghe_lab"
    israel_base = _repo_base(israel_parent)
    if israel_base is not None:
        for rel_name, fam in ISRAELEDEAGHE_RULE_FILES.items():
            rule_file = israel_base / rel_name
            if rule_file.is_file():
                _add_rule(
                    groups, fam, "Israeledeaghe", rule_file, rel_name,
                )
    bxzong_parent = rules_root / "bxzong_detection_rules"
    bxzong_base = _repo_base(bxzong_parent)
    if bxzong_base is not None:
        for rel_name, fam in BXZONG_RULE_FILES.items():
            rule_file = bxzong_base / rel_name
            if rule_file.is_file():
                _add_rule(
                    groups, fam, "Bxzong", rule_file, rel_name,
                )
    h4dh3s_parent = rules_root / "h4dh3s_xloader"
    h4dh3s_base = _repo_base(h4dh3s_parent)
    if h4dh3s_base is not None:
        for rel_name, fam in H4DH3S_RULE_FILES.items():
            rule_file = h4dh3s_base / rel_name
            if rule_file.is_file():
                _add_rule(
                    groups, fam, "H4dh3s", rule_file, rel_name,
                )
    return groups


def collect_background(white_root: Path, limit: int, seed: int) -> set[str]:
    files: list[Path] = []
    if not white_root.is_dir():
        return set()
    for dp, _dn, fn in os.walk(white_root):
        for name in fn:
            files.append(Path(dp) / name)
    files.sort()
    random.Random(seed).shuffle(files)
    bg: set[str] = set()
    for p in files[:limit]:
        try:
            bg.update(extract_dna_fragments(p.read_bytes()))
        except Exception:
            continue
    return bg


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules-root", required=True, help="解压后的在线 YARA 仓库根目录")
    ap.add_argument("--dna", default=str(dna_default_path()), help="目标 dna.json")
    ap.add_argument("--white", default=str(ROOT / "data/dataset/test/white"))
    ap.add_argument("--background", type=int, default=1300)
    ap.add_argument("--background-seed", type=int, default=7)
    ap.add_argument("--min-fragments", type=int, default=4)
    ap.add_argument("--cap", type=int, default=2048)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument(
        "--merge-seeds",
        action="store_true",
        help="增量合并：保留 rules_root 中未出现来源的旧种子家族（只下载新增来源时使用）",
    )
    args = ap.parse_args()

    started = time.perf_counter()
    rules_root = Path(args.rules_root)
    groups = collect_rule_groups(rules_root)
    t_rules = time.perf_counter()
    bg = collect_background(Path(args.white), args.background, args.background_seed)
    t_bg = time.perf_counter()
    print(f"规则家族 {len(groups)}，原始候选片段 {sum(len(g['tokens']) for g in groups.values())}，"
          f"规则解析 {t_rules - started:.1f}s，背景过滤 {len(bg)} 片段 {t_bg - t_rules:.1f}s")

    now = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())
    seed_families: dict[str, dict] = {}
    per_origin: dict[str, dict[str, int]] = defaultdict(lambda: {"families": 0, "fragments": 0})
    dropped = 0
    for fam, item in sorted(groups.items()):
        origin = item["origin"]
        kept = sorted(t for t in item["tokens"] if t not in bg)[: args.cap]
        min_required = max(args.min_fragments, int(ORIGIN_MIN_FRAGMENTS.get(origin, args.min_fragments)))
        if len(kept) < min_required:
            dropped += 1
            continue
        meta = SOURCE_META.get(origin, {})
        files = sorted(item["files"])
        authors = sorted(item["authors"])
        note = (
            f"在线公开 YARA 规则字面量 DNA 种子（{origin} / {meta.get('license', '')}；"
            f"{len(files)} 个规则文件，{len(kept)} 个片段；仅作家族关联证据）"
        )[:240]
        seed_families[fam] = {
            "note": note,
            "fragments": kept,
            "samples": [],
            "kind": "seed",
            "origin": origin,
            "source_url": meta.get("url", ""),
            "license": meta.get("license", ""),
            "license_url": meta.get("license_url", ""),
            "authors": authors[:20],
            "rule_files": files[:32],
            "created_at": now,
            "updated_at": now,
        }
        per_origin[origin]["families"] += 1
        per_origin[origin]["fragments"] += len(kept)

    for origin, row in sorted(per_origin.items()):
        print(f"  {origin}: 收录 {row['families']} 家族 / {row['fragments']} 片段")
    print(f"  >=4 个片段家族 {len(seed_families)}，因片段不足丢弃 {dropped}，"
          f"种子片段合计 {sum(len(v['fragments']) for v in seed_families.values())}")

    dna_path = Path(args.dna)
    raw: dict = {}
    if dna_path.is_file():
        raw = json.loads(dna_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raw = {}
    fams = raw.get("families") if isinstance(raw.get("families"), dict) else {}
    present_origins = {g["origin"] for g in groups.values()}
    if args.merge_seeds:
        kept_fams = {
            name: meta for name, meta in fams.items()
            if isinstance(meta, dict)
            and (meta.get("kind") != "seed" or meta.get("origin") not in present_origins)
        }
    else:
        kept_fams = {
            name: meta for name, meta in fams.items()
            if isinstance(meta, dict) and meta.get("kind") != "seed"
        }
    old_seed_replaced = [
        name for name, meta in fams.items()
        if isinstance(meta, dict) and meta.get("kind") == "seed" and name not in kept_fams
    ]
    old_seed_kept = [
        name for name, meta in fams.items()
        if isinstance(meta, dict) and meta.get("kind") == "seed" and name in kept_fams
    ]
    skipped_collision = 0
    for fam, meta in seed_families.items():
        if fam in kept_fams:
            skipped_collision += 1
            continue
        kept_fams[fam] = meta
    if args.merge_seeds:
        print(
            f"  合并模式：保留其他来源旧种子家族 {len(old_seed_kept)} 个；"
            f"替换当前来源旧种子 {len(old_seed_replaced)} 个；与既有家族重名跳过 {skipped_collision} 个"
        )
    elif old_seed_replaced:
        print(f"  替换旧在线种子家族 {len(old_seed_replaced)} 个；与本地家族重名跳过 {skipped_collision} 个")
    if args.dry_run:
        print("dry-run：未写入", dna_path)
        return 0
    raw["version"] = 1
    raw["updated_at"] = now
    raw["generator"] = "tools/import_online_yara_dna.py"
    raw["families"] = dict(sorted(kept_fams.items(), key=lambda kv: kv[0].lower()))
    raw.setdefault("removed_builtin", [])
    policy = raw.get("policy") if isinstance(raw.get("policy"), dict) else {}
    policy.update({
        "online_yara_min_fragments": args.min_fragments,
        "online_yara_background_white_files": args.background,
        "online_yara_seed_min_hits": 4,
        "online_yara_seed_min_family_coverage": 0.12,
    })
    raw["policy"] = policy
    tmp = dna_path.with_name(f".{dna_path.name}.tmp-{os.getpid()}")
    tmp.write_text(json.dumps(raw, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, dna_path)
    print(f"已写入 {dna_path}: 总家族 {len(kept_fams)} / 总片段 {sum(len(m.get('fragments') or []) for m in kept_fams.values())}，"
          f"耗时 {time.perf_counter() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
