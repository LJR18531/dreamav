"""可信发布者名单与「签名可信」判定。

引擎里有两处「签名豁免」会直接影响结论：超大文件（>100MB，模型只看前缀）和
安装包外壳（内层有低分可疑时仍允许判安全）。它们此前的条件是
「摘要校验通过 + 发布者名字包含名单里的子串」——摘要校验只证明文件与证书一致，
**不验证证书链**，一个自签证书把 O 写成 “Microsoft” 就能骗过子串匹配。名单一旦扩大，
这个洞会更大，所以这里把条件收紧成两级：

1. ``publisher_match(subject)``：从证书 subject 的 O/CN 中取**完整值**，规范化后
   与名单做**等值**匹配（不再用子串）。这样 “Evil Microsoft Fan Club” 不会命中。
2. ``signature_trusted(path, subject)``：名单命中 + 文件真实存在 +
   ``WinVerifyTrust`` 链校验通过（离线、不联网、不吊销检查）。

名单本身仍是可以继续扩大的数据（`TRUSTED_ORGS`）：新增厂商只需要加一行完整组织名，
不用改判定逻辑；调用方也可以通过配置追加（``scan.extra_trusted_publishers``）。
"""

from __future__ import annotations

import atexit
import ctypes
import json
import os
import re
import sys
import threading
import time
import unicodedata
from collections.abc import Iterable
from ctypes import wintypes
from pathlib import Path
from typing import Any

# 完整组织名（证书 O= / CN= 的值）。规范化后做等值比较，大小写/空格/标点不敏感。
# 只列「有明确公司主体」的厂商名；不要写 “microsoft” 这种会在任意字符串里出现的子串。
TRUSTED_ORGS: tuple[str, ...] = (
    # 系统与主流平台
    "Microsoft Corporation",
    "Google LLC",
    "Google Inc.",
    "Apple Inc.",
    "Canonical Ltd.",
    "Red Hat, Inc.",
    "Oracle Corporation",
    "Oracle America, Inc.",
    "SAP SE",
    "Salesforce, Inc.",
    "Mozilla Corporation",
    "Valve Corporation",
    "Adobe Inc.",
    "Adobe Systems Incorporated",
    "Autodesk, Inc.",
    "Siemens AG",
    "Robert Bosch GmbH",
    "Dassault Systemes",
    "The MathWorks, Inc.",
    "Wolfram Research, Inc.",
    "Unity Technologies",
    "Unity Technologies SF",
    "JetBrains s.r.o.",
    "Zoom Video Communications, Inc.",
    "Slack Technologies, Inc.",
    "Slack Technologies Limited",
    "Spotify AB",
    "GitHub, Inc.",
    "GitLab Inc.",
    "Docker, Inc.",
    "Dropbox, Inc.",
    "Box, Inc.",
    "Atlassian Pty Ltd",
    "Notepad++",
    "Don Ho",
    "Igor Pavlov",
    "win.rar GmbH",
    "TeamViewer Germany GmbH",
    "TeamViewer GmbH",
    "AnyDesk Software GmbH",
    "Citrix Systems, Inc.",
    "VMware, Inc.",
    "Parallels International GmbH",
    "LogMeIn, Inc.",
    "Foxit Software Inc.",
    "Evernote Corporation",
    "Signal Messenger, LLC",
    "Telegram FZ-LLC",
    "Telegram Messenger Inc.",
    "Discord Inc.",
    "Python Software Foundation",
    "Anaconda, Inc.",
    "Rstudio, PBC",
    "Galaxy Edge Limited",
    # 硬件与驱动
    "NVIDIA Corporation",
    "Intel Corporation",
    "Intel Mobile Communications",
    "Advanced Micro Devices, Inc.",
    "Qualcomm Incorporated",
    "Broadcom Inc.",
    "MediaTek Inc.",
    "Marvell Semiconductor, Inc.",
    "Synaptics Incorporated",
    "Realtek Semiconductor Corp.",
    "Logitech Europe S.A.",
    "Logitech, Inc.",
    "Cisco Systems, Inc.",
    "Juniper Networks, Inc.",
    "Fortinet, Inc.",
    "Palo Alto Networks, Inc.",
    # 安全厂商
    "CrowdStrike, Inc.",
    "SentinelOne, Inc.",
    "Malwarebytes Inc.",
    "Kaspersky Lab",
    "Kaspersky Lab JSC",
    "ESET, spol. s r.o.",
    "Avast Software s.r.o.",
    "AVG Technologies CZ, s.r.o.",
    "Bitdefender S.R.L.",
    "Sophos Limited",
    "Trend Micro Incorporated",
    "McAfee, LLC",
    "Symantec Corporation",
    "NortonLifeLock Inc.",
    "F-Secure Corporation",
    "G Data Software AG",
    "Avira Operations GmbH & Co. KG",
    "Comodo Security Solutions, Inc.",
    "北京火绒网络科技有限公司",
    "Beijing Huorong Network Technology Co., Ltd.",
    # 国内互联网与软件
    "腾讯科技（深圳）有限公司",
    "Tencent Technology (Shenzhen) Company Limited",
    "Tencent Technology (Shenzhen) Co., Ltd.",
    "阿里巴巴（中国）有限公司",
    "Alibaba (China) Technology Co., Ltd.",
    "Alibaba (China) Network Technology Co., Ltd.",
    "Alibaba Group Holding Limited",
    "Alibaba.com Singapore E-Commerce Private Limited",
    "北京字节跳动科技有限公司",
    "Beijing ByteDance Technology Co., Ltd.",
    "Huawei Technologies Co., Ltd.",
    "Huawei Device Co., Ltd.",
    "Honor Device Co., Ltd.",
    "Xiaomi Inc.",
    "Xiaomi Communications Co., Ltd.",
    "Beijing Xiaomi Mobile Software Co., Ltd.",
    "Lenovo (Beijing) Limited",
    "Lenovo",
    "Beijing Kingsoft Office Software, Inc.",
    "Zhuhai Kingsoft Office Software Co., Ltd.",
    "Wuhan Kingsoft Office Software Co., Ltd.",
    "Kingsoft Corporation Limited",
    "Baidu Online Network Technology (Beijing) Co., Ltd.",
    "Baidu.com, Inc.",
    "Beijing Baidu Netcom Science Technology Co., Ltd.",
    "Qihoo 360 Technology Co. Ltd.",
    "Beijing Qihoo Technology Company Limited",
    "Qihoo 360 Software (Beijing) Company Limited",
    "Beijing Sogou Technology Co., Ltd.",
    "Sogou Inc.",
    "Netease (Hangzhou) Network Co., Ltd.",
    "Shanghai Bilibili Technology Co., Ltd.",
    "Bilibili Inc.",
    "Shanghai Oray Information Technology Co., Ltd.",
    "上海贝锐信息科技股份有限公司",
    "Sangfor Technologies Inc.",
    "深信服科技股份有限公司",
    "Xunlei Networking Technologies, Ltd.",
    "iQIYI, Inc.",
    "Beijing Fenghuang Yilu Technology Co., Ltd.",
    "Beijing Sohu New Media Information Technology Co., Ltd.",
    "Sina.com Technology (China) Co., Ltd.",
    "Beijing Jingdong Century Trading Co., Ltd.",
    "Shanghai Pinduoduo Network Technology Co., Ltd.",
    "Meituan",
    "北京金山安全软件有限公司",
    "Beijing Rising Information Technology Co., Ltd.",
    # 系统组件/运行库的常见证书主体
    "Windows Component Publisher",
    "Microsoft Windows",
    ".NET",
    "OpenSSL Software Foundation",
    "OpenSSL Foundation",
    # 外设/整机/OEM
    "Dell Inc.",
    "Dell Technologies Inc.",
    "Hewlett-Packard Company",
    "HP Inc.",
    "HP Development Company, L.P.",
    "Canon Inc.",
    "Nikon Corporation",
    "Sony Corporation",
    "Sony Interactive Entertainment Inc.",
    "Samsung Electronics Co., Ltd.",
    "Toshiba Corporation",
    "Fujitsu Limited",
    "ASUSTeK Computer Inc.",
    "Acer Incorporated",
    "Micro-Star International Co., Ltd.",
    "GIGA-BYTE Technology Co., Ltd.",
    "ASRock Incorporation",
    "Razer Inc.",
    "Corsair Memory, Inc.",
    "SteelSeries ApS",
    "IBM Corporation",
    # 游戏/娱乐/发行平台
    "Epic Games, Inc.",
    "Ubisoft Entertainment",
    "Electronic Arts, Inc.",
    "Activision Publishing, Inc.",
    "Blizzard Entertainment, Inc.",
    "Riot Games, Inc.",
    "Take-Two Interactive Software, Inc.",
    "Rockstar Games, Inc.",
    "Bethesda Softworks LLC",
    "CD Projekt Red S.A.",
    "Amazon.com, Inc.",
    "Amazon Web Services, Inc.",
    "Netflix, Inc.",
    # 设计/工程/开发工具
    "Figma, Inc.",
    "Canva Pty Ltd",
    "Affinity Software Limited",
    "Corel Corporation",
    "The Document Foundation",
    "VideoLAN",
    "OBS Project",
    "Audacity Team",
    "Blender Foundation",
    "KDE e.V.",
    "Inkscape Project",
    "OpenJS Foundation",
    "Node.js Foundation",
    "Eclipse Foundation",
    "Apache Software Foundation",
    "SUSE LLC",
    "SUSE Software Solutions Germany GmbH",
    "Simon Tatham",
    "Tim Kosse",
    "Martin Prikryl",
    "The R Foundation",
    "SAS Institute Inc.",
    "StataCorp LLC",
    "OriginLab Corporation",
    "National Instruments Corporation",
    "Keysight Technologies, Inc.",
    "Texas Instruments Incorporated",
    "STMicroelectronics International N.V.",
    "Microchip Technology Inc.",
    "Xilinx, Inc.",
    "Arm Limited",
    "Synopsys, Inc.",
    "Cadence Design Systems, Inc.",
    "Altium Limited",
    "PTC Inc.",
    "Dassault Systemes",
    "Dassault Systèmes",
    "Bentley Systems, Incorporated",
    "Trimble Inc.",
    "Robert McNeel & Associates",
    "ANSYS, Inc.",
    "COMSOL AB",
    "Schneider Electric SE",
    "Rockwell Automation, Inc.",
    "Beckhoff Automation GmbH",
    # 安全厂商补充
    "Check Point Software Technologies Ltd.",
    "Doctor Web, Ltd.",
    "Dr.Web",
    "北京瑞星网安技术股份有限公司",
    "北京江民新科技术有限公司",
    # 国内互联网/软件（完整主体名）
    "深圳市腾讯计算机系统有限公司",
    "阿里巴巴（中国）网络技术有限公司",
    "支付宝（中国）网络技术有限公司",
    "钉钉（中国）信息技术有限公司",
    "北京字节跳动网络技术有限公司",
    "北京微播视界科技有限公司",
    "北京快手科技有限公司",
    "北京三快科技有限公司",
    "上海寻梦信息技术有限公司",
    "行吟信息科技（上海）有限公司",
    "北京智者天下科技有限公司",
    "北京小桔科技有限公司",
    "北京嘀嘀无限科技发展有限公司",
    "北京京东叁佰陆拾度电子商务有限公司",
    "广州网易计算机系统有限公司",
    "网易（杭州）网络有限公司",
    "合一信息技术（北京）有限公司",
    "上海哔哩哔哩科技有限公司",
    "武汉斗鱼网络科技有限公司",
    "广州虎牙信息科技有限公司",
    "北京陌陌科技有限公司",
    "北京金山办公软件股份有限公司",
    "北京搜狗科技发展有限公司",
    "北京奇虎科技有限公司",
    "深圳市迅雷网络技术有限公司",
    "携程计算机技术（上海）有限公司",
    "北京趣拿软件科技有限公司",
    # 2026-11 本机深度审计补充（D/E 盘 5,899 个已签名文件）
    "Blackmagic Design Pty Ltd",
    "The Qt Company Oy",
    "Guangzhou Kugou Technology Co., Ltd.",
    "高途教育科技集团有限公司",
    "Eclipse.org Foundation, Inc.",
    "Shenzhen Chuangxin Changrong Network Co., Ltd.",
    "Kitware, Inc.",
    "Valve Corp.",
    "Valve",
    "NV Access Limited",
    "Johannes Schindelin",
    "长沙伏特旷野科技有限公司",
    "GitHub",
    "BRIGHT ZENITH PRIVATE LIMITED",
    "Kakao Corp.",
    "Pinvoke (.NET Foundation)",
    "Reactive Extensions for .NET (.NET Foundation)",
    "Polly (.NET Foundation)",
    "ReactiveUI (.NET Foundation)",
    "Windows Community Toolkit (.NET Foundation)",
    "Json.NET (.NET Foundation)",
    "AvaloniaUI OÜ",
    "Claire Novotny LLC",
    "curl-for-win Code Signing Authority",
    ".NET Foundation",
    "上海长宁区乐读线上教育培训学校",
    "徐州繁星网络科技有限公司",
    "四川迅游网络科技股份有限公司",
    "Razer USA Ltd",
    "Vivaldi Technologies AS",
    "Opera Norway AS",
    "Brave Software, Inc.",
    # 2026-11 白样本 30k 签名主体审计补充
    '.NEXT (.NET Foundation)',
    '2K Games, Inc.',
    'ABBYY Production LLC',
    'ACEVILLE PTE LTD',
    'Advanced Micro Devices',
    'Alibaba Cloud Computing Co., Ltd.',
    'AMD PMP-PE CB Code Signer v20220131',
    'AOMEI International Network Limited',
    'ASUSTEK COMPUTER INCORPORATION',
    'Bandisoft International Inc.',
    'Beijing iQIYI Science & Technology Co., Ltd.',
    'BEIJING KUWO TECHNOLOGY CO.,LTD.',
    'Beijing Qihu Technology Co., Ltd.',
    'Beijing Sogou Technology Development Co., Ltd.',
    'BETSOL LLC',
    'British Cayman Islands Intelligo Technology Inc. Taiwan Branch',
    'Caphyon SRL',
    'Community Toolkit (.NET Foundation)',
    'Coverlet (.NET Foundation)',
    'DEXIN',
    'DingTalk Technology Co., Ltd.',
    'DingTalk Technology Co.,Ltd.',
    'Dolby Laboratories, Inc.',
    'Douyin Vision Co., Ltd.',
    'ELAN MICROELECTRONICS CORPORATION',
    'Exafunction, Inc.',
    'Eziriz e.K.',
    'FinalWire Kft.',
    'Fingerprint Cards AB',
    'Flexera Software LLC',
    'Future Technology Devices International Ltd',
    'G. Tech Technology Ltd.',
    'Glarysoft Ltd',
    'Hendrik Leppkes',
    'Hithink RoyalFlush Information Network Co., Ltd.',
    'Huorong Security Lab.',
    'ImageMagick Studio LLC',
    'iManage LLC',
    'Insightsoftware, LLC',
    'InstallerStudio',
    'IronPigeon LLC',
    'Keroro Software LLC',
    'Keysun Software Co.,Ltd',
    'LCSC ELECTRONICS TECHNOLOGY (HK) LIMITED',
    'LunarG, Inc.',
    'Magnitude Software, Inc.',
    'Marvell Taiwan Ltd.',
    'Mega Limited',
    'Mercer Road Corp',
    'Microsoft Azure 3rd Party Code Sign',
    'Microsoft Azure Code Sign',
    'Mistachkin Systems (Joseph Mistachkin)',
    'Morten Nielsen',
    'Nero AG',
    'Network & Speed Limited',
    'Nmap Software LLC',
    'OBS Project, LLC',
    'Open Source Developer',
    'Open Source Developer, François PIETTE',
    'Open Source Developer, Hendrik Leppkes',
    'Open Source Developer, Martijn Laan',
    'Paragon Software Gmbh',
    'Rémi Mercier',
    'SCREENOVATE TECHNOLOGIES LTD.',
    'Shenzhen Goodix Technology Co., Ltd.',
    'Shenzhen Shendu Tujing Technology Co., Ltd.',
    'SHENZHEN THUNDER NETWORKING TECHNOLOGIES LTD.',
    'ShenZhen Thunder Networking Technologies Ltd.',
    'Shenzhen Xunlei Network Technology Co., Ltd.',
    'SoftThinks',
    'SoftThinks USA Inc',
    'SPRING (SG) PTE. LTD',
    'Sunplus Innovation Technology Inc.',
    'SZ DJI Technology Co., Ltd.',
    'TAOBAO (CHINA) SOFTWARE CO.,LTD.',
    'TaoBao(china) Software Co., Ltd',
    'Texas Instruments Inc.',
    'Tonec Inc.',
    'TRACKER SOFTWARE PRODUCTS (CANADA) LIMITED',
    'VistaName',
    'vivo Mobile Communication Co., Ltd',
    'vivo Mobile Communication Co., Ltd.',
    'Waves Inc',
    'Wireshark Foundation',
    'Wondershare Technology Group Co.,Ltd',
    'Xceed Software, Inc',
    'Zed Industries Inc',
    'ZMPI cop',
    '上海兆言网络科技有限公司',
    '上海哔哩哔哩动画有限公司',
    '北京引力弹弓科技有限公司',
    '广州视睿电子科技有限公司',
    '成都俊云科技有限公司',
    '深圳市六度人和科技有限公司',
    '深圳市脸萌科技有限公司',
    '深圳市象塔科技有限公司',
    '绍兴未来山海科技有限公司',
    '西安一二三云计算有限公司',
    # 2026-11-27 本机 Program Files / D/E 审计新增：签名有效且不在名单内。
    'Guangzhou Shirui Electronics Co., Ltd.',
    'OpenVPN Technologies, Inc.',
    'Xamarin Inc.',
    '优三缔科技（上海）有限公司',
    'Thales DIS CPL USA, Inc.',
    # 2026-11-28 白样本 42,896 个文件签名审计新增（仅公司/机构主体；
    # 跳过测试证书、个人签名和带 URL 的异常主体）。
    'Arduino SA',
    '武汉初心科技有限公司',
    'IObit Co., Ltd.',
    '厦门美图网科技有限公司',
    'Wuhan Mofangjiasu Technology Co., Ltd',
    'Maxon Computer GmbH',
    'Sutherland Global Services Pvt Ltd',
    'Shanghai Baizhi Network Technology Co., Ltd.',
    'Hainan YouQu Technology Co., Ltd',
    'CPUID',
    '北京月之暗面科技有限公司',
    'Beijing Baidu Netcom Science and Technology Co., Ltd.',
    'SignPath Foundation',
    '广州趣丸网络科技有限公司',
    'PROGRESS SOFTWARE CORPORATION',
    'Chocolatey Software, Inc',
    'Ollama Inc.',
    'CHENGDU AOMEI Tech Co., Ltd.',
    'Beijing Changlang Technology Co., Ltd',
    'Acronis International GmbH',
    'Author Software Inc.',
    'HuoRongBoRui (Beijing) Technology Co.,Ltd',
    'ALCPU',
    'PortSwigger Ltd',
    'Beijing Kingsoft Security software Co.,Ltd',
    'CPUID S.A.R.L.U.',
    'Xiamen Home Meitu Technology Co., Ltd.',
    'Hangzhou Guangnian Wujie Technology Co., Ltd.',
    'CHENGDU AOMEI TECHNOLOGY CO., LTD.',
    'Proton AG',
    'Qinhuangdao Yizhishu Software Development Co., Ltd.',
    '上海千彗科技有限公司',
    'FinalWire',
    'Shanghai 2345 Mobile Technology Co., Ltd.',
    'NEOWIZ',
    'Now.gg, INC',
    'Jiangmen Maidi E-commerce Co., Ltd.',
    'Seagate Technology LLC',
    'Airspace Intelligent Technology (Changzhou) Co., Ltd.',
    '苏州长嘴鱼软件有限公司',
    '四维创智（北京）科技发展有限公司',
    'Akeo Consulting',
    'Anneng electronic Co. Ltd.',
    'Vance Technology',
    'PERPLEXITY AI, INC.',
    'SHENZHEN YIBO DIGITAL SYSTEMS DEVELOPMENT CO., LTD.',
    'INTERNATIONAL TOP MAINTENANCE SYSTEMS LTD.',
    'ej-technologies GmbH',
    'SweetScape Software Inc',
    'FenixSim Limited',
    'philandro Software GmbH',
    'RushRush Network Technology Ltd',
    'Massachusetts Institute of Technology',
    'AO Kaspersky Lab',
    'Prehensile Tales B.V.',
    'Qualcomm Atheros',
    '天门数迈科技有限公司',
    'g10 Code GmbH',
    '北京宇辰互联科技有限公司',
    'TechPowerUp Ltd',
    'Beijing NormalSoft technology Co.,Ltd.',
    'Hithink Flush Information Network Co.,Ltd.',
    'Guangzhou Tieren Network Technology Co.,Ltd',
    'International GeoGebra Institute',
    'R-Tools Technology Inc',
    '上海稀宇科技有限公司',
    'ChengDu AoMei Tech Co., Ltd',
    'CrystalBit Solutions',
    'OpenVPN Inc.',
    'Shanghai Yitu Information Technology Co., Ltd.',
    'Famatech Corp.',
    'Atheros Communications Inc.',
    'Qingfeng (Beijing) Technology Co., Ltd.',
    'PROMOSOFT CORPORATION',
    'TPZ SOLUCOES DIGITAIS LTDA',
    'Gstarsoft Co.,Ltd.',
    'Beijing Duyou Science and Technology Co.,Ltd.',
    'Beijing Rising Network Security Technology Co., Ltd.',
    '广州市动想信息技术有限公司',
    'Universität Mannheim',
    'Rivet Networks LLC',
    'Hongfeng Hengyu (Beijing) Tech Ltd.',
    'Ferox Games B.V.',
    '江苏柱石文化科技有限公司',
    'Jiangmen Eyun Network Co., Ltd.',
    'SHENZHEN YIBO DIGITAL SYSTEMS DEVELOPMENT CO. LTD.',
    'BeiJing IQIYI Science & Techonology Co.,Ltd',
    'ENC Security Systems B.V.',
)


def _normalize(value: str) -> str:
    """去掉大小写/重音/空格/标点差异，只保留字母数字与中文，用于等值比较。"""
    text = unicodedata.normalize("NFKD", str(value or "")).lower()
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    return re.sub(r"[^0-9a-z\u4e00-\u9fff]+", "", text)


# 证书里的公司名常带不同法律后缀：同一家厂商可能写 "X"、"X, Inc."、"X Corporation"。
# 仅对 ASCII 主体展开这些别名；仍然要求 O/CN 整串等值 + 链校验，不做子串匹配。
_LEGAL_SUFFIX_RE = re.compile(
    r"^(.*?)(?:,?\s+(?:inc\.?|incorporated|corp\.?|corporation|ltd\.?|limited|"
    r"llc|gmbh|co\.,?\s*ltd\.?|s\.a\.|ag|oy|pty\.?\s*ltd\.?))$",
    re.IGNORECASE,
)
_LEGAL_SUFFIXES = (
    "", " Inc.", " Corporation", " Corp.", " Ltd.", " Limited",
    " LLC", " GmbH", " Co., Ltd.", " Co.,Ltd.", " Co. Ltd.", " Co Ltd",
    " Technologies", " Software", " Group", " Systems", " International",
    " Holdings", " Solutions", " Pty Ltd", " Pty. Ltd.", " Pte. Ltd.",
    " AG", " S.A.", " B.V.", " N.V.", " A/S", " ApS", " S.r.l.",
    " S.p.A.", " K.K.", " Oy", " AB", " SAS", " SARL", " d.o.o.",
    " Sdn. Bhd.", " Ltd", " PLC", " GmbH & Co. KG",
    # 2026-11-28 继续扩充：常见地区/规模后缀，仍要求 O/CN 整串等值。
    " Co.", " Company", " Enterprises", " Labs", " Technologies Inc.",
    " Technologies Ltd.", " Software Inc.",
)


def _org_variants(name: str) -> list[str]:
    text = str(name or "").strip()
    if not text or any("\u4e00" <= ch <= "\u9fff" for ch in text):
        return [text] if text else []
    match = _LEGAL_SUFFIX_RE.match(text)
    if match and len(match.group(1).strip()) >= 4:
        return [text, match.group(1).strip()]
    return [text + suffix for suffix in _LEGAL_SUFFIXES]


_BASE_ORGS = tuple(dict.fromkeys(TRUSTED_ORGS))
TRUSTED_ORGS = tuple(dict.fromkeys(
    variant for org in TRUSTED_ORGS for variant in _org_variants(org)
))


_ORGS_NORM = frozenset(_normalize(item) for item in TRUSTED_ORGS if _normalize(item))

# 证书 subject 里的逗号可能属于组织名（"Co., Ltd."），只在下一个 "键=" 前切分。
_DN_SPLIT = re.compile(r",\s*(?=[A-Za-z]{1,3}=)")


def _subject_values(subject: str) -> list[str]:
    values: list[str] = []
    for part in _DN_SPLIT.split(str(subject or "")):
        part = part.strip()
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        if key.strip().upper() not in ("O", "CN"):
            continue
        text = value.strip().strip('"').strip()
        if text:
            values.append(text)
    return values


def publisher_match(subject: str, extra: Iterable[str] = ()) -> str:
    """返回命中的证书 O/CN 原文；没命中返回空串。只做等值匹配，不做子串。"""
    candidates = _subject_values(subject)
    if not candidates:
        return ""
    known = _ORGS_NORM
    extra_norm = {_normalize(item) for item in extra if _normalize(item)}
    for value in candidates:
        norm = _normalize(value)
        if norm and (norm in known or norm in extra_norm):
            return value
    return ""


def subject_organizations(subject: str) -> list[str]:
    """证书 subject 里的 O/CN 原文列表（审计工具用）。"""
    return _subject_values(subject)


def organization_match(value: str, extra: Iterable[str] = ()) -> str:
    """版本信息 CompanyName 这类「纯组织名」的等值匹配（排序/审计用）。"""
    norm = _normalize(value)
    if not norm:
        return ""
    if norm in _ORGS_NORM:
        return str(value)
    for item in extra:
        if norm == _normalize(item):
            return str(value)
    return ""


# ---------------------------------------------------------------- catalog 签名
# System32 大量文件是 catalog 签名（PE 里没有证书表），文件模式的 WinVerifyTrust
# 覆盖不到。这里按微软推荐流程：CryptCATAdmin 按文件哈希找到目录文件，再用
# WTD_CHOICE_CATALOG 让 WinVerifyTrust 验目录签名。
_CATALOG_CACHE: dict[tuple[str, int, int], bool] = {}
_CATALOG_LOCK = threading.Lock()

# kernel32/wintrust 的 DLL 加载与符号签名声明放到首次真正校验 catalog 签名时再做：
# 仅导入本模块（例如 worker 初始化、引擎加载）不应付 WinDLL 加载的 ~80ms。
_kernel32: Any = None
_wintrust: Any = None
_WIN_API_LOCK = threading.Lock()


def _win_apis() -> tuple[Any, Any]:
    """懒加载 kernel32 / wintrust 并声明用到的 Win32 API 原型（只初始化一次）。"""
    global _kernel32, _wintrust
    if _wintrust is not None and _kernel32 is not None:
        return _kernel32, _wintrust
    with _WIN_API_LOCK:
        if _wintrust is None or _kernel32 is None:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            wintrust = ctypes.WinDLL("wintrust", use_last_error=True)

            kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                             ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                             wintypes.HANDLE]
            kernel32.CreateFileW.restype = wintypes.HANDLE
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL

            wintrust.CryptCATAdminAcquireContext.argtypes = [ctypes.POINTER(wintypes.HANDLE),
                                                             ctypes.c_void_p, wintypes.DWORD]
            wintrust.CryptCATAdminAcquireContext.restype = wintypes.BOOL
            wintrust.CryptCATAdminCalcHashFromFileHandle.argtypes = [
                wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(ctypes.c_ubyte), wintypes.DWORD,
            ]
            wintrust.CryptCATAdminCalcHashFromFileHandle.restype = wintypes.BOOL
            wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [
                wintypes.HANDLE, ctypes.POINTER(ctypes.c_ubyte), wintypes.DWORD,
                wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
            ]
            wintrust.CryptCATAdminEnumCatalogFromHash.restype = wintypes.HANDLE
            wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [wintypes.HANDLE, wintypes.HANDLE,
                                                                    wintypes.DWORD]
            wintrust.CryptCATAdminReleaseContext.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            wintrust.CryptCATCatalogInfoFromContext.argtypes = [
                wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ]
            wintrust.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL
            wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.c_void_p, ctypes.c_void_p]
            wintrust.WinVerifyTrust.restype = ctypes.c_long
            _kernel32 = kernel32
            _wintrust = wintrust
    return _kernel32, _wintrust


class _WinTrustData(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pUnion", ctypes.c_void_p),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


class _CatalogInfo(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("wszCatalogFile", wintypes.WCHAR * 260),
    ]


class _WinTrustCatalogInfo(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszCatalogFilePath", wintypes.LPCWSTR),
        ("pcwszMemberTag", wintypes.LPCWSTR),
        ("pcwszMemberFilePath", wintypes.LPCWSTR),
        ("hMemberFile", wintypes.HANDLE),
        ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCalculatedFileHash", wintypes.DWORD),
        ("pcCatalogContext", ctypes.c_void_p),
    ]


_WTD_UI_NONE = 2
_WTD_CHOICE_CATALOG = 2
_WTD_STATEACTION_VERIFY = 1
_WTD_STATEACTION_CLOSE = 2
_WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000
_GENERIC_VERIFY_V2_BYTES = bytes.fromhex(
    "6bc5aa0044cdd0118cc200c04fc295ee")  # {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}


# ---------------------------------------------------------------- 持久化校验缓存
# WinVerifyTrust 约 0.2 秒/文件，重复扫描同一个安装包不值得重算。缓存键是
# 路径+大小+mtime，值是嵌入式/目录签名结果；OS 版本变化会整体失效。
_DISK_CACHE_FILE: Path | None = None
_DISK_CACHE: dict[str, dict[str, Any]] = {}
_DISK_LOCK = threading.Lock()
_DISK_LOADED = False
_DISK_DIRTY = False
_DISK_NAMESPACE = ""
_DISK_TTL = 7 * 24 * 3600.0
_DISK_MAX = 20000
_DISK_FLUSH_EVERY = 32
_DISK_WRITES = 0
# 总开关：ScanEngine 按 cache.enabled 设置（false → 不读不写磁盘缓存）。
_DISK_ENABLED = True


def _cache_namespace() -> str:
    try:
        version = sys.getwindowsversion()
        return f"{version.major}.{version.minor}.{version.build}"
    except Exception:  # noqa: BLE001
        return "unknown"


def _cache_file() -> Path:
    if _DISK_CACHE_FILE is not None:
        return Path(_DISK_CACHE_FILE)
    from ..config import CACHE_DIR

    return Path(CACHE_DIR) / "signature_cache.json"


def _reset_disk_cache(*, path: Path | None = None) -> None:
    """测试/维护用：清空内存与磁盘缓存状态。"""
    global _DISK_CACHE, _DISK_LOADED, _DISK_DIRTY, _DISK_NAMESPACE, _DISK_WRITES, _DISK_CACHE_FILE
    with _DISK_LOCK:
        _DISK_CACHE = {}
        _DISK_LOADED = False
        _DISK_DIRTY = False
        _DISK_NAMESPACE = ""
        _DISK_WRITES = 0
        _DISK_CACHE_FILE = path


def set_disk_cache_enabled(enabled: bool) -> None:
    """签名校验磁盘缓存总开关（由 ``ScanEngine`` 按 ``cache.enabled`` 调用）。

    ``cache.enabled=false``（BrewTotal 平台版 / 极深档等）时：不读也不写
    ``data/cache/signature_cache.json``，未落盘的内存条目直接丢弃；进程内的
    ``_CATALOG_CACHE`` / ``_CHAIN_CACHE`` 只是同进程去重，不受影响。
    """
    global _DISK_ENABLED, _DISK_LOADED, _DISK_DIRTY, _DISK_WRITES
    with _DISK_LOCK:
        _DISK_ENABLED = bool(enabled)
        if not _DISK_ENABLED:
            _DISK_CACHE.clear()
            _DISK_LOADED = False
            _DISK_DIRTY = False
            _DISK_WRITES = 0


def _load_disk_cache() -> None:
    global _DISK_LOADED, _DISK_CACHE, _DISK_NAMESPACE
    if _DISK_LOADED or not _DISK_ENABLED:
        return
    _DISK_LOADED = True
    _DISK_NAMESPACE = _cache_namespace()
    try:
        file = _cache_file()
        if not file.is_file():
            return
        payload = json.loads(file.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - 坏缓存当作空
        return
    if not isinstance(payload, dict) or payload.get("namespace") != _DISK_NAMESPACE:
        return
    entries = payload.get("entries")
    if isinstance(entries, dict):
        _DISK_CACHE = {str(k): v for k, v in entries.items() if isinstance(v, dict)}


def _disk_key(path: str) -> str | None:
    try:
        stat = os.stat(path)
    except OSError:
        return None
    return (f"{os.path.normcase(os.path.abspath(path))}|{int(stat.st_size)}|"
            f"{int(getattr(stat, 'st_mtime_ns', int(stat.st_mtime * 1e9)))}")


def _disk_get(path: str, field: str) -> bool | None:
    if not _DISK_ENABLED:
        return None
    key = _disk_key(path)
    if key is None:
        return None
    with _DISK_LOCK:
        _load_disk_cache()
        entry = _DISK_CACHE.get(key)
        if not entry:
            return None
        value = entry.get(field)
        if value is None or time.time() - float(entry.get("ts") or 0) > _DISK_TTL:
            return None
        return bool(value)


def _disk_put(path: str, field: str, value: bool) -> None:
    global _DISK_DIRTY, _DISK_WRITES
    if not _DISK_ENABLED:
        return
    key = _disk_key(path)
    if key is None:
        return
    with _DISK_LOCK:
        _load_disk_cache()
        entry = _DISK_CACHE.setdefault(key, {"ts": time.time()})
        entry[field] = bool(value)
        entry["ts"] = time.time()
        _DISK_DIRTY = True
        _DISK_WRITES += 1
        over_limit = len(_DISK_CACHE) > _DISK_MAX
        flush_now = _DISK_WRITES >= _DISK_FLUSH_EVERY or over_limit
        if over_limit:
            oldest = sorted(_DISK_CACHE.items(), key=lambda kv: float(kv[1].get("ts") or 0))
            for key_old, _value in oldest[: max(1, len(oldest) - _DISK_MAX)]:
                _DISK_CACHE.pop(key_old, None)
    if flush_now:
        _flush_disk_cache()


def _flush_disk_cache() -> None:
    global _DISK_DIRTY, _DISK_WRITES
    if not _DISK_ENABLED:
        return
    with _DISK_LOCK:
        if not _DISK_DIRTY:
            return
        payload = {"version": 1, "namespace": _DISK_NAMESPACE or _cache_namespace(),
                   "entries": dict(_DISK_CACHE)}
        _DISK_DIRTY = False
        _DISK_WRITES = 0
    try:
        file = _cache_file()
        file.parent.mkdir(parents=True, exist_ok=True)
        temp = file.with_suffix(file.suffix + ".tmp")
        temp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.replace(temp, file)
    except Exception:  # noqa: BLE001 - 缓存写失败不影响判定
        pass


atexit.register(_flush_disk_cache)


def _catalog_ok(path: str) -> bool:
    """catalog 签名校验（文件哈希 → 目录文件 → WinVerifyTrust）。"""
    try:
        stat = os.stat(path)
    except OSError:
        return False
    key = (os.path.normcase(os.path.abspath(path)), int(stat.st_size),
           int(getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1e9))))
    with _CATALOG_LOCK:
        cached = _CATALOG_CACHE.get(key)
        if cached is not None:
            return cached
    disk = _disk_get(path, "catalog")
    if disk is not None:
        with _CATALOG_LOCK:
            _CATALOG_CACHE[key] = disk
        return disk

    ok = False
    admin = wintypes.HANDLE()
    catalog = wintypes.HANDLE()
    handle = None
    data = None
    try:
        kernel32, wintrust = _win_apis()
    except Exception:  # noqa: BLE001 - 无 wintrust/kernel32 环境按不可信处理
        return False
    try:
        if not wintrust.CryptCATAdminAcquireContext(ctypes.byref(admin), None, 0):
            return False
        handle = kernel32.CreateFileW(
            path, 0x80000000, 0x00000007, None, 3, 0x00000080, None)
        if handle in (None, wintypes.HANDLE(-1).value):
            return False
        size = wintypes.DWORD(0)
        wintrust.CryptCATAdminCalcHashFromFileHandle(handle, ctypes.byref(size), None, 0)
        if not size.value:
            return False
        digest = (ctypes.c_ubyte * size.value)()
        if not wintrust.CryptCATAdminCalcHashFromFileHandle(
                handle, ctypes.byref(size), digest, 0):
            return False
        catalog = wintrust.CryptCATAdminEnumCatalogFromHash(
            admin, digest, size.value, 0, None)
        if not catalog:
            return False
        info = _CatalogInfo()
        info.cbStruct = ctypes.sizeof(_CatalogInfo)
        if not wintrust.CryptCATCatalogInfoFromContext(catalog, ctypes.byref(info), 0):
            return False

        catalog_info = _WinTrustCatalogInfo()
        catalog_info.cbStruct = ctypes.sizeof(_WinTrustCatalogInfo)
        catalog_info.pcwszCatalogFilePath = info.wszCatalogFile
        # 实测：member tag 必须是完整路径；pcCatalogContext 必须留空，
        # 传 HCATINFO 会让 WinVerifyTrust 读空指针（access violation）。
        catalog_info.pcwszMemberTag = os.path.abspath(path)
        catalog_info.pcwszMemberFilePath = os.path.abspath(path)
        catalog_info.hMemberFile = handle
        catalog_info.pbCalculatedFileHash = digest
        catalog_info.cbCalculatedFileHash = size.value
        catalog_info.pcCatalogContext = None

        data = _WinTrustData()
        data.cbStruct = ctypes.sizeof(_WinTrustData)
        data.dwUIChoice = _WTD_UI_NONE
        data.fdwRevocationChecks = 0
        data.dwUnionChoice = _WTD_CHOICE_CATALOG
        data.pUnion = ctypes.cast(ctypes.pointer(catalog_info), ctypes.c_void_p)
        data.dwStateAction = _WTD_STATEACTION_VERIFY
        data.dwProvFlags = _WTD_CACHE_ONLY_URL_RETRIEVAL

        guid = (ctypes.c_byte * 16).from_buffer_copy(_GENERIC_VERIFY_V2_BYTES)
        rc = int(wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data)))
        ok = rc == 0
    except Exception:  # noqa: BLE001 - catalog 校验失败视为不可信
        ok = False
    finally:
        if data is not None:
            try:
                data.dwStateAction = _WTD_STATEACTION_CLOSE
                guid = (ctypes.c_byte * 16).from_buffer_copy(_GENERIC_VERIFY_V2_BYTES)
                wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data))
            except Exception:  # noqa: BLE001
                pass
        if catalog:
            try:
                wintrust.CryptCATAdminReleaseCatalogContext(admin, catalog, 0)
            except Exception:  # noqa: BLE001
                pass
        if admin:
            try:
                wintrust.CryptCATAdminReleaseContext(admin, 0)
            except Exception:  # noqa: BLE001
                pass
        if handle not in (None, 0, wintypes.HANDLE(-1).value):
            kernel32.CloseHandle(handle)
    _disk_put(path, "catalog", ok)
    with _CATALOG_LOCK:
        _CATALOG_CACHE[key] = ok
    return ok


def _windows_system_path(path: str) -> bool:
    root = os.path.normcase(os.path.abspath(
        os.environ.get("SystemRoot", r"C:\Windows")))
    low = os.path.normcase(os.path.abspath(path))
    return low == root or low.startswith(root + os.sep)


# ---------------------------------------------------------------- 链校验
_CHAIN_CACHE: dict[tuple[str, int, int], bool] = {}
_CHAIN_LOCK = threading.Lock()


def _chain_ok(path: str) -> bool:
    """WinVerifyTrust 链校验（离线、不吊销）。单位：文件。失败一律不可信。"""
    try:
        stat = os.stat(path)
    except OSError:
        return False
    key = (os.path.normcase(os.path.abspath(path)), int(stat.st_size),
           int(getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1e9))))
    with _CHAIN_LOCK:
        cached = _CHAIN_CACHE.get(key)
        if cached is not None:
            return cached
    disk = _disk_get(path, "embedded")
    if disk is not None:
        with _CHAIN_LOCK:
            _CHAIN_CACHE[key] = disk
        return disk
    try:
        from ..guard.context import verify_embedded

        ok = int(verify_embedded(path)) == 0
    except Exception:  # noqa: BLE001 - 校验失败视为不可信
        ok = False
    _disk_put(path, "embedded", ok)
    with _CHAIN_LOCK:
        if len(_CHAIN_CACHE) > 2048:
            _CHAIN_CACHE.clear()
        _CHAIN_CACHE[key] = ok
    return ok


def embedded_chain_valid(path: str) -> bool:
    """公开入口：文件的嵌入式签名证书链是否通过 WinVerifyTrust 本地链校验。

    只做链校验（带磁盘缓存），不哈希整文件、不校验发布者名单；与
    ``verify_authenticode_file`` 的摘要校验配合，可区分「摘要一致但证书链
    不可信（自签名/伪造主体）」与「有效签名」。
    """
    text = str(path or "")
    if not text or not os.path.isfile(text):
        return False
    return bool(_chain_ok(text))


def signature_trusted(path: str, subject: str, extra: Iterable[str] = ()) -> bool:
    """签名豁免的唯一入口：可信发布者 + 真实文件 + 链校验（嵌入式或 catalog）。

    - 嵌入式签名：证书 O/CN 命中名单 + WinVerifyTrust 链校验通过；
    - catalog 签名（System32 常见）：PE 里没有证书，subject 为空；只接受
      ``%SystemRoot%`` 下、catalog 校验通过的文件。
    """
    text = str(path or "")
    if not text or text.startswith("<") or not os.path.isfile(text):
        # 内存/合成标签没有文件可做链校验，不允许走签名豁免。
        return False
    if publisher_match(subject, extra):
        return _chain_ok(text) or _catalog_ok(text)
    if _windows_system_path(text) and _catalog_ok(text):
        return True
    return False


def cache_stats() -> dict[str, Any]:
    """签名校验缓存/名单的运行时状态（CLI/GUI 诊断用）。"""
    with _DISK_LOCK:
        _load_disk_cache()
        entries = len(_DISK_CACHE)
        namespace = _DISK_NAMESPACE or _cache_namespace()
    return {
        "organizations": len(TRUSTED_ORGS),
        "base_organizations": len(_BASE_ORGS),
        "cache_file": str(_cache_file()),
        "cache_entries": entries,
        "cache_ttl_hours": round(_DISK_TTL / 3600, 1),
        "namespace": namespace,
        "disk_cache_enabled": bool(_DISK_ENABLED),
    }


def trust_report(path: str, extra: Iterable[str] = ()) -> dict[str, Any]:
    """诊断一个文件为什么（不）可信：签名主体、名单、嵌入式/catalog、最终判定。"""
    text = str(path or "")
    report: dict[str, Any] = {
        "path": text,
        "exists": bool(text) and os.path.isfile(text),
        "signature_status": "",
        "publisher": "",
        "matched_org": "",
        "embedded_ok": False,
        "catalog_ok": False,
        "trusted": False,
        "error": "",
    }
    if not report["exists"]:
        return report
    try:
        from .authstream import verify_authenticode_file

        sig = verify_authenticode_file(text)
        report["signature_status"] = str(getattr(sig, "status", "") or "")
        subject = str(getattr(sig, "signer_subject", "") or "")
        report["publisher"] = subject
        report["matched_org"] = publisher_match(subject, extra)
    except Exception as exc:  # noqa: BLE001 - 诊断失败不影响字段结构
        report["error"] = f"{type(exc).__name__}: {exc}"
    report["embedded_ok"] = _chain_ok(text)
    report["catalog_ok"] = _catalog_ok(text)
    report["trusted"] = signature_trusted(text, report["publisher"], extra)
    report["cache"] = cache_stats()
    return report


def is_trusted_publisher(subject: str, extra: Iterable[str] = ()) -> bool:
    """仅名字匹配（兼容旧调用/测试）；签名豁免请用 ``signature_trusted``。"""
    return bool(publisher_match(subject, extra))


def catalog_trusted(path: str) -> bool:
    """公开入口：文件的哈希是否命中本地 catalog 签名（仅 ``%SystemRoot%`` 下有）。

    Guard 的调用方信任判定用它来证明“这个 System32 文件确实是 Windows 安装
    介质里的那一个”，而不是只看路径。命中意味着文件内容与 Microsoft 签名的
    catalog 记录一致，攻击者没有对应私钥就无法伪造。
    """
    text = str(path or "")
    if not text or not os.path.isfile(text):
        return False
    return bool(_catalog_ok(text))
