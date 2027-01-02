"""把模型特征名翻译成人类可读的证据。

SHAP 直接给出的名字形如 ``imports_libs/173``、``byte_entropy/217``，
对用户毫无意义。这里做三件事：
1. 过滤掉不可解释的哈希桶类特征（它们只能说明「导入表长这样」，说不出为什么）；
2. 把结构化特征翻译成中文短句；
3. 结合 PE 解析出的上下文（节区名、DLL 名）给出具体对象。
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

# 这些前缀是哈希桶，单独拿出来没有解释价值
_OPAQUE_PREFIXES = ("imports_libs/", "imports_funcs/", "byte_hist/", "byte_entropy/")

# 这些特征在正常开发工具/安装器里同样常见，SHAP 方向即使是 malicious 也不能
# 当“强恶意证据”展示（实测 7z/Rufus/火绒/Go builder 全被它们带偏）。
_WEAK_MALICIOUS_FEATURES = frozenset({
    "header/checksum_valid",
    "header/pdb_present",
    "header/has_debug",
    "header/rich_header",
    "general/headers_ratio",
    "header/is_dotnet",
    "header/is_signed",
})

_STATIC_MAP: dict[str, str] = {
    "general/file_entropy": "文件整体熵 {v:.2f}（越高越像加密/压缩数据）",
    "general/num_sections": "节区数量 {v:.0f}",
    "general/has_overlay": "存在覆盖层（PE 末尾附加数据，常见于捆绑载荷）",
    "general/overlay_size_log": "覆盖层体积偏大",
    "general/headers_ratio": "头部占比异常",
    "general/timestamp_is_zero": "编译时间戳被清零（常见于伪造/加壳样本）",
    "general/timestamp_is_future": "编译时间戳位于未来（伪造时间线）",
    "header/has_debug": "存在调试目录",
    "header/rich_header": "存在 Rich 头（微软编译器产物）",
    "header/pdb_present": "残留 PDB 调试路径",
    "header/is_dotnet": "为 .NET 程序集",
    "header/is_signed": "带数字签名目录",
    "header/checksum_valid": "PE 校验和有效",
    "header/valid_file_alignment": "文件对齐合法",
    "header/parse_error": "PE 结构畸形（解析失败本身即为强可疑信号）",
    "header/num_rva_and_sizes": "数据目录数量异常",
    "exports/is_export_obfuscated": "导出名可读性极低（疑似导出混淆）",
    "strings/url_count": "包含 {v:.0f} 个 URL",
    "strings/ip_count": "包含硬编码 IP 地址",
    "strings/email_count": "包含邮箱地址",
    "strings/reg_key_count": "包含注册表路径",
    "imports_agg/no_imports": "几乎无导入表（常见于加壳/手工构造）",
    "imports_agg/num_ordinal_imports_log": "大量按序号导入（隐藏函数名）",
}

_IMPORT_MAP: dict[str, str] = {
    "imports_agg/has_wininet": "导入 WinINet（网络通信）",
    "imports_agg/has_winhttp": "导入 WinHTTP（网络通信）",
    "imports_agg/has_ws2_32": "导入 Winsock（原始套接字）",
    "imports_agg/has_urlmon": "导入 URLMon（下载执行）",
    "imports_agg/has_crypt32": "导入 CryptoAPI（加解密）",
    "imports_agg/has_advapi32": "导入 Advapi32（注册表/服务/令牌）",
    "imports_agg/has_psapi": "导入 Psapi（进程枚举）",
    "imports_agg/has_dbgtool": "导入 DbgHelp（调试/符号）",
}


def _section_label(feature: str, factors: dict[str, Any]) -> str | None:
    """sections/3/entropy -> 用真实节区名替换索引。"""
    parts = feature.split("/")
    if len(parts) != 3 or parts[0] != "sections":
        return None
    try:
        idx = int(parts[1])
    except ValueError:
        return None
    sections = factors.get("sections") or []
    name = sections[idx]["name"] if idx < len(sections) else f"第{idx}节"
    field = parts[2]
    detail = {
        "entropy": "熵 {v:.2f}（高熵=加壳/加密）",
        "raw_to_virtual": "原始大小与虚拟大小比例异常（常见于加壳）",
        "pad_ratio": "虚拟大小远大于文件大小（解压后膨胀）",
        "is_writable": "同时可写可执行",
        "packer_hint": "节区名命中已知壳特征",
        "is_executable": "可执行属性",
    }.get(field)
    if not detail:
        return None
    return f"节区 {name} {detail}"


def describe(feature: str, value: float, factors: dict[str, Any]) -> str | None:
    """单个特征 -> 中文证据；返回 None 表示不值得展示。"""
    if any(feature.startswith(p) for p in _OPAQUE_PREFIXES):
        return None

    if feature.startswith("suspicious_api/"):
        api = feature.split("/", 1)[1]
        return f"导入高危 API: {api}"

    if feature.startswith("keyword/"):
        kw = feature.split("/", 1)[1]
        return f"字符串命中关键词: {kw}"

    section = _section_label(feature, factors)
    if section:
        return section.format(v=value) if "{v" in section else section

    template = _STATIC_MAP.get(feature) or _IMPORT_MAP.get(feature)
    if template:
        try:
            return template.format(v=value)
        except (KeyError, ValueError):
            return template

    if feature == "general/file_size_log":
        return f"文件体积 {value:.1f}（log 尺度）"
    if feature.startswith("strings/"):
        return f"字符串特征 {feature.split('/', 1)[1]} = {value:.2f}"
    return None


def explain_shap(items: Iterable[dict[str, Any]], factors: dict[str, Any], limit: int = 6) -> list[str]:
    """把 SHAP Top 特征转成证据句，只保留有意义的，去重。"""
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        feature = str(item.get("feature", ""))
        try:
            value = float(item.get("value", 0.0))
        except (TypeError, ValueError):
            value = 0.0
        text = describe(feature, value, factors)
        if not text or text in seen:
            continue
        is_malicious_direction = item.get("direction") == "malicious"
        if is_malicious_direction and feature in _WEAK_MALICIOUS_FEATURES:
            continue
        seen.add(text)
        direction = "→ 偏向恶意" if is_malicious_direction else "→ 偏向安全"
        out.append(f"{text} {direction}")
        if len(out) >= limit:
            break
    return out
