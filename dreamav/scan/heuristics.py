"""结构启发式：不依赖模型的、可解释的可疑结构判定。

目前实现的是 **DLL 劫持 / 侧加载（DLL sideloading）**：
白利用类攻击最典型的落盘形态，是在用户可写目录（下载、临时目录、程序安装目录）
放一个**与系统 DLL 同名**的恶意 DLL，诱使合法程序优先加载它。

真正的劫持判定需要「谁在加载它、搜索顺序是什么」，静态扫描做不到。这里给的是
**强线索**：同名 + 不在系统目录 + 无签名。三者同时成立时足以让人工复核，
但不应该直接判恶意——所以引擎把它算作「可疑」，而不是硬判。
"""

from __future__ import annotations

from pathlib import Path, PureWindowsPath
from typing import Any

# 最常被侧加载的系统 DLL（Windows 的 KnownDLLs 之外、且被大量程序显式加载）
HIJACK_TARGETS: frozenset[str] = frozenset({
    "version.dll", "winmm.dll", "uxtheme.dll", "dbghelp.dll", "msimg32.dll",
    "dwmapi.dll", "propsys.dll", "comctl32.dll", "cryptbase.dll", "d3d9.dll",
    "dxgi.dll", "opengl32.dll", "wtsapi32.dll", "secur32.dll", "userenv.dll",
    "profapi.dll", "ntmarta.dll", "wldap32.dll", "mpr.dll", "netapi32.dll",
    "pdh.dll", "samcli.dll", "sspicli.dll", "wevtapi.dll", "xmllite.dll",
    "mscoree.dll", "imagehlp.dll", "psapi.dll", "setupapi.dll", "wininet.dll",
    "ws2_32.dll", "iphlpapi.dll", "oleaut32.dll", "comdlg32.dll", "gdi32.dll",
    "user32.dll", "advapi32.dll", "shell32.dll", "shlwapi.dll", "twain_32.dll",
    "colorui.dll", "credui.dll", "dsound.dll", "dinput8.dll", "hid.dll",
    "winsta.dll", "schannel.dll", "msvcp140.dll", "vcruntime140.dll",
})

# 这些目录里的同名 DLL 是系统自带的，不算劫持
_SYSTEM_PREFIXES = (
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\windows\\winsxs",
    "c:\\windows\\servicing",
    "c:\\program files\\windows defender",
    "c:\\program files\\windowsapps",
)


def dll_hijack_check(path: str, factors: dict[str, Any], *, detached: bool = False) -> dict[str, Any] | None:
    if not factors.get("is_dll"):
        return None
    p = PureWindowsPath(path)
    name = p.name.lower()
    if name not in HIJACK_TARGETS:
        return None

    location = p
    if not detached:
        try:
            location = PureWindowsPath(Path(path).resolve())
        except OSError:
            pass
    if ".." not in location.parts and any(location.is_relative_to(root) for root in _SYSTEM_PREFIXES):
        return None

    signed = bool(factors.get("is_signed"))
    exports = int(factors.get("num_exports") or 0)
    return {
        "kind": "dll_hijack",
        "target": name,
        "signed": signed,
        "exports": exports,
        "directory": str(p.parent),
        # 无签名同名 DLL 才有资格单独抬到可疑；带签名的 app-local 副本
        # 在真实软件里很常见，只能作为弱线索展示。
        "severity": "weak" if signed else "strong",
        "note": (
            f"与系统 DLL 同名（{name}）但位于非系统目录"
            + ("，且无数字签名" if not signed else "，带签名")
            + f"，导出 {exports} 个函数"
        ),
    }


def suspicious_exports_check(factors: dict[str, Any], path: str | None = None) -> dict[str, Any] | None:
    """导出名极度混淆（高熵/无意义名字很多）——常见于伪装成合法 DLL 的载荷。"""
    if not factors.get("is_export_obfuscated"):
        return None
    signed = bool(factors.get("is_signed"))
    if not signed and path:
        # Windows 系统 DLL 大量是 catalog 签名：PE 里没有证书表，is_signed=False，
        # 但文件本身受微软目录签名保护。这里只在「导出混淆」规则真正命中时补一次
        # catalog 校验；校验失败时再用版本信息的 Microsoft 公司名兜底（catalog API
        # 在个别冻结环境里不可用，不能因此把系统 DLL 全抬成可疑）。公司名可伪造，
        # 所以它只把这条规则降为 weak，不改变其他证据/模型。
        try:
            from .trusted_signers import _catalog_ok

            signed = bool(_catalog_ok(str(path)))
        except Exception:  # noqa: BLE001 - 校验失败不能影响其余启发式
            signed = False
        if not signed:
            try:
                from .file_meta import company_name

                signed = company_name(str(path)).strip().casefold() == "microsoft corporation"
            except Exception:  # noqa: BLE001
                pass
    return {
        "kind": "obfuscated_exports",
        "severity": "weak" if signed else "strong",
        "note": "导出表名字熵极高（疑似导出混淆）",
    }


def section_anomalies_check(factors: dict[str, Any]) -> dict[str, Any] | None:
    """节区表异常：入口点不在任何节区内 / 可执行节区 raw_size=0。

    手工构造或「壳把 EP 写进头部」时很常见；正常编译器产物极罕见。
    """
    sections = factors.get("sections") or []
    if not sections:
        return None
    issues: list[str] = []
    entry = int(factors.get("entry_point") or 0)
    if entry:
        inside = any(
            int(section.get("va") or 0) <= entry
            < int(section.get("va") or 0) + int(section.get("virtual_size") or 0)
            for section in sections
        )
        if not inside:
            issues.append(f"入口点 RVA 0x{entry:x} 不在任何节区内")
    zero_raw = [
        str(section.get("name") or "?")
        for section in sections
        if section.get("executable")
        and int(section.get("raw_size") or 0) == 0
        and int(section.get("virtual_size") or 0) > 0
    ]
    if zero_raw:
        issues.append("可执行节区 raw_size=0 但有虚拟大小（" + "、".join(zero_raw[:3]) + "）")
    if not issues:
        return None
    return {
        "kind": "section_anomalies",
        "issues": issues,
        "severity": "weak",
        "note": "节区表异常：" + "；".join(issues),
    }


def tls_without_imports_check(factors: dict[str, Any]) -> dict[str, Any] | None:
    """存在 TLS 目录但导入表为空：手工/壳构造的常见组合。

    正常编译器产物一定有导入（CRT/系统 DLL）；有 TLS 回调却没有任何导入，
    说明它可能自己解析 API（或由壳在运行时补），属于结构性异常。
    """
    if not factors.get("valid_pe") or not factors.get("has_tls"):
        return None
    if int(factors.get("num_imports") or 0) != 0:
        return None
    return {
        "kind": "tls_without_imports",
        "severity": "weak",
        "note": "存在 TLS 目录但导入表为空（常见于手工构造或壳在运行时补导入）",
    }


def writable_executable_section_check(factors: dict[str, Any]) -> dict[str, Any] | None:
    """可写+可执行节区，且叠加至少一个结构性异常。

    单独的 WE 节区在加壳器、JIT、部分安装器里都有，不能单独定罪；叠加
    「无导入 / 大覆盖层 / 高熵节区 / 多个高危 API」之一时才作为线索。
    """
    sections = factors.get("sections") or []
    we = [
        str(section.get("name") or "?")
        for section in sections
        if section.get("writable") and section.get("executable")
    ]
    if not we:
        return None
    no_imports = int(factors.get("num_imports") or 0) == 0
    big_overlay = int(factors.get("overlay_size") or 0) > 1024 * 1024
    high_entropy = float(factors.get("section_entropy_max") or 0.0) > 7.2
    many_apis = len(factors.get("suspicious_apis") or []) >= 3
    triggers = [
        name for name, active in (
            ("无导入表", no_imports),
            ("覆盖层 >1MB", big_overlay),
            ("节区熵 >7.2", high_entropy),
            ("高危 API ≥3", many_apis),
        ) if active
    ]
    if not triggers:
        return None
    return {
        "kind": "writable_executable_section",
        "sections": we[:4],
        "triggers": triggers,
        "severity": "weak",
        "note": f"可写且可执行节区 {', '.join(we[:3])}，同时{('、'.join(triggers))}",
    }


def packed_loader_combo_check(factors: dict[str, Any]) -> dict[str, Any] | None:
    """高熵入口载荷组合：要求可执行高熵节区与薄导入/大覆盖层同时出现。"""
    if not factors.get("valid_pe") or factors.get("is_signed"):
        return None
    sections = factors.get("sections") or []
    suspicious = [s for s in sections if isinstance(s, dict)
                  and s.get("executable") and float(s.get("entropy") or 0) >= 7.4
                  and int(s.get("raw_size") or 0) >= 4096]
    if not suspicious:
        return None
    thin_imports = int(factors.get("num_imports") or 0) <= 8
    large_overlay = int(factors.get("overlay_size") or 0) >= 256 * 1024
    abnormal_entry = any(
        int(factors.get("entry_point") or 0) >= int(item.get("va") or 0)
        and int(factors.get("entry_point") or 0) < int(item.get("va") or 0)
        + max(int(item.get("virtual_size") or 0), int(item.get("raw_size") or 0))
        and int(factors.get("entry_point") or 0) - int(item.get("va") or 0)
        >= max(1, int(item.get("virtual_size") or 0)) * 0.8
        for item in suspicious
    )
    triggers = [name for name, active in (("导入函数≤8", thin_imports),
                                           ("覆盖层≥256KB", large_overlay),
                                           ("入口点位于高熵节区尾部", abnormal_entry)) if active]
    if not triggers:
        return None
    names = [str(item.get("name") or "?") for item in suspicious[:3]]
    return {"kind": "packed_loader_combo", "severity": "weak",
            "sections": names, "triggers": triggers,
            "note": f"未签名 PE 含高熵可执行节区 {', '.join(names)}，同时{'、'.join(triggers)}"}


def import_combo_check(path: str, factors: dict[str, Any], *, detached: bool = False) -> dict[str, Any] | None:
    """静态导入组合：≥2 个**强**能力组合同时成立才算线索。

    为什么门槛这么高：单看「注入」或「下载器」组合，调试工具、安装器、备份软件
    都会命中（实测 358 个 Program Files 良性 PE 里有 0 个同时命中 2 个强组合，
    所以这个门槛在真实良性样本上是干净的）。签名样本直接跳过——签名/品牌一致性
    由 `modern` 负责，这里不再重复下结论。
    """
    strong = [str(item) for item in (factors.get("behavior_strong_ids") or [])]
    if len(strong) < 2:
        return None
    if bool(factors.get("is_signed")):
        return None
    if int(factors.get("num_imports") or 0) < 15:
        return None
    if not detached:
        try:
            location = PureWindowsPath(Path(path).resolve())
            if ".." not in location.parts and any(
                location.is_relative_to(root) for root in _SYSTEM_PREFIXES
            ):
                return None
        except Exception:  # noqa: BLE001 - 路径解析失败不影响其余启发式
            pass
    labels = [
        str(tag.get("label") or tag.get("id"))
        for tag in (factors.get("behavior_tags") or [])
        if str(tag.get("id")) in strong
    ]
    shown = labels or strong
    return {
        "kind": "import_combo",
        "tags": strong,
        "score": float(factors.get("behavior_score") or 0.0),
        "severity": "strong",
        "note": "导入组合同时命中 " + "、".join(shown[:4]),
    }


def run_all(path: str, factors: dict[str, Any], *, detached: bool = False) -> list[dict[str, Any]]:
    """跑全部结构启发式，返回命中的线索列表（异常不外抛）。"""
    hits: list[dict[str, Any]] = []
    try:
        hit = dll_hijack_check(path, factors, detached=detached)
        if hit:
            hits.append(hit)
    except Exception:
        pass
    try:
        hit = suspicious_exports_check(factors, path)
        if hit:
            hits.append(hit)
    except Exception:
        pass
    try:
        hit = import_combo_check(path, factors, detached=detached)
        if hit:
            hits.append(hit)
    except Exception:
        pass
    try:
        hit = writable_executable_section_check(factors)
        if hit:
            hits.append(hit)
    except Exception:
        pass
    try:
        hit = section_anomalies_check(factors)
        if hit:
            hits.append(hit)
    except Exception:
        pass
    try:
        hit = tls_without_imports_check(factors)
        if hit:
            hits.append(hit)
    except Exception:
        pass
    try:
        hit = packed_loader_combo_check(factors)
        if hit:
            hits.append(hit)
    except Exception:
        pass
    return hits
