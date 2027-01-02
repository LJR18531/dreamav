"""Wi-Fi 与 WLAN 已保存配置安全体检（原创只读小工具）。

只读解析 ``%ProgramData%\\Microsoft\\Wlansvc\\Profiles\\Interfaces\\*\\*.xml`` 中的
标准 WLAN 配置文件（忽略 Wi-Fi Direct 托管热点等非 ``WLANProfile`` 配置），仅提取：
- 配置名称与 SSID；
- 认证方式（authentication）与加密方式（encryption）；
- 是否使用 802.1X（useOneX）与连接模式（auto/manual）。

严禁读取或输出 ``sharedKey`` / ``keyMaterial`` 等密钥字段。工具不调用 netsh 连接、
断开或修改任何 WLAN 配置，只读文件并做低误报分析：
- 保存了开放网络且自动连接：需关注（可能被 evil twin/伪造热点利用）；
- 保存了开放网络但手动连接：提示；
- WEP 加密配置：需关注（WEP 已可被快速破解）；
- WPA1 或 TKIP 等旧密码学配置：提示；
- WPA2/WPA3 + AES、或未配置认证字段的异常配置不猜测、不告警。
"""
from __future__ import annotations

import os
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

from .. import rust_core

_MAX_FILES = 400
_MAX_PROFILES = 100
_MAX_XML_BYTES = 512 * 1024
_MAX_TEXT = 200
_SEVERITY_RANK = {"medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"medium": "需关注", "low": "提示", "info": "信息"}
_MODE_LABELS = {"auto": "自动连接", "manual": "手动连接"}


def _clean_text(value: Any, limit: int = _MAX_TEXT) -> str:
    if value is None:
        return ""
    text = "".join(ch for ch in str(value) if ch >= " " or ch in "\t").strip()
    return text[:limit]


def _local_name(tag: Any) -> str:
    text = str(tag or "")
    if "}" in text:
        text = text.rsplit("}", 1)[-1]
    return text.strip()


def _child(elem: Any, name: str) -> Any:
    if elem is None:
        return None
    target = name.casefold()
    for child in list(elem):
        if _local_name(child.tag).casefold() == target:
            return child
    return None


def _descend(elem: Any, *names: str) -> Any:
    current = elem
    for name in names:
        current = _child(current, name)
        if current is None:
            return None
    return current


def _text_of(elem: Any, *names: str) -> str:
    clean_names = [n for n in names if n]
    if not clean_names:
        return ""
    if len(clean_names) == 1:
        target = _child(elem, clean_names[0])
    else:
        target = _descend(elem, clean_names[0], *clean_names[1:])
    if target is None:
        return ""
    return _clean_text(target.text, 160)


def _parse_bool(value: Any) -> bool:
    text = _clean_text(value, 20).casefold()
    return text in ("true", "1", "yes", "on")


def _decode_ssid(root: Any) -> str:
    ssid_node = _descend(root, "SSIDConfig", "SSID")
    if ssid_node is None:
        return ""
    name = _text_of(ssid_node, "name")
    if name:
        return name
    hex_text = _text_of(ssid_node, "hex").replace(" ", "")
    if hex_text and len(hex_text) % 2 == 0:
        try:
            return _clean_text(bytes.fromhex(hex_text).decode("utf-8", errors="replace"), 160)
        except ValueError:
            return ""
    return ""


def _profiles_root() -> str:
    program_data = os.path.abspath(os.environ.get("ProgramData") or r"C:\ProgramData")
    return os.path.join(program_data, "Microsoft", "Wlansvc", "Profiles", "Interfaces")


def _collect_profiles(root_dir: str | None = None) -> dict[str, Any]:
    """Read-only XML scan; never reads sharedKey/keyMaterial or returns raw XML."""
    if os.name != "nt":
        return {"ok": False, "error": "Wi-Fi 配置体检仅支持 Windows"}
    root_path = os.path.abspath(root_dir) if root_dir else _profiles_root()
    if not os.path.isdir(root_path):
        return {
            "ok": True,
            "profiles_dir_present": False,
            "profiles": [],
            "file_count": 0,
            "skipped_non_wlan": 0,
            "parse_error_count": 0,
            "truncated": False,
            "warnings": [],
        }
    profiles: list[dict[str, Any]] = []
    warnings: list[str] = []
    file_count = 0
    skipped_non_wlan = 0
    parse_errors = 0
    truncated = False
    try:
        with os.scandir(root_path) as iterator:
            interfaces = sorted(iterator, key=lambda entry: entry.name.casefold())
    except OSError as exc:
        return {"ok": False, "error": f"读取 WLAN 配置目录失败：{type(exc).__name__}: {exc}"}

    for interface in interfaces:
        if not interface.is_dir():
            continue
        try:
            with os.scandir(interface.path) as iterator:
                files = sorted(iterator, key=lambda entry: entry.name.casefold())
        except OSError:
            warnings.append(f"无法读取 WLAN 接口配置目录：{_clean_text(interface.name, 80)}")
            continue
        for entry in files:
            if not entry.is_file() or not entry.name.casefold().endswith(".xml"):
                continue
            if file_count >= _MAX_FILES:
                truncated = True
                break
            file_count += 1
            try:
                if entry.stat().st_size > _MAX_XML_BYTES:
                    parse_errors += 1
                    continue
                with open(entry.path, "rb") as handle:
                    data = handle.read(_MAX_XML_BYTES + 1)
                if len(data) > _MAX_XML_BYTES:
                    parse_errors += 1
                    continue
                root = ET.fromstring(data)
            except (OSError, ET.ParseError):
                parse_errors += 1
                continue
            if _local_name(root.tag).casefold() != "wlanprofile":
                skipped_non_wlan += 1
                continue
            name = _text_of(root, "name") or _decode_ssid(root)
            ssid = _decode_ssid(root)
            auth = _text_of(_descend(root, "MSM", "security"), "authEncryption", "authentication")
            enc = _text_of(_descend(root, "MSM", "security"), "authEncryption", "encryption")
            use_one_x_raw = _text_of(_descend(root, "MSM", "security"), "authEncryption", "useOneX")
            mode = _text_of(root, "connectionMode").casefold()
            if mode not in ("auto", "manual"):
                mode = ""
            profiles.append({
                "name": name or ssid or "(未知配置)",
                "ssid": ssid or name,
                "authentication": auth,
                "encryption": enc,
                "use_one_x": _parse_bool(use_one_x_raw),
                "connection_mode": mode,
                "auto_connect": mode == "auto",
            })
        if truncated:
            break
    if truncated:
        warnings.append(f"WLAN 配置文件超过 {_MAX_FILES} 个，后续文件未读取")
    return {
        "ok": True,
        "profiles_dir_present": True,
        "profiles": profiles,
        "file_count": file_count,
        "skipped_non_wlan": skipped_non_wlan,
        "parse_error_count": parse_errors,
        "truncated": truncated,
        "warnings": warnings,
    }


def _add_finding(findings: list[dict[str, Any]], severity: str, code: str,
                 title: str, detail: str, advice: str = "") -> None:
    findings.append({
        "severity": severity,
        "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code,
        "title": title,
        "detail": detail,
        "advice": advice,
    })


def _base_result() -> dict[str, Any]:
    return {
        "ok": False,
        "error": "",
        "status": "ok",
        "profiles_dir_present": False,
        "profiles": [],
        "profile_count": 0,
        "raw_profile_count": 0,
        "file_count": 0,
        "truncated": False,
        "auto_connect_count": 0,
        "open_count": 0,
        "open_auto_count": 0,
        "wep_count": 0,
        "legacy_cipher_count": 0,
        "wpa3_count": 0,
        "unknown_auth_count": 0,
        "findings": [],
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
        "finding_count": 0,
        "warnings": [],
        "note": "",
    }


def _classify_profile(auth: str, enc: str) -> str:
    a = auth.casefold().replace("_", "").replace("-", "").replace(" ", "")
    e = enc.casefold().replace("_", "").replace("-", "").replace(" ", "")
    if not a and not e:
        return "unknown"
    if a in ("wep", "wepshared", "shared") or e == "wep" or a.startswith("wep"):
        return "wep"
    if a in ("open", "none") or (not a and e == "none"):
        return "open"
    if "wpa3" in a:
        return "wpa3"
    if a in ("wpa2psk", "wpa2", "wpa2enterprise", "wpa2ent"):
        return "legacy_cipher" if ("tkip" in e or e == "wep") else "modern"
    if a in ("wpapsk", "wpa", "wpaenterprise", "wpaent") or a.startswith("wpa1"):
        return "legacy_wpa"
    return "unknown"


def analyze_wifi_security(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze injected/collected WLAN profile snapshot; never handles keys."""
    if isinstance(snapshot, dict):
        rust_result = rust_core.tool_analyze("wifi_security", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    result = _base_result()
    if not isinstance(snapshot, dict):
        result["error"] = "Wi-Fi 安全体检快照格式无效"
        return result
    if snapshot.get("ok") is False:
        result["error"] = _clean_text(snapshot.get("error"), 400) or "无法读取 WLAN 配置"
        return result

    raw_warnings = snapshot.get("warnings")
    if isinstance(raw_warnings, str):
        raw_warnings = [raw_warnings]
    elif not isinstance(raw_warnings, list):
        raw_warnings = []
    warnings = [_clean_text(item, 300) for item in raw_warnings if _clean_text(item, 300)]
    findings: list[dict[str, Any]] = []

    raw_profiles = snapshot.get("profiles")
    if isinstance(raw_profiles, dict):
        raw_profiles = [raw_profiles]
    profiles: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, bool, str]] = set()
    raw_profile_count = 0
    truncated = bool(snapshot.get("truncated"))
    for raw in raw_profiles if isinstance(raw_profiles, list) else []:
        if not isinstance(raw, dict):
            continue
        raw_profile_count += 1
        ssid = _clean_text(raw.get("ssid") or raw.get("SSID"), 120)
        name = _clean_text(raw.get("name") or raw.get("Name"), 120) or ssid
        if not name and not ssid:
            continue
        auth = _clean_text(raw.get("authentication") or raw.get("auth"), 80)
        enc = _clean_text(raw.get("encryption") or raw.get("enc"), 80)
        use_one_x = bool(raw.get("use_one_x")) if isinstance(raw.get("use_one_x"), bool) else _parse_bool(raw.get("use_one_x"))
        mode_raw = _clean_text(raw.get("connection_mode") or raw.get("mode"), 20).casefold()
        auto_connect = raw.get("auto_connect") if isinstance(raw.get("auto_connect"), bool) else None
        if mode_raw not in ("auto", "manual"):
            mode_raw = "auto" if auto_connect is True else ("manual" if auto_connect is False else "")
        auto_connect = mode_raw == "auto"
        key = ((ssid or name).casefold(), auth.casefold(), enc.casefold(), use_one_x, mode_raw)
        if key in seen:
            continue
        seen.add(key)
        if len(profiles) >= _MAX_PROFILES:
            truncated = True
            continue
        category = _classify_profile(auth, enc)
        profiles.append({
            "name": name or ssid,
            "ssid": ssid or name,
            "authentication": auth or "未知",
            "encryption": enc or "未知",
            "use_one_x": use_one_x,
            "connection_mode": mode_raw,
            "connection_mode_label": _MODE_LABELS.get(mode_raw, "未指定"),
            "auto_connect": auto_connect,
            "category": category,
        })
    if truncated:
        warnings.append(f"WLAN 配置超过展示上限 {_MAX_PROFILES} 条，后续配置未分析或未展示")

    open_auto = [p for p in profiles if p["category"] == "open" and p["auto_connect"]]
    open_manual = [p for p in profiles if p["category"] == "open" and not p["auto_connect"]]
    wep = [p for p in profiles if p["category"] == "wep"]
    legacy_cipher = [p for p in profiles if p["category"] == "legacy_cipher"]
    legacy_wpa = [p for p in profiles if p["category"] == "legacy_wpa"]
    unknown = [p for p in profiles if p["category"] == "unknown"]

    def _names(items: list[dict[str, Any]], limit: int = 8) -> str:
        labels = []
        for item in items:
            label = item["ssid"] or item["name"]
            if label and label not in labels:
                labels.append(label)
        text = "、".join(labels[:limit])
        if len(labels) > limit:
            text += f" 等 {len(labels)} 个"
        return text

    if open_auto:
        _add_finding(
            findings, "medium", "wifi_open_auto_connect",
            f"已保存开放 Wi-Fi 且设为自动连接（{len(open_auto)} 个）",
            "开放网络不提供 Wi-Fi 链路层加密，系统会自动连接同名网络，可能被伪造热点（evil twin）或中间人利用："
            + _names(open_auto) + "。",
            "如非必须，删除不用的开放网络配置或改为手动连接；在公共 Wi-Fi 上优先使用 HTTPS/VPN，并关闭自动连接开放网络。",
        )
    if open_manual:
        _add_finding(
            findings, "low", "wifi_open_saved",
            f"已保存开放 Wi-Fi 配置（{len(open_manual)} 个）",
            "以下开放网络已保存为手动连接，未启用链路层加密：" + _names(open_manual) + "。",
            "确认这些网络仍在使用；不再使用的开放网络建议在系统设置中忘记/删除，连接公共 Wi-Fi 时避免处理敏感登录。",
        )
    if wep:
        _add_finding(
            findings, "medium", "wifi_wep_saved",
            f"已保存使用 WEP 的 Wi-Fi 配置（{len(wep)} 个）",
            "WEP 加密存在已知弱点、可被快速破解，等同于不安全的无线链路：" + _names(wep) + "。",
            "将对应路由器升级为 WPA2-AES 或 WPA3，并删除本机旧的 WEP 网络配置。",
        )
    if legacy_cipher:
        _add_finding(
            findings, "low", "wifi_tkip_saved",
            f"已保存使用 TKIP 的 WPA2 配置（{len(legacy_cipher)} 个）",
            "这些 WPA2 配置使用 TKIP 而非 AES/CCMP，属于旧密码学套件：" + _names(legacy_cipher) + "。",
            "如路由器支持，改用 WPA2-AES 或 WPA3；不再使用时删除旧配置。",
        )
    if legacy_wpa:
        _add_finding(
            findings, "low", "wifi_wpa1_saved",
            f"已保存旧版 WPA1 配置（{len(legacy_wpa)} 个）",
            "以下配置使用 WPA1 认证，安全性低于 WPA2/WPA3：" + _names(legacy_wpa) + "。",
            "升级到 WPA2-AES 或 WPA3，并删除不再使用的旧配置。",
        )
    if unknown:
        warnings.append(f"有 {len(unknown)} 个 WLAN 配置的认证/加密方式无法识别，未作风险判定")

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    findings.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["code"], item["title"]))
    profiles.sort(key=lambda item: (item["category"] != "open", not item["auto_connect"],
                                    (item["ssid"] or item["name"]).casefold()))
    result.update({
        "ok": True,
        "status": "warn" if counts["high"] or counts["medium"] else "ok",
        "profiles_dir_present": bool(snapshot.get("profiles_dir_present", True)),
        "profiles": profiles,
        "profile_count": len(profiles),
        "raw_profile_count": raw_profile_count,
        "file_count": int(snapshot.get("file_count") or raw_profile_count or 0),
        "truncated": truncated,
        "auto_connect_count": sum(1 for p in profiles if p["auto_connect"]),
        "open_count": len(open_auto) + len(open_manual),
        "open_auto_count": len(open_auto),
        "wep_count": len(wep),
        "legacy_cipher_count": len(legacy_cipher) + len(legacy_wpa),
        "wpa3_count": sum(1 for p in profiles if p["category"] == "wpa3"),
        "unknown_auth_count": len(unknown),
        "findings": findings,
        "marked_count": counts["high"] + counts["medium"] + counts["low"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "info_count": counts["info"],
        "finding_count": len(findings),
        "warnings": warnings,
        "note": "只读解析 WLAN 配置文件中的 SSID、认证/加密方式与连接模式，不读取或输出 Wi-Fi 密码/密钥，不连接/断开网络，不修改 WLAN 配置或注册表。",
    })
    return result


def scan_wifi_security(*, snapshot: dict[str, Any] | None = None,
                       collector: Callable[[], Any] | None = None,
                       profiles_dir: str | None = None) -> dict[str, Any]:
    """Run read-only saved WLAN security audit."""
    if snapshot is None:
        try:
            snapshot = collector() if collector is not None else _collect_profiles(profiles_dir)
        except Exception as exc:  # noqa: BLE001
            result = _base_result()
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
    if not isinstance(snapshot, dict):
        result = _base_result()
        result["error"] = "Wi-Fi 安全体检采集结果格式无效"
        return result
    return analyze_wifi_security(snapshot)


audit_wifi_security = scan_wifi_security
