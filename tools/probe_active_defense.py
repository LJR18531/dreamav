"""只读盘点本机主动防御（HIPS）实现：内核驱动能力、minifilter 高度、ELAM、用户态服务。

用途：看商业安全软件（火绒 / 冰盾 / 360 等）的主动防御是怎么搭的，给 DreamAV 的
R3/R0 设计做对照。**只读**：不加载/不停止服务、不改注册表、不读规则库内容、
不触碰对方自保，只读服务配置、驱动文件与 PE 导入表。

用法::

    .venv\\Scripts\\python.exe tools/probe_active_defense.py
    .venv\\Scripts\\python.exe tools/probe_active_defense.py --out artifacts/hips.json
    .venv\\Scripts\\python.exe tools/probe_active_defense.py --match "huorong|idefender|360"
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None

SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"

# 驱动能力 → 用于识别的内核/用户态 API 关键字
CAP_APIS: dict[str, tuple[str, ...]] = {
    "minifilter": ("fltregisterfilter", "fltstartfiltering", "fltunregisterfilter"),
    "object_callbacks": (
        "obregistercallbacks", "psetcreateprocessnotifyroutine", "pssetcreatethreadnotifyroutine",
        "pssetloadimagenotifyroutine", "pssetcreatesectionnotifyroutine", "notifyroutineex",
    ),
    "registry_callbacks": ("cmregistercallback", "cmregistercallbackex", "cmsetcallback"),
    "wfp": ("fwpscalloutregister", "fwpmengineopen", "fwpmfilteradd", "fwpmsublayeradd",
            "fwpmprovideradd"),
    "ndis": ("ndisregisterprotocol", "ndisminiportregister", "ndisfregisterfilterdriver"),
    "etw": ("etwregister", "etwunregister"),
    "self_protection": ("psisetprotectedprocess", "psgetprocesssignaturelevel", "seaccesscheck"),
    "process_memory": ("mmcopyvirtualmemory", "pslookupprocessbyprocessid",
                       "zwreadvirtualmemory", "ntreadvirtualmemory"),
    "device_io": ("iocreatedevice", "iocreatefile", "deviceiocontrol"),
}

STRONG_CAPS = {"minifilter", "object_callbacks", "registry_callbacks", "wfp", "ndis",
               "self_protection", "process_memory"}


def _read_services() -> list[dict]:
    if winreg is None:
        return []
    items: list[dict] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY) as root:
            index = 0
            while True:
                try:
                    name = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                entry = {"name": name}
                try:
                    with winreg.OpenKey(root, name) as key:
                        for attr, field in (("ImagePath", "image"), ("DisplayName", "display"),
                                            ("Type", "type"), ("Start", "start"),
                                            ("ObjectName", "account")):
                            try:
                                value, _ = winreg.QueryValueEx(key, attr)
                                entry[field] = value
                            except OSError:
                                continue
                except OSError:
                    continue
                items.append(entry)
    except OSError:
        return []
    return items


def _driver_states(names: list[str]) -> dict[str, str]:
    states: dict[str, str] = {}
    for name in names:
        try:
            completed = subprocess.run(
                ["sc.exe", "query", name], capture_output=True, text=True, timeout=10,
                encoding="utf-8", errors="replace",
            )
        except (OSError, subprocess.SubprocessError):
            continue
        text = completed.stdout or ""
        for line in text.splitlines():
            if "STATE" in line and ":" in line:
                parts = line.split(":", 1)[1].strip().split()
                states[name] = parts[-1] if parts else ""
                break
    return states


def _signers(paths: list[str]) -> dict[str, str]:
    """批量取签名主体（只读；失败返回空）。"""
    if not paths:
        return {}
    script = (
        "$ErrorActionPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        "$out=@();"
        "foreach($p in $env:PROBE_PATHS -split ';'){"
        " $s=Get-AuthenticodeSignature -FilePath $p;"
        " $out += [pscustomobject]@{path=$p;subject=[string]$s.SignerCertificate.Subject}"
        "};"
        "$out | ConvertTo-Json -Compress"
    )
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=120, encoding="utf-8", errors="replace",
            env={**__import__("os").environ, "PROBE_PATHS": ";".join(paths)},
        )
        payload = json.loads((completed.stdout or "[]").strip().lstrip("\ufeff"))
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}
    if isinstance(payload, dict):
        payload = [payload]
    return {str(item.get("path")): str(item.get("subject") or "") for item in payload or []}


def _file_imports(path: Path) -> tuple[int, set[str]]:
    if pefile is None or not path.is_file():
        return 0, set()
    try:
        pe = pefile.PE(str(path), fast_load=False)
    except Exception:
        return 0, set()
    names: set[str] = set()
    total = 0
    try:
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            for item in entry.imports or []:
                total += 1
                if item.name:
                    names.add(item.name.decode("latin-1", "replace").lower())
    finally:
        pe.close()
    return total, names


def _capabilities(names: set[str]) -> dict[str, list[str]]:
    caps: dict[str, list[str]] = {}
    for cap, apis in CAP_APIS.items():
        hits = sorted(api for api in apis if api in names)
        if hits:
            caps[cap] = hits
    return caps


def _expand_image(image: str) -> Path | None:
    text = str(image or "").strip().strip('"')
    if not text:
        return None
    if text.lower().startswith("system32\\"):
        import os
        return Path(os.environ.get("SystemRoot", r"C:\Windows")) / text
    if text.lower().startswith("\\systemroot\\"):
        import os
        return Path(os.environ.get("SystemRoot", r"C:\Windows")) / text[len("\\systemroot\\"):]
    if text.lower().startswith("\\??\\"):
        text = text[4:]
    return Path(text)


def main() -> int:
    parser = argparse.ArgumentParser(description="只读盘点本机主动防御实现")
    parser.add_argument("--out", default="", help="JSON 输出路径")
    parser.add_argument("--match", default="huorong|hips|idefender|imonitor|360|kingsoft|qax",
                        help="用户态服务/驱动名匹配（正则，忽略大小写）")
    parser.add_argument("--driver-file", action="append", default=[],
                        help="额外分析的驱动文件（未注册服务/历史组件），可重复")
    args = parser.parse_args()
    import re

    pattern = re.compile(args.match, re.IGNORECASE)
    services = _read_services()
    kernel: list[dict] = []
    for entry in services:
        try:
            stype = int(entry.get("type") or 0)
        except (TypeError, ValueError):
            stype = 0
        if stype not in (1, 2):  # 1=内核驱动 2=文件系统驱动
            continue
        image_path = _expand_image(str(entry.get("image") or ""))
        if image_path is None or not image_path.is_file():
            continue
        total, imports = _file_imports(image_path)
        caps = _capabilities(imports)
        if not (caps.keys() & STRONG_CAPS) and not pattern.search(
            str(entry.get("display") or "") + str(entry.get("image") or "")
        ):
            continue
        kernel.append({
            "service": entry["name"],
            "display": entry.get("display") or "",
            "image": str(image_path),
            "start": entry.get("start"),
            "imports": total,
            "capabilities": caps,
            "score": len(caps.keys() & STRONG_CAPS),
        })

    # minifilter 高度
    minifilters: list[dict] = []
    if winreg is not None:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY) as root:
                index = 0
                while True:
                    try:
                        name = winreg.EnumKey(root, index)
                    except OSError:
                        break
                    index += 1
                    try:
                        with winreg.OpenKey(root, name + r"\Instances") as inst:
                            sub = 0
                            while True:
                                try:
                                    child = winreg.EnumKey(inst, sub)
                                except OSError:
                                    break
                                sub += 1
                                try:
                                    with winreg.OpenKey(inst, child) as ck:
                                        altitude, _ = winreg.QueryValueEx(ck, "Altitude")
                                        minifilters.append({
                                            "service": name,
                                            "instance": child,
                                            "altitude": str(altitude),
                                        })
                                except OSError:
                                    continue
                    except OSError:
                        continue
        except OSError:
            pass

    # 未注册服务/历史组件：显式传入的驱动文件也做同样的导入分析
    for text in args.driver_file:
        path = Path(text)
        if not path.is_file():
            continue
        total, imports = _file_imports(path)
        caps = _capabilities(imports)
        kernel.append({
            "service": "(archived)",
            "display": path.name,
            "image": str(path),
            "start": None,
            "imports": total,
            "capabilities": caps,
            "score": len(caps.keys() & STRONG_CAPS),
            "archived": True,
        })

    kernel.sort(key=lambda item: (-item["score"], item["service"]))
    states = _driver_states([item["service"] for item in kernel if item["service"] != "(archived)"])
    signers = _signers([item["image"] for item in kernel])
    for item in kernel:
        item["state"] = states.get(item["service"], "")
        item["signer"] = signers.get(item["image"], "")
        item["elam"] = "Early Launch" in item["signer"]

    user_services = []
    for entry in services:
        try:
            stype = int(entry.get("type") or 0)
        except (TypeError, ValueError):
            stype = 0
        if stype in (1, 2):
            continue
        haystack = " ".join(str(entry.get(key) or "") for key in ("name", "display", "image"))
        if pattern.search(haystack):
            user_services.append({
                "name": entry["name"],
                "display": entry.get("display") or "",
                "image": entry.get("image") or "",
                "start": entry.get("start"),
            })

    summary = {
        "kernel_drivers": len(kernel),
        "with_minifilter": sum(1 for item in kernel if "minifilter" in item["capabilities"]),
        "with_object_callbacks": sum(
            1 for item in kernel if "object_callbacks" in item["capabilities"]),
        "with_wfp": sum(1 for item in kernel if "wfp" in item["capabilities"]),
        "with_ndis": sum(1 for item in kernel if "ndis" in item["capabilities"]),
        "elam": [item["service"] for item in kernel if item["elam"]],
        "minifilters": len(minifilters),
        "user_services": len(user_services),
    }
    report = {
        "kernel_drivers": kernel,
        "minifilters": sorted(minifilters, key=lambda x: float(x["altitude"] or 0)),
        "user_services": user_services,
        "summary": summary,
    }
    text = json.dumps(report, ensure_ascii=False, indent=1)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"JSON -> {out}")
    else:
        print(text)
    print(
        "摘要：内核驱动 {kernel_drivers}（minifilter {with_minifilter}、对象回调 "
        "{with_object_callbacks}、WFP {with_wfp}、NDIS {with_ndis}），"
        "ELAM={elam}，minifilter 实例 {minifilters}，用户态服务 {user_services}".format(**summary)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

