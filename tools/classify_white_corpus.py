"""按「系统 DLL : 第三方 DLL : 第三方 EXE/安装器 ≈ 4:3:3」给白样本分类/重采样。

分类依据：
* 类型：PE COFF 的 IMAGE_FILE_DLL；v22/paths 用扩展名；SYS/PYD/MSI 单列。
* 系统：有原始路径的白样本看 C:\\Windows；候选池是哈希名、看版本资源
  ProductName 是否 Microsoft Windows Operating System（快速 version.dll，不读全文件）。
输出：data/corpus/white_composition.csv + data/reports/white_composition.json
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import csv
import json
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CAND = ROOT / "data" / "corpus" / "manifest_benign_v23_candidates.csv"
OUT_CSV = ROOT / "data" / "corpus" / "white_composition.csv"
OUT_JSON = ROOT / "data" / "reports" / "white_composition.json"

_version = ctypes.WinDLL("version", use_last_error=True)
_version.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
_version.GetFileVersionInfoSizeW.restype = wintypes.DWORD
_version.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
_version.GetFileVersionInfoW.restype = wintypes.BOOL
_version.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR,
                                    ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT)]
_version.VerQueryValueW.restype = wintypes.BOOL


def _query(block, key: str) -> str:
    ptr = ctypes.c_void_p()
    length = wintypes.UINT(0)
    if not _version.VerQueryValueW(block, key, ctypes.byref(ptr), ctypes.byref(length)):
        return ""
    if not ptr or not length.value:
        return ""
    return ctypes.wstring_at(ptr, int(length.value / 2)).strip()


def _query_bytes(block, key: str) -> bytes:
    ptr = ctypes.c_void_p()
    length = wintypes.UINT(0)
    if not _version.VerQueryValueW(block, key, ctypes.byref(ptr), ctypes.byref(length)):
        return b""
    if not ptr or not length.value:
        return b""
    return ctypes.string_at(ptr, int(length.value))


def version_fields(path: str) -> tuple[str, str, str]:
    try:
        dummy = wintypes.DWORD(0)
        size = _version.GetFileVersionInfoSizeW(path, ctypes.byref(dummy))
        if not size:
            return "", "", ""
        buf = ctypes.create_string_buffer(int(size))
        if not _version.GetFileVersionInfoW(path, 0, int(size), buf):
            return "", "", ""
        block = ctypes.cast(buf, ctypes.c_void_p)
        raw = _query_bytes(block, "\\VarFileInfo\\Translation")
        langs: list[str] = []
        for i in range(0, len(raw) - 3, 4):
            lang = raw[i] | (raw[i + 1] << 8)
            cp = raw[i + 2] | (raw[i + 3] << 8)
            langs.append(f"{lang:04x}{cp:04x}")
        if not langs:
            langs = ["040904b0", "080404b0", "040c04b0", "041104b0"]
        company = product = desc = ""
        for code in langs:
            company = company or _query(block, f"\\StringFileInfo\\{code}\\CompanyName")
            product = product or _query(block, f"\\StringFileInfo\\{code}\\ProductName")
            desc = desc or _query(block, f"\\StringFileInfo\\{code}\\FileDescription")
            if company or product:
                break
        return company, product, desc
    except Exception:
        return "", "", ""


def pe_is_dll(path: str) -> bool | None:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
        if len(head) < 0x40 or head[:2] != b"MZ":
            return None
        e = int.from_bytes(head[0x3C:0x40], "little")
        if e <= 0 or e + 24 > len(head) or head[e:e + 4] != b"PE\0\0":
            return None
        return bool(int.from_bytes(head[e + 22:e + 24], "little") & 0x2000)
    except OSError:
        return None


def worker(row: dict) -> dict:
    path = str(Path(row["locator"]).resolve())
    is_dll = pe_is_dll(path)
    company, product, desc = version_fields(path)
    return {"sha256": row["sha256"], "source": "candidate", "path": path,
            "is_dll": is_dll, "company": company, "product": product, "desc": desc,
            "size": row["size"]}


def main() -> int:
    cand = list(csv.DictReader(open(CAND, encoding="utf-8", errors="replace")))
    print("candidates", len(cand), flush=True)
    rows: list[dict] = []
    with ProcessPoolExecutor(max_workers=12) as pool:
        for i, r in enumerate(pool.map(worker, cand, chunksize=200), 1):
            rows.append(r)
            if i % 10000 == 0:
                print(f"  {i}", flush=True)

    # v22 良性（有真实路径）
    v22 = [r for r in csv.DictReader(open(ROOT / "data/corpus/manifest_v22_clean.csv",
                                         encoding="utf-8", errors="replace")) if r["label"] == "0"]
    for r in v22:
        p = r["locator"].split("::")[-1]
        ext = Path(p).suffix.lower()
        rows.append({"sha256": r["sha256"], "source": "v22_benign", "path": p,
                     "is_dll": ext in (".dll", ".ocx", ".cpl"), "company": "", "product": "",
                     "desc": "", "size": r["size"], "ext": ext,
                     "windows_path": p.lower().startswith("c:\\windows")})
    # NEWclock 内层
    for r in csv.DictReader(open(ROOT / "data/corpus/manifest_benign_newclock.csv", encoding="utf-8")):
        ext = Path(r["locator"]).suffix.lower()
        rows.append({"sha256": r["sha256"], "source": "newclock_inner", "path": r["locator"],
                     "is_dll": ext in (".dll", ".pyd"), "company": "", "product": "",
                     "desc": "", "size": r["size"], "ext": ext})
    # 用户新增白
    for r in csv.DictReader(open(ROOT / "data/corpus/manifest_benign_user_added.csv", encoding="utf-8")):
        ext = Path(r["locator"]).suffix.lower()
        rows.append({"sha256": r["sha256"], "source": "user_added", "path": r["locator"],
                     "is_dll": False, "company": "", "product": "",
                     "desc": "", "size": r["size"], "ext": ext})

    def classify(r: dict) -> str:
        src = r["source"]
        ext = r.get("ext") or Path(r["path"]).suffix.lower()
        path = str(r["path"])
        if ext == ".sys":
            return "system_driver" if path.lower().startswith("c:\\windows") else "third_driver"
        if ext in (".msi", ".msix", ".appx"):
            return "third_installer"
        if src == "v22_benign":
            if r.get("windows_path"):
                return "system_dll" if r["is_dll"] else "system_exe"
            return "third_dll" if r["is_dll"] else "third_exe"
        # 候选池：ProductName 判定 Windows OS
        product = (r.get("product") or "").lower()
        company = (r.get("company") or "").lower()
        is_win_os = "windows" in product and ("operating system" in product or "windows" in product)
        if r["is_dll"]:
            return "system_dll" if is_win_os else "third_dll"
        if ext in (".exe", "") or r["is_dll"] is False:
            return "third_exe"
        return "other"

    for r in rows:
        r["bucket"] = classify(r)
    with OUT_CSV.open("w", newline="", encoding="utf-8") as fh:
        fields = ["sha256", "source", "path", "size", "is_dll", "company", "product", "desc",
                  "ext", "windows_path", "bucket"]
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    counts = Counter(r["bucket"] for r in rows)
    by_source = defaultdict(Counter)
    for r in rows:
        by_source[r["source"]][r["bucket"]] += 1
    summary = {"total": len(rows), "counts": dict(counts),
               "by_source": {k: dict(v) for k, v in by_source.items()},
               "system_dll": counts["system_dll"], "third_dll": counts["third_dll"],
               "third_exe": counts["third_exe"], "system_exe": counts["system_exe"],
               "third_installer": counts["third_installer"],
               "other": counts["other"]}
    OUT_JSON.write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
