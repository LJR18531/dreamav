"""wave8 样本采集（2025-2026 最近样本 + 真良性官方安装包）。

安全纪律：绝不执行样本；只做 sha256 / PE 头 / PEiD / Authenticode / 内嵌 PE / 引擎静态扫描 /
只读解压。所有源文件只读，选中的样本复制到 data/raw/wave8_*。

用法：
  python tools/harvest_wave8.py --scan            # 枚举+分析+分类+复制+写清单/报告
  python tools/harvest_wave8.py --scan --dry-run  # 只分析，不复制/不写清单
  python tools/harvest_wave8.py --verify          # 逐条 sha256 复核 + 重叠/年份统计
  python tools/harvest_wave8.py --scan --limit 40 --no-engine   # 冒烟

产物：
  data/corpus/manifest_wave8_mal.csv
  data/corpus/manifest_wave8_benign.csv
  data/reports/wave8_harvest.json
  data/reports/wave8_analysis.jsonl（断点续传缓存）
  data/raw/wave8_mal/<family>/<sha12>_<name>
  data/raw/wave8_benign/<vendor>/<sha12>_<name>
"""
from __future__ import annotations

import argparse
import collections
import copy
import csv
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from dreamav.config import Config, load_config  # noqa: E402
from dreamav.packers.peid import PeidMatcher  # noqa: E402
from dreamav.scan.authstream import verify_authenticode_file  # noqa: E402
from dreamav.scan.engine import ScanEngine  # noqa: E402

CORPUS = PROJECT / "data" / "corpus"
RAW_MAL = PROJECT / "data" / "raw" / "wave8_mal"
RAW_BEN = PROJECT / "data" / "raw" / "wave8_benign"
REPORTS = PROJECT / "data" / "reports"
ANALYSIS_JSONL = REPORTS / "wave8_analysis.jsonl"
MAL_CSV = CORPUS / "manifest_wave8_mal.csv"
BEN_CSV = CORPUS / "manifest_wave8_benign.csv"
REPORT_JSON = REPORTS / "wave8_harvest.json"
STAGING = PROJECT / "data" / "raw" / "_wave8_staging"

MAX_BYTES = 300 * 1024 * 1024
MIN_BYTES = 4096
PE_EXT = {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".msi", ".com", ".efi", ".drv"}
MZ = b"MZ"
PE = b"PE\x00\x00"

# 采集源（本机真实目录；只读）
FILE_ROOTS = [
    Path(r"D:\LJR\20260419"),
    Path(r"D:\Downloads"),
]
ZIP_ROOTS = [
    Path(r"D:\LJR\20260419"),
    Path(r"D:\LJR\20260712"),
]
SKIP_DIR_NAMES = {"$recycle.bin", "system volume information", "__pycache__"}
# 枚举阶段直接跳过：正常应用整包/嵌入 Python/火绒组件（不影响 wave8 目标，省 I/O）
SKIP_PATH = re.compile(r"(?i)(Mass\.WinUI|a8c380b5|\=\u70b9\u51fb\u5b89\u88c5\u7b80\u4f53\u4e2d\u6587\u5305\=)")

# 明确不参与恶意判定的正常软件/工具/环境目录（来自 recon 目录名线索）
HARD_NORMAL = re.compile(
    r"(?i)(Mass\.WinUI|a8c380b5|\=\u70b9\u51fb\u5b89\u88c5\u7b80\u4f53\u4e2d\u6587\u5305\=|ARCHPR|WiFi \u5bc6\u7801|Synaptics\u75c5\u6bd2|Smadav|Styler|dControl|"
    r"K7j9aS6dM3J|lightningx for Windows|TcnPeripheral|sdk_demo2|mem_nowledge|Number\\|ampa|"
    r"010EditorPortable|postgresql|sqlmap|Gopeed|PixPin|PopupSnap|ida9\.2|\u5929\(yi\)|\u5f55\u50cf1|"
    r"ASTER|Gopeed|Flash|adobeaudition|NemesisLauncher|Clash|procmon|\u706b\u7ed2\u4fe1\u606f|SpeedFan|speedfan)"
)

# 仿冒/活动路径关键词（银狐系：假 Chrome/WPS/搜狗/钉钉/LetsVPN/快连/VVPS/SG 等）
CAMPAIGN = re.compile(
    r"(?i)(ch[o0]r?[mno]e|chorme|chone|chron|clnrome|chroome|chromasc|chrame|chrrom|chromew|"
    r"goo6wo|goaeglee|gugo64|gooleswo|gg_?windesktop|google_?desktop|googlechrome|win32-?google|"
    r"zh_?chrome|bf-?chrome|stuop-?chrome|chrome_?setnp|chromesetup|chome-?staller|chorme_?setup|chromne|chromex|"
    r"sou?g[o0u]+|sog[o0]u|soggou|sogou|sog\u0447|s\u043eg\u043eu|sogou_?pinyin|sogouliu|sougriq|sougoushuru|"
    r"sougouexpiorer|sougo|sogou-|sogou\.|sogou_|sgwinpysrfin|"
    r"wps|w\.p\.s|officewps|wpsles|wpsdee|wpsca4|wps_?win|win-?64-?wps|win64-?wps|wps_?setup|wps_?office|"
    r"dingtalk|dingding|dding|dingtaik|\u9489\u9489|"
    r"lets?-?vpn|les?k?l?vpn|letsiiivpn|letsvpm|letsvvpn|le\u0447tivpn|leqsvpn|"
    r"kuailian|kuaixcrlespc|klcqievnrutnueg|zh_?kuailian|"
    r"vvps|sg\.?setup|tencent_?meet(ing)?|msteams|"
    r"windows security service|fake google|hctgjhydsaty|j7dvr|mh3du|qidj7|siw4ic|yh\.exe|yt\.exe|"
    r"\u6700\u65b0\u7248|\u6837\u672c|\u75c5\u6bd2|zh_cn|activation64|360c0mpkill|superkill|mbrdrvkiller|"
    r"monsterkiller|firstaidbox|huorong|\u706b\u7ed2|\u706bifen)"
)

# 可信大厂签名（Authenticode ok 且签名主体命中时，才可能作为良性对照）
TRUSTED = re.compile(
    r"(?i)(google|microsoft|tencent|\u817e\u8baf|kingsoft|\u91d1\u5c71|wps|sogou|\u641c\u72d7|"
    r"xunlei|\u8fc5\u96f7|huorong|\u706b\u7ed2|vmware|moonshot|\u6708\u4e4b\u6697\u9762|kimi|"
    r"alibaba|\u963f\u91cc|bytedance|\u5b57\u8282\u8df3\u52a8|baidu|\u767e\u5ea6|cpuid|sweetscape|"
    r"adobe|apple|mozilla|nvidia|intel|\bamd\b|realtek|logitech|zoom|net ease|\u7f51\u6613|"
    r"bilibili|\u54d4\u54e9|iflytek|\u79d1\u5927\u8baf\u98de|qihoo|qihu|360|oracle|jetbrains|notepad\+\+|"
    r"letsgo network|duyou|\u90fd\u6e38|letsvpn)"
)

# 真良性对照：官方安装器/应用路径（且签名可信）
OFFICIAL_BENIGN = re.compile(
    r"(?i)(symantec|setup|installer|install|wps|office|chrome|google|sogou|pinyin|dingtalk|"
    r"vmware|wepe|icpc|sysdiag|hrkill|kimi|qwen|codebuddy|cpuz|cpu-z|xunlei|\u8fc5\u96f7|portable|"
    r"vc_?redist|vcredist|python|sweetscape|010editor|fancontrol|idm|driver|runtime)"
)

# 良性对照只从这些官方渠道取（避免把第三方捆绑包里的系统 DLL 当样本）
BENIGN_OK_PATH = re.compile(
    r"(?i)(20260419\\Programs\\|20260712|\\Programs\.zip|Downloads\\\u7a0b\u5e8f\\|"
    r"Downloads\\GhostDownloader\\Programs\\|AppData\\Local\\)"
)

PACKER_NAMES = re.compile(
    r"(?i)(upx|fsg|armadillo|themida|winlicense|vmprotect|pecompact|aspack|mpress|petite|nspack|"
    r"upolyx|enigma|obsidium|molebox|thinstall|rlpack|packman|kkrunchy|tElock|tElock|"
    r"\.net reactor|confuser|eazfuscator|smartassembly|yoda|pelock|safengine|exe32pack|"
    r"pec2|pec1|neolite|si?s|jdp|DUP|maskpe)"
)

LOCK = threading.Lock()


# ----------------------------------------------------------------- 工具函数
def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_name(name: str, limit: int = 90) -> str:
    name = Path(name).name
    name = re.sub(r"[^\w.\-\u4e00-\u9fff]+", "_", name, flags=re.UNICODE)
    return (name or "sample")[:limit]


def utc_iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def pe_info(data: bytes) -> dict:
    out = {"year": None, "machine": None, "ts_iso": None, "pe": False}
    if len(data) < 0x40 or data[:2] != MZ:
        return out
    try:
        e = struct.unpack_from("<I", data, 0x3C)[0]
        if e + 0x18 > len(data) or data[e:e + 4] != PE:
            return out
        ts = struct.unpack_from("<I", data, e + 8)[0]
        out.update(pe=True, machine=struct.unpack_from("<H", data, e + 4)[0])
        if ts:
            out["year"] = dt.datetime.fromtimestamp(ts, dt.timezone.utc).year
            out["ts_iso"] = dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (struct.error, ValueError, OverflowError):
        pass
    return out


def find_embedded_pe(data: bytes, max_hits: int = 6) -> list[int]:
    hits: list[int] = []
    start = 0x200
    n = len(data)
    while len(hits) < max_hits and start < n:
        idx = data.find(MZ, start)
        if idx < 0:
            break
        start = idx + 2
        if idx + 0x40 > n:
            break
        try:
            e = struct.unpack_from("<I", data, idx + 0x3C)[0]
        except struct.error:
            continue
        if not (0x40 <= e <= 0x1000) or idx + e + 6 > n:
            continue
        if data[idx + e:idx + e + 4] != PE:
            continue
        machine = struct.unpack_from("<H", data, idx + e + 4)[0]
        if machine in (0x14C, 0x8664, 0x1C0, 0x1C4, 0xAA64):
            hits.append(idx)
    return hits


def scan_bytes_for_embedded(path: Path, size: int) -> list[int]:
    try:
        with path.open("rb") as fh:
            if size <= 64 * 1024 * 1024:
                return find_embedded_pe(fh.read())
            head = fh.read(16 * 1024 * 1024)
            fh.seek(max(0, size - 8 * 1024 * 1024))
            tail = fh.read(8 * 1024 * 1024)
        return find_embedded_pe(head + tail)
    except OSError:
        return []


def peek_mz(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(2) == MZ
    except OSError:
        return False


def known_hashes() -> dict[str, str]:
    known: dict[str, str] = {}
    skip = {"manifest_wave8_mal.csv", "manifest_wave8_benign.csv"}
    for p in sorted(CORPUS.glob("manifest*.csv")):
        if p.name in skip:
            continue
        with p.open("r", newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                h = (row.get("sha256") or "").strip()
                if h:
                    known.setdefault(h, p.name)
    return known


# ----------------------------------------------------------------- 枚举
def enumerate_candidates(zip_cap: int = 40 * 1024 * 1024) -> list[dict]:
    cands: list[dict] = []
    seen_file_keys: set[tuple[str, int]] = set()

    for root in FILE_ROOTS:
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIR_NAMES]
            for fn in filenames:
                p = Path(dirpath) / fn
                suffix = p.suffix.lower()
                if suffix not in PE_EXT:
                    continue
                try:
                    st = p.stat()
                except OSError:
                    continue
                if st.st_size < MIN_BYTES or st.st_size > MAX_BYTES:
                    continue
                if SKIP_PATH.search(str(p)):
                    continue
                if not peek_mz(p):
                    continue
                key = (fn.lower(), st.st_size)
                seen_file_keys.add(key)
                cands.append({"kind": "file", "path": str(p), "name": fn,
                              "size": st.st_size, "mtime": st.st_mtime, "source_zip": ""})

    # 归档条目（跳过 Massive 正常应用包与纯 mui）
    seen_zip_keys: set[tuple[str, int]] = set()
    for zroot in ZIP_ROOTS:
        if not zroot.exists():
            continue
        for zp in sorted(zroot.glob("*.zip")):
            if zp.name.lower().startswith(("mass.winui", "aster")):
                continue
            try:
                zf = zipfile.ZipFile(zp)
            except Exception:  # noqa: BLE001
                continue
            with zf:
                for info in zf.infolist():
                    if info.is_dir() or info.file_size < MIN_BYTES or info.file_size > MAX_BYTES:
                        continue
                    base = Path(info.filename).name
                    ext = Path(base).suffix.lower()
                    if ext not in PE_EXT or base.lower().endswith(".mui"):
                        continue
                    key = (base.lower(), info.file_size)
                    if key in seen_file_keys or key in seen_zip_keys:
                        continue
                    if info.file_size > zip_cap:
                        continue
                    seen_zip_keys.add(key)
                    cands.append({"kind": "zip", "path": str(zp), "entry": info.filename,
                                  "name": base, "size": info.file_size,
                                  "mtime": dt.datetime(*info.date_time, tzinfo=dt.timezone.utc).timestamp(),
                                  "source_zip": zp.name})

    def prio(c: dict) -> tuple:
        p = c.get("entry") or c["path"]
        if CAMPAIGN.search(p):
            grp = 0
        elif OFFICIAL_BENIGN.search(p):
            grp = 1
        else:
            grp = 2
        return (grp, c["size"])

    # 优先级：活动路径（小文件先跑）> 官方安装器（良性对照）> 其他
    cands.sort(key=prio)
    return cands


# ----------------------------------------------------------------- 分析
_TLS = threading.local()


def get_engine(no_engine: bool) -> ScanEngine | None:
    if no_engine:
        return None
    eng = getattr(_TLS, "engine", None)
    if eng is None:
        d = copy.deepcopy(load_config().data)
        d["cache"]["enabled"] = False
        d["logging"]["security_log_enabled"] = False
        d["scan"]["workers"] = 1
        eng = ScanEngine(config=Config(data=d), use_cnn=False, use_vision=False)
        _TLS.engine = eng
    return eng


def analyze(cand: dict, no_engine: bool, idx: int) -> dict:
    t0 = time.time()
    path = Path(cand["path"])
    tmp_path: Path | None = None
    try:
        if cand["kind"] == "zip":
            STAGING.mkdir(parents=True, exist_ok=True)
            tmp_dir = STAGING / f"w{idx:05d}"
            tmp_dir.mkdir(parents=True, exist_ok=True)
            tmp_path = tmp_dir / safe_name(cand["name"])
            with zipfile.ZipFile(path) as zf, zf.open(cand["entry"]) as src, tmp_path.open("wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            path = tmp_path
        size = cand["size"]
        digest = sha256_file(path)
        with path.open("rb") as fh:
            head = fh.read(0x1000)
        info = pe_info(head)
        sig = verify_authenticode_file(path)
        signer = (sig.signer_org or sig.signer_subject or "").strip()
        peid = PeidMatcher()
        with path.open("rb") as fh:
            scanbuf = fh.read(512 * 1024)
        hits = peid.scan(scanbuf)
        packer_hits = [h.name for h in hits if PACKER_NAMES.search(h.name)]
        embedded = scan_bytes_for_embedded(path, size)
        camp = bool(CAMPAIGN.search(cand.get("entry") or cand["path"]))
        hard_normal = bool(HARD_NORMAL.search(cand.get("entry") or cand["path"]))
        trusted = sig.status == "ok" and bool(TRUSTED.search(signer))
        result = {
            "sha256": digest, "size": size, "kind": "zip" if cand["kind"] == "zip" else "file",
            "src": cand["path"], "entry": cand.get("entry", ""), "name": cand["name"],
            "mtime": cand["mtime"], "year": info["year"], "ts_iso": info["ts_iso"], "pe": info["pe"],
            "sig": sig.status, "signer": signer[:180], "campaign": camp, "hard_normal": hard_normal,
            "trusted": trusted, "peid": [h.name for h in hits[:6]], "packer": packer_hits,
            "embedded": embedded, "engine": None, "elapsed": 0.0, "tmp": str(path),
        }
        # 只对可能入选的候选跑引擎（跳过硬正常目录和可信签名官方路径）
        need_engine = not no_engine and not hard_normal and not (
            trusted and OFFICIAL_BENIGN.search(cand.get("entry") or cand["path"])
        )
        if need_engine:
            eng = get_engine(False)
            try:
                r = eng.scan_file(str(path))
                result["engine"] = {
                    "verdict": r.verdict.value, "score": round(float(r.score), 4),
                    "detection": r.detection[:120], "packer": (r.packer or {}).get("name") if r.packer else None,
                    "reasons": (r.reasons or [])[:4],
                }
                if r.packer and PACKER_NAMES.search(str((r.packer or {}).get("name", ""))):
                    if (r.packer or {}).get("name") not in result["packer"]:
                        result["packer"].append((r.packer or {}).get("name"))
            except Exception as exc:  # noqa: BLE001
                result["engine"] = {"verdict": "error", "score": 0.0, "error": type(exc).__name__}
        result["elapsed"] = round(time.time() - t0, 2)
        return result
    except Exception as exc:  # noqa: BLE001
        return {"sha256": "", "size": cand["size"], "src": cand["path"], "entry": cand.get("entry", ""),
                "name": cand["name"], "error": f"{type(exc).__name__}: {exc}", "elapsed": round(time.time() - t0, 2)}


# ----------------------------------------------------------------- 分类
def brand_of(text: str) -> str:
    t = text.lower()
    if re.search(r"ch[o0]r?[mno]e|chorme|chone|chron|clnrome|chroome|chrom|chrame|goo6wo|goaeglee|gugo64|gooleswo|google|gg_?windesktop|bf-chrome|stuop-chrome|chromne|chrome", t):
        return "FakeChrome"
    if re.search(r"sou?g[o0u]+|sog[o0]u|soggou|sogou|sog\u0447|s\u043eg\u043eu|sgwinpysrfin", t):
        return "FakeSogou"
    if re.search(r"wps|w\.p\.s|officewps|wpsles|wpsdee|wpsca4", t):
        return "FakeWPS"
    if re.search(r"dingtalk|dingding|dding|dingtaik", t):
        return "FakeDingTalk"
    if re.search(r"lets?-?vpn|les?k?l?vpn|letsiiivpn|letsvpm|letsvvpn|le\u0447tivpn|leqsvpn|kuailian|kuaixcrlespc|klcqievnrutnueg", t):
        return "FakeLetsVPN"
    if re.search(r"vvps", t):
        return "FakeVVPS"
    if re.search(r"sg\.?setup", t):
        return "FakeSGSetup"
    if re.search(r"tencent_?meet|msteams", t):
        return "FakeTencentMeeting"
    if re.search(r"windows security service|windows\.exe|zh_cn|activation64", t):
        return "FakeSystemLure"
    if re.search(r"huorong|\u706b\u7ed2|\u706bifen", t):
        return "FakeHuorong"
    if re.search(r"\u6837\u672c|\u75c5\u6bd2|\u6700\u65b0\u7248|fake", t):
        return "SilverFox.Bait"
    return "SilverFox.Unclassified"


def evidence_str(r: dict) -> str:
    parts = []
    path = r.get("entry") or r["src"]
    parts.append(f"path={brand_of(path)}")
    parts.append(f"auth={r.get('sig')}")
    if r.get("signer"):
        parts.append(f"signer={r['signer'][:60]}")
    if r.get("packer"):
        parts.append("peid=" + ",".join(dict.fromkeys(str(x) for x in r["packer"]))[:80])
    if r.get("embedded"):
        parts.append(f"embedded={len(r['embedded'])}@{r['embedded'][0]}")
    if r.get("engine"):
        e = r["engine"]
        parts.append(f"engine={e.get('score')}:{e.get('verdict')}" + (f":{e.get('packer')}" if e.get("packer") else ""))
    else:
        parts.append("engine=skipped_no_engine")
    if r.get("campaign"):
        parts.append("pathkw=1")
    parts.append(f"year={r.get('year')}")
    parts.append("src=" + (r.get("entry") or r["src"]).replace(";", ",")[:160])
    return ";".join(parts)


def classify(r: dict) -> tuple[int, str]:
    """返回 (label, reason)。label=-1 表示排除。"""
    if not r.get("sha256") or r.get("error"):
        return -1, "hash_error"
    camp = r["campaign"]
    hard = r["hard_normal"]
    trusted = r["trusted"]
    strong = r["sig"] == "mismatch" or bool(r["embedded"]) or bool(r["packer"])
    weak = r["sig"] in ("unsigned", "mismatch", "unparsable") or (r["sig"] == "ok" and not trusted)
    eng = r.get("engine") or {}
    e_verdict = eng.get("verdict")
    e_score = float(eng.get("score") or 0.0)
    e_mal = e_verdict == "malicious" or e_score >= 0.75
    e_susp = e_verdict == "suspicious" or e_score >= 0.35

    if trusted and r["sig"] == "ok":
        # 可信签名：只把官方安装器/应用收为良性；仿冒路径若是不同品牌则排除
        path = r.get("entry") or r["src"]
        if camp and not OFFICIAL_BENIGN.search(path):
            return -1, "trusted_signer_nonofficial"
        if OFFICIAL_BENIGN.search(path) and BENIGN_OK_PATH.search(path):
            return 0, "trusted_signer_official"
        return -1, "trusted_signer_noninstaller"
    if hard:
        return -1, "hard_normal_dir"
    if camp and weak:
        return 1, "campaign_path+unsigned/unknown_signer"
    if strong and (camp or e_mal):
        return 1, "strong_static_evidence"
    if e_mal and (camp or strong or weak):
        return 1, "engine_malicious"
    if camp and e_susp and weak:
        return 1, "campaign_path+engine_suspicious"
    if camp and (r["year"] or 0) >= 2024:
        return -1, "campaign_path_no_static_evidence"
    return -1, "insufficient_evidence"


def vendor_of(r: dict) -> str:
    s = (r.get("signer") or "").lower()
    table = [
        ("microsoft", "Microsoft"), ("google", "Google"), ("tencent", "Tencent"), ("kingsoft", "Kingsoft"),
        ("sogou", "Sogou"), ("xunlei", "Xunlei"), ("huorong", "Huorong"), ("vmware", "VMware"),
        ("moonshot", "Moonshot"), ("kimi", "Moonshot"), ("cpuid", "CPUID"), ("sweetscape", "SweetScape"),
        ("alibaba", "Alibaba"), ("bytedance", "ByteDance"), ("baidu", "Baidu"), ("adobe", "Adobe"),
        ("apple", "Apple"), ("mozilla", "Mozilla"), ("nvidia", "NVIDIA"), ("intel", "Intel"),
        ("realtek", "Realtek"), ("logitech", "Logitech"), ("zoom", "Zoom"), ("oracle", "Oracle"),
        ("jetbrains", "JetBrains"), ("qihoo", "Qihoo360"), ("360", "Qihoo360"),
    ]
    for key, name in table:
        if key in s:
            return name
    return "Other"


# ----------------------------------------------------------------- 主流程
def load_cached() -> dict[str, dict]:
    out: dict[str, dict] = {}
    if ANALYSIS_JSONL.exists():
        with ANALYSIS_JSONL.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                key = f"{r.get('src')}::{r.get('entry')}::{r.get('size')}"
                out[key] = r
    return out


def cmd_scan(args) -> int:
    t0 = time.time()
    known = known_hashes()
    print(f"[wave8] known manifest sha256 = {len(known)}", flush=True)
    cands = enumerate_candidates(args.zip_cap_mb * 1024 * 1024)
    if args.limit:
        cands = cands[: args.limit]
    print(f"[wave8] candidates = {len(cands)} (files+zip entries, size {MIN_BYTES}..{MAX_BYTES})", flush=True)

    cached = load_cached()
    results: list[dict] = []
    todo: list[dict] = []
    for i, c in enumerate(cands):
        key = f"{c['path']}::{c.get('entry','')}::{c['size']}"
        if key in cached and not args.force:
            results.append(cached[key])
        else:
            todo.append(c)
    print(f"[wave8] cached={len(results)} todo={len(todo)} threads={args.threads}", flush=True)

    if args.classify_only:
        print("[wave8] classify-only: skipping analysis, using cached results", flush=True)
        todo = []

    if todo:
        ANALYSIS_JSONL.parent.mkdir(parents=True, exist_ok=True)
        done = 0
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            futs = {pool.submit(analyze, c, args.no_engine, i): c for i, c in enumerate(todo)}
            for fut in as_completed(futs):
                r = fut.result()
                results.append(r)
                done += 1
                with LOCK:
                    with ANALYSIS_JSONL.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(r, ensure_ascii=False) + "\n")
                if done % 20 == 0 or done == len(todo):
                    print(f"  analyzed {done}/{len(todo)} elapsed={time.time()-t0:.0f}s last={r.get('name','?')[:50]}", flush=True)

    # 去重 + 与已知清单零重叠
    rows_mal: list[dict] = []
    rows_ben: list[dict] = []
    excluded: list[dict] = []
    seen: set[str] = set()
    dup_known = 0
    for r in results:
        h = r.get("sha256")
        if not h:
            excluded.append({**r, "reason": "hash_error"})
            continue
        if h in known:
            dup_known += 1
            continue
        if h in seen:
            continue
        label, reason = classify(r)
        if label < 0:
            excluded.append({**r, "reason": reason})
            continue
        seen.add(h)
        row = {
            "sha256": h, "label": str(label), "size": str(r["size"]),
            "family": brand_of(r.get("entry") or r["src"]) if label == 1 else "benign",
            "kind": (Path(r["name"]).suffix.lower().lstrip(".") or "bin"),
            "timestamp": r.get("ts_iso") or utc_iso(r.get("mtime") or time.time()),
            "source": evidence_str(r),
            "_r": r, "_reason": reason,
        }
        if label == 1:
            fam = brand_of(r.get("entry") or r["src"])
            year = r.get("year")
            row["family"] = fam if fam.startswith("SilverFox") else f"{fam}.{year or 'NA'}"
            rows_mal.append(row)
        else:
            row["family"] = "benign"
            row["source"] = f"{evidence_str(r)};vendor={vendor_of(r)}"
            rows_ben.append(row)
    print(f"[wave8] mal={len(rows_mal)} benign={len(rows_ben)} excluded={len(excluded)} dup_known={dup_known}", flush=True)

    if args.dry_run:
        print("[wave8] dry-run: no copy / no manifest", flush=True)
        _write_report(rows_mal, rows_ben, excluded, known, t0, dry_run=True)
        return 0

    # 复制 + 写清单
    RAW_MAL.mkdir(parents=True, exist_ok=True)
    RAW_BEN.mkdir(parents=True, exist_ok=True)
    for row in rows_mal:
        r = row["_r"]
        fam = safe_name(row["family"], 60)
        dst = RAW_MAL / fam / f"{row['sha256'][:12]}_{safe_name(r['name'])}"
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(r["tmp"], dst)
            row["locator"] = str(dst)
        except OSError as exc:
            row["locator"] = ""
            excluded.append({**r, "reason": f"copy_failed:{exc}"})
    for row in rows_ben:
        r = row["_r"]
        ven = safe_name(vendor_of(r), 40)
        dst = RAW_BEN / ven / f"{row['sha256'][:12]}_{safe_name(r['name'])}"
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(r["tmp"], dst)
        except OSError:
            excluded.append({**r, "reason": "copy_failed"})

    rows_mal = [r for r in rows_mal if r.get("locator")]
    write_manifest(rows_mal, MAL_CSV)
    write_manifest(rows_ben, BEN_CSV)
    report = _write_report(rows_mal, rows_ben, excluded, known, t0, dry_run=False)
    if args.cleanup and STAGING.exists():
        shutil.rmtree(STAGING, ignore_errors=True)
    print(f"[wave8] wrote {MAL_CSV} ({len(rows_mal)}) / {BEN_CSV} ({len(rows_ben)})", flush=True)
    print(f"[wave8] report -> {REPORT_JSON}", flush=True)
    return 0


def write_manifest(rows: list[dict], path: Path) -> None:
    cols = ["sha256", "label", "size", "family", "kind", "locator", "timestamp", "source"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in cols})


def _write_report(rows_mal, rows_ben, excluded, known, t0, dry_run: bool) -> dict:
    def dist(rows, key):
        return dict(collections.Counter(str(key(r)) for r in rows).most_common())

    rep = {
        "generated_at": utc_iso(time.time()),
        "elapsed_s": round(time.time() - t0, 1),
        "dry_run": dry_run,
        "mal_count": len(rows_mal),
        "benign_count": len(rows_ben),
        "mal_families": dist(rows_mal, lambda r: r["family"]),
        "mal_years": dist(rows_mal, lambda r: (r.get("_r") or {}).get("year")),
        "benign_years": dist(rows_ben, lambda r: (r.get("_r") or {}).get("year")),
        "benign_vendors": dist(rows_ben, lambda r: vendor_of(r.get("_r") or {})),
        "mal_signer": dist(rows_mal, lambda r: (r.get("_r") or {}).get("sig")),
        "mal_embedded": sum(1 for r in rows_mal if (r.get("_r") or {}).get("embedded")),
        "mal_packer": sum(1 for r in rows_mal if (r.get("_r") or {}).get("packer")),
        "mal_engine": dist(rows_mal, lambda r: ((r.get("_r") or {}).get("engine") or {}).get("verdict")),
        "excluded": len(excluded),
        "excluded_reasons": dist(excluded, lambda r: r.get("reason")),
        "excluded_samples": [
            {k: r.get(k) for k in ("src", "entry", "name", "year", "sig", "signer", "reason")}
            for r in excluded[:200]
        ],
        "known_manifest_hashes": len(known),
        "overlap_known": sum(1 for r in rows_mal + rows_ben if r["sha256"] in known),
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    REPORT_JSON.write_text(json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
    return rep


# ----------------------------------------------------------------- 验收
def hash_locator(locator: str, kind: str) -> str:
    """对 manifest locator 复核 sha256；kind=zip 时读压缩包条目。"""
    if kind == "zip" and "::" in locator:
        zpath, entry = locator.split("::", 1)
        with zipfile.ZipFile(zpath) as zf, zf.open(entry) as fh:
            h = hashlib.sha256()
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
            return h.hexdigest()
    return sha256_file(Path(locator))


def cmd_verify(args) -> int:
    sys.path.insert(0, str(PROJECT))
    from dreamav.data.corpus import load_manifest

    known = known_hashes()
    # 区分「原始 28,985 条」/ lead 新生成的 v10 语料 / wave8 heldout，分别报重叠
    orig_known: set[str] = set()
    v10_known: set[str] = set()
    heldout: set[str] = set()
    for p in sorted(CORPUS.glob("manifest*.csv")):
        if p.name in ("manifest_wave8_mal.csv", "manifest_wave8_benign.csv"):
            continue
        target = orig_known
        if p.name == "manifest_wave8_heldout.csv":
            target = heldout
        elif p.name.startswith("manifest_v10"):
            target = v10_known
        with p.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                h = (row.get("sha256") or "").strip()
                if h:
                    target.add(h)
    out = {"generated_at": utc_iso(time.time()), "manifests": {}}
    total_mal = total_ben = 0
    failures = []
    for label, path in (("mal", MAL_CSV), ("benign", BEN_CSV)):
        if not path.exists():
            print(f"MISSING {path}")
            continue
        samples = load_manifest(path)
        seen = set()
        bad = 0
        years = collections.Counter()
        fams = collections.Counter()
        for s in samples:
            if s.sha256 in seen:
                bad += 1
            seen.add(s.sha256)
            try:
                h = hash_locator(s.locator, s.kind)
            except OSError as exc:
                failures.append({"sha256": s.sha256, "locator": s.locator, "error": str(exc)})
                continue
            if h != s.sha256:
                failures.append({"sha256": s.sha256, "locator": s.locator, "actual": h})
            # 年（PE header）：file 直接读；zip 条目读前 4KB
            try:
                if s.kind == "zip" and "::" in s.locator:
                    zpath, entry = s.locator.split("::", 1)
                    with zipfile.ZipFile(zpath) as zf, zf.open(entry) as fh:
                        info = pe_info(fh.read(0x1000))
                else:
                    with open(s.locator, "rb") as fh:
                        info = pe_info(fh.read(0x1000))
                years[str(info["year"])] += 1
            except OSError:
                years["None"] += 1
            fams[s.family] += 1
        ov_orig = sum(1 for s in samples if s.sha256 in orig_known)
        ov_v10 = sum(1 for s in samples if s.sha256 in v10_known)
        ov_held = sum(1 for s in samples if s.sha256 in heldout)
        out["manifests"][label] = {
            "path": str(path), "count": len(samples), "unique_sha256": len(seen),
            "duplicate_rows": bad, "sha256_mismatch": len(failures),
            "overlap_original_28985": ov_orig, "overlap_v10": ov_v10,
            "overlap_wave8_heldout": ov_held,
            "by_year": dict(years), "by_family": dict(fams),
        }
        if label == "mal":
            total_mal = len(samples)
        else:
            total_ben = len(samples)
        print(f"[{label}] count={len(samples)} unique={len(seen)} mismatch={len(failures)} "
              f"overlap_orig={ov_orig} overlap_v10={ov_v10} overlap_heldout={ov_held}")
        print(f"   years={dict(years)}")
        print(f"   families(top)={dict(fams.most_common(12))}")
    out["total_mal"] = total_mal
    out["total_benign"] = total_ben
    out["failures"] = failures[:100]
    out["all_pass"] = not failures \
        and out["manifests"].get("mal", {}).get("overlap_original_28985", 1) == 0 \
        and out["manifests"].get("mal", {}).get("overlap_wave8_heldout", 1) == 0 \
        and out["manifests"].get("benign", {}).get("overlap_original_28985", 1) == 0 \
        and out["manifests"].get("benign", {}).get("overlap_wave8_heldout", 1) == 0
    REPORT_JSON.parent.mkdir(parents=True, exist_ok=True)
    (REPORTS / "wave8_verify.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[verify] all_pass={out['all_pass']} failures={len(failures)} -> {REPORTS / 'wave8_verify.json'}")
    return 0 if out["all_pass"] else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--no-engine", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--cleanup", action="store_true")
    ap.add_argument("--zip-cap-mb", type=int, default=40,
                    help="zip 条目分析上限 MB（默认 40；时间盒模式下保持默认）")
    ap.add_argument("--classify-only", action="store_true",
                    help="不重新分析，直接用 analysis.jsonl 缓存重新分类/写盘")
    args = ap.parse_args(argv)
    if args.verify:
        return cmd_verify(args)
    if args.scan:
        return cmd_scan(args)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
