"""从本地标注训练集构建烛龙 DNA 家族库（data/cobra/dna.json）。

策略：
- 仅使用有明确家族标签、训练样本数 >= 2 的家族，排除 HEUR/UDS/Generic/PUA/工具类泛标签；
- 每个家族取跨样本出现次数最多的片段（上限 --cap），可覆盖变体共同代码；
- 从白样本目录抽样提取片段作为背景，剔除出现在良性文件里的公共片段；
- DNA 默认匹配要求 sample_coverage >= 0.30（见 dreamav/cobra/dna.py）。

用法（项目根目录）：
    .venv\\Scripts\\python.exe tools\\build_cobra_dna.py
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav.cobra.dna import dna_default_path, extract_dna_fragments

EXCLUDE_RE = re.compile(
    r"(HEUR|UDS|Generic|Unknown|Bazaar|not-a-virus|RiskTool|AdWare|Downloader|"
    r"huorong_quarantine|Packed\.|ConnectWise|NetSupport)",
    re.IGNORECASE,
)


def read_labels(manifest: Path) -> dict[str, str]:
    labels: dict[str, str] = {}
    with manifest.open(encoding="utf-8", errors="ignore", newline="") as f:
        for row in csv.DictReader(f):
            if str(row.get("label")) == "1":
                labels[row["sha256"].lower()] = (row.get("family") or "").strip()
    return labels


def normalize_family(label: str) -> str:
    """去除杀软启发式前缀，合并同一家族的 HEUR/UDS 检出（如
    HEUR.Flooder.Win32.CoreWarrior.a / UDS.Flooder.Win32.CoreWarrior.a
    → Flooder.Win32.CoreWarrior.a），只做标签归一化，不改变样本与过滤规则。"""
    text = str(label or "").strip()
    text = re.sub(r"^(?:HEUR|UDS)\.", "", text, flags=re.IGNORECASE)
    return text.strip()


def family_of(path: Path, labels: dict[str, str]) -> str:
    return normalize_family(labels.get(path.name.split(".")[0].lower(), ""))


def collect_white(root: Path, limit: int, seed: int) -> list[Path]:
    if not root.is_dir() or limit <= 0:
        return []
    files: list[Path] = []
    for dp, _dn, fn in os.walk(root):
        for name in fn:
            files.append(Path(dp) / name)
    files.sort()
    random.Random(seed).shuffle(files)
    return files[:limit]


def collect_go_white(root: Path) -> list[Path]:
    """收集白样本目录中的 Go 二进制作为背景。

    Go 编译产物共享大量 runtime/标准库机器码，12 字节 DNA 窗口足以在良性 Go 程序
    之间大量命中；仅随机抽样 300 个白样本几乎覆盖不到（Go 二进制占比约 0.1%），
    因此对所有白样本只读头部标记，显式加入背景片段过滤。
    """
    out: list[Path] = []
    if not root.is_dir():
        return out
    for dp, _dn, fn in os.walk(root):
        for name in fn:
            p = Path(dp) / name
            try:
                with p.open("rb") as f:
                    head = f.read(256 * 1024)
            except Exception:
                continue
            if b"Go build ID:" in head or b"go.buildid" in head:
                out.append(p)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", default=str(ROOT / "data/dataset/train/black"))
    ap.add_argument("--white", default=str(ROOT / "data/dataset/test/white"))
    ap.add_argument("--manifest", default=str(ROOT / "data/corpus/manifest_black_all.csv"))
    ap.add_argument("--out", default=str(dna_default_path()))
    ap.add_argument("--cap", type=int, default=2048)
    ap.add_argument("--min-samples", type=int, default=2)
    ap.add_argument("--min-fragments", type=int, default=64)
    ap.add_argument("--background", type=int, default=300)
    ap.add_argument("--background-seed", type=int, default=7)
    ap.add_argument("--background-go", action=argparse.BooleanOptionalAction, default=True,
                    help="将白样本目录中的 Go 二进制全部加入背景过滤（默认开启）")
    args = ap.parse_args()

    started = time.perf_counter()
    labels = read_labels(Path(args.manifest))
    train_by_fam: dict[str, list[Path]] = defaultdict(list)
    for p in sorted(Path(args.train).iterdir()):
        if not p.is_file():
            continue
        fam = family_of(p, labels)
        if fam and not EXCLUDE_RE.search(fam):
            train_by_fam[fam].append(p)
    selected = {f: ps for f, ps in train_by_fam.items() if len(ps) >= args.min_samples}

    background: set[str] = set()
    bg_files = collect_white(Path(args.white), args.background, args.background_seed)
    go_files = collect_go_white(Path(args.white)) if args.background_go else []
    seen_bg = {p.resolve() for p in bg_files}
    for p in go_files:
        if p.resolve() not in seen_bg:
            bg_files.append(p)
            seen_bg.add(p.resolve())
    for p in bg_files:
        try:
            background.update(extract_dna_fragments(p.read_bytes()))
        except Exception:
            continue
    print(f"背景文件 {len(bg_files)} 个（含 Go 二进制 {len(go_files)} 个），背景片段 {len(background)} 个", flush=True)

    now = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())
    families: dict[str, dict] = {}
    for fam, files in sorted(selected.items()):
        counts: Counter[str] = Counter()
        used: list[Path] = []
        for p in files[:64]:
            try:
                data = p.read_bytes()
            except Exception:
                continue
            counts.update(extract_dna_fragments(data))
            used.append(p)
        kept: list[str] = []
        for token, _cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            if token in background:
                continue
            kept.append(token)
            if len(kept) >= args.cap:
                break
        if len(kept) < args.min_fragments:
            continue
        samples = []
        for p in used:
            try:
                raw = p.read_bytes()
            except Exception:
                continue
            samples.append({
                "sha256": hashlib.sha256(raw).hexdigest(),
                "size": len(raw),
                "name": p.name,
                "note": f"train black; {fam}",
                "source": "train_black",
                "at": now,
            })
        families[fam] = {
            "name": fam,
            "note": f"训练集标注家族（{len(used)} 个样本）；已过滤 {len(bg_files)} 个良性背景文件（含 Go {len(go_files)} 个）；片段上限 {args.cap}",
            "fragments": sorted(kept),
            "samples": samples,
            "created_at": now,
            "updated_at": now,
        }

    # 保留已导入的在线 YARA 字面量种子家族（kind=seed）；重跑本脚本只重建本地训练家族
    out = Path(args.out)
    existing_seed: dict[str, dict] = {}
    existing_policy: dict = {}
    if out.is_file():
        try:
            old_raw = json.loads(out.read_text(encoding="utf-8"))
            if isinstance(old_raw, dict):
                for name, meta in (old_raw.get("families") or {}).items():
                    if isinstance(meta, dict) and meta.get("kind") == "seed":
                        existing_seed[str(name)] = meta
                if isinstance(old_raw.get("policy"), dict):
                    existing_policy = old_raw["policy"]
        except Exception:
            pass
    merged_families = dict(existing_seed)
    merged_families.update(families)  # 本地训练家族优先，避免同名覆盖

    doc = {
        "version": 1,
        "updated_at": now,
        "generator": "tools/build_cobra_dna.py",
        "policy": {
            **{k: v for k, v in existing_policy.items() if str(k).startswith("online_yara_")},
            "window": 12,
            "sample_mask": 15,
            "fragments_per_family_cap": args.cap,
            "background_white_files": len(bg_files),
            "background_go_white_files": len(go_files),
            "min_sample_coverage": 0.30,
            "min_samples_per_family": args.min_samples,
            "normalize_heur_uds_prefix": True,
        },
        "families": merged_families,
        "removed_builtin": [],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    tmp.replace(out)
    frags = sum(len(f["fragments"]) for f in merged_families.values())
    print(f"wrote {out} ({out.stat().st_size} bytes): {len(merged_families)} families "
          f"(local {len(families)} + online seed {len(existing_seed)}), {frags} fragments, "
          f"bg={len(bg_files)} files/{len(background)} frags, {time.perf_counter()-started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
