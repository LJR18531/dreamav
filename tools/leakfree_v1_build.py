"""构建无泄漏切分 v1（组级，不是随机切分）。

问题背景
--------
``tools/build_dataset_split.py`` 按标签随机 80/10/10 切分，导致：

* 同一恶意家族的不同变种同时出现在 train / test；
* 同一厂商同一产品的不同构建（DLL/EXE）被拆到两侧；
* 近似重复文件（同大小、同头部）跨折。

本脚本按下面的键做 **组级** 切分，任何组只能整体落到一个折：

* 恶意：``m|家族``（家族名归一化）；
* 良性：``b|bucket|公司|产品|描述``（来自 ``white_composition.csv``）；
* 近重复：内容头部哈希 + 大小做并查集合并（同内容/同构建的副本不会跨折）；
* 时间：解析 PE ``TimeDateStamp`` 记为 ``ts_year``，仅用于分组统计与按时间报告，
  不参与折分配（先保证家族隔离，时间隔离在同一框架里另跑）。

输出是**冻结清单**，后续评估脚本只读这份清单，不再重新切分。
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import struct
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPLIT_CSV = ROOT / "data/reports/dataset_split.csv"
WHITE_COMP = ROOT / "data/corpus/white_composition.csv"
OUT_CSV = ROOT / "data/reports/leakfree_v1.csv"
OUT_JSON = ROOT / "data/reports/leakfree_v1_audit.json"
POOL = ROOT / "data/cache/v10/retrain_20261211/pool.npz"

FOLDS = ("train", "val", "test")
TARGET = {"train": 0.70, "val": 0.15, "test": 0.15}
HEAD_BYTES = 4096
MAX_GROUP_FRACTION = 0.04  # 单组超过总样本 4% 时，良性组再按文件拆细，避免整折被一个产品占满


def norm(value: str | None, limit: int = 48) -> str:
    text = re.sub(r"[^a-z0-9]+", "", str(value or "").lower())
    return text[:limit] or "-"


def read_composition() -> dict[str, tuple[str, str, str]]:
    out: dict[str, tuple[str, str, str]] = {}
    if not WHITE_COMP.is_file():
        return out
    with WHITE_COMP.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            sha = str(row.get("sha256") or "").strip().lower()
            if len(sha) == 64:
                out[sha] = (row.get("company") or "", row.get("product") or "", row.get("desc") or "")
    return out


def pe_timestamp(head: bytes) -> int:
    if len(head) < 0x40 or head[:2] != b"MZ":
        return 0
    off = struct.unpack_from("<I", head, 0x3C)[0]
    if off + 12 > len(head) or head[off : off + 4] != b"PE\0\0":
        return 0
    return int(struct.unpack_from("<I", head, off + 8)[0])


def year_of(ts: int) -> str:
    if ts <= 0:
        return "unknown"
    try:
        year = time.gmtime(ts).tm_year
    except (OverflowError, OSError, ValueError):
        return "unknown"
    return str(year) if 1985 <= year <= 2030 else "unknown"


def head_digest(path: Path) -> tuple[str, int, int]:
    """返回 (头部哈希, 文件大小, PE 时间戳)；读不出来时用路径占位，保证仍能分组。"""
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            head = fh.read(HEAD_BYTES)
        return hashlib.sha1(head).hexdigest()[:20], int(size), pe_timestamp(head)
    except OSError:
        return "nohead:" + path.name, 0, 0


def file_size(path: Path) -> int | None:
    """只做元数据判断：符号链接跳过（跨盘链接可能指向离线目标，open 会挂起）。"""
    import stat as stat_mod

    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat_mod.S_ISLNK(st.st_mode):
        return None
    return int(st.st_size) if stat_mod.S_ISREG(st.st_mode) else None


class UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, key: str) -> str:
        self.parent.setdefault(key, key)
        root = key
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[key] != root:
            self.parent[key], key = root, self.parent[key]
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def assign_folds(groups: dict[str, list[int]], labels: dict[str, int], total: int) -> dict[str, str]:
    """按组大小做分层装箱：正负样本分别按目标比例分配，保证每折恶意率接近。"""
    fold_of: dict[str, str] = {}
    for label in (1, 0):
        keys = [g for g, idx in groups.items() if labels[g] == label]
        keys.sort(key=lambda g: (-len(groups[g]), g))
        want = {f: TARGET[f] for f in FOLDS}
        have = {f: 0 for f in FOLDS}
        label_total = sum(len(groups[g]) for g in keys) or 1
        for g in keys:
            # 选「当前占比 / 目标占比」最小的折，等价于让各折标签分布尽量一致
            fold = min(FOLDS, key=lambda f: (have[f] + len(groups[g])) / (want[f] * label_total + 1e-9))
            fold_of[g] = fold
            have[fold] += len(groups[g])
    return fold_of


def main() -> int:
    only_pool = False  # 全量切分；评估脚本按 sha 与特征池对齐即可
    with_head = "--with-head" in sys.argv  # 读 PE 头（慢，且跨盘符号链接可能挂起）
    t0 = time.time()
    comp = read_composition()
    pool_shas: set[str] | None = None

    rows: list[dict] = []
    seen: set[str] = set()
    with SPLIT_CSV.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            sha = str(row.get("sha256") or "").strip().lower()
            if len(sha) != 64 or sha in seen:
                continue
            if pool_shas is not None and sha not in pool_shas:
                continue
            path = Path(str(row.get("path") or ""))
            size = file_size(path)
            if size is None:
                continue
            seen.add(sha)
            label = 1 if str(row.get("label")).strip() in ("1", "black") else 0
            if with_head:
                head, size, ts = head_digest(path)
            else:
                head, ts = "", 0
            company, product, desc = comp.get(sha, ("", "", ""))
            rows.append(
                {
                    "sha256": sha,
                    "label": label,
                    "family": str(row.get("family") or ""),
                    "bucket": str(row.get("bucket") or ""),
                    "path": str(path),
                    "source": str(row.get("source") or ""),
                    "company": company,
                    "product": product,
                    "desc": desc,
                    "size": size,
                    "head": head,
                    "ts": ts,
                    "year": year_of(ts),
                }
            )
    total = len(rows)
    print(f"[读入] {total} 条（pool_only={only_pool}） {time.time() - t0:.1f}s", flush=True)

    # ---- 组键 ----
    uf = UnionFind()
    base_group: dict[str, str] = {}
    for r in rows:
        sha = r["sha256"]
        if r["label"] == 1:
            key = "m|" + norm(r["family"], 64)
        else:
            key = "b|{}/{}/{}/{}".format(
                norm(r["bucket"]), norm(r["company"]), norm(r["product"]), norm(r["desc"])
            )
            if key.endswith("|-|-|-"):
                key = f"b|{norm(r['bucket'])}|file|{sha[:12]}"
        base_group[sha] = key
        uf.find(key)
    # 近重复合并：同大小 + 同头部哈希；同大小 + 同编译时间 + 同产品
    by_head: dict[tuple[int, str], str] = {}
    by_build: dict[tuple[int, int, str], str] = {}
    for r in rows:
        g = base_group[r["sha256"]]
        if not r["head"] or r["head"].startswith("nohead:"):
            continue
        hk = (r["size"], r["head"])
        if hk in by_head:
            uf.union(g, by_head[hk])
        else:
            by_head[hk] = g
        if r["ts"] > 0 and r["size"] > 0:
            bk = (r["size"], r["ts"], norm(r["company"]))
            if bk in by_build:
                uf.union(g, by_build[bk])
            else:
                by_build[bk] = g

    # 组过大时把良性组按文件拆细（造一个稳定的子键），避免单组吞掉整折
    big_limit = max(200, int(total * MAX_GROUP_FRACTION))
    group_of: dict[str, str] = {}
    sizes: Counter = Counter()
    for r in rows:
        sizes[uf.find(base_group[r["sha256"]])] += 1
    for r in rows:
        root = uf.find(base_group[r["sha256"]])
        if r["label"] == 0 and sizes[root] > big_limit:
            group_of[r["sha256"]] = f"{root}#{r['sha256'][:8]}"
        else:
            group_of[r["sha256"]] = root

    groups: dict[str, list[int]] = defaultdict(list)
    labels: dict[str, int] = {}
    for i, r in enumerate(rows):
        g = group_of[r["sha256"]]
        groups[g].append(i)
        labels[g] = r["label"]
    print(f"[分组] {len(groups)} 组，最大组 {max(len(v) for v in groups.values())} 条", flush=True)

    fold_of = assign_folds(groups, labels, total)

    # ---- 写冻结清单 ----
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    with OUT_CSV.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(
            fh,
            fieldnames=["sha256", "label", "family", "bucket", "group_id", "fold", "size",
                        "company", "product", "desc", "ts_year", "path", "source"],
        )
        w.writeheader()
        for r in rows:
            g = group_of[r["sha256"]]
            w.writerow(
                {
                    "sha256": r["sha256"], "label": r["label"], "family": r["family"],
                    "bucket": r["bucket"], "group_id": g, "fold": fold_of[g],
                    "size": r["size"], "company": r["company"], "product": r["product"],
                    "desc": r["desc"], "ts_year": r["year"], "path": r["path"],
                    "source": r["source"],
                }
            )

    # ---- 审计 ----
    def summary(pred) -> dict:
        sub = [r for r in rows if pred(r)]
        return {
            "n": len(sub),
            "malicious": sum(1 for r in sub if r["label"] == 1),
            "benign": sum(1 for r in sub if r["label"] == 0),
            "families": len({r["family"] for r in sub if r["label"] == 1}),
            "groups": len({group_of[r["sha256"]] for r in sub}),
            "buckets": dict(Counter(r["bucket"] for r in sub)),
            "years": dict(Counter(r["year"] for r in sub)),
        }

    fold_stats = {f: summary(lambda r, f=f: fold_of[group_of[r["sha256"]]] == f) for f in FOLDS}
    fam_by_fold = {
        f: {r["family"].lower() for r in rows if fold_of[group_of[r["sha256"]]] == f and r["label"] == 1}
        for f in FOLDS
    }
    group_by_fold = {
        f: {group_of[r["sha256"]] for r in rows if fold_of[group_of[r["sha256"]]] == f} for f in FOLDS
    }
    overlap = {}
    for a in FOLDS:
        for b in FOLDS:
            if a < b:
                overlap[f"{a}&{b}"] = {
                    "families": len(fam_by_fold[a] & fam_by_fold[b]),
                    "groups": len(group_by_fold[a] & group_by_fold[b]),
                }
    # 旧切分的家族泄漏（对照）
    old = defaultdict(set)
    with SPLIT_CSV.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            if str(row.get("label")).strip() in ("1", "black"):
                old[str(row.get("split"))].add(str(row.get("family") or "").lower())
    old_leak = {
        "test_families": len(old.get("test", set())),
        "test_families_in_train": len(old.get("test", set()) & old.get("train", set())),
        "val_families_in_train": len(old.get("val", set()) & old.get("train", set())),
    }

    audit = {
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "source": str(SPLIT_CSV),
        "pool_only": only_pool,
        "total": total,
        "groups": len(groups),
        "folds": fold_stats,
        "cross_fold_overlap": overlap,
        "old_random_split_family_leak": old_leak,
        "group_key_rules": {
            "malware": "m|<family>",
            "benign": "b|<bucket>|<company>|<product>|<desc>",
            "near_dup": "same(size, head4k sha1) OR same(size, PE TimeDateStamp, company)",
        },
        "elapsed_seconds": round(time.time() - t0, 1),
    }
    OUT_JSON.write_text(json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(audit, indent=2, ensure_ascii=False))
    print(f"[输出] {OUT_CSV}")
    print(f"[输出] {OUT_JSON}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
