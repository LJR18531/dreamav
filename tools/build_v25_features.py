"""组装 v25 特征：v24 全量 + zenodo 新黑 127 + 用户新增白 2（DumpDump/sha256_check）。"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CACHE = ROOT / "data" / "cache" / "v10"
CORPUS = ROOT / "data" / "corpus"


def extract_many(rows: list[dict]):
    from dreamav.features.pe_features import PEFeatureExtractor

    extractor = PEFeatureExtractor()
    vecs: list[np.ndarray] = []
    kept: list[dict] = []
    for r in rows:
        try:
            data = Path(r["locator"]).read_bytes()
            res = extractor.extract(data)
            if not res.ok:
                continue
            vecs.append(res.vector)
            kept.append(r)
        except Exception:
            continue
    print(f"extracted {len(kept)}/{len(rows)}")
    return np.stack(vecs).astype(np.float32), kept


def main() -> int:
    base = np.load(CACHE / "v24" / "features.npz", allow_pickle=False)
    extra = np.load(CACHE / "v24_extra" / "features.npz", allow_pickle=False)
    X = np.vstack([base["X"], extra["X"]]).astype(np.float32)
    y = np.concatenate([base["y"], extra["y"]]).astype(np.int8)
    sha = [str(s) for s in base["sha"]] + [str(s) for s in extra["sha"]]
    src = [str(s) for s in base["source"]] + ["white_v23_extra"] * len(extra["y"])
    fam = [str(s) for s in base["family"]] + ["benign"] * len(extra["y"])

    zrows = list(csv.DictReader(open(CORPUS / "manifest_zenodo_candidates.csv", encoding="utf-8")))
    urows = list(csv.DictReader(open(CORPUS / "manifest_benign_user_added.csv", encoding="utf-8")))
    zX, zkeep = extract_many(zrows)
    uX, ukeep = extract_many(urows)
    parts = [(X, np.asarray(sha)), (zX, np.asarray([r["sha256"] for r in zkeep])),
             (uX, np.asarray([r["sha256"] for r in ukeep]))]
    allX = np.vstack([p[0] for p in parts])
    allsha = np.concatenate([p[1] for p in parts])
    ally = np.concatenate([y, np.ones(len(zkeep), np.int8), np.zeros(len(ukeep), np.int8)])
    allsrc = np.concatenate([np.asarray(src),
                              np.asarray(["zenodo_new"] * len(zkeep)),
                              np.asarray(["user_added_white"] * len(ukeep))])
    allfam = np.concatenate([np.asarray(fam),
                              np.asarray([r.get("family") or "zenodo" for r in zkeep]),
                              np.asarray(["benign"] * len(ukeep))])
    # 去重：同一 sha 只保留第一条（用户新增白里 NEWclock 已在 v24 中）
    seen: set[str] = set()
    keep_idx = []
    for i, s in enumerate(allsha):
        if str(s) in seen:
            continue
        seen.add(str(s))
        keep_idx.append(i)
    allX = allX[keep_idx]
    allsha = allsha[keep_idx]
    ally = ally[keep_idx]
    allsrc = allsrc[keep_idx]
    allfam = allfam[keep_idx]
    out = CACHE / "v25" / "features.npz"
    out.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out, X=allX, y=ally, sha=allsha,
                        ok=np.ones(len(ally), bool), source=allsrc, family=allfam)
    print({"out": str(out), "rows": len(ally), "mal": int((ally == 1).sum()),
           "ben": int((ally == 0).sum()), "new_mal": len(zkeep), "new_ben": len(ukeep)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
