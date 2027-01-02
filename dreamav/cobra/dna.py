"""烛龙自适应病毒 DNA 数据库（内部模块名兼容 cobra）。

把样本内容切成细粒度、位置无关的 DNA 片段（滑动窗口 + 确定性抽样），
按家族聚合/复用片段，新样本只需对比片段集合就能做家族相似度匹配。
误报控制：DNA 命中仅作为「家族关联证据」，在扫描器里最高把安全抬到可疑，
绝不单独判恶意；默认只内置 EICAR 标准测试串，其余家族由用户手动学习。
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

try:
    import numpy as _np
except Exception:  # pragma: no cover - 极端环境无 numpy 时退回纯 Python
    _np = None

__all__ = [
    "BUILTIN_FAMILIES",
    "MAX_DNA_BYTES",
    "DNADatabase",
    "dna_default_path",
    "extract_dna_fragments",
]

WINDOW = 12
SAMPLE_MASK = 0x0F          # 每 16 个窗口保留 1 个，低膨胀率
MAX_DNA_BYTES = 2 * 1024 * 1024
MAX_FRAGMENTS_PER_SAMPLE = 4096
MAX_SAMPLES_PER_FAMILY = 64
_BASE = 131
_MASK64 = (1 << 64) - 1
_POW = pow(_BASE, WINDOW - 1, 1 << 64)
_DNA_WEIGHTS = None
_DNA_NP_CHUNK = 65536

# 内置种子只放标准 EICAR 测试串：不引入真实恶意样本，也避免把 YARA 规则重复算一遍。
_EICAR = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
BUILTIN_FAMILIES: dict[str, dict[str, Any]] = {
    "Test.EICAR": {
        "name": "Test.EICAR",
        "note": "EICAR 标准反病毒测试串（内置，仅用于验证引擎链路）",
        "source": "builtin",
        "samples": [{"sha256": hashlib.sha256(_EICAR).hexdigest(), "size": len(_EICAR),
                     "name": "eicar.txt", "note": "builtin", "at": 0.0, "source": "builtin"}],
    }
}


def dna_default_path(root: Path | str | None = None) -> Path:
    if root is None:
        try:
            from ..config import DATA_DIR

            root = DATA_DIR
        except Exception:
            root = Path.cwd() / "data"
    return Path(root) / "cobra" / "dna.json"


def _extract_dna_fragments_scalar(
    blob: bytes,
    *,
    max_fragments: int = MAX_FRAGMENTS_PER_SAMPLE,
) -> list[str]:
    """原纯 Python 滚动哈希实现（小样本与无 numpy 环境回退）。"""
    n = len(blob)
    if n < WINDOW:
        return []
    h = 0
    seen: set[str] = set()
    out: list[str] = []
    # 先算前 WINDOW-1 字节的滚动值，循环内加入第 i 字节形成完整窗口 [i-WINDOW+1, i]
    for i in range(WINDOW - 1):
        h = (h * _BASE + blob[i]) & _MASK64
    for i in range(WINDOW - 1, n):
        b = blob[i]
        h = (h * _BASE + b) & _MASK64
        if (h & SAMPLE_MASK) == 0:
            token = f"{h:016x}"
            if token not in seen:
                seen.add(token)
                out.append(token)
                if len(out) >= max_fragments:
                    break
        # 为下一窗口减去最旧字节的贡献
        out_byte = blob[i - WINDOW + 1]
        if i + 1 < n:
            h = (h - out_byte * _POW) & _MASK64
    if not out and n >= WINDOW:
        # 极小样本可能没有任何窗口命中抽样掩码：退化为首尾各取一个窗口
        for off in (0, max(0, n - WINDOW)):
            token = f"{((blob[off] * _BASE + blob[off + 1]) * _BASE + blob[off + 2]) & _MASK64:016x}"
            # 用完整窗口再算一次，避免退化值过于简单
            hh = 0
            for byte in blob[off:off + WINDOW]:
                hh = (hh * _BASE + byte) & _MASK64
            tok = f"{hh:016x}"
            if tok not in seen:
                seen.add(tok)
                out.append(tok)
    return out


def extract_dna_fragments(
    data: bytes,
    *,
    max_fragments: int = MAX_FRAGMENTS_PER_SAMPLE,
    max_bytes: int = MAX_DNA_BYTES,
) -> list[str]:
    """提取位置无关的 DNA 片段（12 字节滚动哈希，按掩码抽样）。

    返回按首次出现顺序去重的 16 位十六进制哈希列表；空/过短样本返回 []。
    大样本用分块 numpy 相关法一次求整段窗口哈希（多线程可用 C 层向量化计算），
    按块顺序抽样并在达到 max_fragments 后立即停止；与旧标量实现逐位等价。
    """
    if not data:
        return []
    blob = data[:max_bytes] if max_bytes and len(data) > max_bytes else data
    n = len(blob)
    if n < WINDOW:
        return []
    if _np is None or n < 256 or max_fragments <= 0:
        return _extract_dna_fragments_scalar(blob, max_fragments=max_fragments)
    global _DNA_WEIGHTS
    if _DNA_WEIGHTS is None:
        _DNA_WEIGHTS = _np.array(
            [pow(_BASE, k, 1 << 64) for k in range(WINDOW)][::-1], dtype=_np.uint64
        )
    weights = _DNA_WEIGHTS
    out: list[str] = []
    seen: set[str] = set()
    last_start = n - WINDOW
    start = 0
    with _np.errstate(over="ignore"):
        while start <= last_start and len(out) < max_fragments:
            end = min(n, start + _DNA_NP_CHUNK + WINDOW - 1)
            # 按块懒转换，通常前 64KB 就抽满 4096 个片段，避免为 2MB 上限整段分配 uint64。
            chunk = _np.frombuffer(blob[start:end], dtype=_np.uint8).astype(_np.uint64)
            # correlate(arr, weights) 对窗口起点 i 计算 sum(arr[i+k]*weights[k])，
            # weights 为 B^(WINDOW-1-k)，即窗口 [i, i+WINDOW-1] 的 uint64 滚动哈希。
            hashes = _np.correlate(chunk, weights, mode="valid").astype(_np.uint64)
            hit_idx = _np.flatnonzero((hashes & _np.uint64(SAMPLE_MASK)) == 0)
            for j in hit_idx:
                token = f"{int(hashes[j]):016x}"
                if token not in seen:
                    seen.add(token)
                    out.append(token)
                    if len(out) >= max_fragments:
                        break
            start += _DNA_NP_CHUNK
    if not out and n >= WINDOW:
        for off in (0, max(0, n - WINDOW)):
            hh = 0
            for byte in blob[off:off + WINDOW]:
                hh = (hh * _BASE + byte) & _MASK64
            tok = f"{hh:016x}"
            if tok not in seen:
                seen.add(tok)
                out.append(tok)
    return out


def _sample_dna_hashes_np(
    blob: bytes,
    *,
    max_fragments: int = MAX_FRAGMENTS_PER_SAMPLE,
) -> list[int]:
    """与 extract_dna_fragments 等价的整数片段抽样（不构造十六进制字符串）。

    仅在 numpy 可用时调用；供 DNADatabase.match 做快速“无命中”判定，
    常见良性文件可省去 4096 次字符串格式化与字典查询。"""
    n = len(blob)
    if _np is None or n < WINDOW or max_fragments <= 0:
        return []
    global _DNA_WEIGHTS
    if _DNA_WEIGHTS is None:
        _DNA_WEIGHTS = _np.array(
            [pow(_BASE, k, 1 << 64) for k in range(WINDOW)][::-1], dtype=_np.uint64
        )
    weights = _DNA_WEIGHTS
    out: list[int] = []
    seen: set[int] = set()
    last_start = n - WINDOW
    start = 0
    with _np.errstate(over="ignore"):
        while start <= last_start and len(out) < max_fragments:
            end = min(n, start + _DNA_NP_CHUNK + WINDOW - 1)
            raw = _np.frombuffer(blob[start:end], dtype=_np.uint8)
            if not _np.any(raw):
                start += _DNA_NP_CHUNK
                if 0 not in seen:
                    seen.add(0)
                    out.append(0)
                    if len(out) >= max_fragments:
                        break
                continue
            chunk = raw.astype(_np.uint64)
            hashes = _np.correlate(chunk, weights, mode="valid").astype(_np.uint64)
            picked = hashes[(hashes & _np.uint64(SAMPLE_MASK)) == 0]
            start += _DNA_NP_CHUNK
            if picked.size == 0:
                continue
            if 0 in seen:
                picked = picked[picked != 0]
                if picked.size == 0:
                    continue
            need = max_fragments - len(out)
            if not seen and picked.size >= need:
                cand = picked[:need]
                if _np.unique(cand).size == need:
                    out = cand.tolist()
                    break
            if not seen and picked.size < need:
                if _np.unique(picked).size == picked.size:
                    out = picked.tolist()
                    seen = set(out)
                    continue
            for value in picked.tolist():
                if value not in seen:
                    seen.add(value)
                    out.append(value)
                    if len(out) >= max_fragments:
                        break
    if not out and n >= WINDOW:
        for off in (0, max(0, n - WINDOW)):
            hh = 0
            for byte in blob[off:off + WINDOW]:
                hh = (hh * _BASE + byte) & _MASK64
            if hh not in seen:
                seen.add(hh)
                out.append(hh)
    return out


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())


def _clean_family(name: str) -> str:
    text = str(name or "").strip()
    if not text:
        raise ValueError("家族名称不能为空")
    text = " ".join(text.split())[:80]
    if any(ch in text for ch in "\r\n\t"):
        raise ValueError("家族名称包含非法控制字符")
    return text


class DNADatabase:
    """本地 DNA 库，JSON 持久化（默认 data/cobra/dna.json）。"""

    def __init__(self, path: Path | str | None = None, *, include_builtin: bool = True) -> None:
        self.path = Path(path) if path is not None else dna_default_path()
        self.include_builtin = bool(include_builtin)
        self._lock = threading.RLock()
        self._families: dict[str, dict[str, Any]] = {}
        self._removed_builtin: set[str] = set()
        self._builtin_index: dict[str, set[str]] = {}
        self._match_cache: tuple[dict[str, dict[str, Any]], dict[str, tuple[str, ...]], dict[str, int], Any] | None = None
        self._load()

    # ------------------------------------------------------------ 持久化
    def _builtin_families(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for name, meta in BUILTIN_FAMILIES.items():
            if name in self._removed_builtin:
                continue
            sample = _EICAR if name == "Test.EICAR" else b""
            frags = extract_dna_fragments(sample) if sample else []
            out[name] = {
                "name": name,
                "note": meta.get("note", ""),
                "source": "builtin",
                "fragments": frags,
                "samples": [dict(s) for s in meta.get("samples", [])],
                "created_at": "内置",
                "updated_at": "内置",
            }
        return out

    def _load(self) -> None:
        with self._lock:
            self._removed_builtin = set()
            if self.path.is_file():
                try:
                    raw = json.loads(self.path.read_text(encoding="utf-8"))
                    if not isinstance(raw, dict):
                        raw = {}
                    removed = raw.get("removed_builtin") or []
                    if isinstance(removed, list):
                        self._removed_builtin = {str(x) for x in removed}
                    fams = raw.get("families") or {}
                    if isinstance(fams, dict):
                        for name, meta in fams.items():
                            if not isinstance(meta, dict):
                                continue
                            frags = meta.get("fragments") or []
                            if not isinstance(frags, list):
                                frags = []
                            meta_out = {
                                "name": str(name),
                                "note": str(meta.get("note") or ""),
                                "source": "learned",
                                "fragments": sorted({str(f) for f in frags if isinstance(f, (str, int))})[:20000],
                                "samples": list(meta.get("samples") or [])[:MAX_SAMPLES_PER_FAMILY],
                                "created_at": str(meta.get("created_at") or ""),
                                "updated_at": str(meta.get("updated_at") or ""),
                            }
                            # 在线 YARA 规则字面量种子家族：保留 kind 与来源元数据，供匹配区分与审计
                            if meta.get("kind") == "seed":
                                meta_out["kind"] = "seed"
                                for key in ("origin", "source_url", "license", "license_url"):
                                    if meta.get(key):
                                        meta_out[key] = str(meta.get(key))
                                for key in ("authors", "rule_files"):
                                    val = meta.get(key)
                                    if isinstance(val, list):
                                        meta_out[key] = [str(x) for x in val[:32]]
                            self._families[str(name)] = meta_out
                except Exception:
                    # 损坏的 DNA 文件不阻塞扫描；保留空库并等下次写入覆盖
                    self._families = {}
            merged = self._builtin_families()
            self._builtin_index = {name: set(meta["fragments"]) for name, meta in merged.items()}
            merged.update(self._families)
            self._families_view = merged
            self._match_cache = None

    def _invalidate_match_cache(self) -> None:
        self._match_cache = None

    def _ensure_match_index(
        self,
    ) -> tuple[dict[str, dict[str, Any]], dict[str, tuple[str, ...]], dict[str, int], Any]:
        """懒构建 fragment -> families 倒排索引；多家族库匹配从 O(家族数×片段)
        降到 O(样本片段数)，仅对实际命中的候选家族做集合统计。"""
        cache = self._match_cache
        if cache is not None:
            return cache
        view = self._view()
        index: dict[str, list[str]] = {}
        sizes: dict[str, int] = {}
        for name, meta in view.items():
            frags = set(meta.get("fragments") or [])
            if not frags:
                continue
            sizes[name] = len(frags)
            for frag in frags:
                bucket = index.get(frag)
                if bucket is None:
                    index[frag] = [name]
                else:
                    bucket.append(name)
        frozen = {frag: tuple(names) for frag, names in index.items()}
        key_arr = None
        if _np is not None and frozen:
            try:
                key_arr = _np.unique(_np.fromiter(
                    (int(frag, 16) for frag in frozen), dtype=_np.uint64, count=len(frozen)
                ))
            except (TypeError, ValueError):
                key_arr = None
        cache = (view, frozen, sizes, key_arr)
        self._match_cache = cache
        return cache

    def _view(self) -> dict[str, dict[str, Any]]:
        merged = self._builtin_families() if self.include_builtin else {}
        merged.update(self._families)
        return merged

    def _save(self) -> None:
        payload = {
            "version": 1,
            "updated_at": _now_iso(),
            "families": {
                name: {
                    "note": meta.get("note", ""),
                    "fragments": list(meta.get("fragments", [])),
                    "samples": list(meta.get("samples", []))[-MAX_SAMPLES_PER_FAMILY:],
                    "created_at": meta.get("created_at", ""),
                    "updated_at": meta.get("updated_at", ""),
                    **({"kind": "seed",
                        "origin": meta.get("origin", ""),
                        "source_url": meta.get("source_url", ""),
                        "license": meta.get("license", ""),
                        "license_url": meta.get("license_url", ""),
                        "authors": list(meta.get("authors", [])),
                        "rule_files": list(meta.get("rule_files", []))}
                       if meta.get("kind") == "seed" else {}),
                }
                for name, meta in self._families.items()
            },
            "removed_builtin": sorted(self._removed_builtin),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{self.path.name}.tmp-{os.getpid()}-{threading.get_ident()}")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    # ------------------------------------------------------------ 学习 / 重用
    def learn(
        self,
        data: bytes,
        family: str,
        *,
        name: str = "",
        note: str = "",
        source: str = "manual",
    ) -> dict[str, Any]:
        fam = _clean_family(family)
        if not data or len(data) < 64:
            raise ValueError("样本小于 64 字节，无法提取稳定 DNA 片段")
        frags = extract_dna_fragments(data)
        if len(frags) < 2:
            raise ValueError("未能提取到足够的 DNA 片段")
        sha = hashlib.sha256(data).hexdigest()
        now = _now_iso()
        with self._lock:
            old = self._families.get(fam) or {
                "name": fam, "note": "", "source": "learned", "fragments": [],
                "samples": [], "created_at": now, "updated_at": now,
            }
            before = set(old.get("fragments") or [])
            merged = sorted(before | set(frags))[:20000]
            added = len(set(merged) - before)
            samples = list(old.get("samples") or [])
            if not any(str(s.get("sha256")) == sha for s in samples):
                samples.append({
                    "sha256": sha,
                    "size": len(data),
                    "name": str(name or "")[:160],
                    "note": str(note or "")[:240],
                    "source": str(source or "manual")[:32],
                    "at": now,
                })
                samples = samples[-MAX_SAMPLES_PER_FAMILY:]
            old.update({
                "name": fam,
                "note": str(note or old.get("note") or "")[:240],
                "source": "learned",
                "fragments": merged,
                "samples": samples,
                "updated_at": now,
                "created_at": old.get("created_at") or now,
            })
            if fam in BUILTIN_FAMILIES and fam in self._removed_builtin:
                self._removed_builtin.discard(fam)
            self._families[fam] = old
            self._invalidate_match_cache()
            self._save()
            return {
                "ok": True,
                "family": fam,
                "sample_sha256": sha,
                "sample_size": len(data),
                "sample_fragments": len(frags),
                "added_fragments": int(added),
                "total_fragments": len(merged),
                "samples": len(samples),
                "updated_at": now,
            }

    def recombine(self, source_families: list[str], new_family: str, *, note: str = "") -> dict[str, Any]:
        """把多个家族的片段重组为新的家族 DNA（复用特征，不复制原始样本）。"""
        fam = _clean_family(new_family)
        src = [str(x) for x in (source_families or []) if str(x).strip()]
        if not src:
            raise ValueError("至少选择一个来源家族")
        view = self._view()
        pool: set[str] = set()
        missing: list[str] = []
        for name in src:
            meta = view.get(name)
            if meta is None:
                missing.append(name)
                continue
            pool |= set(meta.get("fragments") or [])
        if missing:
            raise ValueError(f"来源家族不存在: {', '.join(missing)}")
        if len(pool) < 2:
            raise ValueError("来源家族片段不足")
        now = _now_iso()
        with self._lock:
            old = self._families.get(fam) or {
                "name": fam, "samples": [], "created_at": now,
            }
            old.update({
                "name": fam,
                "note": str(note or old.get("note") or f"重组自 {', '.join(src)}")[:240],
                "source": "recombined",
                "fragments": sorted(pool)[:20000],
                "samples": list(old.get("samples") or []),
                "created_at": old.get("created_at") or now,
                "updated_at": now,
            })
            self._families[fam] = old
            self._invalidate_match_cache()
            self._save()
            return {"ok": True, "family": fam, "sources": src,
                    "fragments": len(old["fragments"]), "updated_at": now}

    def remove(self, family: str) -> bool:
        fam = str(family or "").strip()
        if not fam:
            return False
        with self._lock:
            if fam in self._families:
                self._families.pop(fam, None)
                self._invalidate_match_cache()
                self._save()
                return True
            if fam in BUILTIN_FAMILIES:
                self._removed_builtin.add(fam)
                self._invalidate_match_cache()
                self._save()
                return True
            return False

    # ------------------------------------------------------------ 匹配 / 查询
    def match(
        self,
        data: bytes,
        *,
        min_hits: int = 4,
        min_containment: float = 0.12,
        min_sample_coverage: float = 0.30,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        view = self._view()
        result: dict[str, Any] = {
            "matched": False,
            "families": [],
            "score": 0.0,
            "verdict": "clean",
            "fragments_total": 0,
            "evaluated_families": len(view),
            "elapsed_ms": 0.0,
            "reasons": [],
        }
        if not view:
            result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
            return result
        # 默认库只有内置 EICAR（4 个 12 字节窗口片段）：数据里连 EICAR 原文都没有时，
        # 不可能命中任何片段；直接返回，省掉 4096 片段的全文件滚动哈希（约 40~50ms/PE）。
        # 存在自学习家族或数据含 EICAR 时照常走完整提取逻辑，检测语义不变。
        if not self._families and "Test.EICAR" in view:
            blob = data[:MAX_DNA_BYTES] if MAX_DNA_BYTES and len(data) > MAX_DNA_BYTES else data
            if _EICAR not in blob:
                result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
                return result
        blob = data[:MAX_DNA_BYTES] if MAX_DNA_BYTES and len(data) > MAX_DNA_BYTES else data
        if _np is not None and len(blob) >= 256:
            hash_values = _sample_dna_hashes_np(blob)
            if not hash_values:
                result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
                return result
            view, frag_index, family_sizes, key_arr = self._ensure_match_index()
            if key_arr is not None and key_arr.size:
                arr = _np.fromiter(hash_values, dtype=_np.uint64, count=len(hash_values))
                pos = _np.searchsorted(key_arr, arr)
                pos_c = _np.minimum(pos, key_arr.size - 1)
                hit_mask = (pos < key_arr.size) & (key_arr[pos_c] == arr)
                needs_full = False
                if bool(_np.any(hit_mask)):
                    sample_n = len(hash_values)
                    required_hits = min(int(min_hits), max(2, sample_n))
                    counts: dict[str, int] = {}
                    for value in arr[hit_mask].tolist():
                        names = frag_index.get(f"{value:016x}")
                        if names:
                            for name in names:
                                counts[name] = counts.get(name, 0) + 1
                    for name, hits in counts.items():
                        if hits < required_hits:
                            continue
                        if hits / sample_n >= min_sample_coverage:
                            needs_full = True
                            break
                        # 在线 YARA 字面量种子天然稀疏，不可能占满整样本；预筛改用家族覆盖率门槛
                        meta = view.get(name) or {}
                        if meta.get("kind") == "seed":
                            fam_n = family_sizes.get(name, 0)
                            if fam_n > 0 and hits / fam_n >= min_containment:
                                needs_full = True
                                break
                if not needs_full:
                    result["fragments_total"] = len(hash_values)
                    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
                    return result
        sample_frags = set(extract_dna_fragments(data))
        result["fragments_total"] = len(sample_frags)
        if not sample_frags:
            result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
            return result
        view, frag_index, family_sizes, _key_arr = self._ensure_match_index()
        matches: list[dict[str, Any]] = []
        # 小样本按自身片段数自适应（但仍至少 2 个片段，单个片段不构成家族证据）
        required_hits = min(int(min_hits), max(2, len(sample_frags)))
        hit_counts: dict[str, int] = {}
        for frag in sample_frags:
            names = frag_index.get(frag)
            if names:
                for name in names:
                    hit_counts[name] = hit_counts.get(name, 0) + 1
        sample_n = len(sample_frags)
        for name, hits in hit_counts.items():
            if hits < required_hits:
                continue
            meta = view.get(name)
            family_size = family_sizes.get(name, 0)
            if meta is None or family_size <= 0:
                continue
            sample_cov = hits / max(1, sample_n)
            family_cov = hits / max(1, family_size)
            union = sample_n + family_size - hits
            jaccard = hits / max(1, union)
            containment = max(sample_cov, family_cov)
            is_seed = meta.get("kind") == "seed"
            if containment < min_containment:
                continue
            # 基因组家族要求样本覆盖率 >= 30%；在线 YARA 种子家族只要求家族覆盖率
            # >= min_containment（且 hits >= 4、至少 4 个种子片段），避免稀疏字面量被误杀。
            # 4 次命中的弱种子额外要求家族覆盖率 >= 50%，避免大型文件中少量通用
            # 调试字符串/驱动 API 字面量（如 4/20）造成误报。
            if is_seed and hits < 5 and family_cov < 0.50:
                continue
            if not is_seed and sample_cov < min_sample_coverage:
                continue
            confidence = max(jaccard, sample_cov * 0.85, family_cov * 0.6)
            entry = {
                "family": name,
                "hits": int(hits),
                "sample_fragments": sample_n,
                "family_fragments": family_size,
                "sample_coverage": round(sample_cov, 4),
                "family_coverage": round(family_cov, 4),
                "jaccard": round(jaccard, 4),
                "confidence": round(min(1.0, confidence), 4),
                "source": str(meta.get("source") or "learned"),
                "note": str(meta.get("note") or "")[:160],
            }
            if is_seed:
                entry["kind"] = "seed"
            matches.append(entry)
        matches.sort(key=lambda m: (-float(m["confidence"]), -int(m["hits"]), m["family"]))
        top = matches[:5]
        if top:
            best = float(top[0]["confidence"])
            # DNA 只作家族关联证据：最高 0.74（可疑），不单独判恶意
            score = min(0.74, 0.32 + 0.42 * best)
            result.update({
                "matched": True,
                "families": top,
                "score": round(score, 4),
                "verdict": "suspicious",
                "reasons": [
                    f"DNA 命中家族 {top[0]['family']}（{top[0]['hits']} 个片段，"
                    f"置信度 {top[0]['confidence']:.2f}）"
                ],
            })
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return result

    def list_families(self) -> list[dict[str, Any]]:
        view = self._view()
        rows: list[dict[str, Any]] = []
        for name, meta in view.items():
            row = {
                "name": name,
                "source": str(meta.get("source") or "learned"),
                "note": str(meta.get("note") or ""),
                "fragments": len(meta.get("fragments") or []),
                "samples": len(meta.get("samples") or []),
                "created_at": str(meta.get("created_at") or ""),
                "updated_at": str(meta.get("updated_at") or ""),
                "sample_names": [str(s.get("name") or "") for s in (meta.get("samples") or [])[:5]],
            }
            if meta.get("kind") == "seed":
                row["kind"] = "seed"
                row["origin"] = str(meta.get("origin") or "")
                row["license"] = str(meta.get("license") or "")
            rows.append(row)
        rows.sort(key=lambda r: (r["source"] != "learned", r["name"].lower()))
        return rows

    def stats(self) -> dict[str, Any]:
        view = self._view()
        return {
            "path": str(self.path),
            "exists": bool(self.path.is_file()),
            "families": len(view),
            "learned_families": sum(1 for m in view.values() if m.get("source") != "builtin"),
            "builtin_families": sum(1 for m in view.values() if m.get("source") == "builtin"),
            "fragments": sum(len(m.get("fragments") or []) for m in view.values()),
            "samples": sum(len(m.get("samples") or []) for m in view.values()),
            "window": WINDOW,
            "max_scan_bytes": MAX_DNA_BYTES,
        }

    def export_payload(self) -> dict[str, Any]:
        return {"stats": self.stats(), "families": self.list_families()}