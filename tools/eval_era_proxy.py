"""时代捷径残留审计：时间戳特征被置零后，模型还能不能"看出年代"？

背景（V6 已证实的结论）
------------------------
生产特征集 ``dreamav-pe-v5-nostamp`` 把 3 个时间戳特征置零了。但"置零显式时间戳"
不等于"信息消失"：PE 里还有大量与年代强相关的间接代理（链接器版本、子系统版本、
节区命名、Rich header、导入表里某个年代才有的 API、PDB 路径格式、.NET 目标框架串
……）。如果这些代理仍然能高精度预测编译年份，那模型就仍有一条"时代捷径"。

本脚本不训练新分类器，只回答四个可量化的问题：

1. **年份可预测性**：只用 1653 维静态特征（无显式时间戳），能否回归出编译年份？
   （按良性样本训练，MAE / R² / 特征重要性）
2. **单特征泄漏面**：哪些特征与年份的 |Spearman| 最高？它们的特征名是什么？
3. **日历本身能抓多少**：只用"年份→恶意先验"这一个数字当分数，AUC / TPR@1%FPR 是多少？
   这是"时代捷径"的理论上限。
4. **生产模型还依赖年代吗**：树模型分数与年份的相关性（良性侧应接近 0），
   全局 AUC vs 同年内 AUC 的差距，以及把 top-K 时代代理特征置零后的 AUC 变化。

用法::

    .venv\\Scripts\\python.exe tools\\eval_era_proxy.py
    .venv\\Scripts\\python.exe tools\\eval_era_proxy.py --topk 30 --json data\\reports\\era_proxy.json
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dreamav.config import MODELS_DIR, REPORTS_DIR  # noqa: E402
from dreamav.data.featureset import load_cached_features  # noqa: E402
from dreamav.features.pe_features import FEATURE_SET_NAME, feature_names  # noqa: E402

TIMESTAMP_CSV = REPORTS_DIR / "temporal_pe_timestamps.csv"
ERA_TIMESTAMP_CSV = REPORTS_DIR / "era_pe_timestamps.csv"
YEAR_MIN, YEAR_MAX = 1995, 2027

# Windows 控制台默认 GBK，输出 R² 之类的字符会直接崩；统一转 UTF-8 且不因字符失败
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


# ---------------------------------------------------------------- 工具函数
def log(msg: str) -> None:
    print(msg, flush=True)


def auc(y: np.ndarray, score: np.ndarray) -> float | None:
    y = np.asarray(y)
    pos, neg = y == 1, y == 0
    n_pos, n_neg = int(pos.sum()), int(neg.sum())
    if n_pos == 0 or n_neg == 0:
        return None
    order = np.argsort(score, kind="mergesort")
    ranks = np.empty(len(score), dtype=np.float64)
    ranks[order] = np.arange(1, len(score) + 1, dtype=np.float64)
    # 平均秩处理并列，保证与 sklearn 口径一致
    s_sorted = np.asarray(score)[order]
    i = 0
    while i < len(s_sorted):
        j = i + 1
        while j < len(s_sorted) and s_sorted[j] == s_sorted[i]:
            j += 1
        if j - i > 1:
            ranks[order[i:j]] = (i + j + 1) / 2.0
        i = j
    return float((ranks[pos].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def tpr_at_fpr(y: np.ndarray, score: np.ndarray, target: float = 0.01) -> tuple[float, float, float]:
    """返回 (阈值, TPR, 实际 FPR)。

    分数是离散值（例如只有 5 个年份先验）时，"取良性 99 分位"这种写法会让
    ``>= 阈值`` 把整个并列组都算进去，实际 FPR 远超目标。这里按所有候选阈值
    逐个算 (FPR, TPR)，取 ``FPR <= target`` 里 TPR 最高的那个，并如实回报
    达成不了时的实际 FPR。
    """
    y = np.asarray(y)
    score = np.asarray(score)
    benign = np.sort(score[y == 0])
    mal = score[y == 1]
    if len(benign) == 0 or len(mal) == 0:
        return float("nan"), float("nan"), float("nan")
    # 候选阈值：分数变化处（用 > 语义，避免并列组整体进入正类）
    cand = np.unique(score)
    best = (float(cand[-1]), 0.0, 0.0)
    for thr in cand:
        fpr = float((benign > thr).mean())
        tpr = float((mal > thr).mean())
        if fpr <= target and tpr >= best[1]:
            best = (float(thr), tpr, fpr)
    return best




def pe_timestamp_bytes(data: bytes) -> float | None:
    """从字节里读 PE 编译时间戳（TimeDateStamp）。"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    if e_lfanew <= 0 or e_lfanew + 12 > len(data):
        return None
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    ts = int.from_bytes(data[e_lfanew + 8:e_lfanew + 12], "little")
    return float(ts) if ts > 0 else None


def build_timestamps(shas: list[str], rebuild: bool = False) -> dict[str, int]:
    """为给定 sha 列表准备编译年份。

    样本可能以 ``zip::entry`` 形式存在压缩包里，所以走项目自己的
    :func:`dreamav.data.corpus.read_sample`（只读前 64KB，加密包内存解密），
    不能直接 open(locator)。结果缓存到 ``era_pe_timestamps.csv``。
    """
    cache: dict[str, str] = {}
    if ERA_TIMESTAMP_CSV.exists() and not rebuild:
        with ERA_TIMESTAMP_CSV.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                cache[row["sha256"]] = row["timestamp_raw"]
    missing = [s for s in shas if s not in cache]
    if missing:
        from dreamav.data.corpus import close_zips, load_manifest, read_sample

        balanced = PROJECT_ROOT / "data" / "corpus" / "manifest_train_balanced.csv"
        samples = {s.sha256: s for s in load_manifest(balanced)}
        log(f"补算 {len(missing)} 条样本的 PE 编译时间（zip 内样本内存解压，只读前 64KB）...")
        t0 = time.time()
        failed = 0
        for i, sha in enumerate(missing):
            sample = samples.get(sha)
            ts = None
            if sample is not None:
                try:
                    ts = pe_timestamp_bytes(read_sample(sample, max_bytes=65536))
                except Exception:
                    ts = None
            if ts is None:
                failed += 1
            cache[sha] = "" if ts is None else repr(ts)
            if (i + 1) % 2000 == 0:
                log(f"  {i+1}/{len(missing)}（{time.time()-t0:.0f}s）")
        close_zips()
        with ERA_TIMESTAMP_CSV.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["sha256", "timestamp_raw"])
            for sha in shas:
                writer.writerow([sha, cache.get(sha, "")])
        log(f"  缓存在 {ERA_TIMESTAMP_CSV}（{time.time()-t0:.1f}s，无法读取 {failed} 条）")

    years: dict[str, int] = {}
    for sha, raw in cache.items():
        if not raw:
            continue
        try:
            ts = float(raw)
        except ValueError:
            continue
        if ts <= 0:
            continue
        try:
            year = datetime.fromtimestamp(ts, tz=timezone.utc).year
        except (OverflowError, OSError, ValueError):
            continue
        if YEAR_MIN <= year <= YEAR_MAX:
            years[sha] = year
    return years



# ---------------------------------------------------------------- 主流程
def main() -> int:
    parser = argparse.ArgumentParser(description="时代捷径残留审计")
    parser.add_argument("--topk", type=int, default=20, help="置零消融用 top-K 时代代理特征数")
    parser.add_argument("--json", default=str(REPORTS_DIR / "era_proxy.json"))
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--rebuild-timestamps", action="store_true",
                        help="忽略缓存，重新逐样本读 PE 头拿编译时间")
    args = parser.parse_args()

    started = time.time()
    log("=" * 78)
    log("时代捷径残留审计（features = %s，显式时间戳特征已置零）" % FEATURE_SET_NAME)
    log("=" * 78)

    X, y, shas, meta = load_cached_features()
    years_map = build_timestamps(list(shas), rebuild=args.rebuild_timestamps)
    log(f"特征缓存：{X.shape[0]} 行 / {X.shape[1]} 维（恶意 {int(y.sum())}，良性 {int((y == 0).sum())}）")
    log(f"编译时间：{len(years_map)} 条（逐样本读 PE 头，缓存 {ERA_TIMESTAMP_CSV.name}）")

    year = np.array([years_map.get(s, -1) for s in shas], dtype=np.int64)
    npz = np.load(PROJECT_ROOT / "data" / "cache" / "features.npz")
    ok = npz["ok"]
    has_ts = year > 0
    log(f"年份覆盖：有真实编译时间 {int(has_ts.sum())} / {len(shas)}；"
        f"其中 PE 解析成功 {int((has_ts & ok).sum())}"
        f"（缺失时间戳 {int((~has_ts).sum())}，解析失败 {int((has_ts & ~ok).sum())}）")
    log("注意：本节口径是「有 PE 编译时间且解析成功」的子集，"
        "不是全部 8,433 条；分布偏差见 docs/V8_ERA.md 的限制一节")
    mask = has_ts & ok
    if mask.sum() < 500:
        log("样本不足，终止")
        return 1

    Xm, ym, tm = X[mask], y[mask].astype(np.int64), year[mask]
    fam = np.load(PROJECT_ROOT / "data" / "cache" / "features.npz")["families"][mask]
    log(f"其中恶意 {int(ym.sum())} / 良性 {int((ym == 0).sum())}，"
        f"年份范围 {tm.min()}~{tm.max()}")

    # ---- 0. 年份 × 标签 组成 ----
    buckets = [(1995, 2009), (2010, 2014), (2015, 2019), (2020, 2022), (2023, 2027)]
    bucket = np.full(len(tm), -1, dtype=np.int64)
    for bi, (lo, hi) in enumerate(buckets):
        bucket[(tm >= lo) & (tm <= hi)] = bi
    log("")
    log("[0] 语料按编译年份分布")
    log(f"{'年份桶':<12}{'恶意':>7}{'良性':>8}{'恶意占比':>10}")
    comp = []
    for bi, (lo, hi) in enumerate(buckets):
        sel = bucket == bi
        n_mal = int((ym[sel] == 1).sum())
        n_ben = int((ym[sel] == 0).sum())
        rate = n_mal / max(1, n_mal + n_ben)
        comp.append({"bucket": f"{lo}-{hi}", "malicious": n_mal, "benign": n_ben,
                     "malicious_rate": round(rate, 4)})
        log(f"{lo}-{hi:<7}{n_mal:>7}{n_ben:>8}{rate*100:>9.1f}%")

    # ---- 1. 年份可预测性（只用良性训练，避免"恶意样本年代分布"这个混淆项） ----
    from lightgbm import LGBMRegressor

    benign_idx = np.where(ym == 0)[0]
    rng = np.random.default_rng(20261114)
    perm = rng.permutation(benign_idx)
    n_tr = int(len(perm) * 0.7)
    tr_idx, te_idx = perm[:n_tr], perm[n_tr:]
    reg = LGBMRegressor(
        objective="regression", n_estimators=300, learning_rate=0.06, num_leaves=63,
        subsample=0.9, subsample_freq=1, colsample_bytree=0.9, min_child_samples=20,
        random_state=20261114, n_jobs=args.threads, verbose=-1,
    )
    reg.fit(Xm[tr_idx], tm[tr_idx])
    pred = reg.predict(Xm[te_idx])
    mae = float(np.mean(np.abs(pred - tm[te_idx])))
    ss_res = float(np.sum((pred - tm[te_idx]) ** 2))
    ss_tot = float(np.sum((tm[te_idx] - tm[te_idx].mean()) ** 2))
    r2 = 1.0 - ss_res / ss_tot if ss_tot > 0 else 0.0
    within_1y = float(np.mean(np.abs(pred - tm[te_idx]) <= 1))
    within_2y = float(np.mean(np.abs(pred - tm[te_idx]) <= 2))
    # 基线：永远预测训练集中位数年份
    med = float(np.median(tm[tr_idx]))
    base_mae = float(np.mean(np.abs(med - tm[te_idx])))
    log("")
    log("[1] 年份可预测性（良性样本，1653 维静态特征，无显式时间戳）")
    log(f"  MAE = {mae:.2f} 年（常数预测基线 {base_mae:.2f} 年），R² = {r2:.3f}")
    log(f"  ±1 年内 {within_1y*100:.1f}%，±2 年内 {within_2y*100:.1f}%")

    names = feature_names()
    gain = reg.booster_.feature_importance(importance_type="gain")
    top_year_features = [
        {"feature": names[i], "gain": round(float(gain[i]), 1)}
        for i in np.argsort(-gain)[:20]
    ]
    log("  最强年代代理特征（按增益）：")
    for item in top_year_features[:12]:
        log(f"    {item['feature']:<52}{item['gain']:>14.1f}")

    # ---- 2. 单特征与年份的 |Spearman| ----
    from scipy.stats import rankdata

    n = len(tm)
    if n > 4000:  # 秩相关在大样本上很贵，抽样即可稳定
        sub = rng.choice(n, 4000, replace=False)
    else:
        sub = np.arange(n)
    yr = tm[sub]
    yr_rank = rankdata(yr)
    yr_rank = (yr_rank - yr_rank.mean()) / (yr_rank.std() + 1e-12)
    Xs = Xm[sub]
    # 向量化 Spearman：对每列做秩，再算与年份秩的皮尔逊相关
    col_rank = np.apply_along_axis(rankdata, 0, Xs)
    col_rank = col_rank - col_rank.mean(axis=0)
    col_rank /= (col_rank.std(axis=0) + 1e-12)
    rho = (col_rank * yr_rank[:, None]).mean(axis=0)
    # 常量列会得到 0，忽略
    order = np.argsort(-np.abs(rho))
    log("")
    log("[2] 单特征与编译年份的 |Spearman|（抽样 4000 条）")
    log(f"  |rho| >= 0.5 的特征数：{int((np.abs(rho) >= 0.5).sum())} / {X.shape[1]}")
    log(f"  |rho| >= 0.3 的特征数：{int((np.abs(rho) >= 0.3).sum())} / {X.shape[1]}")
    top_rho = [
        {"feature": names[i], "rho": round(float(rho[i]), 4)}
        for i in order[:20]
    ]
    for item in top_rho[:12]:
        log(f"    {item['feature']:<52}{item['rho']:>9.3f}")

    # ---- 3. 只用"年份→恶意先验"能抓多少（时代捷径上限） ----
    # 切分：按样本随机 70/30（与生产训练口径一致），先验只从训练片算
    idx_all = np.arange(n)
    perm2 = rng.permutation(idx_all)
    n_tr2 = int(n * 0.7)
    tr2, te2 = perm2[:n_tr2], perm2[n_tr2:]
    prior = {}
    for bi in range(len(buckets)):
        sel = tr2[bucket[tr2] == bi]
        prior[bi] = float(ym[sel].mean()) if len(sel) else float(ym[tr2].mean())
    cal_score = np.array([prior[bucket[i]] for i in te2])
    era_auc = auc(ym[te2], cal_score)
    era_thr, era_tpr, era_fpr = tpr_at_fpr(ym[te2], cal_score, 0.01)
    log("")
    log("[3] 时代捷径上限：只用「年份桶 → 恶意先验」当分数")
    log(f"  先验：{ {f'{lo}-{hi}': round(prior[bi], 3) for bi, (lo, hi) in enumerate(buckets)} }")
    log(f"  AUC = {era_auc:.4f}；TPR@{era_fpr*100:.2f}% FPR = {era_tpr*100:.2f}%"
        f"（只有 5 个离散分数，1% FPR 工作点做不到，这就是它的真实上限）")

    # ---- 4. 生产树模型还依赖年代吗 ----
    from dreamav.models.tree import TreeModel

    tree = TreeModel.load()
    score = tree.predict_proba(Xm.astype(np.float32))
    s_bench = score[ym == 0]
    rho_score_year_benign = float(np.corrcoef(rankdata(tm[ym == 0]), rankdata(s_bench))[0, 1])
    s_mal = score[ym == 1]
    rho_score_year_mal = float(np.corrcoef(rankdata(tm[ym == 1]), rankdata(s_mal))[0, 1])
    log("")
    log("[4] 生产树模型分数与年份的相关（分数越高越像恶意）")
    log(f"  良性侧 Spearman(score, year) = {rho_score_year_benign:+.3f}"
        f"（理想值 0；负值=越老越容易被判可疑）")
    log(f"  恶意侧 Spearman(score, year) = {rho_score_year_mal:+.3f}"
        f"（负值=越新越容易漏）")

    log(f"  {'年份桶':<12}{'良性 n':>8}{'良性均分':>11}{'良性可≥0.35':>13}{'恶意 n':>8}{'恶意检出@0.75':>14}")
    per_bucket = []
    for bi, (lo, hi) in enumerate(buckets):
        sel = bucket == bi
        b = sel & (ym == 0)
        m = sel & (ym == 1)
        if b.sum() == 0 and m.sum() == 0:
            continue
        row = {
            "bucket": f"{lo}-{hi}",
            "benign_mean_score": round(float(score[b].mean()), 4) if b.sum() else None,
            "benign_suspicious_rate": round(float((score[b] >= 0.35).mean()), 4) if b.sum() else None,
            "malicious_recall_at_075": round(float((score[m] >= 0.75).mean()), 4) if m.sum() else None,
            "n_malicious": int(m.sum()), "n_benign": int(b.sum()),
        }
        per_bucket.append(row)
        bm = "-" if row["benign_mean_score"] is None else f"{row['benign_mean_score']:.4f}"
        bs = "-" if row["benign_suspicious_rate"] is None else f"{row['benign_suspicious_rate']*100:.2f}%"
        mr = "-" if row["malicious_recall_at_075"] is None else f"{row['malicious_recall_at_075']*100:.2f}%"
        log(f"{lo}-{hi:<7}{row['n_benign']:>8}{bm:>11}{bs:>13}{row['n_malicious']:>8}{mr:>14}")

    # 全局 vs 同年内 AUC
    auc_global = auc(ym, score)
    within = []
    for yr_val in np.unique(tm):
        sel = tm == yr_val
        if (ym[sel] == 1).sum() >= 5 and (ym[sel] == 0).sum() >= 20:
            a = auc(ym[sel], score[sel])
            if a is not None:
                within.append({"year": int(yr_val), "n": int(sel.sum()), "auc": round(a, 4)})
    auc_within_mean = float(np.mean([w["auc"] for w in within])) if within else float("nan")
    log("")
    log(f"  全局 AUC = {auc_global:.4f}")
    log(f"  同年内 AUC 均值 = {auc_within_mean:.4f}（{len(within)} 个年份同时含 ≥5 恶意 / ≥20 良性）")

    # ---- 4b. 模型对时代代理的依赖：置换这些列（保留分布，只打断与标签的联系） ----
    topk_idx = order[: args.topk]
    rng2 = np.random.default_rng(7)
    X_perm = Xm.copy()
    for col in topk_idx:
        X_perm[:, col] = X_perm[rng2.permutation(len(X_perm)), col]
    score_perm = tree.predict_proba(X_perm.astype(np.float32))
    auc_perm = auc(ym, score_perm)
    benign_perm = float((score_perm[ym == 0] >= 0.35).mean())
    benign_base = float((score[ym == 0] >= 0.35).mean())
    rho_perm_benign = float(np.corrcoef(rankdata(tm[ym == 0]), rankdata(score_perm[ym == 0]))[0, 1])
    log("")
    log(f"[4b] 置换 |rho| 最高的 {args.topk} 个时代代理特征列后重打分（生产模型不动）")
    log(f"  全局 AUC {auc_global:.4f} -> {auc_perm:.4f}（Δ {auc_perm-auc_global:+.4f}）")
    log(f"  良性可疑率 {benign_base*100:.2f}% -> {benign_perm*100:.2f}%")
    log(f"  良性侧 Spearman(score, year) {rho_score_year_benign:+.3f} -> {rho_perm_benign:+.3f}")

    # ---- 4c. 受控对照：同一 70/30 切分下，训练时直接删掉 top-K 时代代理列 ----
    # 目的：不是看它掉多少分，而是看「不让它用时代代理」能不能让同年内泛化变好。
    from lightgbm import LGBMClassifier

    tree_meta = json.loads((MODELS_DIR / "tree_lgbm.meta.json").read_text(encoding="utf-8"))
    lgb_params = dict(tree_meta.get("params") or {})
    lgb_params["n_jobs"] = args.threads
    lgb_params["verbose"] = -1
    lgb_params.pop("metric", None)
    lgb_params["metric"] = "auc"

    keep_mask = np.ones(X.shape[1], dtype=bool)
    keep_mask[topk_idx] = False

    def _fit_eval(cols: np.ndarray) -> dict:
        clf = LGBMClassifier(**lgb_params)
        clf.fit(Xm[tr2][:, cols], ym[tr2])
        s = clf.predict_proba(Xm[te2][:, cols])[:, 1]
        a = auc(ym[te2], s)
        # 同年内 AUC（只在留出片上、年份同时含两类时统计）
        w = []
        for yr_val in np.unique(tm[te2]):
            sel = tm[te2] == yr_val
            if (ym[te2][sel] == 1).sum() >= 3 and (ym[te2][sel] == 0).sum() >= 10:
                aa = auc(ym[te2][sel], s[sel])
                if aa is not None:
                    w.append(aa)
        return {
            "auc": round(a, 4) if a is not None else None,
            "auc_within_year": round(float(np.mean(w)), 4) if w else None,
            "n_years": len(w),
            "benign_suspicious_rate": round(float((s[ym[te2] == 0] >= 0.35).mean()), 4),
            "recall": round(float((s[ym[te2] == 1] >= 0.75).mean()), 4),
            "n_features": int(cols.sum()),
        }

    base_fit = _fit_eval(np.ones(X.shape[1], dtype=bool))
    keep_fit = _fit_eval(keep_mask)
    log("")
    log(f"[4c] 受控对照（同 70/30 切分，重训两个 LightGBM，参数同生产树）")
    log(f"  {'配置':<22}{'AUC':>8}{'同年内 AUC':>12}{'良性可疑':>10}{'检出@0.75':>11}")
    for tag, r in (("全部 1653 维", base_fit), (f"删掉 top-{args.topk} 代理", keep_fit)):
        wv = f"{r['auc_within_year']:.4f}" if r["auc_within_year"] is not None else "-"
        log(f"  {tag:<22}{r['auc']:>8.4f}{wv:>12}"
            f"{r['benign_suspicious_rate']*100:>9.2f}%{r['recall']*100:>10.2f}%")

    out = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "feature_set": FEATURE_SET_NAME,
        "n_rows": int(n),
        "n_malicious": int(ym.sum()),
        "n_benign": int((ym == 0).sum()),
        "year_range": [int(tm.min()), int(tm.max())],
        "composition": comp,
        "year_regression": {
            "trained_on": "benign only, 70/30 random split",
            "mae_years": round(mae, 3), "baseline_mae_years": round(base_mae, 3),
            "r2": round(r2, 4),
            "within_1y": round(within_1y, 4), "within_2y": round(within_2y, 4),
            "top_features": top_year_features,
        },
        "single_feature_spearman": {
            "n_abs_ge_050": int((np.abs(rho) >= 0.5).sum()),
            "n_abs_ge_030": int((np.abs(rho) >= 0.3).sum()),
            "top": top_rho,
        },
        "era_only_ceiling": {
            "prior_by_bucket": {f"{lo}-{hi}": round(prior[bi], 4) for bi, (lo, hi) in enumerate(buckets)},
            "auc": round(era_auc, 4) if era_auc is not None else None,
            "threshold_at_fpr1": round(era_thr, 4),
            "tpr_at_fpr1": round(era_tpr, 4),
            "achieved_fpr": round(era_fpr, 4),
        },
        "tree_score_year": {
            "spearman_benign": round(rho_score_year_benign, 4),
            "spearman_malicious": round(rho_score_year_mal, 4),
            "per_bucket": per_bucket,
            "auc_global": round(auc_global, 4),
            "auc_within_year_mean": round(auc_within_mean, 4),
            "n_years_scored": len(within),
            "permutation_topk": {
                "k": int(args.topk),
                "auc_global": round(auc_perm, 4),
                "benign_suspicious_rate_base": round(benign_base, 4),
                "benign_suspicious_rate_perm": round(benign_perm, 4),
                "spearman_benign_after": round(rho_perm_benign, 4),
                "features": [names[i] for i in topk_idx],
            },
        },
        "controlled_retrain": {
            "split": "random 70/30 on the year-covered subset",
            "all_features": base_fit,
            "drop_topk_era_proxies": keep_fit,
        },
        "elapsed_seconds": round(time.time() - started, 1),
    }
    out_path = Path(args.json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    log("")
    log(f"JSON -> {out_path}（{out['elapsed_seconds']}s）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
