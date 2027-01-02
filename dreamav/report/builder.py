"""报告生成：JSON + 自包含 HTML（图表以 base64 内嵌，单文件可发人）。

诚实地讲：报告里的所有数字都来自真实运行；没有跑过的指标不会出现在报告里。
"""

from __future__ import annotations

import base64
import html
import io
import json
import os
import tempfile
import threading
import time
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

import numpy as np

from ..config import REPORTS_DIR
from ..scan.verdict import ScanResult, Verdict

# 图表依赖（matplotlib / sklearn）只服务**训练报告**。扫描报告（HTML+JSON）与
# 判定路径不需要任何图表，所以不能因为发布包不带 matplotlib 就把整个报告功能
# 判死：2026-11-21 的发布包就是这样，「导出报告」直接报「未包含组件」。
# 这里改成惰性加载，画不出图时用文字占位，表格/JSON 数据照常完整。
_PLT: Any = None
_PLT_FAILED = False
_PLOT_LOCK = threading.Lock()


def _pyplot() -> Any:
    """惰性取 matplotlib.pyplot；不可用时返回 None（只记一次失败）。"""
    global _PLT, _PLT_FAILED
    if _PLT is not None:
        return _PLT
    with _PLOT_LOCK:
        if _PLT is not None:
            return _PLT
        if _PLT_FAILED:
            return None
        try:
            import matplotlib

            matplotlib.use("Agg")  # 无界面环境
            # 中文字体：matplotlib 默认 DejaVu Sans 没有 CJK 字形，会渲染成方框
            import matplotlib.pyplot as plt
            from matplotlib import font_manager as _font_manager

            for candidate in ("Microsoft YaHei", "SimHei", "Noto Sans CJK SC", "Source Han Sans SC", "SimSun"):
                try:
                    if any(f.name == candidate for f in _font_manager.fontManager.ttflist):
                        matplotlib.rcParams["font.sans-serif"] = [candidate, "DejaVu Sans"]
                        break
                except Exception:
                    continue
            matplotlib.rcParams["axes.unicode_minus"] = False
            _PLT = plt
            return plt
        except Exception:
            _PLT_FAILED = True
            return None

_VERDICT_COLOR = {
    Verdict.MALICIOUS: "#d93025",
    Verdict.SUSPICIOUS: "#f29900",
    Verdict.CLEAN: "#1e8e3e",
    Verdict.ERROR: "#5f6368",
}


def _fig_to_base64(fig) -> str:
    plt = _pyplot()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=110, bbox_inches="tight", facecolor="white")
    if plt is not None:
        plt.close(fig)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _placeholder(text: str) -> str:
    """没有数据时不要画假图，直接说明缺什么。"""
    return f'<div class="empty">{html.escape(text)}</div>'


def _no_plot_reason() -> str:
    return "图表需要 matplotlib（发布包为控制体积不带它）；下表与 JSON 数据仍然完整，不受影响。"


def _chart_html(alt: str, payload: str) -> str:
    """图表函数可能返回 base64，也可能返回「画不了」的 HTML 占位。"""
    if payload.lstrip().startswith("<"):
        return payload
    return f"<img alt='{html.escape(alt)}' src='data:image/png;base64,{payload}'>"


# ------------------------------------------------------------------ 图表
def chart_roc(y_true: np.ndarray, scores: np.ndarray, auc: float) -> str:
    plt = _pyplot()
    if plt is None:
        return _placeholder(_no_plot_reason())
    if len(np.unique(y_true)) < 2:
        return _placeholder("ROC 曲线需要同时包含恶意与良性样本")
    from sklearn.metrics import roc_curve

    fpr, tpr, _ = roc_curve(y_true, scores)
    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    ax.plot(fpr, tpr, color="#1a73e8", lw=1.8, label=f"AUC = {auc:.4f}")
    ax.plot([0, 1], [0, 1], "--", color="#9aa0a6", lw=1)
    ax.set_xlabel("假阳率 FPR")
    ax.set_ylabel("真阳率 TPR")
    ax.set_title("ROC 曲线（测试集）")
    ax.legend(loc="lower right")
    ax.grid(alpha=0.25)
    return _fig_to_base64(fig)


def chart_pr(y_true: np.ndarray, scores: np.ndarray) -> str:
    plt = _pyplot()
    if plt is None:
        return _placeholder(_no_plot_reason())
    from sklearn.metrics import precision_recall_curve

    if len(np.unique(y_true)) < 2:
        return _placeholder("PR 曲线需要同时包含两类样本")
    precision, recall, _ = precision_recall_curve(y_true, scores)
    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    ax.plot(recall, precision, color="#188038", lw=1.8)
    ax.set_xlabel("召回率 Recall")
    ax.set_ylabel("精确率 Precision")
    ax.set_title("PR 曲线（测试集）")
    ax.grid(alpha=0.25)
    return _fig_to_base64(fig)


def chart_confusion(tp: int, fp: int, fn: int, tn: int) -> str:
    plt = _pyplot()
    if plt is None:
        return _placeholder(_no_plot_reason())
    matrix = np.array([[tn, fp], [fn, tp]])
    fig, ax = plt.subplots(figsize=(3.4, 3.0))
    ax.imshow(matrix, cmap="Blues")
    labels = [["TN", "FP"], ["FN", "TP"]]
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{labels[i][j]}\n{matrix[i, j]}", ha="center", va="center",
                    color="white" if matrix[i, j] > matrix.max() / 2 else "#202124", fontsize=11)
    ax.set_xticks([0, 1], ["判良性", "判恶意"])
    ax.set_yticks([0, 1], ["真良性", "真恶意"])
    ax.set_title("混淆矩阵（测试集）")
    return _fig_to_base64(fig)


def chart_score_hist(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> str:
    plt = _pyplot()
    if plt is None:
        return _placeholder(_no_plot_reason())
    fig, ax = plt.subplots(figsize=(4.6, 3.2))
    bins = np.linspace(0, 1, 41)
    neg = scores[y_true == 0]
    pos = scores[y_true == 1]
    ax.hist(neg, bins=bins, alpha=0.65, label=f"良性 ({len(neg)})", color="#1e8e3e")
    ax.hist(pos, bins=bins, alpha=0.65, label=f"恶意 ({len(pos)})", color="#d93025")
    ax.axvline(threshold, color="#202124", ls="--", lw=1.4, label=f"阈值 {threshold:.3f}")
    ax.set_xlabel("融合/模型分数")
    ax.set_ylabel("样本数")
    ax.set_title("分数分布（测试集）")
    ax.legend(fontsize=8)
    ax.grid(alpha=0.2)
    return _fig_to_base64(fig)


def chart_importance(importance: Sequence[dict[str, Any]], top_k: int = 20) -> str:
    plt = _pyplot()
    if plt is None:
        return _placeholder(_no_plot_reason())
    if not importance:
        return _placeholder("没有特征重要性数据")
    items = list(importance)[:top_k][::-1]
    names = [i["feature"] for i in items]
    gains = [i["gain_ratio"] for i in items]
    fig, ax = plt.subplots(figsize=(5.2, max(2.6, 0.22 * len(items))))
    ax.barh(names, gains, color="#1a73e8")
    ax.set_xlabel("增益占比")
    ax.set_title(f"特征重要性 Top {len(items)}")
    ax.tick_params(axis="y", labelsize=7)
    ax.grid(alpha=0.2, axis="x")
    return _fig_to_base64(fig)


# ------------------------------------------------------------------ HTML
_CSS = """
body{font-family:"Segoe UI","Microsoft YaHei",sans-serif;margin:0;background:#f8f9fa;color:#202124}
.wrap{max-width:1080px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:26px;margin:0 0 4px}
h2{font-size:18px;margin:34px 0 12px;padding-bottom:6px;border-bottom:2px solid #e8eaed}
.sub{color:#5f6368;font-size:13px;margin-bottom:22px}
.cards{display:flex;gap:12px;flex-wrap:wrap}
.card{background:#fff;border:1px solid #e8eaed;border-radius:10px;padding:14px 18px;min-width:120px;flex:1}
.card .k{font-size:12px;color:#5f6368}
.card .v{font-size:24px;font-weight:600;margin-top:4px}
table{width:100%;border-collapse:collapse;background:#fff;font-size:13px;border:1px solid #e8eaed;border-radius:8px;overflow:hidden}
th,td{padding:8px 10px;text-align:left;border-bottom:1px solid #f1f3f4}
th{background:#f1f3f4;font-weight:600}
tr:last-child td{border-bottom:none}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;color:#fff;font-size:12px}
.grid2{display:flex;gap:16px;flex-wrap:wrap;align-items:flex-start}
.grid2 img{max-width:100%;border:1px solid #e8eaed;border-radius:8px;background:#fff}
.empty{padding:24px;background:#fff;border:1px dashed #dadce0;border-radius:8px;color:#5f6368;font-size:13px}
details summary{cursor:pointer;color:#1a73e8;font-size:13px;margin:6px 0 10px}
details table{margin-top:6px}
.mono{font-family:Consolas,monospace;font-size:12px}
.reason{color:#5f6368;font-size:12px;line-height:1.5}
footer{margin-top:40px;color:#80868b;font-size:12px}
"""


def _verdict_badge(verdict: str, label: str) -> str:
    color = {v.value: c for v, c in _VERDICT_COLOR.items()}.get(verdict, "#5f6368")
    return f'<span class="badge" style="background:{color}">{html.escape(label)}</span>'


def _metric_rows(summary: dict[str, Any]) -> str:
    if not summary:
        return ""
    keys = [
        ("AUC", "auc", "{:.4f}"), ("平均精确率 AP", "average_precision", "{:.4f}"),
        ("准确率", "accuracy", "{:.4f}"), ("精确率", "precision", "{:.4f}"),
        ("召回率", "recall", "{:.4f}"), ("F1", "f1", "{:.4f}"),
        ("假阳率 FPR", "fpr", "{:.4f}"), ("漏检率 FNR", "fnr", "{:.4f}"),
        ("TPR@FPR=0.1%", "tpr_at_fpr_001", "{:.4f}"), ("TPR@FPR=1%", "tpr_at_fpr_01", "{:.4f}"),
    ]
    rows = "".join(
        f"<tr><td>{label}</td><td class='mono'>{fmt.format(summary.get(key, 0))}</td></tr>"
        for label, key, fmt in keys
    )
    return rows


def build_html(
    title: str,
    train_result: dict[str, Any] | None = None,
    scan_results: Sequence[ScanResult] | None = None,
    engine_info: dict[str, Any] | None = None,
    extra_notes: Sequence[str] = (),
    include_clean: bool = False,
) -> str:
    """生成自包含 HTML 报告。"""
    parts: list[str] = []
    parts.append("<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>")
    parts.append(f"<title>{html.escape(title)}</title><style>{_CSS}</style></head><body><div class='wrap'>")
    parts.append(f"<h1>{html.escape(title)}</h1>")
    parts.append(f"<div class='sub'>生成时间 {time.strftime('%Y-%m-%d %H:%M:%S')} · DreamAV</div>")

    # 引擎状态
    if engine_info:
        notes = engine_info.get("notes") or []
        parts.append("<h2>引擎状态</h2><table><tr><th>组件</th><th>状态</th></tr>")
        parts.append(f"<tr><td>树模型 (LightGBM)</td><td>{'已加载' if engine_info.get('tree') else '未加载'}</td></tr>")
        parts.append(f"<tr><td>CNN (MalConv 变体)</td><td>{'已加载' if engine_info.get('cnn') else '未加载'}</td></tr>")
        parts.append(f"<tr><td>YARA 规则</td><td>{'已启用' if engine_info.get('yara') else '未启用'}</td></tr>")
        hashes = engine_info.get("hashes") or {}
        parts.append(f"<tr><td>哈希名单</td><td>黑 {hashes.get('blacklist', 0)} / 白 {hashes.get('whitelist', 0)}</td></tr>")
        parts.append("</table>")
        if notes:
            parts.append("<div class='sub' style='margin-top:10px'>" + "<br>".join(html.escape(n) for n in notes) + "</div>")

    # 扫描统计
    if scan_results is not None:
        results = list(scan_results)
        counts = {v: 0 for v in Verdict}
        for r in results:
            counts[r.verdict] += 1
        total_ms = sum(r.elapsed_ms for r in results)
        parts.append("<h2>扫描概况</h2><div class='cards'>")
        parts.append(f"<div class='card'><div class='k'>扫描文件</div><div class='v'>{len(results)}</div></div>")
        for v in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.CLEAN, Verdict.ERROR):
            parts.append(f"<div class='card'><div class='k'>{v.label_zh}</div><div class='v' style='color:{_VERDICT_COLOR[v]}'>{counts[v]}</div></div>")
        avg_ms = total_ms / len(results) if results else 0.0
        parts.append(f"<div class='card'><div class='k'>平均耗时</div><div class='v'>{avg_ms:.1f}<span style='font-size:13px'>ms</span></div></div>")
        parts.append("</div>")

        flagged = [r for r in results if r.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)]
        parts.append("<h2>告警明细</h2>")
        if not flagged:
            parts.append("<div class='empty'>本次扫描未发现恶意或可疑文件。</div>")
        else:
            parts.append("<table><tr><th>判定</th><th>文件</th><th>分数</th><th>引擎</th><th>证据</th></tr>")
            for r in sorted(flagged, key=lambda x: -x.score)[:200]:
                engines = " / ".join(
                    f"{k}={v:.3f}" for k, v in r.engines.items() if isinstance(v, float)
                ) or "-"
                reasons = "<br>".join(html.escape(x) for x in r.reasons[:6])
                parts.append(
                    "<tr>"
                    f"<td>{_verdict_badge(r.verdict.value, r.verdict.label_zh)}</td>"
                    f"<td class='mono'>{html.escape(r.path)}</td>"
                    f"<td class='mono'>{r.score:.4f}</td>"
                    f"<td class='mono'>{html.escape(engines)}</td>"
                    f"<td class='reason'>{reasons}</td>"
                    "</tr>"
                )
            parts.append("</table>")

        # 可选：把「判定安全/错误」的文件也列出来。默认不开——全盘扫描动辄几万行，
        # 默认报告只留告警更可读；需要完整清单时用 CLI `--html-all`。
        if include_clean:
            others = [r for r in results if r.verdict not in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)]
            shown = others[:5000]
            parts.append("<h2>全部文件（含安全）</h2>")
            if not others:
                parts.append("<div class='empty'>没有安全/错误条目。</div>")
            else:
                note = "" if len(others) <= len(shown) else f"（只显示前 {len(shown)} 条，共 {len(others)} 条）"
                parts.append(f"<details open><summary>安全/错误 {len(others)} 条{note}</summary>")
                parts.append("<table><tr><th>判定</th><th>文件</th><th>分数</th><th>耗时</th></tr>")
                for r in shown:
                    parts.append(
                        "<tr>"
                        f"<td>{_verdict_badge(r.verdict.value, r.verdict.label_zh)}</td>"
                        f"<td class='mono'>{html.escape(r.path)}</td>"
                        f"<td class='mono'>{r.score:.4f}</td>"
                        f"<td class='mono'>{r.elapsed_ms:.0f}ms</td>"
                        "</tr>"
                    )
                parts.append("</table></details>")

    if train_result:
        test = train_result.get("test") or {}
        parts.append("<h2>模型评估（测试集，真实运行结果）</h2>")
        parts.append("<div class='cards'>")
        for label, key, fmt in [
            ("AUC", "auc", "{:.4f}"), ("F1", "f1", "{:.4f}"),
            ("精确率", "precision", "{:.4f}"), ("召回率", "recall", "{:.4f}"),
            ("FPR", "fpr", "{:.4f}"), ("阈值", "threshold", "{:.4f}"),
        ]:
            parts.append(f"<div class='card'><div class='k'>{label}</div><div class='v'>{fmt.format(test.get(key, 0))}</div></div>")
        parts.append("</div>")

        samples = train_result.get("samples") or {}
        parts.append(
            f"<div class='sub'>训练 {samples.get('train', 0)} 条（恶意 {samples.get('train_malicious', 0)}）"
            f" · 测试 {samples.get('test', 0)} 条（恶意 {samples.get('test_malicious', 0)}）"
            f" · 训练耗时 {train_result.get('train_seconds', 0)}s"
            f" · 最优迭代 {train_result.get('best_iteration', '-')}</div>"
        )
        parts.append("<table><tr><th>指标</th><th>数值</th></tr>" + _metric_rows(test) + "</table>")

        held = train_result.get("held_out_families") or []
        if held:
            parts.append(
                "<div class='sub'>主指标为<b>家族隔离</b>测试集：被留出的家族 "
                + html.escape("、".join(held))
                + " 在训练阶段完全未出现，因此该分数代表「遇到新家族」时的泛化能力。</div>"
            )
        rand = train_result.get("test_random")
        if rand:
            parts.append(
                "<table style='margin-top:10px'><tr><th>对照实验</th><th>AUC</th><th>F1</th>"
                "<th>精确率</th><th>召回率</th><th>FPR</th><th>树数量</th></tr>"
                f"<tr><td>随机切分（<b>有近重复泄漏，仅作参考</b>）</td>"
                f"<td class='mono'>{rand.get('auc', 0):.4f}</td>"
                f"<td class='mono'>{rand.get('f1', 0):.4f}</td>"
                f"<td class='mono'>{rand.get('precision', 0):.4f}</td>"
                f"<td class='mono'>{rand.get('recall', 0):.4f}</td>"
                f"<td class='mono'>{rand.get('fpr', 0):.4f}</td>"
                f"<td class='mono'>{train_result.get('random_num_trees', '-')}</td></tr></table>"
            )

        scores_path = train_result.get("scores_path")
        if scores_path and Path(scores_path).exists():
            arr = np.load(scores_path, allow_pickle=False)
            y_test, scores = arr["y_test"], arr["scores"]
            thr = float(arr["threshold"][0]) if "threshold" in arr else test.get("threshold", 0.5)
            parts.append("<h2>图表</h2><div class='grid2'>")
            parts.append(_chart_html("ROC", chart_roc(y_test, scores, test.get('auc', 0))))
            parts.append(_chart_html("PR", chart_pr(y_test, scores)))
            parts.append(_chart_html("混淆矩阵", chart_confusion(test.get('tp', 0), test.get('fp', 0), test.get('fn', 0), test.get('tn', 0))))
            parts.append(_chart_html("分数分布", chart_score_hist(y_test, scores, thr)))
            parts.append("</div>")

        importance = train_result.get("feature_importance") or []
        if importance:
            parts.append("<h2>特征重要性</h2><div class='grid2'>")
            parts.append(_chart_html("特征重要性", chart_importance(importance)))
            parts.append("</div><table><tr><th>特征</th><th>增益占比</th></tr>")
            for item in importance[:15]:
                parts.append(f"<tr><td class='mono'>{html.escape(item['feature'])}</td><td class='mono'>{item['gain_ratio']:.2%}</td></tr>")
            parts.append("</table>")

        cv = train_result.get("cross_validation")
        if cv:
            parts.append(
                f"<div class='sub'>交叉验证 {cv['folds']} 折：AUC {cv['auc_mean']:.4f} ± {cv['auc_std']:.4f}"
                f"（{', '.join(f'{v:.4f}' for v in cv['auc_values'])}）</div>"
            )

    if extra_notes:
        parts.append("<h2>说明与限制</h2><div class='reason'>" + "<br>".join(html.escape(n) for n in extra_notes) + "</div>")

    parts.append("<footer>由 DreamAV 生成 · 指标均为真实运行结果，未通过评测的项已在「说明与限制」中标注</footer>")
    parts.append("</div></body></html>")
    return "".join(parts)


def _atomic_write_text(path: Path, text: str) -> None:
    """同目录临时文件 + fsync + 原子替换，避免半截报告文件。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp",
                                    dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass


def _scan_report_paths(out_dir: Path, stamp: str) -> tuple[Path, Path]:
    """同一秒内连续导出不覆盖已有报告：冲突时追加 _1、_2…。"""
    html_path = out_dir / f"scan_{stamp}.html"
    json_path = out_dir / f"scan_{stamp}.json"
    suffix = 1
    while html_path.exists() or json_path.exists():
        html_path = out_dir / f"scan_{stamp}_{suffix}.html"
        json_path = out_dir / f"scan_{stamp}_{suffix}.json"
        suffix += 1
    return html_path, json_path


def build_scan_report(
    results: Iterable[ScanResult],
    engine_info: dict[str, Any] | None = None,
    title: str = "DreamAV 扫描报告",
    out_dir: Path | None = None,
    include_clean: bool = False,
) -> tuple[Path, Path]:
    """保存扫描报告（HTML + JSON），返回路径。

    ``include_clean=True`` 时 HTML 里附带安全/错误文件清单（默认只列告警）。
    同名报告（同一秒内多次导出）不会互相覆盖，而是追加序号。
    """
    out_dir = Path(out_dir) if out_dir else REPORTS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    results = list(results)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    html_path, json_path = _scan_report_paths(out_dir, stamp)
    html_text = build_html(title, scan_results=results, engine_info=engine_info,
                           include_clean=include_clean)
    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "engine": engine_info or {},
        "count": len(results),
        "results": [r.to_dict() for r in results],
    }
    json_text = json.dumps(payload, indent=2, ensure_ascii=False)
    _atomic_write_text(html_path, html_text)
    try:
        _atomic_write_text(json_path, json_text)
    except Exception:
        try:
            html_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return html_path, json_path


def build_train_report(train_result: dict[str, Any], out_dir: Path | None = None, title: str = "DreamAV 模型训练与评估报告") -> Path:
    out_dir = Path(out_dir) if out_dir else REPORTS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "train_report.html"
    _atomic_write_text(path, build_html(title, train_result=train_result))
    return path
