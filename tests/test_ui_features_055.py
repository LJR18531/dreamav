from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEBUI = ROOT / "dreamav" / "gui_web" / "webui"


def _read(name: str) -> str:
    return (WEBUI / name).read_text(encoding="utf-8")


def test_index_contains_all_055_feature_surfaces() -> None:
    html = _read("index.html")
    # 关于页：运行诊断卡片
    for elem_id in ("enh-diag-card", "enh-diag-pill", "enh-diag-refresh", "enh-diag-copy",
                    "enh-diag-summary", "enh-diag-checks"):
        assert f'id="{elem_id}"' in html, elem_id
    assert "运行诊断" in html and "复制诊断信息" in html and "重新检查" in html
    # 扫描结果：复制摘要
    assert 'id="enh-result-summary-btn"' in html
    assert 'id="enh-result-summary-empty-btn" hidden' in html
    assert "复制摘要" in html and "复制扫描摘要" in html
    # 时间线：导出当前筛选 CSV
    assert 'id="timeline-export-csv"' in html
    assert "导出当前筛选已加载的时间线事件" in html
    # 沙箱：深入分析报告与 AI 解读操作行
    for elem_id in ("deep-report-actions", "deep-report-copy", "deep-report-export",
                    "sandbox-ai-actions", "sandbox-ai-copy", "sandbox-ai-export"):
        assert f'id="{elem_id}"' in html, elem_id
    assert "复制报告" in html and "导出 TXT" in html and "复制解读" in html
    # 初始隐藏
    assert 'id="deep-report-actions" hidden' in html
    assert 'id="sandbox-ai-actions" hidden' in html


def test_api_whitelist_and_diagnostics_method() -> None:
    server = (ROOT / "dreamav" / "gui_web" / "server.py").read_text(encoding="utf-8")
    assert '"diagnostics_report"' in server
    api = (ROOT / "dreamav" / "gui_web" / "api.py").read_text(encoding="utf-8")
    assert "def diagnostics_report(self)" in api
    assert "diagnostics.collect_diagnostics(self.root, self._enh_data_dir())" in api


def test_enhancements_wires_diagnostics_scan_summary_and_report_tools() -> None:
    js = _read("enhancements.js")
    # 运行诊断
    assert "callApi('diagnostics_report')" in js
    assert "function renderDiagnosticsEnh" in js
    assert "function loadDiagnosticsEnh" in js
    assert "function bindDiagnosticsEvents" in js
    assert "if (name === 'about')" in js
    assert "bindDiagnosticsEvents();" in js and "void loadDiagnosticsEnh(true);" in js
    assert "已复制运行诊断信息" in js
    # 扫描摘要
    assert "function buildScanSummaryText" in js
    assert "DreamAV 扫描摘要" in js
    assert "重点关注（按风险分排序，最多 20 条，共 " in js
    assert "已复制扫描摘要" in js
    assert "当前没有可复制的扫描结果" in js
    assert "enh-result-summary-btn" in js
    assert "enh-result-summary-empty-btn" in js
    assert "!(Number(state.scanScanned) > 0)" in js
    assert "已扫描 ${scanned} 个文件" in js
    assert "系统项目: ${summary}" in js
    assert "state.lastScan" in js
    # 沙箱/深入分析报告操作
    assert "function syncReportActions" in js
    assert "function bindReportPair" in js
    assert "function initSandboxReportTools" in js
    assert "initSandboxReportTools();" in js
    assert "function downloadTextFile" in js
    assert "dreamav-deep-report" in js and "dreamav-sandbox-ai" in js
    assert "已复制深入分析报告" in js and "已复制 AI 解读" in js
    assert "已导出${opts.label}" in js


def test_app_timeline_export_csv_implementation() -> None:
    js = _read("app.js")
    assert "timelineEvents: []," in js and "timelineMeta: {}" in js
    assert "function syncTimelineExportBtn" in js
    assert "function timelineCsvTime" in js
    assert "function csvField" in js
    assert r"/^[=+\-@\t\r]/" in js
    assert "function exportTimelineCsv" in js
    assert "state.timelineEvents = events;" in js
    assert "syncTimelineExportBtn();" in js
    assert "lastScan: null," in js
    assert "state.lastScan = null;" in js
    assert "data.spec" in js
    assert "doneEvent.categories" in js
    assert "enh-result-summary-empty-btn" in js
    assert "categories: scanCategories," in js
    assert "['时间', '事件ID', '类型', '严重度', '关键标记', '标记备注', '进程', '进程ID', '路径', '规则ID', '详情', '命令行', '祖先链']" in js
    assert "'\\ufeff' + rows.map" in js
    assert "dreamav-timeline-${stamp}.csv" in js
    assert "已导出 ${events.length} 条时间线事件" in js
    assert "$('#timeline-export-csv')?.addEventListener('click', exportTimelineCsv);" in js
    # 沙箱面板打开时云镜中心加载改为 window 钩子，避免 ReferenceError
    assert "window.__dreamavLoadCloudmirrorCenter = loadCloudmirrorCenter;" in js
    assert "else if (name === 'sandbox') { await loadSandbox(); window.__dreamavLoadCloudmirrorCenter?.(); }" in js


def test_ux_css_covers_diagnostics_and_report_action_styles() -> None:
    css = _read("ux.css")
    for token in (".enh-diag-summary", ".enh-diag-meta", ".enh-diag-actions",
                  ".enh-diag-checks", ".enh-diag-check", ".enh-diag-check.is-warn",
                  ".enh-diag-check.is-error", ".enh-diag-dot", ".enh-report-actions"):
        assert token in css, token
    assert ".enh-report-actions[hidden]" in css
    assert ".enh-empty-summary-btn[hidden]" in css