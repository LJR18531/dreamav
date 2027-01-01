"""DreamAV 0.55.x 跨模块新功能无头真实界面验收。

覆盖：
  1. 设置→关于「运行诊断」：真实只读诊断数据（临时数据目录 + 固定磁盘读数）、
     状态胶囊、逐项检查列表、复制文本、重新检查、失败态禁用复制与恢复；
  2. 扫描结果「复制摘要」：统计/模式/目标、风险分排序、最多 20 条与截断提示、空结果提示；
  3. 安全时间线「导出 CSV」：真实点击导出当前筛选事件，校验 UTF-8 BOM、表头、
     关键标记/备注/祖先链、文件名与空结果禁用；
  4. 深入分析报告 / 沙箱 AI 解读：报告出现后显示操作行，复制、导出 TXT 内容/文件名，
     清空或重新开始后自动隐藏；
  5. 1440 / 1100 宽度无横向溢出、零运行时 JS 异常。

全部隔离在临时目录与内存假数据中，不修改真实配置、日志或隔离区。
运行：.venv\\Scripts\\python.exe tools\\ui_ux_check_055.py [--shots <目录>] [--port 9386]
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav.features import diagnostics as diag  # noqa: E402
from dreamav.gui_web.server import ApiServer  # noqa: E402
from tools.ui_smoke import _Page, _WS, _devtools_target, _find_edge  # noqa: E402

TOASTS_JS = "[...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent)"
CLIPBOARD_STUB_JS = (
    "(() => { window.__copiedText = ''; window.__clipStub = false;"
    " try { navigator.clipboard.writeText = async (text) => { window.__copiedText = String(text); };"
    " window.__clipStub = true; } catch (e) {"
    " try { Object.defineProperty(navigator, 'clipboard', { configurable: true,"
    " value: { writeText: async (text) => { window.__copiedText = String(text); } } });"
    " window.__clipStub = true; } catch (e2) { window.__clipErr = String(e2); } } return window.__clipStub; })()"
)
DOWNLOAD_STUB_JS = (
    "(() => {"
    " if (!window.__downloadStub) {"
    "   const origClick = HTMLAnchorElement.prototype.click;"
    "   HTMLAnchorElement.prototype.click = function() {"
    "     if (this.download) { (window.__downloadNames ||= []).push(this.download); return; }"
    "     return origClick.call(this);"
    "   };"
    "   const origCreate = URL.createObjectURL.bind(URL);"
    "   URL.createObjectURL = (blob) => { window.__lastBlob = blob; window.__lastBlobType = blob.type; return origCreate(blob); };"
    "   window.__downloadStub = true;"
    " }"
    " window.__lastBlob = null; window.__lastBlobType = ''; window.__downloadNames = [];"
    " return true; })()"
)


def _event(event_id: str, ts: int, *, kind: str, severity: str, marked: bool = False, mark_note: str = "",
           process: str = "probe.exe", pid: int = 4321, path: str = r"C:\Users\Lenovo\Downloads\probe.exe",
           rule_id: str = "rule_probe", detail: str = "详情", command: str = "",
           ancestry: list | None = None) -> dict:
    return {
        "id": event_id, "ts": ts, "time": "2026-12-27 01:00:00", "kind": kind,
        "severity": severity, "marked": marked, "mark_note": mark_note,
        "process": process, "pid": pid, "path": path, "rule_id": rule_id,
        "detail": detail, "command": command, "ancestry": ancestry or [],
        "fingerprint": f"fp-{event_id}",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots", default="")
    parser.add_argument("--port", type=int, default=9386)
    args = parser.parse_args()

    shots = Path(args.shots) if args.shots else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)

    failures: list[str] = []
    results: list[tuple[str, bool, object]] = []

    def check(name: str, ok: bool, detail: object = "") -> None:
        results.append((name, bool(ok), detail))
        if not ok:
            failures.append(f"{name}（{detail}）")

    tmp_dir = Path(tempfile.mkdtemp(prefix="dreamav_ui055_"))
    temp_data = tmp_dir / "data"
    for sub in ("logs", "quarantine", "reports", "cache"):
        (temp_data / sub).mkdir(parents=True, exist_ok=True)
    for rel in (
        "models/leakfree_v1_tree.txt",
        "models/malconv.onnx",
        "rules/dreamav_modern.yar",
        "rules/url_blacklist.json.sqlite3",
        "intel/dreamav_intel.sqlite3",
    ):
        asset = temp_data / rel
        asset.parent.mkdir(parents=True, exist_ok=True)
        asset.write_text("ui-check asset stub", encoding="utf-8")
    (temp_data / "logs" / "app.log").write_text("DreamAV 0.55 UI probe log line\n" * 8, encoding="utf-8")

    diag_calls = {"count": 0}

    def ok_diagnostics() -> dict:
        diag_calls["count"] += 1
        report = diag.collect_diagnostics(
            ROOT, temp_data, admin={"elevated": False, "note": ""}, frozen=False,
            version="0.55.2", disk_usage_override=(500 * 1024 ** 3, 300 * 1024 ** 3, 200 * 1024 ** 3),
        )
        return json.loads(json.dumps(report))

    timeline_data = {
        "events": [
            _event("evt-1", 1798304400, kind="process", severity="high", marked=True,
                   mark_note="落地后立即外联 203.0.113.10",
                   process="dropper.exe", pid=4321, path=r"C:\Users\Lenovo\Downloads\dropper.exe",
                   rule_id="proc_net_001", detail="创建子进程 powershell.exe -enc",
                   command="powershell.exe -NoP -enc SQBFAFgA",
                   ancestry=[
                       {"name": "dropper.exe", "path": r"C:\Users\Lenovo\Downloads\dropper.exe"},
                       {"name": "explorer.exe", "path": r"C:\Windows\explorer.exe"},
                   ]),
            _event("evt-2", 1798304300, kind="file", severity="info",
                   process="notepad.exe", pid=2222, path=r"C:\Windows\System32\notepad.exe",
                   rule_id="file_write", detail='=HYPERLINK("http://example.invalid","x")'),
        ],
        "stats": {"total": 2},
        "summary": {"total": 2, "marked": 1, "by_severity": {"high": 1, "info": 1},
                    "top_rules": [{"id": "proc_net_001", "count": 1}], "top_processes": [{"name": "dropper.exe", "count": 1}]},
        "marks_count": 1,
        "marked_only": False,
        "errors": [],
    }
    timeline_state = {"data": timeline_data}

    api_server = ApiServer(port=0)
    api_server.api.diagnostics_report = lambda: ok_diagnostics()
    api_server.api.timeline_events = lambda *a, **k: json.loads(json.dumps(timeline_state["data"]))
    api_server.start()
    profile = Path(tempfile.mkdtemp(prefix="dreamav_ui055_edge_"))
    proc = None
    page: _Page | None = None
    try:
        proc = subprocess.Popen(
            [
                _find_edge(), "--headless=new", "--disable-gpu", "--hide-scrollbars",
                f"--remote-debugging-port={args.port}", f"--user-data-dir={profile}",
                "--window-size=1440,1000", "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        page = _Page(_WS(_devtools_target(args.port)))
        page.ws.call("Runtime.enable")
        page.ws.call("Page.enable")
        page.ws.call("Page.addScriptToEvaluateOnNewDocument", {
            "source": (
                "window.__uxErrs = [];"
                "window.addEventListener('error', e => window.__uxErrs.push('ERR ' + e.message));"
                "window.addEventListener('unhandledrejection', e => window.__uxErrs.push("
                "'REJ ' + (e.reason && (e.reason.stack || e.reason.message) || e.reason)));"
            )
        })
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
        })

        def wait_app(timeout: int = 90) -> None:
            page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=timeout)
            page.wait_for("window.DreamAVBridge?.state?.connected === true", timeout=30)
            time.sleep(0.45)

        def open_workspace(workspace: str) -> None:
            page.js(
                "document.querySelector('.rail-btn[data-workspace=\"' + " + json.dumps(workspace) + " + '\"]')?.click(); true"
            )
            time.sleep(0.25)

        def open_toolbox_target(target: str) -> None:
            open_workspace("toolbox")
            page.wait_for("window.DreamAVBridge.state.panel === 'toolbox'", timeout=15, interval=0.1)
            clicked = page.js(
                "(() => { const b = document.querySelector('.tool-link[data-toolbox-target=\"' + "
                + json.dumps(target) + " + '\"]'); if (!b) return false; b.click(); return true; })()"
            )
            page.wait_for(f"window.DreamAVBridge.state.panel === {json.dumps(target)}", timeout=15, interval=0.1)
            assert clicked, f"toolbox tile not found: {target}"
            time.sleep(0.3)

        page.ws.call("Page.navigate", {"url": api_server.launch_url})
        time.sleep(1.2)
        wait_app()
        clip_ready = page.js(CLIPBOARD_STUB_JS)

        # ============================================================ 1. 关于页：运行诊断
        open_workspace("settings")
        page.wait_for("document.querySelector('[data-workspace-tab=\"about\"]') !== null", timeout=15, interval=0.1)
        page.js("document.querySelector('[data-workspace-tab=\"about\"]')?.click(); true")
        page.wait_for("window.DreamAVBridge.state.panel === 'about'", timeout=15, interval=0.1)
        page.wait_for(
            "document.querySelector('#enh-diag-pill')?.textContent === '运行正常'"
            " && document.querySelectorAll('#enh-diag-checks .enh-diag-check').length === 6",
            timeout=20, interval=0.1,
        )
        diag_ui = page.js(
            "({ visible: !document.querySelector('#enh-diag-card')?.closest('[data-view]')?.hidden,"
            " pill: document.querySelector('#enh-diag-pill')?.textContent || '',"
            " pillClass: document.querySelector('#enh-diag-pill')?.className || '',"
            " summary: document.querySelector('#enh-diag-summary')?.textContent || '',"
            " checks: [...document.querySelectorAll('#enh-diag-checks .enh-diag-check')].map(x => ({"
            "   cls: x.className, title: x.querySelector('b')?.textContent || '',"
            "   detail: x.querySelector('small')?.textContent || '' })),"
            " copyDisabled: Boolean(document.querySelector('#enh-diag-copy')?.disabled),"
            " refreshText: document.querySelector('#enh-diag-refresh')?.textContent || '' })"
        ) or {}
        titles = [c.get("title") for c in (diag_ui.get("checks") or [])]
        summary_text = diag_ui.get("summary") or ""
        check("关于页「运行诊断」展示状态胶囊、汇总信息与 6 项逐项检查",
              diag_ui.get("visible") is True
              and diag_ui.get("pill") == "运行正常" and "is-on" in (diag_ui.get("pillClass") or "")
              and all(token in summary_text for token in ("正常 6", "提醒 0", "异常 0", "DreamAV 0.55.2",
                                                          "源码运行", "标准权限", "磁盘可用 200.0 GB", "隔离区 0 项"))
              and titles == ["数据目录可访问", "磁盘空间充足", "日志占用正常", "隔离区状态正常",
                             "驱动安装组件完整", "引擎资产齐全"]
              and all("is-ok" in (c.get("cls") or "") for c in (diag_ui.get("checks") or []))
              and diag_ui.get("copyDisabled") is False
              and diag_ui.get("refreshText") == "重新检查"
              and "已就绪 5 / 5 项资产" in " ".join(c.get("detail") or "" for c in (diag_ui.get("checks") or [])),
              diag_ui)
        if shots:
            page.js("document.querySelector('#enh-diag-card')?.scrollIntoView({ block: 'center' }); true")
            time.sleep(0.25)
            page.shot(shots / "01_about_diagnostics.png")

        # 重新进入关于页自动刷新诊断（不再只展示旧缓存）
        before_auto = diag_calls["count"]
        page.js("window.DreamAVEnhance?.onPanelShown?.('about'); true")
        deadline = time.time() + 10
        while time.time() < deadline and diag_calls["count"] <= before_auto:
            time.sleep(0.1)
        time.sleep(0.25)
        auto_ui = page.js(
            "({ pill: document.querySelector('#enh-diag-pill')?.textContent || '',"
            " btn: document.querySelector('#enh-diag-refresh')?.textContent || '',"
            " disabled: Boolean(document.querySelector('#enh-diag-refresh')?.disabled),"
            " copyDisabled: Boolean(document.querySelector('#enh-diag-copy')?.disabled) })"
        ) or {}
        check("重新进入关于页会自动刷新运行诊断并恢复复制按钮",
              diag_calls["count"] == before_auto + 1 and auto_ui.get("pill") == "运行正常"
              and auto_ui.get("btn") == "重新检查" and auto_ui.get("disabled") is False
              and auto_ui.get("copyDisabled") is False,
              {"calls": diag_calls["count"], "before": before_auto, "ui": auto_ui})

        # 复制诊断文本
        page.js(CLIPBOARD_STUB_JS)
        page.js("document.querySelector('#enh-diag-copy')?.click(); true")
        time.sleep(0.2)
        copied_diag = page.js(
            "({ text: window.__copiedText || '', toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) })"
        ) or {}
        diag_text = copied_diag.get("text") or ""
        check("复制诊断信息输出纯文本摘要且提示已复制",
              diag_text.startswith("DreamAV 运行诊断\n")
              and "版本: 0.55.2（源码运行 / 管理员: 否）" in diag_text
              and "检查结果: 运行正常（正常 6 / 提醒 0 / 异常 0）" in diag_text
              and "[OK] 引擎资产齐全：已就绪 5 / 5 项资产" in diag_text
              and any("已复制运行诊断信息" in t for t in (copied_diag.get("toasts") or [])),
              {"head": diag_text[:240], "toasts": copied_diag.get("toasts")})

        # 重新检查 + 失败态 + 恢复
        before_calls = diag_calls["count"]
        page.js("document.querySelector('#enh-diag-refresh')?.click(); true")
        deadline = time.time() + 10
        while time.time() < deadline and diag_calls["count"] <= before_calls:
            time.sleep(0.1)
        time.sleep(0.25)
        refresh_ok = page.js(
            "({ calls: 0, pill: document.querySelector('#enh-diag-pill')?.textContent || '',"
            " btn: document.querySelector('#enh-diag-refresh')?.textContent || '',"
            " disabled: Boolean(document.querySelector('#enh-diag-refresh')?.disabled) })"
        ) or {}
        check("点击「重新检查」会重新请求诊断并恢复按钮状态",
              diag_calls["count"] == before_calls + 1
              and refresh_ok.get("pill") == "运行正常"
              and refresh_ok.get("btn") == "重新检查" and refresh_ok.get("disabled") is False,
              {"calls": diag_calls["count"], "before": before_calls, "ui": refresh_ok})

        api_server.api.diagnostics_report = lambda: {"ok": False, "error": "模拟诊断失败"}
        page.js("document.querySelector('#enh-diag-refresh')?.click(); true")
        page.wait_for("document.querySelector('#enh-diag-pill')?.textContent === '检查失败'", timeout=15, interval=0.1)
        failed_ui = page.js(
            "({ pill: document.querySelector('#enh-diag-pill')?.textContent || '',"
            " pillClass: document.querySelector('#enh-diag-pill')?.className || '',"
            " summary: document.querySelector('#enh-diag-summary')?.textContent || '',"
            " copyDisabled: Boolean(document.querySelector('#enh-diag-copy')?.disabled),"
            " checks: document.querySelectorAll('#enh-diag-checks .enh-diag-check').length })"
        ) or {}
        check("诊断失败时显示失败胶囊与原因并禁用复制",
              failed_ui.get("pill") == "检查失败" and "is-danger" in (failed_ui.get("pillClass") or "")
              and "模拟诊断失败" in (failed_ui.get("summary") or "")
              and failed_ui.get("copyDisabled") is True and failed_ui.get("checks") == 1,
              failed_ui)

        api_server.api.diagnostics_report = lambda: ok_diagnostics()
        page.js("document.querySelector('#enh-diag-refresh')?.click(); true")
        page.wait_for(
            "document.querySelector('#enh-diag-pill')?.textContent === '运行正常'"
            " && Boolean(document.querySelector('#enh-diag-copy')?.disabled === false)",
            timeout=15, interval=0.1,
        )
        recovered = page.js(
            "({ pill: document.querySelector('#enh-diag-pill')?.textContent || '',"
            " checks: document.querySelectorAll('#enh-diag-checks .enh-diag-check').length })"
        ) or {}
        check("失败后可重新检查恢复为正常状态与完整检查列表",
              recovered.get("pill") == "运行正常" and recovered.get("checks") == 6, recovered)

        # ============================================================ 2. 扫描结果：复制摘要
        page.js(CLIPBOARD_STUB_JS)
        threats = [
            {"path": r"C:\Users\Lenovo\Downloads\dropper.exe", "verdict": "malicious", "score": 0.97,
             "detection": "Trojan/Win32.Probe"},
            {"path": r"C:\Users\Lenovo\Downloads\stage2.exe", "verdict": "malicious", "score": 0.91,
             "detection": "Backdoor/Win32.Probe"},
        ]
        for i in range(21):
            threats.append({
                "path": f"C:\\Probe\\suspicious_{i:02d}.bin", "verdict": "suspicious",
                "score": round(0.90 - i * 0.02, 2), "detection": f"Heuristic/Probe.{i}",
            })
        page.js(
            "(() => { const s = window.DreamAVBridge.state;"
            " s.results = " + json.dumps(threats, ensure_ascii=False) + ";"
            " s.counts = { malicious: 2, suspicious: 21, clean: 977, error: 0 };"
            " s.scanScanned = 1000;"
            " s.mode = 'quick'; s.intensity = 'fast'; s.targets = ['C:\\\\Changed'];"
            " s.categories = new Map([['changed', { label: '已变更', count: 1 }]]);"
            " s.lastScan = { mode: 'custom', intensity: 'deep',"
            "   targets: ['C:\\\\Probe', 'D:\\\\Samples'],"
            "   categories: [{ id: 'services', label: '系统服务', count: 12 }] };"
            " return true; })()"
        )
        page.js("document.querySelector('#enh-result-summary-btn')?.click(); true")
        time.sleep(0.25)
        scan_copy = page.js(
            "({ text: window.__copiedText || '', toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) })"
        ) or {}
        scan_text = scan_copy.get("text") or ""
        numbered = [line for line in scan_text.splitlines() if re.match(r"^\d+\. \[", line)]
        check("扫描结果「复制摘要」按最近一次扫描配置输出目标/系统项目/已扫描总数并截断 20 条",
              scan_text.startswith("DreamAV 扫描摘要\n")
              and "版本: v" in scan_text and "模式: 自定义扫描 · 强度: 深度" in scan_text
              and "扫描目标: C:\\Probe；D:\\Samples" in scan_text
              and "系统项目: 系统服务（12 个位置）" in scan_text
              and "统计: 已扫描 1000 个文件 | 恶意 2 | 可疑 21 | 安全 977" in scan_text
              and "C:\\Changed" not in scan_text and "已变更" not in scan_text
              and len(numbered) == 20
              and numbered[0].startswith("1. [恶意] 0.9700 C:\\Users\\Lenovo\\Downloads\\dropper.exe · Trojan/Win32.Probe")
              and numbered[1].startswith("2. [恶意] 0.9100 C:\\Users\\Lenovo\\Downloads\\stage2.exe · Backdoor/Win32.Probe")
              and "其余 3 条请使用「导出 CSV」查看。" in scan_text
              and "suspicious_20.bin" not in scan_text
              and "notepad.exe" not in scan_text
              and any("已复制扫描摘要" in t for t in (scan_copy.get("toasts") or [])),
              {"head": scan_text[:620], "numbered": len(numbered), "toasts": scan_copy.get("toasts")})

        # 空结果提示（未产生有效扫描：清空已扫描计数，摘要按钮保持隐藏）
        page.js(CLIPBOARD_STUB_JS)
        page.js(
            "(() => { const s = window.DreamAVBridge.state; s.results = []; s.lastScan = null;"
            " s.scanScanned = 0; s.scanThreats = 0;"
            " s.counts = { malicious: 0, suspicious: 0, clean: 0, error: 0 };"
            " s.scanState = 'idle'; window.DreamAVBridge.updateSummary();"
            " document.querySelector('#enh-result-summary-btn')?.click(); return true; })()"
        )
        time.sleep(0.2)
        scan_empty = page.js(
            "({ text: window.__copiedText || '',"
            " emptyBtnHidden: document.querySelector('#enh-result-summary-empty-btn')?.hidden,"
            " toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) })"
        ) or {}
        check("没有扫描结果时提示且不覆盖剪贴板，空态摘要按钮保持隐藏",
              scan_empty.get("text") == "" and scan_empty.get("emptyBtnHidden") is True
              and any("当前没有可复制的扫描结果" in t for t in (scan_empty.get("toasts") or [])),
              scan_empty)

        # 无威胁清洁扫描：空态出现「复制扫描摘要」入口，输出 0 威胁摘要
        page.js(CLIPBOARD_STUB_JS)
        clean_scan_state = {
            "counts": {"malicious": 0, "suspicious": 0, "clean": 320, "error": 0},
            "scanScanned": 320, "scanThreats": 0, "scanState": "done",
            "scanning": False, "scanElapsed": 12.5, "results": [],
            "lastScan": {
                "mode": "full", "intensity": "deep",
                "targets": ["C:\\", "D:\\"], "categories": [],
            },
        }
        clean_before = page.js(
            "(() => { const s = window.DreamAVBridge.state;"
            " Object.assign(s, " + json.dumps(clean_scan_state, ensure_ascii=False) + ");"
            " window.DreamAVBridge.updateSummary();"
            " return { hidden: document.querySelector('#enh-result-summary-empty-btn')?.hidden }; })()"
        ) or {}
        page.js("document.querySelector('#enh-result-summary-empty-btn')?.click(); true")
        time.sleep(0.25)
        clean_copy = page.js(
            "({ text: window.__copiedText || '',"
            " toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) })"
        ) or {}
        clean_text = clean_copy.get("text") or ""
        check("无威胁清洁扫描时显示空态摘要入口并可复制未发现威胁摘要",
              clean_before.get("hidden") is False
              and clean_text.startswith("DreamAV 扫描摘要\n")
              and "模式: 全盘扫描 · 强度: 深度" in clean_text
              and "扫描目标: C:\\；D:\\" in clean_text
              and "统计: 已扫描 320 个文件 | 恶意 0 | 可疑 0 | 安全 320" in clean_text
              and "未发现恶意或可疑项。" in clean_text
              and "重点关注" not in clean_text
              and any("已复制扫描摘要" in t for t in (clean_copy.get("toasts") or [])),
              {"hidden": clean_before.get("hidden"), "text": clean_text, "toasts": clean_copy.get("toasts")})
        page.js(
            "(() => { const s = window.DreamAVBridge.state;"
            " s.results = []; s.lastScan = null; s.scanScanned = 0; s.scanState = 'done';"
            " window.DreamAVBridge.updateSummary(); return true; })()"
        )

        # ============================================================ 3. 时间线：导出当前筛选 CSV
        open_workspace("logs")
        page.wait_for("document.querySelector('[data-workspace-tab=\"timeline\"]') !== null", timeout=15, interval=0.1)
        page.js("document.querySelector('[data-workspace-tab=\"timeline\"]')?.click(); true")
        page.wait_for(
            "window.DreamAVBridge.state.panel === 'timeline'"
            " && document.querySelectorAll('#timeline-list .timeline-item').length === 2",
            timeout=20, interval=0.1,
        )
        time.sleep(0.3)
        tl_ui = page.js(
            "({ btnText: document.querySelector('#timeline-export-csv')?.textContent || '',"
            " disabled: Boolean(document.querySelector('#timeline-export-csv')?.disabled),"
            " rows: document.querySelectorAll('#timeline-list .timeline-item').length,"
            " title: document.querySelector('#timeline-export-csv')?.title || '' })"
        ) or {}
        check("时间线加载 2 条事件后导出按钮可用并显示条数",
              tl_ui.get("rows") == 2 and tl_ui.get("disabled") is False
              and tl_ui.get("btnText") == "导出 CSV（2）"
              and "最多 1000 条" in (tl_ui.get("title") or ""),
              tl_ui)

        page.js(DOWNLOAD_STUB_JS)
        page.js("document.querySelector('#timeline-export-csv')?.click(); true")
        page.wait_for("window.__lastBlob !== null && (window.__downloadNames || []).length === 1", timeout=10, interval=0.1)
        csv_text = page.js("window.__lastBlob.text()") or ""
        csv_bom = page.js(
            "window.__lastBlob.arrayBuffer().then(b => [...new Uint8Array(b).slice(0, 3)]"
            ".map(x => x.toString(16).padStart(2, '0')).join(' '))"
        ) or ""
        tl_export = page.js(
            "({ names: window.__downloadNames || [], blobType: window.__lastBlobType || '',"
            " toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) })"
        ) or {}
        filename = (tl_export.get("names") or [""])[0]
        csv_lines = csv_text.lstrip("\ufeff").strip().splitlines()
        safe_formula_cell = '"\'=HYPERLINK(""http://example.invalid"",""x"")"'
        check("点击「导出 CSV」生成当前 2 条事件的 UTF-8 BOM CSV（含标记备注、祖先链与公式注入防护）",
              csv_bom == "ef bb bf"
              and tl_export.get("blobType") == "text/csv;charset=utf-8"
              and bool(re.match(r"^dreamav-timeline-\d{8}-\d{6}\.csv$", filename))
              and len(csv_lines) == 3
              and csv_lines[0] == '"时间","事件ID","类型","严重度","关键标记","标记备注","进程","进程ID","路径","规则ID","详情","命令行","祖先链"'
              and '"2026-12-27 ' in csv_lines[1] and '"evt-1"' in csv_lines[1]
              and '"进程"' in csv_lines[1] and '"高危"' in csv_lines[1] and '"是"' in csv_lines[1]
              and "落地后立即外联 203.0.113.10" in csv_lines[1]
              and '"dropper.exe","4321"' in csv_lines[1]
              and "powershell.exe -NoP -enc SQBFAFgA" in csv_lines[1]
              and "explorer.exe > dropper.exe" in csv_lines[1]
              and '"evt-2"' in csv_lines[2] and '"否"' in csv_lines[2] and '"文件"' in csv_lines[2]
              and safe_formula_cell in csv_lines[2]
              and any(f"已导出 2 条时间线事件：{filename}" in t for t in (tl_export.get("toasts") or [])),
              {"filename": filename, "lines": len(csv_lines), "type": tl_export.get("blobType"), "bom": csv_bom,
               "head": csv_text[:360]})
        if shots:
            page.js("document.querySelector('.timeline-toolbar')?.scrollIntoView({ block: 'center' }); true")
            time.sleep(0.25)
            page.shot(shots / "02_timeline_export.png")

        # 空结果：按钮禁用、不导出
        timeline_state["data"] = {"events": [], "stats": {"total": 0},
                                  "summary": {"total": 0, "marked": 0, "by_severity": {}, "top_rules": [], "top_processes": []},
                                  "marks_count": 0, "marked_only": False, "errors": []}
        page.js("window.DreamAVBridge.loadTimeline({ resetLimit: true }); true")
        page.wait_for(
            "document.querySelector('#timeline-export-csv')?.disabled === true"
            " && document.querySelector('#timeline-export-csv')?.textContent === '导出 CSV'",
            timeout=15, interval=0.1,
        )
        page.js(DOWNLOAD_STUB_JS)
        page.js("document.querySelector('#timeline-export-csv')?.click(); true")
        time.sleep(0.2)
        tl_empty = page.js(
            "({ disabled: Boolean(document.querySelector('#timeline-export-csv')?.disabled),"
            " blob: window.__lastBlob === null, names: (window.__downloadNames || []).length })"
        ) or {}
        check("时间线无匹配事件时导出按钮禁用且不会生成下载",
              tl_empty.get("disabled") is True and tl_empty.get("blob") is True and tl_empty.get("names") == 0,
              tl_empty)

        # ============================================================ 4. 沙箱/深入分析报告复制与导出
        open_toolbox_target("sandbox")
        page.wait_for(
            "document.querySelector('#deep-report') !== null && document.querySelector('#sandbox-ai-output') !== null",
            timeout=15, interval=0.1,
        )
        report_initial = page.js(
            "({ deepHidden: document.querySelector('#deep-report-actions')?.hidden,"
            " aiHidden: document.querySelector('#sandbox-ai-actions')?.hidden,"
            " deepPreHidden: document.querySelector('#deep-report')?.hidden,"
            " aiPreHidden: document.querySelector('#sandbox-ai-output')?.hidden })"
        ) or {}
        check("未生成报告时操作行保持隐藏",
              report_initial.get("deepHidden") is True and report_initial.get("aiHidden") is True
              and report_initial.get("deepPreHidden") is True and report_initial.get("aiPreHidden") is True,
              report_initial)

        deep_text = "DreamAV 深入分析报告\n样本: probe.exe\n结论: 可疑（评分 0.82）\n行为: 创建进程 / 写入临时目录"
        page.js(
            "(() => { const p = document.querySelector('#deep-report'); p.textContent = " + json.dumps(deep_text) + ";"
            " p.hidden = false; return true; })()"
        )
        page.wait_for("document.querySelector('#deep-report-actions')?.hidden === false", timeout=5, interval=0.05)
        page.js(CLIPBOARD_STUB_JS)
        page.js("document.querySelector('#deep-report-copy')?.click(); true")
        time.sleep(0.2)
        deep_copy = page.js(
            "({ text: window.__copiedText || '', toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) })"
        ) or {}
        check("深入分析报告出现后显示操作行，点击复制写入完整报告文本",
              deep_copy.get("text") == deep_text
              and any("已复制深入分析报告" in t for t in (deep_copy.get("toasts") or [])),
              deep_copy)

        page.js(DOWNLOAD_STUB_JS)
        page.js("document.querySelector('#deep-report-export')?.click(); true")
        page.wait_for("window.__lastBlob !== null && (window.__downloadNames || []).length === 1", timeout=10, interval=0.1)
        deep_blob = page.js("window.__lastBlob.text()") or ""
        deep_export = page.js(
            "({ names: window.__downloadNames || [], type: window.__lastBlobType || '',"
            " toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) })"
        ) or {}
        deep_filename = (deep_export.get("names") or [""])[0]
        check("深入分析报告「导出 TXT」输出同名纯文本并提示文件名",
              deep_blob == deep_text
              and deep_export.get("type") == "text/plain;charset=utf-8"
              and bool(re.match(r"^dreamav-deep-report-\d{8}-\d{6}\.txt$", deep_filename))
              and any(f"已导出深入分析报告：{deep_filename}" in t for t in (deep_export.get("toasts") or [])),
              {"filename": deep_filename, "type": deep_export.get("type"), "len": len(deep_blob)})

        # 模拟 startDeep 清空/隐藏报告 -> 操作行隐藏
        page.js(
            "(() => { const p = document.querySelector('#deep-report'); p.hidden = true; p.textContent = ''; return true; })()"
        )
        page.wait_for("document.querySelector('#deep-report-actions')?.hidden === true", timeout=5, interval=0.05)
        deep_hidden = page.js("document.querySelector('#deep-report-actions')?.hidden === true")
        check("重新开始深入分析清空报告后操作行自动隐藏", deep_hidden is True, deep_hidden)

        ai_text = "AI 解读\n这份报告说明样本会写入临时目录并尝试启动子进程。\n下一步：在隔离环境复现并核对命令行。"
        page.js(
            "(() => { const p = document.querySelector('#sandbox-ai-output'); p.textContent = " + json.dumps(ai_text) + ";"
            " p.hidden = false; return true; })()"
        )
        page.wait_for("document.querySelector('#sandbox-ai-actions')?.hidden === false", timeout=5, interval=0.05)
        if shots:
            page.js("document.querySelector('#sandbox-ai-output')?.scrollIntoView({ block: 'center' }); true")
            time.sleep(0.25)
            page.shot(shots / "03_sandbox_report_actions.png")
        page.js(CLIPBOARD_STUB_JS)
        page.js("document.querySelector('#sandbox-ai-copy')?.click(); true")
        time.sleep(0.2)
        ai_copy = page.js(
            "({ text: window.__copiedText || '', toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) })"
        ) or {}
        page.js(DOWNLOAD_STUB_JS)
        page.js("document.querySelector('#sandbox-ai-export')?.click(); true")
        page.wait_for("window.__lastBlob !== null && (window.__downloadNames || []).length === 1", timeout=10, interval=0.1)
        ai_blob = page.js("window.__lastBlob.text()") or ""
        ai_export = page.js("({ names: window.__downloadNames || [] })") or {}
        ai_filename = (ai_export.get("names") or [""])[0]
        check("沙箱 AI 解读支持复制与导出 TXT（文件前缀 dreamav-sandbox-ai）",
              ai_copy.get("text") == ai_text
              and any("已复制 AI 解读" in t for t in (ai_copy.get("toasts") or []))
              and ai_blob == ai_text
              and bool(re.match(r"^dreamav-sandbox-ai-\d{8}-\d{6}\.txt$", ai_filename)),
              {"filename": ai_filename, "copyLen": len(ai_copy.get("text") or ""), "blobLen": len(ai_blob),
               "toasts": ai_copy.get("toasts")})

        page.js(
            "(() => { const p = document.querySelector('#sandbox-ai-output'); p.hidden = true; p.textContent = ''; return true; })()"
        )
        page.wait_for("document.querySelector('#sandbox-ai-actions')?.hidden === true", timeout=5, interval=0.05)
        ai_hidden = page.js("document.querySelector('#sandbox-ai-actions')?.hidden === true")
        check("清空 AI 解读后操作行自动隐藏", ai_hidden is True, ai_hidden)

        # ============================================================ 5. JS 异常 / 横向溢出 / 窄窗口
        state_after = page.js(
            "({ errs: window.__uxErrs || [],"
            " overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth })"
        ) or {}
        check("全流程无运行时 JS 异常且 1440 宽度无横向溢出",
              len(state_after.get("errs") or []) == 0 and int(state_after.get("overflowX") or 0) <= 1,
              state_after)

        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1100, "height": 900, "deviceScaleFactor": 1, "mobile": False,
        })
        time.sleep(0.3)
        open_workspace("settings")
        page.wait_for("document.querySelector('[data-workspace-tab=\"about\"]') !== null", timeout=15, interval=0.1)
        page.js("document.querySelector('[data-workspace-tab=\"about\"]')?.click(); true")
        page.wait_for("window.DreamAVBridge.state.panel === 'about'", timeout=15, interval=0.1)
        time.sleep(0.35)
        narrow_about = page.js(
            "({ overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,"
            " innerWidth: window.innerWidth,"
            " cardRight: document.querySelector('#enh-diag-card')?.getBoundingClientRect().right || 0,"
            " checksRight: Math.max(0, ...[...document.querySelectorAll('#enh-diag-checks .enh-diag-check')]"
            "   .map(x => x.getBoundingClientRect().right)) })"
        ) or {}
        check("1100px 窄窗口下关于页运行诊断卡片无横向溢出",
              int(narrow_about.get("overflowX") or 0) <= 1
              and narrow_about.get("cardRight", 0) <= narrow_about.get("innerWidth", 0) + 1
              and narrow_about.get("checksRight", 0) <= narrow_about.get("innerWidth", 0) + 1,
              narrow_about)
        timeline_state["data"] = timeline_data
        open_workspace("logs")
        page.wait_for("document.querySelector('[data-workspace-tab=\"timeline\"]') !== null", timeout=15, interval=0.1)
        page.js("document.querySelector('[data-workspace-tab=\"timeline\"]')?.click(); true")
        page.wait_for(
            "window.DreamAVBridge.state.panel === 'timeline'"
            " && document.querySelectorAll('#timeline-list .timeline-item').length === 2",
            timeout=20, interval=0.1,
        )
        time.sleep(0.3)
        narrow_timeline = page.js(
            "({ overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,"
            " innerWidth: window.innerWidth,"
            " toolbarRight: document.querySelector('.timeline-toolbar')?.getBoundingClientRect().right || 0,"
            " exportRight: document.querySelector('#timeline-export-csv')?.getBoundingClientRect().right || 0,"
            " exportText: document.querySelector('#timeline-export-csv')?.textContent || '' })"
        ) or {}
        check("1100px 窄窗口下时间线工具栏与导出 CSV 按钮无横向溢出",
              int(narrow_timeline.get("overflowX") or 0) <= 1
              and narrow_timeline.get("toolbarRight", 0) <= narrow_timeline.get("innerWidth", 0) + 1
              and narrow_timeline.get("exportRight", 0) <= narrow_timeline.get("innerWidth", 0) + 1
              and narrow_timeline.get("exportText") == "导出 CSV（2）",
              narrow_timeline)
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
        })

    finally:
        if page is not None:
            try:
                page.js("window.DreamAVBridge?.closePanel?.(); true")
            except Exception:
                pass
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        try:
            api_server.stop()
        except Exception:
            pass
        shutil.rmtree(profile, ignore_errors=True)
        shutil.rmtree(tmp_dir, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    for name, ok, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if not ok else ""))
    print(f"\n{passed}/{len(results)} 项通过")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())