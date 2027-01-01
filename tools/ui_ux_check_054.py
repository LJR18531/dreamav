"""DreamAV 0.54.0 跨模块新功能无头真实界面验收。

覆盖：
  1. 工具箱「文件指纹校验」：真实计算、SHA-256 期望比对一致/不一致/格式错误、修改期望值即时重比、错误路径、复制、清空；
  2. 启动项「状态快照」：备份当前状态、差异预览（含跳过与新增）、二次确认恢复、结果落盘与列表刷新、删除快照；
  3. 日志中心「筛选预设」：收藏当前筛选、表单 Esc、套用、同名更新、刷新后仍保留、删除；
  4. 隔离区复制完整 SHA-256（不改变勾选状态）与网络外联复制连接详情；
  5. 1440 / 1100 宽度无横向溢出、零运行时 JS 异常。

全部隔离在临时目录与内存假数据中，不修改真实启动项、快照、隔离区或审计文件。
运行：.venv\\Scripts\\python.exe tools\\ui_ux_check_054.py [--shots <目录>] [--port 9385]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav.gui_web import ops  # noqa: E402
from dreamav.gui_web.server import ApiServer  # noqa: E402
from dreamav.scan import startup  # noqa: E402
from dreamav.scan import startup_snapshot as snapshot  # noqa: E402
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


def _startup_item(item_id: str, name: str, enabled: bool, *, exists: bool = True) -> dict:
    return {
        "id": item_id, "name": name, "enabled": enabled, "exists": exists,
        "broken": not exists, "can_disable": True, "kind": "registry",
        "path": f"C:\\Apps\\{name}.exe", "command": f'"{name}.exe" /startup',
        "source": "注册表 Run（当前用户）", "company": "DreamAV QA",
        "signature_status": "valid", "trusted_publisher": False,
        "user_writable": False, "hive": "HKCU",
        "key": r"Software\Microsoft\Windows\CurrentVersion\Run",
        "value_name": name,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots", default="")
    parser.add_argument("--port", type=int, default=9385)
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

    tmp_dir = Path(tempfile.mkdtemp(prefix="dreamav_ui054_"))
    snapshot.SNAPSHOT_FILE = tmp_dir / "startup" / "snapshot.json"
    probe_file = tmp_dir / "fingerprint_probe.bin"
    probe_data = b"DreamAV 0.54 fingerprint UI probe\n" * 64 + bytes(range(64))
    probe_file.write_bytes(probe_data)
    probe_sha256 = hashlib.sha256(probe_data).hexdigest()
    probe_md5 = hashlib.md5(probe_data).hexdigest()

    # 假启动项状态：保存后撤掉 E、新增 F，并把 A/B 启停反转，用于触发差异预览。
    startup_state = {
        "items": [
            _startup_item("a", "Alpha", True),
            _startup_item("b", "Beta", False),
            _startup_item("c", "Gamma", True),
            _startup_item("e", "GoneLater", True),
        ]
    }

    def fake_startup_items():
        items = [dict(item) for item in startup_state["items"]]
        return {
            "ok": True, "items": items, "count": len(items),
            "disabled": sum(1 for item in items if not item.get("enabled")),
            "admin": False, "backup_path": str(tmp_dir / "disabled.json"),
            "note": "验收假启动项数据，不读写真实注册表。",
        }

    def fake_disable(item_id: str):
        for item in startup_state["items"]:
            if item["id"] == item_id:
                if not item["enabled"]:
                    return {"ok": False, "error": "该启动项已经处于禁用状态"}
                item["enabled"] = False
                return {"ok": True, "item_id": item_id, "name": item["name"], "note": "已禁用（验收模拟）"}
        return {"ok": False, "error": "启动项不存在或已变化"}

    def fake_enable(item_id: str):
        for item in startup_state["items"]:
            if item["id"] == item_id:
                if item["enabled"]:
                    return {"ok": False, "error": "该启动项已经处于启用状态"}
                item["enabled"] = True
                return {"ok": True, "item_id": item_id, "name": item["name"], "note": "已恢复启动（验收模拟）"}
        return {"ok": False, "error": "启动项不存在或已变化"}

    startup.startup_items = fake_startup_items
    startup.disable_startup = fake_disable
    startup.enable_startup = fake_enable
    audit_events: list[tuple] = []
    ops.audit = lambda *a, **k: audit_events.append((a, k))

    quarantine_sha = hashlib.sha256(b"DreamAV 0.54 quarantine copy probe").hexdigest()
    fake_quarantine = {
        "ok": True,
        "items": [{
            "sha256": quarantine_sha,
            "original_path": r"C:\Users\Lenovo\Downloads\copy-probe.exe",
            "verdict": "malicious", "verdict_label": "恶意",
            "quarantined_at": "2026-12-27 01:00:00", "size": 123456,
            "age_days": 0, "expired": False, "auto_eligible": False,
            "arm_protected": False, "encryption_label": "PQ 加密", "version": 2,
        }],
        "total": 1, "shown": 1,
        "stats": {"total": 1, "shown": 1, "expired": 0, "auto_eligible": 0,
                  "arm_protected": 0, "malicious": 1, "suspicious": 0,
                  "pq": 1, "legacy": 0, "total_size": 123456},
        "auto_clean": {"enabled": False, "days": 30, "enabled_at": 0,
                       "last_run_at": 0, "last_result": {}},
        "days": 30,
    }
    fake_network = {
        "ok": True,
        "connections": [{
            "process": "copy-probe.exe", "pid": 4321,
            "local": "127.0.0.1:50000", "remote": "203.0.113.10:443",
            "remote_host": "203.0.113.10", "remote_port": 443,
            "protocol": "TCP", "status": "ESTABLISHED",
            "risk_level": "high", "risk_score": 68, "risk_label": "高危",
            "risk_tags": ["非常用端口", "用户可写目录"],
            "exe": r"C:\Users\Lenovo\Downloads\copy-probe.exe",
            "publisher": "Probe Publisher", "signature_status": "unsigned",
            "loopback": False, "private_remote": False, "user_writable": True,
            "blocked": False,
        }],
        "total": 1, "shown": 1,
        "stats": {"total": 1, "high": 1, "critical": 0, "medium": 0, "low": 0,
                  "loopback": 0, "public_remote": 1, "blocked": 0},
        "note": "验收假连接数据", "scoring_note": "低误报评分 v2 验收",
        "backend": "wfp", "wfp_ok": True,
    }

    api_server = ApiServer(port=0)
    api_server.api.quarantine_enhanced = lambda *a, **k: json.loads(json.dumps(fake_quarantine))
    api_server.api.network_enhanced = lambda *a, **k: json.loads(json.dumps(fake_network))
    api_server.start()
    profile = Path(tempfile.mkdtemp(prefix="dreamav_ui054_edge_"))
    proc = None
    page: _Page | None = None
    errs_before_reload: list[str] = []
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

        def open_panel_via_toolbox(target: str) -> None:
            page.js("document.querySelector('.rail-btn[data-workspace=\"toolbox\"]')?.click(); true")
            page.wait_for("window.DreamAVBridge.state.panel === 'toolbox'", timeout=15, interval=0.1)
            clicked = page.js(
                "(() => { const b = document.querySelector('.tool-link[data-toolbox-target=\"' + "
                + json.dumps(target) + " + '\"]'); if (!b) return false; b.click(); return true; })()"
            )
            page.wait_for(
                f"window.DreamAVBridge.state.panel === {json.dumps(target)}",
                timeout=15, interval=0.1,
            )
            assert clicked, f"toolbox tile not found: {target}"
            time.sleep(0.25)

        def open_log_center() -> None:
            page.js("document.querySelector('.rail-btn[data-workspace=\"logs\"]')?.click(); true")
            page.wait_for(
                "document.querySelector('[data-workspace-tab=\"log\"]') !== null",
                timeout=15, interval=0.1,
            )
            page.js("document.querySelector('[data-workspace-tab=\"log\"]')?.click(); true")
            page.wait_for(
                "window.DreamAVBridge.state.panel === 'log'"
                " && document.querySelector('#log-preset-row') !== null",
                timeout=15, interval=0.1,
            )
            page.wait_for(
                "document.querySelector('#log-source-tabs [data-log-source=\"security\"]') !== null",
                timeout=15, interval=0.1,
            )
            time.sleep(0.35)

        page.ws.call("Page.navigate", {"url": api_server.launch_url})
        time.sleep(1.2)
        wait_app()
        clip_ready = page.js(CLIPBOARD_STUB_JS)

        # ============================================================ 1. 工具箱：文件指纹校验
        open_panel_via_toolbox("fingerprint")
        assert page.js("window.DreamAVBridge.state.panel") == "fingerprint"
        fp_static = page.js(
            "({ visible: !document.querySelector('[data-view=\"fingerprint\"]')?.hidden,"
            " title: document.querySelector('#panel-title')?.textContent || '',"
            " breadcrumb: document.querySelector('.ws-crumb-current')?.textContent || '',"
            " dropText: document.querySelector('#enh-fp-drop')?.textContent || '' })"
        ) or {}
        check("工具箱「文件指纹校验」入口打开独立面板且路径提示完整",
              fp_static.get("visible") is True
              and fp_static.get("breadcrumb") == "文件指纹校验"
              and "把文件拖到这里" in (fp_static.get("dropText") or ""),
              fp_static)

        page.js(
            "(() => { document.querySelector('#enh-fp-path').value = " + json.dumps(str(probe_file)) + ";"
            " document.querySelector('#enh-fp-run').click(); return true; })()"
        )
        page.wait_for(
            f"(() => {{ const r = document.querySelector('#enh-fp-result');"
            f" const h = r?.querySelector('.enh-fp-hash')?.textContent || '';"
            f" return !r?.hidden && h === {json.dumps(probe_sha256)}; }})()",
            timeout=15, interval=0.1,
        )
        fp_initial = page.js(
            "({ hashes: [...document.querySelectorAll('#enh-fp-result .enh-fp-hash')].map(x => x.textContent),"
            " algos: [...document.querySelectorAll('#enh-fp-result .enh-fp-algo')].map(x => x.textContent.trim()),"
            " match: document.querySelector('#enh-fp-result .enh-fp-match')?.textContent || '',"
            " copyButtons: document.querySelectorAll('#enh-fp-result [data-enh-fp-copy]').length,"
            " pathCopy: Boolean(document.querySelector('#enh-fp-result [data-enh-fp-copy-path]')),"
            " meta: document.querySelector('#enh-fp-result .enh-fp-result-meta')?.textContent || '',"
            " pathText: document.querySelector('#enh-fp-result .enh-fp-result-path')?.textContent || '' })"
        ) or {}
        expected_algos = ["SHA-256推荐", "SHA-1", "MD5", "SHA-512"]
        check("文件指纹真实计算四种摘要、大小/修改时间/耗时并显示复制入口",
              fp_initial.get("hashes", [None])[0] == probe_sha256
              and fp_initial.get("hashes", [None, None, None])[2] == probe_md5
              and len(fp_initial.get("hashes") or []) == 4
              and all(any(a.startswith(x) for a in (fp_initial.get("algos") or [])) for x in expected_algos)
              and "未比对" in (fp_initial.get("match") or "")
              and fp_initial.get("copyButtons") == 4 and fp_initial.get("pathCopy") is True
              and "B" in (fp_initial.get("meta") or "") and "耗时" in (fp_initial.get("meta") or "")
              and "fingerprint_probe.bin" in (fp_initial.get("pathText") or ""),
              fp_initial)

        # 粘贴带前缀/空格/冒号的 SHA-256：即时比对一致
        prefixed = f"SHA256: {probe_sha256[:32].upper()}:{probe_sha256[32:]}"
        page.js(
            "(() => { const e = document.querySelector('#enh-fp-expected'); e.value = " + json.dumps(prefixed) + ";"
            " e.dispatchEvent(new Event('input', { bubbles: true })); return true; })()"
        )
        time.sleep(0.15)
        match_ok = page.js(
            "({ cls: document.querySelector('#enh-fp-result .enh-fp-match')?.className || '',"
            " text: document.querySelector('#enh-fp-result .enh-fp-match')?.textContent || '',"
            " chip: document.querySelector('#enh-fp-result .enh-fp-match .enh-chip')?.textContent || '' })"
        ) or {}
        check("期望 SHA-256 自动识别（忽略大小写/空格/冒号与前缀）并显示校验一致",
              "is-ok" in (match_ok.get("cls") or "")
              and match_ok.get("chip") == "校验一致"
              and "SHA-256 摘要完全一致" in (match_ok.get("text") or ""),
              match_ok)
        if shots:
            page.js("document.querySelector('.enh-fp-card')?.scrollIntoView({block:'start'}); true")
            time.sleep(0.25)
            page.shot(shots / "01_fingerprint_match.png")

        # 不一致
        page.js(
            "(() => { const e = document.querySelector('#enh-fp-expected'); e.value = " + json.dumps("0" * 64) + ";"
            " e.dispatchEvent(new Event('input', { bubbles: true })); return true; })()"
        )
        time.sleep(0.15)
        match_bad = page.js(
            "({ cls: document.querySelector('#enh-fp-result .enh-fp-match')?.className || '',"
            " text: document.querySelector('#enh-fp-result .enh-fp-match')?.textContent || '',"
            " chip: document.querySelector('#enh-fp-result .enh-fp-match .enh-chip')?.textContent || '' })"
        ) or {}
        check("期望摘要不一致时即时重比并显示红色校验不一致警示",
              "is-danger" in (match_bad.get("cls") or "")
              and match_bad.get("chip") == "校验不一致"
              and "请确认文件版本或来源" in (match_bad.get("text") or ""),
              match_bad)

        # 非法期望值
        page.js(
            "(() => { const e = document.querySelector('#enh-fp-expected'); e.value = 'zzzz-not-a-hash';"
            " e.dispatchEvent(new Event('input', { bubbles: true })); return true; })()"
        )
        time.sleep(0.15)
        match_invalid = page.js(
            "({ cls: document.querySelector('#enh-fp-result .enh-fp-match')?.className || '',"
            " text: document.querySelector('#enh-fp-result .enh-fp-match')?.textContent || '' })"
        ) or {}
        check("期望值格式非法时给出明确提示且不误报一致/不一致",
              "is-warn" in (match_invalid.get("cls") or "")
              and "十六进制摘要" in (match_invalid.get("text") or ""),
              match_invalid)

        # 复制 SHA-256 与路径
        page.js("document.querySelector('#enh-fp-result [data-enh-fp-copy=\"sha256\"]')?.click(); true")
        time.sleep(0.12)
        copied_hash = page.js("window.__copiedText || ''")
        page.js("document.querySelector('#enh-fp-result [data-enh-fp-copy-path]')?.click(); true")
        time.sleep(0.12)
        copied_path = page.js("window.__copiedText || ''")
        check("文件指纹支持一键复制 SHA-256 与完整文件路径",
              clip_ready is True and copied_hash == probe_sha256
              and Path(copied_path).name == "fingerprint_probe.bin",
              {"clipReady": clip_ready, "copiedHash": copied_hash[:16], "copiedPath": copied_path})

        # 清空 + 错误路径
        page.js("document.querySelector('#enh-fp-clear')?.click(); true")
        time.sleep(0.1)
        cleared = page.js(
            "({ path: document.querySelector('#enh-fp-path')?.value || '',"
            " expected: document.querySelector('#enh-fp-expected')?.value || '',"
            " hidden: document.querySelector('#enh-fp-result')?.hidden })"
        ) or {}
        page.js(
            "(() => { document.querySelector('#enh-fp-path').value = " + json.dumps(str(tmp_dir / "no-such-file.bin")) + ";"
            " document.querySelector('#enh-fp-run').click(); return true; })()"
        )
        page.wait_for(
            "Boolean(document.querySelector('#enh-fp-result .enh-fp-error'))",
            timeout=15, interval=0.1,
        )
        fp_err = page.js("document.querySelector('#enh-fp-result .enh-fp-error')?.textContent || ''") or ""
        check("清空按钮重置输入与结果，错误路径显示明确失败原因",
              cleared.get("path") == "" and cleared.get("expected") == "" and cleared.get("hidden") is True
              and "文件不存在" in fp_err,
              {"cleared": cleared, "error": fp_err})

        # ============================================================ 2. 启动项：状态快照备份 / 预览 / 恢复 / 删除
        open_panel_via_toolbox("startup")
        page.wait_for(
            "document.querySelectorAll('#enh-s-list .enh-startup-row').length === 4"
            " && document.querySelector('#enh-s-snapshot-meta')?.textContent.includes('尚未备份')",
            timeout=15, interval=0.1,
        )
        snap_initial = page.js(
            "({ meta: document.querySelector('#enh-s-snapshot-meta')?.textContent || '',"
            " saveDisabled: Boolean(document.querySelector('#enh-s-snapshot-save')?.disabled),"
            " restoreDisabled: Boolean(document.querySelector('#enh-s-snapshot-restore')?.disabled),"
            " deleteDisabled: Boolean(document.querySelector('#enh-s-snapshot-delete')?.disabled) })"
        ) or {}
        check("启动项快照栏初始提示当前计数且恢复/删除禁用",
              "尚未备份" in (snap_initial.get("meta") or "")
              and "当前 4 项" in (snap_initial.get("meta") or "")
              and snap_initial.get("restoreDisabled") is True
              and snap_initial.get("deleteDisabled") is True
              and snap_initial.get("saveDisabled") is False,
              snap_initial)

        page.js("document.querySelector('#enh-s-snapshot-save')?.click(); true")
        page.wait_for(
            "Boolean(document.querySelector('#enh-s-snapshot-meta')?.textContent.includes('已备份'))"
            " && Boolean(document.querySelector('#enh-s-snapshot-restore')?.disabled === false)",
            timeout=15, interval=0.1,
        )
        time.sleep(0.2)
        snap_saved = page.js(
            "({ meta: document.querySelector('#enh-s-snapshot-meta')?.textContent || '',"
            " title: document.querySelector('#enh-s-snapshot-meta')?.title || '',"
            " restoreDisabled: Boolean(document.querySelector('#enh-s-snapshot-restore')?.disabled) })"
        ) or {}
        saved_file = snapshot.SNAPSHOT_FILE
        saved_raw = json.loads(saved_file.read_text(encoding="utf-8")) if saved_file.exists() else {}
        check("点击备份当前状态写入快照文件并刷新计数与按钮状态",
              snap_saved.get("restoreDisabled") is False
              and "4 项（启用 3 / 禁用 1）" in (snap_saved.get("meta") or "")
              and "恢复前会先预览差异" in (snap_saved.get("title") or "")
              and saved_file.exists() and len(saved_raw.get("items") or []) == 4
              and saved_raw.get("counts") == {"total": 4, "enabled": 3, "disabled": 1}
              and any("已备份启动项状态：4 项" in t for t in (page.js(TOASTS_JS) or [])),
              {"ui": snap_saved, "file": saved_raw.get("counts")})

        # 修改假系统状态：A/B 反转，E 移除，新增 F
        startup_state["items"] = [
            _startup_item("a", "Alpha", False),
            _startup_item("b", "Beta", True),
            _startup_item("c", "Gamma", True),
            _startup_item("f", "FreshInstall", False),
        ]
        page.js("document.querySelector('#enh-s-refresh')?.click(); true")
        page.wait_for(
            "document.querySelectorAll('#enh-s-list .enh-startup-row').length === 4"
            " && document.querySelector('#enh-s-list')?.textContent.includes('FreshInstall')",
            timeout=15, interval=0.1,
        )
        page.js("document.querySelector('#enh-s-snapshot-restore')?.click(); true")
        page.wait_for(
            "Boolean(document.querySelector('.confirm-overlay .confirm-body')?.textContent.includes('将按快照恢复 2 个启动项'))",
            timeout=15, interval=0.1,
        )
        confirm_preview = page.js(
            "({ title: document.querySelector('.confirm-overlay .confirm-title')?.textContent || '',"
            " body: document.querySelector('.confirm-overlay .confirm-body')?.textContent || '',"
            " okText: document.querySelector('.confirm-overlay .confirm-actions .btn-primary')?.textContent || '',"
            " snapshotCalls: 0 })"
        ) or {}
        preview_body = confirm_preview.get("body") or ""
        check("恢复前弹出二次确认预览差异、跳过缺失/失效项并标明新增项不受影响",
              confirm_preview.get("title") == "按快照恢复启动项状态"
              and confirm_preview.get("okText") == "恢复快照"
              and "启用 1 项，禁用 1 项" in preview_body
              and "启用：Alpha" in preview_body
              and "禁用：Beta" in preview_body
              and "与快照一致 1 项，跳过 1 项" in preview_body
              and "跳过 GoneLater：当前系统中未找到该启动项" in preview_body
              and "快照之后新增的 1 项不受影响" in preview_body
              and any(item["id"] == "a" and item["enabled"] is False for item in startup_state["items"]),
              confirm_preview)
        if shots:
            time.sleep(0.25)
            page.shot(shots / "02_startup_snapshot_confirm.png")

        page.js("document.querySelector('.confirm-overlay .confirm-actions .btn-primary')?.click(); true")
        page.wait_for("!document.querySelector('.confirm-overlay')", timeout=15, interval=0.1)
        page.wait_for(
            "(() => { const rows = [...document.querySelectorAll('#enh-s-list .enh-startup-row')];"
            " const alpha = rows.find(r => r.textContent.includes('Alpha'));"
            " const beta = rows.find(r => r.textContent.includes('Beta'));"
            " return Boolean(alpha && alpha.textContent.includes('已启用')"
            " && beta && beta.textContent.includes('已禁用')); })()",
            timeout=15, interval=0.1,
        )
        time.sleep(0.3)
        after_restore = {item["id"]: item["enabled"] for item in startup_state["items"]}
        restore_toasts = page.js(TOASTS_JS) or []
        check("确认后按快照真实恢复已启用/已禁用状态并刷新列表与提示",
              after_restore == {"a": True, "b": False, "c": True, "f": False}
              and any("已按快照恢复 2 个启动项，跳过 1 项" in t for t in restore_toasts),
              {"state": after_restore, "toasts": restore_toasts})

        # 再次恢复：当前已一致，不必弹确认
        page.js("document.querySelector('#enh-s-snapshot-restore')?.click(); true")
        page.wait_for(
            "(() => { const t = [...document.querySelectorAll('#toast-stack .toast-text')]"
            ".some(x => x.textContent.includes('当前启动项状态与快照一致，无需恢复'));"
            " return t && !document.querySelector('.confirm-overlay'); })()",
            timeout=15, interval=0.1,
        )
        noop_toast = page.js(TOASTS_JS) or []
        check("状态已与快照一致时直接提示无需恢复、不弹确认",
              any("当前启动项状态与快照一致，无需恢复" in t for t in noop_toast),
              noop_toast)

        # 删除快照（弹确认）
        page.js("document.querySelector('#enh-s-snapshot-delete')?.click(); true")
        page.wait_for(
            "Boolean(document.querySelector('.confirm-overlay .confirm-title')?.textContent === '删除启动项快照')",
            timeout=15, interval=0.1,
        )
        delete_body = page.js("document.querySelector('.confirm-overlay .confirm-body')?.textContent || ''") or ""
        page.js("document.querySelector('.confirm-overlay .confirm-actions .btn-primary')?.click(); true")
        page.wait_for(
            "Boolean(document.querySelector('#enh-s-snapshot-meta')?.textContent.includes('尚未备份'))"
            " && Boolean(document.querySelector('#enh-s-snapshot-restore')?.disabled === true)",
            timeout=15, interval=0.1,
        )
        snap_deleted = page.js(
            "({ meta: document.querySelector('#enh-s-snapshot-meta')?.textContent || '',"
            " restoreDisabled: Boolean(document.querySelector('#enh-s-snapshot-restore')?.disabled),"
            " deleteDisabled: Boolean(document.querySelector('#enh-s-snapshot-delete')?.disabled) })"
        ) or {}
        check("删除快照需确认、不会改变当前启动项状态，删除后恢复/删除按钮禁用",
              "不会改变当前任何启动项的启用 / 禁用状态" in delete_body
              and saved_file.exists() is False
              and snap_deleted.get("restoreDisabled") is True
              and snap_deleted.get("deleteDisabled") is True
              and "尚未备份" in (snap_deleted.get("meta") or "")
              and {item["id"]: item["enabled"] for item in startup_state["items"]} == after_restore,
              {"fileExists": saved_file.exists(), "ui": snap_deleted})

        # ============================================================ 3. 日志中心：筛选预设
        open_log_center()
        preset_init = page.js(
            "({ empty: document.querySelector('#log-preset-chips')?.textContent || '',"
            " saveVisible: !document.querySelector('#log-preset-save')?.hidden,"
            " formHidden: Boolean(document.querySelector('#log-preset-form')?.hidden) })"
        ) or {}
        check("日志中心出现筛选预设行，空态提示与收藏按钮可见",
              "还没有收藏" in (preset_init.get("empty") or "")
              and preset_init.get("saveVisible") is True
              and preset_init.get("formHidden") is True,
              preset_init)

        page.js(
            "(() => {"
            " document.querySelector('#log-source-tabs [data-log-source=\"app\"]')?.click();"
            " const level = document.querySelector('#log-level'); level.value = 'warn';"
            " level.dispatchEvent(new Event('change', { bubbles: true }));"
            " const range = document.querySelector('#log-range'); range.value = '86400';"
            " range.dispatchEvent(new Event('change', { bubbles: true }));"
            " const lines = document.querySelector('#log-lines'); lines.value = '1000';"
            " lines.dispatchEvent(new Event('change', { bubbles: true }));"
            " const q = document.querySelector('#log-search'); q.value = 'DreamAV';"
            " q.dispatchEvent(new Event('input', { bubbles: true })); return true; })()"
        )
        time.sleep(0.7)

        # Esc 关闭收藏表单
        page.js("document.querySelector('#log-preset-save')?.click(); true")
        page.wait_for("document.querySelector('#log-preset-form')?.hidden === false", timeout=5, interval=0.05)
        form_open = page.js(
            "({ hidden: document.querySelector('#log-preset-form')?.hidden,"
            " saveHidden: document.querySelector('#log-preset-save')?.hidden,"
            " prefilled: document.querySelector('#log-preset-name')?.value || '' })"
        ) or {}
        page.js(
            "(() => { const i = document.querySelector('#log-preset-name');"
            " i.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); return true; })()"
        )
        time.sleep(0.15)
        form_after_esc = page.js(
            "({ hidden: document.querySelector('#log-preset-form')?.hidden,"
            " saveHidden: document.querySelector('#log-preset-save')?.hidden })"
        ) or {}
        check("收藏表单打开时自动预填当前搜索词，按 Esc 关闭并恢复收藏按钮",
              form_open.get("hidden") is False and form_open.get("saveHidden") is True
              and form_open.get("prefilled") == "DreamAV"
              and form_after_esc.get("hidden") is True and form_after_esc.get("saveHidden") is False,
              {"open": form_open, "esc": form_after_esc})

        # 收藏预设
        page.js("document.querySelector('#log-preset-save')?.click(); true")
        page.js(
            "(() => { const i = document.querySelector('#log-preset-name'); i.value = '今日告警';"
            " document.querySelector('#log-preset-form').requestSubmit(); return true; })()"
        )
        page.wait_for(
            "document.querySelectorAll('#log-preset-chips .log-preset-chip').length === 1",
            timeout=5, interval=0.08,
        )
        time.sleep(0.15)
        stored_preset = page.js(
            "(() => { try { const raw = JSON.parse(localStorage.getItem('dreamav.log.presets.v1') || '{}');"
            " return { items: raw.items || [], chips: [...document.querySelectorAll('#log-preset-chips .log-preset-chip')]"
            ".map(x => ({ text: x.textContent, title: x.title })) }; } catch (e) { return { error: String(e) }; } })()"
        ) or {}
        stored_items = stored_preset.get("items") or []
        first_preset = stored_items[0] if stored_items else {}
        check("收藏当前筛选后生成命名预设并持久化来源/搜索/级别/时间/条数",
              len(first_preset) and not stored_items == {}
              and first_preset.get("name") == "今日告警"
              and first_preset.get("source") == "app"
              and first_preset.get("query") == "DreamAV"
              and first_preset.get("level") == "warn"
              and first_preset.get("range") == "86400"
              and first_preset.get("lines") == 1000
              and stored_preset.get("chips", [{}])[0].get("text") == "今日告警"
              and "运行日志" in (stored_preset.get("chips", [{}])[0].get("title") or "")
              and "搜索：DreamAV" in (stored_preset.get("chips", [{}])[0].get("title") or ""),
              stored_preset)
        if shots:
            page.js("document.querySelector('#log-preset-row')?.scrollIntoView({ block: 'center' }); true")
            time.sleep(0.25)
            page.shot(shots / "03_log_presets.png")

        # 重置并切回安全日志，然后套用预设
        page.js(
            "(() => { document.querySelector('#log-stats-bar [data-log-reset-filters]')?.click();"
            " document.querySelector('#log-source-tabs [data-log-source=\"security\"]')?.click(); return true; })()"
        )
        page.wait_for(
            "document.querySelector('#log-search')?.value === ''"
            " && document.querySelector('#log-level')?.value === ''"
            " && document.querySelector('#log-source-tabs .is-active')?.dataset.logSource === 'security'",
            timeout=10, interval=0.1,
        )
        time.sleep(0.35)
        page.js("document.querySelector('#log-preset-chips [data-log-preset-apply]')?.click(); true")
        page.wait_for(
            "document.querySelector('#log-search')?.value === 'DreamAV'"
            " && document.querySelector('#log-level')?.value === 'warn'"
            " && document.querySelector('#log-range')?.value === '86400'"
            " && document.querySelector('#log-lines')?.value === '1000'"
            " && document.querySelector('#log-source-tabs .is-active')?.dataset.logSource === 'app'"
            " && window.DreamAVLogCenter.getState().source === 'app'"
            " && window.DreamAVLogCenter.getState().lines === 1000",
            timeout=15, interval=0.1,
        )
        time.sleep(0.35)
        applied_toast = page.js(TOASTS_JS) or []
        check("点击预设胶囊一键恢复来源、搜索、级别、时间范围与载入条数",
              any("已套用筛选预设「今日告警」" in t for t in applied_toast),
              applied_toast)

        # 同名更新
        page.js(
            "(() => { const q = document.querySelector('#log-search'); q.value = 'Beta';"
            " q.dispatchEvent(new Event('input', { bubbles: true })); return true; })()"
        )
        time.sleep(0.45)
        page.js(
            "(() => { document.querySelector('#log-preset-save').click();"
            " const i = document.querySelector('#log-preset-name'); i.value = '今日告警';"
            " document.querySelector('#log-preset-form').requestSubmit(); return true; })()"
        )
        page.wait_for(
            "(() => { try { const items = JSON.parse(localStorage.getItem('dreamav.log.presets.v1')).items;"
            " return items.length === 1 && items[0].query === 'Beta'; } catch { return false; } })()",
            timeout=5, interval=0.08,
        )
        updated_info = page.js(
            "({ count: document.querySelectorAll('#log-preset-chips .log-preset-chip').length,"
            " chipText: document.querySelector('#log-preset-chips .log-preset-chip')?.textContent || '',"
            " toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) })"
        ) or {}
        check("同名收藏会更新原预设而不重复堆积",
              updated_info.get("count") == 1 and updated_info.get("chipText") == "今日告警"
              and any("已更新筛选预设「今日告警」" in t for t in (updated_info.get("toasts") or [])),
              updated_info)

        # 刷新页面后持久化与套用
        errs_before_reload = list(page.js("window.__uxErrs || []") or [])
        page.ws.call("Page.reload")
        time.sleep(1.0)
        wait_app()
        page.js(CLIPBOARD_STUB_JS)
        open_log_center()
        page.wait_for(
            "document.querySelector('#log-preset-chips .log-preset-chip')?.textContent === '今日告警'",
            timeout=15, interval=0.1,
        )
        page.js("document.querySelector('#log-preset-chips [data-log-preset-apply]')?.click(); true")
        page.wait_for(
            "document.querySelector('#log-search')?.value === 'Beta'"
            " && document.querySelector('#log-level')?.value === 'warn'"
            " && document.querySelector('#log-range')?.value === '86400'"
            " && document.querySelector('#log-lines')?.value === '1000'"
            " && window.DreamAVLogCenter.getState().source === 'app'",
            timeout=15, interval=0.1,
        )
        time.sleep(0.3)
        persisted = page.js(
            "({ chip: document.querySelector('#log-preset-chips .log-preset-chip')?.textContent || '',"
            " query: document.querySelector('#log-search')?.value || '',"
            " level: document.querySelector('#log-level')?.value || '',"
            " source: window.DreamAVLogCenter.getState().source,"
            " lines: window.DreamAVLogCenter.getState().lines })"
        ) or {}
        check("刷新页面后筛选预设仍保留并可正确套用",
              persisted.get("chip") == "今日告警" and persisted.get("query") == "Beta"
              and persisted.get("level") == "warn" and persisted.get("source") == "app"
              and persisted.get("lines") == 1000,
              persisted)

        # 删除预设
        page.js("document.querySelector('#log-preset-chips [data-log-preset-del]')?.click(); true")
        page.wait_for(
            "document.querySelector('#log-preset-chips')?.textContent.includes('还没有收藏')",
            timeout=5, interval=0.08,
        )
        deleted_preset = page.js(
            "(() => { const raw = JSON.parse(localStorage.getItem('dreamav.log.presets.v1') || '{}');"
            " return { items: raw.items || [], empty: document.querySelector('#log-preset-chips')?.textContent || '',"
            " toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) }; })()"
        ) or {}
        check("删除预设后胶囊与本地存储同步清空",
              deleted_preset.get("items") == []
              and "还没有收藏" in (deleted_preset.get("empty") or "")
              and any("已删除筛选预设「今日告警」" in t for t in (deleted_preset.get("toasts") or [])),
              deleted_preset)

        # ============================================================ 4. 隔离区与网络外联复制
        open_panel_via_toolbox("quarantine")
        page.wait_for(
            "document.querySelector('#enh-q-list .enh-q-check') !== null"
            " && document.querySelector('#enh-q-list [data-enh-q-copy]') !== null",
            timeout=15, interval=0.1,
        )
        page.js(CLIPBOARD_STUB_JS)
        page.js("document.querySelector('#enh-q-list [data-enh-q-copy]')?.click(); true")
        time.sleep(0.15)
        q_copy = page.js(
            "({ copied: window.__copiedText || '',"
            " checked: Boolean(document.querySelector('#enh-q-list .enh-q-check')?.checked),"
            " selected: document.querySelector('#enh-q-selected')?.textContent || '',"
            " toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent) })"
        ) or {}
        check("隔离区「复制哈希」复制完整 SHA-256 且不触发勾选/批量选择状态",
              q_copy.get("copied") == quarantine_sha and q_copy.get("checked") is False
              and "已选 0 项" in (q_copy.get("selected") or "")
              and any("已复制完整 SHA-256" in t for t in (q_copy.get("toasts") or [])),
              q_copy)

        page.js("document.querySelector('.rail-btn[data-workspace=\"guard\"]')?.click(); true")
        page.wait_for(
            "window.DreamAVBridge.state.panel === 'guard'"
            " && document.querySelector('#enh-net-list [data-enh-net-act=\"copy\"]') !== null",
            timeout=20, interval=0.1,
        )
        page.js("document.querySelector('[data-guard-tab=\"network\"]')?.click(); true")
        time.sleep(0.3)
        page.js(CLIPBOARD_STUB_JS)
        page.js("document.querySelector('#enh-net-list [data-enh-net-act=\"copy\"]')?.click(); true")
        time.sleep(0.15)
        n_copy = page.js(
            "({ copied: window.__copiedText || '',"
            " toasts: [...document.querySelectorAll('#toast-stack .toast-text')].map(x => x.textContent),"
            " buttons: [...document.querySelectorAll('#enh-net-list [data-enh-net-act]')].map(b => b.dataset.enhNetAct) })"
        ) or {}
        copied_conn = n_copy.get("copied") or ""
        check("网络外联「复制」输出进程/PID/地址/协议/风险/路径等连接详情",
              "进程：copy-probe.exe（PID 4321）" in copied_conn
              and "本地：127.0.0.1:50000" in copied_conn
              and "远端：203.0.113.10:443" in copied_conn
              and "协议：TCP" in copied_conn
              and "风险：高危（68/100）" in copied_conn
              and r"C:\Users\Lenovo\Downloads\copy-probe.exe" in copied_conn
              and "发布者：Probe Publisher" in copied_conn
              and "发布者：Probe Publisher" in copied_conn
              and any("已复制连接详情" in t for t in (n_copy.get("toasts") or []))
              and "copy" in (n_copy.get("buttons") or []) and "locate" in (n_copy.get("buttons") or []),
              n_copy)

        # ============================================================ 5. 无 JS 异常 / 横向溢出 / 窄窗口
        state_after = page.js(
            "({ errs: window.__uxErrs || [], errsBefore: [],"
            " overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,"
            " panel: window.DreamAVBridge.state.panel })"
        ) or {}
        all_errors = list(errs_before_reload) + list(state_after.get("errs") or [])
        check("全流程无运行时 JS 异常且 1440 宽度无横向溢出",
              len(all_errors) == 0 and int(state_after.get("overflowX") or 0) <= 1,
              {"errors": all_errors[:5], "state": state_after})

        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1100, "height": 900, "deviceScaleFactor": 1, "mobile": False,
        })
        time.sleep(0.3)
        open_panel_via_toolbox("fingerprint")
        page.wait_for(
            "document.querySelector('#enh-fp-result .enh-fp-error') !== null"
            " || document.querySelector('#enh-fp-result')?.hidden === true",
            timeout=10, interval=0.1,
        )
        narrow_fp = page.js(
            "({ overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,"
            " innerWidth: window.innerWidth,"
            " dropRight: document.querySelector('#enh-fp-drop')?.getBoundingClientRect().right || 0,"
            " cardRight: document.querySelector('.enh-fp-card')?.getBoundingClientRect().right || 0 })"
        ) or {}
        check("1100px 窄窗口下文件指纹面板无横向溢出",
              int(narrow_fp.get("overflowX") or 0) <= 1
              and narrow_fp.get("dropRight", 0) <= narrow_fp.get("innerWidth", 0) + 1
              and narrow_fp.get("cardRight", 0) <= narrow_fp.get("innerWidth", 0) + 1,
              narrow_fp)
        open_log_center()
        narrow_log = page.js(
            "({ overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,"
            " innerWidth: window.innerWidth,"
            " presetRight: document.querySelector('#log-preset-row')?.getBoundingClientRect().right || 0 })"
        ) or {}
        check("1100px 窄窗口下日志预设行无横向溢出",
              int(narrow_log.get("overflowX") or 0) <= 1
              and narrow_log.get("presetRight", 0) <= narrow_log.get("innerWidth", 0) + 1,
              narrow_log)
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