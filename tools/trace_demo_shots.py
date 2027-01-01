"""样本演练截图：打开 WebUI 的「威胁溯源」，截取样本案件列表、详情、阻断筛选与节点详情。

用法：
  .\\.venv\\Scripts\\python.exe tools\\trace_demo_shots.py
  .\\.venv\\Scripts\\python.exe tools\\trace_demo_shots.py --trace-id Txxxx --query veyra
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools.ui_smoke import _Page, _WS, _devtools_target, _find_edge  # noqa: E402

SHOTS = ROOT / "data" / "reports" / "ui_trace_shots"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--trace-id", default="", help="要打开的案件 ID；留空则点第一张卡片")
    parser.add_argument("--query", default="veyra", help="列表搜索关键词；空字符串不过滤")
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()

    from dreamav.gui_web.server import ApiServer

    SHOTS.mkdir(parents=True, exist_ok=True)
    server = ApiServer(port=args.port)
    base = server.start()
    edge = _find_edge()
    devtools_port = int(os.environ.get("DREAMAV_UI_SMOKE_PORT", "9363"))
    profile = Path(os.environ.get(
        "DREAMAV_UI_SMOKE_PROFILE", str(ROOT / "data" / "tmp" / "edgeprof_trace_demo"))).resolve()
    proc = subprocess.Popen([
        edge, "--headless=new", "--disable-gpu", "--hide-scrollbars",
        f"--remote-debugging-port={devtools_port}", f"--user-data-dir={profile}",
        "--window-size=1440,1000", "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        page = _Page(_WS(_devtools_target(devtools_port)))
        page.ws.call("Page.enable")
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
        })
        page.ws.call("Page.navigate", {"url": f"{base}?fresh=1#r0-session={server.session_token}"})
        page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=90)
        time.sleep(0.6)
        page.js("(() => { const w = document.querySelector('#setup-wizard');"
                " const s = document.querySelector('#wizard-skip');"
                " if (w && !w.hidden && s) s.click(); })()")
        time.sleep(0.3)

        # 打开威胁溯源面板
        page.js("window.DreamAVBridge.openPanel('trace')")
        page.wait_for("document.querySelectorAll('#trace-list .trace-card').length > 0", timeout=30)
        time.sleep(0.8)
        if args.query:
            page.js("(() => { const s = document.querySelector('#trace-search');"
                    f" s.value = {args.query!r}; s.dispatchEvent(new Event('input', {{bubbles: true}})); }})()")
            time.sleep(0.9)
        page.shot(SHOTS / "demo_trace_list.png")
        print("shot list")

        if args.trace_id:
            page.js(f"document.querySelector('[data-trace-id=\"{args.trace_id}\"]')?.click()")
        else:
            page.js("document.querySelector('#trace-list .trace-card')?.click()")
        page.wait_for("document.querySelector('#trace-detail-view') && "
                      "!document.querySelector('#trace-detail-view').hidden && "
                      "document.querySelectorAll('#trace-timeline .trace-step').length > 0", timeout=20)
        time.sleep(0.9)
        # 写入演示用处置状态与备注，展示案件状态芯片 / 备注 / 更新时间
        page.js("""(() => {
          const sel = document.querySelector('#trace-case-status');
          if (sel) { sel.value = 'investigating'; sel.dispatchEvent(new Event('change', {bubbles: true})); }
          const note = document.querySelector('#trace-case-note');
          if (note) note.value = '已隔离样本并终止恶意进程，待复核自启动项与计划任务';
          document.querySelector('#trace-case-save')?.click();
        })()""")
        time.sleep(1.0)
        page.shot(SHOTS / "demo_trace_detail.png")
        print("shot detail")

        # 导出菜单：6 种格式（含证据包 ZIP）+ 是否包含完整命令行
        page.js("document.querySelector('#trace-export-btn')?.click()")
        time.sleep(0.35)
        page.shot(SHOTS / "demo_trace_export.png")
        print("shot export menu")
        page.js("document.querySelector('#trace-export-btn')?.click()")
        time.sleep(0.25)

        # 「已阻止」筛选：只看阻断/终止类节点
        page.js("document.querySelector('#trace-filters [data-trace-filter=\"blocked\"]')?.click()")
        time.sleep(0.5)
        page.shot(SHOTS / "demo_trace_blocked.png")
        print("shot blocked filter")
        page.js("document.querySelector('#trace-filters [data-trace-filter=\"all\"]')?.click()")
        time.sleep(0.4)

        # 选中最后一个节点（内存注入 · 已终止）
        page.js("(() => { const steps = document.querySelectorAll('#trace-timeline .trace-step');"
                " if (steps.length) steps[steps.length - 1].click(); })()")
        time.sleep(0.5)
        page.shot(SHOTS / "demo_trace_node.png")
        print("shot node detail")

        # 选中首个节点并滚动节点详情，展示规则查询与「规则中心」快速跳转按钮
        page.js("""(() => {
          const steps = document.querySelectorAll('#trace-timeline .trace-step');
          if (steps.length) steps[0].click();
          setTimeout(() => {
            const body = document.querySelector('#trace-node-body');
            if (body) body.scrollTop = body.scrollHeight;
          }, 120);
        })()""")
        time.sleep(0.55)
        page.shot(SHOTS / "demo_trace_rule_jump.png")
        print("shot rule jump")

        # 返回列表并进入批量管理，勾选前两个案件
        page.js("document.querySelector('#trace-back')?.click()")
        time.sleep(0.8)
        page.js("""(() => {
          const s = document.querySelector('#trace-search');
          if (s) { s.value = ''; s.dispatchEvent(new Event('input', {bubbles: true})); }
        })()""")
        time.sleep(0.9)
        page.js("""(() => {
          const s = document.querySelector('#trace-sort');
          if (s) { s.value = 'newest'; s.dispatchEvent(new Event('change', {bubbles: true})); }
        })()""")
        time.sleep(0.8)
        page.js("document.querySelector('#trace-batch-toggle')?.click()")
        time.sleep(0.4)
        page.js("""(() => {
          const cards = [...document.querySelectorAll('#trace-list .trace-card')];
          cards.slice(0, 2).forEach((card) => card.click());
        })()""")
        time.sleep(0.5)
        page.shot(SHOTS / "demo_trace_batch.png")
        print("shot batch")

        # 退出批量并回到 veyra 筛选，重拍列表以展示「处理中 / 有备注」标签
        page.js("document.querySelector('#trace-batch-toggle')?.click()")
        time.sleep(0.35)
        page.js("""(() => {
          const s = document.querySelector('#trace-search');
          if (s) { s.value = 'veyra'; s.dispatchEvent(new Event('input', {bubbles: true})); }
        })()""")
        time.sleep(1.0)
        page.shot(SHOTS / "demo_trace_list.png")
        print("shot list (with case tags)")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        server.stop()
    print("done ->", SHOTS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())