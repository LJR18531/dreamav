"""Web 界面端到端冒烟（无第三方依赖，Windows + Edge）。

用真实浏览器（Edge headless + CDP）驱动界面，而不是只调 API：
启动本地 WebApi 服务 → 打开页面 → 在界面上添加扫描路径 → 点「开始扫描」→
等结果 → 打开详情 → 验证「复制路径」按钮 → Esc 关闭 → 打开六引擎面板 → Esc 关闭。

用法：
  python tools/ui_smoke.py                     # 默认样本：notepad.exe + 首个 wave7 样本
  python tools/ui_smoke.py --sample C:\\a.dll C:\\b.exe
  python tools/ui_smoke.py --shots data/tmp/ui_shots   # 保存每步截图

退出码：0 全部通过；1 有断言失败（打印 FAIL 项）。
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

EDGE_CANDIDATES = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
)


# ---------------------------------------------------------------- 最小 WebSocket
class _WS:
    def __init__(self, url: str) -> None:
        host_port, path = url.replace("ws://", "").split("/", 1)
        host, port = host_port.split(":")
        self.sock = socket.create_connection((host, int(port)), timeout=30)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(
            (
                f"GET /{path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode()
        )
        head = b""
        while b"\r\n\r\n" not in head:
            head += self.sock.recv(4096)
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise RuntimeError(f"DevTools 握手失败: {head[:120]}")
        self._id = 0

    def _send(self, payload: bytes) -> None:
        head = bytearray([0x81])
        size = len(payload)
        if size < 126:
            head.append(0x80 | size)
        elif size < 65536:
            head.append(0x80 | 126)
            head += struct.pack(">H", size)
        else:
            head.append(0x80 | 127)
            head += struct.pack(">Q", size)
        mask = os.urandom(4)
        head += mask
        self.sock.sendall(bytes(head) + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def _recv(self) -> dict:
        def readn(n: int) -> bytes:
            data = b""
            while len(data) < n:
                chunk = self.sock.recv(n - len(data))
                if not chunk:
                    raise EOFError
                data += chunk
            return data

        b1, b2 = readn(2)
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack(">H", readn(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", readn(8))[0]
        if b2 & 0x80:
            mask = readn(4)
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(readn(length)))
        else:
            data = readn(length)
        if (b1 & 0x0F) == 0x9:  # ping
            self._send(data)
            return self._recv()
        return json.loads(data)

    def call(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        msg_id = self._id
        self._send(json.dumps({"id": msg_id, "method": method, "params": params or {}}).encode())
        while True:
            payload = self._recv()
            if payload.get("id") == msg_id:
                if "error" in payload:
                    raise RuntimeError(f"{method}: {payload['error']}")
                return payload.get("result", {})


class _Page:
    def __init__(self, ws: _WS) -> None:
        self.ws = ws

    def js(self, expression: str):
        result = self.ws.call("Runtime.evaluate", {
            "expression": expression, "awaitPromise": True, "returnByValue": True,
        })
        if result.get("exceptionDetails"):
            raise RuntimeError(json.dumps(result["exceptionDetails"], ensure_ascii=False)[:400])
        return result.get("result", {}).get("value")

    def wait_for(self, expression: str, timeout: float = 60.0, interval: float = 0.5):
        deadline = time.time() + timeout
        while time.time() < deadline:
            value = self.js(expression)
            if value:
                return value
            time.sleep(interval)
        return None

    def shot(self, path: Path) -> None:
        data = self.ws.call("Page.captureScreenshot", {"format": "png"})
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(base64.b64decode(data["data"]))


# ---------------------------------------------------------------- 主流程
def _find_edge() -> str:
    for candidate in EDGE_CANDIDATES:
        if Path(candidate).exists():
            return candidate
    raise SystemExit("找不到 Microsoft Edge，无法做界面冒烟")


def _devtools_target(port: int, timeout: float = 30.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2) as resp:
                for target in json.load(resp):
                    if target.get("type") == "page":
                        return target["webSocketDebuggerUrl"]
        except Exception:
            pass
        time.sleep(0.4)
    raise RuntimeError("Edge DevTools 未就绪")


def _default_samples(limit: int = 2) -> list[str]:
    samples: list[str] = []
    system = Path(r"C:\Windows\System32\notepad.exe")
    if system.exists():
        samples.append(str(system))
    wave7 = ROOT / "data" / "raw" / "wave7"
    if wave7.exists():
        for candidate in sorted(wave7.rglob("*.exe")):
            if candidate.is_file() and candidate.stat().st_size < 2 * 1024 * 1024:
                samples.append(str(candidate))
                break
    return samples[:limit]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", nargs="*", help="要扫的样本路径（默认 notepad + wave7 首个）")
    parser.add_argument("--shots", default="", help="截图输出目录（留空不截图）")
    parser.add_argument("--port", type=int, default=0, help="WebApi 端口（默认随机）")
    args = parser.parse_args()

    samples = [s for s in (args.sample or _default_samples()) if Path(s).is_file()]
    if not samples:
        raise SystemExit("没有可用的样本文件，请用 --sample 指定")
    shots = Path(args.shots) if args.shots else None

    from dreamav.gui_web.server import ApiServer

    api_server = ApiServer(port=args.port)
    api_server.start()
    base = api_server.launch_url
    edge = _find_edge()
    devtools_port = int(os.environ.get("DREAMAV_UI_SMOKE_PORT", "9333"))
    profile = Path(os.environ.get(
        "DREAMAV_UI_SMOKE_PROFILE",
        str(ROOT / "data" / "tmp" / "edgeprof_uismoke"),
    )).resolve()
    proc = subprocess.Popen([
        edge, "--headless=new", "--disable-gpu", "--hide-scrollbars",
        f"--remote-debugging-port={devtools_port}", f"--user-data-dir={profile}",
        "--window-size=1440,1000", "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    failures: list[str] = []

    def check(name: str, ok: bool, detail: object = "") -> None:
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not ok else ""))
        if not ok:
            failures.append(name)

    try:
        page = _Page(_WS(_devtools_target(devtools_port)))
        page.ws.call("Page.enable")
        page.ws.call("Page.navigate", {"url": base.replace("#", "?fresh=1#")})
        ready = page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=90)
        check("页面就绪", bool(ready))
        check("引擎状态条显示可用数", "引擎可用" in (page.js("document.querySelector('#foot-status')?.textContent || ''") or ""))
        check("高级选项默认收起", page.js("document.querySelector('#options').hidden === true") is True)
        check("安全文件选项可用", page.js("!!document.querySelector('#opt-show-clean')") is True)
        page.js("document.querySelector('#opt-show-clean').click()")
        toggled_on = page.js("document.querySelector('#opt-show-clean').checked") is True
        page.js("document.querySelector('#opt-show-clean').click()")
        toggled_off = page.js("document.querySelector('#opt-show-clean').checked") is False
        check("安全文件开关可切换", toggled_on and toggled_off)
        check("首页已移除安全评分环", page.js(
            "!document.querySelector('#score-card') && !document.querySelector('#score-ring')"
            " && !document.querySelector('#score-popover')") is True)
        page.js("window.__dreamavSetTheme('dark')")
        time.sleep(0.45)
        check("深色模式生效", page.js(
            "(() => { if (document.documentElement.dataset.theme !== 'dark') return false;"
            " const c = getComputedStyle(document.body).backgroundColor.match(/\\d+/g) || [];"
            " return c.length >= 3 && (Number(c[0]) + Number(c[1]) + Number(c[2])) / 3 < 50; })()") is True)
        if shots:
            page.shot(shots / "00_dark_home.png")
        page.js("window.__dreamavSetTheme('light')")
        time.sleep(0.45)
        check("浅色模式恢复", page.js(
            "(() => { if (document.documentElement.dataset.theme !== 'light') return false;"
            " const c = getComputedStyle(document.body).backgroundColor.match(/\\d+/g) || [];"
            " return c.length >= 3 && (Number(c[0]) + Number(c[1]) + Number(c[2])) / 3 > 200; })()") is True)
        check("告警分级：紧急/警告", page.js(
            "window.__dreamavAlertLevel({kind:'file',action:'quarantined'}) === 'urgent' "
            "&& window.__dreamavAlertLevel({kind:'file',action:'observed',severity:'medium'}) === 'warning' "
            "&& window.__dreamavAlertLevel({kind:'file',action:'observed'}) === ''") is True)
        page.js("window.__dreamavAlertTest('warning','测试警告','低级别提醒')")
        page.js("window.__dreamavAlertTest('urgent','测试紧急','紧急提醒',[{action:'allow',label:'放行'}])")
        warning_ok = page.js(
            "(() => { const el = document.querySelector('.desktop-alert.warning');"
            " if (!el) return false; const r = el.getBoundingClientRect();"
            " return r.right > innerWidth - 80 && r.bottom > innerHeight - 100; })()"
        ) is True
        urgent_ok = page.js(
            "(() => { const el = document.querySelector('.desktop-alert.urgent');"
            " if (!el) return false; const r = el.getBoundingClientRect();"
            " const icon = el.querySelector('.desktop-alert-icon');"
            " const rgb = (getComputedStyle(icon).color.match(/\\d+/g) || []).map(Number);"
            " return Math.abs((r.left + r.right) / 2 - innerWidth / 2) < 60"
            " && Math.abs((r.top + r.bottom) / 2 - innerHeight / 2) < 60"
            " && rgb.length >= 3 && rgb[0] > 150 && rgb[0] > rgb[1] + 50; })()"
        ) is True
        check("警告弹窗在右下角", warning_ok)
        check("紧急弹窗在正中且标红", urgent_ok)
        page.js("document.querySelectorAll('.desktop-alert').forEach((el) => el.remove())")
        overview_ready = page.wait_for(
            "(() => document.querySelectorAll('#security-overview .overview-item').length === 4"
            " && (document.querySelector('#overview-signatures')?.textContent || '').includes('条'))()",
            timeout=15)
        check("首页安全概览四张卡", bool(overview_ready))
        if shots:
            page.shot(shots / "01_home.png")

        page.js("document.querySelector('[data-mode=\"custom\"]').click()")
        time.sleep(0.2)
        page.js("document.querySelector('#pick-folders').click()")
        opened = page.wait_for("!document.querySelector('#dirpicker')?.hidden", timeout=20)
        loaded = page.wait_for(
            "document.querySelectorAll('#dp-presets .dp-preset').length > 0 "
            "&& document.querySelectorAll('#dp-tree > .dp-node').length > 0",
            timeout=20,
        )
        preset_count = page.js("document.querySelectorAll('#dp-presets .dp-preset').length") or 0
        root_count = page.js("document.querySelectorAll('#dp-tree > .dp-node').length") or 0
        check("目录选择器打开", bool(opened))
        check("目录选择器有预设与磁盘", bool(loaded) and preset_count >= 1 and root_count >= 1,
              f"{preset_count}/{root_count}")
        cat_count = page.js("document.querySelectorAll('#dp-cats .dp-cat').length") or 0
        check("系统项目六项可见", cat_count == 6, cat_count)
        check("引导区明确不可用", page.js(
            "!!document.querySelector('#dp-cats input[data-cat=\"boot\"]')?.disabled") is True)
        page.js("document.querySelector('#dp-cats input[data-cat=\"critical\"]').click()")
        resolved = page.wait_for(
            "/[0-9]+ 个位置/.test((document.querySelector('#dp-cats input[data-cat=\"critical\"]')"
            "?.closest('.dp-cat')?.querySelector('.dp-cat-meta')?.textContent) || '')",
            timeout=30,
        )
        meta_text = page.js(
            "(document.querySelector('#dp-cats input[data-cat=\"critical\"]')"
            "?.closest('.dp-cat')?.querySelector('.dp-cat-meta')?.textContent) || ''") or ""
        check("系统项目可解析", bool(resolved), meta_text)
        check("解析后选中计数增加",
              "系统项目" in (page.js("document.querySelector('#dp-count')?.textContent") or ""))
        page.js("document.querySelector('#dp-tree > .dp-node .dp-arrow').click()")
        tree_loaded = page.wait_for(
            "document.querySelectorAll('#dp-tree .dp-children .dp-node').length > 0",
            timeout=30,
        )
        check("目录可展开读取子目录", bool(tree_loaded),
              page.js("document.querySelectorAll('#dp-tree .dp-children .dp-node').length"))
        page.js("document.querySelector('#dp-presets .dp-preset input').click()")
        counted = page.wait_for(
            "!/已选 0 个位置/.test(document.querySelector('#dp-count')?.textContent || '')",
            timeout=10,
        )
        check("目录可勾选并计数", bool(counted),
              page.js("document.querySelector('#dp-count')?.textContent"))
        if shots:
            page.shot(shots / "01b_dirpicker.png")
        page.js("document.querySelector('#dp-cancel').click()")
        check("取消选择不改变扫描目标",
              page.js("document.querySelectorAll('#target-chips .chip').length") == 0)

        # 再走一遍「勾选预设 → 添加 → 移除」，验证批量添加闭环
        page.js("document.querySelector('#pick-folders').click()")
        page.wait_for("!document.querySelector('#dirpicker')?.hidden", timeout=20)
        page.wait_for("document.querySelectorAll('#dp-presets .dp-preset input').length > 0",
                      timeout=20)
        page.js("document.querySelector('#dp-presets .dp-preset input').click()")
        page.js("document.querySelector('#dp-ok').click()")
        added_targets = page.wait_for(
            "document.querySelectorAll('#target-chips .chip').length > 0", timeout=20)
        check("目录选择器可批量添加", bool(added_targets),
              page.js("document.querySelectorAll('#target-chips .chip').length"))
        page.js(
            "(function(){let b; while ((b=document.querySelector('#target-chips .chip-remove')))"
            " { b.click(); } })()"
        )
        time.sleep(0.4)
        check("可移除已添加目录",
              page.js("document.querySelectorAll('#target-chips .chip').length") == 0)

        # 系统项目作为目标：加一个分类 chip，而不是几百条路径
        page.js("document.querySelector('#pick-folders').click()")
        page.wait_for("document.querySelectorAll('#dp-cats .dp-cat').length == 6", timeout=20)
        page.js("document.querySelector('#dp-cats input[data-cat=\"critical\"]').click()")
        page.wait_for(
            "/[0-9]+ 个位置/.test((document.querySelector('#dp-cats input[data-cat=\"critical\"]')"
            "?.closest('.dp-cat')?.querySelector('.dp-cat-meta')?.textContent) || '')",
            timeout=30,
        )
        page.js("document.querySelector('#dp-ok').click()")
        cat_chip = page.wait_for(
            "document.querySelectorAll('#target-chips .chip-category').length > 0", timeout=20)
        cat_text = page.js(
            "document.querySelector('#target-chips .chip-category .chip-path')?.textContent || ''") or ""
        check("系统项目加入为分类目标", bool(cat_chip) and "系统关键位置" in cat_text, cat_text)
        check("仅系统项目时开始按钮可用",
              page.js("!document.querySelector('#start-scan').disabled") is True)
        page.js("document.querySelector('#target-chips .chip-category .chip-remove').click()")
        time.sleep(0.3)
        check("系统项目可移除",
              page.js("document.querySelectorAll('#target-chips .chip-category').length") == 0)

        # 盘符根路径也要能加入（"C:\" 不能被路径归一化丢掉）
        page.js("document.querySelector('#pick-folders').click()")
        page.wait_for("document.querySelectorAll('#dp-tree > .dp-node').length > 0", timeout=20)
        page.js("document.querySelector('#dp-tree > .dp-node input[data-dp-check]').click()")
        page.wait_for(
            "!/已选 0 个位置/.test(document.querySelector('#dp-count')?.textContent || '')",
            timeout=10,
        )
        page.js("document.querySelector('#dp-ok').click()")
        root_added = page.wait_for(
            "document.querySelectorAll('#target-chips .chip').length > 0", timeout=20)
        root_path = page.js(
            "document.querySelector('#target-chips .chip .chip-path')?.textContent || ''") or ""
        check("盘符根目录可添加", bool(root_added) and root_path.endswith("\\"), root_path)
        page.js(
            "(function(){let b; while ((b=document.querySelector('#target-chips .chip-remove')))"
            " { b.click(); } })()"
        )
        time.sleep(0.3)
        check("目录选择器可关闭", page.js("document.querySelector('#dirpicker')?.hidden") is True)
        check("自定义扫描默认极深", page.js(
            "document.querySelector('.seg-btn.is-active')?.dataset.intensity") == "ultra")
        check("默认只列威胁（未勾选显示全部）", page.js(
            "!document.querySelector('#opt-show-all')?.checked") is True)
        # 冒烟只验证界面链路，固定用快速强度，避免极深拆包把用例拖慢。
        page.js("document.querySelector('[data-intensity=\"fast\"]').click()")
        for sample in samples:
            page.js(
                "(function(){const inp=document.querySelector('#path-input');"
                "const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;"
                f"setter.call(inp, {json.dumps(sample)});"
                "inp.dispatchEvent(new Event('input',{bubbles:true}));"
                "document.querySelector('#add-path').click();})()"
            )
            time.sleep(0.25)
        check("扫描目标已加入", page.js("document.querySelectorAll('#target-chips .chip').length") == len(samples))
        page.js("document.querySelector('#start-scan').click()")

        rows = page.wait_for(
            "document.body.dataset.scanState === 'done'",
            timeout=180,
        )
        row_count = page.js("document.querySelectorAll('#result-table tbody tr').length") or 0
        if not row_count:
            # 默认样本可能都是干净的（列表只列威胁）：打开调试开关重扫一次，
            # 保证「详情抽屉 / 复制路径」这条链路仍被真实覆盖。
            page.js(
                "(function(){const b=document.querySelector('#opt-show-all');"
                "b.checked=true;b.dispatchEvent(new Event('change',{bubbles:true}));})()"
            )
            page.js("document.querySelector('#start-scan').click()")
            rows = page.wait_for(
                "document.querySelectorAll('#result-table tbody tr').length > 0 "
                "&& document.body.dataset.scanState === 'done'",
                timeout=180,
            )
            row_count = page.js("document.querySelectorAll('#result-table tbody tr').length") or 0
        check("扫描产生结果", bool(rows) and row_count > 0, row_count)
        check("批量隔离恶意按钮存在", page.js(
            "(() => !!document.querySelector('#btn-quarantine-all'))()") is True)
        page.js("document.querySelector('.mini-count[data-verdict-filter=\"malicious\"]')?.click()")
        check("判定筛选可切换", page.js(
            "document.querySelector('.mini-count[data-verdict-filter=\"malicious\"]')?.getAttribute('aria-pressed') === 'true'") is True)
        page.js("document.querySelector('.mini-count[data-verdict-filter=\"\"]')?.click()")
        check("扫描结果 CSV 按钮存在", page.js(
            "(() => !!document.querySelector('#btn-export-results-csv'))()") is True)
        check("扫描统计含已扫描文件数", "个文件" in (
            page.js("document.querySelector('#result-meta')?.textContent || ''") or ""))
        if shots:
            page.shot(shots / "02_results.png")
        if row_count:
            page.js("(() => { const i = document.querySelector('#result-filter-input');"
                    " i.value = '__no_such_result__';"
                    " i.dispatchEvent(new Event('input', { bubbles: true })); })()")
            filtered = page.js(
                "document.querySelectorAll('#result-table tbody tr.is-filtered').length") or 0
            check("结果筛选可隐藏行", filtered == row_count, filtered)
            page.js("(() => { const i = document.querySelector('#result-filter-input');"
                    " i.value = '';"
                    " i.dispatchEvent(new Event('input', { bubbles: true })); })()")
            check("清空筛选恢复行", page.js(
                "document.querySelectorAll('#result-table tbody tr.is-filtered').length") == 0)

        page.js("document.querySelector('#result-table tbody tr').click()")
        time.sleep(0.5)
        check("详情抽屉打开", page.js("document.querySelector('#detail')?.classList.contains('is-open')") is True)
        check("详情有『复制路径』按钮", page.js("!!document.querySelector('[data-copy-path]')") is True)
        inner_files = page.js("document.querySelectorAll('#detail-body .inner-file').length") or 0
        if inner_files:
            page.js("document.querySelector('#detail-body').scrollTop = 99999")
            time.sleep(0.3)
            check("安装包内层文件路径已展示", inner_files > 0, inner_files)
            if shots:
                page.shot(shots / "03b_inner_files.png")
        if shots:
            page.shot(shots / "03_detail.png")

        # 手动「放入沙箱」的本地版本：深入分析（静态画像 + 指令级行为模拟）
        page.js("document.querySelector('#detail-deep').click()")
        deep_ready = page.wait_for(
            "(() => { const el = document.querySelector('#deep-report');"
            " return !!el && !el.hidden && (el.textContent || '').length > 200; })()",
            timeout=180,
        )
        deep_text = page.js("document.querySelector('#deep-report')?.textContent || ''") or ""
        check("深入分析报告生成", bool(deep_ready), len(deep_text))
        check("报告含行为模拟与限制说明", "行为模拟" in deep_text and "限制说明" in deep_text)
        if shots:
            page.js("document.querySelector('#side-panel')?.scrollTo(0, 99999)")
            time.sleep(0.4)
            page.shot(shots / "05_deep.png")

        page.js("document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}))")
        time.sleep(0.4)
        check("Esc 关闭详情", page.js("document.querySelector('#detail')?.classList.contains('is-open')") is False)

        page.js("window.DreamAVBridge.openPanel('engines')")
        time.sleep(1.0)
        engine_rows = page.js("document.querySelectorAll('#engine-list > *').length") or 0
        check("六引擎面板可见", engine_rows >= 6, engine_rows)
        check("引擎面板显示签名信任", "签名信任" in (
            page.js("document.querySelector('#engine-foot')?.textContent || ''") or ""))
        if shots:
            page.shot(shots / "04_engines.png")
        page.js("document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}))")
        time.sleep(0.4)
        check("Esc 关闭侧边面板", page.js("document.querySelector('#side-panel')?.classList.contains('is-open')") is False)

        # 启动项管理：读取真实启动项，验证来源/操作按钮
        page.js("window.DreamAVBridge.openPanel('startup')")
        startup_loaded = page.wait_for(
            "document.querySelectorAll('#enh-s-list .enh-startup-row').length > 0",
            timeout=20)
        check("启动项列表已加载", bool(startup_loaded))
        check("启动项显示来源与操作", page.js(
            "(() => { const row = document.querySelector('#enh-s-list .enh-startup-row');"
            " return !!row && !!row.querySelector('.enh-row-meta')"
            " && !!row.querySelector('[data-enh-s-locate], [data-enh-s-scan], [data-enh-s-toggle]'); })()") is True)
        if shots:
            page.shot(shots / "07_startup.png")
        page.js("document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}))")
        time.sleep(0.3)

        # 计划与历史：面板、统计卡、新建计划控件可见（不写真实计划）
        page.js("window.DreamAVBridge.openPanel('schedule')")
        schedule_loaded = page.wait_for(
            "(() => { const v = document.querySelector('[data-view=\"schedule\"]');"
            " return !!v && !v.hidden && !!document.querySelector('#schedule-add'); })()",
            timeout=10)
        check("计划与历史面板可见", bool(schedule_loaded))
        check("计划统计与历史列表存在", page.js(
            "(() => !!document.querySelector('#schedule-next')"
            " && !!document.querySelector('#history-list')"
            " && !!document.querySelector('#schedule-time'))()") is True)
        check("可移动盘监测卡片可见", page.js(
            "(() => !!document.querySelector('#removable-list')"
            " && !!document.querySelector('#removable-refresh')"
            " && !!document.querySelector('#removable-auto'))()") is True)
        check("扫描排除卡片可见", page.js(
            "(() => !!document.querySelector('#exclusion-input')"
            " && !!document.querySelector('#exclusion-add')"
            " && !!document.querySelector('#exclusion-list'))()") is True)
        if shots:
            time.sleep(0.5)
            page.shot(shots / "08_schedule.png")
        page.js("document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}))")
        time.sleep(0.3)

        # 恶意网址库：面板可见、火绒探测状态可见
        page.js("window.DreamAVBridge.openPanel('urls')")
        urls_loaded = page.wait_for(
            "(() => { const v = document.querySelector('[data-view=\"urls\"]');"
            " return !!v && !v.hidden && !!document.querySelector('#url-import')"
            " && !!document.querySelector('#url-feeds-update'); })()", timeout=10)
        check("恶意网址库面板可见", bool(urls_loaded))
        page.js("document.querySelector('#url-search-input').value='phish';"
                "document.querySelector('#url-search-btn').click()")
        search_ready = page.wait_for(
            "document.querySelectorAll('#url-search-results .entry').length > 0",
            timeout=20)
        check("网址库可搜索", bool(search_ready))
        if shots:
            time.sleep(2.5)
            page.shot(shots / "09_urls.png")
        page.js("document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}))")
        time.sleep(0.3)

        # 主动防御（R3）：面板可见 + 用空目录真实启停一次
        guard_dir = ROOT / "data" / "tmp" / "ui_guard"
        guard_dir.mkdir(parents=True, exist_ok=True)
        page.js("document.querySelector('.rail-btn[data-workspace=\"guard\"]').click()")
        time.sleep(1.0)
        check("主动防御面板可见", page.js(
            "(() => { const v = document.querySelector('[data-view=\"guard\"]');"
            " return !!v && !v.hidden; })()") is True)
        check("完整防护面板（待处理/保护资源/加固）", page.js(
            "(() => { const v = document.querySelector('[data-view=\"guard\"]');"
            " return !!v && !!document.querySelector('#guard-pending-count')"
            " && !!document.querySelector('#guard-prot-path')"
            " && !!document.querySelector('#guard-hardening'); })()") is True)
        check("勒索诱饵卡片与操作可见", page.js(
            "(() => !!document.querySelector('#guard-decoy-card')"
            " && !!document.querySelector('#guard-decoy-enable')"
            " && !!document.querySelector('#guard-decoy-repair'))()") is True)
        check("病毒防御/内存防护卡可见", page.js(
            "(() => !!document.querySelector('#memory-card')"
            " && !!document.querySelector('#memory-enabled')"
            " && !!document.querySelector('#memory-sensitivity')"
            " && !!document.querySelector('#memory-action')"
            " && !!document.querySelector('#memory-quarantine')"
            " && !!document.querySelector('#memory-save'))()") is True)
        check("网络连接卡可见", page.js(
            "(() => !!document.querySelector('#net-results')"
            " && !!document.querySelector('#net-refresh')"
            " && !!document.querySelector('#net-filter')"
            " && !!document.querySelector('#net-auto')"
            " && !!document.querySelector('#net-export'))()") is True)
        check("WESP 后端卡可见", page.js(
            "(() => !!document.querySelector('#wesp-card')"
            " && !!document.querySelector('#backend-select')"
            " && !!document.querySelector('#wesp-start')"
            " && !!document.querySelector('#wesp-file-events')"
            " && !!document.querySelector('#wesp-scan-strength'))()") is True)
        check("主动防御分区标签可见", page.js(
            "(() => document.querySelectorAll('[data-guard-tab]').length === 5)()") is True)
        page.js("document.querySelector('[data-guard-tab=\"rules\"]').click()")
        check("规则中心筛选可用", page.js(
            "(() => { const el = document.querySelector('#guard-rule-filter');"
            " const card = document.querySelector('#guard-rules-card');"
            " return !!el && !!card && !card.hidden; })()") is True)
        page.js("document.querySelector('[data-guard-tab=\"network\"]').click()")
        check("网络分区显示 WFP/ETW", page.js(
            "(() => { const w = document.querySelector('#wfp-card');"
            " const e = document.querySelector('#etw-card');"
            " return !!w && !!e && !w.hidden && !e.hidden; })()") is True)
        page.js("document.querySelector('[data-guard-tab=\"overview\"]').click()")
        check("ETW 卡可见", page.js(
            "(() => !!document.querySelector('#etw-card')"
            " && !!document.querySelector('#etw-start'))()") is True)
        check("WFP 防火墙卡可见", page.js(
            "(() => !!document.querySelector('#wfp-card')"
            " && !!document.querySelector('#wfp-block'))()") is True)
        check("WESP 驱动后端卡可见", page.js(
            "(() => !!document.querySelector('#wesp-card')"
            " && !!document.querySelector('#backend-select')"
            " && !!document.querySelector('#wesp-start')"
            " && !!document.querySelector('#wesp-file-events')"
            " && !!document.querySelector('#wesp-scan-strength'))()") is True)
        check("R0 状态行可见", page.js(
            "(() => { const t = document.querySelector('#guard-r0')?.textContent || '';"
            " return t.includes('未加载') || t.includes('已加载'); })()") is True)
        rules_loaded = page.wait_for(
            "(document.querySelectorAll('#guard-rules .guard-rule').length || 0) >= 10",
            timeout=10)
        check("规则与加固项列表已加载", bool(rules_loaded))
        check("规则动作/级别/日志控件", page.js(
            "(() => !!document.querySelector('#guard-rule-severity')"
            " && !!document.querySelector('#guard-rule-test')"
            " && !!document.querySelector('#guard-log-events')"
            " && !!document.querySelector('#guard-log-stat'))()") is True)
        page.js("window.__dreamavSetTheme('dark')")
        dark_panel = page.wait_for(
            "(() => { if (document.documentElement.dataset.theme !== 'dark') return false;"
            " const c = getComputedStyle(document.querySelector('.side-panel'))"
            ".backgroundColor.match(/\\d+/g) || [];"
            " return c.length >= 3 && (Number(c[0]) + Number(c[1]) + Number(c[2])) / 3 < 50; })()",
            timeout=5)
        check("主动防御深色面板", bool(dark_panel))
        if shots:
            page.shot(shots / "06_guard_dark.png")
        page.js("window.__dreamavSetTheme('light')")
        time.sleep(0.35)
        page.js(
            "(function(){const inp=document.querySelector('#guard-rule-sample');"
            "const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;"
            f"setter.call(inp, {json.dumps(r'C:\Windows\System32\drivers\etc\hosts')});"
            "inp.dispatchEvent(new Event('input',{bubbles:true}));})()"
        )
        page.js("document.querySelector('#guard-rule-test').click()")
        rule_tested = page.wait_for(
            "(() => { const t=(document.querySelector('#guard-rule-test-result')?.textContent || '').toLowerCase();"
            " return t.includes('hosts'); })()", timeout=10)
        check("规则测试命中内置 Hosts", bool(rule_tested))
        page.js(
            "(function(){const inp=document.querySelector('#guard-dirs');"
            "const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;"
            f"setter.call(inp, {json.dumps(str(guard_dir))});"
            "inp.dispatchEvent(new Event('input',{bubbles:true}));})()"
        )
        page.js("document.querySelector('#guard-file').checked = true;"
                "document.querySelector('#guard-autostart').checked = false;"
                "document.querySelector('#guard-process').checked = false;")
        page.js("document.querySelector('#guard-start').click()")
        # 防护模式可能连续弹出多项安全确认（切到防护模式、行为链、内存清除等），逐项确认。
        for _ in range(16):
            if not page.wait_for("!!document.querySelector('.confirm-card .btn-primary')", timeout=1.5):
                break
            page.js("document.querySelector('.confirm-card .btn-primary').click()")
            time.sleep(0.25)
        guard_running = page.wait_for(
            "(document.querySelector('#guard-running')?.textContent || '').startsWith('是')", timeout=40)
        check("主动防御能启动", bool(guard_running))
        if shots:
            page.shot(shots / "06_guard.png")
        page.js("document.querySelector('#guard-stop').click()")
        stop_confirm = page.wait_for(
            "document.querySelector('.confirm-title')?.textContent === '停止主动防御'", timeout=5)
        check("停止主动防御弹出页面确认", bool(stop_confirm))
        if stop_confirm:
            page.js("document.querySelector('.confirm-actions .btn-primary').click()")
            time.sleep(1.0)
        # 提交后还会进入核心进程的独立安全桌面确认；无头环境无法操作该桌面，
        # 结果可能是已停止或保持运行，最终由 finally 中的直连 guard_stop 兜底清理。
        page.js("window.DreamAVBridge.openPanel('about')")
        shell_loaded = page.wait_for(
            "(document.querySelector('#shell-menu-badge')?.textContent || '未检查') !== '未检查'",
            timeout=10)
        check("右键扫描集成卡可见", bool(shell_loaded) and page.js(
            "(() => !!document.querySelector('#shell-menu-enable')"
            " && !!document.querySelector('#shell-menu-disable')"
            " && !!document.querySelector('#reset-prefs'))()") is True)
        page.js("window.DreamAVBridge.openPanel('quarantine')")
        check("隔离区 CSV 按钮可见", page.js(
            "(() => !!document.querySelector('#btn-q-export'))()") is True)
        page.js("window.DreamAVBridge.openPanel('trust')")
        check("信任区 CSV 按钮可见", page.js(
            "(() => !!document.querySelector('#btn-t-export'))()") is True)
        page.js("window.DreamAVBridge.openPanel('reports')")
        check("安全体检报告按钮可见", page.js(
            "(() => !!document.querySelector('#btn-security-report'))()") is True)
        check("报毒文件一键提取按钮可见", page.js(
            "(() => !!document.querySelector('#btn-extract-threats'))()") is True)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        try:
            if api_server.api.guard_status().get("running"):
                api_server.api.guard_stop()
        except Exception:
            pass
        try:
            api_server.stop()
        except Exception:
            pass

    print()
    if failures:
        print(f"[FAIL] {len(failures)} 项未通过: {', '.join(failures)}")
        return 1
    print("[PASS] Web 界面冒烟全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
