"""DreamAV 0.56.0 真实界面验收：自适应内存卡片与安装拓扑时间线。

运行：.venv\\Scripts\\python.exe tools\\ui_ux_check_056.py [--shots <目录>]
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav.gui_web.server import ApiServer  # noqa: E402
from tools.ui_smoke import _Page, _WS, _devtools_target, _find_edge  # noqa: E402


def _backup(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        return None


def _restore(path: Path, original: bytes | None, existed: bool) -> None:
    try:
        if existed and original is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(original)
        elif not existed and path.exists():
            path.unlink()
    except OSError:
        pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots", default="")
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    shots = Path(args.shots) if args.shots else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)

    guard_dir = ROOT / "data" / "guard"
    mem_path = guard_dir / "memory_tuner.json"
    inst_path = guard_dir / "install_guard.json"
    mem_existed, mem_orig = mem_path.exists(), _backup(mem_path)
    inst_existed, inst_orig = inst_path.exists(), _backup(inst_path)

    api = ApiServer(port=args.port)
    api.start()
    port = 9373
    profile = Path(tempfile.mkdtemp(prefix="dreamav_056_edge_"))
    proc = None
    page: _Page | None = None
    failures: list[str] = []
    results: list[tuple[str, bool, object]] = []

    def check(name: str, ok: bool, detail: object = "") -> None:
        results.append((name, bool(ok), detail))
        if not ok:
            failures.append(f"{name}（{detail}）")

    try:
        proc = subprocess.Popen(
            [
                _find_edge(), "--headless=new", "--disable-gpu", "--hide-scrollbars",
                f"--remote-debugging-port={port}", f"--user-data-dir={profile}",
                "--window-size=1440,1000", "about:blank",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        page = _Page(_WS(_devtools_target(port)))
        page.ws.call("Runtime.enable")
        page.ws.call("Page.enable")
        page.ws.call("Page.addScriptToEvaluateOnNewDocument", {
            "source": (
                "window.__errs056 = [];"
                "window.addEventListener('error', e => window.__errs056.push('ERR ' + e.message));"
                "window.addEventListener('unhandledrejection', e => window.__errs056.push("
                "'REJ ' + (e.reason && (e.reason.stack || e.reason.message) || e.reason)));"
            ),
        })
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
        })
        url = api.launch_url.replace("#r0-session=", f"?fresh={int(time.time())}#r0-session=")
        page.ws.call("Page.navigate", {"url": url})
        time.sleep(1.2)
        page.wait_for("document.documentElement.dataset.ready === 'true'", timeout=90)
        page.wait_for("window.DreamAVBridge?.state?.connected === true", timeout=30)
        time.sleep(0.4)

        page.js("document.querySelector('[data-workspace=\"toolbox\"]').click()")
        time.sleep(0.3)
        page.js("document.querySelector('[data-toolbox-target=\"advanced\"]').click()")
        page.wait_for("document.querySelector('#adv-overview-pill')?.textContent !== '读取中…'", timeout=45)
        page.wait_for("document.querySelectorAll('#adv-cards .adv-card').length >= 22", timeout=20)
        time.sleep(0.4)
        check("高级中心生成 22 张卡片", page.js(
            "document.querySelectorAll('#adv-cards .adv-card').length") == 22,
            page.js("document.querySelectorAll('#adv-cards .adv-card').length"))

        page.js("document.querySelector('[data-adv-tab=\"system\"]').click()")
        time.sleep(0.35)
        check("系统控制页签显示内存自适应卡片", page.js(
            "(() => { const c = document.querySelector('#adv-card-memory');"
            " return Boolean(c) && !c.hidden && c.offsetParent !== null; })()") is True)
        check("内存卡片标题正确", page.js(
            "document.querySelector('#adv-card-memory .enh-card-title')?.textContent") == "内存自适应优化")
        page.wait_for("document.querySelector('#mem-metrics')?.textContent.includes('系统预分级')", timeout=15)
        metrics = page.js("document.querySelector('#mem-metrics')?.textContent || ''")
        check("内存指标渲染分级与动态预算", "系统预分级" in metrics and "动态资源预算" in metrics, metrics[:160])
        pill_text = page.js("document.querySelector('#adv-pill-memory')?.textContent || ''")
        check("内存状态徽标已更新", pill_text not in ("", "—"), pill_text)
        page.js("document.querySelector('#adv-card-memory').scrollIntoView({block:'start'})")
        time.sleep(0.3)
        if shots:
            page.shot(shots / "01_memory_card.png")

        page.js("document.querySelector('#mem-apply').click()")
        page.wait_for("document.querySelector('#mem-result')?.textContent.includes('action')", timeout=15)
        page.wait_for("document.querySelectorAll('#mem-history .adv-item').length >= 1", timeout=15)
        time.sleep(0.35)
        result_text = page.js("document.querySelector('#mem-result')?.textContent || ''")
        check("立即评估按钮返回动作结果", '"action":' in result_text
              and '"trimmed": true' in result_text, result_text[:220])
        metrics_after = page.js("document.querySelector('#mem-metrics')?.textContent || ''")
        check("回收后指标显示当前工作集处于阈值内", "处于阈值内" in metrics_after, metrics_after[:240])
        hist_n = page.js("document.querySelectorAll('#mem-history .adv-item').length")
        check("采样历史已记录", isinstance(hist_n, int) and hist_n >= 1, hist_n)
        page.js("document.querySelector('#adv-card-memory').scrollIntoView({block:'start'})")
        time.sleep(0.3)
        if shots:
            page.shot(shots / "02_memory_after_apply.png")

        # 安装拓扑：写入合成主程序/捆绑程序行为，刷新后检查时间线渲染。
        action_result = page.js(
            "Promise.all(["
            " DreamAVAdvancedSuite.action('install','record_action',{root:'probe_setup_056.exe',"
            " child:'probe_bundle_056.exe',action_type:'registry_write',target:'HKCU\\\\Software\\\\Probe056',"
            " root_path:'C:\\\\Temp\\\\probe_setup_056.exe',child_path:'C:\\\\Temp\\\\probe_bundle_056.exe'}),"
            " DreamAVAdvancedSuite.action('install','record_action',{root:'probe_setup_056.exe',"
            " child:'probe_bundle_056.exe',action_type:'scheduled_task',target:'Probe056UpdateTask'}),"
            " DreamAVAdvancedSuite.action('install','record_action',{root:'probe_setup_056.exe',"
            " child:'probe_other_056.exe',action_type:'service_create',target:'Probe056Service'})"
            "]).then(r => r.every(x => x && x.ok))")
        check("拓扑行为记录写入成功", action_result is True, action_result)
        page.js("DreamAVAdvancedSuite.refresh()")
        time.sleep(0.9)
        topo_text = page.js("document.querySelector('#ip-topology')?.textContent || ''")
        check("安装拓扑渲染主程序与捆绑程序",
              "probe_setup_056.exe" in topo_text and "probe_bundle_056.exe" in topo_text
              and "probe_other_056.exe" in topo_text, topo_text[:260])
        check("安装拓扑渲染行为时间线",
              "注册表写入" in topo_text and "计划任务" in topo_text and "服务项创建" in topo_text,
              topo_text[:300])
        check("安装拓扑渲染 target 内容", "Probe056UpdateTask" in topo_text and "Probe056Service" in topo_text)
        page.js("document.querySelector('[data-adv-tab=\"common\"]').click()")
        time.sleep(0.3)
        page.js("document.querySelector('#adv-card-install').scrollIntoView({block:'end'})")
        time.sleep(0.2)
        if shots:
            page.shot(shots / "03_install_topology.png")

        # 多语言：切换英文后内存卡片标题实时更新。
        switch_ok = page.js(
            "DreamAVAdvancedSuite.action('i18n','set_locale',{locale:'en'}).then(r => r && r.ok)")
        check("切换到英文界面", switch_ok is True, switch_ok)
        page.js("DreamAVAdvancedSuite.refresh()")
        time.sleep(0.7)
        title_en = page.js("document.querySelector('#adv-card-memory .enh-card-title')?.textContent")
        check("英文内存卡片标题已翻译", title_en == "Adaptive Memory Optimizer", title_en)
        page.js("DreamAVAdvancedSuite.action('i18n','set_locale',{locale:'zh-CN'})")
        time.sleep(0.4)

        # 1100px 窄屏：内存卡片不应横向溢出。
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1100, "height": 900, "deviceScaleFactor": 1, "mobile": False,
        })
        page.js("document.querySelector('[data-adv-tab=\"system\"]').click()")
        page.js("document.querySelector('#adv-card-memory').scrollIntoView({block:'start'})")
        time.sleep(0.35)
        overflow = page.js(
            "(() => { const c = document.querySelector('#adv-card-memory');"
            " return {doc: document.documentElement.scrollWidth - window.innerWidth,"
            " card: c.scrollWidth - c.clientWidth}; })()")
        check("1100px 窄屏内存卡片无横向溢出",
              isinstance(overflow, dict) and overflow.get("doc", 9) <= 1 and overflow.get("card", 9) <= 1,
              overflow)
        if shots:
            page.shot(shots / "05_memory_narrow.png")
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
        })

        errs = page.js("window.__errs056 || []")
        check("无运行时 JS 异常", not errs, errs[:4])
        if shots:
            page.shot(shots / "04_final.png")
    finally:
        try:
            if page is not None:
                page.ws.close()
        except Exception:
            pass
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                pass
        try:
            api.stop()
        except Exception:
            pass
        shutil.rmtree(profile, ignore_errors=True)
        _restore(mem_path, mem_orig, mem_existed)
        _restore(inst_path, inst_orig, inst_existed)

    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'} {name}" + ("" if ok else f" :: {detail}"))
    print(f"\n{sum(1 for _, ok, _ in results if ok)}/{len(results)} checks passed")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())