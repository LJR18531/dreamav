"""DreamAV 0.57.0 真实界面验收：Intel NPU 推理加速卡片、真实自检与偏好切换。

运行：.venv\\Scripts\\python.exe tools\\ui_ux_check_057.py [--shots <目录>]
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
    accel_path = guard_dir / "acceleration.json"
    accel_existed, accel_orig = accel_path.exists(), _backup(accel_path)

    api = ApiServer(port=args.port)
    api.start()
    port = 9375
    profile = Path(tempfile.mkdtemp(prefix="dreamav_057_edge_"))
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
                "window.__errs057 = [];"
                "window.addEventListener('error', e => window.__errs057.push('ERR ' + e.message));"
                "window.addEventListener('unhandledrejection', e => window.__errs057.push("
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
        page.js("document.querySelector('[data-adv-tab=\"system\"]').click()")
        time.sleep(0.35)

        check("系统控制页签显示推理加速卡片", page.js(
            "(() => { const c = document.querySelector('#adv-card-accel');"
            " return Boolean(c) && !c.hidden && c.offsetParent !== null; })()") is True)

        page.wait_for("document.querySelector('#ac-runtime')?.textContent.includes('NPU')", timeout=60)
        runtime_text = page.js("document.querySelector('#ac-runtime')?.textContent || ''")
        check("卡片展示真实 NPU 自检结果", "NPU 自检通过" in runtime_text and "Intel(R) AI Boost" in runtime_text,
              runtime_text[:220])
        pill_text = page.js("document.querySelector('#adv-pill-accel')?.textContent || ''")
        check("默认 auto 模式显示 NPU 加速中", "NPU 加速中" in pill_text, pill_text)
        hw_text = page.js("document.querySelector('#ac-hardware')?.textContent || ''")
        check("硬件行展示 NPU 与 OpenVINO 运行时", "Intel(R) AI Boost" in hw_text and "OpenVINO" in hw_text,
              hw_text[:220])

        page.js("document.querySelector('#adv-card-accel').scrollIntoView({block:'start'})")
        time.sleep(0.3)
        if shots:
            page.shot(shots / "01_accel_npu_ready.png")

        page.js("document.querySelector('#ac-test').click()")
        page.wait_for("document.querySelector('#ac-test') && !document.querySelector('#ac-test').disabled", timeout=45)
        time.sleep(0.35)
        result_text = page.js("document.querySelector('#ac-result')?.textContent || ''")
        check("检测 NPU 推理按钮返回真实 selftest 与会话统计",
              '"npu_ready": true' in result_text and '"ok": true' in result_text
              and '"mode": "npu"' in result_text, result_text[:260])

        page.js("document.querySelector('#ac-pref').value = 'cpu';"
                "document.querySelector('#ac-pref').dispatchEvent(new Event('change', {bubbles:true}));"
                "document.querySelector('#ac-save').click()")
        page.wait_for("document.querySelector('#adv-pill-accel')?.textContent.includes('当前仅 CPU')", timeout=30)
        pill_cpu = page.js("document.querySelector('#adv-pill-accel')?.textContent || ''")
        check("切换仅 CPU 后提示 NPU 已就绪但当前仅 CPU", "NPU 已就绪" in pill_cpu and "当前仅 CPU" in pill_cpu,
              pill_cpu)
        saved = accel_path.exists() and '"preference": "cpu"' in accel_path.read_text(encoding="utf-8")
        check("CPU 偏好持久化到 acceleration.json", saved is True)

        page.js("document.querySelector('#ac-pref').value = 'auto';"
                "document.querySelector('#ac-pref').dispatchEvent(new Event('change', {bubbles:true}));"
                "document.querySelector('#ac-save').click()")
        page.wait_for("document.querySelector('#adv-pill-accel')?.textContent.includes('NPU 加速中')", timeout=30)
        pill_auto = page.js("document.querySelector('#adv-pill-accel')?.textContent || ''")
        check("恢复 auto 后重新显示 NPU 加速中", "NPU 加速中" in pill_auto, pill_auto)
        check("自动偏好恢复保存", accel_path.exists() and '"preference": "auto"' in accel_path.read_text(encoding="utf-8"))
        time.sleep(0.25)
        if shots:
            page.shot(shots / "02_accel_after_selftest.png")

        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1100, "height": 900, "deviceScaleFactor": 1, "mobile": False,
        })
        page.js("document.querySelector('#adv-card-accel').scrollIntoView({block:'start'})")
        time.sleep(0.35)
        overflow = page.js(
            "(() => { const c = document.querySelector('#adv-card-accel');"
            " return {doc: document.documentElement.scrollWidth - window.innerWidth,"
            " card: c.scrollWidth - c.clientWidth}; })()")
        check("1100px 窄屏加速卡片无横向溢出",
              isinstance(overflow, dict) and overflow.get("doc", 9) <= 1 and overflow.get("card", 9) <= 1,
              overflow)
        if shots:
            page.shot(shots / "03_accel_narrow.png")
        page.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False,
        })

        errs = page.js("window.__errs057 || []")
        check("无运行时 JS 异常", not errs, errs[:4])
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
        _restore(accel_path, accel_orig, accel_existed)

    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'} {name}" + ("" if ok else f" :: {detail}"))
    print(f"\n{sum(1 for _, ok, _ in results if ok)}/{len(results)} checks passed")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())