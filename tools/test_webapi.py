"""WebView2 桥接层自检：不启动窗口，直接调用 JS 会调用的每一个方法。

这样可以验证「界面背后的能力」是否真的可用，而不是只看 UI 截图。
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.gui_web.api import WebApi


def main() -> int:
    api = WebApi()
    failures = 0

    status = api.get_status()
    print(f"[status] ok={status.get('ok')} 版本={status.get('version')}")
    engines = status.get("engines") or []
    print("[引擎]", " ".join(
        f"{e['display']}={'✓' if e['loaded'] else '–'}" for e in engines
    ))
    packers = status.get("packers") or {}
    print(f"[壳] {packers.get('recognized_families')} 家族 / {packers.get('with_recipe')} 配方")
    if not status.get("ok"):
        failures += 1

    targets = api.quick_targets()
    print(f"[快速扫描目标] {len(targets)} 个，例如 {targets[:2]}")
    if not targets:
        failures += 1

    drives = api.list_drives()
    print(f"[盘符] {drives}")

    # 用一个小目录跑真实扫描，验证事件流
    scan_target = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0")
    started = api.start_scan({"targets": [str(scan_target)], "options": {"cnn": False, "yara": True, "enzyme": True, "depth": 2}})
    print(f"[start_scan] {started}")
    if not started.get("ok"):
        failures += 1
        return 1

    results, done = [], False
    deadline = time.time() + 180
    while time.time() < deadline and not done:
        time.sleep(0.4)
        data = api.poll_events()
        for event in data["events"]:
            if event["type"] == "result":
                results.append(event["payload"])
            elif event["type"] == "done":
                done = True
            elif event["type"] == "error":
                print("[错误]", event["message"])
                failures += 1
                done = True
        if not data["progress"].get("running") and not done:
            done = True

    print(f"[扫描] 收到 {len(results)} 条结果")
    if results:
        sample = results[0]
        print(f"  示例: {sample['verdict']} score={sample['score']:.4f} detection={sample.get('detection') or '(空)'}")
        print(f"        路径 {Path(sample['path']).name}")
    else:
        failures += 1

    print(f"[隔离区] {len(api.quarantine_list())} 条")
    print(f"[信任区] {len(api.trust_list())} 条")
    print(f"[日志] {len(api.log_tail(20))} 字符")

    print("\n[结果]", "全部通过" if failures == 0 else f"{failures} 项失败")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
