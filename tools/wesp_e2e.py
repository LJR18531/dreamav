"""手工 WESP 端到端验证：管理员运行，启动守卫并触发一条命中规则的命令行。"""

from __future__ import annotations

import json
import subprocess
import time

from dreamav.gui_web.api import WebApi

ENCODED = "JABFAHIAcgBvAHIAQQBjAHQAaQBvAG4AUAByAGUAZgBlAHIAZQBuAGMAZQA9ACcAUwB0AG8AcAAnADsAIABXAHIAaQB0AGUALQBIAG8AcwB0ACAAJwBEAEUATQBPAF8ATwBLAEUAJwA="


def main() -> int:
    api = WebApi()
    result = api.guard_start({})
    print("guard_start", json.dumps({k: result.get(k) for k in ("ok", "error", "wesp")},
                                    ensure_ascii=False)[:1200])
    time.sleep(2)
    subprocess.Popen([
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "-NoProfile", "-EncodedCommand", ENCODED,
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)
    status = api.wesp_status()
    print("wesp", {k: status.get(k) for k in ("ok", "state", "running", "events", "error")})
    events = api.wesp_events(100).get("events", [])
    matched = [item for item in events if item.get("rule")]
    print("wesp_events", len(events), "matched", len(matched))
    if matched:
        print("first_match", json.dumps(matched[0], ensure_ascii=False)[:700])
    guard = api.guard_events(200).get("events", [])
    forwarded = [item for item in guard if item.get("backend") == "wesp"]
    print("guard_events", len(guard), "wesp_forwarded", len(forwarded))
    if forwarded:
        print("first_forward", json.dumps(forwarded[0], ensure_ascii=False)[:700])
    print("stop", api.guard_stop().get("ok"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
