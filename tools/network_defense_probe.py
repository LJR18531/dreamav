"""真机探针：暴破/横向关联 + 临时封禁 IP 的真实防火墙闭环。

不发起真实攻击、不封真实对端：来源使用 TEST-NET-3（203.0.113.0/24，保留给
文档/测试，不可路由），只验证「检测 → Windows 防火墙规则创建 → 解封删除」。
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

TEST_IP = "203.0.113.9"


class FakeBruteSource:
    def __init__(self, count: int = 6) -> None:
        self.count = count
        self.sent = False
        self.status = lambda: {"events": count, "error": ""}

    def poll(self):
        if self.sent:
            return []
        self.sent = True
        now = time.time()
        return [
            {"event_id": 4625, "record_id": 1000 + index, "ts": now - index * 2,
             "ip": TEST_IP, "port": "50000", "user": "probe",
             "logon_type": 10, "status": "0xC000006D", "sub_status": "0xC000006A"}
            for index in range(self.count)
        ]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    result: dict[str, object] = {
        "ok": False, "started_at": datetime.now().astimezone().isoformat(),
        "checks": {}, "errors": [],
    }
    checks: dict[str, object] = result["checks"]  # type: ignore[assignment]
    errors: list[str] = result["errors"]  # type: ignore[assignment]

    from dreamav.elevation import is_admin
    from dreamav.guard.bruteforce import BruteForceConfig, BruteForceMonitor
    from dreamav.guard.lateral import LateralEvent, LateralMonitor
    from dreamav.network import wfp

    checks["admin"] = is_admin()
    if not checks["admin"]:
        errors.append("需要管理员权限（防火墙规则）")
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        return 1

    created: list[str] = []
    try:
        # 1) 暴破：6 次失败登录（阈值 5）→ 检测 + 真实封禁规则
        def blocker(ip: str):
            reply = wfp.block(remote_address=ip, direction="Inbound",
                              name=f"ProbeBrute-{ip}")
            if reply.get("ok"):
                created.append(str((reply.get("rule") or {}).get("DisplayName") or ""))
            return reply

        def unblocker(ip: str):
            for name in list(created):
                if name:
                    return wfp.unblock(name)
            return {"ok": False, "error": "没有记录规则名"}

        detections: list[dict] = []
        monitor = BruteForceMonitor(
            BruteForceConfig(enabled=True, threshold=5, window_s=300, block_s=60,
                             include_local=True),
            on_event=detections.append,
            source=FakeBruteSource(6),
            blocker=blocker, unblocker=unblocker)
        poll = monitor.poll()
        checks["bruteforce_poll"] = poll
        checks["bruteforce_detections"] = detections
        checks["bruteforce_status"] = monitor.status()
        rules = wfp.list_rules()
        names = [str(item.get("DisplayName") or "") for item in (rules.get("rules") or [])]
        checks["firewall_rules"] = names
        if not detections:
            errors.append("暴破未产生检测")
        elif not any(TEST_IP in name for name in names):
            errors.append("没有创建对应的防火墙封禁规则")
        else:
            checks["blocked_rule"] = next(name for name in names if TEST_IP in name)

        time.sleep(0.2)
        if created:
            cleanup = wfp.unblock(created[0])
            checks["unblock"] = cleanup
            names_after = [
                str(item.get("DisplayName") or "")
                for item in (wfp.list_rules().get("rules") or [])]
            checks["firewall_rules_after"] = names_after
            if not cleanup.get("ok"):
                errors.append("解封失败")
            elif any(TEST_IP in name for name in names_after):
                errors.append("解封后规则仍然存在")

        # 2) 横向：远程管理共享访问 + 服务安装（ImagePath 在用户目录）
        lateral_events: list[dict] = []
        lateral = LateralMonitor({"enabled": True, "block": False},
                                 on_event=lateral_events.append)
        now = time.time()
        share = LateralEvent(event_id=5140, log="Security", timestamp=now, record_id=1,
                             ip=TEST_IP, user="alice", share="C$")
        service = LateralEvent(event_id=7045, log="System", timestamp=now + 1,
                              record_id=2, user="alice", service="evilprobe",
                              image=r"C:\Users\alice\AppData\Local\Temp\evil.sys")
        lateral.handle_event(share)
        lateral.handle_event(service)
        checks["lateral_events"] = lateral_events
        checks["lateral_status"] = lateral.status()
        rule_ids = {item.get("rule") for item in lateral_events}
        if "lateral.remote_service_install" not in rule_ids:
            errors.append("横向关联未产生 remote_service_install")
        if "lateral.service_userdir" not in rule_ids:
            errors.append("横向规则未标记用户可写 ImagePath")
        result["ok"] = not errors
        return 0 if result["ok"] else 1
    finally:
        for name in created:
            if name:
                try:
                    wfp.unblock(name)
                except Exception:  # noqa: BLE001
                    pass
        result["finished_at"] = datetime.now().astimezone().isoformat()
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"ok": result["ok"], "errors": errors, "out": str(out_path)},
                         ensure_ascii=False))


if __name__ == "__main__":
    raise SystemExit(main())
