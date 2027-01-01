"""威胁溯源样本演练：无害演示样本 → 真实 Guard 规则/阻断 → 时间线 → 攻击链还原。

流程：
1. 用 .NET Framework 自带 csc 编译 ``samples/attack_chain/veyra-worker.cs``（源文件
   本身就是全部内容，编译产物只有 8KB 且全部行为无害：写两个文本文件、拉起只
   Start-Sleep 的 PowerShell、echo 一行 vssadmin 文本、让同名休眠桩命中卷影删除
   规则、对自己拉起的休眠桩做 4 字节跨进程写入，不会删除卷影、不会执行注入代码）。
2. 在 ``data/demo/attack_chain/runtime`` 下启动一个隔离配置的 Guard（protect 模式、
   sensitive_action=block、behavior_action=terminate、仅监控演示沙箱目录与进程），
   演示日志写到 ``runtime/guard.jsonl``，不污染用户的真实守护规则与日志。
3. 像资源管理器双击一样由 explorer.exe 拉起样本，让 Guard 用真实轮询/规则/关联
   引擎依次产出：放行 → 文件隔离 → 编码 PowerShell 告警 → cmd 敏感命令阻断 →
   vssadmin 卷影删除阻断 → ETW-TI 注入关联检出并终止样本。
   * 本机没有内核 ETW-TI 遥测，脚本用样本自报的真实 PID（worker/host）把
     remote_alloc / remote_write / remote_thread_context 三条遥测送入 Guard
     关联引擎（alloc 静默预热，其余走 guard._on_threat_intel），后续判定、审计与
     终止动作全部由 Guard 真实执行。
   * Guard 的 R3 文件事件不含写入者，脚本按“沙箱内只有该样本写入”的已知条件为
     演示文件事件补全 writer PID/祖先，仅用于演练展示。
4. 事件实时写入 ``data/events/timeline.sqlite3``（来源 guard），随后用
   ``trace.build_traces`` 找到本次样本案件、打印攻击链并导出 JSON/CSV/HTML 报告。

用法（项目根目录）::

    .\\.venv\\Scripts\\python.exe tools\\attack_chain_demo.py
    .\\.venv\\Scripts\\python.exe tools\\attack_chain_demo.py --no-export
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.guard import Guard  # noqa: E402
from dreamav.guard.rules import RuleSet  # noqa: E402
from dreamav.gui_web.timeline import TimelineStore  # noqa: E402
from dreamav.gui_web.trace import build_traces, export_trace  # noqa: E402
from dreamav.scan.verdict import ScanResult, Verdict  # noqa: E402

SAMPLE_DIR = ROOT / "samples" / "attack_chain"
SAMPLE_SRC = SAMPLE_DIR / "veyra-worker.cs"
BIN_DIR = SAMPLE_DIR / "bin"
WORKER_EXE = BIN_DIR / "veyra-worker.exe"
DEMO_DIR = ROOT / "data" / "demo" / "attack_chain"
RUNTIME_DIR = DEMO_DIR / "runtime"
SANDBOX_DIR = DEMO_DIR / "sandbox"
REPORT_DIR = ROOT / "data" / "reports" / "traces"
EVENTS_SNAPSHOT = REPORT_DIR / "attack_chain_demo_events.jsonl"
TIMELINE_DB = ROOT / "data" / "events" / "timeline.sqlite3"
CSC_CANDIDATES = (
    Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"),
    Path(r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"),
)

WORKER_NAME = "veyra-worker.exe"
STUB_NAMES = ("vssadmin.exe", "payload-host.exe")
DEMO_MARKERS = ("attack_chain", "veyra-worker", "payload-host", "stage_2.bin")


class _CleanDemoEngine:
    """演示专用“干净”扫描桩：不调用真实引擎，避免把演示样本判成其它威胁。"""

    @staticmethod
    def _result(path: str, data: bytes) -> ScanResult:
        return ScanResult(str(path), hashlib.sha256(data).hexdigest(), len(data),
                          Verdict.CLEAN, 0.0, cached=False)

    def scan_file(self, path: str) -> ScanResult:
        data = Path(path).read_bytes()
        return self._result(str(path), data)

    def scan_bytes(self, data: bytes, label: str = "", detached: bool = False) -> ScanResult:
        return self._result(label, bytes(data or b""))


def _find_csc() -> Path:
    for candidate in CSC_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise RuntimeError("未找到 .NET Framework csc.exe，无法编译演示样本")


def compile_sample(force: bool = False) -> None:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    source_mtime = SAMPLE_SRC.stat().st_mtime
    if force or not WORKER_EXE.is_file() or WORKER_EXE.stat().st_mtime < source_mtime:
        csc = _find_csc()
        subprocess.run(
            [str(csc), "/nologo", "/optimize+", "/target:exe",
             f"/out:{WORKER_EXE}", str(SAMPLE_SRC)],
            check=True, capture_output=True, text=True, timeout=60,
        )
    for stub in STUB_NAMES:
        target = BIN_DIR / stub
        if (force or not target.is_file()
                or target.stat().st_size != WORKER_EXE.stat().st_size
                or target.stat().st_mtime < WORKER_EXE.stat().st_mtime):
            shutil.copyfile(WORKER_EXE, target)


def prepare_environment(*, reset_rules: bool = True) -> RuleSet:
    for directory in (RUNTIME_DIR, SANDBOX_DIR):
        directory.mkdir(parents=True, exist_ok=True)
    for item in list(SANDBOX_DIR.iterdir()):
        if item.is_file():
            try:
                item.unlink()
            except OSError:
                pass
    rules_path = RUNTIME_DIR / "rules.json"
    if reset_rules and rules_path.exists():
        rules_path.unlink()
    rules = RuleSet(rules_path, ROOT, RUNTIME_DIR)
    if not rules.snapshot[1].rules or reset_rules:
        added, error = rules.add_rule(
            "演练样本放行（攻击链起点）", "process", str(WORKER_EXE), "allow",
            severity="info", layer="silent",
            note="仅放行 samples/attack_chain/bin/veyra-worker.exe 演示样本",
        )
        if added is None:
            raise RuntimeError(f"添加演练放行规则失败：{error}")
        added, error = rules.add_rule(
            "演练样本隔离落地文件", "file", str(SANDBOX_DIR / "*.bin"), "quarantine",
            severity="critical", layer="silent",
            note="仅隔离 data/demo/attack_chain/sandbox 下的演练落地文件",
        )
        if added is None:
            raise RuntimeError(f"添加演练隔离规则失败：{error}")
    return rules


def _guard_settings() -> dict:
    return {
        "mode": "protect",
        "dirs": [str(SANDBOX_DIR)],
        "file": True,
        "autostart": False,
        "process": True,
        "include_system_processes": True,
        "registry": False,
        "services": False,
        "tasks": False,
        "browser": False,
        "self_protection": False,
        "self_ppl": False,
        "r0_block": False,
        "r0_registry_block": False,
        "hardening": "off",
        "hardening_enabled": False,
        "baseline_scan": False,
        "behavior_rules": True,
        "behavior_action": "terminate",
        "sensitive_action": "block",
        "smart_hidden": False,
        "ask": False,
        "etw_process": "off",
        "etw_ti": "off",
        "decoys": False,
        "ransomware_burst": False,
        "process_interval": 0.3,
        "audit_mode": "all",
    }


def _cleanup_demo_processes() -> None:
    try:
        import psutil
    except Exception:  # noqa: BLE001
        return
    prefix = str(BIN_DIR).lower().rstrip("\\") + "\\"
    for proc in psutil.process_iter(["pid", "exe"]):
        try:
            exe = (proc.info.get("exe") or "").lower()
        except Exception:  # noqa: BLE001
            continue
        if exe.startswith(prefix):
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass


def _remove_previous_demo_events() -> int:
    """删除时间线里由本演练写入的旧事件，避免重复演练叠加成多个案件。

    同时按快照指纹与演示专属特征（样本路径 / 进程名 / 父进程 meta）匹配，兼容
    旧版本快照或上一次中途失败遗留的记录；不会触碰其它来源的时间线事件。
    """
    if not TIMELINE_DB.is_file():
        return 0
    fingerprints: list[str] = []
    if EVENTS_SNAPSHOT.is_file():
        try:
            with EVENTS_SNAPSHOT.open("r", encoding="utf-8") as handle:
                for line in handle:
                    try:
                        item = json.loads(line)
                    except Exception:  # noqa: BLE001
                        continue
                    fp = str(item.get("fingerprint") or "").strip()
                    if fp:
                        fingerprints.append(fp)
        except OSError:
            fingerprints = []
    connection = sqlite3.connect(str(TIMELINE_DB))
    try:
        removed = 0
        with connection:
            for start in range(0, len(fingerprints), 400):
                chunk = fingerprints[start:start + 400]
                marks = ",".join("?" for _ in chunk)
                removed += connection.execute(
                    f"DELETE FROM events WHERE fingerprint IN ({marks})", chunk).rowcount
            removed += connection.execute(
                "DELETE FROM events WHERE "
                "lower(COALESCE(path,'')) LIKE '%attack_chain%' "
                "OR lower(COALESCE(process_path,'')) LIKE '%attack_chain%' "
                "OR lower(COALESCE(meta,'')) LIKE '%attack_chain%' "
                "OR lower(COALESCE(meta,'')) LIKE '%veyra-worker%' "
                "OR process IN ('veyra-worker.exe','payload-host.exe')"
            ).rowcount
        return removed
    finally:
        connection.close()


def _iso_time(create_time: float) -> str:
    return datetime.fromtimestamp(create_time).astimezone().isoformat(timespec="microseconds")


def _event_blob(event: dict) -> str:
    parts = [str(event.get(key) or "") for key in (
        "path", "command", "detail", "name", "process", "parent",
        "calling_process", "target_process", "correlation", "rule")]
    for item in event.get("ancestry") or []:
        if isinstance(item, dict):
            parts.extend([str(item.get("name") or ""), str(item.get("path") or "")])
    return " ".join(parts).lower()


def _is_clean_scan_noise(event: dict) -> bool:
    return (
        str(event.get("kind") or "").lower() == "process"
        and str(event.get("action") or "").lower() == "observed"
        and not event.get("rule")
        and str(event.get("verdict") or "").lower() == "clean"
        and not event.get("correlation")
    )


def _find_demo_trace(traces: list[dict]) -> dict | None:
    candidates = []
    for trace in traces:
        blob = json.dumps({
            "title": trace.get("title"), "path": trace.get("path"),
            "nodes": [
                {key: node.get(key) for key in ("process", "process_path", "target",
                                                "command", "detail", "rule_id")}
                for node in trace.get("nodes") or []
            ],
        }, ensure_ascii=False).lower()
        if WORKER_NAME in blob and "stage_2.bin" in blob:
            candidates.append(trace)
    if not candidates:
        return None
    candidates.sort(key=lambda item: (
        int((item.get("stats") or {}).get("nodes") or 0),
        int((item.get("stats") or {}).get("blocked") or 0),
        float(item.get("last_ts") or 0),
    ), reverse=True)
    return candidates[0]


def run_demo(*, timeout: float = 45.0, verbose: bool = True) -> dict:
    compile_sample()
    rules = prepare_environment()
    removed = _remove_previous_demo_events()
    if verbose and removed:
        print(f"已清理上次演练写入时间线的 {removed} 条旧事件")

    demo_log = RUNTIME_DIR / "guard.jsonl"
    if demo_log.exists():
        demo_log.unlink()
    if EVENTS_SNAPSHOT.exists():
        EVENTS_SNAPSHOT.unlink()
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    _cleanup_demo_processes()
    store = TimelineStore(TIMELINE_DB)
    guard = Guard(
        _guard_settings(),
        engine_factory=lambda: _CleanDemoEngine(),
        log_path=demo_log,
        data_dir=RUNTIME_DIR,
        rules=rules,
    )
    started = guard.start()
    if not started.get("ok"):
        raise RuntimeError(f"Guard 启动失败：{started.get('error')}")
    time.sleep(0.8)

    state: dict = {
        "seen": set(),
        "collected": [],        # 已写入时间线的事件（已补全演示归因）
        "worker_pid": None,
        "worker_ctx": {},
        "demo_pids": set(),
        "injection_sent": False,
        "injection_at": 0.0,
        "probe": {},
        "fired": [],
        "pending_files": [],
    }
    probe_path = SANDBOX_DIR / "inject_probe.txt"
    explorer = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "explorer.exe"

    def emit(payload: dict) -> None:
        kind = str(payload.get("kind") or "").lower()
        action = str(payload.get("action") or "").lower()
        added = store.sync_guard([payload])
        if added:
            state["collected"].append(payload)
            if verbose:
                print(f"  + {kind:8s} {action:11s} pid={payload.get('pid')} "
                      f"{(payload.get('rule') or payload.get('correlation') or '')} "
                      f"{(payload.get('path') or payload.get('target_process') or '')[:72]}")

    def attribute_sandbox_file(payload: dict) -> dict:
        """Guard R3 文件事件没有写入者字段；演练沙箱只有本样本写入，按已知条件补全。"""
        payload.update(
            pid=state["worker_pid"], name=WORKER_NAME, process=WORKER_NAME,
            process_path=str(WORKER_EXE),
            **state["worker_ctx"],
        )
        payload["attribution"] = "demo-runner:sandbox-single-writer"
        payload["telemetry_source"] = "demo-runner"
        return payload

    def flush_pending_files() -> None:
        pending = state["pending_files"]
        if not pending or not state["worker_pid"]:
            return
        state["pending_files"] = []
        for item in pending:
            emit(attribute_sandbox_file(item))

    def handle_event(event: dict) -> None:
        if id(event) in state["seen"]:
            return
        state["seen"].add(id(event))
        kind = str(event.get("kind") or "").lower()
        action = str(event.get("action") or "").lower()
        if kind in ("system", "prompt"):
            return
        if _is_clean_scan_noise(event):
            return
        blob = _event_blob(event)
        path_low = str(event.get("path") or "").lower()
        pid = event.get("pid") if isinstance(event.get("pid"), int) else None
        is_worker_start = (
            kind == "process" and action == "allowed" and WORKER_NAME in
            (path_low + " " + str(event.get("name") or "").lower()) and pid
        )
        if is_worker_start and state["worker_pid"] is None:
            state["worker_pid"] = pid
            state["worker_ctx"] = {
                key: event.get(key) for key in ("ancestry", "parent", "parent_pid", "ppid")
                if event.get(key) not in (None, "", [])
            }
            state["demo_pids"].add(pid)
            # 文件隔离事件可能早于样本进程创建事件到达：此时先缓存，等拿到
            # 样本 PID 后补全写入者归因，避免文件节点与攻击链断成两个案件。
            flush_pending_files()
        matched = any(marker in blob for marker in DEMO_MARKERS)
        if not matched:
            matched = bool(
                (pid and pid in state["demo_pids"])
                or (event.get("parent_pid") and event["parent_pid"] in state["demo_pids"])
                or (event.get("target_pid") and event["target_pid"] in state["demo_pids"])
            )
        if not matched:
            return
        if kind == "process" and pid and pid > 4:
            state["demo_pids"].add(pid)
        payload = dict(event)
        # 遥测来源标注：注入阶段由演练脚本按样本真实 PID 自报（无内核 ETW-TI 时），
        # 时间线与界面据此显示「样本自报（演示）」，不与真实内核遥测混淆。
        if (str(payload.get("correlation") or "").startswith("corr.injection")
                or str(event.get("source") or "").lower() == "etw-ti"):
            payload["telemetry_source"] = "sample-self-report"
        if kind == "file" and str(SANDBOX_DIR).lower() in path_low:
            if not state["worker_pid"]:
                state["pending_files"].append(payload)
                return
            payload = attribute_sandbox_file(payload)
        emit(payload)

    def drain() -> None:
        for event in guard.events(1000):
            handle_event(event)

    def send_injection_telemetry() -> bool:
        import psutil

        try:
            raw = probe_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        probe: dict = {}
        for line in raw.splitlines():
            if "=" in line:
                key, _, value = line.partition("=")
                probe[key.strip()] = value.strip()
        state["probe"] = probe
        try:
            worker_pid = int(probe.get("worker_pid") or 0)
            host_pid = int(probe.get("host_pid") or 0)
        except ValueError:
            return False
        if state["worker_pid"] and worker_pid != state["worker_pid"]:
            return False
        try:
            worker = psutil.Process(worker_pid)
            host = psutil.Process(host_pid)
            worker_ct = _iso_time(worker.create_time())
            host_ct = _iso_time(host.create_time())
        except Exception as exc:  # noqa: BLE001
            if verbose:
                print(f"注入目标进程不可用：{exc}")
            return False
        # 等卷影删除桩的「已阻止」先落库，保证时间线顺序稳定且链路完整。
        vssadmin_blocked = any(
            "vssadmin.exe" in str(item.get("path") or "").lower()
            and str(item.get("action") or "") == "blocked"
            for item in state["collected"]
        )
        if not vssadmin_blocked:
            return False
        # 攻击链起点的「放行」规则只用于生成进程创建节点；样本进入注入阶段后
        # 撤销该放行规则，Guard 才能按 behavior_action=terminate 真实结束调用方。
        removed_allow = None
        for rule in list(rules.snapshot[1].rules):
            if (rule.target == "process" and rule.action == "allow"
                    and str(rule.pattern).lower() == str(WORKER_EXE).lower()):
                ok, error = rules.remove_rule(rule.id)
                if not ok and verbose:
                    print(f"移除放行规则失败：{error}")
                removed_allow = rule.id
        if verbose and removed_allow:
            print(f"已撤销演练放行规则 {removed_allow}，交由 Guard 关联处置")
        state["demo_pids"].update({worker_pid, host_pid})
        common = {
            "calling_pid": worker_pid, "target_pid": host_pid,
            "calling_process": WORKER_NAME, "target_process": "payload-host.exe",
            "calling_create_time": worker_ct, "target_create_time": host_ct,
            "severity": "high", "score": 86.0,
        }
        # alloc 作为静默预热直接进关联器，避免为准备阶段单独刷一条告警。
        guard._correlator.observe_ti({**common, "operation": "remote_alloc",
                                      "event_id": "demo-ti-alloc", "note": "远程分配内存"})
        # write 命中 corr.injection_stage（分配+写入，已检出）；
        # context 命中 corr.injection_chain（执行链，Guard 按策略终止调用方）。
        guard._on_threat_intel({**common, "operation": "remote_write",
                                "event_id": "demo-ti-write", "note": "写入远程内存",
                                "severity": "high", "score": 86.0})
        guard._on_threat_intel({**common, "operation": "remote_thread_context",
                                "event_id": "demo-ti-context", "note": "修改远程线程上下文",
                                "severity": "critical", "score": 94.0})
        state["injection_sent"] = True
        state["injection_at"] = time.time()
        state["fired"].append("corr.injection_stage")
        state["fired"].append("corr.injection_chain")
        if verbose:
            print(f"已向 Guard 关联引擎送入注入遥测：worker={worker_pid} host={host_pid}")
        return True

    try:
        # 与资源管理器双击一致：由 explorer.exe 拉起样本，形成「进程创建」根节点。
        subprocess.Popen([str(explorer), str(WORKER_EXE)])
        deadline = time.time() + timeout
        fallback_at = time.time() + 6.0
        while time.time() < deadline:
            drain()
            if state["worker_pid"] is None and time.time() > fallback_at:
                # explorer 未能拉起时退回到直接执行，保证演练可完成。
                if verbose:
                    print("explorer 未拉起样本，改为直接启动样本")
                subprocess.Popen([str(WORKER_EXE)], cwd=str(BIN_DIR))
                fallback_at = time.time() + 3600
            if not state["injection_sent"] and probe_path.is_file():
                time.sleep(0.2)
                drain()
                send_injection_telemetry()
            if state["injection_sent"]:
                # 等 Guard 终止样本并写完相关审计事件
                if time.time() - state["injection_at"] >= 3.0:
                    drain()
                    break
            time.sleep(0.15)
        drain()
    finally:
        try:
            guard.stop()
        except Exception:  # noqa: BLE001
            pass
        drain()
        _cleanup_demo_processes()

    # 保存演练事件快照（带时间线指纹，供下次演练清理旧事件与离线复现）。
    snapshots = []
    for payload in state["collected"]:
        row = dict(payload)
        row["source"] = "guard"  # 与 TimelineStore.sync_guard 一致，保证指纹可回查
        prepared = TimelineStore._prepare(row)
        snapshots.append({"fingerprint": prepared["fingerprint"], "event": payload})
    with EVENTS_SNAPSHOT.open("w", encoding="utf-8") as handle:
        for item in snapshots:
            handle.write(json.dumps(item, ensure_ascii=False, default=str) + "\n")

    events = store.recent(limit=4000)
    traces = build_traces(events)
    trace = _find_demo_trace(traces)
    return {
        "ok": trace is not None,
        "trace": trace,
        "events": state["collected"],
        "snapshot": str(EVENTS_SNAPSHOT),
        "log": str(demo_log),
        "probe": state["probe"],
        "worker_pid": state["worker_pid"],
        "demo_pids": sorted(state["demo_pids"]),
    }


def _print_trace(trace: dict) -> None:
    print("\n=== 样本攻击链还原结果 ===")
    print(f"案件 ID：{trace['id']}  #{trace['seq']}  {trace['title']}")
    print(f"分类：{trace['category']} · {trace['severity_label']} · "
          f"最终裁决：{trace['decision_label']} · {trace['summary']}")
    print(f"统计：{trace['stats']}")
    print("时间线：")
    for index, node in enumerate(trace.get("nodes") or [], start=1):
        target = str(node.get("target") or "").replace("\n", " ")
        if len(target) > 86:
            target = target[:86] + "…"
        command = str(node.get("command") or "").replace("\n", " ")
        print(f"  {index}. {node.get('time_hms')} [{node.get('action_type')}] "
              f"{node.get('process')} → {target} | {node.get('decision_label')}"
              f" | rule={node.get('rule_id') or node.get('correlation') or '-'}")
        if command and node.get("action_type") in ("子进程创建", "命令行执行", "卷影删除"):
            print(f"       命令: {command[:120]}")
    print(f"连边：{[(e['from'], e['to']) for e in trace.get('edges') or []]}")


def main() -> int:
    parser = argparse.ArgumentParser(description="DreamAV 威胁溯源：无害演示样本攻击链还原")
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--no-export", action="store_true")
    args = parser.parse_args()

    result = run_demo(timeout=args.timeout)
    trace = result.get("trace")
    if not trace:
        print("未找到演练样本对应的威胁溯源案件，请检查 Guard 日志：", result.get("log"))
        return 2
    _print_trace(trace)
    if not args.no_export:
        for fmt in ("json", "csv", "html", "svg", "png"):
            exported = export_trace(trace, fmt, out_dir=REPORT_DIR)
            print(f"导出 {fmt}: {exported.get('ok')} {exported.get('path')}")
    print(f"TRACE_ID={trace['id']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())