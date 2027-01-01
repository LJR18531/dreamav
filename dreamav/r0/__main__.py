"""CLI: python -m dreamav.r0 ... (does not install or start the driver)."""
from __future__ import annotations

import argparse
import json
import sys
import time

from ..config import DATA_DIR, PROJECT_ROOT
from ..guard.rules import RuleSet
from ..trust.store import TrustStore
from . import bridge
from .client import R0Client, R0Error, open_control, probe
from .file_broker import FileScanBroker, default_engine
from .filter_client import FilterClient, FilterError, probe_filter


def _print(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))


def _rules() -> RuleSet:
    return RuleSet(DATA_DIR / "guard" / "rules.json", PROJECT_ROOT, DATA_DIR)


def _collect_file_events(client, *, limit: int, timeout: float, duration: float,
                         emit=None) -> dict:
    """Collect filter events with bounded waits.

    * ``limit``: stop after this many events;
    * ``timeout``: idle wait per read; when no event arrives and no total
      ``duration`` is set, return what was collected instead of blocking;
    * ``duration``: total collection window in seconds (0 = unbounded);
    * ``emit``: called for every event as it arrives (for line streaming).
    """
    limit = max(0, int(limit))
    timeout = max(0.05, float(timeout))
    deadline = time.monotonic() + duration if duration and duration > 0 else None
    items: list[dict] = []
    while len(items) < limit:
        wait = timeout
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            wait = min(wait, remaining)
        try:
            event = client.read_event(timeout=wait)
        except TimeoutError:
            if deadline is None or time.monotonic() >= deadline:
                break
            continue
        items.append(event)
        if emit is not None:
            emit(event)
    return {"ok": True, "count": len(items), "events": items,
            "timed_out": len(items) < limit, "limit": limit,
            "duration": max(0.0, float(duration)), "timeout": timeout}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m dreamav.r0",
                                     description="DreamAV R0 control-device client (no auto-load)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("probe", help="检查设备是否可打开")
    sub.add_parser("status", help="读取驱动状态")
    sub.add_parser("version", help="读取协议/驱动版本")
    sub.add_parser("protection-status", help="读取进程和线程句柄防护状态")
    add_protected = sub.add_parser("add-protected-process", help="将运行中的进程加入句柄保护名单")
    add_protected.add_argument("pid", type=int)
    sub.add_parser("clear-protected-processes", help="清空句柄保护名单")
    protection_mode = sub.add_parser("protection-mode", help="显式启停句柄防护")
    protection_mode.add_argument("mode", choices=("disabled", "enabled"))
    sub.add_parser("image-audit-status", help="读取内核映像审计状态和丢弃计数")
    images = sub.add_parser("image-events", help="读取并移除内核映像审计事件")
    images.add_argument("--limit", type=int, default=64)
    sub.add_parser("thread-audit-status", help="读取线程创建/退出审计状态")
    threads = sub.add_parser("thread-events", help="读取并移除线程创建/退出审计事件")
    threads.add_argument("--limit", type=int, default=64)
    sub.add_parser("handle-audit-status", help="读取内核句柄权限剥离审计环状态")
    handles = sub.add_parser("handle-events", help="读取并移除句柄权限剥离审计事件")
    handles.add_argument("--limit", type=int, default=64)
    sub.add_parser("clear-handle-events", help="清空句柄权限剥离审计环")
    sub.add_parser("thread-guard-status", help="读取远程线程防护状态")
    thread_guard = sub.add_parser("thread-guard", help="显式启停远程线程防护（剥离跨进程 CREATE_THREAD）")
    thread_guard.add_argument("mode", choices=("disabled", "enabled"))
    sub.add_parser("memory-guard-status", help="读取内核内存写入防护状态")
    memory_guard = sub.add_parser("memory-guard",
                                  help="显式启停内核内存写入防护（监控/阻止跨进程 VM_WRITE+VM_OPERATION）")
    memory_guard.add_argument("mode", choices=("disabled", "monitor", "block"))

    sync = sub.add_parser("sync", help="同步 R3 规则到驱动（监测/阻止由 mode 决定）")
    sync.add_argument("--mode", choices=("monitor", "block"), default=None)
    sync.add_argument("--replace", action="store_true", help="先清空驱动中的现有键/进程规则")
    sync.add_argument("--processes", action="store_true", help="同步 terminate 进程规则")
    sync.add_argument("--no-allow-self", action="store_true",
                      help="不把当前 DreamAV 进程加入驱动 allow-list")

    add_key = sub.add_parser("add-key", help="手动添加注册表保护键")
    add_key.add_argument("key")
    add_key.add_argument("--exact", action="store_true", help="只精确匹配该键，不含子键")

    add_process = sub.add_parser("add-process", help="手动添加精确镜像阻止规则")
    add_process.add_argument("path")

    set_mode = sub.add_parser("set-mode", help="切换 monitor/block")
    set_mode.add_argument("mode", choices=("monitor", "block"))

    events = sub.add_parser("events", help="读取并清空事件队列")
    events.add_argument("--limit", type=int, default=256)

    sub.add_parser("clear-events", help="清空事件队列")
    sub.add_parser("filter-probe", help="检查文件微过滤器端口是否可连接")
    sub.add_parser("filter-status", help="读取文件过滤器状态与事件计数")
    file_events = sub.add_parser("file-events", help="读取文件过滤器原始事件（不扫描）")
    file_events.add_argument("--limit", type=int, default=20)
    file_events.add_argument("--duration", type=float, default=0.0,
                             help="总等待秒数；0=空闲超时即返回")
    file_events.add_argument("--timeout", type=float, default=2.0,
                             help="单次等待事件秒数（空闲超时，默认 2 秒）")
    file_events.add_argument("--json", action="store_true",
                             help="收到事件立即输出一行 JSON")
    file_broker = sub.add_parser("file-broker", help="读取文件过滤器事件并用引擎扫描")
    file_broker.add_argument("--duration", type=float, default=0.0,
                             help="运行秒数；0=按 Ctrl+C 停止")
    file_broker.add_argument("--include-system", action="store_true",
                             help="也扫描 System32 等系统目录（噪声大）")
    file_broker.add_argument("--gate", action="store_true",
                             help="启用 PreCreate 执行门；恶意才拒绝，超时默认放行")
    file_broker.add_argument("--fail-closed", action="store_true",
                             help="引擎/端口超时时拒绝执行（默认 fail-open）")
    file_broker.add_argument("--json", action="store_true", help="每个扫描结果输出 JSON 行")
    file_broker.add_argument("--deny-all", default="", metavar="PATH",
                             help="定向拒绝自检：只拒绝该精确路径的执行门控（需 --gate，fail-open）")
    backup_broker = sub.add_parser("backup-broker", help="勒索写前备份 broker（连接 DreamAVFilterBackupPort）")
    backup_broker.add_argument("--backup-dir", default="",
                               help="备份目录；默认 %%LOCALAPPDATA%%\\DreamAV\\RansomBackups")
    backup_broker.add_argument("--duration", type=float, default=0.0,
                               help="运行秒数；0=按 Ctrl+C 停止")
    backup_broker.add_argument("--block-on-failure", action="store_true",
                               help="备份失败时阻断写入（默认 fail-open 放行）")
    backup_broker.add_argument("--max-file-mb", type=int, default=16,
                               help="单文件备份上限（MiB，默认 16）")
    backup_broker.add_argument("--max-total-mb", type=int, default=512,
                               help="备份目录总空间上限（MiB，默认 512；超限自动清理最旧备份）")
    backup_broker.add_argument("--retention-days", type=float, default=7.0,
                               help="备份保留天数（默认 7 天，过期自动清理）")
    backup_broker.add_argument("--backup-deletes", action="store_true",
                               help="也为删除操作备份原文件（默认不备份，避免普通删除占用空间）")
    backup_broker.add_argument("--backup-renames", action="store_true",
                               help="也为重命名操作备份原文件（默认不备份）")
    sub.add_parser("trust-list", help="列出信任库 SHA256")
    trust_add = sub.add_parser("trust-add", help="加入信任库（SHA256）")
    trust_add.add_argument("hashes", nargs="+")
    trust_file = sub.add_parser("trust-add-file", help="按文件内容加入信任库")
    trust_file.add_argument("path")
    trust_remove = sub.add_parser("trust-remove", help="从信任库移除 SHA256")
    trust_remove.add_argument("hashes", nargs="+")
    args = parser.parse_args(argv)

    try:
        if args.command == "probe":
            _print(probe())
            return 0
        if args.command == "version":
            with open_control() as client:
                _print({**client.version(), "read_only": client.read_only})
            return 0
        if args.command == "status":
            _print(bridge.status())
            return 0
        if args.command == "protection-status":
            with open_control() as client:
                _print({**client.protection_status(), "read_only": client.read_only})
            return 0
        if args.command == "add-protected-process":
            with R0Client() as client:
                client.add_protected_process(args.pid)
            _print({"ok": True, "pid": args.pid})
            return 0
        if args.command == "clear-protected-processes":
            with R0Client() as client:
                client.clear_protected_processes()
            _print({"ok": True})
            return 0
        if args.command == "protection-mode":
            with R0Client() as client:
                client.set_protection_mode(args.mode)
            _print({"ok": True, "mode": args.mode})
            return 0
        if args.command == "image-audit-status":
            with open_control() as client:
                _print({**client.image_audit_status(), "read_only": client.read_only})
            return 0
        if args.command == "image-events":
            with R0Client() as client:
                _print(client.drain_image_events(args.limit))
            return 0
        if args.command == "thread-audit-status":
            with open_control() as client:
                _print({**client.thread_audit_status(), "read_only": client.read_only})
            return 0
        if args.command == "thread-events":
            with R0Client() as client:
                _print(client.drain_thread_events(args.limit))
            return 0
        if args.command == "handle-audit-status":
            with open_control() as client:
                _print({**client.handle_audit_status(), "read_only": client.read_only})
            return 0
        if args.command == "handle-events":
            with R0Client() as client:
                _print(client.drain_handle_events(args.limit))
            return 0
        if args.command == "clear-handle-events":
            with R0Client() as client:
                client.clear_handle_events()
            _print({"ok": True})
            return 0
        if args.command == "thread-guard-status":
            with open_control() as client:
                _print({**client.thread_guard_status(), "read_only": client.read_only})
            return 0
        if args.command == "thread-guard":
            with R0Client() as client:
                result = client.set_thread_guard(args.mode == "enabled")
            _print(result)
            return 0 if result.get("ok") else 1
        if args.command == "memory-guard-status":
            with open_control() as client:
                _print({**client.memory_guard_status(), "read_only": client.read_only})
            return 0
        if args.command == "memory-guard":
            with R0Client() as client:
                result = client.set_memory_guard(args.mode)
            _print(result)
            return 0 if result.get("ok") else 1
        if args.command == "sync":
            rules = _rules()
            result = bridge.sync_registry(rules, replace=args.replace,
                                          allow_self=not args.no_allow_self)
            if result["ok"] and args.processes:
                result["processes"] = bridge.sync_processes(rules, replace=args.replace)
                result["ok"] = result["processes"]["ok"]
            if result["ok"] and args.mode:
                result["apply_mode"] = bridge.apply_mode(args.mode)
                result["ok"] = result["apply_mode"]["ok"]
            _print(result)
            return 0 if result.get("ok") else 1
        if args.command == "add-key":
            with R0Client() as client:
                client.add_key(args.key, subtree=not args.exact)
            _print({"ok": True, "key": args.key})
            return 0
        if args.command == "add-process":
            with R0Client() as client:
                client.add_process(args.path)
            _print({"ok": True, "path": args.path})
            return 0
        if args.command == "set-mode":
            _print(bridge.apply_mode(args.mode))
            return 0
        if args.command == "events":
            with R0Client() as client:
                _print(client.drain_events(args.limit))
            return 0
        if args.command == "clear-events":
            with R0Client() as client:
                client.clear_events()
            _print({"ok": True})
            return 0
        if args.command == "filter-probe":
            _print(probe_filter())
            return 0
        if args.command == "filter-status":
            from .filter_client import filter_status

            status = filter_status()
            status["ok"] = bool(status.get("available"))
            _print(status)
            return 0
        if args.command == "file-events":
            with FilterClient() as client:
                result = _collect_file_events(
                    client, limit=args.limit, timeout=args.timeout,
                    duration=args.duration,
                    emit=(lambda item: print(json.dumps(item, ensure_ascii=False,
                                                       default=str), flush=True))
                    if args.json else None)
            _print(result)
            return 0
        if args.command == "file-broker":
            broker = FileScanBroker(default_engine, include_system=args.include_system,
                                    gate=bool(args.gate),
                                    fail_closed=bool(args.fail_closed),
                                    deny_all=bool(args.deny_all),
                                    deny_all_path=args.deny_all or "",
                                    on_result=(lambda item: print(json.dumps(
                                        item, ensure_ascii=False, default=str)))
                                    if args.json else None)
            started = broker.start()
            _print(started)
            if not started.get("ok"):
                return 1
            try:
                if args.duration and args.duration > 0:
                    time.sleep(args.duration)
                else:
                    while True:
                        time.sleep(1.0)
            except KeyboardInterrupt:
                pass
            stopped = broker.stop()
            _print(stopped)
            return 0 if stopped.get("ok") else 1
        if args.command == "backup-broker":
            import os
            import threading
            from ..guard.ransom_backup import PreWriteBackupBroker
            from .filter_client import BACKUP_PORT, FilterClient
            backup_dir = args.backup_dir or os.path.join(
                os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"),
                "DreamAV", "RansomBackups")
            broker = PreWriteBackupBroker(
                backup_dir, block_on_failure=bool(args.block_on_failure),
                max_file_bytes=max(1, int(args.max_file_mb)) * 1024 * 1024,
                max_total_bytes=max(1, int(args.max_total_mb)) * 1024 * 1024,
                retention_seconds=max(0.0, float(args.retention_days)) * 86400.0,
                backup_operations=(frozenset({"write", "truncate"}) |
                                   ({"delete"} if args.backup_deletes else set()) |
                                   ({"rename"} if args.backup_renames else set())))
            stop = threading.Event()
            if args.duration and args.duration > 0:
                timer = threading.Timer(args.duration, stop.set)
                timer.daemon = True
                timer.start()
            try:
                with FilterClient(BACKUP_PORT) as client:
                    _print({"ok": True, "port": BACKUP_PORT,
                            "backup_dir": str(broker.backup_dir),
                            "block_on_failure": bool(args.block_on_failure),
                            "backup_operations": sorted(broker.backup_operations),
                            "max_total_bytes": broker.max_total_bytes,
                            "retention_seconds": broker.retention_seconds})
                    try:
                        broker.run_forever(client, stop_event=stop, poll_timeout=0.5)
                    except KeyboardInterrupt:
                        pass
            except Exception as exc:  # noqa: BLE001
                _print({"ok": False, "error": f"{type(exc).__name__}: {exc}",
                        "stats": broker.stats})
                return 1
            _print({"ok": True, "stats": broker.stats})
            return 0
        if args.command == "trust-list":
            store = TrustStore()
            _print({"ok": True, **store.describe(), "hashes": sorted(store.hashes)})
            return 0
        if args.command == "trust-add":
            store = TrustStore()
            errors = []
            for digest in args.hashes:
                entry, error = store.add_hash(digest, source="user")
                if entry is None:
                    errors.append(f"{digest}: {error}")
            _print({"ok": not errors, "count": len(store.hashes), "errors": errors})
            return 0 if not errors else 1
        if args.command == "trust-add-file":
            store = TrustStore()
            entry, error = store.add_file(args.path, source="user")
            _print({"ok": entry is not None, "error": error,
                    "entry": entry.to_dict() if entry else None})
            return 0 if entry is not None else 1
        if args.command == "trust-remove":
            store = TrustStore()
            errors = []
            for digest in args.hashes:
                ok, error = store.remove_hash(digest)
                if not ok and error != "条目不存在":
                    errors.append(f"{digest}: {error}")
            _print({"ok": not errors, "count": len(store.hashes), "errors": errors})
            return 0 if not errors else 1
    except (OSError, ValueError, R0Error, FilterError) as exc:
        _print({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
