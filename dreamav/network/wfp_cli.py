from __future__ import annotations

import argparse
import json
import socket
import sys
import threading
import time
from pathlib import Path

from . import wfp_backend
from . import wfp_client as wfp
from .wfp_policy import split_owned


def _rules_file(path: Path) -> list[bytes]:
    values = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(values, list) or not all(isinstance(rule, dict) for rule in values):
        raise ValueError("Rules must be an array of JSON objects.")
    if len(values) > wfp.MAX_RULES:
        raise ValueError(f"At most {wfp.MAX_RULES} rules are allowed.")
    rows = [wfp.pack_rule(**rule) for rule in values]
    if any(wfp.NETWORK_ID_START <= wfp.RULE.unpack(row)[1] < wfp.NETWORK_ID_LIMIT for row in rows):
        raise ValueError("Network control rule IDs are reserved; use network-control to manage them.")
    return rows


def _require_ready(client: wfp.WfpClient) -> dict:
    version = client.version()
    if not version["ready"]:
        raise OSError(f"DreamAVWfp is not ready ({version['engine_status']}).")
    return version


def _loopback_traffic(stop: threading.Event, started: threading.Event, counts: dict[str, int],
                      errors: list[OSError]) -> None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.settimeout(2)
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            while not stop.is_set():
                with socket.create_connection(server.getsockname(), timeout=2) as client:
                    with server.accept()[0] as peer:
                        peer.settimeout(2)
                        client.sendall(b"x")
                        if peer.recv(1) != b"x":
                            raise OSError("Loopback payload was not received.")
                counts["connections"] += 1
                started.set()
                stop.wait(0.002)
    except OSError as exc:
        errors.append(exc)
        started.set()


def _stress(client: wfp.WfpClient, iterations: int) -> dict:
    if not 2 <= iterations <= 10000:
        raise ValueError("--iterations must be between 2 and 10000.")
    before = client.stats()
    generation = before["generation"]
    if before["rule_count"]:
        raise ValueError("Stress testing requires an empty policy on a dedicated VM.")
    frames = ([wfp.pack_rule(1, action="PERMIT")],
              [wfp.pack_rule(2, action="PERMIT"), wfp.pack_rule(3, action="PERMIT", enabled=False)])
    stop, started = threading.Event(), threading.Event()
    counts = {"connections": 0}
    errors: list[OSError] = []
    worker = threading.Thread(target=_loopback_traffic, args=(stop, started, counts, errors))
    begin = time.monotonic()
    worker.start()
    try:
        if not started.wait(5):
            raise OSError("Loopback baseline did not complete.")
        baseline = counts["connections"]
        for index in range(iterations):
            if errors:
                raise errors[0]
            frame = frames[index % len(frames)]
            client.set_rules(frame, generation)
            generation += 1
            current = client.stats()
            ids = [row["rule_id"] for row in current["matches"]]
            if current["generation"] != generation or ids != ([1] if index % 2 == 0 else [2, 3]):
                raise OSError("The rule snapshot did not match the submitted generation.")
        if counts["connections"] == baseline:
            raise OSError("No concurrent loopback connections were observed during updates.")
    finally:
        stop.set()
        worker.join()
        if generation != before["generation"]:
            client.clear_rules(generation)
    if errors:
        raise errors[0]
    after = client.stats()
    if after["generation"] != generation + 1 or after["rule_count"] != 0:
        raise OSError("The diagnostic policy was not cleared or another writer changed it.")
    classified = after["classified"] - before["classified"]
    if classified <= 0:
        raise OSError("No WFP classifications were observed during stress testing.")
    return {"updates": iterations, **counts, "classifications": classified,
            "seconds": round(time.monotonic() - begin, 3), "rule_count": 0}


def register(parser: argparse.ArgumentParser) -> None:
    commands = parser.add_subparsers(dest="wfp_command", required=True)
    commands.add_parser("status")
    commands.add_parser("stats")
    commands.add_parser("clear", help="Clear non-panel callout rules.")
    load = commands.add_parser("set-rules", help="Replace non-panel callout rules from a JSON file.")
    load.add_argument("path", type=Path)
    stress = commands.add_parser("stress", help="Replace an empty policy during loopback TCP traffic.")
    stress.add_argument("--isolated-vm", action="store_true", required=True)
    stress.add_argument("--iterations", type=int, default=10000)
    events = commands.add_parser("events", help="Read DreamAVWfp kernel block telemetry.")
    events.add_argument("--after", type=int, default=0)
    events.add_argument("--max-count", type=int, default=0)
    commands.add_parser("clear-events", help="Clear DreamAVWfp block-event ring.")
    contain = commands.add_parser("contain", help="Immediately contain a process network via WFP lease.")
    contain.add_argument("--pid", type=int, default=0)
    contain.add_argument("--program", default="")
    contain.add_argument("--direction", choices=("both", "outbound", "inbound"), default="both")
    contain.add_argument("--name", default="")
    contain.add_argument("--priority", type=int, default=0x7FFFFFFF)
    contain.add_argument("--ttl", type=int, default=0, help="Lease TTL seconds (0 = until release/process exit).")
    commands.add_parser("leases", help="List active kernel-managed containment leases.")
    commands.add_parser("flow-stats", help="Show TCP flow tracking and lease flow-eviction statistics.")
    commands.add_parser("lockdown-status", help="Show kernel emergency network lockdown state.")
    lockdown = commands.add_parser(
        "lockdown",
        help="Emergency network lockdown: block non-loopback traffic except allowlisted PIDs.")
    lockdown.add_argument("--ttl", type=int, default=0,
                          help="Lockdown TTL seconds (0 = until release).")
    lockdown.add_argument("--pid", type=int, action="append", default=[],
                          help="Allowlisted process PID (repeat up to 8 times).")
    lockdown.add_argument("--name", default="", help="Lockdown label (max 63 chars).")
    commands.add_parser("release-lockdown", help="Release kernel emergency network lockdown.")
    commands.add_parser("egress-guard-status", help="Show kernel egress velocity guard state.")
    guard = commands.add_parser(
        "egress-guard",
        help="Configure kernel egress velocity/diversity guard (monitor or temporary brake).")
    guard.add_argument("--mode", choices=("monitor", "brake", "off"), default="monitor")
    guard.add_argument("--window", type=int, default=10, help="Window seconds (1..60).")
    guard.add_argument("--connections", type=int, default=64,
                       help="Outbound attempt threshold per window (1..4096).")
    guard.add_argument("--targets", type=int, default=12,
                       help="Distinct remote target threshold per window (1..16).")
    guard.add_argument("--cooldown", type=int, default=30,
                       help="Brake cooldown seconds (brake mode 1..3600, monitor 0..3600).")
    guard.add_argument("--pid", type=int, action="append", default=[],
                       help="Allowlisted process PID (repeat up to 32 times).")
    guard.add_argument("--evict", action="store_true",
                       help="Abort the braked PID's established outbound TCP flows.")
    guard.add_argument("--name", default="", help="Guard label (max 63 chars).")
    commands.add_parser("clear-egress-guard", help="Disable and clear kernel egress velocity guard.")
    commands.add_parser("sweep-guard-status", help="Show kernel inbound sweep guard state.")
    sweep = commands.add_parser(
        "sweep-guard",
        help="Configure kernel inbound sweep/port-probe guard (monitor or temporary brake).")
    sweep.add_argument("--mode", choices=("monitor", "brake", "off"), default="monitor")
    sweep.add_argument("--window", type=int, default=10, help="Window seconds (1..60).")
    sweep.add_argument("--connections", type=int, default=64,
                       help="Inbound attempt threshold per source per window (1..4096).")
    sweep.add_argument("--ports", type=int, default=12,
                       help="Distinct local port threshold per source per window (1..16).")
    sweep.add_argument("--cooldown", type=int, default=60,
                       help="Brake cooldown seconds (brake mode 1..3600, monitor 0..3600).")
    sweep.add_argument("--allow-source", action="append", default=[],
                       help="Allowlisted source IPv4/IPv6 address (repeat up to 8 times).")
    sweep.add_argument("--evict", action="store_true",
                       help="Abort the braked source's established inbound TCP flows.")
    sweep.add_argument("--name", default="", help="Guard label (max 63 chars).")
    commands.add_parser("clear-sweep-guard", help="Disable and clear kernel inbound sweep guard.")
    commands.add_parser("port-scan-guard-status", help="Show kernel outbound port-scan guard state.")
    scan = commands.add_parser(
        "port-scan-guard",
        help="Configure kernel outbound port-scan/lateral-sweep guard (monitor or temporary brake).")
    scan.add_argument("--mode", choices=("monitor", "brake", "off"), default="monitor")
    scan.add_argument("--window", type=int, default=10, help="Window seconds (1..60).")
    scan.add_argument("--hosts", type=int, default=8,
                      help="Distinct remote host threshold per PID per window (1..16).")
    scan.add_argument("--ports", type=int, default=16,
                      help="Distinct remote port threshold per PID per window (1..32).")
    scan.add_argument("--cooldown", type=int, default=60,
                      help="Brake cooldown seconds (brake mode 1..3600, monitor 0..3600).")
    scan.add_argument("--pid", type=int, action="append", default=[],
                      help="Allowlisted process PID (repeat up to 16 times).")
    scan.add_argument("--evict", action="store_true",
                      help="Abort the braked PID's established outbound TCP flows.")
    scan.add_argument("--name", default="", help="Guard label (max 63 chars).")
    commands.add_parser("clear-port-scan-guard",
                        help="Disable and clear kernel outbound port-scan guard.")
    release = commands.add_parser("release-lease", help="Release a kernel-managed containment lease.")
    release.add_argument("--id", type=int, required=True)
    renew = commands.add_parser("renew-lease", help="Renew a kernel-managed containment lease.")
    renew.add_argument("--id", type=int, required=True)
    renew.add_argument("--ttl", type=int, required=True)
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    command = args.wfp_command
    try:
        if command == "status":
            result = wfp.driver_status()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result["ready"] else 1
        if command == "events":
            result = wfp_backend.events(args.after, args.max_count)
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "clear-events":
            result = wfp_backend.clear_events()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "contain":
            result = wfp_backend.contain_process(
                args.pid, args.program, args.direction, args.name, args.priority, args.ttl)
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "leases":
            result = wfp_backend.leases()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "flow-stats":
            result = wfp_backend.flow_stats()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "lockdown-status":
            result = wfp_backend.lockdown_status()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "lockdown":
            result = wfp_backend.enable_lockdown(args.ttl, args.pid, args.name)
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "release-lockdown":
            result = wfp_backend.release_lockdown()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "egress-guard-status":
            result = wfp_backend.egress_guard_status()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "egress-guard":
            result = wfp_backend.enable_egress_guard(
                mode=args.mode, window_seconds=args.window,
                connection_threshold=args.connections,
                target_threshold=args.targets, cooldown_seconds=args.cooldown,
                allow_process_ids=args.pid, evict=args.evict, name=args.name)
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "clear-egress-guard":
            result = wfp_backend.release_egress_guard()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "sweep-guard-status":
            result = wfp_backend.sweep_guard_status()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "sweep-guard":
            result = wfp_backend.enable_sweep_guard(
                mode=args.mode, window_seconds=args.window,
                connection_threshold=args.connections,
                port_threshold=args.ports, cooldown_seconds=args.cooldown,
                allow_sources=args.allow_source, evict=args.evict, name=args.name)
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "clear-sweep-guard":
            result = wfp_backend.release_sweep_guard()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "port-scan-guard-status":
            result = wfp_backend.port_scan_guard_status()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "port-scan-guard":
            result = wfp_backend.enable_port_scan_guard(
                mode=args.mode, window_seconds=args.window,
                host_threshold=args.hosts, port_threshold=args.ports,
                cooldown_seconds=args.cooldown, allow_process_ids=args.pid,
                evict=args.evict, name=args.name)
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "clear-port-scan-guard":
            result = wfp_backend.release_port_scan_guard()
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "release-lease":
            result = wfp_backend.release_lease(args.id)
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        if command == "renew-lease":
            result = wfp_backend.renew_lease(args.id, args.ttl)
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get("ok") else 1
        rows = _rules_file(args.path) if command == "set-rules" else None
        with wfp.WfpClient(write=command != "stats") as client:
            if command == "stats":
                result = client.stats()
            elif command == "stress":
                _require_ready(client)
                result = _stress(client, args.iterations)
            else:
                if rows is not None:
                    _require_ready(client)
                generation, existing = client.rules()
                owned, retained = split_owned(existing)
                # Replacing diagnostics retains only panel-owned rows; clear removes
                # diagnostics and leaves the panel policy untouched.
                merged = [*rows, *owned] if rows is not None else owned
                if merged != existing:
                    client.set_rules(merged, generation)
                    generation += 1
                result = {"generation": generation, "rule_count": len(merged),
                          "preserved_network_control": len(owned)}
    except (OSError, ValueError, TypeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m dreamav.network.wfp_cli",
                                     description="Manage the DreamAV WFP callout policy.")
    register(parser)
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
