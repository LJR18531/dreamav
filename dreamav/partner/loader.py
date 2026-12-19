"""DreamAV 合作加载器（Partner Loader）CLI.

Examples::

    python -m dreamav.partner.loader serve --config C:\\ProgramData\\DreamAV\\peers\\peers.json
    python -m dreamav.partner.loader serve --backend mock --config .\\peers.json --self-protect
    python -m dreamav.partner.loader validate-rule rule.json
    python -m dreamav.partner.loader simulate --rule rule.json --event event.json

Only the loader process opens ``\\\\.\\DreamAVKernel``.  Partner products talk
to the loader through the authenticated internal protocol on the named pipe.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any

from ..ipc import protocol as p
from ..onboarding import COMPONENTS as DRIVER_COMPONENTS
from .backend import MockBackend, R0Backend
from .config import DEFAULT_LOG_DIR, DEFAULT_PEERS_PATH, DEFAULT_RULES_DIR, AuthLimiter, PeerRegistry
from .console import install_ignore_console_control_events
from .engine import evaluate_rule, validate_event_context, validate_rule_for_loader
from .pipe_server import WindowsPipeServer
from .rules import RuleStore
from .security import process_sha256
from .server import serve_stream
from .service import LOADER_VERSION, LoaderService
from .wesp_runtime import wesp_os_warning, wesp_platform_summary


def _read_json(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _driver_components(args: argparse.Namespace) -> tuple[str, ...]:
    raw = str(getattr(args, "components", "") or "").strip()
    if not raw:
        return tuple(DRIVER_COMPONENTS)
    items = tuple(dict.fromkeys(part.strip().lower() for part in raw.split(",") if part.strip()))
    unknown = [item for item in items if item not in DRIVER_COMPONENTS]
    if unknown or not items:
        raise ValueError(f"unknown driver components: {', '.join(unknown) or '(empty)'}; "
                         f"valid: {', '.join(DRIVER_COMPONENTS)}")
    return items


def _cmd_validate_rule(args: argparse.Namespace) -> int:
    rule = validate_rule_for_loader(_read_json(args.rule))
    print(json.dumps({"valid": True, "rule_id": rule["id"],
                      "enforcement": rule.get("enforcement", "alert")},
                     ensure_ascii=False, indent=2))
    return 0


def _cmd_simulate(args: argparse.Namespace) -> int:
    rule = validate_rule_for_loader(_read_json(args.rule))
    context = validate_event_context(_read_json(args.event))
    matched = evaluate_rule(rule, context)
    print(json.dumps({"rule_id": rule["id"], "matched": matched}, ensure_ascii=False, indent=2))
    return 0 if matched else 1


def _cmd_load_driver(args: argparse.Namespace) -> int:
    from ..onboarding import install_drivers

    result = install_drivers(_driver_components(args), project_root=args.project_root,
                             trust_test_certificate=True)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 1


def _cmd_shutdown(args: argparse.Namespace) -> int:
    from .client import PartnerClient

    registry = PeerRegistry(args.config)
    peer = registry.get(args.peer_id)
    if peer is None:
        raise ValueError(f"unknown peer: {args.peer_id}")
    if not peer.enabled:
        raise ValueError(f"peer is disabled: {args.peer_id}")
    if not peer.has("system.shutdown"):
        raise p.ProtocolError(
            p.ERR_FORBIDDEN,
            "peer lacks system.shutdown permission",
            details={"required_permission": "system.shutdown"})
    if float(args.timeout) <= 0:
        raise ValueError("--timeout must be > 0")
    client = PartnerClient.connect_pipe(args.pipe, peer.peer_id, peer.secret,
                                        timeout=float(args.timeout))
    try:
        client.handshake()
        result = client.request("system.shutdown", {
            "confirm": True,
            "reason": str(args.reason or "")[:256],
        })
    finally:
        client.close()
    print(json.dumps({"ok": True, "result": result}, ensure_ascii=False, indent=2))
    return 0


def _watch_for_shutdown(pipe: WindowsPipeServer, service: LoaderService) -> None:
    """Wake the blocking accept loop when a peer requests ``system.shutdown``."""
    service.shutdown_event.wait()
    try:
        # Keep existing client streams open for a moment so the session thread
        # can flush the system.shutdown response before final teardown.
        pipe.stop(close_clients=False)
    except Exception:  # noqa: BLE001 - shutdown watcher is best effort
        pass


def _cmd_serve(args: argparse.Namespace) -> int:
    console_control_ignored = install_ignore_console_control_events()
    if args.load_driver:
        from ..onboarding import install_drivers

        result = install_drivers(_driver_components(args), project_root=args.project_root,
                                 trust_test_certificate=True)
        if not result.get("ok"):
            print(json.dumps({"stage": "load-driver", "result": result},
                             ensure_ascii=False, indent=2), file=sys.stderr)
            return 1
    registry = PeerRegistry(args.config)
    rule_store = RuleStore(args.rules_dir)
    backend = MockBackend() if args.backend == "mock" else R0Backend()
    audit_path = Path(args.audit_log) if args.audit_log else \
        (Path(args.rules_dir).parent / "logs" / "loader-audit.jsonl")
    feature_dir = Path(args.feature_dir) if args.feature_dir else None
    builtin_policy_path = Path(args.builtin_policy) if args.builtin_policy else None
    service = LoaderService(
        registry, rule_store, backend, audit_path=audit_path,
        feature_dir=feature_dir, builtin_policy_path=builtin_policy_path)
    self_protect = bool(getattr(args, "self_protect", True))
    poll_interval = 0.0 if args.no_background_poll else float(args.poll_interval)
    feature_report = service.start_features(
        loader_pid=os.getpid(), self_protect=self_protect,
        self_protect_ppl=bool(getattr(args, "self_protect_ppl", False)),
        background_poll_interval=poll_interval)
    if self_protect:
        loader_errors = [row for row in feature_report.get("errors", [])
                         if str(row.get("stage", "")).startswith("loader_")]
        anchor = feature_report.get("loader_self_protection") or {}
        if loader_errors or feature_report.get("loader_protection") is None \
                or not anchor.get("ok"):
            print(json.dumps({
                "ok": False, "stage": "loader_self_protection",
                "error": "loader self-protection could not be established; refusing to start",
                "features": feature_report,
            }, ensure_ascii=False), file=sys.stderr, flush=True)
            service.close()
            return 1
        print(json.dumps({"self_protection": anchor}, ensure_ascii=False), flush=True)
    backend_info = backend.info()
    wesp_summary = wesp_platform_summary(mock=args.backend == "mock")
    wesp_warning = wesp_os_warning(wesp_summary)
    if wesp_warning:
        print(json.dumps({"event": "dreamav.partner_loader.warning", **wesp_warning},
                         ensure_ascii=False), file=sys.stderr, flush=True)
    limiter = AuthLimiter()

    def handle(stream: Any, client_pid: int | None) -> None:
        digest = process_sha256(client_pid) if client_pid else None
        try:
            serve_stream(stream, service, registry, limiter,
                         client_pid=client_pid, process_sha256=digest)
        except Exception as exc:  # noqa: BLE001 - one client must not kill listener
            service._audit("unknown", "connection", "error",
                           message=f"{type(exc).__name__}: {exc}")

    pipe = WindowsPipeServer(args.pipe, handle)
    print(json.dumps({
        "event": "dreamav.partner_loader.started",
        "loader_version": LOADER_VERSION,
        "protocol_version": p.PROTOCOL_VERSION,
        "pipe": args.pipe,
        "peers": len(registry.all()),
        "backend": backend_info,
        "wesp": wesp_summary,
        "warnings": [wesp_warning] if wesp_warning else [],
        "console_control": {
            "ctrl_c_ignored": bool(console_control_ignored),
            "ctrl_break_ignored": bool(console_control_ignored),
            "shutdown_method": "system.shutdown",
            "shutdown_cli": "shutdown --config <peers.json> --peer-id <peer>",
        },
        "builtin_rules": len(service._builtin_rules),
        "features": feature_report,
        "rules_dir": str(args.rules_dir),
        "feature_dir": str(service.feature_dir),
        "audit_log": str(audit_path),
    }, ensure_ascii=False), flush=True)
    threading.Thread(target=_watch_for_shutdown, args=(pipe, service),
                     daemon=True, name="dreamav-shutdown-watch").start()
    try:
        pipe.serve_forever()
    finally:
        pipe.stop(close_clients=False)
        if service.shutdown_requested:
            service.wait_shutdown_response(0.5)
        pipe.stop(close_clients=True)
        pipe.join(timeout=1.0)
        service.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dreamav.partner.loader",
                                     description="DreamAV 合作加载器")
    parser.add_argument("--version", action="version", version=f"DreamAV Partner Loader {LOADER_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="启动合作方命名管道服务")
    serve.add_argument("--config", default=str(DEFAULT_PEERS_PATH),
                       help="peers.json 路径（默认 %%ProgramData%%\\DreamAV\\peers\\peers.json）")
    serve.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR))
    serve.add_argument("--feature-dir", default="",
                       help="策略层与保护声明目录（默认 <rules-dir>/../features）")
    serve.add_argument("--builtin-policy", default="",
                       help="运维内置策略文件（默认 <feature-dir>/../builtin_policy.json）")
    serve.add_argument("--audit-log", default="")
    serve.add_argument("--pipe", default=p.PIPE_NAME)
    serve.add_argument("--backend", choices=("r0", "mock"), default="r0")
    serve.add_argument("--components", default=",".join(DRIVER_COMPONENTS),
                       help="--load-driver 加载的驱动组件（默认 kernel,filter,wfp）")
    serve.add_argument("--load-driver", action="store_true",
                       help="启动前显式安装并加载 DreamAV 驱动（默认全部组件，需要管理员权限与有效签名包）")
    serve.add_argument("--project-root", default=None)
    serve.add_argument("--self-protect", dest="self_protect", action="store_true",
                       default=True,
                       help="让加载器进程成为 DreamAVKernel 自保护锚点并声明保护自身（默认开启）")
    serve.add_argument("--no-self-protect", dest="self_protect", action="store_false",
                       help="显式关闭加载器自保护（不推荐；退出时不会自动清理保护声明）")
    serve.add_argument("--self-protect-ppl", action="store_true",
                       help="同时为加载器进程申请实验性 PPL-like 保护（需驱动支持）")
    serve.add_argument("--poll-interval", type=float, default=0.05,
                       help="后台事件轮询间隔秒数（默认 0.05）")
    serve.add_argument("--no-background-poll", action="store_true",
                       help="关闭后台事件轮询，仅在 events.poll 时处理驱动事件")
    serve.set_defaults(func=_cmd_serve)

    validate = sub.add_parser("validate-rule", help="校验一条 dreamav.rule.v1 规则")
    validate.add_argument("rule")
    validate.set_defaults(func=_cmd_validate_rule)

    simulate = sub.add_parser("simulate", help="用一条事件离线模拟规则")
    simulate.add_argument("--rule", required=True)
    simulate.add_argument("--event", required=True)
    simulate.set_defaults(func=_cmd_simulate)

    load = sub.add_parser("load-driver", help="显式安装并启动 DreamAV 驱动")
    load.add_argument("--project-root", default=None)
    load.add_argument("--components", default=",".join(DRIVER_COMPONENTS),
                      help="驱动组件集合（默认 kernel,filter,wfp）")
    load.set_defaults(func=_cmd_load_driver)

    shutdown = sub.add_parser(
        "shutdown", help="向运行中的加载器发送已认证 system.shutdown 指令（需 peer 有 system.shutdown 权限）")
    shutdown.add_argument("--config", default=str(DEFAULT_PEERS_PATH),
                          help="peers.json 路径（用于读取该 peer 的密钥）")
    shutdown.add_argument("--peer-id", required=True)
    shutdown.add_argument("--pipe", default=p.PIPE_NAME)
    shutdown.add_argument("--reason", default="operator shutdown")
    shutdown.add_argument("--timeout", type=float, default=5.0)
    shutdown.set_defaults(func=_cmd_shutdown)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except p.ProtocolError as exc:
        print(json.dumps({"ok": False, "error": exc.to_dict()}, ensure_ascii=False), file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                         ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())