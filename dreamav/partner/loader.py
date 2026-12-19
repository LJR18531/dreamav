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
import sys
from pathlib import Path
from typing import Any

from ..ipc import protocol as p
from .backend import MockBackend, R0Backend
from .config import DEFAULT_LOG_DIR, DEFAULT_PEERS_PATH, DEFAULT_RULES_DIR, AuthLimiter, PeerRegistry
from .engine import evaluate_rule, validate_event_context, validate_rule_for_loader
from .pipe_server import WindowsPipeServer
from .rules import RuleStore
from .security import process_sha256
from .server import serve_stream
from .service import LOADER_VERSION, LoaderService


def _read_json(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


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

    result = install_drivers(("kernel",), project_root=args.project_root,
                             trust_test_certificate=True)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    if args.load_driver:
        from ..onboarding import install_drivers

        result = install_drivers(("kernel",), project_root=args.project_root,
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
    service = LoaderService(registry, rule_store, backend, audit_path=audit_path)
    if args.self_protect:
        protection = backend.enable_self_protection()
        print(json.dumps({"self_protection": protection}, ensure_ascii=False), flush=True)
    backend_info = backend.info()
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
        "rules_dir": str(args.rules_dir),
        "audit_log": str(audit_path),
    }, ensure_ascii=False), flush=True)
    try:
        pipe.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        pipe.stop()
        if hasattr(backend, "close"):
            backend.close()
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
    serve.add_argument("--audit-log", default="")
    serve.add_argument("--pipe", default=p.PIPE_NAME)
    serve.add_argument("--backend", choices=("r0", "mock"), default="r0")
    serve.add_argument("--load-driver", action="store_true",
                       help="启动前显式安装并加载 DreamAVKernel（需要管理员权限与有效签名包）")
    serve.add_argument("--project-root", default=None)
    serve.add_argument("--self-protect", action="store_true",
                       help="让加载器进程成为 DreamAVKernel 自保护锚点")
    serve.set_defaults(func=_cmd_serve)

    validate = sub.add_parser("validate-rule", help="校验一条 dreamav.rule.v1 规则")
    validate.add_argument("rule")
    validate.set_defaults(func=_cmd_validate_rule)

    simulate = sub.add_parser("simulate", help="用一条事件离线模拟规则")
    simulate.add_argument("--rule", required=True)
    simulate.add_argument("--event", required=True)
    simulate.set_defaults(func=_cmd_simulate)

    load = sub.add_parser("load-driver", help="显式安装并启动 DreamAVKernel")
    load.add_argument("--project-root", default=None)
    load.set_defaults(func=_cmd_load_driver)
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