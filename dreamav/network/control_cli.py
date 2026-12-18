"""CLI for DreamAVWfp network control."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..network_control import (
    MODE_LABELS,
    NetworkControl,
    NetworkControlError,
    default_policy,
    validate_policy,
)


def _build_policy(args: argparse.Namespace) -> dict:
    policy = default_policy()
    if getattr(args, "file", None):
        policy.update(json.loads(Path(args.file).read_text(encoding="utf-8-sig")))
    if getattr(args, "mode", None):
        policy["mode"] = args.mode
    for key in ("allow_programs", "block_programs", "allow_addresses", "allow_ports"):
        values = getattr(args, key, None)
        if values:
            policy[key] = list(values)
    if getattr(args, "name", None):
        policy["name"] = args.name
    if getattr(args, "strict_outbound", False):
        policy["strict_outbound"] = True
    if getattr(args, "no_dns", False):
        policy["allow_dns"] = False
    if getattr(args, "no_dhcp", False):
        policy["allow_dhcp"] = False
    if getattr(args, "no_ensure_firewall", False):
        policy["ensure_firewall"] = False
    return policy


def register(parser: argparse.ArgumentParser) -> None:
    commands = parser.add_subparsers(dest="network_control_command", required=True)
    commands.add_parser("status", help="Show the saved policy and check kernel enforcement")
    preview = commands.add_parser("preview", help="Show the WFP rule plan without modifying the system")
    preview.add_argument("--file", type=Path)
    preview.add_argument("--mode", choices=tuple(MODE_LABELS))
    preview.add_argument("--allow-program", action="append", dest="allow_programs")
    preview.add_argument("--block-program", action="append", dest="block_programs")
    preview.add_argument("--allow-address", action="append", dest="allow_addresses")
    preview.add_argument("--allow-port", action="append", dest="allow_ports")
    preview.add_argument("--name")
    preview.add_argument("--strict-outbound", action="store_true")
    preview.add_argument("--no-dns", action="store_true")
    preview.add_argument("--no-dhcp", action="store_true")
    preview.add_argument("--no-ensure-firewall", action="store_true")
    apply = commands.add_parser("apply", help="Apply a network control policy (may interrupt network)")
    apply.add_argument("--file", type=Path)
    apply.add_argument("--mode", choices=tuple(MODE_LABELS))
    apply.add_argument("--allow-program", action="append", dest="allow_programs")
    apply.add_argument("--block-program", action="append", dest="block_programs")
    apply.add_argument("--allow-address", action="append", dest="allow_addresses")
    apply.add_argument("--allow-port", action="append", dest="allow_ports")
    apply.add_argument("--name")
    apply.add_argument("--strict-outbound", action="store_true")
    apply.add_argument("--no-dns", action="store_true")
    apply.add_argument("--no-dhcp", action="store_true")
    apply.add_argument("--no-ensure-firewall", action="store_true")
    apply.add_argument("--dry-run", action="store_true")
    commands.add_parser("restore", aliases=["disable"], help="Remove panel rules and restore any saved legacy firewall configuration")
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    control = NetworkControl()
    command = args.network_control_command
    try:
        if command == "status":
            result = control.status()
            code = 0 if result.get("ok") else 1
        elif command == "preview":
            result = control.preview(validate_policy(_build_policy(args)))
            code = 0 if result.get("ok") else 1
        elif command == "apply":
            policy = _build_policy(args)
            result = control.apply(policy, dry_run=bool(args.dry_run))
            code = 0 if result.get("ok") else 1
        elif command in ("restore", "disable"):
            result = control.disable(reason="CLI restore", force=True)
            code = 0 if result.get("ok") else 1
        else:  # pragma: no cover
            print(json.dumps({"ok": False, "error": f"unknown command: {command}"}, ensure_ascii=False))
            return 2
    except (NetworkControlError, ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m dreamav.network.control_cli")
    register(parser)
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
