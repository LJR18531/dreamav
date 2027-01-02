from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from contextlib import ExitStack
from pathlib import Path

from .driver_client import (
    ALLOW,
    AUDIT,
    BLOCK,
    GuardClient,
    private_directories,
    verified_image,
)
from .transactions import leaf, open_journal

MODES = {"allow": ALLOW, "audit": AUDIT, "block": BLOCK}


def register(parser: argparse.ArgumentParser) -> None:
    commands = parser.add_subparsers(dest="guard_command", required=True)
    commands.add_parser("status", help="Read driver status without changing policy.")
    policy = commands.add_parser("hold-policy", help="Apply policy until Enter or disconnect.")
    policy.add_argument("--file", choices=MODES, default="allow")
    policy.add_argument("--registry", choices=MODES, default="allow")
    policy.add_argument("--process", choices=MODES, default="allow")
    policy.add_argument("--image", help="Direct-child executable name under Protected.")
    policy.add_argument("--sha256", help="Require this SHA256 before enabling the image policy.")
    policy.add_argument("--signer", help="Require this Authenticode signer certificate thumbprint.")
    for operation, help_text in (
        ("write", "Replace or create a file after saving a verified backup."),
        ("delete", "Delete a file after saving a verified backup."),
        ("rename", "Rename a file to an unused name after saving a verified backup."),
        ("rollback", "Restore the pre-change state if current content still matches."),
        ("recover", "Reconcile an interrupted transaction without overwriting files."),
        ("forget", "Discard a resolved backup and free journal capacity."),
        ("list", "Read journal records and interrupted transaction IDs."),
    ):
        command = commands.add_parser(operation, help=help_text)
        if operation in ("write", "delete", "rename"):
            command.add_argument("name")
        if operation == "write":
            command.add_argument("input", type=Path)
        elif operation == "rename":
            command.add_argument("destination")
        elif operation in ("rollback", "recover", "forget"):
            command.add_argument("transaction")
    for command in commands.choices.values():
        if command is not commands.choices["status"]:
            command.add_argument("--isolated-vm", required=True, action="store_true")
    parser.set_defaults(func=run)


def _hold_policy(args: argparse.Namespace) -> dict:
    if sys.stdin is None:
        raise OSError("Run hold-policy from a terminal with standard input.")
    process_mode = MODES[args.process]
    if bool(args.image) != (process_mode != ALLOW):
        raise ValueError("--image is required for process audit/block and not accepted for allow.")
    if not args.image and (args.sha256 is not None or args.signer is not None):
        raise ValueError("--sha256 and --signer require --image.")
    name = leaf(args.image) if args.image else ""
    if name and not name.lower().endswith(".exe"):
        raise ValueError("--image must specify a direct-child .exe file name.")
    file_mode = MODES[args.file]
    with ExitStack() as resources:
        directory, root, _ = resources.enter_context(private_directories())
        image = root + "\\" + name if name else ""
        if name:
            resources.enter_context(verified_image(directory / name, image, args.sha256, args.signer))
        client = resources.enter_context(GuardClient(control=True))
        client.policy(file_mode, MODES[args.registry], process_mode,
                      root if file_mode or process_mode else "", image)
        try:
            print(json.dumps(client.status(), ensure_ascii=False), flush=True)
            input("Press Enter to reset the policy and exit. ")
        finally:
            client.policy(ALLOW, ALLOW, ALLOW)
        return client.status()


def run(args: argparse.Namespace) -> int:
    command = args.guard_command
    try:
        if command == "status":
            with GuardClient() as client:
                result = client.status()
        elif command == "hold-policy":
            result = _hold_policy(args)
        else:
            with open_journal() as journal:
                if command == "list":
                    result = journal.list()
                elif command in ("write", "rename", "delete"):
                    result = journal.apply(command, args.name, getattr(args, "input", getattr(args, "destination", None)))
                elif command == "rollback":
                    result = journal.rollback(args.transaction)
                elif command == "recover":
                    result = journal.recover(args.transaction)
                else:
                    result = journal.forget(args.transaction)
    except (OSError, EOFError, ValueError, sqlite3.Error) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m dreamav.guard.driver_cli")
    register(parser)
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
