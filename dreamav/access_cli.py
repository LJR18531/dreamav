"""CLI for DreamAV access protection (status / reset / set)."""
from __future__ import annotations

import argparse
import getpass
import json
import sys

from .access_control import AccessControl, AccessError, METHOD_PASSWORD, METHOD_WINDOWS


def register(parser: argparse.ArgumentParser) -> None:
    commands = parser.add_subparsers(dest="access_command", required=True)
    commands.add_parser("status", help="查看访问保护状态")
    commands.add_parser("reset", help="本机管理员重置访问保护（忘记密码时使用）")
    setup = commands.add_parser("set", help="设置验证方式（在交互终端输入 DreamAV 访问密码）")
    setup.add_argument("--method", choices=(METHOD_WINDOWS, METHOD_PASSWORD), required=True)
    setup.add_argument("--disable", action="store_true", help="关闭访问保护")
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    control = AccessControl()
    try:
        if args.access_command == "status":
            result = control.status()
        elif args.access_command == "reset":
            result = control.reset()
        elif args.access_command == "set":
            password = None
            if not args.disable:
                has_password = bool(control.status().get("has_password"))
                hint = "（留空沿用已设置的密码）" if has_password else "（至少 6 位）"
                first = getpass.getpass(f"设置 DreamAV 访问密码{hint}：")
                if not first and has_password:
                    password = None
                else:
                    second = getpass.getpass("再输入一次：")
                    if first != second:
                        print(json.dumps({"ok": False, "error": "两次输入不一致"}, ensure_ascii=False))
                        return 1
                    password = first
            result = control.configure(method=args.method, password=password,
                                       enabled=not bool(args.disable))
        else:  # pragma: no cover
            print(json.dumps({"ok": False, "error": "unknown command"}, ensure_ascii=False))
            return 2
    except (AccessError, ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m dreamav.access_cli")
    register(parser)
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
