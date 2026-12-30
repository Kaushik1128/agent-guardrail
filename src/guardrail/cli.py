"""Command line entry point."""

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path

import uvicorn

from guardrail.config import ConfigError, load_settings
from guardrail.db.migrate import ensure_login, migrate
from guardrail.policy import PolicyError, load_policy
from guardrail.untrusted import definition_of, suspicious_definition, write_lock
from guardrail.upstream import connect_upstreams


def _serve(args: argparse.Namespace) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    uvicorn.run("guardrail.app:create_app", factory=True, host=args.host, port=args.port)


def _migrate(_: argparse.Namespace) -> None:
    admin_url = os.environ["GUARDRAIL_ADMIN_DATABASE_URL"]
    applied = asyncio.run(migrate(admin_url))
    asyncio.run(ensure_login(admin_url, "guardrail_gateway", os.environ["GUARDRAIL_DB_PASSWORD"]))
    print(f"applied: {', '.join(applied) or 'nothing new'}")


def _check_policy(args: argparse.Namespace) -> None:
    loaded = load_policy(args.path)
    policy = loaded.policy
    print(f"{policy.id} revision {policy.revision} ({loaded.digest[:12]}) is valid")
    for role, rules in policy.roles.items():
        print(f"  {role}: {', '.join(sorted(rules.tools)) or 'no tools'}")


async def _pin_tools() -> None:
    settings = load_settings()
    async with connect_upstreams(settings) as upstreams:
        tools = await upstreams.tools()
    if {t.upstream for t in tools.values()} != {u.name for u in settings.upstreams}:
        raise ConfigError("a tool server did not list its tools, so nothing was pinned")
    definitions = {name: definition_of(tool.definition) for name, tool in tools.items()}
    write_lock(settings.tool_lock_path, definitions)
    for name, definition in definitions.items():
        flag = "  <- SUSPICIOUS TEXT" if suspicious_definition(definition) else ""
        print(f"pinned {name}{flag}")
    print(f"Review the diff of {settings.tool_lock_path} before committing it.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="guardrail")
    commands = parser.add_subparsers(required=True)

    serve = commands.add_parser("serve", help="run the gateway")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.set_defaults(run=_serve)

    commands.add_parser("migrate", help="prepare the database").set_defaults(run=_migrate)

    check = commands.add_parser("check-policy", help="validate a policy file")
    check.add_argument("path", type=Path)
    check.set_defaults(run=_check_policy)

    pin = commands.add_parser("pin-tools", help="record the tool definitions now on offer")
    pin.set_defaults(run=lambda _: asyncio.run(_pin_tools()))

    args = parser.parse_args()
    try:
        args.run(args)
    except (ConfigError, PolicyError) as exc:
        sys.exit(f"error: {exc}")


if __name__ == "__main__":
    main()
