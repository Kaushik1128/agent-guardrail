"""Command line entry point."""

import argparse

import uvicorn


def _serve(args: argparse.Namespace) -> None:
    uvicorn.run("guardrail.app:create_app", factory=True, host=args.host, port=args.port)


def main() -> None:
    parser = argparse.ArgumentParser(prog="guardrail")
    commands = parser.add_subparsers(required=True)

    serve = commands.add_parser("serve", help="run the gateway")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.set_defaults(run=_serve)

    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
