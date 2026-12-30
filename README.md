# agent-guardrail

An MCP gateway that checks every AI agent tool call against policy, then allows it, denies it, or
holds it for human approval, and records what happened. It targets MCP specification 2026-07-28.

**Status:** the proxy and policy engine work. The audit log, approvals, evaluation, dashboard and
replay are not built yet, so calls that need approval are refused for now.

## Try it
```
docker compose up -d --build --wait gateway
docker compose run --rm agent
```
The demo agent does some normal work, then acts as if it had obeyed instructions planted in a ticket.

## Develop
```
docker compose up -d --wait db
uv sync
uv run pytest -n 4
```

See [docs/PLAN.md](docs/PLAN.md) for the threat model and [docs/DECISIONS.md](docs/DECISIONS.md) for
design trade-offs.

## License
[MIT](LICENSE)
