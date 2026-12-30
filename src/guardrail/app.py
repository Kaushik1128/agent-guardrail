"""Application assembly: REST routes, the MCP endpoint and their shared lifetime."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import asyncpg
from fastapi import FastAPI
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import ASGIApp, Receive, Scope, Send

from guardrail import __version__
from guardrail.auth import Agent, KeyRing
from guardrail.config import ConfigError, Settings, load_settings
from guardrail.edge import EdgeGuard
from guardrail.gateway import Gateway
from guardrail.policy import LoadedPolicy, load_policy
from guardrail.policy.limits import PostgresRateLimiter
from guardrail.untrusted import ToolLock
from guardrail.upstream import connect_upstreams


class _Late:
    """An ASGI app that is assigned once the lifespan has built its dependencies."""

    app: ASGIApp | None = None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if self.app is None:
            raise RuntimeError("the gateway has not started")
        await self.app(scope, receive, send)


def _load_policy(config: Settings) -> LoadedPolicy:
    loaded = load_policy(config.policy_path)
    missing = {a.role for a in config.agents} - set(loaded.policy.roles)
    if missing:
        raise ConfigError(f"policy has no role named {', '.join(sorted(missing))}")
    return loaded


def create_app(settings: Settings | None = None) -> FastAPI:
    config = settings or load_settings()
    agents = KeyRing({config.secret(a.key_env): Agent(a.id, a.role) for a in config.agents})
    loaded = _load_policy(config)
    lock = ToolLock.load(config.tool_lock_path)
    mcp_app = _Late()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        async with (
            asyncpg.create_pool(
                config.database_url.get_secret_value(), min_size=2, max_size=10, command_timeout=5
            ) as pool,
            connect_upstreams(config) as upstreams,
        ):
            limiter = PostgresRateLimiter(pool)
            server = Gateway(upstreams, loaded.policy, lock, limiter).build_server()
            mcp_app.app = server.streamable_http_app(
                json_response=True,
                json_cancel_on_disconnect=True,
                stateless_http=True,
                transport_security=TransportSecuritySettings(
                    enable_dns_rebinding_protection=True,
                    allowed_hosts=list(config.allowed_hosts),
                    allowed_origins=[],
                ),
            )
            async with server.session_manager.run():
                yield

    app = FastAPI(title="agent-guardrail", version=__version__, lifespan=lifespan)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    # Mounted last because it matches every path.
    app.mount("/", EdgeGuard(mcp_app, agents))
    return app
