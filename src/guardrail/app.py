"""Application assembly: REST routes, the MCP endpoint and their shared lifetime."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import ASGIApp, Receive, Scope, Send

from guardrail import __version__
from guardrail.auth import Agent, KeyRing
from guardrail.config import Settings, load_settings
from guardrail.edge import EdgeGuard
from guardrail.gateway import Gateway
from guardrail.upstream import connect_upstreams


class _Late:
    """An ASGI app that is assigned once the lifespan has built its dependencies."""

    app: ASGIApp | None = None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if self.app is None:
            raise RuntimeError("the gateway has not started")
        await self.app(scope, receive, send)


def create_app(settings: Settings | None = None) -> FastAPI:
    config = settings or load_settings()
    agents = KeyRing({config.secret(a.key_env): Agent(a.id, a.role) for a in config.agents})
    mcp_app = _Late()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        async with connect_upstreams(config) as upstreams:
            server = Gateway(upstreams).build_server()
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
