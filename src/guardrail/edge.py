"""ASGI guard in front of the MCP endpoint: one protocol version, one method, known agents.

The SDK also serves the older session-based protocol versions and has no switch to disable them.
Those versions cannot carry a held call, so requests for them are refused before the SDK sees them.
"""

from typing import Any

from mcp_types import UNSUPPORTED_PROTOCOL_VERSION
from starlette.datastructures import Headers
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

from guardrail.auth import Agent, KeyRing

PROTOCOL_VERSION = "2026-07-28"


def _unsupported_version(requested: list[str]) -> Response:
    error: dict[str, Any] = {
        "code": UNSUPPORTED_PROTOCOL_VERSION,
        "message": "Unsupported protocol version",
        "data": {"supported": [PROTOCOL_VERSION], "requested": ", ".join(requested)},
    }
    return JSONResponse({"jsonrpc": "2.0", "id": None, "error": error}, status_code=400)


class EdgeGuard:
    """Rejects requests the gateway must never process, then attaches the agent identity."""

    def __init__(self, app: ASGIApp, agents: KeyRing[Agent]) -> None:
        self._app = app
        self._agents = agents

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        response = self._reject(scope)
        await (response or self._app)(scope, receive, send)

    def _reject(self, scope: Scope) -> Response | None:
        headers = Headers(scope=scope)
        authorization = headers.getlist("authorization")
        agent = self._agents.authenticate(authorization[0]) if len(authorization) == 1 else None
        if agent is None:
            return JSONResponse(
                {"error": "missing or unknown agent key"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        if scope["method"] != "POST":
            return Response(status_code=405, headers={"Allow": "POST"})
        versions = headers.getlist("mcp-protocol-version")
        if versions != [PROTOCOL_VERSION]:
            return _unsupported_version(versions)
        scope.setdefault("state", {})["agent"] = agent
        return None
