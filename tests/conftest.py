"""Fixtures that run the real gateway and the real demo tool server over HTTP."""

import asyncio
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from starlette.types import ASGIApp

from demo import desk_server
from guardrail.app import create_app
from guardrail.config import load_settings

ROOT = Path(__file__).parent.parent
SUPPORT_KEY = "test-support-bot-key"
REPORT_KEY = "test-report-bot-key-"
DESK_KEY = "test-desk-server-key"


@asynccontextmanager
async def serve(app: ASGIApp) -> AsyncIterator[str]:
    """Run an ASGI app on a free loopback port."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    while not server.started:
        if task.done():
            await task
            raise RuntimeError("server exited during startup")
        await asyncio.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{sock.getsockname()[1]}"
    finally:
        server.should_exit = True
        await task
        sock.close()


@asynccontextmanager
async def agent_client(url: str, key: str = SUPPORT_KEY) -> AsyncIterator[Client]:
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, timeout=30) as http,
        Client(streamable_http_client(f"{url}/mcp", http_client=http), mode="2026-07-28") as client,
    ):
        yield client


def text_of(result: Any) -> str:
    return " ".join(getattr(block, "text", "") for block in result.content)


@pytest.fixture
async def desk_url(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[str]:
    monkeypatch.setenv("DESK_KEY", DESK_KEY)
    desk_server.effects.clear()
    async with serve(desk_server.create_app()) as url:
        yield url


@pytest.fixture
def gateway_env(desk_url: str) -> dict[str, str]:
    return {
        "GUARDRAIL_CONFIG": str(ROOT / "config" / "gateway.yaml"),
        "GUARDRAIL_KEY_SUPPORT_BOT": SUPPORT_KEY,
        "GUARDRAIL_KEY_REPORT_BOT": REPORT_KEY,
        "DESK_KEY": DESK_KEY,
        "DESK_URL": f"{desk_url}/mcp",
    }


@pytest.fixture
async def gateway_url(gateway_env: dict[str, str]) -> AsyncIterator[str]:
    async with serve(create_app(load_settings(gateway_env))) as url:
        yield url
