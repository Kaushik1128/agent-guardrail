"""Fixtures that run the real gateway and the real demo tool server over HTTP."""

import asyncio
import os
import socket
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

import asyncpg
import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from starlette.types import ASGIApp

from demo import desk_server
from guardrail.app import create_app
from guardrail.config import load_settings
from guardrail.db.migrate import ensure_login, migrate

ROOT = Path(__file__).parent.parent
SUPPORT_KEY = "test-support-bot-key"
REPORT_KEY = "test-report-bot-key-"
DESK_KEY = "test-desk-server-key"


# Defaults to the Compose database. Tests create and drop their own database inside it.
ADMIN_URL = os.environ.get(
    "GUARDRAIL_TEST_ADMIN_URL",
    "postgresql://postgres:demo-only-postgres-password@127.0.0.1:55432/postgres",
)


@dataclass(frozen=True)
class Database:
    owner_url: str
    app_url: str


def _with(url: str, *, database: str, login: str | None = None) -> str:
    parts = urlsplit(url)
    netloc = f"{login}@{parts.hostname}:{parts.port or 5432}" if login else parts.netloc
    return urlunsplit((parts.scheme, netloc, f"/{database}", "", ""))


async def _admin(*statements: str) -> None:
    connection = await asyncpg.connect(ADMIN_URL)
    try:
        for statement in statements:
            await connection.execute(statement)
    finally:
        await connection.close()


@pytest.fixture(scope="session")
def database() -> Iterator[Database]:
    """A migrated database, used through a login with only the gateway's privileges."""
    name = f"guardrail_test_{uuid4().hex[:12]}"
    owner_url = _with(ADMIN_URL, database=name)

    async def create() -> None:
        await _admin(f"CREATE DATABASE {name} TEMPLATE template0")
        await migrate(owner_url)
        await ensure_login(owner_url, name, "test-only")

    asyncio.run(create())
    yield Database(owner_url, _with(ADMIN_URL, database=name, login=f"{name}:test-only"))
    asyncio.run(_admin(f"DROP DATABASE {name} WITH (FORCE)", f"DROP ROLE {name}"))


@pytest.fixture
async def clean_db(database: Database) -> Database:
    connection = await asyncpg.connect(database.owner_url)
    await connection.execute("TRUNCATE rate_limits")
    await connection.close()
    return database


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
def gateway_env(desk_url: str, clean_db: Database) -> dict[str, str]:
    return {
        "GUARDRAIL_CONFIG": str(ROOT / "config" / "gateway.yaml"),
        "GUARDRAIL_KEY_SUPPORT_BOT": SUPPORT_KEY,
        "GUARDRAIL_KEY_REPORT_BOT": REPORT_KEY,
        "DESK_KEY": DESK_KEY,
        "DESK_URL": f"{desk_url}/mcp",
        "GUARDRAIL_DATABASE_URL": clean_db.app_url,
    }


@pytest.fixture
async def gateway_url(gateway_env: dict[str, str]) -> AsyncIterator[str]:
    async with serve(create_app(load_settings(gateway_env))) as url:
        yield url
