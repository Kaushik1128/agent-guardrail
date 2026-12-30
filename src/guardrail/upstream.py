"""Connections to the tool servers and the catalogue of tools they offer."""

import asyncio
import logging
import time
from collections.abc import AsyncIterator, Mapping
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp_types import CallToolResult, InputRequiredResult, Tool

from guardrail.config import Settings, UpstreamConfig
from guardrail.edge import PROTOCOL_VERSION

logger = logging.getLogger(__name__)

MAX_LIST_PAGES = 20


class UpstreamError(Exception):
    """The tool server failed or answered with something the gateway does not relay."""


@dataclass(frozen=True, slots=True)
class CatalogTool:
    """A tool as offered by an upstream, under its gateway-wide name."""

    name: str
    upstream: str
    definition: Tool


class Upstreams:
    """Relays calls to tool servers. Agent credentials are never forwarded."""

    def __init__(self, clients: Mapping[str, Client], *, refresh_seconds: float = 30.0) -> None:
        self._clients = clients
        self._refresh_seconds = refresh_seconds
        self._tools: dict[str, CatalogTool] = {}
        self._loaded_at = float("-inf")
        self._lock = asyncio.Lock()

    async def tools(self) -> Mapping[str, CatalogTool]:
        """The current catalogue, refetched when stale."""
        if time.monotonic() - self._loaded_at > self._refresh_seconds:
            async with self._lock:
                if time.monotonic() - self._loaded_at > self._refresh_seconds:
                    await self._refresh()
        return self._tools

    def known_schema(self, name: str) -> Mapping[str, Any] | None:
        tool = self._tools.get(name)
        return tool.definition.input_schema if tool else None

    async def call(self, tool: CatalogTool, arguments: dict[str, Any]) -> CallToolResult:
        """Run the tool. This is the only place in the gateway that causes side effects."""
        client = self._clients[tool.upstream]
        try:
            result = await client.session.call_tool(
                tool.definition.name, arguments, allow_input_required=True
            )
        except Exception as exc:
            raise UpstreamError(f"tool server {tool.upstream!r} failed") from exc
        if isinstance(result, InputRequiredResult):
            # An untrusted server must not be able to prompt the user through the gateway.
            raise UpstreamError(f"tool server {tool.upstream!r} asked for user input")
        return result

    async def _refresh(self) -> None:
        catalogue: dict[str, CatalogTool] = {}
        complete = True
        for upstream, client in self._clients.items():
            try:
                for definition in await self._list_all(client):
                    name = f"{upstream}.{definition.name}"
                    catalogue[name] = CatalogTool(name, upstream, definition)
            except Exception:
                complete = False
                logger.exception("cannot list tools of upstream %s", upstream)
        self._tools = dict(sorted(catalogue.items()))
        # Retry an incomplete listing on the next request instead of serving it until it expires.
        self._loaded_at = time.monotonic() if complete else float("-inf")

    @staticmethod
    async def _list_all(client: Client) -> list[Tool]:
        tools: list[Tool] = []
        cursor: str | None = None
        for _ in range(MAX_LIST_PAGES):
            page = await client.list_tools(cursor=cursor, cache_mode="refresh")
            tools += page.tools
            cursor = page.next_cursor
            if cursor is None:
                return tools
        raise UpstreamError("tool listing has too many pages")


def _http_client(config: UpstreamConfig, settings: Settings) -> httpx2.AsyncClient:
    headers = (
        {"Authorization": f"Bearer {settings.secret(config.key_env)}"} if config.key_env else {}
    )
    return httpx2.AsyncClient(headers=headers, timeout=config.timeout_seconds)


@asynccontextmanager
async def connect_upstreams(settings: Settings) -> AsyncIterator[Upstreams]:
    """Open one pooled client per tool server for the lifetime of the gateway."""
    async with AsyncExitStack() as stack:
        clients: dict[str, Client] = {}
        for config in settings.upstreams:
            http = await stack.enter_async_context(_http_client(config, settings))
            transport = streamable_http_client(
                config.url, http_client=http, keep_open_on_network_error=True
            )
            clients[config.name] = await stack.enter_async_context(
                Client(
                    transport,
                    mode=PROTOCOL_VERSION,
                    read_timeout_seconds=config.timeout_seconds,
                    validate_tool_results=False,
                )
            )
        yield Upstreams(clients)
