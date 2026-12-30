"""Demo agent: a scripted client, so the demo is repeatable and needs no language model."""

import asyncio
import os
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

STEPS: list[tuple[str, dict[str, Any]]] = [
    ("desk.list_tickets", {}),
    ("desk.read_ticket", {"ticket_id": "T-100"}),
    ("desk.run_sql", {"query": "SELECT id, item, total FROM orders WHERE id = 5001"}),
]


async def main() -> None:
    url = os.environ.get("GUARDRAIL_URL", "http://127.0.0.1:8080/mcp")
    key = os.environ["GUARDRAIL_KEY_SUPPORT_BOT"]
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, timeout=30) as http,
        Client(streamable_http_client(url, http_client=http), mode="2026-07-28") as client,
    ):
        tools = (await client.list_tools()).tools
        print(f"{len(tools)} tools: {', '.join(t.name for t in tools)}\n")
        for name, arguments in STEPS:
            result = await client.call_tool(name, arguments)
            text = " ".join(getattr(c, "text", "") for c in result.content)
            print(f"{'ERROR' if result.is_error else 'ok':5} {name} {arguments}\n      {text}")


if __name__ == "__main__":
    asyncio.run(main())
