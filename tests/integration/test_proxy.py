"""The gateway relays tools faithfully and speaks only MCP 2026-07-28."""

from typing import Any

import httpx2
import pytest
from mcp import Client

from demo import desk_server
from guardrail.app import create_app
from guardrail.config import load_settings
from tests.conftest import DESK_KEY, REPORT_KEY, SUPPORT_KEY, agent_client, serve, text_of

VERSION = "2026-07-28"


def request(method: str = "tools/call", **params: Any) -> dict[str, Any]:
    meta = {
        "io.modelcontextprotocol/protocolVersion": VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": {**params, "_meta": meta}}


def headers(**overrides: str) -> dict[str, str]:
    base = {
        "Authorization": f"Bearer {SUPPORT_KEY}",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": VERSION,
        "Mcp-Method": "tools/call",
        "Mcp-Name": "desk.list_tickets",
    }
    return base | {k.replace("_", "-"): v for k, v in overrides.items()}


async def test_tools_are_listed_with_prefix_and_unchanged_schema(gateway_url: str) -> None:
    direct = {t.name: t for t in await desk_server.desk.list_tools()}
    async with agent_client(gateway_url) as client:
        listed = (await client.list_tools()).tools
    assert {t.name for t in listed} == {f"desk.{name}" for name in direct}
    for tool in listed:
        original = direct[tool.name.removeprefix("desk.")]
        assert tool.input_schema == original.input_schema
        assert tool.output_schema == original.output_schema


async def test_result_matches_a_direct_call(gateway_url: str, desk_url: str) -> None:
    arguments = {"query": "SELECT id, item FROM orders ORDER BY id"}
    async with agent_client(gateway_url) as client:
        via_gateway = await client.call_tool("desk.run_sql", arguments)
    async with agent_client(desk_url, DESK_KEY) as client:
        direct = await client.call_tool("run_sql", arguments)
    assert via_gateway.content == direct.content
    assert via_gateway.structured_content == direct.structured_content
    assert not via_gateway.is_error


async def test_tool_error_is_relayed_as_tool_error(gateway_url: str) -> None:
    async with agent_client(gateway_url) as client:
        result = await client.call_tool("desk.run_sql", {"query": "SELECT * FROM missing"})
    assert result.is_error


async def test_unknown_and_forbidden_tools_are_indistinguishable(gateway_url: str) -> None:
    async with agent_client(gateway_url, REPORT_KEY) as client:
        unknown = await client.call_tool("desk.format_disk", {})
        forbidden = await client.call_tool("desk.list_tickets", {})
    assert unknown.is_error
    assert unknown == forbidden
    assert "may not use this tool" in text_of(unknown)


async def test_unreachable_tool_server_does_not_break_the_gateway(
    gateway_env: dict[str, str],
) -> None:
    settings = load_settings(gateway_env | {"DESK_URL": "http://127.0.0.1:9/mcp"})
    async with serve(create_app(settings)) as url, agent_client(url) as client:
        assert (await client.list_tools()).tools == []
        assert (await client.call_tool("desk.list_tickets", {})).is_error


async def test_tool_server_rejects_agents_that_skip_the_gateway(desk_url: str) -> None:
    async with httpx2.AsyncClient() as http:
        response = await http.post(f"{desk_url}/mcp", json=request(), headers=headers())
    assert response.status_code == 401


@pytest.mark.parametrize("authorization", ["", "Bearer", "Bearer wrong", f"Basic {SUPPORT_KEY}"])
async def test_bad_credentials_are_rejected(gateway_url: str, authorization: str) -> None:
    async with httpx2.AsyncClient() as http:
        response = await http.post(
            f"{gateway_url}/mcp", json=request(), headers=headers(Authorization=authorization)
        )
    assert response.status_code == 401


@pytest.mark.parametrize("version", ["2025-11-25", "2025-06-18", "nonsense"])
async def test_other_protocol_versions_are_rejected(gateway_url: str, version: str) -> None:
    async with httpx2.AsyncClient() as http:
        response = await http.post(
            f"{gateway_url}/mcp",
            json=request(),
            headers=headers(**{"MCP-Protocol-Version": version}),
        )
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == -32022
    assert error["data"] == {"supported": [VERSION], "requested": version}


async def test_a_second_version_header_cannot_reach_the_legacy_transport(gateway_url: str) -> None:
    pairs = [*headers().items(), ("MCP-Protocol-Version", "2025-06-18")]
    async with httpx2.AsyncClient() as http:
        response = await http.post(f"{gateway_url}/mcp", json=request(), headers=pairs)
    assert response.status_code == 400


async def test_legacy_client_cannot_connect(gateway_url: str) -> None:
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {SUPPORT_KEY}"}) as http:
        response = await http.post(
            f"{gateway_url}/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            headers={"Accept": "application/json, text/event-stream"},
        )
    assert response.status_code == 400
    assert "mcp-session-id" not in response.headers


@pytest.mark.parametrize("method", ["GET", "DELETE"])
async def test_removed_http_methods_are_not_allowed(gateway_url: str, method: str) -> None:
    async with httpx2.AsyncClient() as http:
        response = await http.request(method, f"{gateway_url}/mcp", headers=headers())
    assert response.status_code == 405


async def test_header_and_body_must_name_the_same_tool(gateway_url: str) -> None:
    body = request(name="desk.send_email", arguments={"to": "a@b.c", "subject": "", "body": ""})
    async with httpx2.AsyncClient() as http:
        response = await http.post(f"{gateway_url}/mcp", json=body, headers=headers())
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32020
    assert desk_server.effects == []


@pytest.mark.parametrize(
    ("extra", "status"),
    [({"Host": "evil.example"}, 421), ({"Origin": "http://evil.example"}, 403)],
)
async def test_dns_rebinding_is_blocked(
    gateway_url: str, extra: dict[str, str], status: int
) -> None:
    body = request(name="desk.list_tickets", arguments={})
    async with httpx2.AsyncClient() as http:
        response = await http.post(f"{gateway_url}/mcp", json=body, headers=headers(**extra))
    assert response.status_code == status


async def test_server_discover_advertises_only_the_supported_version(gateway_url: str) -> None:
    body = request("server/discover")
    async with httpx2.AsyncClient() as http:
        response = await http.post(
            f"{gateway_url}/mcp", json=body, headers=headers(**{"Mcp-Method": "server/discover"})
        )
    result = response.json()["result"]
    assert result["supportedVersions"] == [VERSION]
    assert set(result["capabilities"]) == {"tools"}


async def test_client_can_auto_negotiate(gateway_url: str) -> None:
    async with agent_client(gateway_url) as client:
        assert isinstance(client, Client)
        assert client.protocol_version == VERSION
