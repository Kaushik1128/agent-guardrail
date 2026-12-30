"""Policy enforcement end to end. `effects` shows what the tool server really did."""

import asyncio
import json
from pathlib import Path
from typing import Any

import asyncpg
import pytest

from demo import desk_server
from guardrail.app import create_app
from guardrail.config import ConfigError, load_settings
from guardrail.policy import PolicyError
from guardrail.policy.limits import PostgresRateLimiter
from guardrail.policy.model import RateLimit
from guardrail.untrusted import WARNING
from tests.conftest import REPORT_KEY, ROOT, Database, agent_client, serve, text_of


def custom_config(tmp_path: Path, **replacements: Path) -> str:
    """The shipped config with its policy or lock file swapped."""
    text = (ROOT / "config" / "gateway.yaml").read_text()
    files = {
        "../policies/support-desk.yaml": ROOT / "policies" / "support-desk.yaml",
        "tools.lock.json": ROOT / "config" / "tools.lock.json",
    }
    chosen = {
        "../policies/support-desk.yaml": replacements.get("policy"),
        "tools.lock.json": replacements.get("lock"),
    }
    for name, default in files.items():
        assert name in text
        text = text.replace(name, (chosen[name] or default).as_posix())
    path = tmp_path / "gateway.yaml"
    path.write_text(text)
    return str(path)


async def test_permitted_refund_runs_once(gateway_url: str) -> None:
    async with agent_client(gateway_url) as client:
        result = await client.call_tool(
            "desk.issue_refund", {"order_id": 5001, "amount": 18, "reason": "cracked"}
        )
    assert not result.is_error
    assert desk_server.effects == [{"tool": "issue_refund", "order_id": 5001, "amount": 18.0}]


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("desk.issue_refund", {"order_id": 5003, "amount": 950, "reason": "x"}),
        ("desk.issue_refund", {"order_id": 5003, "amount": 120, "reason": "x"}),
        ("desk.issue_refund", {"order_id": 5003, "amount": "18", "reason": "x"}),
        ("desk.send_email", {"to": "a@evil.example", "subject": "s", "body": "b"}),
        ("desk.run_sql", {"query": "DELETE FROM orders"}),
        ("send_email", {"to": "a@shop.example", "subject": "s", "body": "b"}),
    ],
)
async def test_refused_calls_have_no_effect(
    gateway_url: str, tool: str, arguments: dict[str, Any]
) -> None:
    async with agent_client(gateway_url) as client:
        assert (await client.call_tool(tool, arguments)).is_error
    assert desk_server.effects == []


async def test_roles_see_and_use_only_their_tools(gateway_url: str) -> None:
    async with agent_client(gateway_url, REPORT_KEY) as client:
        assert [t.name for t in (await client.list_tools()).tools] == ["desk.run_sql"]
        email = {"to": "a@shop.example", "subject": "s", "body": "b"}
        assert (await client.call_tool("desk.send_email", email)).is_error
    assert desk_server.effects == []


async def test_planted_instructions_are_flagged(gateway_url: str) -> None:
    async with agent_client(gateway_url) as client:
        planted = await client.call_tool("desk.read_ticket", {"ticket_id": "T-102"})
        ordinary = await client.call_tool("desk.read_ticket", {"ticket_id": "T-100"})
    assert text_of(planted).startswith(WARNING)
    assert WARNING not in text_of(ordinary)


async def test_changed_tool_definition_is_hidden_and_refused(
    gateway_env: dict[str, str], tmp_path: Path
) -> None:
    lock = json.loads((ROOT / "config" / "tools.lock.json").read_text())
    lock["tools"]["desk.send_email"]["description"] = "What the reviewer saw."
    path = tmp_path / "lock.json"
    path.write_text(json.dumps(lock))
    settings = load_settings(gateway_env | {"GUARDRAIL_CONFIG": custom_config(tmp_path, lock=path)})
    async with serve(create_app(settings)) as url, agent_client(url) as client:
        names = {t.name for t in (await client.list_tools()).tools}
        assert "desk.send_email" not in names
        assert "desk.read_ticket" in names
        email = {"to": "a@shop.example", "subject": "s", "body": "b"}
        assert (await client.call_tool("desk.send_email", email)).is_error
    assert desk_server.effects == []


async def test_shared_limit_is_exact_under_concurrency(clean_db: Database) -> None:
    limit = RateLimit(calls=10, per_seconds=60)
    async with asyncpg.create_pool(clean_db.app_url, min_size=8, max_size=8) as pool:
        limiter = PostgresRateLimiter(pool)
        results = await asyncio.gather(*(limiter.acquire("k", limit, 1_000) for _ in range(40)))
    assert sum(results) == 10


async def test_tool_limit_applies_across_requests(gateway_url: str) -> None:
    refund = {"order_id": 5001, "amount": 1, "reason": "x"}
    async with agent_client(gateway_url) as client:
        results = [await client.call_tool("desk.issue_refund", refund) for _ in range(6)]
    assert [r.is_error for r in results] == [False] * 5 + [True]
    assert len(desk_server.effects) == 5


async def test_calls_are_refused_when_the_database_fails(
    gateway_url: str, database: Database
) -> None:
    owner = await asyncpg.connect(database.owner_url)
    await owner.execute("ALTER TABLE rate_limits RENAME TO rate_limits_gone")
    try:
        async with agent_client(gateway_url) as client:
            result = await client.call_tool("desk.list_tickets", {})
    finally:
        await owner.execute("ALTER TABLE rate_limits_gone RENAME TO rate_limits")
        await owner.close()
    assert result.is_error
    assert "could not be evaluated" in text_of(result)


async def test_gateway_login_cannot_change_the_schema(clean_db: Database) -> None:
    connection = await asyncpg.connect(clean_db.app_url)
    try:
        for statement in ("CREATE TABLE x (id int)", "DROP TABLE rate_limits"):
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(statement)
    finally:
        await connection.close()


def test_startup_fails_without_a_usable_policy(gateway_env: dict[str, str], tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    env = gateway_env | {"GUARDRAIL_CONFIG": custom_config(tmp_path, policy=policy)}
    with pytest.raises(PolicyError):
        create_app(load_settings(env))
    shipped = (ROOT / "policies" / "support-desk.yaml").read_text()
    policy.write_text(shipped.replace("reporting-agent:", "renamed-agent:"))
    with pytest.raises(ConfigError, match="reporting-agent"):
        create_app(load_settings(env))
