import math
from pathlib import Path
from typing import Any

import pytest
import yaml

from guardrail.policy import Call, Decision, Effect, Policy, PolicyError, evaluate, load_policy
from guardrail.policy.limits import MemoryRateLimiter
from guardrail.policy.model import Check, RateLimit

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "amount": {"type": "number"},
        "reason": {"type": "string"},
        "note": {"type": "string"},
    },
    "required": ["amount"],
}


def make_policy(tools: dict[str, Any], calls: int = 100) -> Policy:
    return Policy.model_validate(
        {
            "schema_version": 1,
            "id": "test",
            "revision": 1,
            "roles": {
                "clerk": {"rate_limit": {"calls": calls, "per_seconds": 60}, "tools": tools},
                "guest": {"rate_limit": {"calls": calls, "per_seconds": 60}, "tools": {}},
            },
        }
    )


REFUNDS = make_policy(
    {
        "refund": {
            "require": [
                {"arg": "amount", "gt": 0, "lte": 500},
                {"arg": "reason", "max_length": 10, "optional": True},
            ],
            "approval": {"unless": [{"arg": "amount", "lte": 50}]},
        }
    }
)


async def decide(
    policy: Policy = REFUNDS,
    arguments: dict[str, Any] | None = None,
    *,
    role: str = "clerk",
    tool: str = "refund",
    schema: dict[str, Any] | None = SCHEMA,
    limiter: Any = None,
    now_us: int = 0,
    agent_id: str = "a1",
) -> Decision:
    call = Call(agent_id, role, tool, arguments or {}, schema, now_us)
    return await evaluate(policy, call, limiter or MemoryRateLimiter())


@pytest.mark.parametrize(
    ("arguments", "effect"),
    [
        ({"amount": 50}, Effect.ALLOW),
        ({"amount": 50, "reason": "broken"}, Effect.ALLOW),
        ({"amount": 50.01}, Effect.HOLD),
        ({"amount": 500}, Effect.HOLD),
        ({"amount": 500.01}, Effect.DENY),
        ({"amount": 0}, Effect.DENY),
        ({"amount": -5}, Effect.DENY),
        ({"amount": 5, "reason": "x" * 11}, Effect.DENY),
    ],
)
async def test_argument_boundaries(arguments: dict[str, Any], effect: Effect) -> None:
    assert (await decide(arguments=arguments)).effect is effect


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"amount": None},
        {"amount": "5"},
        {"amount": True},
        {"amount": [5]},
        {"amount": math.nan},
        {"amount": math.inf},
        {"amount": 5, "bcc": "x"},
        {"amount": 5, "note": "x" * 70_000},
    ],
)
async def test_malformed_arguments_are_denied(arguments: dict[str, Any]) -> None:
    assert (await decide(arguments=arguments)).effect is Effect.DENY


async def test_everything_not_granted_is_denied() -> None:
    fine = {"amount": 5}
    assert (await decide(arguments=fine, role="guest")).rule == "grant"
    assert (await decide(arguments=fine, role="nobody")).rule == "role"
    assert (await decide(arguments=fine, tool="REFUND")).rule == "grant"
    assert (await decide(arguments=fine, schema=None)).rule == "grant"


async def test_approval_always_holds() -> None:
    policy = make_policy({"refund": {"approval": "always"}})
    assert (await decide(policy, {"amount": 1})).effect is Effect.HOLD


async def test_limiter_failure_denies() -> None:
    class Broken:
        async def acquire(self, *_: Any) -> bool:
            raise ConnectionError("database down")

    decision = await decide(arguments={"amount": 5}, limiter=Broken())
    assert (decision.effect, decision.rule) == (Effect.DENY, "error")


async def test_remote_schema_references_are_not_fetched() -> None:
    schema = {"type": "object", "properties": {"amount": {"$ref": "http://127.0.0.1:9/schema"}}}
    decision = await decide(arguments={"amount": 5}, schema=schema)
    assert (decision.effect, decision.rule) == (Effect.DENY, "error")


async def test_reason_does_not_repeat_argument_values() -> None:
    decision = await decide(arguments={"amount": 5, "reason": "hunter2-is-my-password"})
    assert decision.effect is Effect.DENY
    assert "hunter2" not in decision.reason


async def test_denied_calls_use_up_the_agent_limit() -> None:
    policy, limiter = make_policy({}, calls=2), MemoryRateLimiter()
    rules = [(await decide(policy, tool=f"t{i}", limiter=limiter)).rule for i in range(3)]
    assert rules == ["grant", "grant", "rate_limit.agent"]


async def test_tool_limit_is_per_agent_and_ignores_denied_calls() -> None:
    limit = {"calls": 1, "per_seconds": 60}
    policy = make_policy(
        {"refund": {"require": [{"arg": "amount", "lte": 9}], "rate_limit": limit}}
    )
    limiter = MemoryRateLimiter()
    assert (await decide(policy, {"amount": 10}, limiter=limiter)).rule == "require[0]"
    assert (await decide(policy, {"amount": 1}, limiter=limiter)).effect is Effect.ALLOW
    assert (await decide(policy, {"amount": 1}, limiter=limiter)).rule == "rate_limit.tool"
    other = await decide(policy, {"amount": 1}, limiter=limiter, agent_id="a2")
    assert other.effect is Effect.ALLOW


async def test_limiter_allows_a_burst_then_a_steady_rate() -> None:
    limiter, limit, second = MemoryRateLimiter(), RateLimit(calls=3, per_seconds=30), 1_000_000
    assert [await limiter.acquire("k", limit, 0) for _ in range(4)] == [True, True, True, False]
    assert not await limiter.acquire("k", limit, 10 * second - 1)
    assert await limiter.acquire("k", limit, 10 * second)
    assert not await limiter.acquire("k", limit, 10 * second)


def test_booleans_and_numbers_are_not_interchangeable() -> None:
    assert not Check(arg="x", equals=1).holds({"x": True})
    assert not Check(arg="x", one_of=(True,)).holds({"x": 1})
    assert Check(arg="x", equals=False).holds({"x": False})


def test_patterns_match_the_whole_value() -> None:
    check = Check(arg="x", matches="T-[0-9]+")
    assert check.holds({"x": "T-1"})
    assert not any(check.holds({"x": v}) for v in ("T-1\n", "xT-1", "T-1; drop", "T-\u0661"))


VALID = (Path(__file__).parents[2] / "policies" / "support-desk.yaml").read_text()


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[]",
        VALID.replace("schema_version: 1", "schema_version: 2"),
        VALID.replace("require:", "requires:", 1),
        VALID.replace("lte: 50 ", "lte: '50' "),
        VALID.replace("T-[0-9]", "T-[0-9"),
        VALID.replace("      desk.list_tickets: {}", "      desk.read_ticket: {}"),
        VALID.replace("{ arg: order_id, gte: 1 }", "{ arg: order_id }"),
        VALID.replace("revision: 1", "revision: 0"),
    ],
)
def test_bad_policy_files_are_rejected(tmp_path: Path, text: str) -> None:
    assert text != VALID
    path = tmp_path / "policy.yaml"
    path.write_text(text)
    with pytest.raises(PolicyError):
        load_policy(path)


def test_digest_changes_with_any_edit(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    digests = set()
    for text in (VALID, VALID + "\n# comment\n"):
        path.write_text(text)
        digests.add(load_policy(path).digest)
    assert len(digests) == 2
    assert yaml.safe_load(VALID)["id"] == "support-desk"
