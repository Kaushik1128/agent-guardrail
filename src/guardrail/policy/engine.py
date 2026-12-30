"""Decides what happens to a tool call. No I/O except the rate limiter it is given."""

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.validators import validator_for
from referencing import Registry

from guardrail.canonical import canonical_json
from guardrail.policy.limits import RateLimiter
from guardrail.policy.model import Policy, ToolGrant

logger = logging.getLogger(__name__)

MAX_ARGUMENT_CHARS = 64_000


class Effect(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    HOLD = "hold"


@dataclass(frozen=True, slots=True)
class Call:
    """A tool call as the engine sees it. `input_schema` is None for an unknown tool."""

    agent_id: str
    role: str
    tool: str
    arguments: Mapping[str, Any]
    input_schema: Mapping[str, Any] | None
    now_us: int


@dataclass(frozen=True, slots=True)
class Decision:
    """The outcome. `reason` never contains argument values, which may be secret or hostile."""

    effect: Effect
    rule: str
    reason: str


def _deny(rule: str, reason: str) -> Decision:
    return Decision(Effect.DENY, rule, reason)


async def evaluate(policy: Policy, call: Call, limiter: RateLimiter) -> Decision:
    """Evaluate a call. Any unexpected failure is a denial."""
    try:
        return await _evaluate(policy, call, limiter)
    except Exception:
        logger.exception("policy evaluation failed for tool %r", call.tool)
        return _deny("error", "The policy could not be evaluated.")


async def _evaluate(policy: Policy, call: Call, limiter: RateLimiter) -> Decision:
    role = policy.roles.get(call.role)
    if role is None:
        return _deny("role", "This agent's role has no permissions.")
    # Counted before anything else so that probing with denied calls is limited too.
    if not await limiter.acquire(f"agent:{call.agent_id}", role.rate_limit, call.now_us):
        return _deny("rate_limit.agent", "This agent is calling tools too often. Try later.")

    grant = role.tools.get(call.tool)
    if grant is None or call.input_schema is None:
        return _deny("grant", "This agent may not use this tool.")
    if problem := _malformed(call.arguments, call.input_schema):
        return _deny("schema", problem)
    for index, check in enumerate(grant.require):
        if not check.holds(call.arguments):
            return _deny(f"require[{index}]", f"Argument {check.arg!r} is not permitted by policy.")

    if grant.rate_limit and not await limiter.acquire(
        f"agent:{call.agent_id}:tool:{call.tool}", grant.rate_limit, call.now_us
    ):
        return _deny("rate_limit.tool", "This tool is being called too often. Try later.")
    if reason := _needs_approval(grant, call.arguments):
        return Decision(Effect.HOLD, "approval", reason)
    return Decision(Effect.ALLOW, "grant", "Permitted by policy.")


def _malformed(arguments: Mapping[str, Any], schema: Mapping[str, Any]) -> str | None:
    if len(canonical_json(dict(arguments))) > MAX_ARGUMENT_CHARS:
        return "The arguments are too large."
    # An argument the tool did not declare is one the reviewer of the policy never saw.
    if set(arguments) - set(schema.get("properties", {})):
        return "The call has arguments that the tool does not declare."
    validator = validator_for(schema, default=Draft202012Validator)
    # An empty registry stops a hostile schema from making the gateway fetch a remote `$ref`.
    if not validator(schema, registry=Registry()).is_valid(dict(arguments)):
        return "The arguments do not match the tool's input schema."
    return None


def _needs_approval(grant: ToolGrant, arguments: Mapping[str, Any]) -> str | None:
    if grant.approval is None:
        return None
    if grant.approval == "always":
        return "Every call to this tool needs approval."
    for check in grant.approval.unless:
        if not check.holds(arguments):
            return f"Argument {check.arg!r} is outside the range that is approved automatically."
    return None
