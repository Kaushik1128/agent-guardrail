"""The MCP server that agents talk to."""

import logging
import time
from dataclasses import replace
from typing import Any

from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp_types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
)

from guardrail import __version__
from guardrail.auth import Agent
from guardrail.policy import Call, Decision, Effect, Policy, evaluate
from guardrail.policy.limits import RateLimiter
from guardrail.untrusted import ToolLock, inspect_result
from guardrail.upstream import CatalogTool, UpstreamError, Upstreams

logger = logging.getLogger(__name__)


def refusal(message: str) -> CallToolResult:
    """A failure the model can read, as opposed to a protocol error."""
    return CallToolResult(content=[TextContent(text=message)], is_error=True)


def _agent(ctx: ServerRequestContext[Any]) -> Agent:
    # Set by EdgeGuard. A missing agent raises, which fails the request.
    agent = ctx.request.state.agent if ctx.request is not None else None
    if not isinstance(agent, Agent):
        raise RuntimeError("request has no authenticated agent")
    return agent


class Gateway:
    """Handles `tools/list` and `tools/call` on behalf of the tool servers."""

    def __init__(
        self, upstreams: Upstreams, policy: Policy, lock: ToolLock, limiter: RateLimiter
    ) -> None:
        self._upstreams = upstreams
        self._policy = policy
        self._lock = lock
        self._limiter = limiter

    async def list_tools(
        self, ctx: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        """List only the tools this agent may call and whose definitions were reviewed."""
        role = _agent(ctx).role
        tools = [
            tool.definition.model_copy(update={"name": tool.name, "meta": None, "icons": None})
            for tool in (await self._upstreams.tools()).values()
            if self._policy.grant(role, tool.name)
            and self._lock.accepts(tool.name, tool.definition)
        ]
        return ListToolsResult(tools=tools)

    async def call_tool(
        self, ctx: ServerRequestContext[Any], params: CallToolRequestParams
    ) -> CallToolResult:
        agent = _agent(ctx)
        arguments = params.arguments or {}
        tool = await self._reviewed_tool(params.name)
        decision = await self._decide(agent, params.name, arguments, tool)
        logger.info(
            "decision agent=%s tool=%r effect=%s rule=%s",
            agent.id,
            params.name,
            decision.effect,
            decision.rule,
        )
        if decision.effect is Effect.ALLOW and tool is not None:
            return await self._execute(tool, arguments)
        if decision.effect is Effect.HOLD:
            return refusal(f"Not run: {decision.reason} Approvals are not available yet.")
        return refusal(f"Denied: {decision.reason}")

    async def _reviewed_tool(self, name: str) -> CatalogTool | None:
        tool = (await self._upstreams.tools()).get(name)
        if tool is not None and not self._lock.accepts(name, tool.definition):
            logger.warning("tool %r differs from its reviewed definition", name)
            return None
        return tool

    async def _decide(
        self, agent: Agent, name: str, arguments: dict[str, Any], tool: CatalogTool | None
    ) -> Decision:
        call = Call(
            agent_id=agent.id,
            role=agent.role,
            tool=name,
            arguments=arguments,
            input_schema=tool.definition.input_schema if tool else None,
            now_us=time.time_ns() // 1000,
        )
        decision = await evaluate(self._policy, call, self._limiter)
        if decision.rule == "grant" and decision.effect is Effect.DENY and tool is None:
            # Same message for agents, but operators need to tell the two causes apart.
            return replace(decision, rule="unknown_or_changed_tool")
        return decision

    async def _execute(self, tool: CatalogTool, arguments: dict[str, Any]) -> CallToolResult:
        try:
            result = await self._upstreams.call(tool, arguments)
        except UpstreamError as exc:
            logger.exception("call to %r failed", tool.name)
            return refusal(f"The call may or may not have taken effect: {exc}.")
        try:
            inspected = inspect_result(result)
        except ValueError:
            return refusal("The tool ran, but its result is too large to return.")
        if inspected.flagged:
            logger.warning("result of %r contains instruction-like text", tool.name)
        return inspected.result

    def build_server(self) -> Server[Any]:
        return Server(
            "agent-guardrail",
            version=__version__,
            on_list_tools=self.list_tools,
            on_call_tool=self.call_tool,
            get_tool_input_schema=self._upstreams.known_schema,
        )
