"""The MCP server that agents talk to."""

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
from guardrail.upstream import UpstreamError, Upstreams


def refusal(message: str) -> CallToolResult:
    """A failure the model can read, as opposed to a protocol error."""
    return CallToolResult(content=[TextContent(text=message)], is_error=True)


class Gateway:
    """Handles `tools/list` and `tools/call` on behalf of the tool servers."""

    def __init__(self, upstreams: Upstreams) -> None:
        self._upstreams = upstreams

    async def list_tools(
        self, ctx: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        tools = (await self._upstreams.tools()).values()
        return ListToolsResult(
            tools=[t.definition.model_copy(update={"name": t.name}) for t in tools]
        )

    async def call_tool(
        self, ctx: ServerRequestContext[Any], params: CallToolRequestParams
    ) -> CallToolResult:
        tool = (await self._upstreams.tools()).get(params.name)
        if tool is None:
            return refusal(f"Unknown tool: {params.name}")
        try:
            result = await self._upstreams.call(tool, params.arguments or {})
        except UpstreamError as exc:
            return refusal(str(exc))
        # Upstream `_meta` is dropped: it is unverified data addressed to the client application.
        return CallToolResult(
            content=result.content,
            structured_content=result.structured_content,
            is_error=result.is_error,
        )

    def build_server(self) -> Server[Any]:
        return Server(
            "agent-guardrail",
            version=__version__,
            on_list_tools=self.list_tools,
            on_call_tool=self.call_tool,
            get_tool_input_schema=self._upstreams.known_schema,
        )
