"""MCP over stdio only. No network listener or host command passthrough."""
from asyncio import to_thread
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

Action = Literal['start', 'resume', 'shutdown', 'desktop_shutdown', 'suspend', 'checkpoint', 'cancel_sysprep', 'file_trial']
Goal = Literal['running', 'off', 'suspended']


def server(engine):
    app = FastMCP('VM Hand', instructions=(
        'Start with inventory and probe. Only aliases in the local policy are in scope. '
        'Plan before changing power. Persist one request_id per intent. On a disconnect, '
        'read receipt, never create a replacement request. Never ask for credentials.'), log_level='ERROR')
    read = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

    @app.tool(annotations=read)
    def inventory() -> dict[str, Any]:
        """List local VM aliases and operator-approved actions, without raw VMX paths."""
        return engine.call('inventory')

    @app.tool(annotations=read)
    async def inspect(vm: str) -> dict[str, Any]:
        """Read power, disk lock, host memory and review hold. Unknown is not off."""
        return await to_thread(engine.call, 'inspect', vm=vm)

    @app.tool(annotations=read)
    async def probe(vm: str) -> dict[str, Any]:
        """Check snapshot count and Tools access separately. A log hint does not prove login."""
        return await to_thread(engine.call, 'probe', vm=vm)

    @app.tool(annotations=read)
    async def wait(vm: str, goal: Goal, seconds: int = 20) -> dict[str, Any]:
        """Wait 1–90 seconds for a power state, without issuing or repeating an action."""
        return await to_thread(engine.call, 'wait', vm=vm, goal=goal, seconds=seconds)

    @app.tool(annotations=read)
    async def plan(vm: str, action: Action) -> dict[str, Any]:
        """Preflight an allowed action. This is neither a reservation nor new permission."""
        return await to_thread(engine.call, 'plan', vm=vm, action=action)

    @app.tool(annotations=read)
    def receipt(vm: str, request_id: str) -> dict[str, Any]:
        """Read a prior action. Only verified means the expected result was observed."""
        return engine.call('receipt', vm=vm, request_id=request_id)

    @app.tool(annotations=read)
    async def restore_review(vm: str, anchor: str, safety: str) -> dict[str, Any]:
        """Compare two verified offline checkpoint request IDs. Never authorizes or performs a restore."""
        return await to_thread(engine.call, 'restore_review', vm=vm, anchor=anchor, safety=safety)

    if any(t.pipe for t in engine.policy.targets.values()):
        @app.tool(annotations=read)
        async def job_result(vm: str, request_id: str) -> dict[str, Any]:
            """Verify a prior file trial locally or query its guest result. Does not replay or clear a hold."""
            return await to_thread(engine.call, 'job_result', vm=vm, request_id=request_id)

        @app.tool(annotations=read)
        async def guest_panel(vm: str) -> dict[str, Any]:
            """Inspect the verified Sysprep dialog via a local guest session. Never returns pixels or text."""
            return await to_thread(engine.call, 'guest_panel', vm=vm)

    if any(t.actions for t in engine.policy.targets.values()):
        @app.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                              idempotentHint=True, openWorldHint=False))
        async def apply(vm: str, action: Action, request_id: str) -> dict[str, Any]:
            """Apply once using an 8–48 char lowercase ID starting with a letter. Start samples
            memory for 120 seconds. Only shut down idle guests. On ambiguity stop and inspect receipt."""
            return await to_thread(engine.call, 'apply', vm=vm, action=action, request_id=request_id)

    return app
