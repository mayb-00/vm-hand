"""MCP over stdio only. No network listener or host command passthrough."""
from asyncio import to_thread
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import StrictInt

Action = Literal['start', 'desktop_open', 'desktop_start', 'desktop_resume', 'resume', 'shutdown', 'desktop_shutdown', 'suspend', 'checkpoint', 'cancel_sysprep', 'file_trial', 'file_sample', 'tools_trial', 'tools_window', 'tools_transfer', 'tools_form', 'tools_inventory', 'tools_session', 'tools_batch_form', 'workspace_push', 'workspace_pull', 'workspace_clear', 'workspace_run', 'workspace_batch', 'link_up', 'link_down']
Goal = Literal['running', 'off', 'suspended']
Intent = Literal['running', 'off', 'suspended', 'panel', 'file_trial', 'file_sample', 'tools_trial', 'tools_window', 'tools_transfer', 'tools_form', 'tools_inventory', 'tools_session', 'tools_batch_form', 'workspace_push', 'workspace_pull', 'workspace_clear', 'workspace_run', 'workspace_batch', 'link_up', 'link_down', 'checkpoint', 'recover', 'experiment', 'desktop_open']


def server(engine):
    app = FastMCP('VM Hand', instructions=(
        'Start with inventory then guide. For an interrupted request use guide with goal recover. Only aliases in the local policy are in scope. '
        'Plan before changing power. Persist one request_id per intent. On a disconnect, '
        'read receipt, never create a replacement request. Never ask for credentials.'), log_level='ERROR')
    read = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

    @app.tool(annotations=read)
    def inventory() -> dict[str, Any]:
        """List local VM aliases and operator-approved actions, without raw VMX paths."""
        return engine.call('inventory')

    @app.tool(annotations=read)
    async def desktop_readiness(vm: str) -> dict[str, Any]:
        """Check cold Workstation foreground without taking focus. Point-in-time only, not boot approval."""
        return await to_thread(engine.call, 'desktop_readiness', vm=vm)

    @app.tool(annotations=read)
    async def memory_margin(vm: str, controller_mib: int = 0, seconds: int = 0) -> dict[str, Any]:
        """Observe spare MiB after optional extra controller budget for 0–120 seconds. Never authorizes boot."""
        return await to_thread(engine.call, 'memory_margin', vm=vm, controller_mib=controller_mib, seconds=seconds)

    @app.tool(annotations=read)
    async def guide(vm: str, goal: Intent, request_id: str | None = None) -> dict[str, Any]:
        """Suggest a read-only next call. For recover pass the original request ID. For experiment use the invited ID or pass the original experiment ID as request_id."""
        return await to_thread(engine.call, 'guide', vm=vm, goal=goal, request_id=request_id)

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
        """Preflight an allowed action. Link plans briefly open native menus, never toggle. No reservation or grant."""
        return await to_thread(engine.call, 'plan', vm=vm, action=action)

    @app.tool(annotations=read)
    def receipt(vm: str, request_id: str) -> dict[str, Any]:
        """Read a prior action. Only verified means the expected result was observed."""
        return engine.call('receipt', vm=vm, request_id=request_id)

    @app.tool(annotations=read)
    async def diagnose(vm: str, experiment_id: str) -> dict[str, Any]:
        """Explain local experiment evidence without querying the VM, retrying or releasing a hold."""
        return await to_thread(engine.call, 'diagnose', vm=vm, experiment_id=experiment_id)

    @app.tool(annotations=read)
    async def verify_restoration(vm: str, experiment_id: str, probe_id: str) -> dict[str, Any]:
        """Verify recorded cold recovery and a separate fresh-login absence probe, not the whole disk."""
        return await to_thread(engine.call,'verify_restoration',vm=vm,experiment_id=experiment_id,probe_id=probe_id)

    @app.tool(annotations=read)
    async def form_result(vm: str, experiment_id: str) -> dict[str, Any]:
        """Compare the recovered form measurements with UTF-16 expectations and show scoped changes."""
        return await to_thread(engine.call,'form_result',vm=vm,experiment_id=experiment_id)

    @app.tool(annotations=read)
    async def installation_result(vm: str, experiment_id: str) -> dict[str, Any]:
        """Read a reviewed per-user MSI round trip and registry change counts. No install or retry."""
        return await to_thread(engine.call, 'installation_result', vm=vm, experiment_id=experiment_id)

    @app.tool(annotations=read)
    async def plan_form(vm: str, target_sha256: str, input_label: str, action_label: str, result_label: str,
                        initial: str, watch: str='-', marker_sha256: str='-', cohort: str | None=None) -> dict[str, Any]:
        """Design a UTF-16 measurement trial from approved public captions. No executable, input text or VM access."""
        return await to_thread(engine.call,'plan_form',vm=vm,target_sha256=target_sha256,input_label=input_label,
                               action_label=action_label,result_label=result_label,initial=initial,watch=watch,
                               marker_sha256=marker_sha256,cohort=cohort)

    @app.tool(annotations=read)
    async def plan_research(vm: str, research_id: str, goal: str, tasks: str) -> dict[str, Any]:
        """Bind a public goal to ordered JSON tasks (kind, intent and approved hashes). No invitations or execution."""
        return await to_thread(engine.call,'plan_research',vm=vm,research_id=research_id,goal=goal,tasks=tasks)

    @app.tool(annotations=read)
    async def research_report(vm: str, research_id: str, goal: str, tasks: str, approvals: str,
                              through: StrictInt | None = None) -> dict[str, Any]:
        """Recheck ordered evidence. Approvals is JSON mapping each study key to its exact approval digest."""
        return await to_thread(engine.call,'research_report',vm=vm,research_id=research_id,goal=goal,tasks=tasks,
                               approvals=approvals,through=through)

    @app.tool(annotations=read)
    async def plan_study(vm: str, study_id: str, goal: str, operation: str, label: str, target_sha256: str) -> dict[str, Any]:
        """Draft probe-field, field-roundtrip, disposable-checkbox, disposable-group-checkbox or disposable-layout-checkbox (Group::Label, flat equivalent allowed only for layout)."""
        return await to_thread(engine.call,'plan_study',vm=vm,study_id=study_id,goal=goal,operation=operation,
                               label=label,target_sha256=target_sha256)

    @app.tool(annotations=read)
    async def study_result(vm: str, study_id: str, goal: str, operation: str, label: str,
                           target_sha256: str, approval_sha256: str) -> dict[str, Any]:
        """Read-only verification of both retired study goals. Not proof of disk restoration."""
        return await to_thread(engine.call,'study_result',vm=vm,study_id=study_id,goal=goal,operation=operation,
                               label=label,target_sha256=target_sha256,approval_sha256=approval_sha256)

    @app.tool(annotations=read)
    async def ui_map(vm: str, experiment_id: str, target_sha256: str, role: str | None = None,
                     ancestor_index: StrictInt | None = None, projection_sha256: str | None = None) -> dict[str, Any]:
        """Recorded Win32 or UIA tree. Optional exact role; strict descendants require the original projection hash. Structural matches only, not consent."""
        return await to_thread(engine.call,'ui_map',vm=vm,experiment_id=experiment_id,target_sha256=target_sha256,
                               role=role,ancestor_index=ancestor_index,projection_sha256=projection_sha256)

    @app.tool(annotations=read)
    async def probe_options(vm: str, experiment_id: str, target_sha256: str) -> dict[str, Any]:
        """Read automatic derivation options for an independently identified target. Not approval or dispatch."""
        return await to_thread(engine.call,'probe_options',vm=vm,experiment_id=experiment_id,target_sha256=target_sha256)

    @app.tool(annotations=read)
    async def plan_checkbox(vm: str, experiment_id: str, label: str) -> dict[str, Any]:
        """Draft only: one reviewed UIA checkbox with a public label. No interaction or staging."""
        return await to_thread(engine.call, 'plan_checkbox', vm=vm, experiment_id=experiment_id, label=label)

    @app.tool(annotations=read)
    async def plan_field(vm: str, experiment_id: str, label: str) -> dict[str, Any]:
        """Draft a synthetic field test from a verified GUI survey. Use a public label only. No execution."""
        return await to_thread(engine.call, 'plan_field', vm=vm, experiment_id=experiment_id, label=label)

    @app.tool(annotations=read)
    async def experiment_report(vm: str, experiment_id: str) -> dict[str, Any]:
        """Rebuild the verified experiment summary, evidence IDs, and separate cold recovery status offline."""
        return await to_thread(engine.call, 'experiment_report', vm=vm, experiment_id=experiment_id)

    @app.tool(annotations=read)
    async def wait_experiment(vm: str, experiment_id: str, seconds: int = 30) -> dict[str, Any]:
        """Wait 1–120 seconds for an invited operator to retire or stop. Inspect status; timeout is not retry permission."""
        return await to_thread(engine.call, 'wait_experiment', vm=vm, experiment_id=experiment_id, seconds=seconds)

    @app.tool(annotations=read)
    async def collect_results(vm: str, experiment_id: str) -> dict[str, Any]:
        """Verify a completed multi-output experiment offline. Return slot sizes and hashes, never bytes or paths."""
        return await to_thread(engine.call, 'collect_results', vm=vm, experiment_id=experiment_id)

    @app.tool(annotations=read)
    async def experiment_status(vm: str, experiment_id: str) -> dict[str, Any]:
        """Review a cold experiment by its original workspace key. Offline, no dispatch. Only status verified means complete."""
        return await to_thread(engine.call, 'experiment_status', vm=vm, experiment_id=experiment_id)

    @app.tool(annotations=read)
    async def reconcile(vm: str, request_ids: list[str]) -> dict[str, Any]:
        """Read 1–64 distinct original IDs without VM access. Check status, not just ok. Never resubmit missing IDs."""
        return await to_thread(engine.call, 'reconcile', vm=vm, request_ids=request_ids)

    @app.tool(annotations=read)
    async def baseline_check(vm: str, node: int) -> dict[str, Any]:
        """Compare an operator-recorded snapshot lineage. Never registers, creates, or reverts a snapshot."""
        return await to_thread(engine.call, 'baseline_check', vm=vm, node=node)

    @app.tool(annotations=read)
    async def restore_review(vm: str, anchor: str, safety: str) -> dict[str, Any]:
        """Compare two verified offline checkpoint request IDs. Never authorizes or performs a restore."""
        return await to_thread(engine.call, 'restore_review', vm=vm, anchor=anchor, safety=safety)

    @app.tool(annotations=read)
    async def job_result(vm: str, request_id: str, cross_check: bool = False) -> dict[str, Any]:
        """Verify collected workspace archives locally. For J trials cross_check requires both copies. Never reruns."""
        return await to_thread(engine.call, 'job_result', vm=vm, request_id=request_id, cross_check=cross_check)

    @app.tool(annotations=read)
    async def verify_adaptation(vm: str, experiment_id: str, goal: str, source_goal: str, contract_sha256: str) -> dict[str, Any]:
        """Check both goal reports against the original field contract, runner, target and derived plan."""
        return await to_thread(engine.call,'verify_adaptation',vm=vm,experiment_id=experiment_id,goal=goal,
                               source_goal=source_goal,contract_sha256=contract_sha256)

    @app.tool(annotations=read)
    async def deliver_goal(vm: str, experiment_id: str, goal: str, probe_id: str | None = None, expected_marker: str | None = None) -> dict[str, Any]:
        """Verify output contract. For form assertions pass independent expected_marker digest or '-' if unwatched. Optional probe requires a digest."""
        return await to_thread(engine.call,'deliver_goal',vm=vm,experiment_id=experiment_id,goal=goal,probe_id=probe_id,expected_marker=expected_marker)

    @app.tool(annotations=read)
    async def follow_goal(vm: str, experiment_id: str, goal: str) -> dict[str, Any]:
        """Observe an exact previously approved public goal. After disconnect use this, never resubmit."""
        return await to_thread(engine.call,'follow_goal',vm=vm,experiment_id=experiment_id,goal=goal)

    if any(t.pipe for t in engine.policy.targets.values()):
        @app.tool(annotations=read)
        async def guest_status(vm: str) -> dict[str, Any]:
            """Only for S mode. Read timer, active console input desktop and network flags. No credentials or internet probe."""
            return await to_thread(engine.call, 'guest_status', vm=vm)

        @app.tool(annotations=read)
        async def guest_ping(vm: str, transport_only: bool = False) -> dict[str, Any]:
            """Check an R/C/J session without credentials. transport_only checks an idle host pipe with no frames. Not U mode."""
            return await to_thread(engine.call, 'guest_ping', vm=vm, transport_only=transport_only)

        @app.tool(annotations=read)
        async def guest_panel(vm: str) -> dict[str, Any]:
            """Inspect the verified Sysprep dialog via a local guest session. Never returns pixels or text."""
            return await to_thread(engine.call, 'guest_panel', vm=vm)

    if any(t.experiment for t in engine.policy.targets.values()):
        request = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False)

        @app.tool(annotations=request)
        async def pursue_goal(vm: str, experiment_id: str, goal: str) -> dict[str, Any]:
            """Request one reviewed invitation by exact public goal once; after submission use follow_goal."""
            return await to_thread(engine.call,'pursue_goal',vm=vm,experiment_id=experiment_id,goal=goal)

        @app.tool(annotations=request)
        def run_experiment(vm: str, experiment_id: str) -> dict[str, Any]:
            """Signal one pre-approved operator waiting for this exact experiment. Check experiment_status; never resubmit."""
            return engine.call('run_experiment', vm=vm, experiment_id=experiment_id)

        @app.tool(annotations=request)
        def stop_experiment(vm: str, experiment_id: str) -> dict[str, Any]:
            """Request a cooperative stop at the next checkpoint. Does not kill running work or force power off."""
            return engine.call('stop_experiment', vm=vm, experiment_id=experiment_id)

    if any(t.actions for t in engine.policy.targets.values()):
        @app.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                              idempotentHint=True, openWorldHint=False))
        async def apply(vm: str, action: Action, request_id: str) -> dict[str, Any]:
            """Apply once using an 8–48 char lowercase ID starting with a letter. Start samples
            memory for 120 seconds. Only shut down idle guests. On ambiguity stop and inspect receipt."""
            return await to_thread(engine.call, 'apply', vm=vm, action=action, request_id=request_id)

    return app
