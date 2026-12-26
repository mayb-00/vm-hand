"""Goal-level navigation. Never creates grants, dispatches actions or invents new IDs."""
from .policy import BROKER_ACTIONS, WORKSPACE_ACTIONS, Denied, require

GOALS = ('running', 'off', 'suspended', 'panel', 'file_trial', 'file_sample', *BROKER_ACTIONS, 'link_up', 'link_down', 'checkpoint', 'recover', 'experiment', 'desktop_open')


def suggest(engine, vm, goal, request_id=None):
    engine.policy.current()
    require(goal in GOALS, 'unknown_goal')
    target = engine.policy.target(vm)
    result = dict(vm=vm, goal=goal, dispatched=False)

    def step(status, reason, tool=None, **kwargs):
        engine.policy.current()
        return dict(**result, status=status, reason=reason,
                    next_call={'tool': tool, 'arguments': dict(vm=vm, **kwargs)} if tool else None)

    if goal == 'experiment':
        key = request_id if request_id is not None else target.experiment
        if not key:
            return step('blocked', 'experiment_id_required')
        try:
            status = engine.experiment_status(vm, key)
        except Denied as exc:
            return step('review', str(exc))
        result['experiment_id'] = key
        state = status['status']
        result['experiment_status'] = state
        if state == 'verified':
            return step('observed', 'verify_local_report', 'experiment_report', experiment_id=key)
        if state in ('closed', 'review', 'stop_requested') or status.get('stop_requested'):
            prior = status.get('next_receipt')
            if prior:
                return step('review', 'do_not_repeat', 'receipt', request_id=prior)
            return step('review', 'do_not_repeat')
        if state == 'available':
            if status.get('goal_required'):
                result['goal_required'] = True
                return step('check', 'exact_goal_required', 'experiment_status', experiment_id=key)
            return step('check', 'invitation_available', 'experiment_status', experiment_id=key)
        return step('check', 'observe_without_resubmitting', 'experiment_status', experiment_id=key)
    if goal == 'recover':
        require(request_id is not None, 'request_id_required')
        try:
            prior = engine.receipt(vm, request_id)
        except Denied as exc:
            return step('review', str(exc))
        result['receipt'] = prior
        if prior['action'] in ('workspace_pull', 'workspace_run', 'workspace_batch') and prior['stage'] == 'verified':
            return step('review' if prior['held'] else 'check', 'verify_local_archive', 'job_result', request_id=request_id)
        if prior['action'] in ('file_trial', 'file_sample') and target.pipe and prior['stage'] in ('verified', 'dispatched', 'unconfirmed'):
            return step('review' if prior['held'] else 'check', 'verify_result_only', 'job_result', request_id=request_id)
        if prior['held'] or prior['stage'] != 'verified':
            return step('review', 'do_not_repeat')
        return step('check', 'prior_verified_check_current', 'inspect')
    require(request_id is None, 'use_recover_for_prior_request')
    state = engine.inspect(vm)
    power = state['power']
    result.update(power=power, held=state['held'])
    if state['held']:
        return step('review', 'operator_review_required')
    if power not in ('running', 'off', 'suspended'):
        return step('review', 'unknown_power')
    if power == goal:
        return step('observed', 'power_only')
    if goal == 'panel':
        if not target.pipe:
            return step('blocked', 'panel_disabled')
        if power != 'running':
            return step('blocked', 'running_guest_required')
        return step('check', 'requires_active_session', 'guest_panel')
    if goal == 'running':
        action = 'resume' if power == 'suspended' else 'start'
        if power == 'suspended' and 'resume' not in target.actions and 'desktop_resume' in target.actions:
            action = 'desktop_resume'
        if power == 'off' and 'start' not in target.actions and 'desktop_start' in target.actions:
            action = 'desktop_start'
    elif goal == 'off':
        if power != 'running':
            return step('review', 'preserve_saved_session')
        action = 'shutdown' if 'shutdown' in target.actions else 'desktop_shutdown'
        if not set(target.actions).intersection(('shutdown', 'desktop_shutdown')):
            return step('blocked', 'not_allowed')
    elif goal == 'suspended':
        if power != 'running':
            return step('blocked', 'running_guest_required')
        action = 'suspend'
    else:
        action = goal
    if action not in target.actions:
        return step('blocked', 'not_allowed')
    if action in ('start', 'desktop_open', 'desktop_start', 'resume', 'desktop_resume') and state['host_available_mib'] < target.min_free_mib:
        return step('blocked', 'low_memory')
    if action == 'desktop_open':
        result['prerequisite'] = 'empty_workstation_foreground'
    if action in ('checkpoint', 'desktop_open') and power != 'off':
        return step('blocked', 'cold_off_required')
    if action in ('tools_trial', 'tools_window', 'tools_form'):
        result['prerequisite'] = ('interactive_desktop_and_operator_ticket' if target.broker and target.broker.ticket
                                  else 'interactive_desktop_and_local_confirmation')
    if action in ('tools_transfer', 'tools_inventory', 'tools_session', 'tools_batch_form'):
        result['prerequisite'] = ('tools_and_operator_ticket' if target.broker and target.broker.ticket
                                  else 'tools_and_local_confirmation')
    if action in ('link_up', 'link_down'):
        result['prerequisite'] = 'exclusive_desktop_and_single_nat'
        result['reverse_allowed'] = ('link_up' if action == 'link_down' else 'link_down') in target.actions
    if action in WORKSPACE_ACTIONS:
        from .workspace import request
        result['prerequisite'] = ('approved_project_and_interactive_desktop' if action == 'workspace_run'
                                  else 'approved_project_and_limited_batch' if action == 'workspace_batch'
                                  else 'staged_archive_and_operator_ticket')
        result['request_id'] = request(target.broker.workspace, action)
        if engine.paths(vm, result['request_id'])[0].exists():
            return step('check', 'read_original_receipt', 'receipt', request_id=result['request_id'])
    if action == 'file_sample':
        result['prerequisite'] = 'registered_sample_and_guest_job_session'
    if action in ('file_trial', 'file_sample', *BROKER_ACTIONS, 'link_up', 'link_down') and power != 'running':
        return step('blocked', 'running_guest_required')
    if action in ('shutdown', 'desktop_shutdown', 'suspend'):
        result['prerequisite'] = 'idle_and_results_collected'
    if action in ('resume', 'desktop_resume', 'start', 'desktop_start'):
        result['prerequisite'] = 'exclusive_session_and_shutdown_path'
    return step('check', 'plan_required', 'plan', action=action)
