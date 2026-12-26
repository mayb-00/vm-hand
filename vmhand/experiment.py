"""Offline, request-bound review of one cold experiment. Never dispatches or signs."""
import json
import os
import re

from . import workspace, environment, controls
from .policy import TOKEN, Denied, checked_path, require

STEPS = (('desktop_start', '-boot'), ('tools_session', '-before'), ('tools_inventory', '-session'),
         ('workspace_push', '-push'), ('workspace_pull', '-pull'), ('workspace_batch', '-batch'),
         ('tools_session', '-after'), ('workspace_clear', '-clear'), ('desktop_shutdown', '-off'))


# Explicitly selected before boot. Never fall back from one execution mode to the other.
INTERACTIVE = STEPS[:3] + (('tools_trial', '-desktop'), STEPS[3], STEPS[4],
                            ('workspace_run', '-run')) + STEPS[6:]


def equal(actual, expected):
    require(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), 'experiment_mismatch')


def read(path):
    with checked_path(str(path)).open('rb') as stream:
        raw = stream.read(32769)
    require(0 < len(raw) <= 32768 and raw.endswith(b'\n'), 'incomplete_experiment')
    return raw


def inspect(engine, vm, key):
    from .engine import unique_fields
    require(isinstance(key, str) and TOKEN.fullmatch(key) and len(key) <= 40, 'invalid_workspace')
    target = engine.policy.target(vm)
    path = engine.paths(vm, key)[0].with_suffix('.cycle')
    require(os.path.lexists(path), 'no_experiment')
    raw = read(path)
    try:
        rows = [json.loads(line, object_pairs_hook=unique_fields) for line in raw.decode('ascii').splitlines()]
    except (ValueError, RecursionError):
        raise Denied('invalid_experiment') from None
    require(1 <= len(rows) <= 13 and all(isinstance(row, dict) for row in rows), 'invalid_experiment')
    interactive = rows[0].get('actions') == [a for a,_ in INTERACTIVE]
    steps = INTERACTIVE if interactive else STEPS
    ids = [key + suffix for _, suffix in steps]
    meta, sha = workspace.verify(engine.policy, target, key)
    expected = rows[0].get('expected_report')
    require(expected not in controls.SURVEYS or interactive,'invalid_experiment')
    measured = expected in (environment.CONTRACT,*controls.SURVEYS)
    require(measured or (isinstance(expected, str) and re.fullmatch('[0-9a-f]{64}', expected)), 'invalid_experiment')
    equal(rows.pop(0), dict(stage='reserved', vm=vm, actions=[a for a, _ in steps], request_ids=ids,
                            dispatched=False, files=meta['files'], archive_bytes=meta['archive_bytes'],
                            sha256=sha, expected_report=expected))
    result = dict(vm=vm, experiment_id=key, status='incomplete', verified_steps=0, total_steps=len(ids),
                  dispatched=False, current_power='not_tested', expected_output_matched=False,
                  stop_requested=os.path.lexists(path.with_suffix('.stop')))
    if interactive:
        result.update(execution='interactive', input_desktop_verified=False)
    for (action, suffix), request in zip(steps, ids):
        if not rows or rows[0].get('stage') == 'review':
            if rows:
                equal(rows, [dict(stage='review', request_id=request)])
                result.update(status='review', reason='check_original_receipt')
            result['next_receipt'] = request
            break
        original = engine.receipt(vm, request)
        require(original['action'] == action and original['scope'] == 'bound' and original['stage'] == 'verified',
                'experiment_not_verified')
        # held is live, not a historical field; the recorded row must have had no hold.
        equal(rows.pop(0), dict(original, held=False))
        result['verified_steps'] += 1
        if action == 'tools_session':
            state = original['session']['console']
            result['console_' + suffix[1:]] = state
            if state != ('unlocked' if interactive else 'no_user'):
                require(not rows, 'experiment_mismatch')
                reason = 'console_not_unlocked' if interactive else 'console_not_idle'
                result.update(status='review', reason=reason, next_receipt=request)
                break
        elif action == 'tools_inventory':
            result['inventory'] = original['inventory']
            if interactive and (not original['inventory']['explorer'] or original['inventory']['logon_ui']):
                require(not rows, 'experiment_mismatch')
                result.update(status='review', reason='shell_not_ready', next_receipt=request)
                break
        elif action == 'tools_trial':
            result['input_desktop_verified'] = True
        elif action == 'workspace_pull':
            workspace.verify(engine.policy, target, key, returned=True)
        elif action in workspace.PROGRAMS:
            if not rows:
                result['next_receipt'] = request
                break
            if rows[0].get('stage') == 'output_mismatch':
                report = engine.job_result(vm, request)
                equal(rows, [dict(stage='output_mismatch', request_id=request)])
                require(not measured and report['verified'] and report['exit_code'] == 0 and report['report_sha256'] != expected,
                        'experiment_mismatch')
                result.update(status='review', reason='unexpected_report', next_receipt=request,
                              report_sha256=report['report_sha256'], report_bytes=report['report_bytes'])
                break
            report = engine.job_result(vm, request)
            stage = 'environment_verified' if measured else 'output_verified'
            if expected in controls.SURVEYS:
                stage='controls_verified'
            if expected==controls.VISUAL:
                frame=controls.verified(engine,vm,key,report,expected)
                if 'unavailable' in frame:stage='render_unavailable'
            equal(rows.pop(0), dict(stage=stage, report=dict(report, held=False)))
            require(report['exit_code'] == 0, 'unexpected_report')
            if expected==controls.CONTRACT:
                result.update(contract=expected, controls=controls.verified(engine,vm,key,report))
            elif expected==controls.VISUAL:
                result.update(contract=expected,visual=frame)
            elif expected==controls.AUTOMATION:
                result.update(contract=expected, automation=controls.verified(engine,vm,key,report,expected))
            elif measured:
                result.update(contract=expected, environment=environment.verified(engine,vm,key,report))
            else:
                require(report['report_sha256'] == expected, 'unexpected_report')
            result.update(expected_output_matched=stage!='render_unavailable', report_sha256=report['report_sha256'], report_bytes=report['report_bytes'])
    else:
        if rows:
            equal(rows, [dict(stage='complete')])
            result.update(status='verified', recorded_final_power='off')
            if expected==controls.VISUAL and not result['expected_output_matched']:
                result.update(status='review',reason='render_unavailable',retry_authorized=False)
    if result['status'] == 'incomplete' and os.path.lexists(path.with_suffix('.retired')):
        result.update(status='review', reason='operator_stopped' if result['stop_requested'] else 'operator_ended_early')
    require(read(path) == raw, 'ledger_changed')
    engine.policy.current()
    return result
