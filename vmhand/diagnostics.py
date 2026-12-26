"""Classify local experiment evidence without authorizing any action."""
from .policy import Denied, TOKEN


SESSION_REASONS = ('console_not_idle', 'console_not_unlocked', 'shell_not_ready')
QUEUE_STATES = ('available', 'requested', 'reserved', 'closed', 'stop_requested')


def diagnose(engine, vm, experiment_id):
    """Return a bounded summary, not the underlying reports or exception text."""
    status = engine.experiment_status(vm, experiment_id)
    state = status['status']
    reason = status.get('reason')
    result = dict(dispatched=False, retry_authorized=False, current_power='not_tested')

    def summary(cause, next_step='experiment_status'):
        return dict(result, cause=cause, next_step=next_step)

    if state in QUEUE_STATES:
        return summary(state)
    if state == 'verified':
        return summary('verified', 'experiment_report')
    if state == 'incomplete':
        # The controller may still be writing. Even a stop request isn't retirement.
        return summary('stop_requested' if status.get('stop_requested') else 'active_incomplete')
    if state != 'review':
        return summary('unknown')
    if reason == 'operator_stopped':
        return summary('stopped')
    if reason == 'unexpected_report':
        return summary('output_mismatch')
    if reason in SESSION_REASONS:
        return summary(reason)
    if reason not in ('check_original_receipt', 'operator_ended_early'):
        return summary('review_required')

    result['reason'] = reason
    request = status.get('next_receipt')
    if not (isinstance(request, str) and TOKEN.fullmatch(request)
            and request.startswith(experiment_id + '-')):
        return summary('controller_incomplete')
    receipt = None
    if (status.get('execution') == 'interactive' and status.get('verified_steps') == 1 and
            request == experiment_id + '-before'):
        for suffix, action in (('-seat','tools_session'),('-logon','tools_inventory')):
            auxiliary = experiment_id + suffix
            try:
                observed = engine.receipt(vm, auxiliary)
            except (Denied, OSError) as exc:
                if isinstance(exc, Denied) and str(exc) == 'no_receipt':
                    continue
                result['request_id'] = auxiliary
                return summary('receipt_unavailable','receipt')
            if observed.get('action') != action:
                result['request_id'] = auxiliary
                return summary('receipt_unavailable','receipt')
            if observed.get('scope') != 'bound' or observed.get('stage') != 'verified':
                request, receipt = auxiliary, observed
                break
    result['request_id'] = request
    try:
        if receipt is None:
            receipt = engine.receipt(vm, request)
    except Denied as error:
        cause = 'no_receipt' if str(error) == 'no_receipt' else 'receipt_unavailable'
        return summary(cause, 'receipt')
    except OSError:
        return summary('receipt_unavailable', 'receipt')

    stage = receipt.get('stage')
    if stage in ('reserved', 'blocked', 'dispatched', 'unconfirmed', 'verified'):
        result['stage'] = stage
    held = receipt.get('held')
    if type(held) is bool:
        result['held'] = held
    if receipt.get('scope') != 'bound':
        return summary('receipt_not_bound', 'receipt')
    from .engine import FAILURES
    failure = receipt.get('failure')
    if (stage == 'unconfirmed' and isinstance(failure, str)
            and failure in FAILURES.get(receipt.get('action'), ())):
        result['failure'] = failure
    if held is True:
        return summary('held', 'receipt')
    if stage == 'verified':
        # Only this request is verified, not output validation or the whole cycle.
        return summary('step_verified_controller_incomplete', 'receipt')
    if stage in ('reserved', 'blocked', 'dispatched', 'unconfirmed'):
        return summary(stage, 'receipt')
    return summary('receipt_unavailable', 'receipt')
