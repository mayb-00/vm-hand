"""Pinned local operator UI for a single built-in trial. Never open a credential file here."""
import subprocess
import threading
import time

from . import baseline, inventory, workspace
from .policy import BROKER_ACTIONS, Denied, TOKEN, checked_path, digest, require
from .setup import verify_publisher
from .workstation import parse_list


def review(backend, vm, action='tools_trial'):
    policy = backend.policy
    policy.current()
    cfg = vm.broker
    require(cfg and action in BROKER_ACTIONS and action in vm.actions, 'not_allowed')
    app = checked_path(str(cfg.helper))
    checked_path(str(cfg.vault), True)
    dll = checked_path(str(policy.root / 'vix.dll'))
    require(digest(app) == cfg.helper_hash and digest(dll) == cfg.vix_hash, 'binary_changed')
    raw = backend.vmrun('list')
    require(parse_list(raw, vm.vmx) and len(raw.splitlines()) == 2, 'dedicated_guest_required')
    status = baseline.review(policy, vm, cfg.baseline)
    require(status['status'] == 'metadata_matched' and status['current'], 'baseline_changed')
    return app, dll


def observe_window(child, backend, vm):
    from . import panel, vitals
    from .workstation import available_mib
    ready = threading.Event()

    def receive():
        with child.stdout as stream:
            if stream.read(1) == b'S':
                ready.set()

    reader = threading.Thread(target=receive, daemon=True)
    reader.start()
    reader.join(180)
    require(not reader.is_alive(), 'operator_pending')
    if not ready.is_set():
        return None
    time.sleep(4)

    def guard():
        require(child.poll() is None, 'window_ended')
        review(backend, vm, 'tools_window')
        panel.verify_config(vm)

    guard()
    with panel.connect(backend.policy, vm) as link:
        return vitals.observe(link, 900, available_mib, guard)


def exchange(backend, vm, action, token, app, dll):
    from contextlib import ExitStack
    from .engine import BATCH_PHASES, Engine
    import os
    policy = backend.policy
    _, verb, source, copy = workspace.prepare(Engine(policy, backend), vm, action, token)
    cfg = vm.broker
    ticket = cfg.vault / ('permit-' + token)
    spent = ticket.with_suffix('.spent')
    require(ticket.is_file() and not os.path.lexists(spent), 'operator_ticket_required')
    with ExitStack() as stack:
        stdin = stack.enter_context(source.open('rb')) if action == 'workspace_push' else subprocess.DEVNULL
        collect = action in ('workspace_pull', *workspace.PROGRAMS)
        stdout = stack.enter_context(copy.open('xb')) if collect else subprocess.DEVNULL
        policy.current()
        child = subprocess.Popen([app, verb, vm.vmx, cfg.vault, dll, cfg.vix_hash, token], cwd=app.parent,
                                 stdin=stdin, stdout=stdout, stderr=subprocess.DEVNULL, close_fds=True, shell=False)
        try:
            code = child.wait(timeout=200)
        except subprocess.TimeoutExpired:
            raise Denied('operator_pending') from None
        expected = {'workspace_push':51, 'workspace_pull':52, 'workspace_clear':53, 'workspace_run':55, 'workspace_batch':56}
        if action == 'workspace_batch' and 86 <= code <= 94:
            phase = BATCH_PHASES[code-86]
            raise Denied('batch_' + phase + '_unconfirmed')
        require(code == expected[action] and spent.is_file() and not ticket.exists(),
                'workspace_unconfirmed')
        if collect:
            os.fsync(stdout.fileno())
    review(backend, vm, action)
    _, sha = workspace.verify(policy, vm, cfg.workspace, returned=action != 'workspace_push')
    require(sha == cfg.workspace_hash, 'workspace_mismatch')
    if action in workspace.PROGRAMS:
        workspace.report(policy, vm, cfg.workspace, create=True, action=action)


def run(backend, vm, action='tools_trial', request_id=None):
    window = action == 'tools_window'
    counts = action == 'tools_inventory'
    _, library = review(backend, vm, action)
    verify_publisher(library)
    app, dll = review(backend, vm, action)
    if action in workspace.STEPS:
        require(isinstance(request_id, str) and TOKEN.fullmatch(request_id), 'invalid_request_id')
        return exchange(backend, vm, action, request_id, app, dll)
    verb = {'tools_batch_form': 'guest-batch-test', 'tools_session': 'guest-session', 'tools_inventory': 'guest-inventory', 'tools_window': 'guest-window', 'tools_trial': 'guest-trial',
            'tools_transfer': 'guest-transfer', 'tools_form': 'guest-form'}[action]
    args = [app, verb, vm.vmx, vm.broker.vault, dll, vm.broker.vix_hash]
    if vm.broker.ticket:
        require(isinstance(request_id, str) and TOKEN.fullmatch(request_id), 'invalid_request_id')
        args.append(request_id)
    child = subprocess.Popen(args,
                             cwd=app.parent, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if window or counts else subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, close_fds=True, shell=False)
    report = observe_window(child, backend, vm) if window else None
    try:
        code = child.wait(timeout=240)
    except subprocess.TimeoutExpired:
        raise Denied('operator_pending') from None
    # The helper only returns these codes after logout and cleanup. Do not treat a
    # completed VIX job or a generic process exit of zero as a successful trial.
    require(code != 10, 'operator_declined')
    require(code != 81, 'ordinary_token_required')
    require(code != 83, 'interactive_desktop_required')
    if counts:
        with child.stdout as pipe:
            require(code == 54, 'inventory_unconfirmed')
            report = inventory.parse(pipe.read(128))
    if action == 'tools_session':
        report = inventory.session(code)
    if action == 'tools_batch_form' and code in (*range(86, 95), *range(132, 158)):
        raise Denied('batch_check_' + str(code))
    expected = {'tools_batch_form': (128,), 'tools_session': range(120, 128), 'tools_inventory': (54,), 'tools_transfer': (31,), 'tools_form': (118,)}.get(action, (115, 116, 117))
    require(code in expected, 'trial_not_verified')
    if window:
        require(report and report['status'] == 'window_covered', 'window_not_verified')
    review(backend, vm, action)
    return report
