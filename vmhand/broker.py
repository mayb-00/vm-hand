"""Pinned local operator UI for a single built-in trial. Never open a credential file here."""
import subprocess

from . import baseline
from .policy import Denied, checked_path, digest, require
from .setup import verify_publisher
from .workstation import parse_list


def review(backend, vm):
    policy = backend.policy
    policy.current()
    cfg = vm.broker
    require(cfg and 'tools_trial' in vm.actions, 'not_allowed')
    app = checked_path(str(cfg.helper))
    checked_path(str(cfg.vault), True)
    dll = checked_path(str(policy.root / 'vix.dll'))
    require(digest(app) == cfg.helper_hash and digest(dll) == cfg.vix_hash, 'binary_changed')
    raw = backend.vmrun('list')
    require(parse_list(raw, vm.vmx) and len(raw.splitlines()) == 2, 'dedicated_guest_required')
    status = baseline.review(policy, vm, cfg.baseline)
    require(status['status'] == 'metadata_matched' and status['current'], 'baseline_changed')
    return app, dll


def run(backend, vm):
    _, library = review(backend, vm)
    verify_publisher(library)
    app, dll = review(backend, vm)
    child = subprocess.Popen([app, 'guest-trial', vm.vmx, vm.broker.vault, dll, vm.broker.vix_hash],
                             cwd=app.parent, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, close_fds=True, shell=False)
    try:
        code = child.wait(timeout=240)
    except subprocess.TimeoutExpired:
        raise Denied('operator_pending') from None
    # The helper only returns these codes after logout and cleanup. Do not treat a
    # completed VIX job or a generic process exit of zero as a successful trial.
    require(code != 10, 'operator_declined')
    require(code != 81, 'ordinary_token_required')
    require(code != 83, 'interactive_desktop_required')
    require(code in (115, 116, 117), 'trial_not_verified')
    review(backend, vm)
