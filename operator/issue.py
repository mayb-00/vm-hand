"""Trusted local operator only. Never import from a tool server or expose as an MCP tool."""
import argparse
import os
from pathlib import Path
import time

from vmhand.engine import Engine
from vmhand import workspace
from vmhand.policy import checked_path, digest, load, require
from vmhand.setup import verify_publisher


VERBS = {'tools_batch_form': 'guest-batch-test', 'tools_session': 'guest-session', 'tools_form': 'guest-form', 'tools_inventory': 'guest-inventory', 'tools_trial': 'guest-trial', 'tools_window': 'guest-window', 'tools_transfer': 'guest-transfer'}


def issue(engine, vm, action, request_id):
    require(action in VERBS or action in workspace.STEPS, 'invalid_trial')
    target = engine.policy.target(vm)
    cfg = target.broker
    require(cfg and cfg.ticket and action in target.actions, 'ticket_not_enabled')
    journal, hold = engine.paths(vm, request_id)
    root = checked_path(str(cfg.vault), True)
    ticket = root / ('permit-' + request_id)
    used = root / (ticket.name + '.spent')
    require(not any(os.path.lexists(p) for p in (journal, hold, ticket, used)), 'not_fresh')
    library = checked_path(str(engine.policy.root / 'vix.dll'))
    verify_publisher(library)
    before = digest(target.vmx)
    engine.plan(vm, action)
    engine.policy.current()
    require(before == digest(target.vmx) and digest(cfg.helper) == cfg.helper_hash and
            digest(library) == cfg.vix_hash, 'identity_changed')
    verb = workspace.prepare(engine, target, action, request_id)[1] if action in workspace.STEPS else VERBS[action]
    fields = ['VH-ONCE-1', request_id, verb, str(target.vmx), before, cfg.helper_hash,
              cfg.vix_hash, str(int(time.time())), '']
    data = '\n'.join(fields).encode('utf-8')
    require(len(data) <= 4096 and data.count(b'\n') == 8, 'invalid_target')
    # Create only. A torn ticket must never authorize a run or be automatically replaced.
    with ticket.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('vm')
    parser.add_argument('action', choices=(*VERBS, *workspace.STEPS))
    parser.add_argument('request_id')
    args = parser.parse_args()
    try:
        require(os.name == 'nt')
        issue(Engine(load(args.config)), args.vm, args.action, args.request_id)
    except Exception:
        parser.exit(1, 'Not confirmed. Review local state; do not repeat.\n')
    print('One local permit created. Valid for 120 seconds. No action dispatched.')


if __name__ == '__main__':
    main()
