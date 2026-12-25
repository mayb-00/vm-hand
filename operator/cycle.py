"""Operator-only cold smoke cycle. No policy edits, fallback, retries or MCP issuer."""
import argparse
import json
import os
from pathlib import Path
import runpy
import time

from vmhand.engine import Engine, append
from vmhand.policy import Denied, TOKEN, checked_path, digest, load, require
from vmhand.setup import verify_publisher
from vmhand.workstation import recent_tools

STEPS = (('desktop_start', '-boot'), ('tools_transfer', '-data'), ('desktop_shutdown', '-off'))


def log_identity(path):
    if not os.path.lexists(path):
        return None
    info = checked_path(str(path)).stat()
    return info.st_dev, info.st_ino, info.st_ctime_ns


class Cycle:
    def __init__(self, engine, vm, key):
        require(isinstance(key, str) and TOKEN.fullmatch(key) and len(key) <= 43, 'invalid_cycle_id')
        self.engine, self.vm = engine, vm
        self.target = engine.policy.target(vm)
        self.ids = [key + suffix for _, suffix in STEPS]
        self.actions = [action for action, _ in STEPS]
        self.record = engine.paths(vm, key)[0].with_suffix('.cycle')
        self.stop = self.record.with_suffix('.stop')
        self.log = self.target.vmx.with_name('vmware.log')

    def guard(self, power):
        e, vm = self.engine, self.vm
        e.policy.current()
        require(not os.path.lexists(self.stop), 'operator_stop')
        status = e.inspect(vm)
        require(not status['held'] and status['power'] == power, 'review_state')
        require(status['host_available_mib'] >= (self.target.min_free_mib if power == 'off' else 3072), 'low_memory')
        require(e.baseline_check(vm, self.target.broker.baseline)['current'], 'baseline_changed')

    def preview(self):
        e, vm, target = self.engine, self.vm, self.target
        require(len(e.policy.targets) == 1 and set(target.actions) == set(self.actions) and
                target.broker and target.broker.ticket and target.min_free_mib >= 8192, 'cycle_scope')
        self.guard('off')
        dll = checked_path(str(e.policy.root/'vix.dll'))
        require(digest(dll) == target.broker.vix_hash and
                digest(checked_path(str(target.broker.helper))) == target.broker.helper_hash, 'binary_changed')
        verify_publisher(dll)
        require(not os.path.lexists(self.record), 'cycle_already_reserved')
        for key in self.ids:
            journal, _ = e.paths(vm, key)
            ticket = target.broker.vault / ('permit-' + key)
            require(not any(os.path.lexists(p) for p in (journal, journal.with_suffix('.recovery'), ticket,
                                                         ticket.with_suffix('.spent'))), 'not_fresh')
        e.plan(vm, self.actions[0])
        return dict(vm=vm, actions=self.actions, request_ids=self.ids, dispatched=False)

    def wait_ready(self, previous, started):
        live = None
        count = 0
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            self.guard('running')
            current = log_identity(self.log)
            if current is not None and current != previous:
                if live is None:
                    live = current
                require(current == live, 'log_changed')
                count = count+1 if recent_tools(self.log, started) == 'handshake_seen' else 0
                if count == 6:
                    return
            else:
                require(live is None, 'log_changed')
            time.sleep(1)
        raise Denied('no_fresh_handshake')

    def run(self, issue):
        plan = self.preview()
        e, vm = self.engine, self.vm
        previous, started = log_identity(self.log), time.time()
        with self.record.open('x', encoding='ascii') as stream:
            append(stream, dict(stage='reserved', **plan))
            for index, (action, key) in enumerate(zip(self.actions, self.ids)):
                self.guard('off' if not index else 'running')
                e.plan(vm, action)
                ticket = None
                if index == 1:
                    issue(e, vm, action, key)
                    ticket = self.target.broker.vault / ('permit-' + key)
                try:
                    self.guard('off' if not index else 'running')
                    result = e.call('apply', vm=vm, action=action, request_id=key)
                finally:
                    if ticket is not None and os.path.lexists(ticket):
                        spent = ticket.with_suffix('.spent')
                        require(not os.path.lexists(spent), 'permit_conflict')
                        checked_path(str(ticket)).rename(spent)
                        raise Denied('unclaimed_permit')
                if ticket is not None:
                    require(ticket.with_suffix('.spent').is_file(), 'missing_spent_permit')
                require(result.get('ok') and not result.get('prior') and result.get('stage') == 'verified',
                        'check_original_receipts')
                receipt = e.receipt(vm, key)
                require(receipt['action'] == action and receipt['stage'] == 'verified' and not receipt['held']
                        and receipt['scope'] == 'bound', 'check_original_receipts')
                append(stream, receipt)
                if not index:
                    self.wait_ready(previous, started)
            audit = e.reconcile(vm, self.ids)
            require(audit['status'] == 'receipts_verified' and e.inspect(vm)['power'] == 'off', 'review_state')
            append(stream, dict(stage='complete'))
            return audit


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('vm')
    parser.add_argument('cycle_id')
    parser.add_argument('--run-idle-lab', action='store_true')
    args = parser.parse_args()
    try:
        require(os.name == 'nt', 'windows_required')
        cycle = Cycle(Engine(load(args.config)), args.vm, args.cycle_id)
        if args.run_idle_lab:
            issuer = runpy.run_path(str(Path(__file__).with_name('issue.py')))['issue']
            result = cycle.run(issuer)
        else:
            result = cycle.preview()
        print(json.dumps(result, separators=(',', ':')))
    except Denied as error:
        parser.exit(1, f'{error}: review original IDs; do not repeat.\n')
    except Exception:
        parser.exit(1, 'Cycle not confirmed. Review original IDs; do not repeat.\n')


if __name__ == '__main__':
    main()
