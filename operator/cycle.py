"""Operator-only cold smoke cycle. No policy edits, fallback, retries or MCP issuer."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import time

from vmhand import workspace
from vmhand.engine import Engine, append
from vmhand.policy import BROKER_ACTIONS, Denied, TOKEN, checked_path, digest, load, require
from vmhand.setup import verify_publisher
from vmhand.workstation import recent_tools

STEPS = (('desktop_start', '-boot'), ('tools_transfer', '-data'), ('desktop_shutdown', '-off'))


EXPERIMENT = (('desktop_start', '-boot'), ('tools_session', '-before'), ('tools_inventory', '-session'),
              ('workspace_push', '-push'), ('workspace_pull', '-pull'), ('workspace_batch', '-batch'),
              ('tools_session', '-after'), ('workspace_clear', '-clear'), ('desktop_shutdown', '-off'))


def log_identity(path):
    if not os.path.lexists(path):
        return None
    info = checked_path(str(path)).stat()
    return info.st_dev, info.st_ino, info.st_ctime_ns


class Cycle:
    def __init__(self, engine, vm, key, *, experiment=False, expected=None):
        require(isinstance(key, str) and TOKEN.fullmatch(key) and len(key) <= 43, 'invalid_cycle_id')
        self.engine, self.vm = engine, vm
        self.target = engine.policy.target(vm)
        self.key, self.experiment, self.expected = key, experiment, expected
        steps = EXPERIMENT if experiment else STEPS
        self.ids = [key + suffix for _, suffix in steps]
        self.actions = [action for action, _ in steps]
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
        require(not os.path.lexists(self.record), 'cycle_already_reserved')
        self.guard('off')
        dll = checked_path(str(e.policy.root/'vix.dll'))
        require(digest(dll) == target.broker.vix_hash and
                digest(checked_path(str(target.broker.helper))) == target.broker.helper_hash, 'binary_changed')
        verify_publisher(dll)
        for key in self.ids:
            journal, _ = e.paths(vm, key)
            ticket = target.broker.vault / ('permit-' + key)
            require(not any(os.path.lexists(p) for p in (journal, journal.with_suffix('.recovery'), ticket,
                                                         ticket.with_suffix('.spent'))), 'not_fresh')
        plan = dict(vm=vm, actions=self.actions, request_ids=self.ids, dispatched=False)
        if self.experiment:
            require(target.broker.workspace == self.key, 'workspace_request_mismatch')
            meta, _, source, _ = workspace.prepare(e, target, 'workspace_push')
            workspace.check_entry(source)
            _, marker, _ = workspace.paths(e.policy, target, self.key)
            require(not any(os.path.lexists(path) for path in (marker.with_suffix('.project'),
                    e.paths(vm, self.key+'-run')[0], *workspace.report_paths(e.policy, target, self.key))), 'not_fresh')
            plan.update(files=meta['files'], archive_bytes=meta['archive_bytes'], sha256=target.broker.workspace_hash,
                        expected_report=self.expected)
        e.plan(vm, self.actions[0])
        return plan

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

    def verify_output(self):
        report = self.engine.job_result(self.vm, self.key+'-batch')
        require(report['verified'] and report['exit_code'] == 0 and report['report_sha256'] == self.expected,
                'unexpected_report')
        return report

    def run(self, issue, *, approved=None):
        plan = self.preview()
        if self.experiment:
            require(approved == plan['sha256'] and isinstance(self.expected, str) and
                    re.fullmatch('[a-f0-9]{64}', self.expected), 'explicit_approval_required')
        else:
            require(approved is None and self.expected is None, 'cycle_scope')
        e, vm = self.engine, self.vm
        previous, started = log_identity(self.log), time.time()
        with self.record.open('x', encoding='ascii') as stream:
            append(stream, dict(stage='reserved', **plan))
            for index, (action, key) in enumerate(zip(self.actions, self.ids)):
                self.guard('off' if not index else 'running')
                e.plan(vm, action)
                ticket = None
                if self.experiment and action in ('workspace_clear', 'desktop_shutdown'):
                    self.verify_output()
                if action in BROKER_ACTIONS:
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
                if not result.get('ok'):
                    append(stream, dict(stage='review', request_id=key))
                require(result.get('ok') and not result.get('prior') and result.get('stage') == 'verified',
                        'check_original_receipts')
                receipt = e.receipt(vm, key)
                require(receipt['action'] == action and receipt['stage'] == 'verified' and not receipt['held']
                        and receipt['scope'] == 'bound', 'check_original_receipts')
                append(stream, receipt)
                if not index:
                    self.wait_ready(previous, started)
                if action == 'tools_session':
                    require(receipt['session']['console'] == 'no_user', 'console_not_idle')
                if action == 'workspace_pull':
                    require(e.job_result(vm, key)['verified'], 'input_not_collected')
                if action == 'workspace_batch':
                    append(stream, dict(stage='output_verified', report=self.verify_output()))
            audit = e.reconcile(vm, self.ids)
            require(audit['status'] == 'receipts_verified' and e.inspect(vm)['power'] == 'off', 'review_state')
            if self.experiment:
                report = self.verify_output()
                audit = dict(audit, report=report, final_power='off', expected_output_matched=True)
            append(stream, dict(stage='complete'))
            return audit


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('vm')
    parser.add_argument('cycle_id')
    parser.add_argument('--run-idle-lab', action='store_true')
    parser.add_argument('--experiment', action='store_true')
    parser.add_argument('--reviewed-sha256')
    parser.add_argument('--expected-report-sha256')
    args = parser.parse_args()
    try:
        require(os.name == 'nt', 'windows_required')
        cycle = Cycle(Engine(load(args.config)), args.vm, args.cycle_id, experiment=args.experiment,
                      expected=args.expected_report_sha256)
        if args.run_idle_lab:
            issuer = runpy.run_path(str(Path(__file__).with_name('issue.py')))['issue']
            result = cycle.run(issuer, approved=args.reviewed_sha256)
        else:
            result = cycle.preview()
        print(json.dumps(result, separators=(',', ':')))
    except Denied as error:
        parser.exit(1, f'{error}: review original IDs; do not repeat.\n')
    except Exception:
        parser.exit(1, 'Cycle not confirmed. Review original IDs; do not repeat.\n')


if __name__ == '__main__':
    main()
