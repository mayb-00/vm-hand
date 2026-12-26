"""Operator-only cold smoke cycle. No policy edits, fallback, retries or MCP issuer."""
import argparse
import ctypes
from contextlib import contextmanager
import secrets
import json
import os
from pathlib import Path
import re
import runpy
import time

from vmhand import queue, workspace, environment, controls
from vmhand.experiment import INTERACTIVE, STEPS as EXPERIMENT
from vmhand.engine import Engine, append
from vmhand.policy import desktop_floor, BROKER_ACTIONS, Denied, TOKEN, checked_path, digest, load, require
from vmhand.setup import verify_publisher
from vmhand.workstation import recent_tools

STEPS = (('desktop_start', '-boot'), ('tools_transfer', '-data'), ('desktop_shutdown', '-off'))


def wait_for_request(start, stop, deadline):
    # Subscribe before checking the request so a creation race cannot lose the signal.
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    from vmhand.panel import bind
    first = bind(kernel, 'FindFirstChangeNotificationW', ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint)
    next_event = bind(kernel, 'FindNextChangeNotification', ctypes.c_int, ctypes.c_void_p)
    wait = bind(kernel, 'WaitForSingleObject', ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint)
    close = bind(kernel, 'FindCloseChangeNotification', ctypes.c_int, ctypes.c_void_p)
    handle = first(str(start.parent), False, 1)
    require(handle and handle != ctypes.c_void_p(-1).value, 'watch_failed')
    try:
        while True:
            stops = stop if isinstance(stop,tuple) else (stop,)
            require(not any(os.path.lexists(p) for p in stops), 'operator_stop')
            remaining = int((deadline-time.monotonic())*1000)
            require(remaining > 0, 'offer_expired')
            if os.path.lexists(start):
                return
            code = wait(handle, remaining)
            require(code != 258, 'offer_expired')
            require(code == 0 and next_event(handle), 'watch_failed')
    finally:
        close(handle)


def log_identity(path):
    if not os.path.lexists(path):
        return None
    info = checked_path(str(path)).stat()
    return info.st_dev, info.st_ino, info.st_ctime_ns


class Cycle:
    def __init__(self, engine, vm, key, *, experiment=False, expected=None, interactive=False):
        require(isinstance(key, str) and TOKEN.fullmatch(key) and len(key) <= 43, 'invalid_cycle_id')
        self.engine, self.vm = engine, vm
        self.target = engine.policy.target(vm)
        self.key, self.experiment, self.expected = key, experiment, expected
        require(not interactive or (experiment and len(key)<=40), 'interactive_scope')
        require(expected not in controls.SURVEYS or interactive, 'interactive_scope')
        self.interactive = interactive
        self.console = None
        steps = INTERACTIVE if interactive else EXPERIMENT if experiment else STEPS
        self.ids = [key + suffix for _, suffix in steps]
        self.actions = [action for action, _ in steps]
        self.record = engine.paths(vm, key)[0].with_suffix('.cycle')
        self.stop = self.record.with_suffix('.stop')
        self.linked_stops = ()
        self.link_guard = None
        self.log = self.target.vmx.with_name('vmware.log')

    def guard(self, power):
        e, vm = self.engine, self.vm
        e.policy.current()
        self.check_stop()
        status = e.inspect(vm)
        require(not status['held'] and status['power'] == power, 'review_state')
        require(status['host_available_mib'] >= (self.target.min_free_mib if power == 'off' else 3072), 'low_memory')
        require(e.baseline_check(vm, self.target.broker.baseline)['current'], 'baseline_changed')

    def preview(self):
        e, vm, target = self.engine, self.vm, self.target
        require(len(e.policy.targets) == 1 and set(target.actions) == set(self.actions) and
                target.broker and target.broker.ticket and target.min_free_mib >= desktop_floor(target), 'cycle_scope')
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
                    e.paths(vm, self.key+('-batch' if self.interactive else '-run'))[0], *workspace.report_paths(e.policy, target, self.key))), 'not_fresh')
            plan.update(files=meta['files'], archive_bytes=meta['archive_bytes'], sha256=target.broker.workspace_hash,
                        expected_report=self.expected)
        if self.console is not None:
            require(self.interactive, 'interactive_required')
            self.console.preview()
        e.plan(vm, self.actions[0])
        return plan

    def wait_ready(self, previous, started):
        live = None
        count = 0
        stable_since = None
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            self.guard('running')
            current = log_identity(self.log)
            if current is not None and current != previous:
                if live is None:
                    live = current
                require(current == live, 'log_changed')
                count = count+1 if recent_tools(self.log, started) == 'handshake_seen' else 0
                if self.console is None:
                    if count == 6:
                        return
                else:
                    # Re-reading a log marker is not an RPC health probe. Allow a bounded
                    # startup settling period before the first single-use guest request.
                    now = time.monotonic()
                    if not count:
                        stable_since = None
                    elif stable_since is None:
                        stable_since = now
                    elif count >= 6 and now - stable_since >= 45 and now < deadline:
                        return
            else:
                require(live is None, 'log_changed')
            time.sleep(1)
        raise Denied('no_fresh_handshake')

    def verify_output(self):
        report = self.engine.job_result(self.vm, self.key+('-run' if self.interactive else '-batch'))
        require(report['verified'] and report['exit_code'] == 0, 'unexpected_report')
        if self.expected == environment.CONTRACT:
            environment.verified(self.engine,self.vm,self.key,report)
        elif self.expected in controls.SURVEYS:
            controls.verified(self.engine,self.vm,self.key,report,self.expected)
        else:
            require(report['report_sha256'] == self.expected, 'unexpected_report')
        return report

    def check_stop(self):
        if self.link_guard is not None:
            self.link_guard()
        require(not any(os.path.lexists(p) for p in (self.stop,*self.linked_stops)), 'operator_stop')

    @contextmanager
    def dispatch_checks(self):
        old = getattr(self.engine, 'dispatch_guard', None)
        def check():
            if old is not None:
                old()
            self.check_stop()
        self.engine.dispatch_guard = check
        try:
            yield
        finally:
            self.engine.dispatch_guard = old

    def offer(self, issue, approved, *, goal_sha=None):
        require(self.experiment and isinstance(self.expected, str) and
                (self.expected in (environment.CONTRACT,*controls.SURVEYS) or re.fullmatch('[0-9a-f]{64}', self.expected)),
                'explicit_approval_required')
        plan = self.preview()
        require(approved == plan['sha256'], 'explicit_approval_required')
        invitation, start, stop, _, retired, _ = queue.paths(self.engine, self.vm, self.key)
        require(not any(os.path.lexists(p) for p in (invitation, start, stop, retired)), 'not_fresh')
        expires = int(time.time()) + 120
        deadline = time.monotonic() + 120
        if goal_sha is None:
            raw = queue.offer(self.target, self.key, secrets.token_hex(16), expires)
        else:
            from vmhand import mission
            mode='dedicated' if self.console is not None else 'interactive' if self.interactive else 'batch'
            raw=mission.offer(self.target,self.key,secrets.token_hex(16),expires,goal_sha,approved,mode,self.expected)
        self.check_stop()
        queue.write(invitation, raw)
        try:
            wait_for_request(start, (stop,*self.linked_stops) if self.linked_stops else stop, deadline)
            self.check_stop()
            require(time.monotonic() < deadline and expires-120 <= time.time() < expires, 'offer_expired')
            require(queue.read(start) == raw and queue.read(invitation) == raw and not os.path.lexists(retired),
                    'request_conflict')
            return self.run(issue, approved=approved)
        finally:
            queue.write(retired, raw)

    def run(self, issue, *, approved=None):
        plan = self.preview()
        if self.experiment:
            require(approved == plan['sha256'] and isinstance(self.expected, str) and
                    (self.expected in (environment.CONTRACT,*controls.SURVEYS) or re.fullmatch('[a-f0-9]{64}', self.expected)),
                    'explicit_approval_required')
        else:
            require(approved is None and self.expected is None, 'cycle_scope')
        e, vm = self.engine, self.vm
        previous, started = log_identity(self.log), time.time()
        with self.record.open('x', encoding='ascii') as stream, self.dispatch_checks():
            append(stream, dict(stage='reserved', **plan))
            for index, (action, key) in enumerate(zip(self.actions, self.ids)):
                self.guard('off' if not index else 'running')
                e.plan(vm, action)
                ticket = None
                if self.experiment and action in ('workspace_clear', 'desktop_shutdown'):
                    self.verify_output()
                if action in BROKER_ACTIONS:
                    self.check_stop()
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
                    if self.console is not None:
                        self.check_stop()
                        self.console(issue)
                if action == 'tools_session':
                    if self.interactive:
                        require(receipt['session']['console']=='unlocked','console_not_unlocked')
                    else:
                        require(receipt['session']['console'] == 'no_user', 'console_not_idle')
                if action == 'tools_inventory' and self.interactive:
                    facts = receipt['inventory']
                    require(facts['explorer'] > 0 and facts['logon_ui'] == 0, 'shell_not_ready')
                if action == 'workspace_pull':
                    require(e.job_result(vm, key)['verified'], 'input_not_collected')
                if action in workspace.PROGRAMS:
                    try:
                        report = self.verify_output()
                    except Denied as exc:
                        if str(exc) == 'unexpected_report' and self.expected not in (environment.CONTRACT,*controls.SURVEYS):
                            append(stream, dict(stage='output_mismatch', request_id=key))
                        raise
                    stage = 'environment_verified' if self.expected == environment.CONTRACT else 'output_verified'
                    if self.expected in controls.SURVEYS:
                        stage='controls_verified'
                    if self.expected==controls.VISUAL:
                        frame=controls.verified(e,vm,self.key,report,self.expected)
                        if 'unavailable' in frame:stage='render_unavailable'
                    append(stream, dict(stage=stage, report=report))
            audit = e.reconcile(vm, self.ids)
            require(audit['status'] == 'receipts_verified' and e.inspect(vm)['power'] == 'off', 'review_state')
            if self.experiment:
                report = self.verify_output()
                audit = dict(audit, report=report, final_power='off', expected_output_matched=True)
                if self.expected == environment.CONTRACT:
                    audit.update(contract=environment.CONTRACT,
                                 environment=environment.verified(e,vm,self.key,report))
                elif self.expected==controls.VISUAL:
                    require(controls.verified(e,vm,self.key,report,self.expected)==frame,'ledger_changed')
                    audit.update(contract=self.expected,visual=frame)
                    if 'unavailable' in frame:
                        audit.update(expected_output_matched=False,review_required=True,retry_authorized=False,status='review')
                elif self.expected==controls.AUTOMATION:
                    audit.update(contract=self.expected,automation=controls.verified(e,vm,self.key,report,self.expected))
                elif self.expected==controls.CONTRACT:
                    audit.update(contract=controls.CONTRACT,controls=controls.verified(e,vm,self.key,report))
            self.check_stop()
            append(stream, dict(stage='complete'))
            return audit


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('vm')
    parser.add_argument('cycle_id')
    parser.add_argument('--run-idle-lab', action='store_true')
    parser.add_argument('--experiment', action='store_true')
    parser.add_argument('--interactive', action='store_true')
    parser.add_argument('--await-request', action='store_true')
    parser.add_argument('--reviewed-sha256')
    validation = parser.add_mutually_exclusive_group()
    validation.add_argument('--expected-report-sha256', type=lambda s: s if re.fullmatch('[a-f0-9]{64}',s)
                            else parser.error('Expected lowercase SHA-256'))
    validation.add_argument('--windows-environment',action='store_true')
    validation.add_argument('--discover-uia',dest='expected_report_sha256',action='store_const',const=controls.AUTOMATION)
    validation.add_argument('--discover-controls',dest='expected_report_sha256',action='store_const',const=controls.CONTRACT)
    args = parser.parse_args()
    try:
        require(os.name == 'nt', 'windows_required')
        cycle = Cycle(Engine(load(args.config)), args.vm, args.cycle_id, experiment=args.experiment,
                      expected=environment.CONTRACT if args.windows_environment else args.expected_report_sha256,
                      interactive=args.interactive)
        require(not args.await_request or (args.run_idle_lab and args.experiment), 'cycle_scope')
        if args.run_idle_lab:
            issuer = runpy.run_path(str(Path(__file__).with_name('issue.py')))['issue']
            if args.await_request:
                result = cycle.offer(issuer, args.reviewed_sha256)
            else:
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
