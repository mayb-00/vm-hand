"""One operator-approved project. The MCP server cannot invoke or import this issuer."""
import argparse
import json
import os
from pathlib import Path
import runpy

from vmhand import workspace
from vmhand.engine import Engine, FAILURES, append
from vmhand.policy import Denied, checked_path, load, require


def sequence(key, batch=False):
    mode = 'workspace_batch' if batch else 'workspace_run'
    return [('tools_inventory', key+'-session'), ('workspace_push', key+'-push'),
            ('workspace_pull', key+'-pull'), (mode, workspace.request(key, mode)), ('workspace_clear', key+'-clear')]


class Project:
    def __init__(self, engine, vm):
        self.engine, self.vm = engine, vm
        self.target = engine.policy.target(vm)
        self.cfg = self.target.broker
        require(self.cfg and self.cfg.workspace and self.cfg.ticket and len(engine.policy.targets) == 1,
                'project_scope')
        self.key = self.cfg.workspace
        self.batch = 'workspace_batch' in self.target.actions
        self.steps = sequence(self.key, self.batch)
        require(set(self.target.actions) == {a for a, _ in self.steps}, 'project_scope')
        self.record = workspace.paths(engine.policy, self.target, self.key)[1].with_suffix('.project')
        self.stop = self.record.with_suffix('.stop')

    def guard(self):
        self.engine.policy.current()
        require(not os.path.lexists(self.stop), 'operator_stop')
        state = self.engine.inspect(self.vm)
        require(state['power'] == 'running' and not state['held'] and state['host_available_mib'] >= 3072,
                'review_state')
        require(self.engine.baseline_check(self.vm, self.cfg.baseline)['current'], 'baseline_changed')

    def preview(self):
        self.guard()
        require(not os.path.lexists(self.record), 'project_already_reserved')
        for _, request in self.steps:
            journal, _ = self.engine.paths(self.vm, request)
            ticket = self.cfg.vault / ('permit-'+request)
            require(not any(os.path.lexists(p) for p in (journal, journal.with_suffix('.recovery'), ticket,
                                                         ticket.with_suffix('.spent'))), 'not_fresh')
        meta, _, source, _ = workspace.prepare(self.engine, self.target, 'workspace_push')
        workspace.check_entry(source)
        self.engine.plan(self.vm, 'tools_inventory')
        return dict(vm=self.vm, workspace=self.key, files=meta['files'], archive_bytes=meta['archive_bytes'],
                    sha256=self.cfg.workspace_hash, steps=self.steps, dispatched=False)

    def run(self, approved, issue):
        plan = self.preview()
        require(approved == self.cfg.workspace_hash, 'approval_mismatch')
        with self.record.open('x', encoding='ascii') as log:
            append(log, dict(stage='reserved', **plan))
            for action, request in self.steps:
                self.guard()
                self.engine.plan(self.vm,action)
                issue(self.engine,self.vm,action,request)
                ticket = self.cfg.vault / ('permit-'+request)
                spent = ticket.with_suffix('.spent')
                try:
                    self.guard()
                    result = self.engine.call('apply',vm=self.vm,action=action,request_id=request)
                finally:
                    if os.path.lexists(ticket):
                        require(not os.path.lexists(spent), 'permit_conflict')
                        checked_path(str(ticket)).rename(spent)
                        raise Denied('unclaimed_permit')
                if not result.get('ok'):
                    reason = result.get('reason')
                    if reason in FAILURES.get(action, ()):
                        append(log, dict(stage='review', request_id=request, reason=reason))
                require(result.get('ok') and not result.get('prior') and spent.is_file(), 'review_original_request')
                row = self.engine.receipt(self.vm,request)
                require(row['action'] == action and row['stage'] == 'verified' and row['scope'] == 'bound'
                        and not row['held'], 'review_original_request')
                append(log, row)
                if action == 'tools_inventory' and not self.batch:
                    # A necessary conservative signal, never a substitute for the worker's token/desktop checks.
                    facts = row['inventory']
                    require(facts['explorer'] > 0 and facts['logon_ui'] == 0, 'interactive_session_not_observed')
                if action in ('workspace_pull', *workspace.PROGRAMS):
                    require(self.engine.job_result(self.vm,request)['verified'], 'check_result')
            audit = self.engine.reconcile(self.vm,[r for _, r in self.steps])
            require(audit['status'] == 'receipts_verified', 'review_original_request')
            report = self.engine.job_result(self.vm,self.steps[3][1])
            append(log,dict(stage='complete',report_bytes=report['report_bytes']))
            return dict(audit=audit, report=report)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--config',required=True,type=Path)
    parser.add_argument('vm')
    parser.add_argument('--run-reviewed-sha256')
    args = parser.parse_args()
    try:
        require(os.name=='nt','windows_required')
        job = Project(Engine(load(args.config)),args.vm)
        if args.run_reviewed_sha256 is None:
            result = job.preview()
        else:
            issue = runpy.run_path(str(Path(__file__).with_name('issue.py')))['issue']
            result = job.run(args.run_reviewed_sha256,issue)
        print(json.dumps(result,separators=(',',':')))
    except Denied as exc:
        parser.exit(1,f'{exc}: check original requests; do not repeat.\n')
    except Exception:
        parser.exit(1,'Not confirmed. Review original requests; do not repeat.\n')


if __name__ == '__main__':
    main()
