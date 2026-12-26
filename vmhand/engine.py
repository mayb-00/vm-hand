"""One-way operations with durable reservations outside the guest's rollback domain."""
import hashlib
import json
import os
import time

from . import catalog, history, inventory, recovery, saved, vitals, workspace
from .policy import ACTIONS, BROKER_ACTIONS, TOKEN, Denied, checked_path, require
from .workstation import Workstation, available_mib, recent_tools

GUEST = {'cancel_sysprep': 'panel_absent', 'file_trial': 'file_roundtrip_verified',
         'file_sample': 'registered_sample_verified',
         'tools_batch_form': 'limited_private_form_verified', 'tools_trial': 'interactive_trial_verified', 'tools_window': 'timing_window_verified',
         'tools_inventory': 'guest_counts_collected', 'tools_session': 'console_sample_collected',
         'tools_transfer': 'tools_file_roundtrip_verified', 'tools_form': 'private_form_verified',
         'workspace_run': 'project_report_collected', 'workspace_batch': 'batch_report_collected',
         'workspace_push': 'archive_published', 'workspace_pull': 'archive_collected',
         'workspace_clear': 'collected_archive_removed',
         'link_up': 'adapter_connected', 'link_down': 'adapter_disconnected'}
RESUME = ('resume', 'desktop_resume')
BOOT = ('start', 'desktop_open', 'desktop_start', *RESUME)
PRE = {'desktop_open': 'off', 'start': 'off', 'desktop_start': 'off', 'desktop_resume': 'suspended', 'resume': 'suspended', 'shutdown': 'running', 'desktop_shutdown': 'running', 'suspend': 'running', 'checkpoint': 'off', **dict.fromkeys(GUEST, 'running')}
POST = {'desktop_open': 'off', 'start': 'running', 'desktop_start': 'running', 'desktop_resume': 'running', 'resume': 'running', 'shutdown': 'off', 'desktop_shutdown': 'off', 'suspend': 'suspended', 'checkpoint': 'off', **dict.fromkeys(GUEST, 'running')}


def readiness(action, status, target):
    if action not in target.actions:
        return 'not_allowed'
    if status['held']:
        return 'operator_review_required'
    if status['power'] != PRE[action]:
        return 'wrong_power_state'
    if action in ('desktop_shutdown', 'desktop_open', 'desktop_start', 'desktop_resume', 'link_up', 'link_down'):
        return 'check_interactive_desktop'
    if action in BROKER_ACTIONS:
        return 'operator_ticket_required' if target.broker and target.broker.ticket else 'local_confirmation_required'
    if action in GUEST:
        return 'check_guest_panel' if action == 'cancel_sysprep' else 'check_job_session'
    if action in BOOT and status['host_available_mib'] < target.min_free_mib:
        return 'low_memory'
    if action == 'checkpoint':
        if not isinstance(status['snapshots'], int):
            return status['snapshots']
        if status['catalog']['status'] in ('inconsistent', 'unverified'):
            return 'check_catalog'
    if action in ('shutdown', 'suspend') and status['tools'] != 'running':
        return 'authentication_required' if status['tools'] == 'authentication_required' else 'tools_not_ready'
    if action in BOOT and not target.gui_start and status['snapshots'] == 'authentication_required':
        return 'check_authentication'
    return 'plan_first'


def headroom(floor, read=available_mib, now=time.monotonic, sleep=time.sleep, *, check=None, max_wait_s=None, confirm=None):
    require(max_wait_s is None or (type(max_wait_s) is int and 121 <= max_wait_s <= 360), 'invalid_memory_wait')
    require(confirm is None or (callable(confirm) and max_wait_s is not None and check is not None), 'invalid_memory_wait')
    current = read()
    first = last = now()
    start = None
    while True:
        if check is not None:
            check()
        if max_wait_s is not None:
            require(last-first <= max_wait_s, 'memory_window_expired')
        if current < floor:
            require(max_wait_s is not None, 'low_memory')
            start = None
        elif start is None:
            start, low = last, current
        else:
            low = min(low, current)
            if last-start >= 120:
                if confirm is None:
                    return low
                ready = confirm()
                finished = now()
                require(0 <= finished-last < 4, 'sampling_gap')
                require(finished-first <= max_wait_s, 'memory_window_expired')
                if ready:
                    return low
                # Never carry a completed sample window across lost foreground.
                start = None
        if max_wait_s is not None:
            require(last-first < max_wait_s, 'memory_window_expired')
        sleep(1)
        current = read()
        tick = now()
        require(0 < tick - last < 4, 'sampling_gap')
        last = tick


def unique_fields(pairs):
    record = dict(pairs)
    require(len(record) == len(pairs), 'invalid_receipt')
    return record


def binding(target, request_id, action):
    data = '\0'.join(('VH2', target.name, str(target.vmx), request_id, action))
    return hashlib.sha256(data.encode()).hexdigest()


REPORTS = {'tools_session': 'session', 'tools_window': 'window', 'tools_inventory': 'inventory'}


BATCH_PHASES = ('environment', 'level', 'reduction', 'start', 'wait', 'exit', 'desktop', 'token', 'project')
FAILURES = {
    'workspace_batch': {'batch_' + phase + '_unconfirmed' for phase in BATCH_PHASES} | {'workspace_unconfirmed'},
    'tools_batch_form': {'batch_check_' + str(code) for code in (*range(86, 95), *range(132, 158))},
}


def failure_digest(scope, failure):
    return hashlib.sha256(('failure1\0' + scope + '\0' + failure).encode('ascii')).hexdigest()


def report_digest(scope, field, report):
    validate = {'session': inventory.validate_session, 'window': vitals.verified_window, 'inventory': inventory.validate}[field]
    summary = json.dumps(validate(report), sort_keys=True, separators=(',', ':'))
    return hashlib.sha256((scope + '\0' + summary).encode('ascii')).hexdigest()


def append(stream, row):
    stream.write(json.dumps(row, separators=(',', ':')) + '\n')
    stream.flush()
    os.fsync(stream.fileno())


class Engine:
    def __init__(self, policy, backend=None):
        self.policy = policy
        self.backend = backend or Workstation(policy)

    def call(self, tool, **args):
        try:
            require(tool in ('inventory', 'guide', 'inspect', 'memory_margin', 'desktop_readiness', 'probe', 'wait', 'plan', 'apply', 'receipt', 'reconcile', 'collect_results', 'experiment_report', 'installation_result', 'ui_map', 'probe_options', 'plan_field', 'plan_checkbox', 'plan_research', 'research_report', 'plan_study', 'study_result', 'plan_form', 'form_result', 'verify_restoration', 'diagnose', 'wait_experiment', 'experiment_status', 'pursue_goal', 'follow_goal', 'verify_adaptation', 'deliver_goal', 'run_experiment', 'stop_experiment', 'guest_panel', 'guest_ping', 'guest_status', 'job_result', 'restore_review', 'baseline_check'), 'unknown_tool')
            result = getattr(self, tool)(**args)
            if tool == 'apply' and result['stage'] != 'verified':
                return {'ok': False, 'reason': 'prior_not_verified', **result}
            return {'ok': True, **result}
        except Denied as error:
            response = {'ok': False, 'reason': str(error)}
            if tool == 'apply' and error.args[0] != 'request_conflict':
                try:
                    response.update(self.receipt(args['vm'], args['request_id']))
                except Exception:
                    pass
            return response
        except (TypeError, ValueError):
            return {'ok': False, 'reason': 'invalid_input'}
        except Exception:
            return {'ok': False, 'reason': 'local_error'}

    def verify_restoration(self,vm,experiment_id,probe_id):
        from .after import check
        return check(self,vm,experiment_id,probe_id)

    def form_result(self,vm,experiment_id):
        from .forms import result
        return result(self,vm,experiment_id)

    def installation_result(self, vm, experiment_id):
        from .installation import installation_result
        return installation_result(self,vm,experiment_id)

    def plan_form(self,vm,target_sha256,input_label,action_label,result_label,initial,watch='-',marker_sha256='-',cohort=None):
        from .forms import plan
        self.policy.current()
        self.policy.target(vm)
        return plan(target_sha256,input_label,action_label,result_label,initial,watch,marker_sha256,cohort)

    def plan_research(self,vm,research_id,goal,tasks):
        from .dossier import plan
        return plan(self,vm,research_id,goal,tasks)

    def research_report(self,vm,research_id,goal,tasks,approvals,*,through=None):
        from .dossier import result
        return result(self,vm,research_id,goal,tasks,approvals,through=through)

    def plan_study(self,vm,study_id,goal,operation,label,target_sha256):
        from .study import plan
        return plan(self,vm,study_id,goal,operation,label,target_sha256)

    def study_result(self,vm,study_id,goal,operation,label,target_sha256,approval_sha256):
        from .study import result
        return result(self,vm,study_id,goal,operation,label,target_sha256,approval_sha256)

    def ui_map(self, vm, experiment_id, target_sha256, *, role=None, ancestor_index=None, projection_sha256=None):
        from .controls import ui_map
        return ui_map(self,vm,experiment_id,target_sha256,role=role,ancestor_index=ancestor_index,
                      projection_sha256=projection_sha256)

    def probe_options(self, vm, experiment_id, target_sha256):
        from .controls import probe_options
        return probe_options(self,vm,experiment_id,target_sha256)

    def plan_checkbox(self, vm, experiment_id, label):
        from .controls import plan_checkbox
        return plan_checkbox(self,vm,experiment_id,label)

    def plan_field(self, vm, experiment_id, label):
        from .controls import plan_field
        return plan_field(self,vm,experiment_id,label)

    def diagnose(self, vm, experiment_id):
        from .diagnostics import diagnose
        return diagnose(self, vm, experiment_id)

    def experiment_report(self, vm, experiment_id):
        from .delivery import report
        return report(self, vm, experiment_id)

    def wait_experiment(self, vm, experiment_id, *, seconds=30):
        from .watch import until
        return until(self, vm, experiment_id, seconds)

    def collect_results(self, vm, experiment_id):
        from .outputs import collect
        return collect(self, vm, experiment_id)

    def experiment_status(self, vm, experiment_id):
        from . import experiment, queue
        try:
            return experiment.inspect(self, vm, experiment_id)
        except Denied as error:
            if str(error) != 'no_experiment' or self.policy.target(vm).experiment != experiment_id:
                raise
            return queue.state(self, vm, experiment_id)[0]

    def pursue_goal(self,vm,experiment_id,goal):
        from .mission import follow
        return follow(self,vm,experiment_id,goal,submit=True)

    def verify_adaptation(self,vm,experiment_id,goal,source_goal,contract_sha256):
        from .adaptation import verify
        return verify(self,vm,experiment_id,goal,source_goal,contract_sha256)

    def deliver_goal(self,vm,experiment_id,goal,probe_id=None,expected_marker=None):
        from .handoff import deliver
        return deliver(self,vm,experiment_id,goal,probe_id,expected_marker)

    def follow_goal(self,vm,experiment_id,goal):
        from .mission import follow
        return follow(self,vm,experiment_id,goal)

    def run_experiment(self, vm, experiment_id):
        from . import queue
        return queue.signal(self, vm, experiment_id)

    def stop_experiment(self, vm, experiment_id):
        from . import queue
        return queue.signal(self, vm, experiment_id, cancel=True)

    def inventory(self):
        return {'targets': [{'vm': t.name, 'allowed': list(t.actions),
                             **({'experiment_id': t.experiment} if t.experiment else {})}
                            for t in self.policy.targets.values()]}

    def desktop_readiness(self, vm):
        """Check, never acquire, foreground for the selected cold guest."""
        self.policy.current()
        target=self.policy.target(vm)
        hold=self.policy.state/(vm+'.hold')
        require(not os.path.lexists(hold),'held')
        reason=None
        try:
            self.backend.desktop_start(target,execute=False,resume=False)
        except Denied as exc:
            if exc.args not in (('needs_workstation_foreground',),('foreground_changed',),
                                ('active_vm_mismatch',),('low_memory',),('boot_state_changed',)):
                raise
            reason=exc.args[0]
        self.policy.current()
        require(not os.path.lexists(hold),'held')
        step='fresh_preflight' if reason is None else ('check_power' if reason=='boot_state_changed' else
             'check_memory' if reason=='low_memory' else 'operator_select_target')
        return dict(vm=vm,foreground_preflight=reason is None,reason=reason,next_step=step,
                    fresh_window_required=True,boot_authorized=False,dispatched=False)

    def memory_margin(self, vm, controller_mib=0, seconds=0):
        """Observe headroom without creating a hold or authorizing any later operation."""
        require(type(controller_mib) is int and 0 <= controller_mib <= 8192 and
                type(seconds) is int and 0 <= seconds <= 120, 'invalid_memory_window')
        self.policy.current()
        from .policy import desktop_floor
        floor = desktop_floor(self.policy.target(vm))
        low = high = available_mib()
        start = last = time.monotonic()
        samples, below = 1, int(low < floor)
        budget = int(low < floor + controller_mib)
        while last - start < seconds:
            time.sleep(1)
            current = available_mib()
            tick = time.monotonic()
            require(0 < tick - last < 4, 'sampling_gap')
            last = tick
            low, high = min(low, current), max(high, current)
            below += int(current < floor)
            budget += int(current < floor + controller_mib)
            samples += 1
        self.policy.current()
        return dict(vm=vm, minimum_mib=low, maximum_mib=high, samples=samples, below_floor=below,
                    elapsed_ms=int((last-start)*1000), floor_mib=floor, controller_mib=controller_mib,
                    margin_mib=low-floor-controller_mib, below_budget=budget, fresh_window_required=True,
                    boot_authorized=False, dispatched=False)

    def guide(self, vm, goal, request_id=None):
        from .guide import suggest
        return suggest(self, vm, goal, request_id)

    def inspect(self, vm):
        target = self.policy.target(vm)
        status = self.backend.status(target)
        return dict(vm=vm, **status, allowed=list(target.actions), held=(self.policy.state / (vm + '.hold')).exists())

    def probe(self, vm):
        target = self.policy.target(vm)
        status = self.inspect(vm)
        for key, read in [('snapshots', lambda: len(self.backend.snapshots(target))),
                          ('tools', lambda: self.backend.tools(target))]:
            if key == 'tools' and status['power'] != 'running':
                status[key] = 'not_running'
                continue
            try:
                status[key] = read()
            except Denied as e:
                status[key] = str(e)
        if status['power'] == 'running':
            log = target.vmx.with_name('vmware.log')
            status['log_hint'] = recent_tools(log, time.time() - 300)
        from . import network
        status['network'] = network.inspect(target.vmx)
        status['power_history'] = history.inspect(target.vmx)
        status['catalog'] = catalog.inspect(target.vmx)
        if isinstance(status['snapshots'], int) and status['catalog'].get('count', status['snapshots']) != status['snapshots']:
            status['catalog'] = {'status': 'inconsistent'}
        status['actions'] = {action: readiness(action, status, target) for action in ACTIONS
                             if (action in target.actions if action in BROKER_ACTIONS else
                                 (action not in GUEST and action not in ('desktop_shutdown', 'desktop_open', 'desktop_start', 'desktop_resume')) or target.pipe)}
        return status

    def guest_status(self, vm, *, window=False):
        require(type(window) is bool, 'invalid_input')
        return self.backend.guest_status(self._guest_target(vm), 900 if window else 0)

    def guest_ping(self, vm, *, transport_only=False):
        require(type(transport_only) is bool, 'invalid_input')
        target = self._guest_target(vm)
        if transport_only:
            return self.backend.guest_transport(target)
        return self.backend.guest_panel(target, ping_only=True)

    def guest_panel(self, vm):
        return self.backend.guest_panel(self._guest_target(vm))

    def _guest_target(self, vm):
        self.policy.current()
        target = self.policy.target(vm)
        require(target.pipe, 'panel_disabled')
        status = self.inspect(vm)
        require(not status['held'], 'operator_review_required')
        require(status['power'] == 'running', 'wrong_power_state')
        return target

    def job_result(self, vm, request_id, *, cross_check=False):
        from .results import TrialRecord
        require(type(cross_check) is bool, 'invalid_input')
        self.policy.current()
        target = self.policy.target(vm)
        prior = self.receipt(vm, request_id)
        if prior['action'] in workspace.PROGRAMS:
            suffix = '-' + prior['action'].split('_')[1]
            require(not cross_check and prior['stage'] == 'verified' and prior['scope'] == 'bound'
                    and request_id.endswith(suffix), 'no_job_result')
            summary, sha = workspace.report(self.policy, target, request_id[:-len(suffix)], action=prior['action'])
            # The pinned helper only acknowledges the wrapper after Experiment.exe exits zero.
            # The report digest by itself says nothing about execution or nested programs.
            return dict(**prior, **summary, source='local', verified=True, report_sha256=sha, exit_code=0)
        if prior['action'] == 'workspace_pull':
            require(not cross_check and prior['stage'] == 'verified' and prior['scope'] == 'bound'
                    and request_id.endswith('-pull'), 'no_job_result')
            summary, _ = workspace.verify(self.policy, target, request_id[:-5], returned=True)
            return dict(**prior, **summary, source='local', verified=True)
        require(prior['action'] in ('file_trial', 'file_sample') and prior['stage'] in ('dispatched', 'unconfirmed', 'verified'),
                'no_job_result')
        record = TrialRecord(self.policy, target, request_id, sample=prior['action'] == 'file_sample')
        record.proof()
        if cross_check:
            require(record.output.exists(), 'local_result_required')
            proof = record.proof()
            local = record.local()
            require(self.inspect(vm)['power'] == 'running', 'guest_result_unavailable')
            remote = self.backend.job_result(target, record)
            require(record.local() == local and record.proof() == proof and remote.get('verified') is True and
                    remote.get('source') == 'guest' and remote.get('bytes_verified') == local['bytes_verified'],
                    'result_mismatch')
            result = dict(local, source='both')
        elif record.output.exists():
            result = record.local()
        else:
            require(self.inspect(vm)['power'] == 'running', 'guest_result_unavailable')
            result = self.backend.job_result(target, record)
        # Never convert a recovered result into a second dispatch or release a review hold.
        return dict(**self.receipt(vm, request_id), **result)

    def wait(self, vm, goal, seconds=20):
        require(goal in ('running', 'off', 'suspended') and type(seconds) is int and 1 <= seconds <= 90, 'invalid_wait')
        return self.backend.wait(self.policy.target(vm), goal, seconds)

    def plan(self, vm, action):
        self.policy.current()
        target = self.policy.target(vm)
        require(action in ACTIONS, 'unsupported')
        require(action in target.actions, 'not_allowed')
        status = self.inspect(vm)
        require(not status['held'], 'operator_review_required')
        require(status['power'] == PRE[action], 'wrong_power_state')
        if action in BOOT:
            require(status['host_available_mib'] >= target.min_free_mib, 'low_memory')
            if action in RESUME:
                saved.freeze(target.vmx)
            else:
                saved.require_cold(target.vmx)
        if action == 'checkpoint':
            self.check_catalog(target)
        if action in ('shutdown', 'suspend'):
            require(self.backend.tools(target) == 'running', 'tools_not_ready')
        if action == 'cancel_sysprep':
            observed = self.guest_panel(vm)
            require(observed['window'] == 'cancel-available' and observed['guest_permits_cancel'], 'guest_consent_required')
        if action in ('desktop_open','desktop_start','desktop_resume'):
            from .policy import desktop_floor
            require(target.min_free_mib >= desktop_floor(target), 'boot_guard_required')
        if action == 'desktop_open':
            self.backend.desktop_open(target, execute=False)
        if action in ('desktop_start', 'desktop_resume'):
            self.backend.desktop_start(target, execute=False, resume=action == 'desktop_resume')
        if action == 'desktop_shutdown':
            self.backend.desktop_shutdown(target, execute=False)
        if action in ('file_trial', 'file_sample'):
            self.backend.file_trial(target, execute=False, sample=action == 'file_sample')
        if action in ('link_up', 'link_down'):
            self.backend.desktop_link(target, action, execute=False)
        if action in BROKER_ACTIONS:
            from .broker import review
            review(self.backend, target, action)
            if action == 'tools_window':
                require(status['host_available_mib'] >= 3072, 'low_memory')
                self.backend.guest_transport(target)
        expected = GUEST.get(action, POST[action])
        extra = workspace.prepare(self, target, action)[0] if action in workspace.STEPS else {}
        return dict(vm=vm, action=action, expect=expected, start_window_seconds=120 if action in BOOT else 0, **extra)

    def baseline_check(self, vm, node):
        from .baseline import review
        self.policy.current()
        return review(self.policy, self.policy.target(vm), node)

    def restore_review(self, vm, anchor, safety):
        return recovery.review(self, vm, anchor, safety)

    def check_catalog(self, target):
        snapshots = self.backend.snapshots(target)
        metadata = catalog.inspect(target.vmx)
        require(metadata['status'] not in ('inconsistent', 'unverified') and
                metadata.get('count', len(snapshots)) == len(snapshots), 'check_catalog')
        return snapshots

    def paths(self, vm, request_id):
        self.policy.target(vm)
        require(isinstance(request_id, str) and TOKEN.fullmatch(request_id), 'invalid_request_id')
        state = checked_path(str(self.policy.state), True)
        return state / (vm + '.' + request_id + '.jsonl'), state / (vm + '.hold')

    def reconcile(self, vm, request_ids):
        from .reconcile import reconcile
        return reconcile(self, vm, request_ids)

    def receipt(self, vm, request_id):
        journal, hold = self.paths(vm, request_id)
        special = journal.with_suffix('.recovery')
        is_restore = special.exists()
        if is_restore:
            require(not journal.exists(), 'request_conflict')
            journal = special
        require(journal.is_file(), 'no_receipt')
        checked_path(str(journal))
        require(journal.stat().st_size <= 4096, 'invalid_receipt')
        with journal.open('rb') as stream:
            raw = stream.read(4097)
        require(len(raw) <= 4096, 'invalid_receipt')
        rows = raw.splitlines()
        require(rows and raw.endswith(b'\n'), 'incomplete_receipt')
        require(len(rows) <= 3, 'invalid_receipt')
        try:
            records = [json.loads(row.decode('ascii'), object_pairs_hook=unique_fields) for row in rows]
        except (ValueError, RecursionError):
            raise Denied('invalid_receipt') from None
        require(all(isinstance(r, dict) for r in records), 'invalid_receipt')
        if is_restore:
            first = records[0]
            require(set(first) == {'stage', 'binding', 'anchor', 'safety', 'collected', 'disposable'} and
                    first['collected'] is True and first['disposable'] is True and
                    all(isinstance(first[k], str) and TOKEN.fullmatch(first[k]) for k in ('anchor', 'safety')) and
                    len({first['anchor'], first['safety'], request_id}) == 3, 'invalid_receipt')
            context = 'cold-restore:' + first['anchor'] + ':' + first['safety']
            require(first['binding'] == binding(self.policy.target(vm), request_id, context), 'receipt_mismatch')
            require(records[1:] in ([], [{'stage':'dispatched'}], [{'stage':'unconfirmed'}],
                    [{'stage':'dispatched'}, {'stage':'unconfirmed'}],
                    [{'stage':'dispatched'}, {'stage':'cold_verified', 'guest':'not_tested'}]) and
                    first['stage'] == 'reserved', 'invalid_receipt')
            return dict(vm=vm, request_id=request_id, action='cold_restore', stage=records[-1]['stage'],
                        held=hold.exists(), scope='bound', guest='not_tested')
        summary = {}
        action = records[0].get('action')
        require(action in ACTIONS, 'invalid_receipt')
        field = REPORTS.get(action)
        context = action
        if field and ('format' in records[0] or action != 'tools_window'):
            require(records[0].pop('format', None) == field+'1' and 'binding' in records[0], 'invalid_receipt')
            context = action + ':1'
            if records[-1].get('stage') == 'verified':
                report = records[-1].pop(field, None)
                require(isinstance(records[0]['binding'], str) and records[-1].pop('checksum', None) ==
                        report_digest(records[0]['binding'], field, report), 'receipt_mismatch')
                summary[field] = report
        if len(records) == 3 and records[-1].get('stage') == 'unconfirmed' and 'failure' in records[-1]:
            reason = records[-1].pop('failure')
            scope = records[0].get('binding')
            require(isinstance(reason, str) and reason in FAILURES.get(action, ()) and isinstance(scope, str) and
                    records[-1].pop('checksum', None) == failure_digest(scope, reason), 'invalid_receipt')
            summary['failure'] = reason
        scoped = 'binding' in records[0]
        first = {'action', 'stage', 'binding'} if scoped else {'action', 'stage'}
        require(set(records[0]) == first and all(set(r) == {'stage'} for r in records[1:]), 'invalid_receipt')
        if scoped:
            require(records[0]['binding'] == binding(self.policy.target(vm), request_id, context), 'receipt_mismatch')
        stages = [row['stage'] for row in records]
        require(action in ACTIONS and stages in (['reserved'], ['reserved', 'dispatched'],
                ['reserved', 'dispatched', 'verified'], ['reserved', 'blocked'],
                ['reserved', 'dispatched', 'unconfirmed']), 'invalid_receipt')
        return dict(vm=vm, request_id=request_id, action=action, stage=stages[-1], held=hold.exists(),
                    scope='bound' if scoped else 'legacy', **summary)

    def apply(self, vm, action, request_id):
        journal, hold = self.paths(vm, request_id)
        require(not journal.with_suffix('.recovery').exists() and
                not os.path.lexists(journal.with_suffix('.display')), 'request_conflict')
        if journal.exists():
            row = self.receipt(vm, request_id)
            require(row['action'] == action, 'request_conflict')
            return dict(row, replayed=False, prior=True)
        plan = self.plan(vm, action)
        if action in workspace.STEPS:
            require(request_id == plan['request_id'], 'workspace_request_mismatch')
        target = self.policy.target(vm)
        try:
            lock = hold.open('x', encoding='ascii')
        except FileExistsError:
            raise Denied('operator_review_required') from None
        with lock:
            append(lock, dict(request_id=request_id))
        # A crash anywhere below leaves a visible hold. Never expire it automatically.
        dispatched = False
        verified = False
        try:
            with journal.open('x', encoding='ascii') as out:
                field = REPORTS.get(action)
                scope = binding(target, request_id, action + ':1' if field else action)
                reservation = dict(stage='reserved', action=action, binding=scope)
                if field:
                    reservation['format'] = field+'1'
                append(out, reservation)
                try:
                    if action in BOOT:
                        if action in RESUME:
                            snapshot = saved.freeze(target.vmx)
                        guard = getattr(self, 'dispatch_guard', None)
                        cap = getattr(self, 'cold_memory_wait', None)
                        if cap is not None and action == 'desktop_start' and guard is not None:
                            def confirm():
                                self.policy.current()
                                guard()
                                try:
                                    self.backend.desktop_start(target, execute=False, resume=False)
                                except Denied as exc:
                                    if exc.args != ('needs_workstation_foreground',):
                                        raise
                                    return False
                                return True
                            headroom(target.min_free_mib, check=guard, max_wait_s=cap, confirm=confirm)
                        elif guard is None:
                            headroom(target.min_free_mib)
                        else:
                            headroom(target.min_free_mib, check=guard)
                    if action == 'checkpoint':
                        name = ('vmhand-' + request_id).encode()
                        before = self.check_catalog(target)
                        saved.require_cold(target.vmx)
                        require(all(label.lower() != name for label in before), 'checkpoint_exists')
                    live = self.backend.status(self.policy.target(vm))
                    require(live['power'] == PRE[action], 'state_changed')
                    if action in BOOT:
                        require(live['host_available_mib'] >= target.min_free_mib, 'low_memory')
                        if action in RESUME:
                            require(saved.freeze(target.vmx) == snapshot, 'saved_state_changed')
                        else:
                            saved.require_cold(target.vmx)
                    if action in ('desktop_start','desktop_resume'):
                        # Check again after live state verification. No retries beyond the sample window.
                        # A changed foreground is a refusal, not an attempted start.
                        self.backend.desktop_start(target,execute=False,resume=action=='desktop_resume')
                    if action in ('shutdown', 'suspend'):
                        require(self.backend.tools(target) == 'running', 'tools_not_ready')
                    self.policy.current()
                    if getattr(self, 'dispatch_guard', None) is not None:
                        self.dispatch_guard()
                    append(out, dict(stage='dispatched'))
                    dispatched = True
                    report = self.backend.dispatch(target, action, request_id)
                    if action == 'tools_window':
                        require(report and report['status'] == 'window_covered', 'window_not_verified')
                    self.backend.wait(target, POST[action], 60 if action == 'desktop_shutdown' else 45)
                    if action == 'desktop_shutdown':
                        self.backend.verify_shutdown(target)
                    if action == 'checkpoint':
                        after = self.check_catalog(target)
                        require(sorted(after) == sorted([*before, name]), 'snapshot_not_verified')
                        saved.require_cold(target.vmx)
                        recovery.evidence(self.policy, target, request_id, after, create=True)
                    terminal = dict(stage='verified')
                    if field:
                        terminal[field] = report
                        terminal['checksum'] = report_digest(scope, field, report)
                    append(out, terminal)
                    verified = True
                except Exception as exc:
                    terminal = dict(stage='unconfirmed' if dispatched else 'blocked')
                    if dispatched and isinstance(exc, Denied) and str(exc) in FAILURES.get(action, ()):
                        terminal.update(failure=str(exc), checksum=failure_digest(scope, str(exc)))
                    append(out, terminal)
                    raise
        finally:
            if verified or not dispatched:
                hold.unlink()
        return self.receipt(vm, request_id)
