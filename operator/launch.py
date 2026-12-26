"""Run an approved invitation without ever writing a dispatch-capable policy to disk."""
import argparse
import hashlib
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import runpy
import tomllib

from vmhand import environment, workspace, controls
from vmhand.engine import Engine
from vmhand.experiment import INTERACTIVE, STEPS
from vmhand.policy import desktop_floor, Policy, Denied, _validated, checked_path, load, digest, require


@dataclass(frozen=True)
class Scoped(Policy):
    profile: Path
    profile_hash: str

    def current(self):
        super().current()
        require(digest(checked_path(str(self.profile))) == self.profile_hash, 'profile_changed')


def private_scope(config, profile, vm, key, approved, *, interactive=False):
    public = load(config)
    target = public.target(vm)
    require(len(public.targets)==1 and not target.actions and target.experiment == key and
            target.pipe and target.min_free_mib >= desktop_floor(target), 'invitation_scope')
    require(isinstance(approved,str) and re.fullmatch('[a-f0-9]{64}',approved), 'explicit_approval_required')
    profile = checked_path(str(profile))
    require(profile.stat().st_size <= 4096 and profile != public.source, 'invalid_profile')
    with profile.open('rb') as stream:
        raw_profile = stream.read(4097)
    require(len(raw_profile)<=4096,'invalid_profile')
    fingerprint = hashlib.sha256(raw_profile).hexdigest()
    params = tomllib.loads(raw_profile.decode('utf-8-sig'))
    require(set(params)=={'vm','helper','helper_hash','vault','baseline','vix_hash'} and params.pop('vm')==vm,
            'invalid_profile')
    # Build the private target only from the already parsed public target. No second TOML
    # read and no copying of grants or unrelated targets. Reuse all normal policy validation.
    steps = INTERACTIVE if interactive else STEPS
    actions = list(dict.fromkeys(action for action, _ in steps))
    spec = dict(vmx=str(target.vmx), dedicated_4g=target.dedicated_4g, min_free_mib=target.min_free_mib, gui_start=target.gui_start,
                pipe=target.pipe, actions=actions, broker=dict(params, ticket=True, workspace=key,
                                                             workspace_hash=approved))
    raw = dict(workstation=str(public.root), hashes=public.hashes, state=str(public.state), vm={vm:spec})
    private = _validated(public.source, public.fingerprint, raw)
    policy = Scoped(**vars(private), profile=profile, profile_hash=fingerprint)
    policy.current()
    return policy


def scoped(config, profile, vm, key, approved, *, interactive=False):
    policy = private_scope(config, profile, vm, key, approved, interactive=interactive)
    request = Engine(policy).paths(vm,key)[0]
    require(not any(os.path.lexists(path) for path in (request.with_suffix('.precommit'),request.with_suffix('.ready'),
                workspace.paths(policy,policy.target(vm),key)[0].with_suffix('.adapt'))), 'adaptation_reserved')
    original = workspace.verify(policy,policy.target(vm),key)[1]
    require(original == approved, 'approval_mismatch')
    return policy


def main():
    cli = argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('--config', required=True, type=Path)
    cli.add_argument('--profile', required=True, type=Path)
    cli.add_argument('--reviewed-sha256')
    adapt = cli.add_mutually_exclusive_group()
    adapt.add_argument('--adapt-field', nargs=2, metavar=('DISCOVERY','LABEL'))
    adapt.add_argument('--adapt-disposable-checkbox', nargs=2, metavar=('DISCOVERY','PUBLIC_NAME'))
    cli.add_argument('--checkbox-runner',type=Path)
    cli.add_argument('--field-runner',type=Path)
    cli.add_argument('--approve-adaptation')
    cli.add_argument('--precommit',action='store_true')
    cli.add_argument('--source-goal-file',type=Path)
    cli.add_argument('--wait-source',type=int)
    cli.add_argument('--offer-once', action='store_true')
    cli.add_argument('--cold-memory-wait', type=int)
    cli.add_argument('--goal-file', type=Path, help='One reviewed UTF-8 public goal, no newline')
    cli.add_argument('--interactive', action='store_true')
    cli.add_argument('--dedicated-console', type=Path)
    cli.add_argument('--accept-auditable-hid-profile-sha256')
    output = cli.add_mutually_exclusive_group()
    output.add_argument('--windows-environment', action='store_true')
    output.add_argument('--discover-controls', action='store_true')
    output.add_argument('--discover-uia', action='store_true')
    output.add_argument('--public-render-reviewed-sha256')
    output.add_argument('--expected-report-sha256')
    cli.add_argument('vm')
    cli.add_argument('experiment_id')
    args = cli.parse_args()
    try:
        require(os.name == 'nt', 'windows_required')
        require(args.cold_memory_wait is None or 121 <= args.cold_memory_wait <= 360, 'invalid_memory_wait')
        here = Path(__file__).resolve().parent
        goal_sha=None
        if args.goal_file is not None:
            from vmhand.mission import fingerprint
            with checked_path(str(args.goal_file)).open('rb') as f:
                data=f.read(2049)
            require(len(data)<=2048,'invalid_goal')
            goal=data.decode('utf8')
            goal_sha=fingerprint(goal)
        expected = args.expected_report_sha256
        from vmhand import adaptation
        checkbox = args.adapt_disposable_checkbox is not None
        operation = adaptation.CHECKBOX if checkbox else adaptation.FIELD
        selection = args.adapt_disposable_checkbox if checkbox else args.adapt_field
        runner = args.checkbox_runner if checkbox else args.field_runner
        require((args.field_runner if checkbox else args.checkbox_runner) is None,'invalid_adaptation')
        if selection is not None:
            require(args.interactive and runner and goal_sha and args.reviewed_sha256 is None and
                    expected is None and not args.windows_environment and not args.discover_controls and not args.discover_uia and args.public_render_reviewed_sha256 is None and
                    int(args.offer_once)+int(args.precommit)==int(args.approve_adaptation is not None),'invalid_adaptation')
            helper = runpy.run_path(str(here/'adapt.py'))
            reader = Engine(load(args.config))
            source,label = selection
            consent = args.accept_auditable_hid_profile_sha256
            require((args.dedicated_console is None and consent is None) or
                    (args.dedicated_console and consent and digest(checked_path(str(args.dedicated_console)))==consent),
                    'explicit_hid_consent_required')
            source_goal=None
            require(args.source_goal_file and (args.wait_source is None or args.offer_once),'invalid_continuation')
            if args.source_goal_file:
                with checked_path(str(args.source_goal_file)).open('rb') as stream:
                    prior=stream.read(2049)
                require(len(prior)<=2048,'invalid_goal')
                source_goal=prior.decode('utf8')
            record = helper['contract'](reader,args.vm,source,args.experiment_id,label,runner,goal,consent,args.profile,source_goal,operation=operation)
            if not args.offer_once:
                if args.precommit:
                    helper['precommit'](reader,record,args.approve_adaptation)
                print(json.dumps(dict(**record,dispatched=False,staged=False,precommitted=args.precommit)))
                return
            helper['await_source'](reader,record,args.approve_adaptation,source_goal,
                                   30 if args.wait_source is None else args.wait_source)
            prepared = helper['derive'](reader,record,args.approve_adaptation,runner,goal,args.profile,source_goal)
            info = prepared[0]
            args.reviewed_sha256 = info['archive_sha256']
            expected = info['expected_report_sha256']
        else:
            require(args.source_goal_file is None and args.wait_source is None and not args.precommit and args.field_runner is None and args.approve_adaptation is None and args.reviewed_sha256 and
                    (expected or args.windows_environment or args.discover_controls or args.discover_uia or args.public_render_reviewed_sha256),'explicit_approval_required')
        if args.windows_environment:
            expected = environment.CONTRACT
        elif args.public_render_reviewed_sha256 is not None:
            require(args.interactive and args.public_render_reviewed_sha256==args.reviewed_sha256,'public_render_review_required')
            expected=controls.VISUAL
        elif args.discover_uia:
            expected = controls.AUTOMATION
        elif args.discover_controls:
            expected = controls.CONTRACT
        else:
            require(re.fullmatch('[a-f0-9]{64}',expected), 'invalid_report_digest')
        factory = private_scope if selection is not None else scoped
        engine = Engine(factory(args.config,args.profile,args.vm,args.experiment_id,args.reviewed_sha256,
                                interactive=args.interactive))
        if selection is not None:
            require(engine.policy.fingerprint == info['policy_sha256'] and
                    engine.policy.profile_hash == record['profile_sha256'],'policy_changed')
        engine.cold_memory_wait = args.cold_memory_wait
        cycle = runpy.run_path(str(here/'cycle.py'))['Cycle'](engine,args.vm,args.experiment_id,
                                                              experiment=True,expected=expected,interactive=args.interactive)
        if args.dedicated_console or args.accept_auditable_hid_profile_sha256 is not None:
            require(args.interactive and args.dedicated_console and args.accept_auditable_hid_profile_sha256,
                    'explicit_hid_consent_required')
            cycle.console = runpy.run_path(str(here/'seat.py'))['Dedicated'](
                cycle, args.dedicated_console, args.accept_auditable_hid_profile_sha256)
        if selection is not None:
            from vmhand.queue import paths
            cycle.linked_stops=(paths(reader,args.vm,source)[2],)
            cycle.check_stop()
            engine.policy.current()
            helper['stage'](reader,prepared,info['approval_sha256'],record)
        if args.offer_once:
            issue = runpy.run_path(str(here/'issue.py'))['issue']
            result = cycle.offer(issue, args.reviewed_sha256,goal_sha=goal_sha)
        else:
            result = cycle.preview()
            if goal_sha:
                result['goal_sha256']=goal_sha
        print(json.dumps(result,separators=(',',':')))
    except Denied as exc:
        cli.exit(1, f'{exc}: check original receipts; do not repeat.\n')
    except Exception:
        cli.exit(1, 'Not confirmed. Check original receipts; do not repeat.\n')


if __name__ == '__main__':
    main()
