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
from vmhand.policy import Policy, Denied, _validated, checked_path, load, digest, require


@dataclass(frozen=True)
class Scoped(Policy):
    profile: Path
    profile_hash: str

    def current(self):
        super().current()
        require(digest(checked_path(str(self.profile))) == self.profile_hash, 'profile_changed')


def scoped(config, profile, vm, key, approved, *, interactive=False):
    public = load(config)
    target = public.target(vm)
    require(len(public.targets)==1 and not target.actions and target.experiment == key and
            target.pipe and target.min_free_mib >= 8192, 'invitation_scope')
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
    spec = dict(vmx=str(target.vmx), min_free_mib=target.min_free_mib, gui_start=target.gui_start,
                pipe=target.pipe, actions=actions, broker=dict(params, ticket=True, workspace=key,
                                                             workspace_hash=approved))
    raw = dict(workstation=str(public.root), hashes=public.hashes, state=str(public.state), vm={vm:spec})
    private = _validated(public.source, public.fingerprint, raw)
    policy = Scoped(**vars(private), profile=profile, profile_hash=fingerprint)
    policy.current()
    original = workspace.verify(policy,policy.target(vm),key)[1]
    require(original == approved, 'approval_mismatch')
    return policy


def main():
    cli = argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('--config', required=True, type=Path)
    cli.add_argument('--profile', required=True, type=Path)
    cli.add_argument('--reviewed-sha256', required=True)
    cli.add_argument('--offer-once', action='store_true')
    cli.add_argument('--goal-file', type=Path, help='One reviewed UTF-8 public goal, no newline')
    cli.add_argument('--interactive', action='store_true')
    cli.add_argument('--dedicated-console', type=Path)
    cli.add_argument('--accept-auditable-hid-profile-sha256')
    output = cli.add_mutually_exclusive_group(required=True)
    output.add_argument('--windows-environment', action='store_true')
    output.add_argument('--discover-controls', action='store_true')
    output.add_argument('--expected-report-sha256')
    cli.add_argument('vm')
    cli.add_argument('experiment_id')
    args = cli.parse_args()
    try:
        require(os.name == 'nt', 'windows_required')
        expected = args.expected_report_sha256
        if args.windows_environment:
            expected = environment.CONTRACT
        elif args.discover_controls:
            expected = controls.CONTRACT
        else:
            require(re.fullmatch('[a-f0-9]{64}',expected), 'invalid_report_digest')
        engine = Engine(scoped(args.config,args.profile,args.vm,args.experiment_id,args.reviewed_sha256,
                               interactive=args.interactive))
        here = Path(__file__).resolve().parent
        cycle = runpy.run_path(str(here/'cycle.py'))['Cycle'](engine,args.vm,args.experiment_id,
                                                              experiment=True,expected=expected,interactive=args.interactive)
        if args.dedicated_console or args.accept_auditable_hid_profile_sha256 is not None:
            require(args.interactive and args.dedicated_console and args.accept_auditable_hid_profile_sha256,
                    'explicit_hid_consent_required')
            cycle.console = runpy.run_path(str(here/'seat.py'))['Dedicated'](
                cycle, args.dedicated_console, args.accept_auditable_hid_profile_sha256)
        goal_sha=None
        if args.goal_file is not None:
            from vmhand.mission import fingerprint
            from vmhand.policy import checked_path
            with checked_path(str(args.goal_file)).open('rb') as f:
                data=f.read(2049)
            require(len(data)<=2048,'invalid_goal')
            goal_sha=fingerprint(data.decode('utf8'))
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
