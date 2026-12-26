import argparse
import json
from pathlib import Path

from .engine import Engine
from .policy import load


def main():
    parser = argparse.ArgumentParser(prog='vm-hand', allow_abbrev=False)
    parser.add_argument('--config', type=Path, required=True)
    commands = parser.add_subparsers(dest='tool', required=True)
    for name, fields in {'serve': (), 'inventory': (), 'guide': ('vm', 'goal'), 'memory_margin': ('vm',), 'desktop_readiness': ('vm',), 'inspect': ('vm',), 'probe': ('vm',), 'guest_panel': ('vm',),
                         'guest_ping': ('vm',), 'guest_status': ('vm',),
                         'restore_review': ('vm', 'anchor', 'safety'),
                         'plan': ('vm', 'action'), 'apply': ('vm', 'action', 'request_id'),
                         'collect_results': ('vm', 'experiment_id'), 'export-results': ('vm', 'experiment_id'),
                         'experiment_report': ('vm', 'experiment_id'), 'installation_result': ('vm', 'experiment_id'), 'form_result': ('vm','experiment_id'), 'verify_restoration': ('vm','experiment_id','probe_id'), 'ui_map': ('vm', 'experiment_id', 'target_sha256'), 'probe_options': ('vm', 'experiment_id', 'target_sha256'), 'plan_field': ('vm', 'experiment_id', 'label'), 'plan_checkbox': ('vm', 'experiment_id', 'label'), 'diagnose': ('vm', 'experiment_id'),
                         'plan_research': ('vm','research_id','goal','tasks'),
                         'research_report': ('vm','research_id','goal','tasks','approvals'),
                         'plan_study': ('vm','study_id','goal','operation','label','target_sha256'),
                         'study_result': ('vm','study_id','goal','operation','label','target_sha256','approval_sha256'),
                         'verify_adaptation': ('vm','experiment_id','goal','source_goal','contract_sha256'),
                         'deliver_goal': ('vm','experiment_id','goal'), 'pursue_goal': ('vm','experiment_id','goal'), 'follow_goal': ('vm','experiment_id','goal'),
                         'wait_experiment': ('vm', 'experiment_id'), 'experiment_status': ('vm', 'experiment_id'), 'run_experiment': ('vm', 'experiment_id'),
                         'stop_experiment': ('vm', 'experiment_id'), 'receipt': ('vm', 'request_id'), 'job_result': ('vm', 'request_id'), 'wait': ('vm', 'goal')}.items():
        cmd = commands.add_parser(name)
        for field in fields:
            cmd.add_argument(field)
        if name == 'guest_status':
            cmd.add_argument('--window', action='store_true', help='Observe S-mode timing for 900 seconds')
        if name == 'guest_ping':
            cmd.add_argument('--transport-only', action='store_true')
        if name == 'job_result':
            cmd.add_argument('--cross-check', action='store_true')
        if name == 'guide':
            cmd.add_argument('--request-id')
        if name == 'deliver_goal':
            cmd.add_argument('--probe-id')
            cmd.add_argument('--expected-marker')
        if name == 'research_report':
            cmd.add_argument('--through',type=int)
        if name == 'ui_map':
            cmd.add_argument('--role')
            cmd.add_argument('--ancestor-index',type=int)
            cmd.add_argument('--projection-sha256')
        if name == 'memory_margin':
            cmd.add_argument('--controller-mib', type=int, default=0)
            cmd.add_argument('--seconds', type=int, default=0)
        if name == 'wait_experiment':
            cmd.add_argument('--seconds', type=int, default=30)
        if name == 'wait':
            cmd.add_argument('--seconds', type=int, default=20)
    form = commands.add_parser('plan_form',allow_abbrev=False)
    for field in ('vm','target_sha256','input_label','action_label','result_label','initial'):
        form.add_argument(field)
    form.add_argument('--watch',default='-')
    form.add_argument('--marker-sha256',default='-')
    form.add_argument('--cohort',choices=('zero','delayed-helper'))
    reconcile = commands.add_parser('reconcile', allow_abbrev=False)
    reconcile.add_argument('vm')
    reconcile.add_argument('request_ids', nargs='+')
    for cmd_name in ('baseline-record', 'baseline_check'):
        snapshot = commands.add_parser(cmd_name)
        snapshot.add_argument('vm')
        snapshot.add_argument('node', type=int)
    stage = commands.add_parser('workspace-stage', allow_abbrev=False)
    stage.add_argument('vm')
    stage.add_argument('key')
    stage.add_argument('folder', type=Path)
    commands.add_parser('provider-check', help='Check only local VIX host connectivity; no VM or guest access')
    init = commands.add_parser('init', help='Create a new read-only local policy for a signed installation')
    init.add_argument('--workstation', type=Path, required=True)
    init.add_argument('--vmx', type=Path, required=True)
    init.add_argument('--with-panel', action='store_true', help='Prepare a private COM1 pipe name; no VM changes')
    args = vars(parser.parse_args())
    if args['tool'] == 'provider-check':
        from .provider import diagnostic
        result = diagnostic(args['config'])
        print(json.dumps(result, separators=(',', ':')))
        return 0 if result['ok'] else 1
    if args['tool'] == 'init':
        from .setup import create
        try:
            create(args['config'], args['workstation'], args['vmx'], args['with_panel'])
        except Exception:
            parser.error('Policy not initialized. Check vendor signatures and use fresh, separate local paths.')
        result = {'ok': True, 'vm': 'lab', 'read_only': True}
        if args['with_panel']:
            from .panel import PREFIX
            result['local_pipe'] = PREFIX + load(args['config']).target('lab').pipe
        print(json.dumps(result))
        return 0
    try:
        engine = Engine(load(args.pop('config')))
    except Exception:
        parser.error('Cannot load local policy. Verify paths and permissions.')
    tool = args.pop('tool')
    if tool == 'serve':
        from .server import server
        server(engine).run(transport='stdio')
        return 0
    if tool == 'export-results':
        from .outputs import collect
        from .policy import Denied
        try:
            result = dict(ok=True, **collect(engine, args['vm'], args['experiment_id'], export=True))
        except Denied as error:
            result = dict(ok=False, reason=str(error))
        except Exception:
            result = dict(ok=False, reason='export_unconfirmed')
    elif tool == 'workspace-stage':
        from .workspace import stage
        from .policy import Denied
        try:
            result = dict(ok=True, **stage(engine, args['vm'], args['key'], args['folder']))
        except Denied as error:
            result = dict(ok=False, reason=str(error))
        except Exception:
            result = dict(ok=False, reason='workspace_unavailable')
    elif tool == 'baseline-record':
        from .baseline import record
        from .policy import Denied
        try:
            result = dict(ok=True, **record(engine, args['vm'], args['node']))
        except Denied as error:
            result = dict(ok=False, reason=str(error))
        except Exception:
            result = dict(ok=False, reason='baseline_unavailable')
    else:
        result = engine.call(tool, **args)
    print(json.dumps(result, separators=(',', ':')))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
