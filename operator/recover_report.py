"""Read-only incident reconstruction, never append missing rows or resume a guest."""
import argparse
import hashlib
import json
import os
from pathlib import Path

from vmhand import delivery, experiment, mission, queue, workspace
from vmhand.engine import Engine
from vmhand.policy import Denied, checked_path, load, require


def recover(engine,vm,key,goal):
    target=engine.policy.target(vm)
    require(not target.actions,'readonly_required')
    invitation,start,stop,cycle,retired,hold=queue.paths(engine,vm,key)
    raw=queue.read(invitation)
    binding=mission.parse(target,key,raw)
    require(binding['goal_sha']==mission.fingerprint(goal),'goal_mismatch')
    steps=experiment.STEPS if binding['mode']=='batch' else experiment.INTERACTIVE
    ids=[key+suffix for _,suffix in steps]
    def check():
        engine.policy.current()
        require(all(queue.read(f)==raw for f in (invitation,start,retired)) and
                not any(os.path.lexists(f) for f in (hold,stop,cycle.with_suffix('.finish'))),'review_required')
        original=experiment.read(cycle)
        state=engine.experiment_status(vm,key)
        require(state['status']=='review' and state.get('reason')=='operator_ended_early' and
                not state['stop_requested'] and state['verified_steps']==state['total_steps']==len(ids) and
                state['expected_output_matched'] and 'next_receipt' not in state and
                (state.get('execution')=='interactive')==(steps==experiment.INTERACTIVE),'not_recoverable')
        # experiment_status has already matched every row to its bound receipt and output.
        require(len(original.splitlines())==len(ids)+2 and
                json.loads(original.splitlines()[0])['expected_report']==binding['expected'],'not_recoverable')
        meta,sha=workspace.verify(engine.policy,target,key,returned=True)
        audit=engine.reconcile(vm,ids)
        require(not audit['held'] and audit['status']=='receipts_verified' and audit['verified']==len(ids) and
                sha==binding['archive'],'not_recoverable')
        login=delivery.login(engine,vm,key,state)
        require(((login or {}).get('status')=='observed_transition')==(binding['mode']=='dedicated'),'mission_mismatch')
        require(experiment.read(cycle)==original,'ledger_changed')
        return dict(schema='vmhand-recovered-report-1',status='recovered',original=state,
                    completion_recorded=False,recorded_final_power='off',current_power='not_tested',
                    review_required=True,dispatched=False,retry_authorized=False,archive_sha256=sha,
                    input_files=meta['files'],receipts=audit['results'],console_login=login,
                    cycle_sha256=hashlib.sha256(original).hexdigest())
    result=check()
    require(check()==result,'ledger_changed')
    engine.policy.current()
    digest=hashlib.sha256(json.dumps(result,sort_keys=True,separators=(',',':')).encode('ascii')).hexdigest()
    return dict(**result,summary_sha256=digest)


def main():
    cli=argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('--config',type=Path,required=True)
    cli.add_argument('--goal-file',type=Path,required=True)
    cli.add_argument('vm');cli.add_argument('experiment_id')
    args=cli.parse_args()
    try:
        with checked_path(str(args.goal_file)).open('rb') as stream:
            goal=stream.read(2049)
        require(len(goal)<=2048,'invalid_goal')
        report=recover(Engine(load(args.config)),args.vm,args.experiment_id,goal.decode('utf8'))
        print(json.dumps(report,separators=(',',':')))
    except Denied as error:
        cli.exit(1,str(error)+'\n')
    except Exception:
        cli.exit(1,'Evidence incomplete; do not retry the guest operation.\n')


if __name__=='__main__':
    main()
