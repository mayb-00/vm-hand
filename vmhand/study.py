"""A model's bounded interpretation of one public research goal, not permission to run it."""
import json
import os
import re

from . import adaptation, controls, mission, queue
from .policy import require


def plan(engine,vm,study_id,goal,operation,label,target_sha256):
    engine.policy.current()
    engine.policy.target(vm)
    queue.paths(engine,vm,study_id)
    require(len(study_id)<=35 and isinstance(target_sha256,str) and
            re.fullmatch('[a-f0-9]{64}',target_sha256),'invalid_study')
    controls.validate_label(label)
    scope=adaptation.terms(operation)
    if operation in (adaptation.GROUP,adaptation.LAYOUT):
        controls.group_labels(label)
    checkbox=operation in adaptation.TOGGLES
    survey=controls.AUTOMATION if checkbox else controls.CONTRACT
    assertion=adaptation.assertion(operation)
    source,key=study_id+'-view',study_id+'-test'
    record=dict(schema='vmhand-study-1',vm=vm,study_id=study_id,goal_sha256=mission.fingerprint(goal),
                target_sha256=target_sha256,operation=operation,public_label=label,conditions=scope,
                discovery=survey,assertion=assertion,source=source,experiment_id=key,
                execution='interactive',max_experiments=2,max_probes=1)
    checksum=adaptation.sha(adaptation.canonical(record))
    # Exact purpose and immutable study intent on each independent invitation. No model
    # text is interpolated into paths, programs, or command strings.
    tasks=[]
    for task,step in ((source,survey),(key,assertion)):
        text=f'[{checksum}] {step}: {goal}'
        mission.fingerprint(text)
        tasks.append(dict(vm=vm,experiment_id=task,goal=text))
    return dict(**record,study_sha256=checksum,requests=tasks,requires_operator_approval=True,
                dispatched=False,retry_authorized=False,match='not_tested',
                stop_on=['nonunique_candidate','unconfirmed_receipt','identity_or_state_drift','stop_requested'])


def envelope(study_sha256,contract_sha256,source_policy_sha256,action_policy_sha256,cold_memory_wait):
    require(all(isinstance(x,str) and re.fullmatch('[0-9a-f]{64}',x) for x in
                (study_sha256,contract_sha256,source_policy_sha256,action_policy_sha256)) and
            (cold_memory_wait is None or type(cold_memory_wait) is int and 121<=cold_memory_wait<=360),
            'invalid_study_approval')
    return dict(schema='vmhand-approval-1',study_sha256=study_sha256,contract_sha256=contract_sha256,
                source_policy_sha256=source_policy_sha256,action_policy_sha256=action_policy_sha256,
                cold_memory_wait=cold_memory_wait)


def declined_layout(engine,plan,approval_sha256):
    """Compute evidence for an explicit pre-staging refusal, never infer it from missing work."""
    from . import experiment,workspace
    require(plan['operation']==adaptation.LAYOUT,'invalid_adaptation')
    vm=plan['vm'];first,last=plan['requests'];key=last['experiment_id']
    path=engine.paths(vm,key)[0]
    data=adaptation.read(path.with_suffix('.precommit'),8192)
    record=json.loads(data)
    require(data==adaptation.canonical(record)+b'\n'==adaptation.read(path.with_suffix('.ready'),8192),'approval_mismatch')
    contract=record.pop('contract_sha256')
    require(contract==adaptation.sha(adaptation.canonical(record)) and
            adaptation.read(path.with_suffix('.continuation'),65)==(contract+'\n').encode('ascii'),'approval_mismatch')
    expected=dict(**plan['conditions'],vm=vm,source=first['experiment_id'],experiment_id=key,
                  label=plan['public_label'],goal_sha256=mission.fingerprint(last['goal']),
                  source_goal_sha256=mission.fingerprint(first['goal']),target_sha256=plan['target_sha256'],
                  execution='interactive',max_actions=1)
    require(all(adaptation.canonical(record.get(k))==adaptation.canonical(v) for k,v in expected.items()),'study_mismatch')
    raw=adaptation.read(path.with_suffix('.approval'),1024)
    approval=json.loads(raw)
    bound=envelope(plan['study_sha256'],contract,approval['source_policy_sha256'],record['policy_sha256'],approval['cold_memory_wait'])
    require(raw==adaptation.canonical(bound)+b'\n' and adaptation.sha(raw[:-1])==approval_sha256,'approval_mismatch')
    source=mission.follow(engine,vm,first['experiment_id'],first['goal'])
    require(source.get('next_step')=='deliver' and source['status']=='verified' and source['operator_retired'] and
            source['mode']==('dedicated' if record['console_digest'] else 'interactive'),'source_not_verified')
    proof=source['report'];status=proof['experiment']
    require(not proof['review_required'] and status.get('contract')==controls.AUTOMATION and
            status.get('execution')=='interactive' and proof['archive_sha256']==record['source_archive'] and
            controls.discovery_target(engine,vm,first['experiment_id'],proof)==plan['target_sha256'],'study_mismatch')
    reason=adaptation.layout(status['automation'])
    require(reason in ('mixed_group_scope','ambiguous_flat_layout','no_eligible_checkbox'),'invalid_layout_decline')
    target=engine.policy.target(vm)
    files=workspace.paths(engine.policy,target,key)
    blocked=[path,*queue.paths(engine,vm,key),*files,files[0].with_suffix('.adapt'),
             *workspace.report_paths(engine.policy,target,key),path.with_suffix('.project'),
             queue.paths(engine,vm,first['experiment_id'])[2]]
    for suffix in {s for _,s in experiment.INTERACTIVE+experiment.STEPS}|{'-seat','-logon','-signin'}:
        step=engine.paths(vm,key+suffix)[0]
        blocked.extend((step,step.with_suffix('.display'),step.with_suffix('.recovery')))
    require(not any(os.path.lexists(p) or os.path.lexists(str(p)+'.part') for p in blocked),'conflicting_action_evidence')
    engine.policy.current()
    return dict(schema='vmhand-layout-declined-1',study_sha256=plan['study_sha256'],approval_sha256=approval_sha256,
                contract_sha256=contract,source_summary=proof['summary_sha256'],projection_sha256=status['report_sha256'],
                target_sha256=plan['target_sha256'],reason=reason,status='partial',scope='discovery_only',
                match='not_tested',action_dispatched=False,retry_authorized=False,review_required=True,
                current_power='not_tested',restoration='not_assessed')


def result(engine,vm,study_id,goal,operation,label,target_sha256,approval_sha256):
    study=plan(engine,vm,study_id,goal,operation,label,target_sha256)
    first,last=study['requests']
    path=engine.paths(vm,last['experiment_id'])[0].with_suffix('.precommit')
    declined=path.with_suffix('.declined')
    if os.path.lexists(declined):
        answer=declined_layout(engine,study,approval_sha256)
        receipt=adaptation.canonical(answer)+b'\n'
        require(adaptation.read(declined,2048)==receipt and declined_layout(engine,study,approval_sha256)==answer and
                adaptation.read(declined,2048)==receipt,'ledger_changed')
        return dict(**answer,result_sha256=adaptation.sha(receipt[:-1]))
    marker=path.with_suffix('.approval')
    raw=adaptation.read(marker,1024)
    data=json.loads(raw)
    require(isinstance(data,dict) and raw==adaptation.canonical(data)+b'\n' and
            adaptation.sha(raw[:-1])==approval_sha256,'approval_mismatch')
    contract_sha256=data['contract_sha256']
    evidence=adaptation.verify(engine,vm,last['experiment_id'],last['goal'],first['goal'],contract_sha256)
    require(evidence['source']==first['experiment_id'] and evidence['target_sha256']==target_sha256 and
            evidence['operation']==study['assertion'],'study_mismatch')
    # A contract must name the requested public label even if the requested goal text matches.
    record=json.loads(adaptation.read(path,8192))
    expected=envelope(study['study_sha256'],contract_sha256,data['source_policy_sha256'],
                      record['policy_sha256'],data['cold_memory_wait'])
    require(raw==adaptation.canonical(expected)+b'\n'==adaptation.read(marker,1024),'approval_mismatch')
    require(record.pop('contract_sha256')==contract_sha256==adaptation.sha(adaptation.canonical(record)) and
            record['label']==label and record['operation']==operation,'study_mismatch')
    engine.policy.current()
    require(not os.path.lexists(declined),'ledger_changed')
    answer=dict(schema='vmhand-study-result-1',study_sha256=study['study_sha256'],
                approval=expected,approval_sha256=approval_sha256,
                scope='reviewed_runner_report',status='verified',evidence=evidence,
                current_power='not_tested',restoration='not_assessed',dispatched=False,retry_authorized=False)
    return dict(**answer,result_sha256=adaptation.sha(adaptation.canonical(answer)))
