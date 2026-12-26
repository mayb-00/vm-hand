"""A model's bounded interpretation of one public research goal, not permission to run it."""
import json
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
    if operation==adaptation.GROUP:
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


def result(engine,vm,study_id,goal,operation,label,target_sha256,approval_sha256):
    study=plan(engine,vm,study_id,goal,operation,label,target_sha256)
    first,last=study['requests']
    path=engine.paths(vm,last['experiment_id'])[0].with_suffix('.precommit')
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
    answer=dict(schema='vmhand-study-result-1',study_sha256=study['study_sha256'],
                approval=expected,approval_sha256=approval_sha256,
                scope='reviewed_runner_report',status='verified',evidence=evidence,
                current_power='not_tested',restoration='not_assessed',dispatched=False,retry_authorized=False)
    return dict(**answer,result_sha256=adaptation.sha(adaptation.canonical(answer)))
