"""Derive exactly one synthetic field probe from a verified discovery. Operator only."""
import hashlib
import io
import json
import os
from zipfile import ZipFile, ZipInfo

from vmhand import controls, mission, queue, workspace
from vmhand.experiment import INTERACTIVE, STEPS
from vmhand.policy import checked_path, require


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bounded(path):
    with checked_path(str(path)).open('rb') as stream:
        data = stream.read(workspace.LIMIT + 1)
    require(0 < len(data) <= workspace.LIMIT, 'workspace_budget')
    return data


def contract(engine, vm, source, key, label, runner, goal, console_digest, profile):
    from vmhand.policy import digest
    policy = engine.policy
    policy.current()
    target = policy.target(vm)
    require(len(policy.targets)==1 and not target.actions and target.experiment==key and source!=key and
            target.min_free_mib>=8192 and target.pipe,'invitation_scope')
    queue.paths(engine,vm,source)
    queue.paths(engine,vm,key)
    controls.validate_label(label)
    _, source_digest = workspace.verify(policy,target,source)
    original = bounded(workspace.paths(policy,target,source)[0])
    require(sha(original)==source_digest,'workspace_mismatch')
    record = dict(schema='vmhand-field-contract-1',vm=vm,source=source,experiment_id=key,
                  operation='probe-field',label=label,goal_sha256=mission.fingerprint(goal),
                  policy_sha256=policy.fingerprint,profile_sha256=digest(checked_path(str(profile))),
                  source_archive=source_digest,target_sha256=controls.target_digest(original),
                  runner_sha256=sha(bounded(runner)),console_digest=console_digest,
                  selection='one-empty-labeled-edit',execution='interactive',max_actions=1)
    return dict(record,contract_sha256=sha(json.dumps(record,sort_keys=True,separators=(',',':')).encode()))


def permit_path(engine,record):
    return engine.paths(record['vm'],record['experiment_id'])[0].with_suffix('.precommit')


def check_fresh(engine,alias,key):
    target=engine.policy.target(alias)
    blocked = [*queue.paths(engine,alias,key),*workspace.report_paths(engine.policy,target,key),
               workspace.paths(engine.policy,target,key)[2]]
    for suffix in {s for _,s in INTERACTIVE+STEPS}|{'-seat','-logon','-signin'}:
        path = engine.paths(alias,key+suffix)[0]
        blocked.extend((path,path.with_suffix('.display'),path.with_suffix('.recovery')))
    require(not any(os.path.lexists(p) for p in blocked), 'workspace_conflict')


def seal(record):
    return (json.dumps(record,sort_keys=True,separators=(',',':'))+'\n').encode('ascii')


def precommit(engine,record,approved):
    require(approved==record['contract_sha256'],'approval_mismatch')
    alias,key=record['vm'],record['experiment_id']
    destination=permit_path(engine,record)
    # The exclusive reservation fixes intent before checking freshness a second time.
    # Only the separate ready record, never a partial reservation, enables derivation.
    def fresh():
        engine.policy.current()
        check_fresh(engine,alias,record['source'])
        check_fresh(engine,alias,key)
        paths=workspace.paths(engine.policy,engine.policy.target(alias),key)
        require(not any(os.path.lexists(p) for p in (*paths,paths[0].with_suffix('.adapt'))),'workspace_conflict')
    fresh()
    require(not os.path.lexists(destination) and not os.path.lexists(destination.with_suffix('.ready')),'workspace_conflict')
    for path in (destination,destination.with_suffix('.ready')):
        fresh()
        with path.open('xb') as stream:
            stream.write(seal(record))
            stream.flush()
            os.fsync(stream.fileno())


def verify_precommit(engine,record):
    path=permit_path(engine,record)
    for item in (path,path.with_suffix('.ready')):
        require(item.is_file() and bounded(item)==seal(record),'precommit_required')


def derive(engine, record, approved, runner, goal, profile):
    fresh = contract(engine,record['vm'],record['source'],record['experiment_id'],record['label'],
                     runner,goal,record['console_digest'],profile)
    require(fresh==record and fresh['contract_sha256']==approved,'approval_mismatch')
    verify_precommit(engine,record)
    prepared = prepare(engine,record['vm'],record['source'],record['experiment_id'],record['label'],
                       runner,goal,record['console_digest'])
    info=prepared[0]
    require(all(info[k]==v for k,v in record.items() if k in info and k!='schema') and
            engine.experiment_report(record['vm'],record['source'])['archive_sha256']==record['source_archive'],
            'approval_mismatch')
    return prepared


def prepare(engine, vm, source, key, label, runner, goal, console_digest=None):
    policy = engine.policy
    policy.current()
    target = policy.target(vm)
    require(len(policy.targets) == 1 and not target.actions and target.experiment == key and
            source != key and target.min_free_mib >= 8192 and target.pipe, 'invitation_scope')
    proof = engine.experiment_report(vm, source)
    draft = controls.plan_field(engine, vm, source, label)
    require(len(draft['candidate_pairs']) == 1, 'selection_not_unique')
    archive = bounded(workspace.paths(policy, target, source)[0])
    require(sha(archive) == proof['archive_sha256'] and controls.target_digest(archive) == draft['target_sha256'],
            'workspace_mismatch')
    with ZipFile(io.BytesIO(archive)) as original:
        application = original.read('Target.exe')
    program = bounded(runner)
    files = [('Experiment.exe', program), ('Target.exe', application), ('surface.tsv', draft['surface_tsv'].encode())]
    total = sum(len(data) for _,data in files)
    require(total <= workspace.LIMIT, 'workspace_budget')
    buf = io.BytesIO()
    with ZipFile(buf, 'w', allowZip64=False) as bundle:
        for name,data in files:
            bundle.writestr(ZipInfo(name), data)
    payload = buf.getvalue()
    require(len(payload) <= workspace.LIMIT, 'workspace_budget')
    info = dict(schema='vmhand-adaptation-1',vm=vm,source=source,experiment_id=key,
                goal_sha256=mission.fingerprint(goal),policy_sha256=policy.fingerprint,
                discovery_summary=proof['summary_sha256'],target_sha256=draft['target_sha256'],
                runner_sha256=sha(program),label=label,console_digest=console_digest,archive_sha256=sha(payload),
                expected_report_sha256=draft['expected_report_sha256'],operation='probe-field',
                pair=draft['candidate_pairs'][0],match='not_tested')
    info['approval_sha256'] = sha(json.dumps(info,sort_keys=True,separators=(',',':')).encode())
    require(engine.experiment_report(vm,source)==proof, 'ledger_changed')
    policy.current()
    return info, payload, total


def stage(engine, prepared, approval, record):
    info, payload, total = prepared
    alias, key = info['vm'], info['experiment_id']
    policy = engine.policy
    target = policy.target(alias)
    scope = {k:v for k,v in info.items() if k!='approval_sha256'}
    require(info['approval_sha256'] == approval == sha(json.dumps(scope,sort_keys=True,separators=(',',':')).encode()) and
            info['archive_sha256'] == sha(payload) and
            policy.fingerprint == info['policy_sha256'], 'approval_mismatch')
    paths = workspace.paths(policy,target,key)
    reservation = paths[0].with_suffix('.adapt')
    verify_precommit(engine,record)
    check_fresh(engine,alias,key)
    require(not any(os.path.lexists(p) for p in (reservation,*paths)), 'workspace_conflict')
    require(engine.experiment_report(alias,info['source'])['summary_sha256']==info['discovery_summary'], 'ledger_changed')
    policy.current()
    receipt = dict(contract_sha256=record['contract_sha256'],derived_sha256=approval,
                   source_summary=info['discovery_summary'],archive_sha256=info['archive_sha256'])
    seal = (json.dumps(receipt,sort_keys=True,separators=(',',':'))+'\n').encode('ascii')
    for path,blob in zip((reservation,*paths[:2]),(seal,payload,workspace.proof(target,key,payload,3,total))):
        with path.open('xb') as stream:
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())
    require(workspace.verify(policy,target,key)[1]==info['archive_sha256'],'workspace_mismatch')
