"""Offline cross-check of one precommitted discovery -> field probe experiment."""
import hashlib
import io
import json
from zipfile import ZipFile, ZIP_STORED

from . import controls, mission, workspace
from .policy import checked_path, require


def canonical(record):
    return json.dumps(record,sort_keys=True,separators=(',',':')).encode('ascii')


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def read(path,limit):
    with checked_path(str(path)).open('rb') as stream:
        data=stream.read(limit+1)
    require(0<len(data)<=limit,'invalid_adaptation')
    return data


def collect(engine,vm,key,goal,source_goal,approved):
    target=engine.policy.target(vm)
    request=engine.paths(vm,key)[0]
    raw=read(request.with_suffix('.precommit'),8192)
    record=json.loads(raw)
    require(raw==canonical(record)+b'\n'==read(request.with_suffix('.ready'),8192) and
            record.pop('contract_sha256')==approved and sha(canonical(record))==approved,'approval_mismatch')
    require(read(request.with_suffix('.continuation'),65)==(approved+'\n').encode('ascii'),'invalid_continuation')
    source=record['source']
    require(record['schema']=='vmhand-field-contract-1' and record['vm']==vm and record['experiment_id']==key and
            source!=key and record['goal_sha256']==mission.fingerprint(goal) and
            record['source_goal_sha256']==mission.fingerprint(source_goal) and record['operation']=='probe-field' and
            record['selection']=='one-empty-labeled-edit' and record['execution']=='interactive' and
            record['max_actions']==1,'invalid_adaptation')
    before=mission.follow(engine,vm,source,source_goal)
    after=mission.follow(engine,vm,key,goal)
    require(before['next_step']==after['next_step']=='deliver' and
            after['mode']==('dedicated' if record['console_digest'] else 'interactive'),'mission_mismatch')
    draft=controls.plan_field(engine,vm,source,record['label'])
    require(len(draft['candidate_pairs'])==1 and draft['target_sha256']==record['target_sha256'] and
            before['report']['archive_sha256']==record['source_archive'],'invalid_discovery_bundle')
    path=workspace.paths(engine.policy,target,key)[0]
    data=read(path,workspace.LIMIT)
    digest=sha(data)
    require(digest==after['report']['archive_sha256'] and
            after['report']['experiment']['report_sha256']==draft['expected_report_sha256'],'report_mismatch')
    with ZipFile(io.BytesIO(data)) as z:
        require(z.namelist()==['Experiment.exe','Target.exe','surface.tsv'] and all(
            f.orig_filename==f.filename and f.compress_type==ZIP_STORED and not f.flag_bits&1 and
            0<f.file_size==f.compress_size<=len(data) for f in z.infolist()),'invalid_adaptation')
        require(sha(z.read('Experiment.exe'))==record['runner_sha256'] and
                sha(z.read('Target.exe'))==record['target_sha256'] and
                z.read('surface.tsv')==draft['surface_tsv'].encode(),'workspace_mismatch')
    info={k:record[k] for k in ('vm','source','experiment_id','goal_sha256','policy_sha256','target_sha256',
                                      'runner_sha256','label','console_digest','operation')}
    info.update(schema='vmhand-adaptation-1',discovery_summary=before['report']['summary_sha256'],
                archive_sha256=digest,expected_report_sha256=draft['expected_report_sha256'],
                pair=draft['candidate_pairs'][0],match='not_tested')
    receipt=dict(contract_sha256=approved,derived_sha256=sha(canonical(info)),
                 source_summary=info['discovery_summary'],archive_sha256=digest)
    require(read(path.with_suffix('.adapt'),1024)==canonical(receipt)+b'\n','adaptation_mismatch')
    return dict(**receipt,vm=vm,source=source,experiment_id=key,summary_sha256=after['report']['summary_sha256'],
                target_sha256=record['target_sha256'],operation='synthetic_field_readback',
                evidence='reviewed_runner_report',dispatched=False,retry_authorized=False)


def verify(engine,vm,experiment_id,goal,source_goal,contract_sha256):
    args=(engine,vm,experiment_id,goal,source_goal,contract_sha256)
    result=collect(*args)
    require(result==collect(*args),'ledger_changed')
    return result
