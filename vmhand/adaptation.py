"""Operator and offline evidence rules for precommitted, bounded UI probes."""
import hashlib
import io
import json
from zipfile import ZipFile, ZIP_STORED

from . import controls, mission, workspace
from .policy import Denied, checked_path, require


def canonical(record):
    return json.dumps(record,sort_keys=True,separators=(',',':')).encode('ascii')


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def read(path,limit):
    with checked_path(str(path)).open('rb') as stream:
        data=stream.read(limit+1)
    require(0<len(data)<=limit,'invalid_adaptation')
    return data


FIELD = 'probe-field'
ROUNDTRIP = 'field-roundtrip'
CHECKBOX = 'disposable-checkbox'
GROUP = 'disposable-group-checkbox'
LAYOUT = 'disposable-layout-checkbox'
TOGGLES = (CHECKBOX,GROUP,LAYOUT)


def assertion(operation):
    return {LAYOUT:'layout_checkbox_off_on_off',ROUNDTRIP:'field_empty_restored',GROUP:'group_checkbox_off_on_off',CHECKBOX:'checkbox_off_on_off',FIELD:'synthetic_field_readback'}[operation]


def terms(operation):
    require(operation in (FIELD,ROUNDTRIP,*TOGGLES),'invalid_adaptation')
    if operation==ROUNDTRIP:
        return dict(schema='vmhand-field-roundtrip-1',operation=operation,selection='unique-exact-public-label',
                    transition='empty-synthetic-empty',max_writes=2,submit=False,
                    required_review=['public_static_captions','safe_to_clear','input_notification_effects_reviewed',
                                     'no_automatic_external_effects',
                                     'synthetic_may_remain_on_failure'])
    if operation==LAYOUT:
        return dict(schema='vmhand-layout-checkbox-contract-1',operation=operation,
                    selection='exclusive-projected-layout',disposable_target=True,
                    approved_equivalents=['no-groups-unique-checkbox','all-candidates-grouped-exact-group'],
                    transition='off-on-off',max_toggles=2)
    if operation==GROUP:
        return dict(schema='vmhand-group-checkbox-contract-1',operation=operation,
                    selection='unique-enabled-named-group-and-checkbox',disposable_target=True,
                    transition='off-on-off',max_toggles=2)
    if operation==CHECKBOX:
        return dict(schema='vmhand-checkbox-contract-1',operation=operation,
                    selection='unique-enabled-checkbox',disposable_target=True,
                    transition='off-on-off',max_toggles=2)
    return dict(schema='vmhand-field-contract-1',operation=operation,selection='one-empty-labeled-edit')


class NoSafeLayout(Denied):
    """Private decision context. Only a fixed reason is exposed by the error boundary."""
    def __init__(self,proof,reason):
        super().__init__('no_safe_layout')
        self.decision=(proof['summary_sha256'],proof['experiment']['report_sha256'],reason)


def layout(nodes):
    """Choose before any action. A mixed or incomplete projection never permits a fallback."""
    plain=controls.checkbox_candidates(nodes,False)
    pairs=controls.checkbox_candidates(nodes,True)
    grouped=any(n['type_id']==50026 for n in nodes)
    if not plain:
        return 'no_eligible_checkbox'
    if grouped:
        return GROUP if len(pairs)==len(plain) else 'mixed_group_scope'
    return CHECKBOX if len(plain)==1 else 'ambiguous_flat_layout'


def recipe(engine,vm,source,label,operation):
    """The operation comes only from the reviewed contract, never the observed UI."""
    terms(operation)
    if operation==LAYOUT:
        _,plain=controls.group_labels(label)
        proof=engine.experiment_report(vm,source)
        status=proof['experiment']
        require(not proof['review_required'] and status.get('contract')==controls.AUTOMATION and
                status.get('execution')=='interactive','verified_discovery_required')
        route=layout(status['automation'])
        if route not in (CHECKBOX,GROUP):
            raise NoSafeLayout(proof,route)
        draft,files,selection=recipe(engine,vm,source,label if route==GROUP else plain,route)
        require(draft['projection_sha256']==status['report_sha256'] and
                engine.experiment_report(vm,source)==proof,'ledger_changed')
        return draft,files,dict(**selection,chosen_route=route)
    if operation in TOGGLES:
        draft=controls.plan_checkbox(engine,vm,source,label,grouped=operation==GROUP)
        files=[('approved.sha256',draft['target_sha256'].encode('ascii')),
               ('checkbox.tsv',draft['checkbox_tsv'].encode())]
        if operation==GROUP:
            return draft,files,dict(candidate_pairs=draft['candidate_pairs'],transition='off-on-off')
        return draft,files,dict(candidate_index=draft['candidate_index'],transition='off-on-off')
    if operation==ROUNDTRIP:
        draft=controls.plan_field(engine,vm,source,label,restore=True)
        return draft,[('surface.tsv',draft['surface_tsv'].encode())],dict(candidate_pairs=draft['candidate_pairs'],
                    transition='empty-synthetic-empty')
    draft=controls.plan_field(engine,vm,source,label)
    require(len(draft['candidate_pairs'])==1,'selection_not_unique')
    return draft,[('surface.tsv',draft['surface_tsv'].encode())],dict(pair=draft['candidate_pairs'][0])


def collect(engine,vm,key,goal,source_goal,approved):
    target=engine.policy.target(vm)
    request=engine.paths(vm,key)[0]
    raw=read(request.with_suffix('.precommit'),8192)
    record=json.loads(raw)
    require(raw==canonical(record)+b'\n'==read(request.with_suffix('.ready'),8192) and
            record.pop('contract_sha256')==approved and sha(canonical(record))==approved,'approval_mismatch')
    require(read(request.with_suffix('.continuation'),65)==(approved+'\n').encode('ascii'),'invalid_continuation')
    source=record['source']
    operation=record['operation']
    constraints=terms(operation)
    require(all(canonical(record.get(k))==canonical(v) for k,v in constraints.items()) and
            record['vm']==vm and record['experiment_id']==key and
            source!=key and record['goal_sha256']==mission.fingerprint(goal) and
            record['source_goal_sha256']==mission.fingerprint(source_goal) and record['execution']=='interactive' and
            type(record['max_actions']) is int and record['max_actions']==1,'invalid_adaptation')
    before=mission.follow(engine,vm,source,source_goal)
    after=mission.follow(engine,vm,key,goal)
    require(before['next_step']==after['next_step']=='deliver' and
            after['mode']==('dedicated' if record['console_digest'] else 'interactive'),'mission_mismatch')
    draft,files,selection=recipe(engine,vm,source,record['label'],operation)
    require(draft['target_sha256']==record['target_sha256'] and
            before['report']['archive_sha256']==record['source_archive'],'invalid_discovery_bundle')
    path=workspace.paths(engine.policy,target,key)[0]
    data=read(path,workspace.LIMIT)
    digest=sha(data)
    require(digest==after['report']['archive_sha256'] and
            after['report']['experiment']['report_sha256']==draft['expected_report_sha256'],'report_mismatch')
    with ZipFile(io.BytesIO(data)) as z:
        require(z.namelist()==['Experiment.exe','Target.exe']+[name for name,_ in files] and all(
            f.orig_filename==f.filename and f.compress_type==ZIP_STORED and not f.flag_bits&1 and
            0<f.file_size==f.compress_size<=len(data) for f in z.infolist()),'invalid_adaptation')
        require(sha(z.read('Experiment.exe'))==record['runner_sha256'] and
                sha(z.read('Target.exe'))==record['target_sha256'] and
                all(z.read(name)==content for name,content in files),'workspace_mismatch')
    info={k:record[k] for k in ('vm','source','experiment_id','goal_sha256','policy_sha256','target_sha256',
                                      'runner_sha256','label','console_digest','operation')}
    info.update(schema='vmhand-adaptation-1',discovery_summary=before['report']['summary_sha256'],
                archive_sha256=digest,expected_report_sha256=draft['expected_report_sha256'],
                match='not_tested',**selection)
    receipt=dict(contract_sha256=approved,derived_sha256=sha(canonical(info)),
                 source_summary=info['discovery_summary'],archive_sha256=digest)
    require(read(path.with_suffix('.adapt'),1024)==canonical(receipt)+b'\n','adaptation_mismatch')
    decision=dict(chosen_route=selection['chosen_route'],projection_sha256=draft['projection_sha256']) if operation==LAYOUT else {}
    return dict(**receipt,**decision,vm=vm,source=source,experiment_id=key,summary_sha256=after['report']['summary_sha256'],
                target_sha256=record['target_sha256'],operation=assertion(operation),
                evidence='reviewed_runner_report',dispatched=False,retry_authorized=False)


def verify(engine,vm,experiment_id,goal,source_goal,contract_sha256):
    args=(engine,vm,experiment_id,goal,source_goal,contract_sha256)
    result=collect(*args)
    require(result==collect(*args),'ledger_changed')
    return result
