"""Operator-only bridge: approve once, offer twice, never submit a model request."""
import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import runpy

from vmhand import adaptation, mission, queue, study
from vmhand.engine import Engine
from vmhand.policy import Denied, checked_path, digest, load, require


HERE=Path(__file__).resolve().parent


def component(name):
    return runpy.run_path(str(HERE/(name+'.py')))


def compatible(left,right,vm,source,key):
    a,b=left.target(vm),right.target(vm)
    require(len(left.targets)==len(right.targets)==1 and left.state==right.state and
            left.root==right.root and left.hashes==right.hashes and left.source!=right.source and
            not a.actions and not a.broker and a.experiment==source and b.experiment==key and
            replace(a,experiment=key)==b,'invitation_scope')


def run(args):
    require(args.cold_memory_wait is None or 121<=args.cold_memory_wait<=360,'invalid_memory_wait')
    vm=args.vm
    left,right=load(args.discovery_config),load(args.action_config)
    reader=Engine(right)
    with checked_path(str(args.goal_file)).open('rb') as stream:
        raw=stream.read(2049)
    require(len(raw)<=2048,'invalid_goal')
    goal=raw.decode('utf8')
    fields=(vm,args.study_id,goal,args.operation,args.label,args.target_sha256)
    plan=study.plan(reader,*fields)
    first,last=plan['requests']
    source,key=first['experiment_id'],last['experiment_id']
    compatible(left,right,vm,source,key)
    consent=args.accept_auditable_hid_profile_sha256
    require((args.dedicated_console is None and consent is None) or
            (args.dedicated_console and consent and digest(checked_path(str(args.dedicated_console)))==consent),
            'explicit_hid_consent_required')
    adapt,launch=component('adapt'),component('launch')
    cycle=component('cycle')['Cycle']
    record=adapt['contract'](reader,vm,source,key,args.label,args.runner,last['goal'],consent,args.profile,
                              first['goal'],operation=args.operation)
    require(record['target_sha256']==args.target_sha256 and record['source_archive']==args.reviewed_sha256,
            'approval_mismatch')
    contract=record['contract_sha256']
    def controller(config,task,archive,expected,factory):
        policy=factory(config,args.profile,vm,task,archive,interactive=True)
        public=left if task==source else right
        require(policy.fingerprint==public.fingerprint and policy.profile_hash==record['profile_sha256'],'policy_changed')
        engine=Engine(policy)
        engine.cold_memory_wait=args.cold_memory_wait
        job=cycle(engine,vm,task,experiment=True,expected=expected,interactive=True)
        if args.dedicated_console:
            job.console=component('seat')['Dedicated'](job,args.dedicated_console,consent)
        return job
    discovery=controller(args.discovery_config,source,record['source_archive'],plan['discovery'],launch['scoped'])
    discovery.preview()
    for task in (source,key):
        adapt['check_fresh'](reader,vm,task)
    review=dict(plan=plan,contract=record,source_policy_sha256=left.fingerprint,
                cold_memory_wait=args.cold_memory_wait,dispatched=False)
    material=study.envelope(plan['study_sha256'],contract,left.fingerprint,right.fingerprint,args.cold_memory_wait)
    raw_approval=adaptation.canonical(material)
    approval=adaptation.sha(raw_approval)
    marker=reader.paths(vm,key)[0].with_suffix('.approval')
    declined=marker.with_suffix('.declined')
    require(not os.path.lexists(marker) and not os.path.lexists(declined),'workspace_conflict')
    layout_ack=getattr(args,'accept_equivalent_layouts',None)
    if args.approve_study is None or args.operation!=adaptation.LAYOUT:
        require(layout_ack is None,'unexpected_layout_review')
    field_ack=getattr(args,'accept_public_field_review',None)
    if args.approve_study is None or args.operation!=adaptation.ROUNDTRIP:
        require(field_ack is None,'unexpected_field_review')
    if args.approve_study is None:
        return dict(**review,approval_sha256=approval)
    require(args.approve_study==approval,'approval_mismatch')
    if args.operation==adaptation.LAYOUT:
        require(layout_ack==approval,'explicit_layout_review_required')
    if args.operation==adaptation.ROUNDTRIP:
        require(field_ack==approval,'explicit_field_review_required')
    issue=component('issue')['issue']
    left.current();right.current()
    adapt['precommit'](reader,record,contract)
    # Even a crash before/during this write leaves the original reservation consumed.
    with marker.open('xb') as stream:
        stream.write(raw_approval+b'\n');stream.flush();os.fsync(stream.fileno())
    def guard():
        left.current();right.current()
        require(not os.path.lexists(declined),'workspace_conflict')
        require(adaptation.read(marker,1024)==raw_approval+b'\n','approval_mismatch')
        require(not any(os.path.lexists(queue.paths(reader,vm,task)[2]) for task in (source,key)),'operator_stop')
    discovery.link_guard=guard
    guard()
    discovery.offer(issue,record['source_archive'],goal_sha=mission.fingerprint(first['goal']))
    # This is the sole continuation. Any failure leaves the precommit in place.
    left.current();right.current()
    original=adapt['await_source'](reader,record,contract,first['goal'],30)
    guard()
    try:
        prepared=adapt['derive'](reader,record,contract,args.runner,last['goal'],args.profile,first['goal'])
    except adaptation.NoSafeLayout as exc:
        if args.operation!=adaptation.LAYOUT:
            raise
        guard()
        refusal=study.declined_layout(reader,plan,approval)
        require(refusal['source_summary']==original and
                exc.decision==(original,refusal['projection_sha256'],refusal['reason']) and
                study.declined_layout(reader,plan,approval)==refusal,'ledger_changed')
        guard()
        with declined.open('xb') as stream:
            stream.write(adaptation.canonical(refusal)+b'\n');stream.flush();os.fsync(stream.fileno())
        return study.result(reader,*fields,approval)
    info=prepared[0]
    require(info['discovery_summary']==original,'ledger_changed')
    action=controller(args.action_config,key,info['archive_sha256'],info['expected_report_sha256'],launch['private_scope'])
    action.linked_stops=(queue.paths(reader,vm,source)[2],)
    action.check_stop()
    guard()
    adapt['stage'](reader,prepared,info['approval_sha256'],record)
    action.link_guard=guard
    guard()
    action.offer(issue,info['archive_sha256'],goal_sha=mission.fingerprint(last['goal']))
    return study.result(reader,*fields,approval)


def main():
    cli=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    for name in ('discovery-config','action-config','profile','goal-file','runner'):
        cli.add_argument('--'+name,type=Path,required=True)
    for name in ('target-sha256','reviewed-sha256','label'):
        cli.add_argument('--'+name,required=True)
    cli.add_argument('--operation',choices=(adaptation.FIELD,adaptation.ROUNDTRIP,*adaptation.TOGGLES),required=True)
    cli.add_argument('--dedicated-console',type=Path)
    cli.add_argument('--accept-auditable-hid-profile-sha256')
    cli.add_argument('--cold-memory-wait',type=int)
    cli.add_argument('--approve-study')
    cli.add_argument('--accept-equivalent-layouts',metavar='APPROVAL_SHA256',
                     help='Confirm both exact grouped and ungrouped label routes are equivalent for this disposable target.')
    cli.add_argument('--accept-public-field-review',metavar='APPROVAL_SHA256',
                     help='Confirm public static captions, safe clearing, reviewed EN_UPDATE/EN_CHANGE notifications on both write and clear, no automatic external effects and possible residue on failure.')
    cli.add_argument('vm')
    cli.add_argument('study_id')
    try:
        require(os.name=='nt','windows_required')
        print(json.dumps(run(cli.parse_args()),separators=(',',':')))
    except Denied as exc:
        cli.exit(1,f'{exc}: check original receipts; do not repeat.\n')
    except Exception:
        cli.exit(1,'Not confirmed. Check original receipts; do not repeat.\n')


if __name__=='__main__':main()
