"""Read-only composition. Bind goals before invitations, never claim one task proves another."""
import json
import os
import re

from . import adaptation, environment, handoff, mission, queue, study
from .policy import checked_path, require


_FIELDS = {
    'environment': {'archive_sha256'},
    'project': {'archive_sha256','output_sha256'},
    'installation': {'archive_sha256','package_sha256'},
    'study': {'target_sha256','operation','label'},
    'form': {'archive_sha256','target_sha256','marker_sha256'},
    'restore_check': set(),
}


def parse(raw):
    from .engine import unique_fields
    require(type(raw) is str and 1<=len(raw)<=8192,'invalid_manifest')
    return json.loads(raw,object_pairs_hook=unique_fields)


def plan(engine,vm,research_id,goal,tasks):
    engine.policy.current()
    queue.paths(engine,vm,research_id)
    require(len(research_id)<=30,'invalid_research_id')
    items=parse(tasks)
    require(type(items) is list and 1<=len(items)<=8,'invalid_manifest')
    for i,item in enumerate(items):
        require(type(item) is dict and type(item.get('kind')) is str and item['kind'] in _FIELDS,'invalid_manifest')
        kind=item['kind']
        require(item.keys()==_FIELDS[kind]|{'kind','intent'},'invalid_manifest')
        mission.fingerprint(item['intent'])
        for name in _FIELDS[kind]:
            if name.endswith('_sha256'):
                require(type(item[name]) is str and re.fullmatch('[0-9a-f]{64}',item[name]),'invalid_manifest')
        if kind=='restore_check':
            require(i>0 and i==len(items)-1 and items[i-1]['kind']=='form','invalid_restore_link')
    identity=dict(schema='vmhand-research-1',vm=vm,research_id=research_id,goal_sha256=mission.fingerprint(goal),tasks=items)
    checksum=adaptation.sha(adaptation.canonical(identity))
    routes=[]
    for index,item in enumerate(items,1):
        key=f'{research_id}-{index:02d}'
        purpose=f'[{checksum}] {index:02d} {item["kind"]}: {item["intent"]}'
        mission.fingerprint(purpose)
        entry=dict(key=key,goal=purpose,kind=item['kind'])
        if item['kind']=='study':
            entry['study']=study.plan(engine,vm,key,purpose,item['operation'],item['label'],item['target_sha256'])
        routes.append(entry)
    engine.policy.current()
    return dict(**identity,manifest_sha256=checksum,routes=routes,requires_review=True,dispatched=False,retry_authorized=False)


def _collect(engine,plan,approvals):
    vm=plan['vm'];items=plan['tasks'];routes=plan['routes']
    require(1<=len(items)==len(routes)<=8,'invalid_manifest')
    require(type(approvals) is dict and approvals.keys()=={r['key'] for r in routes if r['kind']=='study'} and
            all(type(v) is str and re.fullmatch('[0-9a-f]{64}',v) for v in approvals.values()),'invalid_approval_set')
    evidence=[];order=[];seen=set();partial=False
    def retired_cycle(key,purpose):
        # Local consistency only. Do not include paths or filesystem identities in the public digest.
        invite,requested,stop,_,retired,_=queue.paths(engine,vm,key)
        raw=queue.read(invite)
        binding=mission.parse(engine.policy.target(vm),key,raw)
        require(binding['goal_sha']==mission.fingerprint(purpose) and not os.path.lexists(stop),'goal_mismatch')
        for file in (requested,retired):
            with checked_path(str(file)).open('rb') as stream:
                info=os.fstat(stream.fileno())
                require(stream.read(385)==raw and info.st_size==len(raw),'request_conflict')
            identity=(info.st_dev,info.st_ino)
            require(info.st_ino and identity not in seen and info.st_mtime_ns>0 and
                    (not order or order[-1][-1]<info.st_mtime_ns),'research_order_unverified')
            seen.add(identity)
            order.append((*identity,adaptation.sha(raw),info.st_mtime_ns))
    for i,(item,route) in enumerate(zip(items,routes,strict=True)):
        kind=route['kind'];key=route['key'];goal=route['goal']
        require(key==f'{plan["research_id"]}-{i+1:02d}' and kind==item['kind'] and
                goal==f'[{plan["manifest_sha256"]}] {i+1:02d} {kind}: {item["intent"]}','invalid_manifest')
        if kind=='study':
            result=study.result(engine,vm,key,goal,item['operation'],item['label'],item['target_sha256'],approvals[key])
            first,last=route['study']['requests']
            retired_cycle(key+'-view',first['goal'])
            if result['status']=='verified':
                retired_cycle(key+'-test',last['goal'])
            else:
                require(result['status']=='partial' and result['scope']=='discovery_only' and
                        result['action_dispatched'] is False and result['review_required'] is True,'invalid_partial')
                partial=True
            evidence.append(dict(key=key,kind=kind,study=result))
            continue
        probe=routes[i+1]['key'] if i+1<len(items) and items[i+1]['kind']=='restore_check' else None
        report=handoff.deliver(engine,vm,key,goal,probe,item.get('marker_sha256'))
        require(report.get('status')=='verified' and report['recorded_final_power']=='off','research_incomplete')
        if kind!='restore_check':
            require(report['archive_sha256']==item['archive_sha256'],'workspace_mismatch')
        if kind=='environment':
            require(report['validation']==environment.CONTRACT and 'environment' in report,'environment_required')
        elif kind=='project':
            require(report['validation']=='expected_sha256' and report['output_sha256']==item['output_sha256'],'report_mismatch')
        elif kind=='form':
            require(report['form']['target_sha256']==item['target_sha256'],'target_mismatch')
            if probe:
                require(report['recovery'].get('challenge') and report['post_restore']['probe_id']==probe,'invalid_restore_link')
        elif kind=='restore_check':
            prior=evidence[-1]['handoff']['post_restore']
            require(prior['probe_summary']==report['summary_sha256'] and prior['watched_folder']=='absent','invalid_restore_link')
        row=dict(key=key,kind=kind,handoff=report)
        if kind=='installation':
            installed=engine.installation_result(vm,key)
            require(installed['outcome']=='matched' and installed['review_required'] is False and
                    installed['package_sha256']==item['package_sha256'] and
                    installed['report_sha256']==report['output_sha256'],'installation_mismatch')
            row['installation']=installed
        retired_cycle(key,goal)
        evidence.append(row)
    engine.policy.current()
    return dict(schema='vmhand-dossier-1',vm=vm,research_id=plan['research_id'],goal_sha256=plan['goal_sha256'],
                manifest_sha256=plan['manifest_sha256'],status='partial' if partial else 'contracts_verified',
                scope='ordered_task_evidence_only',tasks=evidence,review_required=partial,
                goal_satisfaction='not_assessed',current_power='not_tested',whole_disk='not_tested',
                dispatched=False,retry_authorized=False),order


def result(engine,vm,research_id,goal,tasks,approvals,*,through=None):
    proposal=plan(engine,vm,research_id,goal,tasks)
    total=len(proposal['routes'])
    if through is not None:
        require(type(through) is int and 1<=through<total,'invalid_prefix')
        require(proposal['routes'][through]['kind']!='restore_check','invalid_restore_link')
        # Never re-plan the shorter list: each purpose must retain the full manifest hash.
        proposal=dict(proposal,tasks=proposal['tasks'][:through],routes=proposal['routes'][:through])
    bindings=parse(approvals)
    answer,order=_collect(engine,proposal,bindings)
    canonical=adaptation.canonical(answer)
    again,second=_collect(engine,proposal,bindings)
    require(adaptation.canonical(again)==canonical and order==second,'ledger_changed')
    if through is not None:
        answer.update(schema='vmhand-checkpoint-1',scope='ordered_prefix_only',through=through,total=total,
                      status='partial' if answer['review_required'] else 'prefix_verified',
                      review_required=True,suffix='not_assessed',next_step='inspect_original_receipts',
                      execution_authorized=False)
        return dict(**answer,checkpoint_sha256=adaptation.sha(adaptation.canonical(answer)))
    return dict(**answer,dossier_sha256=adaptation.sha(canonical))
