"""Rebuild a compact experiment report from original local evidence, never from VM state."""
import hashlib
import json
import os
import re

from . import workspace
from .experiment import INTERACTIVE, STEPS, equal, read
from .policy import Denied, require


def recovery(engine, vm, key, sha):
    from .engine import unique_fields
    path = engine.paths(vm,key)[0].with_suffix('.finish')
    if not os.path.lexists(path):
        return dict(status='not_recorded')
    raw = read(path)
    try:
        rows = [json.loads(line,object_pairs_hook=unique_fields) for line in raw.decode('ascii').splitlines()]
    except (ValueError,RecursionError):
        raise Denied('invalid_finish') from None
    require(1 <= len(rows) <= 3 and all(isinstance(row,dict) for row in rows),'invalid_finish')
    plan = rows[0]
    save, restore = key+'-save', key+'-return'
    anchor, protected, count = (plan.get(k) for k in ('anchor','protected','preserved'))
    require(all(type(i) is int and 0 < i <= 0xffffffff for i in (anchor,protected,count)) and
            anchor != protected and 2 <= count < 128,'invalid_finish')
    equal(plan,dict(stage='reserved',vm=vm,experiment_id=key,anchor=anchor,protected=protected,
                    preserved=count,safety_request=save,restore_request=restore,report_sha256=sha,dispatched=False))
    if len(rows)>=2:
        equal(rows[1],dict(stage='rescue_verified',request_id=save))
    if len(rows)<3:
        require(read(path)==raw,'ledger_changed')
        return dict(status='review',requests=[save,restore])
    child = rows[2].get('safety')
    require(type(child) is int and 0 < child <= 0xffffffff and child not in (anchor,protected),'invalid_finish')
    extra = {}
    if 'challenge' in rows[2]:
        value = rows[2]['challenge']
        require(isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value), 'invalid_finish')
        extra['challenge'] = value
    equal(rows[2],dict(stage='complete',ok=True,current=anchor,safety=child,guest='not_tested',**extra))
    proof = engine.reconcile(vm,[save,restore])
    require(proof['verified']==2 and [(r['action'],r['stage']) for r in proof['results']] ==
            [('checkpoint','verified'),('cold_restore','cold_verified')],'finish_unconfirmed')
    require(read(path)==raw,'ledger_changed')
    return dict(status='cold_verified',recorded_anchor=anchor,recorded_safety=child,
                guest_after_restore='not_tested',requests=[save,restore],**extra)


def login(engine, vm, key, status):
    """Do not infer a fresh sign-in from a desktop that was already unlocked."""
    if status.get('execution') != 'interactive':
        return None
    from .engine import unique_fields
    requests = [key+'-seat', key+'-logon']
    files = [engine.paths(vm, r)[0] for r in requests]
    marker = engine.paths(vm,key+'-signin')[0].with_suffix('.display')
    if not any(os.path.lexists(f) for f in (*files,marker)):
        return dict(status='not_recorded')
    require(all(os.path.lexists(f) for f in (*files,marker)), 'incomplete_login_evidence')
    raw = read(marker)
    try:
        rows = [json.loads(line,object_pairs_hook=unique_fields) for line in raw.decode('ascii').splitlines()]
    except (ValueError,RecursionError):
        raise Denied('invalid_login_evidence') from None
    equal(rows,[dict(stage='reserved',action='dedicated_signin'),dict(stage='dispatched'),
                dict(stage='submitted',login='not_tested')])
    seat, logon = [engine.receipt(vm,r) for r in requests]
    for row, action in ((seat,'tools_session'),(logon,'tools_inventory')):
        require(row.get('scope')=='bound' and row.get('stage')=='verified' and row.get('action')==action,
                'invalid_login_evidence')
    facts=logon.get('inventory',{})
    require(seat.get('session',{}).get('console')=='no_user' and facts.get('explorer')==0 and
            facts.get('logon_ui')==1 and status.get('input_desktop_verified') is True and
            status.get('console_before')==status.get('console_after')=='unlocked', 'invalid_login_evidence')
    require(read(marker)==raw,'ledger_changed')
    return dict(status='observed_transition',before='no_user',after='unlocked',input_desktop_verified=True,
                prechecks=requests,submission=key+'-signin')


def report(engine, vm, key):
    status = engine.experiment_status(vm,key)
    require(status['status']=='verified' and status['expected_output_matched'],'experiment_not_verified')
    target = engine.policy.target(vm)
    inputs, archive = workspace.verify(engine.policy,target,key,returned=True)
    steps = INTERACTIVE if status.get('execution')=='interactive' else STEPS
    ids = [key+suffix for _,suffix in steps]
    audit = engine.reconcile(vm,ids)
    require(audit['verified']==len(ids),'experiment_not_verified')
    sign_in = login(engine,vm,key,status)
    finish = recovery(engine,vm,key,status['report_sha256'])
    require(engine.experiment_status(vm,key)==status and engine.reconcile(vm,ids)==audit and
            recovery(engine,vm,key,status['report_sha256'])==finish and
            login(engine,vm,key,status)==sign_in,'ledger_changed')
    result = dict(schema='vmhand-report-1', experiment=status, archive_sha256=archive,
                  input_files=inputs['files'], input_bytes=inputs['archive_bytes'], receipts=audit['results'],
                  held=audit['held'], recovery=finish, dispatched=False,
                  validation=status.get('contract','expected_sha256'),
                  review_required=audit['held'] or finish['status']=='review' or status['stop_requested'])
    if sign_in is not None:
        result['console_login']=sign_in
    raw = json.dumps(result,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
    return dict(**result,summary_sha256=hashlib.sha256(raw).hexdigest())
