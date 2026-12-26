"""Exact user-goal binding for one reviewed experiment. No parsing goals as commands."""
import hashlib
import os
import re
import unicodedata

from . import controls, environment, queue, workspace
from .policy import require

PREFIX=b'VHMission1 '
FORMAT=re.compile(PREFIX+rb'([0-9a-f]{32}) ([0-9]{10}) ([0-9a-f]{64}) ([0-9a-f]{64}) (batch|interactive|dedicated) ([a-z0-9-]{1,64}) ([0-9a-f]{64})\n')


def fingerprint(goal):
    require(type(goal) is str and 1<=len(goal)<=512 and goal==goal.strip() and
            all(unicodedata.category(c)[0]!='C' and c not in '\u2028\u2029' for c in goal),'invalid_goal')
    return hashlib.sha256(goal.encode('utf8')).hexdigest()


def offer(target,key,nonce,expires,goal_sha,archive,mode,expected):
    require(re.fullmatch('[a-f0-9]{32}',nonce) and type(expires) is int and 10**9<=expires<10**10 and
            all(re.fullmatch('[a-f0-9]{64}',s) for s in (archive,goal_sha)) and
            mode in ('batch','interactive','dedicated') and (expected not in controls.SURVEYS or mode!='batch') and
            (expected in (environment.CONTRACT,*controls.SURVEYS) or re.fullmatch('[a-f0-9]{64}',expected)),
            'invalid_offer')
    fields=PREFIX+f'{nonce} {expires} {goal_sha} {archive} {mode} {expected}'.encode('ascii')
    scope='\0'.join((target.name,str(target.vmx),key,'')).encode('utf8')
    return fields+b' '+hashlib.sha256(scope+fields).hexdigest().encode('ascii')+b'\n'


def parse(target,key,raw):
    m=FORMAT.fullmatch(raw)
    require(m,'invalid_offer')
    nonce,expires,goal,archive,mode,expected=[part.decode('ascii') for part in m.groups()[:6]]
    require(offer(target,key,nonce,int(expires),goal,archive,mode,expected)==raw,'invalid_offer')
    return dict(goal_sha=goal,archive=archive,mode=mode,expected=expected,expires=int(expires))


def follow(engine,vm,key,goal,*,submit=False):
    engine.policy.current()
    target=engine.policy.target(vm)
    invitation,start,stop,cycle,retired,hold=queue.paths(engine,vm,key)
    require(invitation.is_file(),'no_experiment')
    raw=queue.read(invitation)
    binding=parse(target,key,raw)
    require(binding['goal_sha']==fingerprint(goal),'goal_mismatch')
    require(workspace.verify(engine.policy,target,key)[1]==binding['archive'],'workspace_mismatch')
    for path in (start,retired,stop):
        if os.path.lexists(path):
            require(queue.read(path)==raw,'request_conflict')
    if os.path.lexists(cycle):
        require(start.is_file(),'request_conflict')
    if submit and not any(os.path.lexists(p) for p in (start,stop,cycle,retired,hold)):
        # A bare invitation cannot reactivate a partially recorded task.
        from .experiment import INTERACTIVE,STEPS
        for suffix in {s for _,s in INTERACTIVE+STEPS}|{'-seat','-logon','-signin'}:
            path=engine.paths(vm,key+suffix)[0]
            require(not os.path.lexists(path) and not os.path.lexists(path.with_suffix('.display')),'prior_receipt')
        queue.signal(engine,vm,key,mission=raw)
    status=engine.experiment_status(vm,key)
    stage=status['status']
    result=dict(vm=vm,experiment_id=key,status=stage,mode=binding['mode'],dispatched=False,
                retry_authorized=False,requested=start.is_file(),operator_retired=retired.is_file())
    if stage=='verified':
        require(result['requested'] and queue.read(start)==raw,'request_conflict')
        report=engine.experiment_report(vm,key)
        evidence=report['experiment']
        require(report['archive_sha256']==binding['archive'] and evidence.get('contract',evidence['report_sha256'])==binding['expected'] and
                (evidence.get('execution')=='interactive')==(binding['mode']!='batch') and
                (report.get('console_login',{}).get('status')=='observed_transition')==(binding['mode']=='dedicated'),
                'mission_mismatch')
        if result['operator_retired']:
            require(queue.read(retired)==raw,'request_conflict')
            result.update(report=report,next_step='review' if report['review_required'] else 'deliver')
        else:
            result.update(next_step='review',reason='operator_retirement_not_observed')
    elif stage in ('closed','review','stop_requested') or status.get('stop_requested'):
        result.update(diagnosis=engine.diagnose(vm,key),next_step='review')
    else:
        result.update(verified_steps=status.get('verified_steps',0),next_step='pursue_goal' if stage=='available' else 'wait_experiment')
    engine.policy.current()
    require(queue.read(invitation)==raw,'ledger_changed')
    return result
