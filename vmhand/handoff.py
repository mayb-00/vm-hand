"""A single read-only handoff for an approved goal and optional post-restore check."""
import hashlib
import json

from . import mission
from .policy import require


def deliver(engine,vm,key,goal,probe_id=None,expected_marker=None):
    require(probe_id is None or expected_marker not in (None,'-'),'marker_approval_required')
    def collect():
        state=engine.follow_goal(vm,key,goal)
        if state['next_step']!='deliver':
            return dict(status='not_delivered',progress=state,dispatched=False,retry_authorized=False)
        report=state['report']
        status=report['experiment']
        require(report['review_required'] is False and status['status']=='verified' and
                status['expected_output_matched'] is True and status['recorded_final_power']=='off','review_required')
        recovery=report['recovery']
        evidence=dict(schema='vmhand-handoff-1',vm=vm,experiment_id=key,goal_sha256=mission.fingerprint(goal),
                      status='verified',summary_sha256=report['summary_sha256'],archive_sha256=report['archive_sha256'],
                      output_sha256=status['report_sha256'],output_bytes=status['report_bytes'],mode=state['mode'],
                      verified_steps=status['verified_steps'],validation=report['validation'],
                      recorded_final_power='off',current_power='not_tested',dispatched=False,retry_authorized=False,
                      recovery=recovery,whole_disk='not_tested')
        if 'console_login' in report:
            evidence['console_login']=report['console_login']['status']
        if 'environment' in status:
            evidence['environment']=status['environment']
        if 'controls' in status:
            evidence['control_count']=len(status['controls'])
        evidence['scope']='output_contract_only'
        if expected_marker is not None:
            form=engine.form_result(vm,key)
            require(form['review_required'] is False and form['report_sha256']==status['report_sha256'] and
                    (form['marker_sha256'] or '-')==expected_marker,'form_assertion_failed')
            evidence.update(scope='utf16_form',form=form)
        if probe_id is not None:
            require(recovery['status']=='cold_verified','cold_recovery_required')
            restored=engine.verify_restoration(vm,key,probe_id)
            require(restored['original_summary']==report['summary_sha256'] and
                    restored['watched_folder']=='absent','review_required')
            evidence.update(form=form,post_restore=restored)
        return evidence
    result=collect()
    if result['status']=='not_delivered':
        return result
    def canonical(value):
        return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
    raw=canonical(result)
    require(canonical(collect())==raw,'ledger_changed')
    return dict(**result,handoff_sha256=hashlib.sha256(raw).hexdigest())
