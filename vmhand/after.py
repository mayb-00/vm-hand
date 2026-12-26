"""Cross-check two experiments, not an assertion about the entire restored disk."""
import hashlib
import io
import re
from zipfile import ZipFile, ZIP_STORED

from . import workspace
from .policy import checked_path, require


def member(engine,vm,key,report,name,files):
    path=workspace.paths(engine.policy,engine.policy.target(vm),key)[0]
    with checked_path(str(path)).open('rb') as f:
        raw=f.read(workspace.LIMIT+1)
    require(len(raw)<=workspace.LIMIT and hashlib.sha256(raw).hexdigest()==report['archive_sha256'],'workspace_mismatch')
    with ZipFile(io.BytesIO(raw)) as z:
        require(sorted(z.namelist())==sorted(files),'invalid_probe_package')
        item=z.getinfo(name)
        require(item.orig_filename==name and item.compress_type==ZIP_STORED and
                0<item.file_size==item.compress_size<=2048,'invalid_probe_package')
        return z.read(item)


def prepare(engine,vm,key):
    report=engine.experiment_report(vm,key)
    require(not report['review_required'] and report['recovery']['status']=='cold_verified' and
            report.get('console_login',{}).get('status')=='observed_transition','cold_recovery_required')
    result=engine.form_result(vm,key)
    require(result['marker_sha256'] and not result['review_required'],'marker_required')
    line=member(engine,vm,key,report,'form.tsv',['Experiment.exe','Target.exe','form.tsv'])
    fields=line.split(b'\t')
    require(len(fields)==6 and line.count(b'\n')==1 and re.fullmatch(rb'VMHand-Lab-[A-Za-z0-9]{1,32}\n',fields[-1]),
            'invalid_probe_package')
    summary=report['summary_sha256'].encode('ascii')
    expected=hashlib.sha256(b'VHA1 '+summary+b' absent\n').hexdigest()
    require(engine.experiment_report(vm,key)==report,'ledger_changed')
    return report,summary+b'\t'+fields[-1],expected


def check(engine,vm,key,probe):
    require(probe!=key,'distinct_probe_required')
    report,spec,expected=prepare(engine,vm,key)
    later=engine.experiment_report(vm,probe)
    require(not later['review_required'] and later.get('console_login',{}).get('status')=='observed_transition' and
            later['experiment']['report_sha256']==expected and later['validation']=='expected_sha256','probe_unverified')
    require(member(engine,vm,probe,later,'follow.tsv',['Experiment.exe','follow.tsv'])==spec,'wrong_probe')
    require(engine.experiment_report(vm,probe)==later and prepare(engine,vm,key)==(report,spec,expected),'ledger_changed')
    return dict(vm=vm,experiment_id=key,probe_id=probe,original_summary=report['summary_sha256'],
                probe_summary=later['summary_sha256'],cold_recovery='verified',fresh_login='observed',
                watched_folder='absent',other_changes='not_tested',current_power='not_tested',dispatched=False)
