"""Model-facing, side-effect-free experiment design for approved text measurement forms."""
import hashlib
import re
import unicodedata

from .policy import checked_path, require

CASES=(('empty',''),('ascii','paper'),('combining','e\u0301'),('bmp','窗口测'),('supplementary','🌱ab'),('short','A'))
DIGEST=re.compile('[0-9a-f]{64}')


COHORTS={'zero':(1,1,0,1,0,1,0,1),'delayed-helper':(2,2,1,2,1,2,0,2)}


def plan(target_sha256, input_label, action_label, result_label, initial, watch='-', marker_sha256='-', cohort=None):
    require(cohort is None or isinstance(cohort,str) and cohort in COHORTS,'invalid_cohort')
    require(isinstance(target_sha256,str) and DIGEST.fullmatch(target_sha256),'invalid_application')
    for value in (input_label,action_label,result_label,initial):
        require(isinstance(value,str) and 1<=len(value)<=100 and value==value.strip() and
                all(c.isprintable() and ord(c)<=65535 for c in value) and unicodedata.normalize('NFC',value)==value,
                'invalid_form_label')
    require(input_label!=result_label and not initial.isdecimal(),'ambiguous_form')
    require(isinstance(watch,str) and isinstance(marker_sha256,str) and
            ((watch==marker_sha256=='-') or (re.fullmatch('VMHand-Lab-[A-Za-z0-9]{1,32}',watch) and
             DIGEST.fullmatch(marker_sha256))),'invalid_marker')
    spec='\t'.join((target_sha256,input_label,action_label,result_label,initial,watch))+'\n'
    cases=[dict(case=name,utf16_units=len(sample.encode('utf-16le'))//2) for name,sample in CASES]
    expected='VHF1\n'+''.join(str(c['utf16_units'])+'\n' for c in cases)+marker_sha256+'\n0 0 0 0 0 0 0 0\n'
    extra={}
    if cohort is not None:
        spec=spec[:-1]+'\tjob\n'
        expected='VHF2'+expected[4:]+' '.join(map(str,COHORTS[cohort]))+'\n'
        extra=dict(expected_cohort=cohort)
    return dict(kind='utf16-length',dispatched=False,requires_review=True,execution='interactive',**extra,
                prerequisites=['reviewed_portable_executable','standard_win32_form','synthetic_input_only',
                               'approved_non_destructive_button','fresh_output_scope'],
                cases=cases,form_tsv=spec,marker_sha256=marker_sha256,
                expected_report_sha256=hashlib.sha256(expected.encode('ascii')).hexdigest(),
                assertions=['unique_labels','empty_edit','input_readback','result_transition','stable_result',
                            'normal_exit','registry_name_sets_unchanged']+(['new_file_digest'] if watch!='-' else []),
                on_failure='preserve_evidence_no_retry',restoration='separate_operator_approval')


def decode(raw):
    require(type(raw) is bytes and len(raw)<=256,'invalid_form_result')
    extra={}
    if raw.startswith(b'VHF2\n'):
        body,sep,last=raw[:-1].rpartition(b'\n')
        require(raw.endswith(b'\n') and sep and re.fullmatch(
            rb'(?:0|[1-9][0-9]{0,4})(?: (?:0|[1-9][0-9]{0,4})){7}',last),'invalid_cohort_result')
        counts=tuple(map(int,last.split()))
        pairs=list(zip(counts[::2],counts[1::2]))
        require(counts[0]>=1 and all(active<=total<=65536 for active,total in pairs) and
                all(a[1]<=b[1] and a[1]-a[0]<=b[1]-b[0] and (a[0] or a==b)
                    for a,b in zip(pairs,pairs[1:])) and all(active<total for active,total in pairs[1:]),
                'invalid_cohort_result')
        pattern=next((k for k,v in COHORTS.items() if counts==v),'other')
        extra['process_cohort']=dict(pattern=pattern,scope='runner_job_excluding_runner',
            samples=[dict(phase=name,active=active,total=total) for name,(active,total) in
                     zip(('before_close','after_250ms','after_1s','after_5s'),pairs)])
        raw=b'VHF1'+body[4:]+b'\n'
    require(len(raw)<=192 and re.fullmatch(
        rb'VHF1\n(?:(?:0|[1-9][0-9]{0,3})\n){6}(?:-|[0-9a-f]{64})\n(?:0|[1-9][0-9]{0,4})(?: (?:0|[1-9][0-9]{0,4})){7}\n',raw),
        'invalid_form_result')
    lines=raw.decode('ascii').splitlines()
    cases=[]
    for (case,text),line in zip(CASES,lines[1:7]):
        units=len(text.encode('utf-16le'))//2
        cases.append(dict(case=case,expected_utf16_units=units,observed=int(line),matched=int(line)==units))
    counts=[int(x) for x in lines[8].split()]
    require(max(counts[:2])<=16384 and max(counts)<=65536,'invalid_form_result')
    changes={name:dict(added=counts[2*i],removed=counts[2*i+1]) for i,name in
             enumerate(('services_and_drivers','uninstall','run','run_once'))}
    return dict(**extra,cases=cases,all_cases_matched=all(c['matched'] for c in cases),
                marker_sha256=None if lines[7]=='-' else lines[7],registry_name_changes=changes)


def reviewed_target(engine,vm,key):
    from . import workspace
    import io,zipfile
    target=engine.policy.target(vm)
    _,digest=workspace.verify(engine.policy,target,key,returned=True)
    path=workspace.paths(engine.policy,target,key)[0]
    with checked_path(str(path)).open('rb') as data:
        blob=data.read(workspace.LIMIT+1)
    require(len(blob)<=workspace.LIMIT and hashlib.sha256(blob).hexdigest()==digest,'workspace_mismatch')
    with zipfile.ZipFile(io.BytesIO(blob)) as bundle:
        require(sorted(bundle.namelist())==['Experiment.exe','Target.exe','form.tsv'] and
                all(f.compress_type==zipfile.ZIP_STORED and 0<f.file_size==f.compress_size<=len(blob)
                    and f.orig_filename==f.filename and not f.flag_bits&1 for f in bundle.infolist()) and
                bundle.getinfo('form.tsv').file_size<=2048,'invalid_form_package')
        line=bundle.read('form.tsv').decode('utf8')
        fields=line[:-1].split('\t')
        cohort=len(fields)==7 and fields[-1]=='job'
        if cohort:fields=fields[:6]
        require(len(fields)==6 and line.endswith('\n') and fields[0]==hashlib.sha256(bundle.read('Target.exe')).hexdigest(),
                'invalid_form_package')
        plan(*fields,marker_sha256='-' if fields[-1]=='-' else '0'*64)
        return fields[0],fields[-1]!='-',cohort


def result(engine,vm,key):
    from .workspace import report_paths
    status=engine.experiment_status(vm,key)
    require(status.get('execution')=='interactive' and status.get('input_desktop_verified') is True and
            (status['status']=='verified' or status.get('reason')=='unexpected_report'),'form_result_unavailable')
    proof=engine.job_result(vm,key+'-run')
    path,_=report_paths(engine.policy,engine.policy.target(vm),key)
    with checked_path(str(path)).open('rb') as stream:
        raw=stream.read(257)
    sha=hashlib.sha256(raw).hexdigest()
    require(proof['verified'] and len(raw)==proof['report_bytes']==status['report_bytes'] and
            sha==proof['report_sha256']==status['report_sha256'],'report_mismatch')
    evidence=decode(raw)
    target,watched,cohort=reviewed_target(engine,vm,key)
    require(cohort==('process_cohort' in evidence),'invalid_cohort_result')
    require(engine.experiment_status(vm,key)==status and engine.job_result(vm,key+'-run')==proof,'ledger_changed')
    return dict(**evidence,source='guest_collector',target_sha256=target,marker_requested=watched,
                report_sha256=sha,dispatched=False,retry_authorized=False,
                review_required=watched!=bool(evidence['marker_sha256']) or not evidence['all_cases_matched'] or status['status']!='verified' or
                (cohort and evidence['process_cohort']['pattern']=='other') or
                status['stop_requested'] or proof['held'] or any(any(v.values()) for v in evidence['registry_name_changes'].values()))
