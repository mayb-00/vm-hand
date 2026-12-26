"""Offline assessment of one approved product. No discovery or execution.

``exit_code`` is an unsigned Windows process result, or None while running.
``rebooted`` means a restart *after* this attempt was independently witnessed
and ``after`` was collected subsequently. A reboot result alone is not proof.

Returns exactly ``result`` (MSI signal), ``status`` (evidence assessment), and
``next_step`` (advisory text). Malformed inputs raise a fixed ValueError;
well-formed but conflicting observations yield ``inconsistent``. Presence
is not attribution: even a version change to an existing registration does
not establish a new install or a successful upgrade.
"""

import re
import hashlib

from .policy import checked_path, require

ROUNDTRIP = b'VHM1 0 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0\n'
EXPECTED = hashlib.sha256(ROUNDTRIP).hexdigest()
EXTENDED = b'VHM2'+ROUNDTRIP[4:-1]+b' 0'*24+b'\n'
EXTENDED_EXPECTED = hashlib.sha256(EXTENDED).hexdigest()
_GROUPS = ('services_and_drivers','uninstall','run','run_once')
_PHASES = ('preflight','baseline','install','installed_evidence','remove','removed_evidence')


def use_contract(stdout_sha256):
    require(type(stdout_sha256) is str and re.fullmatch('[0-9a-f]{64}',stdout_sha256),'invalid_stdout_digest')
    return b'VHM3'+EXTENDED[4:-1]+b' 0 0 1 '+stdout_sha256.encode('ascii')+b'\n'


def decode_roundtrip(raw):
    """Only the complete positive form conveys observed product state."""
    require(type(raw) is bytes and len(raw)<=256, 'invalid_msi_result')
    if raw.startswith(b'VHM3 ') and not raw.startswith(b'VHM3 review '):
        body,_,digest=raw.rpartition(b' 0 0 1 ')
        require(body.startswith(b'VHM3 0 0 ') and re.fullmatch(rb'[a-f0-9]{64}\n',digest),'invalid_msi_result')
        result=decode_roundtrip(b'VHM2'+body[4:]+b'\n')
        result['use']=dict(exit_code=0,job_active_after_exit=0,job_total=1,stdout_sha256=digest[:-1].decode('ascii'))
        return result
    extended=raw.startswith(b'VHM2 ')
    detail=re.fullmatch(rb'VHM3 review 3 0 -1 (initial_identity|open_image|subsystem|job_setup|start|pipes|exit_wait|stdout_eof|stderr_eof|cohort|final_identity)\n',raw)
    if detail:
        return dict(decode_roundtrip(b'VHM3 review 3 0 -1\n'),last_boundary=detail[1].decode('ascii'))
    fault = re.fullmatch(rb'VHM[123] review ([0-5]) (-1|0|[1-9][0-9]{0,9}) (-1|0|[1-9][0-9]{0,9})\n',raw)
    if fault:
        phase,install,remove=map(int,fault.groups())
        require(max(install,remove)<=2147483647 and
                (install==-1 if phase<2 else install!=0 if phase==2 else install==0) and
                (remove==-1 if phase<4 else remove!=0 if phase==4 else remove==0),'invalid_msi_result')
        return dict(outcome='review',phase=_PHASES[phase],install_exit=None if install<0 else install,
                    remove_exit=None if remove<0 else remove,product_state='unconfirmed')
    count=40 if extended else 16
    require(re.fullmatch(rb'VHM[12] 0 0(?: (?:0|[1-9][0-9]{0,4})){%d}\n'%count,raw),'invalid_msi_result')
    values=list(map(int,raw.split()[3:]))
    def delta(start):
        result={}
        for i,name in enumerate(_GROUPS):
            a,b=values[start+2*i:start+2*i+2]
            require(max(a,b)<=(16384 if i==0 else 65536),'invalid_msi_result')
            result[name]=dict(added=a,removed=b)
        return result
    result=dict(outcome='matched' if raw in (ROUNDTRIP,EXTENDED) else 'unexpected_changes',
                install_exit=0,remove_exit=0,product_state='observed_absent_present_absent',during=delta(0),after=delta(8))
    if extended:
        require(max(values[16:])<=16384,'invalid_msi_result')
        changes={}
        for phase,start in zip(('baseline_to_installed','installed_to_removed','baseline_to_removed'),(16,24,32)):
            added,removed,on,off,ua,ur,ca,cr=values[start:start+8]
            require(max(added,removed)+on+off<=16384,'invalid_msi_result')
            changes[phase]=dict(accessible_root_tasks=dict(added=added,removed=removed,enabled=on,disabled=off),
                                user_startup=dict(added=ua,removed=ur),common_startup=dict(added=ca,removed=cr))
        for offset in (16,20,22):
            net=[values[i]-values[i+1] for i in (offset,offset+8,offset+16)]
            require(net[0]+net[1]==net[2],'invalid_msi_result')
        result['launch_changes']=changes
    return result


def package_digest(engine,vm,key,expected=EXPECTED,*,used=False):
    from . import workspace
    from .experiment import read
    import io,json,zipfile
    target=engine.policy.target(vm)
    header=json.loads(read(engine.paths(vm,key)[0].with_suffix('.cycle')).splitlines()[0])
    if not used:
        require(expected in (EXPECTED,EXTENDED_EXPECTED) and header.get('expected_report')==expected,'msi_contract_required')
    archive=workspace.paths(engine.policy,target,key)[0]
    with checked_path(str(archive)).open('rb') as stream:
        blob=stream.read(workspace.LIMIT+1)
    require(len(blob)<=workspace.LIMIT and hashlib.sha256(blob).hexdigest()==header['sha256'],'workspace_mismatch')
    with zipfile.ZipFile(io.BytesIO(blob)) as bundle:
        entries=bundle.infolist()
        require(len(entries)==3 and {e.filename for e in entries}=={'Reviewed.msi','product.tsv','Experiment.exe'}
                and all(e.compress_type==zipfile.ZIP_STORED and 0<e.file_size==e.compress_size<=len(blob)
                        and e.orig_filename==e.filename and not e.flag_bits&1 for e in entries)
                and bundle.getinfo('product.tsv').file_size<=512,'invalid_msi_bundle')
        sha=hashlib.sha256(bundle.read('Reviewed.msi')).hexdigest()
        spec=bundle.read('product.tsv')
        if used:
            fields=spec.split(b'\t')
            require(len(fields)==9 and fields[0]==sha.encode('ascii') and len(set(fields[1:4]))==3 and
                    all(re.fullmatch(rb'\{[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}\}',code) and
                        code!=b'{00000000-0000-0000-0000-000000000000}' for code in fields[1:4]) and
                    re.fullmatch(rb'(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}',fields[4]) and
                    all(int(n)<=limit for n,limit in zip(fields[4].split(b'.'),(255,255,65535))) and
                    re.fullmatch(rb'Lab[A-Za-z0-9]{8,40}',fields[5]) and fields[6]==b'Sample.exe' and
                    re.fullmatch(rb'[a-f0-9]{64}',fields[7]) and re.fullmatch(rb'[a-f0-9]{64}\n',fields[8]) and
                    spec.count(b'\n')==1,'invalid_msi_bundle')
            stdout=fields[8][:-1].decode('ascii')
            require(header.get('expected_report')==hashlib.sha256(use_contract(stdout)).hexdigest(),'msi_contract_required')
            return sha,fields[7].decode('ascii'),stdout
        require(spec.startswith(sha.encode('ascii')+b'\t') and spec.count(b'\t')==7 and spec.endswith(b'\n')
                and spec.count(b'\n')==1,'invalid_msi_bundle')
        return sha


def installation_result(engine,vm,experiment_id):
    from .workspace import report_paths
    status=engine.experiment_status(vm,experiment_id)
    require(status.get('execution')=='interactive' and status.get('input_desktop_verified') is True and
            (status['status']=='verified' or status.get('reason')=='unexpected_report'), 'installation_result_unavailable')
    proof=engine.job_result(vm,experiment_id+'-run')
    path,_=report_paths(engine.policy,engine.policy.target(vm),experiment_id)
    with checked_path(str(path)).open('rb') as stream:
        raw=stream.read(257)
    digest=hashlib.sha256(raw).hexdigest()
    require(proof['verified'] and len(raw)==proof['report_bytes']==status['report_bytes'] and
            digest==proof['report_sha256']==status['report_sha256'],'report_mismatch')
    result=decode_roundtrip(raw)
    if raw.startswith(b'VHM3 '):
        package,image,stdout=package_digest(engine,vm,experiment_id,used=True)
        if 'use' in result:
            require(result['use']['stdout_sha256']==stdout,'business_output_mismatch')
            result['use']['image_sha256']=image
    else:
        package=package_digest(engine,vm,experiment_id,EXTENDED_EXPECTED if raw.startswith(b'VHM2 ') else EXPECTED)
    require(engine.experiment_status(vm,experiment_id)==status and
            engine.job_result(vm,experiment_id+'-run')==proof,'ledger_changed')
    return dict(**result,source='guest_collector',package_sha256=package,report_sha256=digest,dispatched=False,retry_authorized=False,
                review_required=result['outcome']!='matched' or status['status']!='verified' or
                status['stop_requested'] or proof['held'])


_FIELDS = frozenset(('registered', 'version', 'binary_verified'))
_VERSION = re.compile(r'(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})')
_RESULTS = {
    0: 'success', 3010: 'reboot_required', 1641: 'reboot_initiated',
    1602: 'cancelled', 1618: 'installer_busy', 1603: 'fatal_error',
}
_HINTS = {
    'pending': 'Wait for process completion and obtain the final exit result.',
    'inconsistent': 'Hold further action. Reconcile process and product evidence with an operator.',
    'reboot_required': 'Refer the restart requirement to an operator; verify again after an approved restart.',
    'reboot_initiated': 'Confirm restart completion with an operator, then collect fresh product evidence.',
    'cancelled': 'Confirm cancellation with the operator; do not assume installation.',
    'installer_busy': 'Ask the operator to confirm the other installation has finished.',
    'fatal_error': 'Refer the failure to an operator for installer diagnostics.',
    'unknown': 'Ask an operator to interpret the unrecognized result before proceeding.',
    'already_present': 'Record existing product presence; verify any intended change separately.',
    'installed': 'Record newly verified product presence.',
}


def _snapshot(value):
    if (type(value) is not dict or len(value) != len(_FIELDS)
            or any(type(key) is not str for key in value) or value.keys() != _FIELDS):
        raise ValueError('Invalid product snapshot')
    registered = value['registered']
    verified = value['binary_verified']
    version = value['version']
    if type(registered) is not bool or type(verified) is not bool:
        raise ValueError('Invalid product flags')
    if version is not None:
        # Canonical MSI major.minor.build; no ignored fourth component.
        if type(version) is not str or not _VERSION.fullmatch(version):
            raise ValueError('Invalid MSI version')
        major, minor, build = map(int, version.split('.'))
        if major > 255 or minor > 255 or build > 65535:
            raise ValueError('Invalid MSI version')
    return registered, version, verified


def assess(exit_code, before, after, running, rebooted=False):
    """Assess strict snapshots without returning any caller-provided fields."""
    if type(running) is not bool or type(rebooted) is not bool:
        raise ValueError('Invalid process flags')
    if exit_code is not None and (type(exit_code) is not int or not 0 <= exit_code <= 0xffffffff):
        raise ValueError('Invalid exit code')
    prior = _snapshot(before)
    current = _snapshot(after)
    result = 'no_exit' if exit_code is None else _RESULTS.get(exit_code, 'unknown')

    def report(status):
        return {'result': result, 'status': status, 'next_step': _HINTS[status]}

    if running != (exit_code is None) or (running and rebooted):
        return report('inconsistent')
    if running:
        # Mid-transaction observations may be transient.
        return report('pending')
    for registered, version, verified in (prior, current):
        if not registered and (version is not None or verified):
            return report('inconsistent')
    if exit_code not in (0, 3010, 1641):
        # A failure cannot explain away a change, even to verified presence.
        return report(result if prior == current else 'inconsistent')
    if exit_code in (3010, 1641) and not rebooted:
        return report(result)
    # A partial baseline cannot establish either clean absence or prior presence.
    if prior[0] and (prior[1] is None or not prior[2]):
        return report('inconsistent')
    registered, version, verified = current
    if not registered or version is None or not verified:
        return report('inconsistent')
    return report('already_present' if prior[0] else 'installed')
