"""Operator-staged, immutable project archives. Tools accept neither paths nor file contents."""
import hashlib
import io
import os
import re
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from .policy import TOKEN, WORKSPACE_ACTIONS, checked_path, require

LIMIT = 16 * 1024 * 1024
MAX_FILES = 256
STEPS = WORKSPACE_ACTIONS
PROGRAMS = ('workspace_run', 'workspace_batch')
RESULT_LIMIT = 1024 * 1024


def paths(policy, vm, key):
    require(isinstance(key, str) and TOKEN.fullmatch(key) and len(key) <= 40, 'invalid_workspace')
    home = checked_path(str(policy.state), True)
    stem = vm.name + '.' + key
    return tuple(home / (stem + suffix) for suffix in ('.input.zip', '.workspace', '.returned.zip'))


def name_ok(part):
    return (re.fullmatch(r'[A-Za-z0-9_][-A-Za-z0-9_. ]{0,79}', part) and not part.endswith((' ', '.'))
            and not re.fullmatch(r'(?i)con|prn|aux|nul|com[0-9]|lpt[0-9]', part.split('.')[0].rstrip()))


def pack(folder):
    source = checked_path(str(folder), True)
    seen = set()
    files = []
    total = 0

    def visit(directory, depth):
        nonlocal total
        require(depth <= 8, 'workspace_depth')
        for entry in directory.iterdir():
            relative = entry.relative_to(source).as_posix()
            require(len(seen) < 512 and name_ok(entry.name) and len(relative) <= 180 and
                    relative.lower() not in seen, 'workspace_entry')
            seen.add(relative.lower())
            info = entry.lstat()
            require(not entry.is_symlink() and not getattr(info, 'st_file_attributes', 0) & 1024, 'redirected_path')
            if entry.is_dir():
                visit(checked_path(str(entry), True), depth+1)
                continue
            require(info.st_nlink == 1 and len(files) < MAX_FILES and info.st_size <= LIMIT-total, 'workspace_budget')
            with checked_path(str(entry)).open('rb') as stream:
                data = stream.read(info.st_size+1)
            after = entry.lstat()
            require(len(data) == info.st_size and os.path.samestat(info, after) and
                    after.st_mtime_ns == info.st_mtime_ns, 'workspace_changed')
            files.append((relative, data))
            total += len(data)

    visit(source, 0)
    require(files, 'workspace_empty')
    buf = io.BytesIO()
    with ZipFile(buf, 'w', compression=ZIP_STORED, allowZip64=False) as archive:
        for name, data in sorted(files):
            archive.writestr(ZipInfo(name), data)
    payload = buf.getvalue()
    require(len(payload) <= LIMIT, 'workspace_budget')
    return payload, len(files), total


def proof(vm, key, data, count, total):
    checksum = hashlib.sha256(data).hexdigest()
    scope = '\0'.join(('VHW1', vm.name, str(vm.vmx), key, checksum, str(count), str(total)))
    return f'VHW1 {hashlib.sha256(scope.encode()).hexdigest()} {count} {total}\n'.encode('ascii')


def stage(engine, alias, key, folder):
    policy = engine.policy
    policy.current()
    vm = policy.target(alias)
    source = checked_path(str(folder), True)
    excluded = [policy.root, policy.state, policy.source]
    for target in policy.targets.values():
        excluded.append(target.vmx.parent)
        if target.broker:
            excluded.extend((target.broker.vault, target.broker.helper.parent))
    require(all(not source.is_relative_to(d) and not d.is_relative_to(source) for d in excluded), 'workspace_overlap')
    original, marker, returned = paths(policy, vm, key)
    require(not any(os.path.lexists(p) for p in (original, marker, returned)), 'workspace_conflict')
    for step in STEPS:
        path, hold = engine.paths(alias, request(key, step))
        require(not any(os.path.lexists(p) for p in (path, path.with_suffix('.recovery'), hold)), 'workspace_conflict')
    data, count, total = pack(source)
    policy.current()
    for path, blob in ((original, data), (marker, proof(vm, key, data, count, total))):
        with path.open('xb') as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
    summary, _ = verify(policy, vm, key)
    sequence = ['workspace_push', 'workspace_pull', 'workspace_clear']
    with ZipFile(io.BytesIO(data)) as archive:
        if 'Experiment.exe' in archive.namelist() and 'report.bin' not in [n.lower() for n in archive.namelist()]:
            sequence.insert(2, 'workspace_run')
    result = dict(**summary, sha256=hashlib.sha256(data).hexdigest(), requests=[request(key, s) for s in sequence])
    if 'workspace_run' in sequence:
        from .experiment import INTERACTIVE, STEPS as cold_steps
        result['cold_requests'] = [key+suffix for _,suffix in cold_steps]
        result['interactive_requests'] = [key+suffix for _,suffix in INTERACTIVE]
    return result


def request(key, action):
    require(action in STEPS, 'invalid_workspace_action')
    return key + '-' + action.split('_')[1]


def verify(policy, vm, key, *, returned=False):
    policy.current()
    original, marker, copy = paths(policy, vm, key)
    require(original.is_file() and marker.is_file(), 'workspace_not_staged')
    with checked_path(str(marker)).open('rb') as stream:
        raw = stream.read(128)
    match = re.fullmatch(rb'VHW1 [0-9a-f]{64} ([1-9][0-9]{0,2}) ([0-9]{1,8})\n', raw)
    require(match, 'workspace_proof')
    count, total = map(int, match.groups())
    with checked_path(str(original)).open('rb') as stream:
        data = stream.read(LIMIT+1)
    require(count <= MAX_FILES and total <= len(data) <= LIMIT and
            proof(vm, key, data, count, total) == raw, 'workspace_mismatch')
    if returned:
        require(copy.is_file(), 'workspace_not_collected')
        with checked_path(str(copy)).open('rb') as stream:
            require(stream.read(LIMIT+1) == data, 'workspace_mismatch')
    return dict(workspace=key, files=count, payload_bytes=total, archive_bytes=len(data)), hashlib.sha256(data).hexdigest()


def report_paths(policy, vm, key):
    _, marker, _ = paths(policy, vm, key)
    return marker.with_suffix('.report'), marker.with_suffix('.report-proof')


def report(policy, vm, key, *, create=False, action='workspace_run'):
    require(action in PROGRAMS, 'invalid_workspace_action')
    summary, sha = verify(policy, vm, key, returned=True)
    path, stamp = report_paths(policy, vm, key)
    require(path.is_file(), 'missing_report')
    with checked_path(str(path)).open('rb') as stream:
        data = stream.read(RESULT_LIMIT+1)
    require(0 < len(data) <= RESULT_LIMIT, 'invalid_report')
    result_hash = hashlib.sha256(data).hexdigest()
    scope = '\0'.join(('VHR1' if action == 'workspace_run' else 'VHB1', vm.name, str(vm.vmx), key, sha, result_hash))
    proof_bytes = hashlib.sha256(scope.encode()).digest()
    if create:
        with stamp.open('xb') as stream:
            stream.write(proof_bytes)
            stream.flush()
            os.fsync(stream.fileno())
    require(stamp.is_file(), 'missing_report_proof')
    with checked_path(str(stamp)).open('rb') as stream:
        require(stream.read(33) == proof_bytes, 'report_mismatch')
    return dict(**summary, report_bytes=len(data), exit_code=0), result_hash


def check_entry(original):
    with ZipFile(original) as z:
        names = z.namelist()
        require('Experiment.exe' in names and 'report.bin' not in [s.lower() for s in names]
                and all(all(name_ok(p) for p in s.split('/')) for s in names), 'invalid_program_package')


def prepare(engine, vm, action, token=None):
    cfg = vm.broker
    require(cfg and cfg.ticket and cfg.workspace and action in vm.actions, 'workspace_not_allowed')
    key = cfg.workspace
    require(token is None or token == request(key, action), 'workspace_request_mismatch')
    previous = () if action == 'workspace_push' else ('workspace_push',)
    if action in (*PROGRAMS, 'workspace_clear'):
        previous += ('workspace_pull',)
    for prior in previous:
        row = engine.receipt(vm.name, request(key, prior))
        require(row['scope'] == 'bound' and row['action'] == prior and row['stage'] == 'verified', 'workspace_prior')
    summary, sha = verify(engine.policy, vm, key, returned=action in (*PROGRAMS, 'workspace_clear'))
    require(sha == cfg.workspace_hash, 'workspace_mismatch')
    original, _, output = paths(engine.policy, vm, key)
    if action in ('workspace_push', 'workspace_pull'):
        require(not os.path.lexists(output), 'workspace_conflict')
    verb = action.replace('_', '-') + ':' + key + ':' + sha
    # Perform the entire exchange under the same account token as the interactive worker.
    if 'workspace_run' in vm.actions and action not in PROGRAMS:
        require('workspace_batch' not in vm.actions, 'workspace_conflict')
        verb = 'desktop-' + verb.removeprefix('workspace-')
    result, stamp = report_paths(engine.policy, vm, key)
    runs = {mode: request(key, mode) for mode in PROGRAMS
            if os.path.lexists(engine.paths(vm.name, request(key, mode))[0])}
    if action in PROGRAMS:
        require(not (runs.keys() - {action}), 'workspace_conflict')
        cleared, _ = engine.paths(vm.name, request(key, 'workspace_clear'))
        require(not any(os.path.lexists(p) for p in (cleared, result, stamp)), 'workspace_conflict')
        check_entry(original)
        output = result
    if action == 'workspace_clear':
        if runs or any(os.path.lexists(p) for p in (result, stamp)):
            require(len(runs) == 1, 'workspace_conflict')
            (mode, run_id), = runs.items()
            row = engine.receipt(vm.name, run_id)
            require(row['scope'] == 'bound' and row['action'] == mode and row['stage'] == 'verified',
                    'workspace_prior')
            verb += ':' + report(engine.policy, vm, key, action=mode)[1]
    return dict(**summary, request_id=request(key, action)), verb, original, output
