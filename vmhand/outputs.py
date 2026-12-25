"""Offline extraction of positional result slots. No guest paths, codecs or content in tool responses."""
from hashlib import sha256
import os

from . import workspace
from .policy import checked_path, require


def split(data):
    require(8 <= len(data) <= workspace.RESULT_LIMIT and data[:4] == b'VHO1', 'not_result_set')
    count = int.from_bytes(data[4:8], 'little')
    require(1 <= count <= 32, 'invalid_result_set')
    pos = 8
    parts = []
    for _ in range(count):
        require(pos+4 <= len(data), 'invalid_result_set')
        length = int.from_bytes(data[pos:pos+4], 'little')
        pos += 4
        require(length <= len(data)-pos, 'invalid_result_set')
        parts.append(data[pos:pos+length])
        pos += length
    require(pos == len(data), 'invalid_result_set')
    return parts


def collect(engine, vm, key, *, export=False):
    target = engine.policy.target(vm)
    path, _ = workspace.report_paths(engine.policy, target, key)
    status = engine.experiment_status(vm, key)
    require(status['status'] == 'verified' and status['expected_output_matched'], 'verified_output_required')
    with checked_path(str(path)).open('rb') as stream:
        data = stream.read(workspace.RESULT_LIMIT+1)
    require(len(data) == status['report_bytes'] and sha256(data).hexdigest() == status['report_sha256'],
            'report_mismatch')
    parts = split(data)
    result = dict(vm=vm, experiment_id=key, report_sha256=status['report_sha256'], dispatched=False,
                  outputs=[dict(slot=i, bytes=len(p), sha256=sha256(p).hexdigest()) for i,p in enumerate(parts)])
    require(engine.experiment_status(vm, key) == status, 'ledger_changed')
    if export:
        folder = path.with_suffix('.outputs')
        require(not os.path.lexists(folder), 'export_conflict')
        folder.mkdir(mode=0o700)
        for i, part in enumerate(parts):
            dest = checked_path(str(folder), True) / f'{i:02}.bin'
            with dest.open('xb') as stream:
                stream.write(part)
                stream.flush()
                os.fsync(stream.fileno())
            with checked_path(str(dest)).open('rb') as stream:
                require(stream.read(len(part)+1) == part, 'export_mismatch')
        require(engine.experiment_status(vm, key) == status, 'ledger_changed')
    return dict(**result, exported=export)
