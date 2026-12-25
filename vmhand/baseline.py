"""Local observations of external snapshots. Not checkpoint receipts or permission to revert."""
import hashlib
import json
import os
import re

from . import catalog, saved
from .policy import checked_path, require


def path_for(policy, target, uid):
    require(type(uid) is int and 1 <= uid <= 0xffffffff, 'invalid_baseline_id')
    return checked_path(str(policy.state), True) / f'{target.name}.{uid}.baseline'


def measure(target, uid):
    vmx = target.vmx
    index = vmx.with_suffix('.vmsd')
    raw = catalog.read(index)
    current, links, _ = catalog.parse(raw)
    require(uid in links and catalog.inspect(vmx)['status'] == 'metadata_only', 'check_catalog')
    fields = {}
    for line in raw.removeprefix(b'\xef\xbb\xbf').splitlines():
        key, _, value = line.partition(b'=')
        key = key.strip().lower()
        if re.fullmatch(rb'snapshot[0-9]+\.(uid|filename|displayname)', key):
            value = value.strip()
            require(key not in fields and len(value) > 2 and value.startswith(b'"') and value.endswith(b'"'),
                    'invalid_catalog')
            fields[key] = value[1:-1]
    entries = {}
    for i, item in enumerate(vmx.parent.iterdir()):
        require(i < 4096, 'directory_limit')
        if item.suffix.lower() == '.vmsn':
            entries[item.name] = item
    nodes = {}
    for i in range(len(links)):
        prefix = f'snapshot{i}.'.encode()
        node = catalog.number(fields.pop(prefix + b'uid', b''))
        name = fields.pop(prefix + b'filename', b'').decode('utf8')
        label = fields.pop(prefix + b'displayname', b'')
        require(label and name in entries, 'invalid_catalog')
        nodes[node] = entries[name], label
    require(not fields, 'invalid_catalog')
    lineage = []
    cursor = uid
    while cursor:
        entry, label = nodes[cursor]
        lineage.append([cursor, links[cursor], saved.stamp(entry), hashlib.sha256(label).hexdigest()])
        cursor = links[cursor]
    require(catalog.read(index) == raw and all(saved.stamp(nodes[row[0]][0]) == row[2] for row in lineage),
            'baseline_changed')
    bound = json.dumps([target.name, str(vmx), lineage], separators=(',', ':')).encode('ascii')
    record = b'VHB1 ' + hashlib.sha256(bound).hexdigest().encode('ascii') + b'\n'
    return current, links[uid] or None, record


def review(policy, target, uid):
    path = path_for(policy, target, uid)
    require(path.is_file(), 'baseline_missing')
    current, parent, actual = measure(target, uid)
    with checked_path(str(path)).open('rb') as stream:
        require(stream.read(80) == actual, 'baseline_changed')
    policy.current()
    return dict(vm=target.name, status='metadata_matched', node=uid, parent=parent,
                current=uid == current, restore_authorized=False)


def record(engine, vm, uid):
    # Local operator command only. A tool call must never bless a new baseline.
    policy = engine.policy
    target = policy.target(vm)
    path = path_for(policy, target, uid)
    require(not path.exists(), 'baseline_exists')

    def check():
        policy.current()
        status = engine.inspect(vm)
        require(status['power'] == 'off' and not status['held'], 'idle_required')
        saved.require_cold(target.vmx)
        current, _, data = measure(target, uid)
        require(uid == current, 'baseline_not_current')
        return data

    data = check()
    require(data == check(), 'baseline_changed')
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    return review(policy, target, uid)
