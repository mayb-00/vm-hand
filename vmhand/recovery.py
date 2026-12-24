"""Checkpoint provenance review only. No restore, deletion, or mutation of VM files."""
import hashlib
import json
import os
import re

from . import catalog, saved
from .policy import checked_path, require


def node(vmx, request, native):
    # Only IDs created by this controller. Native display names never flow to the caller.
    name = ('vmhand-' + request).encode('ascii')
    require(sum(label.lower() == name for label in native) == 1 and name in native, 'checkpoint_ambiguous')
    index = vmx.with_suffix('.vmsd')
    original = catalog.read(index)
    current, links, _ = catalog.parse(original)
    require(len(links) == len(native) and catalog.inspect(vmx)['status'] == 'metadata_only', 'check_catalog')
    fields = {}
    for line in original.removeprefix(b'\xef\xbb\xbf').splitlines():
        key, _, raw = line.partition(b'=')
        key = key.strip().lower()
        if not re.fullmatch(rb'snapshot[0-9]+\.(uid|filename|displayname)', key):
            continue
        value = raw.strip()
        require(key not in fields and len(value) >= 2 and value.startswith(b'"') and value.endswith(b'"'),
                'invalid_catalog')
        fields[key] = value[1:-1]
    labels = []
    matches = []
    for i in range(len(links)):
        prefix = f'snapshot{i}.'.encode('ascii')
        label = fields.pop(prefix + b'displayname', b'')
        labels.append(label)
        uid = catalog.number(fields.pop(prefix + b'uid'))
        filename = fields.pop(prefix + b'filename').decode('utf8')
        if label == name:
            matches.append((uid, filename))
    require(not fields and len(matches) == 1 and sorted(labels) == sorted(native), 'checkpoint_ambiguous')
    uid, filename = matches[0]
    # Compare only local directory entries. Do not open a path from the descriptor.
    files = []
    for i, path in enumerate(vmx.parent.iterdir()):
        require(i < 4096, 'directory_limit')
        if path.name == filename:
            files.append(path)
    require(len(files) == 1, 'checkpoint_missing')
    stamp = saved.stamp(files[0])
    require(catalog.read(index) == original and saved.stamp(files[0]) == stamp, 'checkpoint_changed')
    return uid, current, links, stamp


def evidence(policy, target, request, native, create=False):
    policy.current()
    uid, current, links, stamp = node(target.vmx, request, native)
    binding = [str(target.vmx), target.name, request, uid, links[uid], stamp]
    data = json.dumps(binding, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    expected = b'VHC1 ' + hashlib.sha256(data).hexdigest().encode('ascii') + b'\n'
    directory = checked_path(str(policy.state), True)
    proof = directory / (target.name + '.' + request + '.anchor')
    if create:
        require(uid == current, 'checkpoint_not_current')
        with proof.open('xb') as stream:
            stream.write(expected)
            stream.flush()
            os.fsync(stream.fileno())
    require(proof.is_file(), 'checkpoint_proof_missing')
    with checked_path(str(proof)).open('rb') as stream:
        require(stream.read(80) == expected, 'checkpoint_proof_changed')
    return uid, current, links


def review(engine, vm, anchor, safety):
    target = engine.policy.target(vm)
    require(anchor != safety, 'distinct_checkpoints_required')
    for request in (anchor, safety):
        prior = engine.receipt(vm, request)
        require(prior['action'] == 'checkpoint' and prior['stage'] == 'verified' and not prior['held'],
                'verified_checkpoints_required')
    def idle():
        engine.policy.current()
        state = engine.inspect(vm)
        require(state['power'] == 'off' and not state['held'], 'idle_required')
        saved.require_cold(target.vmx)
    idle()
    before = engine.check_catalog(target)
    first, current, links = evidence(engine.policy, target, anchor, before)
    second, after, later = evidence(engine.policy, target, safety, before)
    require(current == after == second and links == later and first != second, 'safety_not_current')
    cursor = links[second]
    while cursor and cursor != first:
        cursor = links[cursor]
    require(cursor == first, 'different_branch')
    require(sorted(before) == sorted(engine.check_catalog(target)), 'checkpoint_changed')
    idle()
    return dict(vm=vm, status='lineage_verified', anchor_id=first, safety_id=second,
                results_collected='not_verified', restore_authorized=False)
