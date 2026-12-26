"""Single-use start/stop requests. A local file is not authority to issue a permit."""
from hashlib import sha256
import os
import re
import time

from .policy import TOKEN, checked_path, require


def paths(engine, vm, key):
    require(isinstance(key, str) and TOKEN.fullmatch(key) and len(key) <= 40, 'invalid_experiment')
    journal, hold = engine.paths(vm, key)
    return tuple(journal.with_suffix(s) for s in ('.offer', '.requested', '.stop', '.cycle', '.retired')) + (hold,)


def offer(target, key, nonce, expires):
    require(re.fullmatch('[0-9a-f]{32}', nonce) and type(expires) is int and 0 < expires < 10**10,
            'invalid_offer')
    scope = '\0'.join(('VHOffer1', target.name, str(target.vmx), key, nonce, str(expires)))
    return f'{nonce} {expires} {sha256(scope.encode()).hexdigest()}\n'.encode('ascii')


def write(path, raw):
    partial = path.with_name(path.name + '.part')
    with partial.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    if os.name == 'nt':
        partial.rename(path)  # Windows refuses replacement
    else:
        os.link(partial, path)
        partial.unlink()


def read(path):
    with checked_path(str(path)).open('rb') as file:
        return file.read(385)


def state(engine, vm, key):
    engine.policy.current()
    target = engine.policy.target(vm)
    require(target.experiment and target.experiment == key and not target.actions, 'not_allowed')
    invitation, start, stop, cycle, retired, hold = paths(engine, vm, key)
    require(invitation.is_file(), 'no_experiment')
    raw = read(invitation)
    from . import mission
    if raw.startswith(mission.PREFIX):
        expires=mission.parse(target,key,raw)['expires']
    else:
        m = re.fullmatch(rb'([0-9a-f]{32}) ([0-9]{10}) [0-9a-f]{64}\n', raw)
        require(m and offer(target, key, m[1].decode(), int(m[2])) == raw, 'invalid_offer')
        expires = int(m[2])
    status = 'available'
    if os.path.lexists(start):
        require(read(start) == raw, 'request_conflict')
        status = 'requested'
    if os.path.lexists(retired):
        status = 'closed'
    elif os.path.lexists(cycle):
        status = 'reserved'
    elif not expires-120 <= time.time() < expires:
        status = 'closed'
    elif os.path.lexists(hold):
        status = 'review'
    if os.path.lexists(stop):
        status = 'stop_requested'
    info=dict(vm=vm, experiment_id=key, status=status, dispatched=False)
    if raw.startswith(mission.PREFIX):
        info['goal_required']=True
    return info, raw


def signal(engine, vm, key, *, cancel=False, mission=None):
    current, raw = state(engine, vm, key)
    if not cancel:
        from .mission import PREFIX
        require((mission==raw if raw.startswith(PREFIX) else mission is None),'goal_required')
    _, start, stop, _, retired, _ = paths(engine, vm, key)
    if cancel:
        require(not os.path.lexists(retired), 'offer_closed')
        require(current['status'] in ('available', 'requested', 'reserved', 'stop_requested'), 'not_available')
    else:
        require(current['status'] in ('available', 'requested', 'reserved'), 'not_available')
        if current['status'] != 'available':
            return current
    path = stop if cancel else start
    if os.path.lexists(path):
        require(read(path) == raw, 'request_conflict')
        return current
    engine.policy.current()
    try:
        write(path, raw)
    except FileExistsError:
        require(read(path) == raw, 'request_conflict')
    return state(engine, vm, key)[0]
