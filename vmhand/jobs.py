"""Single-use guest file trial. No model-supplied content or paths."""
import base64
import hashlib
import re
import secrets
import time

from .policy import checked_path, require

BLOCK = 384
SIZE = 4096


def ask(link, command):
    nonce = secrets.token_hex(16)
    prefix = f'VJ1 {nonce} '.encode('ascii')
    frame = prefix + command.encode('ascii') + b'\n'
    require(len(frame) <= 641, 'job_frame_limit')
    reply = link(frame)
    require(len(reply) <= 641 and reply.startswith(prefix) and reply.endswith(b'\n') and
            re.fullmatch(rb'[-A-Za-z0-9+/= ]+', reply[len(prefix):-1]), 'job_reply_invalid')
    return reply[len(prefix):-1].decode('ascii')


def available(link):
    match = re.fullmatch('ready ([a-f0-9]{32}) empty', ask(link, 'status'))
    require(match, 'job_session_required')
    return match[1]


def read_sample(vm):
    require(vm.sample is not None, 'sample_not_registered')
    path, expected = vm.sample
    source = checked_path(str(path))
    require(source.stat().st_nlink == 1, 'sample_changed')
    with source.open('rb') as stream:
        data = stream.read(65537)
    require(1 <= len(data) <= 65536, 'job_size')
    require(hashlib.sha256(data).hexdigest() == expected, 'sample_changed')
    return data


def trial(link, current, size=SIZE, *, record=None, payload=None):
    require(type(size) is int and 1 <= size <= 65536, 'job_size')
    require(payload is None or (type(payload) is bytes and len(payload) == size), 'job_size')
    deadline = time.monotonic() + 90
    session = available(link)
    job = secrets.token_hex(16)
    key = session + ' ' + job
    data = secrets.token_bytes(size) if payload is None else payload
    sha = hashlib.sha256(data).hexdigest()

    def check(command, expected):
        require(time.monotonic() < deadline, 'job_timeout')
        current()
        reply = ask(link, command)
        require(reply == expected, 'job_not_verified')
        return reply

    if record is not None:
        record.reserve(session, job, sha, size)
    check(f'begin {key} {size} {sha}', 'accepted')
    for offset in range(0, size, BLOCK):
        chunk = data[offset:offset + BLOCK]
        encoded = base64.b64encode(chunk).decode('ascii')
        check(f'put {key} {offset} {encoded}', f'received {offset + len(chunk)}')
    check(f'run {key}', 'verified')
    check(f'receipt {key}', 'verified')
    returned = bytearray()
    for offset in range(0, size, BLOCK):
        expected = base64.b64encode(data[offset:offset + BLOCK]).decode('ascii')
        reply = check(f'get {key} {offset}', f'data {offset} {expected}')
        returned.extend(base64.b64decode(reply.split(' ')[2], validate=True))
    if record is not None:
        record.persist(returned)
    return size
