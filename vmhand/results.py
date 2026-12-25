"""Bounded evidence for synthetic trials. Recovery never resends begin, put or run."""
import base64
import hashlib
import os
import re
import time

from . import jobs
from .policy import TOKEN, checked_path, require


class TrialRecord:
    def __init__(self, policy, target, request_id, *, sample=False):
        require(TOKEN.fullmatch(request_id) and target.pipe, 'invalid_trial')
        self.policy = policy
        self.target = target
        self.request = request_id
        state = checked_path(str(policy.state), True)
        self.path = state / (target.name + '.' + request_id + '.trial')
        self.output = self.path.with_suffix('.result')
        identity = '\0'.join([target.name, str(target.vmx), target.pipe, request_id])
        self.sample = sample
        self.scope = hashlib.sha256(identity.encode()).hexdigest()

    def reserve(self, session, job, sha, size):
        self.policy.current()
        require(not self.output.exists(), 'result_conflict')
        if self.sample:
            require(self.target.sample and self.target.sample[1] == sha and 1 <= size <= 65536, 'sample_changed')
            prefix = f'VJS1 {self.scope} {size}'
        else:
            require(size == jobs.SIZE, 'job_size')
            prefix = f'VJT1 {self.scope}'
        with self.path.open('xb') as stream:
            stream.write(f'{prefix} {session} {job} {sha}\n'.encode('ascii'))
            stream.flush()
            os.fsync(stream.fileno())

    def proof(self):
        self.policy.current()
        require(self.path.is_file(), 'no_trial_record')
        with checked_path(str(self.path)).open('rb') as stream:
            raw = stream.read(256)
        prefix = rb'VJS1 ([a-f0-9]{64}) ([1-9][0-9]{0,4}) ' if self.sample else rb'VJT1 ([a-f0-9]{64}) '
        match = re.fullmatch(prefix + rb'([a-f0-9]{32}) ([a-f0-9]{32}) ([a-f0-9]{64})\n', raw)
        require(match and match[1].decode() == self.scope, 'invalid_trial_record')
        size = int(match[2]) if self.sample else jobs.SIZE
        require(size <= 65536, 'invalid_trial_record')
        return (*[value.decode() for value in match.groups()[-3:]], size)

    def persist(self, data):
        # Only the original dispatcher can write output. A partial file is never overwritten.
        _, _, sha, size = self.proof()
        require(len(data) == size and hashlib.sha256(data).hexdigest() == sha, 'result_mismatch')
        with self.output.open('xb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        self.local()

    def local(self):
        _, _, sha, size = self.proof()
        with checked_path(str(self.output)).open('rb') as stream:
            data = stream.read(size + 1)
        require(len(data) == size and hashlib.sha256(data).hexdigest() == sha, 'result_mismatch')
        return dict(source='local', bytes_verified=size, verified=True)

    def recover(self, link):
        session, job, sha, size = self.proof()
        key = session + ' ' + job
        deadline = time.monotonic() + 60

        def query(query_text):
            self.policy.current()
            require(time.monotonic() < deadline, 'job_timeout')
            return jobs.ask(link, query_text)

        require(query('receipt ' + key) == 'verified', 'guest_result_unavailable')
        digest = hashlib.sha256()
        for offset in range(0, size, jobs.BLOCK):
            reply = query(f'get {key} {offset}')
            prefix = f'data {offset} '
            require(reply.startswith(prefix), 'result_mismatch')
            encoded = reply[len(prefix):]
            try:
                chunk = base64.b64decode(encoded, validate=True)
            except ValueError:
                chunk = b''
            require(len(chunk) == min(jobs.BLOCK, size - offset) and
                    base64.b64encode(chunk).decode() == encoded, 'result_mismatch')
            digest.update(chunk)
        require(digest.hexdigest() == sha and self.proof() == (session, job, sha, size), 'result_mismatch')
        return dict(source='guest', bytes_verified=size, verified=True)
