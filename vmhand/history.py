"""Advisory power markers from a bounded log tail; never used for authorization."""
from datetime import datetime
import os
from pathlib import Path
import re

from .policy import Denied, checked_path, require

LIMIT = 524288
NAMES = ('vmware-2.log', 'vmware-1.log', 'vmware-0.log', 'vmware.log')
SLEEP = re.compile(rb'\bpm suspending\.\.\. \(to (s[1-4])\b')
WAKE = re.compile(rb'\bpm resuming\.\.\. \(from (s[1-4])\b')
STAMP = re.compile(rb'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z ')


def markers(raw):
    result = []
    for original in raw.splitlines():
        if len(original) > 4096 or not STAMP.match(original):
            continue
        line = original.lower()
        if b'-vmx.' not in line[:80]:
            continue
        if sleep := SLEEP.search(line):
            kind = 'sleep_' + sleep[1].decode()
        elif wake := WAKE.search(line):
            kind = 'wake_' + wake[1].decode()
        elif b'guest has requested' in line:
            kind = 'guest_request'
        elif b'vmx exit' in line:
            kind = 'worker_exit'
        elif b'heartbeat timeout' in line:
            kind = 'heartbeat_timeout'
        else:
            continue
        moment = datetime.fromisoformat(original[:24].decode('ascii'))
        require(not result or moment >= result[-1][0], 'history_clock')
        require(len(result) < 64, 'history_limit')
        result.append((moment, kind))
    return result


def tail(path):
    checked_path(str(path))
    with path.open('rb') as stream:
        info = os.fstat(stream.fileno())
        start = max(0, info.st_size - LIMIT)
        stream.seek(start)
        data = stream.read(LIMIT)
    require(len(data) == info.st_size - start, 'history_change')
    if start:
        data = data.partition(b'\n')[2]
    return info, markers(data)


def inspect(vmx):
    try:
        checked_path(str(vmx))
        paths = [Path(vmx).with_name(n) for n in NAMES]
        if not paths[-1].is_file():
            return {'status': 'unavailable'}
        logs = []
        for path in reversed(paths):
            if not path.exists():
                break
            info, events = tail(path)
            logs.append((path, info, events))
        rows = []
        last = None
        for path, info, events in reversed(logs):
            after = path.stat()
            require(os.path.samestat(info, after) and info.st_size == after.st_size and
                    info.st_mtime_ns == after.st_mtime_ns, 'history_change')
            if events:
                require(last is None or events[0][0] >= last, 'history_clock')
                last = events[-1][0]
            rows.append([kind for _, kind in events[-8:]])
        return {'status': 'markers_only', 'segments': rows}
    except (Denied, OSError, ValueError):
        return {'status': 'unverified'}
