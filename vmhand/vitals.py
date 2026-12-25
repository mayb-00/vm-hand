"""S-mode observations. A session identifier binds samples locally, not an authorization."""
import re
import secrets
import time

from .policy import require


FLAGS = {b'Y': 'yes', b'N': 'no', b'U': 'unknown'}


def sample(link):
    prefix = b'VS1 ' + secrets.token_hex(16).encode('ascii')
    raw = link(prefix + b'\n')
    require(isinstance(raw, bytes) and len(raw) <= 96, 'invalid_vitals')
    match = re.fullmatch(prefix + rb' ([a-f0-9]{16}) ([0-9]{1,7}) ([0-9]{1,4}) ([0-9]{1,7}) ([YNU])([YNU])\n', raw)
    require(match, 'invalid_vitals')
    elapsed, count, gap = map(int, match.group(2, 3, 4))
    require(0 <= gap <= elapsed <= 1200000 and 1 <= count <= elapsed//500+1 and
            (count == 1 or gap >= 500) and elapsed <= gap * count, 'invalid_timing')
    return match[1], dict(session_ms=elapsed, samples=count, max_gap_ms=gap,
                          console_default_input=FLAGS[match[5]], network_available=FLAGS[match[6]],
                          internet='not_tested')


def observe(link, seconds, memory, guard, clock=time.monotonic, sleep=time.sleep):
    require(type(seconds) is int and seconds in (0, 900), 'invalid_duration')
    start = previous = clock()
    minimum = None
    worst = polls = 0
    changes = set()
    first = last = session = None
    while True:
        before = clock()
        free = memory()
        current, data = sample(link)
        now = clock()
        require(previous <= before <= now, 'clock_changed')
        minimum = free if minimum is None else min(minimum, free)
        worst = max(worst, now-previous)
        if session is None:
            session, first = current, data
            origin = now
        else:
            require(current == session, 'session_changed')
            require(all(data[k] >= last[k] for k in ('session_ms', 'samples', 'max_gap_ms')), 'time_reversed')
            for key in ('network_available', 'console_default_input'):
                if data[key] != first[key]:
                    changes.add(key)
        polls += 1
        last, previous = data, now
        if not seconds:
            guard()
            return data
        require(minimum >= 3072 and worst < 4 and data['max_gap_ms'] < 4000, 'window_interrupted')
        elapsed = data['session_ms'] - first['session_ms']
        require(abs(elapsed/1000 - (now-origin)) < 2, 'clock_drift')
        if before-origin >= seconds and elapsed >= seconds*1000:
            guard()
            return dict(status='window_covered', polls=polls, host_min_mib=minimum,
                        host_max_gap_ms=round(worst*1000), host_span_ms=int((before-origin)*1000),
                        guest_span_ms=elapsed, changes=sorted(changes), last=data)
        require(now-start < seconds+10, 'short_window')
        if polls % 30 == 0:
            guard()
        sleep(1)
