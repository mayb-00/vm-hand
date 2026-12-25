"""Local operator only. Deliver one opted-in account label by anonymous pipe, never MCP."""
import base64
import ctypes as c
from ctypes import wintypes as w
import re
import secrets
import time

from vmhand import panel
from vmhand.policy import require


def forward(link, process, guard, timeout=540):
    end = time.monotonic() + timeout
    data = bytearray()
    block = c.create_string_buffer(256)
    size = w.DWORD()
    prefix = None
    while time.monotonic() < end and process.poll() is None:
        if not link.read(link.handle, block, len(block), c.byref(size), None):
            require(c.get_last_error() == 232, 'pipe_disconnected')
            time.sleep(.08)
            continue
        if not size.value:
            time.sleep(.08)
            continue
        data.extend(block.raw[:size.value])
        require(len(data) <= 512, 'frame_limit')
        while b'\n' in data:
            line, _, data = data.partition(b'\n')
            if line == b'VU1 ready':
                if prefix is None:
                    guard()
                    prefix = b'VU1 ' + secrets.token_hex(16).encode('ascii')
                    request = prefix + b'\n'
                    written = w.DWORD()
                    require(link.write(link.handle, request, len(request), c.byref(written), None)
                            and written.value == len(request), 'pipe_write')
                continue
            require(prefix and line.startswith(prefix + b' ') and not data, 'unexpected_reply')
            value = line[len(prefix)+1:]
            require(re.fullmatch(rb'[A-Za-z0-9+/]{1,160}={0,2}', value) and len(value) <= 160 and
                    base64.b64encode(base64.b64decode(value, validate=True)) == value, 'invalid_label')
            guard()
            process.stdin.write(value + b'\n')
            process.stdin.flush()
            process.stdin.close()
            return True
    return False


def receive(policy, target, process, guard, timeout):
    with panel.connect(policy, target) as link:
        return forward(link, process, guard, timeout)
