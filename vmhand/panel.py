"""Optional offline VMware COM1 channel. No text, commands, paths or generic input from the client."""
from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as w
import os
from pathlib import Path
import re
import secrets
import time

from .policy import Denied, checked_path, digest, require

# Prefix emitted by the setup helper, not a client-selected pipe name.
PREFIX = '\\\\.\\pipe\\vmhand-'
STATES = frozenset(('absent', 'ambiguous', 'not-lab', 'identity-mismatch', 'publisher-unverified',
                    'window-mismatch', 'layout-mismatch', 'cancel-available'))
OUTCOMES = frozenset(('denied', 'cancelled', 'reopened', 'changed', 'unconfirmed')) | STATES


def decode(raw, nonce, mode):
    require(isinstance(raw, bytes) and len(raw) <= 96 and raw.endswith(b'\n'), 'invalid_reply')
    parts = raw[:-1].split(b' ')
    require(len(parts) in (3, 4) and parts[:2] == [b'VH1', nonce.encode('ascii')], 'invalid_reply')
    try:
        state = parts[2].decode('ascii')
    except UnicodeError:
        raise Denied('invalid_reply') from None
    permitted = {'ping': {'ready'}, 'inspect': STATES, 'cancel': OUTCOMES,
                 'receipt': OUTCOMES | {'not-recorded'}}
    require(mode in permitted and state in permitted[mode], 'invalid_reply')
    ticket = None
    if len(parts) == 4:
        require(mode == 'inspect' and state == 'cancel-available' and re.fullmatch(rb'[a-f0-9]{32}', parts[3]),
                'invalid_reply')
        ticket = parts[3].decode('ascii')
    return state, ticket


def exchange(link, mode, ticket=None):
    require(mode in ('inspect', 'ping', 'cancel', 'receipt'), 'invalid_verb')
    if mode in ('cancel', 'receipt'):
        require(ticket and re.fullmatch('[a-f0-9]{32}', ticket), 'ticket_required')
    else:
        require(ticket is None, 'unexpected_ticket')
    nonce = secrets.token_hex(16)
    suffix = ' ' + ticket if ticket else ''
    raw = link((f'VH1 {nonce} {mode}{suffix}\n').encode('ascii'))
    return decode(raw, nonce, mode)


def inspect(link):
    exchange(link, 'ping')
    state, ticket = exchange(link, 'inspect')
    return {'window': state, 'guest_permits_cancel': ticket is not None}


def cancel(link):
    exchange(link, 'ping')
    state, ticket = exchange(link, 'inspect')
    require(state == 'cancel-available' and ticket, 'guest_consent_required')
    result, _ = exchange(link, 'cancel', ticket)
    require(result == 'cancelled', 'cancel_unconfirmed')
    receipt, _ = exchange(link, 'receipt', ticket)
    require(receipt == 'cancelled', 'receipt_mismatch')
    check, _ = exchange(link, 'inspect')
    require(check == 'absent', 'panel_still_present')


def verify_config(target):
    require(target.pipe is not None, 'panel_disabled')
    expected = {'serial0.present': 'true', 'serial0.filetype': 'pipe', 'serial0.pipe.endpoint': 'server',
                'serial0.filename': PREFIX + target.pipe}
    if getattr(target,'dedicated_4g',False) is True:
        expected['memsize']='4096'
    checked_path(str(target.vmx))
    require(target.vmx.stat().st_size <= 2 * 1024 * 1024, 'vmx_limit')
    seen = set()
    with target.vmx.open('rb') as source:
        for line in source:
            name, _, raw = line.partition(b'=')
            name = name.strip().lower().decode('ascii', 'strict')
            if name in expected:
                require(name not in seen and raw.strip().lower() == ('"' + expected[name] + '"').encode('ascii'),
                        'serial_mismatch')
                seen.add(name)
    # Workstation may omit default server/startConnected entries. An explicit
    # client is rejected above. Missing role is NOT proof: connect() verifies
    # the server of the opened handle before writing even a ping.
    require(set(expected) - seen <= {'serial0.pipe.endpoint'}, 'serial_mismatch')


def bind(kernel, name, result, *args):
    fn = getattr(kernel, name)
    fn.argtypes = args
    fn.restype = result
    return fn


class LocalPipe:
    def __init__(self, kernel, handle):
        self.handle = handle
        spec = (w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p)
        self.read = bind(kernel, 'ReadFile', w.BOOL, *spec)
        self.write = bind(kernel, 'WriteFile', w.BOOL, *spec)

    def __call__(self, frame):
        n = w.DWORD()
        limit = 641 if frame.startswith(b'VJ1 ') else 96
        require(self.write(self.handle, frame, len(frame), c.byref(n), None) and n.value == len(frame), 'pipe_write')
        end = time.monotonic() + 24
        buf = c.create_string_buffer(128)
        raw = b''
        while time.monotonic() < end:
            if not self.read(self.handle, buf, len(buf), c.byref(n), None):
                require(c.get_last_error() == 232, 'pipe_disconnected')  # ERROR_NO_DATA
            elif n.value:
                raw += buf.raw[:n.value]
                require(len(raw) <= limit, 'reply_limit')
                if b'\n' in raw:
                    return raw
            time.sleep(0.03)
        raise Denied('panel_timeout')


@contextmanager
def connect(policy, target):
    require(os.name == 'nt', 'windows_required')
    policy.current()
    verify_config(target)
    expected = checked_path(str(policy.root / 'x64/vmware-vmx.exe'))
    require(digest(expected) == policy.hashes.get('vmx'), 'binary_changed')
    k = c.WinDLL('kernel32', use_last_error=True)
    close = bind(k, 'CloseHandle', w.BOOL, w.HANDLE)
    create = bind(k, 'CreateFileW', w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD, w.DWORD, w.HANDLE)
    # Local pipe only; anonymous security QoS. Never provide the host token to a server.
    handle = create(PREFIX + target.pipe, 0xc0000000, 0, None, 3, 0x00100000, None)
    require(handle not in (None, w.HANDLE(-1).value), 'pipe_unavailable')
    try:
        pid = w.ULONG()
        server = bind(k, 'GetNamedPipeServerProcessId', w.BOOL, w.HANDLE, c.POINTER(w.ULONG))
        require(server(handle, c.byref(pid)) and pid.value, 'unknown_pipe_owner')
        process = bind(k, 'OpenProcess', w.HANDLE, w.DWORD, w.BOOL, w.DWORD)(0x1000, False, pid.value)
        require(process, 'unknown_pipe_owner')
        try:
            exe = c.create_unicode_buffer(32768)
            length = w.DWORD(len(exe))
            image = bind(k, 'QueryFullProcessImageNameW', w.BOOL, w.HANDLE, w.DWORD, w.LPWSTR, c.POINTER(w.DWORD))
            require(image(process, 0, exe, c.byref(length)) and Path(exe.value) == expected, 'unknown_pipe_owner')
            mode = w.DWORD(1)  # PIPE_NOWAIT | PIPE_READMODE_BYTE
            configure = bind(k, 'SetNamedPipeHandleState', w.BOOL, w.HANDLE, c.POINTER(w.DWORD), c.c_void_p, c.c_void_p)
            require(configure(handle, c.byref(mode), None, None), 'pipe_mode')
            yield LocalPipe(k, handle)
        finally:
            close(process)
    finally:
        close(handle)
