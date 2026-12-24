"""Operator-only Workstation VIX provider check. No VM opens or credential interface."""
import ctypes as c
import os
from pathlib import Path
import subprocess
import sys
import time

from .policy import checked_path, digest, require
from .setup import verify_publisher


def connect_only(api, now=time.monotonic, pause=time.sleep):
    job = api.VixHost_Connect(-1, 3, None, 0, None, None, 0, 0, None, None)
    require(job, 'provider_unavailable')
    host = c.c_int()
    done = c.c_int()
    try:
        deadline = now() + 10
        while True:
            require(api.VixJob_CheckCompletion(job, c.byref(done)) == 0, 'provider_unavailable')
            if done.value:
                break
            require(now() < deadline, 'provider_timeout')
            pause(.05)
        require(api.VixJob_GetError(job) == 0, 'provider_unavailable')
        require(api.VixJob_Wait(job, 3010, c.byref(host), 0) == 0 and host.value, 'provider_unavailable')
        require(api.Vix_GetHandleType(host.value) == 2, 'wrong_provider_handle')
    finally:
        try:
            api.Vix_ReleaseHandle(job)
        finally:
            if host.value:
                api.VixHost_Disconnect(host.value)


def local_check(policy):
    require(os.name == 'nt' and c.sizeof(c.c_void_p) == 8, 'windows_x64_required')
    policy.current()
    policy.binary('vmrun')
    dll = checked_path(str(policy.root / 'vix.dll'))
    sha = digest(dll)
    verify_publisher(dll)
    require(digest(dll) == sha, 'binary_changed')
    policy.current()
    # Run only in the short-lived diagnostic process, never in a model server.
    os.chdir(dll.parent)
    api = c.CDLL(str(dll), winmode=0x900)  # DLL_LOAD_DIR | SYSTEM32
    i, e, p, s = c.c_int, c.c_uint64, c.c_void_p, c.c_char_p
    specs = {
        'VixHost_Connect': (i, i, i, s, i, s, s, i, i, p, p),
        'VixHost_Disconnect': (None, i), 'Vix_ReleaseHandle': (None, i),
        'Vix_GetHandleType': (i, i), 'VixJob_GetError': (e, i),
        'VixJob_CheckCompletion': (e, i, c.POINTER(i)),
        'VixJob_Wait': (e, i, i, c.POINTER(i), i),
    }
    for name, (result, *args) in specs.items():
        fn = getattr(api, name)
        fn.restype, fn.argtypes = result, args
    connect_only(api)


def diagnostic(config):
    # Keep native diagnostics and all process streams separate from the CLI JSON.
    args = [sys.executable, '-I', '-m', 'vmhand.provider', str(config)]
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=30, check=False)
        ok = result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    return {'ok': ok, 'provider': 'local_host_only' if ok else 'unavailable',
            'vm_access': 'not_tested', 'guest_access': 'not_tested'}


if __name__ == '__main__':
    from .policy import load
    try:
        require(len(sys.argv) == 2, 'invalid_input')
        local_check(load(Path(sys.argv[1])))
    except Exception:
        sys.exit(1)
