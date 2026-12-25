"""Wait for the original cold experiment, without polling Workstation or the guest."""
import ctypes
import os
import time

from .policy import require, checked_path
from .queue import paths


class Listener:
    def __init__(self, directory):
        from .panel import bind
        require(os.name == 'nt', 'windows_required')
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        first = bind(kernel, 'FindFirstChangeNotificationW', ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint)
        self.rearm = bind(kernel, 'FindNextChangeNotification', ctypes.c_int, ctypes.c_void_p)
        self.wait = bind(kernel, 'WaitForSingleObject', ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint)
        self.close = bind(kernel, 'FindCloseChangeNotification', ctypes.c_int, ctypes.c_void_p)
        self.handle = first(str(checked_path(str(directory), True)), False, 1 | 8 | 16)
        require(self.handle and self.handle != ctypes.c_void_p(-1).value, 'watch_failed')

    def notified(self, millis):
        code = self.wait(self.handle, millis)
        if code == 258:
            return False
        require(code == 0 and self.rearm(self.handle), 'watch_failed')
        return True


def until(engine, vm, key, seconds):
    require(type(seconds) is int and 1 <= seconds <= 120, 'invalid_timeout')
    invitation, _, stop, cycle, retired, _ = paths(engine, vm, key)
    require(invitation.is_file(), 'offer_required')
    deadline = time.monotonic() + seconds
    listener = Listener(cycle.parent)
    try:
        # Subscribe before checking. A growing .cycle can be between two writes:
        # only parse it once the operator retires, or on timeout/stop.
        require(os.path.lexists(cycle) or engine.policy.target(vm).experiment == key, 'no_experiment')
        while not (os.path.lexists(stop) or os.path.lexists(retired)):
            remaining = int((deadline-time.monotonic())*1000)
            if remaining <= 0 or not listener.notified(remaining):
                break
        retired_seen = os.path.lexists(retired)
        status = engine.experiment_status(vm,key)
        return dict(**status, operator_retired=retired_seen,
                    wait_elapsed_ms=max(0,int((time.monotonic()-deadline+seconds)*1000)))
    finally:
        listener.close(listener.handle)
