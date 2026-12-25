"""Allowlisted Workstation commands. No shell, password arguments or raw output to callers."""
import ctypes
import os
from pathlib import Path
import re
import subprocess
import threading
import time

from . import panel
from .policy import BROKER_ACTIONS, Denied, checked_path, require

MAX_OUTPUT = 262144


def available_mib():
    if os.name != 'nt':
        raise Denied('windows_required')

    class Memory(ctypes.Structure):
        _fields_ = [('length', ctypes.c_uint32), ('load', ctypes.c_uint32),
                    ('available_fields', ctypes.c_uint64 * 7)]

    memory = Memory()
    memory.length = ctypes.sizeof(memory)
    require(ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)), 'memory_unavailable')
    return memory.available_fields[1] >> 20


def parse_list(raw, vmx):
    # Fail closed on encoding ambiguity rather than mistake a running VM for an idle one.
    try:
        lines = raw.decode('utf-8-sig').splitlines()
    except UnicodeError:
        raise Denied('unrecognized_list') from None
    require(lines and lines[0] == f'Total running VMs: {len(lines) - 1}', 'unrecognized_list')
    paths = [Path(line) for line in lines[1:]]
    require(all(p.is_absolute() and p.suffix.lower() == '.vmx' for p in paths), 'unrecognized_list')
    require(len(paths) == len(set(paths)), 'unrecognized_list')
    return vmx in paths


def parse_snapshots(raw):
    lines = raw.splitlines()
    require(lines and lines[0] == f'Total snapshots: {len(lines) - 1}'.encode(), 'unrecognized_snapshots')
    require(all(lines[1:]), 'unrecognized_snapshots')
    return lines[1:]


def recent_tools(log, boot):
    # A version in the VMX cache precedes the actual Tools handshake on some builds.
    if not log.is_file() or log.is_symlink() or log.stat().st_mtime < boot:
        return 'unknown'
    checked_path(str(log))
    with log.open('rb') as stream:
        stream.seek(max(0, os.fstat(stream.fileno()).st_size - 524288))
        lines = stream.read(524288).lower().splitlines()
    app = observed = False
    for line in lines:
        if any(token in line for token in (b'heartbeat timeout', b'vmx exit', b'powering off', b'guest has requested')):
            app = observed = False
        elif b'tools: appname' in line and b'toolbox' in line and b'toolbox-dnd' not in line:
            app = True
        elif app and re.search(rb'tools version[^\n]{0,100}\b[1-9][0-9]{3,5}\b', line):
            observed = True
    return 'handshake_seen' if observed else 'unknown'


def run(exe, args, timeout, gui=False):
    require(os.name == 'nt', 'windows_required')
    process = subprocess.Popen([str(exe), *args], cwd=exe.parent, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL if gui else subprocess.PIPE,
                               stderr=subprocess.STDOUT, shell=False, close_fds=True,
                               creationflags=0 if gui else subprocess.CREATE_NO_WINDOW)
    if gui:
        # The actual GUI can stay alive after successful launch. Never terminate it.
        try:
            require(process.wait(timeout=3) == 0, 'launcher_failed')
        except subprocess.TimeoutExpired:
            threading.Thread(target=process.wait, daemon=True).start()
        return b''
    data = bytearray()

    def drain():
        with process.stdout as pipe:
            while chunk := pipe.read(16384):
                if len(data) <= MAX_OUTPUT:
                    data.extend(chunk)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        # Do not kill a running operation or retry it after losing the control channel.
        threading.Thread(target=process.wait, daemon=True).start()
        raise Denied('native_timeout') from None
    reader.join(timeout=2)
    require(not reader.is_alive() and len(data) <= MAX_OUTPUT, 'output_incomplete')
    if code:
        if b'password' in data.lower() or b'encrypted' in data.lower():
            raise Denied('authentication_required')
        raise Denied('native_failed')
    return bytes(data)


class Workstation:
    def __init__(self, policy):
        self.policy = policy

    def vmrun(self, *args, timeout=10):
        return run(self.policy.binary('vmrun'), ['-T', 'ws', *args], timeout)

    def status(self, vm):
        running = parse_list(self.vmrun('list'), vm.vmx)
        folder = vm.vmx.parent
        disks = any(folder.glob('*.vmdk.lck'))
        saved = any(folder.glob('*.vmss'))
        state = 'unknown'
        if running and disks and not saved:
            state = 'running'
        elif not running and not disks:
            state = 'suspended' if saved else 'off'
        return {'power': state, 'disk_lock': disks, 'host_available_mib': available_mib()}

    def snapshots(self, vm):
        return parse_snapshots(self.vmrun('listSnapshots', str(vm.vmx)))

    def tools(self, vm):
        raw = self.vmrun('checkToolsState', str(vm.vmx)).strip().lower()
        return {b'running': 'running', b'installed': 'installed', b'not installed': 'absent',
                b'unknown': 'unknown'}.get(raw, 'unknown')

    def guest_status(self, vm, seconds):
        from .vitals import observe
        raw = self.vmrun('list')
        require(parse_list(raw, vm.vmx) and len(raw.splitlines()) == 2, 'dedicated_guest_required')

        def guard():
            self.policy.current()
            panel.verify_config(vm)
            require(not (self.policy.state / (vm.name + '.hold')).exists(), 'operator_review_required')
            require(self.vmrun('list') == raw, 'state_changed')

        with panel.connect(self.policy, vm) as link:
            return observe(link, seconds, available_mib, guard)

    def guest_transport(self, vm):
        # Check an idle host pipe without sending any guest bytes. Never fetch credentials.
        raw = self.vmrun('list')
        require(parse_list(raw, vm.vmx) and len(raw.splitlines()) == 2, 'dedicated_guest_required')
        with panel.connect(self.policy, vm):
            self.policy.current()
            require(self.vmrun('list') == raw, 'state_changed')
        return dict(channel='serial', host_endpoint='verified', guest_session='not_tested', frames_sent=0)

    def guest_panel(self, vm, cancel=False, *, ping_only=False):
        require(vm.pipe is not None, 'panel_disabled')
        raw = self.vmrun('list')
        require(parse_list(raw, vm.vmx) and len(raw.splitlines()) == 2, 'dedicated_guest_required')
        with panel.connect(self.policy, vm) as link:
            if ping_only:
                start = time.monotonic()
                require(panel.exchange(link, 'ping') == ('ready', None), 'panel_unavailable')
                return dict(channel='serial', reply='ready', roundtrip_ms=round((time.monotonic()-start)*1000))
            if cancel:
                return panel.cancel(link)
            return panel.inspect(link)

    def file_trial(self, vm, *, execute, token=None, sample=False):
        from . import jobs, results
        payload = jobs.read_sample(vm) if sample else None
        self.policy.current()
        require(vm.pipe is not None, 'panel_disabled')
        raw = self.vmrun('list')
        require(parse_list(raw, vm.vmx) and len(raw.splitlines()) == 2, 'dedicated_guest_required')
        with panel.connect(self.policy, vm) as link:
            if execute:
                record = results.TrialRecord(self.policy, vm, token, sample=sample)
                jobs.trial(link, self.policy.current, len(payload) if sample else jobs.SIZE,
                           record=record, payload=payload)
            else:
                jobs.available(link)

    def job_result(self, vm, record):
        raw = self.vmrun('list')
        require(parse_list(raw, vm.vmx) and len(raw.splitlines()) == 2, 'dedicated_guest_required')
        with panel.connect(self.policy, vm) as link:
            return record.recover(link)

    def desktop_open(self, vm, *, execute):
        from . import saved
        from .desktop import Desktop
        require(os.name == 'nt' and vm.pipe is not None, 'desktop_unavailable')
        exe = self.policy.binary('vmware')

        def guard():
            self.policy.current()
            panel.verify_config(vm)
            saved.require_cold(vm.vmx)
            require(self.vmrun('list').strip() == b'Total running VMs: 0' and
                    self.status(vm)['power'] == 'off', 'cold_required')
            require(available_mib() >= max(8192, vm.min_free_mib), 'low_memory')

        guard()
        desktop = Desktop(exe, vm.vmx.stem, guard, home=True)
        try:
            require(not any(desktop.cls(h)=='#32768' for h in desktop.verify(home=True)), 'menu_already_open')
            if not execute:
                return
            # No -x, no power operation, no keyboard events and no password handling.
            run(exe, [str(vm.vmx)], 5, gui=True)
            deadline = time.monotonic()+15
            while time.monotonic() < deadline:
                require(desktop.front()==desktop.frame, 'foreground_changed')
                if desktop.text(desktop.frame) == desktop.name+' - VMware Workstation':
                    desktop.verify()
                    guard()
                    desktop.verify()
                    return
                time.sleep(.25)
            raise Denied('tab_not_observed')
        finally:
            desktop.close()

    def desktop_start(self, vm, *, execute, resume=False):
        from . import saved
        from .desktop import Desktop
        require(os.name == 'nt' and vm.pipe is not None, 'desktop_unavailable')

        def guard():
            self.policy.current()
            panel.verify_config(vm)
            if resume:
                require(saved.freeze(vm.vmx) == proof, 'saved_state_changed')
            else:
                saved.require_cold(vm.vmx)
            require(self.vmrun('list').strip() == b'Total running VMs: 0' and
                    self.status(vm)['power'] == ('suspended' if resume else 'off'), 'boot_state_changed')
            require(available_mib() >= max(8192, vm.min_free_mib), 'low_memory')

        proof = saved.freeze(vm.vmx) if resume else None
        guard()
        # Keep per-monitor coordinates through PostMessage too. Restoring the
        # caller context before dispatch can rescale the packed client point.
        dpi = panel.bind(ctypes.windll.user32, 'SetThreadDpiAwarenessContext', ctypes.c_void_p, ctypes.c_void_p)
        old = dpi(-4)
        require(old, 'dpi_unavailable')
        try:
            desktop = Desktop(self.policy.binary('vmware'), vm.vmx.stem, guard)
            try:
                if execute and resume:
                    desktop.start(resume=True)
                elif execute:
                    desktop.start()
                else:
                    desktop.entry()
            finally:
                desktop.close()
        finally:
            require(dpi(old), 'dpi_restore_failed')

    def desktop_shutdown(self, vm, *, execute):
        return self._running_menu(vm, execute, 'desktop_shutdown')

    def desktop_link(self, vm, action, *, execute):
        require(action in ('link_up', 'link_down'), 'invalid_link_action')
        return self._running_menu(vm, execute, action)

    def _running_menu(self, vm, execute, action):
        from .desktop import Desktop
        from . import link
        networking = action != 'desktop_shutdown'
        original = link.configuration(vm) if networking else None
        require(os.name == 'nt' and vm.pipe is not None, 'desktop_unavailable')
        log = checked_path(str(vm.vmx.with_name('vmware.log')))
        def guard():
            self.policy.current()
            raw = self.vmrun('list')
            require(parse_list(raw, vm.vmx) and len(raw.splitlines()) == 2, 'dedicated_guest_required')
            if networking:
                require(link.configuration(vm) == original, 'network_config_changed')
            else:
                require(recent_tools(log, 0) == 'handshake_seen', 'needs_tools_evidence')
            panel.verify_config(vm)
        guard()
        # Verify a dedicated VMX-owned endpoint without sending any serial frame.
        with panel.connect(self.policy, vm):
            dpi = panel.bind(ctypes.windll.user32, 'SetThreadDpiAwarenessContext', ctypes.c_void_p, ctypes.c_void_p)
            old = dpi(-4)
            require(old, 'dpi_unavailable')
            try:
                desktop = Desktop(self.policy.binary('vmware'), vm.vmx.stem, guard)
                try:
                    if networking:
                        link.change(desktop, action, execute)
                    elif execute:
                        desktop.shutdown()
                    else:
                        desktop.entry()
                finally:
                    desktop.close()
            finally:
                dpi(old)

    def verify_shutdown(self, vm):
        log = checked_path(str(vm.vmx.with_name('vmware.log')))
        with log.open('rb') as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - 524288))
            data = f.read(524288).lower()
        require(data.rfind(b'vmx exit') > data.rfind(b'guest has requested') > data.rfind(b'tools version') >= 0,
                'shutdown_not_verified')
        require(self.status(vm)['power'] == 'off', 'state_changed')

    def dispatch(self, vm, action, token):
        path = str(vm.vmx)
        if action in ('start', 'resume'):
            if vm.gui_start:
                return run(self.policy.binary('vmware'), ['-x', path], 5, gui=True)
            return self.vmrun('start', path, 'gui', timeout=45)
        if action in ('shutdown', 'suspend'):
            return self.vmrun('stop' if action == 'shutdown' else 'suspend', path, 'soft', timeout=50)
        if action in ('link_up', 'link_down'):
            return self.desktop_link(vm, action, execute=True)
        if action == 'desktop_open':
            return self.desktop_open(vm, execute=True)
        if action in ('desktop_start', 'desktop_resume'):
            return self.desktop_start(vm, execute=True, resume=action == 'desktop_resume')
        if action == 'desktop_shutdown':
            return self.desktop_shutdown(vm, execute=True)
        if action == 'checkpoint':
            return self.vmrun('snapshot', path, 'vmhand-' + token, timeout=90)
        if action == 'cancel_sysprep':
            return self.guest_panel(vm, cancel=True)
        if action in ('file_trial', 'file_sample'):
            return self.file_trial(vm, execute=True, token=token, sample=action == 'file_sample')
        if action in BROKER_ACTIONS:
            from .broker import run as run_trial
            return run_trial(self, vm, action, token)
        raise Denied('unsupported')

    def wait(self, vm, goal, seconds):
        deadline = time.monotonic() + seconds
        while True:
            state = self.status(vm)
            if state['power'] == goal:
                return state
            if time.monotonic() >= deadline:
                raise Denied('state_not_observed')
            time.sleep(1)
