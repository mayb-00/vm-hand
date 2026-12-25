from contextlib import nullcontext
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch

from vmhand import panel
from vmhand.engine import Engine
from vmhand.policy import Denied, digest, load
from vmhand.workstation import Workstation


class Fixture:
    def __init__(self, outcome='cancelled'):
        self.history = []
        self.outcome = outcome

    def __call__(self, frame):
        version, nonce, action, *args = frame.rstrip(b'\n').split(b' ')
        if action in (b'cancel', b'receipt') and args != [b'c' * 32]:
            raise AssertionError('wrong ticket')
        states = {b'ping': b'ready', b'inspect': b'absent' if b'cancel' in self.history else b'cancel-available ' + b'c' * 32,
                  b'cancel': self.outcome.encode(), b'receipt': b'cancelled'}
        self.history.append(action)
        return b' '.join([version, nonce, states[action]]) + b'\n'


class Protocol(TestCase):
    def test_fresh_review_and_two_checks(self):
        link = Fixture()
        self.assertEqual(panel.inspect(link), {'window': 'cancel-available', 'guest_permits_cancel': True})
        panel.cancel(link)
        self.assertEqual(link.history, [b'ping', b'inspect', b'ping', b'inspect', b'cancel', b'receipt', b'inspect'])

    def test_reject_unsolicited_or_overlong_or_cross_request(self):
        nonce = 'b' * 32
        prefix = b'VH1 ' + nonce.encode() + b' '
        for bad in [b'absent', b'absent\nabsent\n', b'absent \n', b'ok\n', b'\xff\n', b'cancelled\n',
                    b'cancel-available filename\n', b'poweroff\n', b'absent ' + b'b' * 32 + b'\n', b'x' * 100 + b'\n']:
            with self.assertRaises(Denied):
                panel.decode(prefix + bad, nonce, 'inspect')
        with self.assertRaises(Denied):
            panel.decode(prefix + b'absent\n', 'e' * 32, 'inspect')

    def test_no_arbitrary_text_or_repeat(self):
        link = Fixture('unconfirmed')
        for bad in ('click', 'execute', 'inspect\n', 'cancel', 'receipt'):
            with self.assertRaises(Denied):
                panel.exchange(link, bad)
        self.assertEqual(link.history, [])
        with self.assertRaisesRegex(Denied, 'cancel_unconfirmed'):
            panel.cancel(link)
        self.assertEqual(link.history.count(b'cancel'), 1)

    def test_binding_must_be_exact(self):
        with tempfile.TemporaryDirectory() as directory:
            vm = SimpleNamespace(vmx=Path(directory).resolve() / 'test.vmx', pipe='a'*32)
            data = ('serial0.present = "TRUE"\nserial0.fileType = "pipe"\nserial0.pipe.endPoint = "server"\n'
                    f'serial0.fileName = "{panel.PREFIX}{vm.pipe}"\n')
            vm.vmx.write_text(data)
            panel.verify_config(vm)
            implicit = data.replace('serial0.pipe.endPoint = "server"\n', '')
            vm.vmx.write_text(implicit)
            panel.verify_config(vm)
            for bad in [data + data, data.replace('server', 'client'), data.replace('TRUE', 'FALSE'),
                        implicit.replace('serial0.fileType', 'serial1.fileType'),
                        implicit.replace('serial0.present', 'serial1.present'),
                        data.replace(vm.pipe, 'b' * 32), data.replace('serial0', 'serial1')]:
                vm.vmx.write_text(bad)
                with self.assertRaises(Denied):
                    panel.verify_config(vm)

    def test_approved_action_receipt_and_no_ticket_in_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root/'guest').mkdir()
            (root/'guest/test.vmx').touch()
            (root/'state').mkdir()
            dummy = digest(root/'guest/test.vmx')
            cfg = root/'lab.toml'
            cfg.write_text(f'''state = "{root.as_posix()}/state"
workstation = "{root.as_posix()}/guest"
[hashes]
vmx = "{dummy}"
vmware = "{dummy}"
vmrun = "{dummy}"
[vm.lab]
vmx = "{root.as_posix()}/guest/test.vmx"
pipe = "{'a'*32}"
actions = ["cancel_sysprep"]
''', encoding='utf8')
            policy = load(cfg)
            runner = Workstation(policy)
            engine = Engine(policy, runner)
            link = Fixture()
            listing = f'Total running VMs: 1\n{root.as_posix()}/guest/test.vmx\n'.encode()
            with patch.object(runner, 'status', return_value={'power': 'running'}), \
                    patch.object(runner, 'vmrun', return_value=listing), \
                    patch('vmhand.panel.connect', side_effect=lambda *args: nullcontext(link)):
                endpoint = engine.call('guest_ping', vm='lab', transport_only=True)
                self.assertEqual(endpoint, dict(ok=True, channel='serial', host_endpoint='verified',
                                                guest_session='not_tested', frames_sent=0))
                with patch.object(runner, 'vmrun', side_effect=[listing, b'Total running VMs: 0\n']):
                    changed = engine.call('guest_ping', vm='lab', transport_only=True)
                    self.assertEqual(changed['reason'], 'state_changed')
                self.assertFalse(link.history)
                ping = engine.call('guest_ping', vm='lab')
                self.assertEqual(ping['reply'], 'ready')
                self.assertEqual(ping['channel'], 'serial')
                self.assertEqual(link.history, [b'ping'])
                result = engine.call('apply', vm='lab', action='cancel_sysprep', request_id='testcase01')
                self.assertEqual(result['stage'], 'verified')
                again = engine.call('apply', vm='lab', action='cancel_sysprep', request_id='testcase01')
                self.assertTrue(again['prior'])
                self.assertNotIn('c' * 32, str(result))
                self.assertEqual(link.history.count(b'cancel'), 1)

    @skipUnless(sys.platform == 'win32', 'Windows pipe')
    def test_kernel_pipe_framing_and_reject_wrong_server(self):
        import ctypes as c
        from ctypes import wintypes as w
        from concurrent.futures import ThreadPoolExecutor
        import secrets
        k = c.WinDLL('kernel32', use_last_error=True)
        make = panel.bind(k, 'CreateNamedPipeW', w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, w.DWORD,
                          w.DWORD, w.DWORD, w.DWORD, c.c_void_p)
        open_pipe = panel.bind(k, 'CreateFileW', w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p,
                               w.DWORD, w.DWORD, w.HANDLE)
        close = panel.bind(k, 'CloseHandle', w.BOOL, w.HANDLE)
        name = panel.PREFIX + secrets.token_hex(16)
        server = make(name, 3, 8, 1, 1024, 1024, 0, None)
        self.assertNotEqual(server, w.HANDLE(-1).value)
        try:
            client = open_pipe(name, 0xc0000000, 0, None, 3, 0x00100000, None)
            self.assertNotEqual(client, w.HANDLE(-1).value)
            try:
                mode = w.DWORD(1)
                configure = panel.bind(k, 'SetNamedPipeHandleState', w.BOOL, w.HANDLE, c.POINTER(w.DWORD), c.c_void_p, c.c_void_p)
                self.assertTrue(configure(client, c.byref(mode), None, None))
                backend = panel.LocalPipe(k, server)
                def answer():
                    buf = c.create_string_buffer(128)
                    n = w.DWORD()
                    self.assertTrue(backend.read(server, buf, len(buf), c.byref(n), None))
                    response = Fixture()(buf.raw[:n.value])
                    for block in (response[:4], response[4:]):
                        self.assertTrue(backend.write(server, block, len(block), c.byref(n), None))
                with ThreadPoolExecutor(1) as pool:
                    task = pool.submit(answer)
                    self.assertEqual(panel.exchange(panel.LocalPipe(k, client), 'ping'), ('ready', None))
                    task.result(5)
            finally:
                close(client)
        finally:
            close(server)
        server = make(name, 3, 8, 1, 1024, 1024, 0, None)
        self.assertNotEqual(server, w.HANDLE(-1).value)
        try:
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder).resolve()
                (root/'x64').mkdir()
                exe = root/'x64/vmware-vmx.exe'
                exe.touch()
                policy = SimpleNamespace(root=root, hashes={'vmx': digest(exe)}, current=lambda: None)
                target = SimpleNamespace(pipe=name[len(panel.PREFIX):])
                with patch('vmhand.panel.verify_config'), self.assertRaisesRegex(Denied, 'unknown_pipe_owner'):
                    with panel.connect(policy, target):
                        self.fail('Incorrect pipe owner accepted')
        finally:
            close(server)

    @skipUnless(sys.platform == 'win32', 'Windows fixture')
    def test_cross_language_wire_and_private_desktop(self):
        source = Path(__file__).resolve().parents[1] / 'guest/build.ps1'
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)/'build'
            subprocess.run(['powershell.exe','-NoProfile','-ExecutionPolicy','Bypass','-File',str(source),
                            '-Output',str(out)], timeout=35, check=True)
            commands = []
            with patch('vmhand.panel.secrets.token_hex', return_value='a'*32):
                fake = Fixture()
                panel.cancel(lambda frame: commands.append(frame) or fake(frame))
            self.assertEqual(len(commands), 5)
            with subprocess.Popen([str(out/'Checks.exe'), '--fixture-wire'], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as process:
                def send(data):
                    process.stdin.write(data)
                    process.stdin.flush()
                    return process.stdout.readline(128).replace(b'\r\n', b'\n')
                try:
                    panel.cancel(send)
                finally:
                    process.stdin.close()
                    process.wait(timeout=5)
            self.assertEqual(process.returncode, 0)
