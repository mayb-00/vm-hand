import contextlib
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from vmhand import jobs
from vmhand.policy import Denied


class Limits(unittest.TestCase):
    def test_no_unsolicited_messages(self):
        for wrong in (b'', b'\n', b'bad\n', b'VJ1 ' + b'f'*32 + b' verified\n'):
            with self.assertRaises(Denied):
                jobs.ask(lambda _: wrong, 'status')
        for payload in (b'verified\nextra\n', b'x'*641 + b'\n', b'\xff\n', b'ready abc empty\n'):
            with self.assertRaises(Denied):
                jobs.available(lambda msg: msg[:37]+payload)

    def test_invalid_size_before_transmission(self):
        for n in (0, -1, True, 65537):
            with self.assertRaises(Denied):
                jobs.trial(self.fail, self.fail, n)

    def test_response_corruption(self):
        def link(msg):
            verb = msg.split()[2]
            return msg[:37] + {b'status': b'ready ' + b'a'*32 + b' empty',
                              b'begin': b'accepted', b'put': b'received 2', b'run': b'verified',
                              b'receipt': b'verified', b'get': b'data 0 AAAA'}[verb] + b'\n'
        with self.assertRaisesRegex(Denied, 'job_not_verified'):
            jobs.trial(link, lambda: None, 2)


@unittest.skipUnless(os.name == 'nt', 'Windows worker')
class Wire(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Hosted Windows runners can redirect the profile temp tree via a
        # junction. Use a fresh workspace-local fixture, never weaken the
        # production worker's local/no-reparse checks.
        cls.dir = tempfile.TemporaryDirectory(dir=Path.cwd())
        cls.addClassCleanup(cls.dir.cleanup)
        out = Path(cls.dir.name) / 'build'
        script = Path(__file__).resolve().parents[1] / 'guest/build.ps1'
        subprocess.run(['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
                        str(script), '-Output', str(out)], timeout=45, check=True)
        cls.exe = out / 'Checks.exe'

    @contextlib.contextmanager
    def link(self):
        with subprocess.Popen([self.exe, '--fixture-job'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              env=dict(os.environ, TEMP=self.dir.name, TMP=self.dir.name)) as proc:
            def send(msg):
                proc.stdin.write(msg)
                proc.stdin.flush()
                return proc.stdout.readline().replace(b'\r\n', b'\n')
            try:
                yield send
            finally:
                proc.stdin.close()
                self.assertEqual(proc.wait(timeout=15), 0)
                self.assertEqual(list(Path(self.dir.name).glob('vmhand-*.bin')), [])

    def test_direct_binary_worker(self):
        payload = bytes(range(256)) * 256
        result = subprocess.run([self.exe, '--worker'], input=payload, stdout=subprocess.PIPE,
                                env=dict(os.environ, TEMP=self.dir.name, TMP=self.dir.name), timeout=15)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(result.stdout), len(payload))
        self.assertTrue(result.stdout == payload)

    def test_framed_input_preserves_binary_preamble(self):
        payload = b'\xef\xbb\xbfVJ\x01\x00\xff'
        for prefix in (b'', b'\xef\xbb\xbf'):
            result = subprocess.run([self.exe, '--worker-framed'], input=prefix+b'VJ\x01'+payload,
                                    stdout=subprocess.PIPE, timeout=15, check=True,
                                    env=dict(os.environ, TEMP=self.dir.name, TMP=self.dir.name))
            self.assertEqual(result.stdout, payload)

    def test_binary_boundaries(self):
        for size in (1, 383, 384, 385, 4096, 65536):
            with self.subTest(size=size), self.link() as link:
                self.assertEqual(jobs.trial(link, lambda: None, size), size)
                with self.assertRaises(Denied):
                    jobs.available(link)

    def test_engine_and_worker(self):
        from unittest.mock import patch
        from vmhand.policy import load
        from vmhand.engine import Engine
        with self.link() as link, tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for d in ('state', 'vm', 'product'):
                (root/d).mkdir()
            vmx = root/'vm'/'sample.vmx'
            vmx.touch()
            cfg = root/'config.toml'
            cfg.write_text(f'''state = "{root.as_posix()}/state"
workstation = "{root.as_posix()}/product"
[hashes]
vmx = "{'a'*64}"
vmware = "{'a'*64}"
vmrun = "{'a'*64}"
[vm.lab]
vmx = "{vmx.as_posix()}"
pipe = "{'b'*32}"
actions = ["file_trial"]
''', encoding='utf8')
            engine = Engine(load(cfg))
            listing = f'Total running VMs: 1\n{vmx.as_posix()}\n'.encode()
            with patch.object(engine.backend, 'status', return_value={'power':'running'}), \
                    patch.object(engine.backend, 'vmrun', return_value=listing), \
                    patch('vmhand.panel.connect', side_effect=lambda *args: contextlib.nullcontext(link)):
                args = dict(vm='lab',action='file_trial',request_id='trialcase01')
                self.assertEqual(engine.call('apply', **args).get('stage'), 'verified')
                self.assertTrue(engine.call('apply', **args)['prior'])
                read = dict(vm='lab', request_id='trialcase01')
                result = Engine(load(cfg)).call('job_result', **read)
                self.assertEqual((result['source'], result['bytes_verified']), ('local', 4096))
                fresh = Engine(load(cfg), engine.backend)
                both = fresh.call('job_result', cross_check=True, **read)
                self.assertTrue(both['ok'], both.get('reason'))
                self.assertEqual((both['source'], both['bytes_verified']), ('both', 4096))
                with patch.object(engine.backend, 'status', return_value={'power':'off'}):
                    self.assertEqual(engine.call('job_result', cross_check=True, **read)['reason'], 'guest_result_unavailable')
                with patch.object(engine.backend, 'job_result', return_value={'source':'guest','verified':True,'bytes_verified':5}):
                    self.assertEqual(engine.call('job_result', cross_check=True, **read)['reason'], 'result_mismatch')
                out = root/'state'/'lab.trialcase01.result'
                out.write_bytes(b'changed')
                self.assertEqual(engine.call('job_result', **read)['reason'], 'result_mismatch')
                self.assertEqual(engine.call('job_result', cross_check=True, **read)['reason'], 'result_mismatch')
                out.unlink()
                self.assertEqual(engine.call('job_result', cross_check=True, **read)['reason'], 'local_result_required')
                self.assertEqual(engine.call('job_result', **read)['source'], 'guest')
                self.assertEqual(engine.call('plan',vm='lab',action='file_trial')['reason'], 'job_session_required')

    def test_registered_sample_roundtrip_and_post_revocation_readback(self):
        from unittest.mock import patch
        from vmhand.engine import Engine
        from vmhand.policy import load
        with self.link() as link, tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for folder in ('state', 'vm', 'product', 'input'):
                (root/folder).mkdir()
            vmx = root/'vm/demo.vmx'
            vmx.touch()
            data = bytes(range(256))*255 + b'last'
            sample = root/'input/VMHAND-SAMPLE.bin'
            sample.write_bytes(data)
            cfg = root/'settings.toml'
            base = f'''state = "{root.as_posix()}/state"
workstation = "{root.as_posix()}/product"
[hashes]
vmx = "{'b'*64}"
vmrun = "{'c'*64}"
vmware = "{'d'*64}"
[vm.lab]
vmx = "{vmx.as_posix()}"
pipe = "{'a'*32}"
'''
            grant = f'''actions = ["file_sample"]
[vm.lab.sample]
path = "{sample.as_posix()}"
sha256 = "{hashlib.sha256(data).hexdigest()}"
'''
            cfg.write_text(base+grant, encoding='utf8')
            engine = Engine(load(cfg))
            listing = f'Total running VMs: 1\n{vmx.as_posix()}\n'.encode()
            args = dict(vm='lab',request_id='samplecase01')
            with patch.object(engine.backend, 'status', return_value={'power':'running'}), \
                    patch.object(engine.backend, 'vmrun', return_value=listing), \
                    patch('vmhand.panel.connect', side_effect=lambda *args: contextlib.nullcontext(link)) as connect:
                sample.write_bytes(b'other')
                self.assertEqual(engine.call('plan',vm='lab',action='file_sample')['reason'],'sample_changed')
                connect.assert_not_called()
                sample.write_bytes(data)
                self.assertEqual(engine.call('apply',action='file_sample',**args)['stage'],'verified')
                result = engine.call('job_result',cross_check=True,**args)
                self.assertEqual((result['source'], result['bytes_verified']), ('both',len(data)))
                self.assertEqual((root/'state/lab.samplecase01.result').read_bytes(),data)
                self.assertNotIn(sample.name,str(result))
                cfg.write_text(base,encoding='utf8')
                sample.unlink()
                reader = Engine(load(cfg))
                self.assertEqual(reader.call('job_result',**args)['bytes_verified'],len(data))
                self.assertEqual(reader.call('plan',vm='lab',action='file_sample')['reason'],'not_allowed')

    def test_revoke_before_run(self):
        seen = []
        with self.link() as link:
            def intercept(msg):
                seen.append(msg.split()[2])
                return link(msg)
            def guard():
                if b'put' in seen:
                    raise Denied('revoked')
            with self.assertRaisesRegex(Denied, 'revoked'):
                jobs.trial(intercept, guard, 1)
            self.assertNotIn(b'run', seen)

    def test_lost_run_reply_recovered_in_fresh_client_without_replay(self):
        from types import SimpleNamespace
        from vmhand.results import TrialRecord
        with self.link() as link, tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target = SimpleNamespace(pipe='a'*32, vmx=root/'sample.vmx', name='lab')
            policy = SimpleNamespace(state=root, current=lambda: None)
            seen = []
            def cut(frame):
                verb = frame.split()[2]
                seen.append(verb)
                result = link(frame)
                if verb == b'run':
                    raise BrokenPipeError()
                return result
            record = TrialRecord(policy, target, 'trialcut01')
            with self.assertRaises(BrokenPipeError):
                jobs.trial(cut, policy.current, record=record)
            self.assertFalse(record.output.exists())
            count = len(seen)
            new = TrialRecord(policy, target, 'trialcut01')
            self.assertEqual(new.recover(cut)['bytes_verified'], 4096)
            self.assertEqual(seen.count(b'run'), 1)
            self.assertEqual(set(seen[count:]), {b'receipt', b'get'})
            self.assertFalse(new.output.exists())
            target.pipe = 'b'*32
            other = TrialRecord(policy, target, 'trialcut01')
            with self.assertRaisesRegex(Denied, 'invalid_trial_record'):
                other.recover(self.fail)
            new.path.write_bytes(new.path.read_bytes()[:-1])
            with self.assertRaisesRegex(Denied, 'invalid_trial_record'):
                new.recover(self.fail)

    def test_lost_reply_and_wrong_input(self):
        for integrity in (True, False):
            with self.link() as link:
                key = jobs.available(link) + ' ' + 'b'*32
                def ask(command):
                    return jobs.ask(link, command.replace('KEY', key))
                expected = hashlib.sha256(b'abc').hexdigest() if integrity else '0'*64
                self.assertEqual(ask('begin KEY 3 '+expected), 'accepted')
                self.assertEqual(ask('put KEY 1 YWJj'), 'denied')
                self.assertEqual(ask('run KEY'), 'denied')
                self.assertEqual(ask('put KEY 0 YWJj'), 'received 3')
                self.assertEqual(ask('put KEY 0 YWJj'), 'denied')
                ask('run KEY')  # discard reply, reconnect logically by querying instead of rerunning
                self.assertEqual(ask('receipt KEY'), 'verified' if integrity else 'unconfirmed')
                self.assertEqual(ask('run KEY'), 'denied')
                self.assertEqual(ask('get KEY 0'), 'data 0 YWJj' if integrity else 'denied')
                self.assertEqual(ask('get KEY 1'), 'denied')
