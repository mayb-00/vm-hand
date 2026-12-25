from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from vmhand.policy import Denied, digest

Cycle = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/cycle.py'))['Cycle']


class CycleTest(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        for name in ('vix.dll', 'operator.exe', 'target.vmx'):
            (root/name).write_bytes(b'test')
        cfg = SimpleNamespace(ticket=True, baseline=3, helper=root/'operator.exe', vault=root,
                              helper_hash=digest(root/'operator.exe'), vix_hash=digest(root/'vix.dll'))
        target = SimpleNamespace(broker=cfg, min_free_mib=8192, vmx=root/'target.vmx',
                                 actions=['desktop_start', 'tools_transfer', 'desktop_shutdown'])
        e = self.engine = Mock()
        e.policy.root = root
        e.policy.targets = {'test':target}
        e.policy.target.return_value = target
        e.paths.side_effect = lambda vm, key: (root/(key+'.jsonl'), root/'test.hold')
        self.power = 'off'
        e.inspect.side_effect = lambda vm: dict(held=False, power=self.power, host_available_mib=9000)
        e.baseline_check.return_value = dict(current=True)
        self.enterContext(patch.dict(Cycle.preview.__globals__,verify_publisher=Mock()))
        self.cycle = Cycle(e,'test','workflow01')
        self.ticket = root/'permit-workflow01-data'
        self.calls = []
        self.issue = Mock(side_effect=lambda *args: self.ticket.touch(exist_ok=False))
        e.reconcile.return_value = dict(status='receipts_verified')
        self.fail_action = None

        def invoke(tool,vm,action,request_id):
            self.calls.append(action)
            if action == 'tools_transfer':
                self.ticket.rename(self.ticket.with_suffix('.spent'))
            if self.fail_action == action:
                return dict(ok=False,stage='unconfirmed')
            self.power = 'off' if action == 'desktop_shutdown' else 'running'
            e.receipt.return_value = dict(action=action,stage='verified',held=False,scope='bound')
            return dict(ok=True,stage='verified')
        e.call.side_effect = invoke

    def test_preview_and_one_completed_cycle(self):
        self.assertFalse(self.cycle.preview()['dispatched'])
        self.assertFalse(self.cycle.record.exists())
        self.assertEqual(self.calls,[])
        with patch.object(self.cycle,'wait_ready'):
            self.assertEqual(self.cycle.run(self.issue)['status'],'receipts_verified')
        self.issue.assert_called_once_with(self.engine,'test','tools_transfer','workflow01-data')
        self.assertEqual(self.calls,self.cycle.actions)
        with self.assertRaisesRegex(Denied,'cycle_already_reserved'):
            self.cycle.run(self.issue)

    def test_failure_does_not_continue_to_shutdown(self):
        self.fail_action = 'tools_transfer'
        with patch.object(self.cycle,'wait_ready'), self.assertRaises(Denied):
            self.cycle.run(self.issue)
        self.assertEqual(self.calls,self.cycle.actions[:2])

    def test_stop_after_issuance_retires_unspent_ticket(self):
        def stop(*args):
            self.ticket.touch()
            self.cycle.stop.touch()
        with patch.object(self.cycle,'wait_ready'), self.assertRaisesRegex(Denied,'unclaimed_permit'):
            self.cycle.run(stop)
        self.assertFalse(self.ticket.exists())
        self.assertTrue(self.ticket.with_suffix('.spent').exists())
        self.assertEqual(self.calls,['desktop_start'])

    def test_existing_ticket_or_broader_policy_refused(self):
        self.ticket.with_suffix('.spent').touch()
        with self.assertRaisesRegex(Denied,'not_fresh'):
            self.cycle.preview()
        self.cycle.target.actions.append('checkpoint')
        with self.assertRaisesRegex(Denied,'cycle_scope'):
            self.cycle.preview()

    def test_require_rotated_log_and_six_consecutive_samples(self):
        self.power = 'running'
        hint = Mock(side_effect=['handshake_seen','unknown']+['handshake_seen']*6)
        with patch.dict(Cycle.wait_ready.__globals__,recent_tools=hint,log_identity=Mock(side_effect=[1]+[2]*8)), \
                patch('time.sleep'):
            self.cycle.wait_ready(1, 0)
        self.assertEqual(hint.call_count,8)
