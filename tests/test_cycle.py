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
        target = SimpleNamespace(name='test', broker=cfg, min_free_mib=8192, vmx=root/'target.vmx',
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

    def experiment(self, interactive=False):
        e = self.engine
        cfg = self.cycle.target.broker
        cfg.workspace = 'workflow01'
        cfg.workspace_hash = 'b'*64
        cycle = Cycle(e, 'test', cfg.workspace, experiment=True, expected='a'*64, interactive=interactive)
        cycle.target.actions = sorted(set(cycle.actions))
        root = e.policy.root
        e.policy.state = root
        self.enterContext(patch('vmhand.workspace.prepare', return_value=(dict(files=2,archive_bytes=4096),None,None,None)))
        self.enterContext(patch('vmhand.workspace.check_entry'))
        self.enterContext(patch.object(cycle, 'wait_ready'))
        self.issue.side_effect = lambda _,vm,action,key: (root/('permit-'+key)).touch(exist_ok=False)
        original = e.call.side_effect
        self.console = 'no_user'
        def invoke(tool,vm,action,request_id):
            ticket = root/('permit-'+request_id)
            if ticket.exists():
                ticket.rename(ticket.with_suffix('.spent'))
            response = original(tool,vm,action,request_id)
            if action=='tools_session':
                e.receipt.return_value['session'] = dict(console=self.console)
            if action=='tools_inventory':
                e.receipt.return_value['inventory'] = dict(explorer=int(self.console=='unlocked'),logon_ui=0)
            return response
        e.call.side_effect = invoke
        e.job_result.return_value = dict(verified=True, exit_code=0, report_sha256='a'*64)
        return cycle

    def test_windows_event_request_or_stop(self):
        import os
        import time
        import threading
        from vmhand import queue
        if os.name != 'nt':
            self.skipTest('Windows file notification')
        start = self.cycle.record.with_suffix('.requested')
        wait = Cycle.offer.__globals__['wait_for_request']
        signal = threading.Timer(.06, queue.write, args=(start,b'fixture'))
        signal.start()
        try:
            wait(start, self.cycle.stop, time.monotonic()+3)
        finally:
            signal.join(3)
        self.cycle.stop.touch()
        with self.assertRaisesRegex(Denied, 'operator_stop'):
            wait(start, self.cycle.stop, time.monotonic()+1)

    def test_authorized_offer_consumes_only_matching_request(self):
        from vmhand import queue
        cycle = self.experiment()
        def signal(start, stop, deadline):
            self.assertFalse(self.calls)
            queue.write(start, cycle.record.with_suffix('.offer').read_bytes())
        with patch.dict(Cycle.offer.__globals__, wait_for_request=signal):
            self.assertTrue(cycle.offer(self.issue, 'b'*64)['expected_output_matched'])
        self.assertTrue(cycle.record.with_suffix('.retired').is_file())

    def test_stale_or_forged_request_never_boots(self):
        from vmhand import queue
        cycle = self.experiment()
        with patch.dict(Cycle.offer.__globals__, wait_for_request=lambda start,*_: queue.write(start,b'wrong')):
            with self.assertRaisesRegex(Denied, 'request_conflict'):
                cycle.offer(self.issue, 'b'*64)
        self.assertFalse(self.calls)
        self.assertTrue(cycle.record.with_suffix('.retired').is_file())

    def test_experiment_requires_approval_and_two_session_checks(self):
        cycle = self.experiment()
        self.assertFalse(cycle.preview()['dispatched'])
        with self.assertRaisesRegex(Denied, 'explicit_approval_required'):
            cycle.run(self.issue, approved='c'*64)
        self.assertFalse(self.calls)
        result = cycle.run(self.issue, approved='b'*64)
        self.assertTrue(result['expected_output_matched'])
        self.assertEqual(self.calls, cycle.actions)
        self.assertEqual(self.calls.count('tools_session'), 2)
        self.assertEqual(self.issue.call_count, 7)
        self.assertEqual(self.power, 'off')

    def test_unexpected_output_preserves_guest_copy_and_stops(self):
        cycle = self.experiment()
        self.engine.job_result.return_value['report_sha256'] = 'd'*64
        with self.assertRaisesRegex(Denied, 'unexpected_report'):
            cycle.run(self.issue, approved='b'*64)
        self.assertEqual(self.calls[-1], 'workspace_batch')
        self.assertIn('output_mismatch', cycle.record.read_text().splitlines()[-1])
        self.assertEqual(self.power, 'running')
        with self.assertRaisesRegex(Denied, 'cycle_already_reserved'):
            cycle.run(self.issue, approved='b'*64)

    def test_logged_in_console_stops_before_data_transfer(self):
        cycle = self.experiment()
        self.console = 'locked'
        with self.assertRaisesRegex(Denied, 'console_not_idle'):
            cycle.run(self.issue, approved='b'*64)
        self.assertEqual(self.calls, ['desktop_start', 'tools_session'])

    def test_unlocked_console_requires_an_interactive_probe_before_any_upload(self):
        cycle = self.experiment(interactive=True)
        self.console = 'unlocked'
        result = cycle.run(self.issue,approved='b'*64)
        self.assertTrue(result['expected_output_matched'])
        self.assertEqual(self.calls,['desktop_start','tools_session','tools_inventory','tools_trial',
            'workspace_push','workspace_pull','workspace_run','tools_session','workspace_clear','desktop_shutdown'])
        self.engine.job_result.assert_called_with('test','workflow01-run')

    def test_interactive_never_downgrades_to_batch(self):
        cycle = self.experiment(interactive=True)
        with self.assertRaisesRegex(Denied,'console_not_unlocked'):
            cycle.run(self.issue,approved='b'*64)
        self.assertEqual(self.calls,['desktop_start','tools_session'])
        self.assertEqual(self.power,'running')

    def test_input_desktop_loss_blocks_upload(self):
        cycle = self.experiment(interactive=True)
        self.console = 'unlocked'
        self.fail_action = 'tools_trial'
        with self.assertRaisesRegex(Denied,'check_original_receipts'):
            cycle.run(self.issue,approved='b'*64)
        self.assertEqual(self.calls[-1],'tools_trial')
        self.assertNotIn('workspace_push',self.calls)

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

    def test_source_stop_reaches_destination_dispatch_guard(self):
        source_stop=self.engine.policy.root/'source.stop'
        self.cycle.linked_stops=(source_stop,)
        self.engine.dispatch_guard=None
        with self.cycle.dispatch_checks():
            self.engine.dispatch_guard()
            source_stop.touch()
            with self.assertRaisesRegex(Denied,'operator_stop'):
                self.engine.dispatch_guard()
        self.assertIsNone(self.engine.dispatch_guard)
        with self.assertRaisesRegex(Denied,'operator_stop'):
            self.cycle.run(self.issue)
        self.assertFalse(self.cycle.stop.exists())
        self.engine.call.assert_not_called()
        self.issue.assert_not_called()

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

    def test_late_console_handshake_cannot_extend_deadline(self):
        self.power='running';self.cycle.console=Mock();clock=[0]
        hint=Mock(side_effect=lambda *_:'handshake_seen' if clock[0]>=90 else 'unknown')
        def advance(seconds):clock[0]+=seconds
        with patch.dict(Cycle.wait_ready.__globals__,recent_tools=hint,log_identity=Mock(return_value=2)), \
                patch('time.sleep',side_effect=advance),patch('time.monotonic',side_effect=lambda:clock[0]):
            with self.assertRaisesRegex(Denied,'no_fresh_handshake'):self.cycle.wait_ready(1,0)
        self.assertEqual(clock[0],120)
        self.cycle.console.assert_not_called();self.engine.call.assert_not_called()

    def test_console_settles_after_last_handshake_loss_without_issuing(self):
        self.power='running';self.cycle.console=Mock();clock=[0]
        hint=Mock(side_effect=lambda *_:'unknown' if clock[0]==10 else 'handshake_seen')
        def advance(seconds):clock[0]+=seconds
        with patch.dict(Cycle.wait_ready.__globals__,recent_tools=hint,log_identity=Mock(return_value=2)), \
                patch('time.sleep',side_effect=advance),patch('time.monotonic',side_effect=lambda:clock[0]):
            self.cycle.wait_ready(1,0)
        self.assertEqual(clock[0],56)
        self.cycle.console.assert_not_called();self.engine.call.assert_not_called()

    def test_require_rotated_log_and_six_consecutive_samples(self):
        self.power = 'running'
        hint = Mock(side_effect=['handshake_seen','unknown']+['handshake_seen']*6)
        with patch.dict(Cycle.wait_ready.__globals__,recent_tools=hint,log_identity=Mock(side_effect=[1]+[2]*8)), \
                patch('time.sleep'):
            self.cycle.wait_ready(1, 0)
        self.assertEqual(hint.call_count,8)
