import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from unittest import TestCase
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from vmhand.engine import Engine, headroom
from vmhand.setup import create
from vmhand.policy import Denied, load, digest
from vmhand.workstation import Workstation, parse_list, parse_snapshots, recent_tools


@contextmanager
def fixture(allowed=True):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        for name in ('runtime', 'state', 'target'):
            (root / name).mkdir()
        exe = root / 'runtime/vmrun.exe'
        exe.write_bytes(b'synthetic-not-executable')
        (root / 'runtime/vmware.exe').write_bytes(exe.read_bytes())
        (root / 'target/demo.vmx').touch()
        cfg = root / 'policy.toml'
        acts = ['start', 'shutdown', 'checkpoint', 'suspend'] if allowed else []
        cfg.write_text(f'''workstation = "{root.as_posix()}/runtime"
state = "{root.as_posix()}/state"
[hashes]
vmrun = "{digest(exe)}"
vmware = "{digest(exe)}"
[vm.lab]
vmx = "{root.as_posix()}/target/demo.vmx"
actions = {json.dumps(acts)}
''', encoding='utf8')
        yield cfg


class Fake:
    def __init__(self):
        self.power = 'off'
        self.calls = []
        self.snaps = [b'private-name']
        self.memory = 9000

    def status(self, target):
        return dict(power=self.power, host_available_mib=self.memory)

    def tools(self, target):
        return 'running'

    def dispatch(self, target, action, token):
        self.calls.append(action)
        if action == 'checkpoint':
            self.snaps.append(('vmhand-' + token).encode())
            fields = {'snapshot.numSnapshots': len(self.snaps), 'snapshot.current': len(self.snaps)}
            for i, label in enumerate(self.snaps):
                fields[f'snapshot{i}.uid'] = i + 1
                fields[f'snapshot{i}.parent'] = i
                fields[f'snapshot{i}.displayName'] = label.decode()
                fields[f'snapshot{i}.filename'] = f'node{i}.vmsn'
                path = target.vmx.with_name(f'node{i}.vmsn')
                if not path.exists():
                    path.write_bytes(b'synthetic')
            target.vmx.with_suffix('.vmsd').write_bytes(''.join(f'{key} = "{v}"\n' for key, v in fields.items()).encode())
        else:
            self.power = {'start': 'running', 'resume': 'running', 'shutdown': 'off', 'suspend': 'suspended'}[action]

    def snapshots(self, target):
        return self.snaps.copy()

    def wait(self, target, goal, seconds):
        if goal != self.power:
            raise Denied('state_not_observed')
        return self.status(target)


class Operations(TestCase):
    def setUp(self):
        self.path = self.enterContext(fixture())
        self.policy = load(self.path)
        self.fake = Fake()
        self.engine = Engine(self.policy, self.fake)

    def apply(self, action='checkpoint', token='testcase01'):
        return self.engine.call('apply', vm='lab', action=action, request_id=token)

    def saved_fixture(self):
        self.fake.power = 'suspended'
        self.path.write_text(self.path.read_text(encoding='utf8').replace('["start"', '["resume", "start"'), encoding='utf8')
        self.policy = load(self.path)
        self.engine = Engine(self.policy, self.fake)
        vmx = self.policy.target('lab').vmx
        vmx.write_bytes(b'checkpoint.vmState = "saved.vmss"\n')
        for name in ('saved.vmss', 'saved.vmem'):
            (vmx.parent/name).write_bytes(b'synthetic')
        return vmx

    def test_stop_during_headroom_blocks_dispatch(self):
        def guard():
            raise Denied('operator_stop')
        self.engine.dispatch_guard = guard
        with patch('vmhand.engine.headroom'):
            result = self.apply('start')
        self.assertEqual(result['stage'], 'blocked')
        self.assertEqual(result['reason'], 'operator_stop')
        self.assertFalse(self.fake.calls)

    def test_goal_binding_and_disconnect_observation(self):
        from vmhand import queue,mission
        import time
        with fixture(False) as config,patch('vmhand.workspace.verify',return_value=({},'b'*64)) as verify:
            config.write_text(config.read_text(encoding='utf8')+'experiment = "mission01"\n', encoding='utf8')
            e=Engine(load(config),self.fake)
            key='mission01';goal='验证合成工作包，回收结果后正常关机。'
            args=dict(vm='lab',experiment_id=key)
            invitation,start,stop,cycle,retired,hold=queue.paths(e,'lab',key)
            raw=mission.offer(e.policy.target('lab'),key,'a'*32,int(time.time())+120,mission.fingerprint(goal),
                              'b'*64,'dedicated','c'*64)
            queue.write(invitation,raw)
            self.assertNotIn(goal.encode(),raw)
            self.assertEqual(e.guide('lab','experiment')['reason'],'exact_goal_required')
            self.assertEqual(e.call('run_experiment',**args)['reason'],'goal_required')
            self.assertEqual(e.call('pursue_goal',**args,goal=goal+'!')['reason'],'goal_mismatch')
            self.assertEqual(e.call('follow_goal',**args,goal=goal)['status'],'available')
            self.assertFalse(start.exists())
            verify.return_value=({},'a'*64)
            self.assertEqual(e.call('pursue_goal',**args,goal=goal)['reason'],'workspace_mismatch')
            verify.return_value=({},'b'*64)
            prior=e.paths('lab',key+'-boot')[0];prior.touch()
            self.assertEqual(e.call('pursue_goal',**args,goal=goal)['reason'],'prior_receipt')
            self.assertFalse(start.exists());prior.unlink()
            self.assertEqual(e.call('pursue_goal',**args,goal=goal)['status'],'requested')
            self.assertEqual(start.read_bytes(),raw)
            with patch('vmhand.queue.write',side_effect=AssertionError('second submission')):
                for method in ['pursue_goal','follow_goal']:
                    self.assertEqual(e.call(method,**args,goal=goal)['next_step'],'wait_experiment')
            self.assertFalse(cycle.exists());self.assertFalse(hold.exists())
            self.assertEqual(e.call('stop_experiment',**args)['status'],'stop_requested')
            self.assertEqual(e.call('follow_goal',**args,goal=goal)['next_step'],'review')
            queue.write(retired,raw)
            self.assertTrue(e.call('follow_goal',**args,goal=goal)['operator_retired'])
            self.assertFalse(self.fake.calls)

    def test_single_offer_no_issuer_or_model_paths(self):
        import time
        from vmhand import queue
        with fixture(False) as config:
            config.write_text(config.read_text(encoding='utf8')+'experiment = "review01"\n', encoding='utf8')
            e = Engine(load(config), self.fake)
            invitation, start, stop, cycle, retired, _ = queue.paths(e, 'lab', 'review01')
            def act(tool, key='review01'):
                return e.call(tool, vm='lab', experiment_id=key)
            self.assertFalse(act('run_experiment')['ok'])
            data = queue.offer(e.policy.target('lab'), 'review01', 'c'*32, int(time.time())+120)
            queue.write(invitation, data)
            self.assertEqual(act('experiment_status')['status'], 'available')
            self.assertEqual(e.guide('lab', 'experiment')['reason'], 'invitation_available')
            self.assertFalse(act('run_experiment','review02')['ok'])
            self.assertEqual(act('run_experiment')['status'], 'requested')
            self.assertEqual(start.read_bytes(), data)
            self.assertEqual(act('run_experiment')['status'], 'requested')
            self.assertEqual(e.guide('lab','experiment')['reason'], 'observe_without_resubmitting')
            self.assertEqual(act('stop_experiment')['status'], 'stop_requested')
            self.assertIsNone(e.guide('lab','experiment')['next_call'])
            self.assertFalse(act('run_experiment')['ok'])
            self.assertTrue(stop.is_file())
            self.assertFalse(cycle.exists())
            queue.write(retired, data)
            self.assertFalse(act('stop_experiment')['ok'])
            self.assertFalse(self.fake.calls)

    def test_resume_not_start(self):
        self.assertEqual(self.apply('resume')['reason'], 'not_allowed')
        self.saved_fixture()
        self.assertEqual(self.apply('start')['reason'], 'wrong_power_state')
        with patch('vmhand.engine.headroom') as window:
            self.assertTrue(self.apply('resume')['ok'])
            window.assert_called_once_with(8192)
        self.assertTrue(self.apply('resume')['prior'])
        self.assertEqual(self.fake.calls, ['resume'])

    def test_passive_cold_recovery_keeps_original_request_and_guard(self):
        from dataclasses import replace
        target=replace(self.policy.target('lab'),actions=('desktop_start',),pipe='a'*32)
        e=self.engine=Engine(replace(self.policy,targets={'lab':target}),self.fake)
        e.cold_memory_wait=300
        for index,mode in enumerate(('wrong_window','stop','power','deadline','late','gap','revoke','final_loss','recover')):
            clock=[0];checks=[];key='coldcase0'+str(index)
            self.fake.power='off'
            def guard():
                if mode=='stop' and clock[0]>=121:raise Denied('operator_stop')
                if mode=='revoke' and len(checks)>=4:raise Denied('operator_stop')
            def gui(vm,*,execute,resume):
                self.assertFalse(execute or resume);checks.append(clock[0])
                if clock[0]==120 or (mode=='deadline' and clock[0]):
                    raise Denied('window_changed' if mode=='wrong_window' else 'needs_workstation_foreground')
                if mode=='power' and clock[0]:self.fake.power='running'
                if mode=='final_loss' and len(checks)==4:raise Denied('needs_workstation_foreground')
                if mode=='late' and clock[0]==241:clock[0]+=2
                if mode=='gap' and clock[0]==241:clock[0]+=4
            def gate(floor,**kw):
                return headroom(floor,lambda:9000,lambda:clock[0],lambda t:clock.__setitem__(0,clock[0]+t),**kw)
            def dispatch(vm,action,token):
                self.assertEqual((mode,action,token),('recover','desktop_start',key))
                self.fake.power='running'
            e.dispatch_guard=guard
            e.cold_memory_wait=242 if mode=='late' else 300
            with patch.object(self.fake,'desktop_start',gui,create=True),patch('vmhand.engine.headroom',gate),\
                 patch.object(self.fake,'dispatch',side_effect=dispatch) as sent:
                result=self.apply('desktop_start',key)
                if mode=='recover':
                    self.assertEqual(result['stage'],'verified');self.assertEqual(checks,[0,120,241,241])
                    self.apply('desktop_start',key);sent.assert_called_once()
                else:
                    sent.assert_not_called();self.assertEqual(result['stage'],'blocked')
                    self.assertEqual(result['reason'],dict(wrong_window='window_changed',stop='operator_stop',
                        power='state_changed',deadline='memory_window_expired',late='memory_window_expired',
                        gap='sampling_gap',revoke='operator_stop',final_loss='needs_workstation_foreground')[mode])

    def test_lost_foreground_after_memory_window_blocks_before_dispatch(self):
        from dataclasses import replace
        from vmhand.policy import Denied
        target=replace(self.policy.target('lab'),actions=('desktop_start',),pipe='a'*32)
        self.engine=Engine(replace(self.policy,targets={'lab':target}),self.fake)
        with patch.object(self.fake,'desktop_start',create=True) as gui,patch('vmhand.engine.headroom') as gate:
            gate.side_effect=lambda _:setattr(gui,'side_effect',Denied('needs_workstation_foreground'))
            response=self.apply('desktop_start')
        self.assertEqual(response['reason'],'needs_workstation_foreground')
        self.assertEqual(response['stage'],'blocked')
        self.assertFalse(self.fake.calls)
        self.assertFalse(self.engine.inspect('lab')['held'])

    def test_desktop_resume_rejects_changed_saved_state(self):
        from dataclasses import replace
        vmx = self.saved_fixture()
        target = replace(self.policy.target('lab'), actions=('desktop_resume',), pipe='a'*32)
        self.engine = Engine(replace(self.policy, targets={'lab': target}), self.fake)
        with patch.object(self.fake, 'desktop_start', create=True) as gui:
            self.assertEqual(self.engine.guide('lab', 'running')['next_call']['arguments']['action'], 'desktop_resume')
            with patch('vmhand.engine.headroom', side_effect=lambda _: (vmx.parent/'saved.vmss').write_bytes(b'changed')):
                response = self.apply('desktop_resume')
            self.assertEqual(response['reason'], 'saved_state_changed')
            gui.assert_called_with(target, execute=False, resume=True)
            self.assertFalse(self.fake.calls)

    def test_resume_changed_during_gate(self):
        vmx = self.saved_fixture()
        with patch('vmhand.engine.headroom', side_effect=lambda _: (vmx.parent/'saved.vmem').write_bytes(b'changed')):
            response = self.apply('resume')
        self.assertEqual(response['reason'], 'saved_state_changed')
        self.assertEqual(response['stage'], 'blocked')
        self.assertFalse(self.fake.calls)

    def test_missing_ambiguous_and_foreign_save(self):
        vmx = self.saved_fixture()
        for contents in (b'other.vmss', b'../saved.vmss', b'', b'saved.vmss"\ncheckpoint.vmState="saved.vmss'):
            vmx.write_bytes(b'checkpoint.vmState = "'+contents+b'"')
            self.assertEqual(self.apply('resume')['reason'], 'invalid_saved_state')
        vmx.write_bytes(b'checkpoint.vmState="saved.vmss"')
        (vmx.parent/'extra.vmss').touch()
        self.assertEqual(self.apply('resume')['reason'], 'invalid_saved_state')
        self.fake.power = 'off'
        self.assertEqual(self.apply('start')['reason'], 'saved_state_present')
        self.assertFalse(self.fake.calls)

    def test_verified_checkpoint_duplicate_and_conflicting_intent(self):
        self.assertEqual(self.apply()['stage'], 'verified')
        self.assertTrue(self.apply()['prior'])
        self.assertEqual(self.apply('start')['reason'], 'request_conflict')
        self.assertEqual(self.fake.calls, ['checkpoint'])
        self.assertNotIn('private-name', json.dumps(self.engine.probe('lab')))

    def review(self, anchor='anchor001', safety='safety001'):
        return self.engine.call('restore_review', vm='lab', anchor=anchor, safety=safety)

    def anchors(self):
        for token in ('anchor001', 'safety001'):
            self.assertEqual(self.apply(token=token)['stage'], 'verified')

    def test_operator_baseline_has_no_restore_authority(self):
        from vmhand.baseline import record
        self.anchors()
        self.assertEqual(self.engine.call('baseline-record', vm='lab', node=3)['reason'], 'unknown_tool')
        self.assertEqual(self.engine.call('baseline_check', vm='lab', node=3)['reason'], 'baseline_missing')
        with self.assertRaisesRegex(Denied, 'baseline_not_current'):
            record(self.engine, 'lab', 2)
        self.fake.power = 'suspended'
        with self.assertRaisesRegex(Denied, 'idle_required'):
            record(self.engine, 'lab', 3)
        self.fake.power = 'off'
        self.assertFalse(record(self.engine, 'lab', 3)['restore_authorized'])
        with self.assertRaisesRegex(Denied, 'baseline_exists'):
            record(self.engine, 'lab', 3)
        self.assertEqual(self.apply(token='another01')['stage'], 'verified')
        result = self.engine.baseline_check('lab', 3)
        self.assertFalse(result['current'])
        self.assertEqual(result['parent'], 2)
        self.assertNotIn('private', json.dumps(result))
        self.policy.target('lab').vmx.with_name('node0.vmsn').write_bytes(b'changed-ancestor')
        self.assertEqual(self.engine.call('baseline_check', vm='lab', node=3)['reason'], 'baseline_changed')

    def test_baseline_rejects_label_drift_and_invalid_id(self):
        from vmhand.baseline import record
        self.anchors()
        record(self.engine, 'lab', 3)
        meta = self.policy.target('lab').vmx.with_suffix('.vmsd')
        meta.write_bytes(meta.read_bytes().replace(b'private-name', b'renamed'))
        self.assertEqual(self.engine.call('baseline_check', vm='lab', node=3)['reason'], 'baseline_changed')
        for node in (True, 0, -1, 2**32, '3'):
            self.assertEqual(self.engine.call('baseline_check', vm='lab', node=node)['reason'], 'invalid_baseline_id')

    def test_review_requires_two_verified_checkpoints_and_never_grants_restore(self):
        self.assertEqual(self.review()['reason'], 'no_receipt')
        self.anchors()
        result = self.review()
        self.assertEqual(result['status'], 'lineage_verified')
        self.assertFalse(result['restore_authorized'])
        self.assertEqual(result['results_collected'], 'not_verified')
        self.assertEqual(self.review('anchor001', 'anchor001')['reason'], 'distinct_checkpoints_required')
        self.assertEqual(self.review('safety001', 'anchor001')['reason'], 'safety_not_current')
        self.assertEqual(self.apply('restore')['reason'], 'unsupported')
        self.assertEqual(self.fake.calls, ['checkpoint', 'checkpoint'])

    def test_review_rejects_changed_identity_and_external_label(self):
        self.anchors()
        self.fake.snaps[1] = b'vmhand-foreign01'
        self.assertEqual(self.review()['reason'], 'checkpoint_ambiguous')
        self.fake.snaps[1] = b'vmhand-anchor001'
        self.policy.target('lab').vmx.with_name('node1.vmsn').write_bytes(b'replaced')
        self.assertEqual(self.review()['reason'], 'checkpoint_proof_changed')

    def test_anchor_not_reconstructed_after_loss(self):
        self.anchors()
        path = self.policy.state/'lab.anchor001.anchor'
        path.unlink()
        self.assertEqual(self.review()['reason'], 'checkpoint_proof_missing')
        self.assertFalse(path.exists())

    def test_running_or_suspended_blocks_review(self):
        self.anchors()
        for state in ('running', 'suspended', 'unknown'):
            self.fake.power = state
            self.assertEqual(self.review()['reason'], 'idle_required')

    def test_guide_exhaustive_never_dispatches(self):
        from vmhand.guide import GOALS
        for power in ('off', 'running', 'unknown', 'suspended'):
            self.fake.power = power
            for memory in (8000, 10000):
                self.fake.memory = memory
                for goal in GOALS:
                    response = self.engine.call('guide', vm='lab', goal=goal)
                    if goal == 'recover':
                        self.assertEqual(response['reason'], 'request_id_required')
                        continue
                    self.assertFalse(response['dispatched'])
                    call = response['next_call']
                    if power == 'unknown':
                        self.assertIsNone(call)
                    if call:
                        self.assertEqual(call['tool'], 'plan')
                        self.assertIn(call['arguments']['action'], self.policy.target('lab').actions)
        self.assertFalse(self.fake.calls)

    def test_guide_preserves_suspension_and_prior_intent(self):
        self.saved_fixture()
        self.assertEqual(self.engine.guide('lab', 'running')['next_call']['arguments']['action'], 'resume')
        self.assertEqual(self.engine.guide('lab', 'off')['reason'], 'preserve_saved_session')
        self.assertEqual(self.engine.guide('lab', 'recover', 'missing01')['status'], 'review')
        (self.policy.state/'lab.hold').touch()
        self.assertIsNone(self.engine.guide('lab', 'running')['next_call'])
        self.assertFalse(self.fake.calls)

    def test_guide_ambiguous_never_retries(self):
        with patch.object(self.fake, 'dispatch', side_effect=Denied('native_timeout')):
            result = self.apply()
        self.assertEqual(result['stage'], 'unconfirmed')
        advice = self.engine.guide('lab', 'recover', 'testcase01')
        self.assertIsNone(advice['next_call'])
        self.assertEqual(advice['reason'], 'do_not_repeat')
        self.assertEqual(advice['receipt']['stage'], 'unconfirmed')

    def test_sample_requires_pinned_source_outside_protected_roots(self):
        cfg = self.path.read_text(encoding='utf8').replace('[hashes]', '[hashes]\nvmx = "'+'d'*64+'"')
        cfg = cfg.split('actions =')[0] + 'pipe = "'+'b'*32+'"\nactions = ["file_sample"]\n'
        for folder in (self.policy.state, self.policy.root, self.policy.target('lab').vmx.parent):
            sample = folder/'VMHAND-SAMPLE.bin'
            sample.write_bytes(b'data')
            spec = f'[vm.lab.sample]\npath = "{sample.as_posix()}"\nsha256 = "{digest(sample)}"\n'
            for text in (cfg, cfg+spec, cfg.replace('file_sample','file_trial')+spec):
                self.path.write_text(text,encoding='utf8')
                with self.assertRaises(Denied):
                    load(self.path)

    def test_reconcile_is_local_and_never_dispatches(self):
        self.assertTrue(self.apply()['ok'])
        keys = ['testcase01']
        def review():
            return self.engine.call('reconcile',vm='lab',request_ids=keys)
        with patch.object(self.fake,'status',side_effect=AssertionError):
            self.assertEqual(review()['status'],'receipts_verified')
            self.assertEqual(review()['counts'],{'checkpoint':1})
            journal, hold = self.engine.paths('lab', keys[0])
            hold.touch()
            self.assertEqual(review()['status'],'review')
            hold.unlink()
            keys.append('missing01')
            self.assertEqual(review()['verified'],1)
            self.assertEqual(review()['status'],'review')
            journal.write_bytes(b'not-a-complete-record')
            self.assertEqual(review()['results'][0]['reason'],'incomplete_receipt')
            self.assertEqual(self.fake.calls,['checkpoint'])

    def test_reconcile_refuses_changing_rows_and_invalid_sets(self):
        for ids in ([], None, 'testcase01', ['testcase01']*2, [None], ['../private'],
                    ['validid%02d'%i for i in range(65)]):
            self.assertEqual(self.engine.call('reconcile',vm='lab',request_ids=ids)['reason'],'invalid_request_set')
        with patch.object(self.engine,'receipt',side_effect=[dict(stage='reserved'),dict(stage='dispatched')]):
            result = self.engine.call('reconcile',vm='lab',request_ids=['testcase01'])
            self.assertEqual(result['reason'],'ledger_changed')

    def test_journal_cannot_be_renamed_to_verify_another_id(self):
        self.assertEqual(self.apply()['scope'], 'bound')
        old, _ = self.engine.paths('lab', 'testcase01')
        new, _ = self.engine.paths('lab', 'testcase02')
        new.write_bytes(old.read_bytes())
        self.assertEqual(self.apply(token='testcase02')['reason'], 'receipt_mismatch')
        self.assertEqual(self.fake.calls, ['checkpoint'])

    def test_legacy_journal_and_duplicate_stage(self):
        path, _ = self.engine.paths('lab', 'testcase01')
        path.write_bytes(b'{"action":"checkpoint","stage":"reserved"}\n{"stage":"dispatched"}\n')
        self.assertEqual(self.engine.receipt('lab','testcase01')['scope'], 'legacy')
        with path.open('ab') as out:
            out.write(b'{"stage":"unconfirmed","stage":"verified"}\n')
        self.assertEqual(self.apply()['reason'], 'invalid_receipt')
        self.assertFalse(self.fake.calls)

    def test_only_allowlisted_aliases_actions_and_ids(self):
        for token in ['../notlocal', 'bad', 'testcase01\n', 'X' * 64, None, 3]:
            self.assertFalse(self.apply(token=token)['ok'])
        for action in ['delete', 'reset', 'hard', 'poweroff', 'unknown', 'start --shell']:
            self.assertFalse(self.apply(action)['ok'])
        self.assertEqual(self.engine.call('inspect', vm='../../path')['reason'], 'unknown_vm')
        self.assertEqual(self.fake.calls, [])

    def test_operator_bootstrap_exclusive_and_read_only(self):
        out = self.path.with_name('new.toml')
        with patch('vmhand.setup.verify_publisher') as verify:
            create(out, self.policy.root, self.policy.target('lab').vmx)
            self.assertEqual(verify.call_count, 2)
            self.assertEqual(load(out).target('lab').actions, ())
            original = out.read_bytes()
            with self.assertRaises(Denied):
                create(out, self.policy.root, self.policy.target('lab').vmx)
            self.assertEqual(out.read_bytes(), original)

    def test_operator_bootstrap_refuses_unknown_publisher(self):
        out = self.path.with_name('new.toml')
        with patch('vmhand.setup.verify_publisher', side_effect=Denied('publisher_not_verified')):
            with self.assertRaises(Denied):
                create(out, self.policy.root, self.policy.target('lab').vmx)
        self.assertFalse(out.exists())

    def test_new_config_read_only(self):
        with fixture(False) as cfg:
            e = Engine(load(cfg), self.fake)
            self.assertEqual(e.call('plan', vm='lab', action='start')['reason'], 'not_allowed')
            self.assertEqual(e.call('apply', vm='lab', action='start', request_id='testcase01')['reason'], 'not_allowed')

    def test_timeout_holds_even_after_reload(self):
        with patch.object(self.fake, 'wait', side_effect=Denied('native_timeout')):
            self.assertEqual(self.apply()['reason'], 'native_timeout')
        self.engine = Engine(load(self.path), self.fake)
        self.assertTrue(self.apply()['held'])
        self.assertEqual(self.apply()['stage'], 'unconfirmed')
        self.assertEqual(self.apply(token='testcase02')['reason'], 'operator_review_required')
        self.assertEqual(self.fake.calls, ['checkpoint'])

    def test_native_output_never_leaks(self):
        with patch.object(self.fake, 'dispatch', side_effect=OSError('private-data')):
            self.assertEqual(self.apply(), {'ok': False, 'reason': 'local_error'})
        for f in self.policy.state.iterdir():
            self.assertNotIn('private-data', f.read_text())

    def test_block_duplicate_checkpoint_before_dispatch(self):
        self.fake.snaps.append(b'vmhand-testcase01')
        self.assertEqual(self.apply()['reason'], 'checkpoint_exists')
        self.assertEqual(self.apply()['stage'], 'blocked')
        self.assertFalse(self.engine.inspect('lab')['held'])
        self.assertEqual(self.fake.calls, [])

    def test_concurrent_producers(self):
        ready, resume = threading.Event(), threading.Event()
        original = self.fake.dispatch

        def dispatch(*args):
            ready.set()
            self.assertTrue(resume.wait(5))
            original(*args)

        with patch.object(self.fake, 'dispatch', side_effect=dispatch), ThreadPoolExecutor(2) as pool:
            task = pool.submit(self.apply)
            try:
                self.assertTrue(ready.wait(4))
                self.assertEqual(self.apply()['stage'], 'dispatched')
                self.assertEqual(self.apply(token='testcase02')['reason'], 'operator_review_required')
            finally:
                resume.set()
            self.assertEqual(task.result()['stage'], 'verified')
        self.assertEqual(self.fake.calls, ['checkpoint'])

    def test_power_and_wrong_state(self):
        self.assertEqual(self.apply('shutdown')['reason'], 'wrong_power_state')
        with patch('vmhand.engine.headroom'):
            self.assertEqual(self.apply('start')['stage'], 'verified')
        self.assertEqual(self.apply('shutdown', 'testcase02')['stage'], 'verified')
        self.fake.power = 'running'
        self.assertEqual(self.apply('suspend', 'testcase03')['stage'], 'verified')
        self.assertEqual(self.apply('start', 'testcase04')['reason'], 'wrong_power_state')

    def test_mem_change_and_state_change_before_start(self):
        self.fake.memory = 8191
        self.assertEqual(self.apply('start')['reason'], 'low_memory')
        self.fake.memory = 8192
        with patch('vmhand.engine.headroom', side_effect=lambda m: setattr(self.fake, 'power', 'running')):
            self.assertEqual(self.apply('start')['reason'], 'state_changed')
        self.assertFalse(self.fake.calls)

    def test_revoke_policy_during_headroom(self):
        with patch('vmhand.engine.headroom', side_effect=lambda floor: self.path.write_text('# revoked')):
            result = self.apply('start')
        self.assertEqual(result['reason'], 'policy_changed')
        self.assertEqual(result['stage'], 'blocked')
        self.assertFalse(result['held'])
        self.assertFalse(self.apply('start')['ok'])
        self.assertFalse(self.fake.calls)

    def test_encrypted_snapshot_is_not_zero(self):
        with patch.object(self.fake, 'snapshots', side_effect=Denied('authentication_required')):
            self.assertEqual(self.engine.probe('lab')['snapshots'], 'authentication_required')
            self.assertEqual(self.apply()['reason'], 'authentication_required')
        self.assertFalse(self.fake.calls)

    def test_probe_explains_policy_and_catalog_conflict(self):
        with patch('vmhand.catalog.inspect', return_value={'status': 'metadata_only', 'count': 2}):
            status = self.engine.probe('lab')
            self.assertEqual(status['catalog'], {'status': 'inconsistent'})
            self.assertEqual(status['actions'], {'start': 'plan_first', 'suspend': 'wrong_power_state',
                                                'shutdown': 'wrong_power_state', 'checkpoint': 'check_catalog', 'resume': 'not_allowed'})
            self.assertEqual(self.apply()['reason'], 'check_catalog')
        self.assertFalse(self.fake.calls)

    def test_metadata_does_not_grant_provider_access(self):
        with patch('vmhand.catalog.inspect', return_value={'status': 'metadata_only', 'count': 1}), \
                patch.object(self.fake, 'snapshots', side_effect=Denied('authentication_required')):
            result = self.engine.probe('lab')
            self.assertEqual(result['catalog']['count'], 1)
            self.assertEqual(result['actions']['checkpoint'], 'authentication_required')
            self.assertEqual(result['actions']['start'], 'check_authentication')
            self.assertEqual(self.apply()['reason'], 'authentication_required')

    def test_tools_drop_before_shutdown(self):
        self.fake.power = 'running'
        with patch.object(self.fake, 'tools', side_effect=['running', 'unknown']):
            self.assertEqual(self.apply('shutdown')['reason'], 'tools_not_ready')
        self.assertFalse(self.fake.calls)

    def test_snapshot_requires_exact_set_on_readback(self):
        with patch.object(self.fake, 'snapshots', side_effect=[[], [], [b'vmhand-testcase01', b'other']]):
            result = self.apply()
        self.assertEqual(result['reason'], 'snapshot_not_verified')
        self.assertEqual(result['stage'], 'unconfirmed')
        self.assertTrue(result['held'])
        self.assertFalse(self.apply()['ok'])

    def test_changed_vendor_binary_stops_execution(self):
        self.policy.binary('vmrun').write_bytes(b'changed')
        with self.assertRaisesRegex(Denied, 'binary_changed'):
            self.policy.binary('vmrun')

    def test_native_command_shapes(self):
        client = Workstation(self.policy)
        vm = self.policy.target('lab')
        with patch('vmhand.workstation.run', return_value=b'') as call:
            client.dispatch(vm, 'shutdown', 'testcase01')
            self.assertEqual(call.call_args.args[1], ['-T', 'ws', 'stop', str(vm.vmx), 'soft'])
            client.dispatch(vm, 'suspend', 'testcase02')
            self.assertEqual(call.call_args.args[1][-1], 'soft')
            client.dispatch(vm, 'start', 'testcase03')
            self.assertEqual(call.call_args.args[1][-1], 'gui')
            client.dispatch(vm, 'checkpoint', 'testcase04')
            self.assertEqual(call.call_args.args[1][-1], 'vmhand-testcase04')

    def test_uncertain_state_is_not_off(self):
        backend = Workstation(self.policy)
        vm = self.policy.target('lab')
        with patch.object(backend, 'vmrun', return_value=b'Total running VMs: 0\n'), patch('vmhand.workstation.available_mib', return_value=9999):
            self.assertEqual(backend.status(vm)['power'], 'off')
            (vm.vmx.parent / 'disk.vmdk.lck').mkdir()
            self.assertEqual(backend.status(vm)['power'], 'unknown')

    def test_truncation_or_extra_record_is_not_a_success(self):
        self.apply()
        journal, _ = self.engine.paths('lab', 'testcase01')
        journal.write_bytes(journal.read_bytes()[:-1])
        self.assertEqual(self.apply()['reason'], 'incomplete_receipt')
        self.assertEqual(self.fake.calls, ['checkpoint'])


class Evidence(TestCase):
    def test_parse_native_lists(self):
        vm = Path.cwd() / 'test vm.vmx'
        self.assertTrue(parse_list(f'Total running VMs: 1\r\n{vm}\r\n'.encode(), vm))
        self.assertFalse(parse_list(b'Total running VMs: 0\n', vm))
        for raw in [b'', b'Total running VMs: 1\n', b'wrong header\n', b'\xff']:
            with self.assertRaises(Denied):
                parse_list(raw, vm)
        self.assertEqual(parse_snapshots(b'Total snapshots: 2\r\nA\r\nB\r\n'), [b'A', b'B'])
        with self.assertRaises(Denied):
            parse_snapshots(b'Total snapshots: 1\n')

    def test_tools_version_is_not_login(self):
        app, ver = b'TOOLS: appname toolbox\n', b'Tools Version 13354\n'
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / 'service.log'
            for raw in [ver, ver + app, app + ver + b'heartbeat timeout', app + ver + b'powering off']:
                log.write_bytes(raw)
                self.assertEqual(recent_tools(log, 0), 'unknown')
            log.write_bytes(app + ver)
            self.assertEqual(recent_tools(log, 0), 'handshake_seen')
            self.assertEqual(recent_tools(log, log.stat().st_mtime + 1), 'unknown')

    def test_cooperative_stop_interrupts_resource_sampling_without_shortening_success(self):
        calls = []
        def stop():
            if len(calls)==4:
                raise Denied('operator_stop')
        with self.assertRaisesRegex(Denied,'operator_stop'):
            headroom(8192,lambda:9000,iter(range(121)).__next__,calls.append,check=stop)
        self.assertEqual(len(calls),4)
        calls.clear()
        self.assertEqual(headroom(8192,lambda:9000,iter(range(121)).__next__,calls.append,check=lambda:None),9000)
        self.assertEqual(len(calls),120)

    def test_read_only_desktop_readiness(self):
        with fixture(False) as cfg:
            e=Engine(load(cfg));hold=e.policy.state/'lab.hold'
            with patch.object(e.backend,'desktop_start') as check:
                for reason in (None,'needs_workstation_foreground','active_vm_mismatch','foreground_changed','low_memory','boot_state_changed'):
                    check.side_effect=Denied(reason) if reason else None
                    row=e.desktop_readiness('lab')
                    check.assert_called_once_with(e.policy.target('lab'),execute=False,resume=False);check.reset_mock()
                    self.assertEqual(row['foreground_preflight'],reason is None)
                    self.assertEqual(row['reason'],reason)
                    self.assertFalse(row['boot_authorized'] or row['dispatched'] or hold.exists())
                check.side_effect=Denied('dialog_changed')
                with self.assertRaisesRegex(Denied,'dialog_changed'):e.desktop_readiness('lab')
                hold.parent.mkdir(exist_ok=True);check.side_effect=lambda *a,**k:hold.touch()
                with self.assertRaisesRegex(Denied,'held'):e.desktop_readiness('lab')
                check.reset_mock()
                with self.assertRaisesRegex(Denied,'held'):e.desktop_readiness('lab')
                check.assert_not_called()

    def test_read_only_memory_margin(self):
        with fixture(False) as cfg:
            e=Engine(load(cfg))
            for available,extra,margin in [(8191,0,-1),(8192,0,0),(8193,0,1),(8193,512,-511),(8704,512,0),(9216,512,512)]:
                with patch('vmhand.engine.available_mib',return_value=available):
                    row=e.memory_margin('lab',extra)
                    self.assertEqual(row['margin_mib'],margin)
                    self.assertEqual(row['below_budget'],int(margin<0))
                    self.assertEqual(row['below_floor'],int(available<8192))
                    self.assertFalse(row['boot_authorized'] or row['dispatched'])
                    self.assertTrue(row['fresh_window_required'])
            with patch('vmhand.engine.available_mib',side_effect=[9000,8000,9500]), patch('vmhand.engine.time.monotonic',side_effect=[0,1,2]), patch('vmhand.engine.time.sleep'):
                row=e.memory_margin('lab',10,2)
                self.assertEqual((row['samples'],row['below_floor'],row['margin_mib']),(3,1,-202))
            with patch('vmhand.engine.available_mib',return_value=9000), patch('vmhand.engine.time.monotonic',side_effect=[0,4]), patch('vmhand.engine.time.sleep'), self.assertRaisesRegex(Denied,'sampling_gap'):
                e.memory_margin('lab',0,2)
            for args in [(-1,0),(True,0),(0,121),(0,-1)]:
                with self.assertRaises(Denied):e.memory_margin('lab',*args)
            self.assertFalse(list(e.policy.state.iterdir()))

    def test_bounded_fresh_streak(self):
        values=[8400]*119+[8191]+[8510]*121
        def sample(cap):
            return headroom(8192,iter(values).__next__,iter(range(241)).__next__,lambda _:None,max_wait_s=cap)
        self.assertEqual(sample(240),8510)
        with self.assertRaisesRegex(Denied,'memory_window_expired'):sample(239)
        for invalid in (True,120,361):
            with self.assertRaisesRegex(Denied,'invalid_memory_wait'):sample(invalid)
        with self.assertRaisesRegex(Denied,'sampling_gap'):
            headroom(8192,lambda:8191,iter([0,4]).__next__,lambda _:None,max_wait_s=240)
        def stop():raise Denied('operator_stop')
        with self.assertRaisesRegex(Denied,'operator_stop'):
            headroom(8192,lambda:8191,check=stop,max_wait_s=240)

    def test_headroom(self):
        self.assertEqual(headroom(8192, lambda: 8192, iter(range(121)).__next__, lambda _: None), 8192)
        with self.assertRaisesRegex(Denied, 'sampling_gap'):
            headroom(8192, lambda: 9000, iter([0, 4]).__next__, lambda _: None)
        with self.assertRaisesRegex(Denied, 'low_memory'):
            headroom(8192, iter([8300, 8191]).__next__, iter(range(3)).__next__, lambda _: None)


class Transport(TestCase):
    def test_stdio_protocol_and_cli(self):
        async def check(cfg, actions):
            args = ['-m', 'vmhand', '--config', str(cfg)]
            params = StdioServerParameters(command=sys.executable, args=[*args, 'serve'])
            async with stdio_client(params) as streams, ClientSession(*streams) as session:
                await session.initialize()
                tools = (await session.list_tools()).tools
                self.assertEqual({t.name for t in tools}, {'inventory','guide','inspect','memory_margin','desktop_readiness','probe','wait','plan','receipt','reconcile','collect_results','experiment_report','installation_result','ui_map','probe_options','plan_field','plan_checkbox','plan_research','research_report','plan_study','study_result','plan_form','form_result','verify_restoration','follow_goal','verify_adaptation','deliver_goal','diagnose','wait_experiment','experiment_status','job_result','restore_review','baseline_check'} | ({'apply'} if actions else set()))
                result = await session.call_tool('inventory', {})
                self.assertFalse(result.isError)
                cli = subprocess.run([sys.executable, *args, 'inventory'], check=True, capture_output=True, timeout=15)
                self.assertEqual(result.structuredContent, json.loads(cli.stdout))
                self.assertNotIn(str(cfg.parent), result.content[0].text)
                guide = await session.call_tool('guide', {'vm':'lab', 'goal':'recover', 'request_id':'unknown01'})
                self.assertEqual(guide.structuredContent['status'], 'review')
                self.assertIsNone(guide.structuredContent['next_call'])
                status = await session.call_tool('experiment_status', {'vm':'lab','experiment_id':'unknown01'})
                self.assertEqual(status.structuredContent['reason'], 'no_experiment')
                audit = await session.call_tool('reconcile', {'vm':'lab', 'request_ids':['unknown01']})
                self.assertEqual(audit.structuredContent['status'], 'review')
                self.assertEqual(audit.structuredContent['results'][0]['reason'], 'no_receipt')
                answer = await session.call_tool('inspect', {'vm': 'missing'})
                self.assertEqual(answer.structuredContent['reason'], 'unknown_vm')

        for mode in (True, False):
            with fixture(mode) as cfg:
                asyncio.run(asyncio.wait_for(check(cfg, mode), timeout=35))
