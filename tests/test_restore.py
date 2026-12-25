import json
import runpy
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from vmhand.engine import Engine, binding
from vmhand.policy import Denied


module = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/restore.py'))
restore = module['restore']
validate = module['validate']


class RecoveryTests(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.engine = Mock()
        self.engine.paths.return_value = self.root/'test.review01.jsonl', self.root/'test.hold'
        self.engine.restore_review.return_value = {'anchor_id':3, 'safety_id':4}
        self.engine.backend.node = 2
        self.engine.backend.guard.side_effect = [self.state(4), self.state(3), self.state(3)]
        self.invoke = Mock()
        self.enterContext(patch.dict(restore.__globals__, invoke=self.invoke, binding=lambda *a:'fixture'))
        self.evidence = self.enterContext(patch('vmhand.recovery.evidence', side_effect=[(3,4),(4,4),(3,3),(4,3)]))

    def state(self, current):
        return ('tree', [b'a',b'b',b'c',b'd'], current, {1:0,2:1,3:2,4:3})

    def run_once(self, collected=True, disposable=True):
        return restore(self.engine,'test','review01','anchor01','safety01',collected=collected,disposable=disposable)

    def test_one_child_and_unchanged_safety(self):
        result = self.run_once()
        self.assertEqual(result['stage'],'cold_verified')
        self.assertEqual(result['guest'],'not_tested')
        self.assertEqual(self.evidence.call_count,4)
        self.assertFalse((self.root/'test.hold').exists())
        with self.assertRaises(Denied):
            self.run_once()
        self.invoke.assert_called_once()

    def test_lost_reply_holds_without_second_restore(self):
        self.invoke.side_effect = Denied('operator_pending')
        for _ in range(2):
            with self.assertRaises(Denied):
                self.run_once()
        self.invoke.assert_called_once()
        self.assertTrue((self.root/'test.hold').exists())
        log = (self.root/'test.review01.recovery').read_text().splitlines()
        self.assertEqual([json.loads(row)['stage'] for row in log], ['reserved','dispatched','unconfirmed'])

    def test_same_id_is_reserved_and_recoverable_read_only(self):
        target = self.engine.policy.target.return_value
        target.name = 'test'
        target.vmx = self.root/'test.vmx'
        self.engine.policy.state = self.root
        with patch.dict(restore.__globals__,binding=binding):
            self.run_once()
        engine = Engine(self.engine.policy)
        row = engine.call('receipt',vm='test',request_id='review01')
        self.assertEqual(row['stage'],'cold_verified')
        self.assertEqual(row['guest'],'not_tested')
        self.assertEqual(engine.call('apply',vm='test',action='start',request_id='review01')['reason'], 'request_conflict')
        path = self.root/'test.review01.recovery'
        path.write_bytes(path.read_bytes().replace(b'anchor01',b'anchor02'))
        self.assertEqual(engine.call('receipt',vm='test',request_id='review01')['reason'], 'receipt_mismatch')

    def test_wrong_current_after_restore_is_not_success(self):
        self.engine.backend.guard.side_effect = [self.state(4), self.state(4)]
        with self.assertRaisesRegex(Denied,'restored_tree_mismatch'):
            self.run_once()
        self.assertTrue((self.root/'test.hold').exists())

    def test_cannot_infer_permission_or_target(self):
        for collected, disposable in [(True,False),(False,True),(1,True)]:
            with self.assertRaises(Denied):
                self.run_once(collected,disposable)
        self.engine.restore_review.assert_not_called()
        for anchor,safety,protected in [(2,4,1),(3,4,3),(3,4,4),(3,4,9),(2,3,1)]:
            with self.assertRaises(Denied):
                validate(self.state(4),anchor,safety,protected)
        self.invoke.assert_not_called()
