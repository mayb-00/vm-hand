from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from vmhand.policy import Denied

api = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/finish.py'))


class FinishTests(TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = root
        target = SimpleNamespace(actions=('checkpoint',), vmx=root/'test.vmx')
        self.engine = e = Mock()
        e.policy.target.return_value = target
        e.policy.targets = {'lab':target}
        e.paths.side_effect = lambda vm, key: (root/(key+'.jsonl'), root/'lab.hold')
        e.backend.vault = root
        e.backend.node = 2
        e.backend.vmrun.return_value = b'Total running VMs: 0'
        e.receipt.return_value = dict(stage='verified',scope='bound',action='checkpoint')
        e.baseline_check.return_value = {'current':True}
        self.status = dict(status='verified',expected_output_matched=True,recorded_final_power='off',
                           stop_requested=False, report_sha256='a'*64)
        e.experiment_status.return_value = self.status
        self.links = {1:0,2:1,3:2,4:3}
        for i in self.links:
            (root/f'{i}.vmsn').write_bytes(b'snapshot')
        self.current = 3
        e.backend.guard.side_effect = lambda _: ('tree',[],self.current,self.links.copy())
        self.enterContext(patch('vmhand.recovery.evidence',return_value=(3,3,self.links)))
        def save(*args, **kwargs):
            self.current=5
            self.links[5]=3
            (root/'5.vmsn').write_bytes(b'rescue')
            return dict(ok=True,stage='verified',held=False,scope='bound')
        e.call.side_effect = save
        def restore(*args, **kwargs):
            kwargs['protect']()
            self.current=3
            kwargs['protect']()
            return dict(ok=True,stage='cold_verified',current=3,safety=5,guest='not_tested')
        self.restore = Mock(side_effect=restore)
        self.enterContext(patch.dict(api['adapter'],restore=self.restore))
        self.job = api['Finish'](e,'lab','project01','anchor01')

    def test_separate_approval_preserves_siblings_and_success_is_cold_only(self):
        self.assertFalse(self.job.preview()[0]['dispatched'])
        self.engine.call.assert_not_called()
        import json
        def mint(size):
            self.restore.assert_called_once()
            self.assertEqual(self.current,3)
            self.assertEqual(size,32)
            return 'd'*64
        with patch.object(api['secrets'],'token_hex',side_effect=mint):
            result=self.job.run('a'*64,True)
        rows=[json.loads(row) for row in self.job.record.read_bytes().splitlines()]
        self.assertEqual([row.get('challenge') for row in rows],[None,None,'d'*64])
        self.assertEqual(result['snapshots_preserved'],5)
        self.assertEqual(result['guest'],'not_tested')
        self.assertTrue((self.root/'4.vmsn').exists())
        with self.assertRaises(Denied):
            self.job.run('a'*64,True)
        self.restore.assert_called_once()

    def test_bad_report_or_no_consent_never_creates_checkpoint(self):
        for digest, flag in [('a'*64,False),('b'*64,True),(None,True)]:
            with self.assertRaises(Denied):
                self.job.run(digest,flag)
        self.engine.call.assert_not_called()
        self.restore.assert_not_called()

    def test_old_sibling_changed_after_save_blocks_revert(self):
        save=self.engine.call.side_effect
        def change(*args,**kwargs):
            reply=save(*args,**kwargs)
            (self.root/'4.vmsn').write_bytes(b'drift')
            return reply
        self.engine.call.side_effect = change
        with self.assertRaisesRegex(Denied,'rescue_mismatch'):
            self.job.run('a'*64,True)
        self.restore.assert_not_called()

    def test_recheck_collection_after_rescue(self):
        self.engine.experiment_status.side_effect=[self.status,self.status,dict(self.status,report_sha256='c'*64)]
        with self.assertRaisesRegex(Denied,'review_result'):
            self.job.run('a'*64,True)
        self.restore.assert_not_called()
