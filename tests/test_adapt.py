import hashlib
import io
from pathlib import Path
import runpy
from unittest import TestCase
from unittest.mock import Mock
from zipfile import ZipFile

from test_vmhand import fixture
from vmhand import controls,workspace
from vmhand.engine import Engine
from vmhand.policy import Denied,load

adapt=runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/adapt.py'))


class AdaptTests(TestCase):
    def setUp(self):
        cfg=self.enterContext(fixture(False))
        cfg.write_text(cfg.read_text(encoding='utf8').replace('[hashes]', '[hashes]\nvmx="'+'a'*64+'"')+
                       'pipe="'+'a'*32+'"\nexperiment="fieldnext"\n',encoding='utf8')
        self.e=e=Engine(load(cfg))
        root=cfg.parent/'package';root.mkdir()
        (root/'Experiment.exe').write_bytes(b'collector')
        (root/'Target.exe').write_bytes(b'target')
        (root/'approved.sha256').write_bytes(hashlib.sha256(b'target').hexdigest().encode())
        self.runner=cfg.parent/'runner.exe';self.runner.write_bytes(b'runner')
        stage=workspace.stage(e,'lab','source001',root)
        rows=[dict(index=i,role=r,parent=0,enabled=True,duplicate=False,control_id=i) for i,r in enumerate(['label','edit'],1)]
        self.status=dict(controls=rows,contract=controls.CONTRACT,execution='interactive',report_sha256='a'*64)
        e.experiment_report=Mock(return_value=dict(experiment=self.status,summary_sha256='b'*64,
                                                   archive_sha256=stage['sha256'],review_required=False))
        e.apply=Mock(side_effect=AssertionError)
        self.profile=cfg.parent/'test.profile'
        self.profile.write_bytes(b'profile')
        self.record=adapt['contract'](e,'lab','source001','fieldnext','Text',self.runner,'test',None,self.profile)
        adapt['precommit'](e,self.record,self.record['contract_sha256'])
        e.experiment_report.assert_not_called()

    def prepare(self,label='Text',goal='test',consent=None):
        return adapt['prepare'](self.e,'lab','source001','fieldnext',label,self.runner,goal,consent)

    def test_in_memory_preview_then_exact_once(self):
        before=set(self.e.policy.state.iterdir())
        info,blob,total=self.prepare()
        self.assertEqual(before,set(self.e.policy.state.iterdir()))
        with ZipFile(io.BytesIO(blob)) as z:
            self.assertEqual(z.read('Experiment.exe'),b'runner')
            self.assertEqual(z.read('Target.exe'),b'target')
            self.assertEqual(z.read('surface.tsv').splitlines()[1],b'probe-field\tText\tVMHand-aaaaaaaaaaaa')
        approve=info['approval_sha256']
        for other in (self.prepare('Other'),self.prepare(goal='other'),self.prepare(consent='c'*64)):
            with self.assertRaisesRegex(Denied,'approval_mismatch'):
                adapt['stage'](self.e,other,approve,self.record)
        adapt['stage'](self.e,self.prepare(),approve,self.record)
        with self.assertRaisesRegex(Denied,'workspace_conflict'):
            adapt['stage'](self.e,self.prepare(),approve,self.record)
        self.e.apply.assert_not_called()

    def test_preapproval_before_discovery_and_profile_drift(self):
        derive=adapt['derive']
        args=(self.e,self.record,self.record['contract_sha256'],self.runner,'test',self.profile)
        self.assertEqual(derive(*args),self.prepare())
        self.profile.write_bytes(b'changed')
        self.e.experiment_report.reset_mock()
        with self.assertRaisesRegex(Denied,'approval_mismatch'):
            derive(*args)
        self.e.experiment_report.assert_not_called()

    def test_partial_reservation_and_stale_discovery(self):
        prepared=self.prepare()
        approval=prepared[0]['approval_sha256']
        self.e.experiment_report.return_value['summary_sha256']='c'*64
        with self.assertRaisesRegex(Denied,'ledger_changed'):
            adapt['stage'](self.e,prepared,approval,self.record)
        self.e.experiment_report.return_value['summary_sha256']='b'*64
        marker=workspace.paths(self.e.policy,self.e.policy.target('lab'),'fieldnext')[0].with_suffix('.adapt')
        marker.write_bytes(b'incomplete')
        with self.assertRaisesRegex(Denied,'workspace_conflict'):
            adapt['stage'](self.e,prepared,approval,self.record)
        self.assertEqual(marker.read_bytes(),b'incomplete')

    def test_no_backdating_and_no_partial_authorization(self):
        with self.assertRaisesRegex(Denied,'workspace_conflict'):
            adapt['precommit'](self.e,self.record,self.record['contract_sha256'])
        marker=adapt['permit_path'](self.e,self.record)
        marker.with_suffix('.ready').write_bytes(b'truncated')
        with self.assertRaisesRegex(Denied,'precommit_required'):
            adapt['derive'](self.e,self.record,self.record['contract_sha256'],self.runner,'test',self.profile)
        self.e.experiment_report.assert_not_called()
        self.e.paths('lab','source001-boot')[0].touch()
        with self.assertRaisesRegex(Denied,'workspace_conflict'):
            adapt['check_fresh'](self.e,'lab','source001')

    def test_ambiguous_or_changed(self):
        approval=self.prepare()[0]['approval_sha256']
        self.runner.write_bytes(b'changed')
        with self.assertRaisesRegex(Denied,'approval_mismatch'):
            adapt['stage'](self.e,self.prepare(),approval,self.record)
        self.status['controls']*=2
        with self.assertRaisesRegex(Denied,'selection_not_unique'):
            self.prepare()
