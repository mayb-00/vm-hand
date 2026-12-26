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
        self.source_goal='discover' if self._testMethodName.startswith('test_chain') else None
        self.checkbox=self._testMethodName.startswith('test_chain_checkbox')
        operation='disposable-checkbox' if self.checkbox else 'probe-field'
        grouped=self._testMethodName.startswith('test_chain_group')
        if grouped:operation='disposable-group-checkbox'
        label='Paper::Text' if grouped else 'Text'
        self.record=adapt['contract'](e,'lab','source001','fieldnext',label,self.runner,'test',None,self.profile,
                                      self.source_goal,operation=operation)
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

    def test_chain_verified_and_rejects_tampering(self):
        from vmhand import queue
        from unittest.mock import patch
        approved=self.record['contract_sha256']
        retired=queue.paths(self.e,'lab','source001')[4]
        before=dict(next_step='deliver',operator_retired=True,status='verified',report=self.e.experiment_report.return_value)
        with patch('vmhand.watch.Listener') as listener,patch('vmhand.mission.follow',return_value=before):
            retired.touch()
            self.assertEqual(adapt['await_source'](self.e,self.record,approved,'discover',10),'b'*64)
            prepared=adapt['derive'](self.e,self.record,approved,self.runner,'test',self.profile,'discover')
            adapt['stage'](self.e,prepared,prepared[0]['approval_sha256'],self.record)
        after=dict(next_step='deliver',mode='interactive',report=dict(archive_sha256=prepared[0]['archive_sha256'],
                   summary_sha256='d'*64,experiment=dict(report_sha256=prepared[0]['expected_report_sha256'])))
        args=('lab','fieldnext','test','discover',approved)
        with patch('vmhand.mission.follow',side_effect=[before,after]*3):
            result=self.e.verify_adaptation(*args)
            self.assertEqual(result['target_sha256'],self.record['target_sha256'])
            path=workspace.paths(self.e.policy,self.e.policy.target('lab'),'fieldnext')[0]
            path.with_suffix('.adapt').write_bytes(b'invalid')
            with self.assertRaisesRegex(Denied,'adaptation_mismatch'):
                self.e.verify_adaptation(*args)
        self.e.apply.assert_not_called()

    def test_chain_checkbox_separate_authority_and_four_file_proof(self):
        from vmhand import queue
        from unittest.mock import patch
        record=self.record
        self.assertEqual(record['transition'],'off-on-off')
        self.assertIs(record['disposable_target'],True)
        approved=record['contract_sha256']
        self.assertNotEqual(adapt['contract'](self.e,'lab','source001','fieldnext','Text',self.runner,'test',
                                              None,self.profile,'discover')['contract_sha256'],approved)
        before=dict(next_step='deliver',operator_retired=True,status='verified',report=self.e.experiment_report.return_value)
        with patch('vmhand.watch.Listener'),patch('vmhand.mission.follow',return_value=before):
            with self.assertRaisesRegex(Denied,'source_not_verified'):
                adapt['confirm_source'](self.e,record,'discover')
            self.status.pop('controls')
            self.status.update(contract=controls.AUTOMATION,automation=controls.decode_uia(
                b'VHU1\n0 -1 50032 1 0 0 0 0\n1 0 50002 1 0 0 1 0\n'))
            queue.paths(self.e,'lab','source001')[4].touch()
            adapt['await_source'](self.e,record,approved,'discover',10)
            args=(self.e,record,approved,self.runner,'test',self.profile,'discover')
            info,blob,total=adapt['derive'](*args)
            self.assertEqual(adapt['derive'](*args),(info,blob,total))
            with ZipFile(io.BytesIO(blob)) as z:
                self.assertEqual(z.namelist(),['Experiment.exe','Target.exe','approved.sha256','checkbox.tsv'])
                self.assertEqual(z.read('approved.sha256'),record['target_sha256'].encode())
                self.assertEqual(z.read('checkbox.tsv').split(b'\t')[3:],[b'1',b'Text\n'])
            with self.assertRaisesRegex(Denied,'approval_mismatch'):
                adapt['stage'](self.e,(info,blob,total+1),info['approval_sha256'],record)
            adapt['stage'](self.e,(info,blob,total),info['approval_sha256'],record)
        self.assertEqual(workspace.verify(self.e.policy,self.e.policy.target('lab'),'fieldnext')[0]['files'],4)
        after=dict(next_step='deliver',mode='interactive',report=dict(archive_sha256=info['archive_sha256'],
                   summary_sha256='d'*64,experiment=dict(report_sha256=info['expected_report_sha256'])))
        with patch('vmhand.mission.follow',side_effect=[before,after]*3):
            result=self.e.verify_adaptation('lab','fieldnext','test','discover',approved)
            self.assertEqual(result['operation'],'checkbox_off_on_off')
            self.assertFalse(result['dispatched'])
            after['report']['experiment']['report_sha256']='0'*64
            with self.assertRaisesRegex(Denied,'report_mismatch'):
                self.e.verify_adaptation('lab','fieldnext','test','discover',approved)
        self.e.apply.assert_not_called()

    def test_chain_group_semantic_substitutions_rejected_even_with_resealed_derivation(self):
        from vmhand import queue,adaptation
        from unittest.mock import patch
        record=self.record
        approved=record['contract_sha256']
        self.status.pop('controls')
        self.status.update(contract=controls.AUTOMATION,automation=controls.decode_uia(
            b'VHU1\n0 -1 50032 1 0 0 0 0\n1 0 50026 1 0 0 0 0\n2 1 50002 1 0 0 1 0\n'
            b'3 0 50026 1 0 0 0 0\n4 3 50002 1 0 0 1 0\n'))
        before=dict(next_step='deliver',operator_retired=True,status='verified',report=self.e.experiment_report.return_value)
        with patch('vmhand.watch.Listener'),patch('vmhand.mission.follow',return_value=before):
            queue.paths(self.e,'lab','source001')[4].touch()
            adapt['await_source'](self.e,record,approved,'discover',10)
            info,blob,total=adapt['derive'](self.e,record,approved,self.runner,'test',self.profile,'discover')
            self.assertEqual(info['candidate_pairs'],[[1,2],[3,4]])
            paths=workspace.paths(self.e.policy,self.e.policy.target('lab'),'fieldnext')
            for change in ('label','order','Experiment.exe','selector','projection'):
                altered=dict(info);payload=blob
                if change=='label':altered['label']='Draft::Text'
                elif change=='order':altered['candidate_pairs']=info['candidate_pairs'][::-1]
                else:
                    stream=io.BytesIO()
                    with ZipFile(io.BytesIO(blob)) as src,ZipFile(stream,'w') as out:
                        for name in src.namelist():
                            data=src.read(name)
                            if name==change:data=b'X'*len(data)
                            if name=='checkbox.tsv':
                                if change=='selector':data=data.replace(b'Paper',b'Draft')
                                if change=='projection':data=data.replace(b'a'*64,b'b'*64)
                            out.writestr(name,data)
                    payload=stream.getvalue();altered['archive_sha256']=adaptation.sha(payload)
                altered.pop('approval_sha256');seal=adaptation.sha(adaptation.canonical(altered))
                altered['approval_sha256']=seal
                with self.assertRaisesRegex(Denied,'approval_mismatch'):
                    adapt['stage'](self.e,(altered,payload,total),seal,record)
                self.assertFalse(any(p.exists() for p in (*paths,paths[0].with_suffix('.adapt'))))
            adapt['stage'](self.e,(info,blob,total),info['approval_sha256'],record)
        after=dict(next_step='deliver',mode='interactive',report=dict(archive_sha256=info['archive_sha256'],
                   summary_sha256='d'*64,experiment=dict(report_sha256=info['expected_report_sha256'])))
        with patch('vmhand.mission.follow',side_effect=[before,after]*2):
            result=self.e.verify_adaptation('lab','fieldnext','test','discover',approved)
            self.assertEqual(result['operation'],'group_checkbox_off_on_off')
        self.e.apply.assert_not_called()

    def test_chain_transient_read_failure_is_consumed(self):
        from unittest.mock import patch
        args=(self.e,self.record,self.record['contract_sha256'],'discover',10)
        with patch.dict(adapt['await_source'].__globals__,verify_precommit=Mock(side_effect=OSError)),self.assertRaises(OSError):
            adapt['await_source'](*args)
        with self.assertRaisesRegex(Denied,'continuation_consumed'):
            adapt['await_source'](*args)
        self.e.apply.assert_not_called()

    def test_chain_timeout_and_mismatch(self):
        from unittest.mock import patch
        approved=self.record['contract_sha256']
        with patch('vmhand.watch.Listener') as listener:
            with self.assertRaisesRegex(Denied,'invalid_continuation'):
                adapt['await_source'](self.e,self.record,approved,'other',10)
            listener.assert_not_called()
            listener.return_value.notified.return_value=False
            with self.assertRaisesRegex(Denied,'source_timeout'):
                adapt['await_source'](self.e,self.record,approved,'discover',10)
            with self.assertRaisesRegex(Denied,'continuation_consumed'):
                adapt['await_source'](self.e,self.record,approved,'discover',10)
            listener.assert_called_once()
        self.e.apply.assert_not_called()

    def test_chain_stop_before_retirement(self):
        from vmhand import queue
        from unittest.mock import patch
        queue.paths(self.e,'lab','source001')[2].touch()
        with patch('vmhand.watch.Listener') as watch,self.assertRaisesRegex(Denied,'continuation_stopped'):
            adapt['await_source'](self.e,self.record,self.record['contract_sha256'],'discover',30)
        watch.return_value.notified.assert_not_called()
        self.e.apply.assert_not_called()

    def test_ambiguous_or_changed(self):
        approval=self.prepare()[0]['approval_sha256']
        self.runner.write_bytes(b'changed')
        with self.assertRaisesRegex(Denied,'approval_mismatch'):
            adapt['stage'](self.e,self.prepare(),approval,self.record)
        self.status['controls']*=2
        with self.assertRaisesRegex(Denied,'selection_not_unique'):
            self.prepare()
