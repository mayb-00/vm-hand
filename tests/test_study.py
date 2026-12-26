from dataclasses import replace
from pathlib import Path
import runpy
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from test_vmhand import fixture
from vmhand import adaptation, study, workspace
from vmhand.engine import Engine
from vmhand.policy import Denied, load


bridge=runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/study.py'))


class Studies(TestCase):
    def setUp(self):
        cfg=self.enterContext(fixture(False))
        root=cfg.parent
        template=cfg.read_text(encoding='utf8').replace('[hashes]','[hashes]\nvmx="'+'a'*64+'"')+'pipe="'+'a'*32+'"\n'
        configs=[]
        for suffix in ('view','test'):
            file=root/(suffix+'.toml')
            file.write_text(template+f'experiment="paired01-{suffix}"\n',encoding='utf8')
            configs.append(file)
        self.e=Engine(load(configs[1]))
        self.fields=('lab','paired01','验证公开复选框后还原。',adaptation.CHECKBOX,'Preview',adaptation.sha(b'app'))
        self.args=SimpleNamespace(vm='lab',study_id='paired01',discovery_config=configs[0],action_config=configs[1],
            goal_file=root/'goal.txt',profile=root/'profile',runner=root/'runner',cold_memory_wait=None,
            accept_auditable_hid_profile_sha256=None,dedicated_console=None,operation=self.fields[3],label='Preview',
            target_sha256=self.fields[-1],approve_study=None)
        self.args.goal_file.write_text(self.fields[2],encoding='utf8')
        self.args.profile.write_bytes(b'profile');self.args.runner.write_bytes(b'runner')
        folder=root/'input';folder.mkdir()
        for name,data in [('Target.exe',b'app'),('Experiment.exe',b'discover'),('approved.sha256',self.fields[-1].encode())]:
            (folder/name).write_bytes(data)
        self.args.reviewed_sha256=workspace.stage(self.e,'lab','paired01-view',folder)['sha256']

    def test_group_selector_is_explicit_and_binds_both_labels(self):
        def plan(label,operation=adaptation.GROUP):
            return study.plan(self.e,*self.fields[:3],operation,label,self.fields[-1])
        first=plan('纸张::预览')
        self.assertEqual(first['assertion'],'group_checkbox_off_on_off')
        self.assertEqual(first['discovery'],'windows-uia-v1')
        for other in (plan('布局::预览'),plan('纸张::缩放'),plan('纸张::预览',adaptation.CHECKBOX)):
            self.assertNotEqual(first['study_sha256'],other['study_sha256'])
        with self.assertRaises(Denied):plan('预览')

    def test_plan_is_pure_and_each_request_binds_all_intent(self):
        original=list(self.e.policy.state.iterdir())
        plan=study.plan(self.e,*self.fields)
        self.assertEqual(plan,study.plan(self.e,*self.fields))
        self.assertNotEqual(*plan['requests'])
        for index,value in [(1,'paired02'),(2,'different'),(3,adaptation.FIELD),(4,'Other'),(5,'b'*64)]:
            fields=list(self.fields);fields[index]=value
            other=study.plan(self.e,*fields)
            for a,b in zip(plan['requests'],other['requests']):self.assertNotEqual(a['goal'],b['goal'])
        for index,value in [(1,'x'*36),(2,'x'*512),(3,'invoke'),(4,'x\ny'),(5,'x'*64)]:
            fields=list(self.fields);fields[index]=value
            with self.assertRaises(Denied):study.plan(self.e,*fields)
        self.assertEqual(original,list(self.e.policy.state.iterdir()))
        self.assertFalse(plan['dispatched'])

    def test_result_binds_public_label_and_operation(self):
        record=dict(label='Preview',operation=adaptation.CHECKBOX,policy_sha256='c'*64)
        contract=adaptation.sha(adaptation.canonical(record))
        path=self.e.paths('lab','paired01-test')[0].with_suffix('.precommit')
        path.write_bytes(adaptation.canonical(dict(record,contract_sha256=contract))+b'\n')
        checksum=study.plan(self.e,*self.fields)['study_sha256']
        marker=path.with_suffix('.approval')
        material=study.envelope(checksum,contract,'d'*64,'c'*64,180)
        raw=adaptation.canonical(material)
        marker.write_bytes(raw+b'\n')
        approval=adaptation.sha(raw)
        evidence=dict(source='paired01-view',target_sha256=self.fields[-1],operation='checkbox_off_on_off')
        with patch('vmhand.adaptation.verify',return_value=evidence):
            result=study.result(self.e,*self.fields,approval)
            self.assertEqual(result['scope'],'reviewed_runner_report')
            self.assertEqual(result.pop('result_sha256'),adaptation.sha(adaptation.canonical(result)))
            with self.assertRaisesRegex(Denied,'approval_mismatch'):
                study.result(self.e,*self.fields[:4],'Wrong',self.fields[-1],approval)
            for data in (dict(material,cold_memory_wait=300),dict(material,source_policy_sha256='e'*64)):
                marker.write_bytes(adaptation.canonical(data)+b'\n')
                with self.assertRaisesRegex(Denied,'approval_mismatch'):
                    study.result(self.e,*self.fields,approval)
            with self.assertRaises(Denied):study.envelope(checksum,contract,'d'*64,'c'*64,True)

    def test_unsafe_to_unsafe_drift_never_seals_a_different_decision(self):
        self.check_refusal(drift=True)

    def test_layout_refusal_is_explicit_recomputed_and_never_invites_action(self):
        self.check_refusal(drift=False)

    def check_refusal(self,drift):
        from vmhand import queue,controls
        run=bridge['run'];real=bridge['component'];job=Mock()
        def factory(config,profile,*args,**kwargs):
            return SimpleNamespace(fingerprint=load(config).fingerprint,profile_hash=adaptation.sha(profile.read_bytes()),
                                   target=load(config).target)
        def parts(name):
            if name=='launch':return dict(scoped=factory)
            if name=='cycle':return dict(Cycle=Mock(return_value=job))
            if name=='issue':return dict(issue=Mock())
            return real(name)
        fields=(*self.fields[:3],adaptation.LAYOUT,'Paper::Preview',self.fields[-1])
        self.args.operation,self.args.label=fields[3:5]
        nodes=controls.decode_uia(b'VHU1\n0 -1 50032 1 0 0 0 0\n1 0 50002 1 0 0 1 0\n2 0 50002 1 0 0 1 0\n')
        proof=dict(review_required=False,summary_sha256='b'*64,archive_sha256=self.args.reviewed_sha256,
                   experiment=dict(contract=controls.AUTOMATION,execution='interactive',automation=nodes,report_sha256='d'*64))
        source=dict(next_step='deliver',status='verified',operator_retired=True,mode='interactive',report=proof)
        retired=queue.paths(self.e,'lab','paired01-view')[4]
        job.offer.side_effect=lambda *a,**kw:retired.touch()
        with patch.dict(run.__globals__,component=parts),patch('vmhand.watch.Listener'),\
                patch('vmhand.mission.follow',return_value=source),patch.object(Engine,'experiment_report',return_value=proof):
            preview=run(self.args)
            approval=self.args.approve_study=self.args.accept_equivalent_layouts=preview['approval_sha256']
            if drift:
                original=adaptation.recipe
                def changed(*args,**kwargs):
                    try:return original(*args,**kwargs)
                    except adaptation.NoSafeLayout:
                        del nodes[1:]
                        proof['experiment']['report_sha256']='e'*64
                        raise
                with patch.object(adaptation,'recipe',side_effect=changed),self.assertRaisesRegex(Denied,'ledger_changed'):
                    run(self.args)
                job.offer.assert_called_once()
                path=self.e.paths('lab','paired01-test')[0]
                self.assertFalse(any(path.with_suffix(ext).exists() for ext in ('.declined','.offer','.input.zip')))
                return
            answer=run(self.args)
            self.assertEqual(answer['status'],'partial')
            self.assertEqual(answer['reason'],'ambiguous_flat_layout')
            self.assertTrue(answer['review_required'])
            self.assertFalse(answer['action_dispatched'] or answer['retry_authorized'])
            job.offer.assert_called_once()
            path=self.e.paths('lab','paired01-test')[0]
            declined=path.with_suffix('.declined');raw=declined.read_bytes()
            self.assertFalse(path.with_suffix('.offer').exists() or path.with_suffix('.input.zip').exists())
            def verify():return study.result(self.e,*fields,approval)
            self.assertEqual(verify(),answer)
            with self.assertRaises(Denied):run(self.args)
            job.offer.assert_called_once()
            for name in ('paired01-test-boot.jsonl','paired01-test.input.adapt','paired01-test.offer',
                         'paired01-test.input.zip.part','paired01-view.stop'):
                conflict=path.parent/('lab.'+name);conflict.touch()
                with self.assertRaises(Denied):verify()
                conflict.unlink()
            nodes.pop()
            with self.assertRaisesRegex(Denied,'invalid_layout_decline'):verify()
            nodes.append(dict(nodes[1],index=2))
            declined.write_bytes(raw.replace(b'partial',b'success'))
            with self.assertRaises(Denied):verify()
            declined.unlink()
            with self.assertRaises((Denied,KeyError,FileNotFoundError)):verify()

    def test_no_offer_in_preview_no_retry_on_source_crash(self):
        run=bridge['run'];real=bridge['component'];job=Mock()
        def factory(config,profile,*args,**kwargs):
            return SimpleNamespace(fingerprint=load(config).fingerprint,profile_hash=adaptation.sha(profile.read_bytes()),
                                   target=load(config).target)
        def parts(name):
            if name=='launch':return dict(scoped=factory)
            if name=='cycle':return dict(Cycle=Mock(return_value=job))
            if name=='issue':return dict(issue=Mock())
            return real(name)
        with patch.dict(run.__globals__,component=parts),patch('vmhand.queue.signal') as signal:
            self.args.accept_public_field_review='a'*64
            with self.assertRaisesRegex(Denied,'unexpected_field_review'):run(self.args)
            self.args.accept_public_field_review=None
            old=run(self.args)
            self.args.approve_study=self.args.accept_public_field_review=old['approval_sha256']
            with self.assertRaisesRegex(Denied,'unexpected_field_review'):run(self.args)
            self.args.operation=adaptation.LAYOUT
            self.args.approve_study=self.args.accept_public_field_review=None
            self.args.label='Paper::Preview'
            layout=run(self.args)
            self.assertEqual(len(layout['contract']['approved_equivalents']),2)
            self.args.approve_study=layout['approval_sha256']
            for stale in (None,old['approval_sha256']):
                self.args.accept_equivalent_layouts=stale
                with self.assertRaisesRegex(Denied,'explicit_layout_review_required'):run(self.args)
            self.args.accept_equivalent_layouts=None
            self.args.label='Preview'
            self.args.operation=adaptation.ROUNDTRIP
            self.args.approve_study=self.args.accept_public_field_review=None
            review=run(self.args)
            self.assertEqual(review['contract']['required_review'],[
                'public_static_captions','safe_to_clear','input_notification_effects_reviewed',
                'no_automatic_external_effects','synthetic_may_remain_on_failure'])
            self.args.approve_study=review['approval_sha256']
            for stale in (None,old['approval_sha256']):
                self.args.accept_public_field_review=stale
                with self.assertRaisesRegex(Denied,'explicit_field_review_required'):run(self.args)
            self.args.accept_public_field_review=review['approval_sha256']
            job.offer.assert_not_called()
            self.args.approve_study=review['approval_sha256']
            self.args.cold_memory_wait=240
            with self.assertRaisesRegex(Denied,'approval_mismatch'):run(self.args)
            self.args.cold_memory_wait=None
            job.offer.side_effect=Denied('interrupted')
            with self.assertRaisesRegex(Denied,'interrupted'):run(self.args)
            with self.assertRaisesRegex(Denied,'workspace_conflict'):run(self.args)
            job.offer.assert_called_once();signal.assert_not_called()
            marker=self.e.paths('lab','paired01-test')[0].with_suffix('.approval')
            self.assertNotIn(self.fields[2].encode(),marker.read_bytes())
            stop=marker.with_suffix('.stop');stop.touch()
            with self.assertRaisesRegex(Denied,'operator_stop'):job.link_guard()
            stop.unlink()
            self.args.discovery_config.write_text('changed',encoding='utf8')
            with self.assertRaisesRegex(Denied,'policy_changed'):job.link_guard()

    def test_reject_different_vm_or_role(self):
        left=load(self.args.discovery_config);right=self.e.policy
        for candidate in (left,replace(left,targets={'lab':replace(left.target('lab'),pipe='f'*32)})):
            with self.assertRaisesRegex(Denied,'invitation_scope'):
                bridge['compatible'](candidate,right if candidate!=left else left,'lab','paired01-view','paired01-test')
