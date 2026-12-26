import json
import os
from unittest import TestCase
from unittest.mock import patch

from test_vmhand import fixture
from vmhand import adaptation, dossier, mission, queue
from vmhand.engine import Engine
from vmhand.policy import Denied, load


class Dossier(TestCase):
    def setUp(self):
        self.e=Engine(load(self.enterContext(fixture(False))))
        self.root=('lab','research01','检查应用并交付证据。')
        self.app=dict(kind='project',intent='Run a calculation',archive_sha256='a'*64,output_sha256='b'*64)
        self.ui=dict(kind='study',intent='Check preview',operation=adaptation.LAYOUT,label='Print::Preview',target_sha256='c'*64)
        self.tasks=json.dumps([self.app,self.ui])
        self.approvals=json.dumps({'research01-02':'e'*64})
        self.report=dict(status='verified',recorded_final_power='off',archive_sha256='a'*64,
                         output_sha256='b'*64,validation='expected_sha256')

    def cycles(self,*keys,tasks=None):
        stamp=1700000000
        goals={}
        for route in self.e.plan_research(*self.root,tasks or self.tasks)['routes']:
            if route['kind']=='study':
                for request in route['study']['requests']:goals[request['experiment_id']]=request['goal']
            else:goals[route['key']]=route['goal']
        for key in keys:
            raw=mission.offer(self.e.policy.target('lab'),key,'f'*32,1800000000,mission.fingerprint(goals[key]),'a'*64,'interactive','b'*64)
            invite,requested,_,_,retired,_=queue.paths(self.e,'lab',key)
            for file in (invite,requested,retired):
                stamp+=1;file.write_bytes(raw);os.utime(file,(stamp,stamp))

    def test_pure_plan_binds_order_goal_and_complete_task_set(self):
        state=self.e.policy.state;before=list(state.iterdir())
        result=self.e.plan_research(*self.root,self.tasks)
        self.assertEqual(self.e.plan_research(*self.root,json.dumps([self.app,self.ui],sort_keys=True)),result)
        for items in ([self.ui,self.app],[self.app,dict(self.ui,label='Paper::Preview')],[dict(self.app,output_sha256='f'*64),self.ui]):
            other=self.e.plan_research(*self.root,json.dumps(items))
            self.assertNotEqual(result['manifest_sha256'],other['manifest_sha256'])
            self.assertTrue(all(a['goal']!=b['goal'] for a,b in zip(result['routes'],other['routes'])))
        changed=self.e.plan_research(*self.root[:2],'Another task',self.tasks)
        self.assertNotEqual(result['routes'][1]['study']['requests'],changed['routes'][1]['study']['requests'])
        for invalid in ('[]','{}','[{"kind":"study","kind":"project"}]',json.dumps([self.app]*9),
                        json.dumps([dict(self.app,extra=True)]),json.dumps([dict(kind='restore_check',intent='check')])):
            with self.assertRaises(Denied):self.e.plan_research(*self.root,invalid)
        self.assertEqual(before,list(state.iterdir()))

    def test_partial_never_becomes_success_or_authority(self):
        self.cycles('research01-01','research01-02-view')
        partial=dict(status='partial',scope='discovery_only',action_dispatched=False,review_required=True)
        with patch('vmhand.handoff.deliver',return_value=self.report),patch('vmhand.study.result',return_value=partial):
            def verify():return self.e.research_report(*self.root,self.tasks,self.approvals)
            r=verify();self.assertEqual(r['status'],'partial');self.assertTrue(r['review_required'])
            self.assertFalse(r['dispatched'] or r['retry_authorized'])
            self.assertEqual(r.pop('dossier_sha256'),adaptation.sha(adaptation.canonical(r)))
            with self.assertRaises(Denied):self.e.research_report(*self.root,self.tasks,'{}')
            self.report['output_sha256']='f'*64
            with self.assertRaisesRegex(Denied,'report_mismatch'):verify()

    def test_checkpoint_is_not_a_complete_or_replanned_dossier(self):
        self.cycles('research01-01')
        def read(tasks=self.tasks,n=1,approvals='{}'):
            return self.e.research_report(*self.root,tasks,approvals,through=n)
        with patch('vmhand.handoff.deliver',return_value=self.report),patch('vmhand.study.result') as later:
            out=read();self.assertEqual(out['status'],'prefix_verified')
            self.assertEqual(out['manifest_sha256'],self.e.plan_research(*self.root,self.tasks)['manifest_sha256'])
            self.assertEqual((out['through'],out['total'],out['suffix']),(1,2,'not_assessed'))
            self.assertTrue(out['review_required']);self.assertNotIn('dossier_sha256',out)
            self.assertFalse(out['dispatched'] or out['execution_authorized'] or out['retry_authorized'])
            self.assertEqual(out.pop('checkpoint_sha256'),adaptation.sha(adaptation.canonical(out)))
            for n in (True,0,-1,2,3,1.0,'1'):
                with self.assertRaisesRegex(Denied,'invalid_prefix'):read(n=n)
            with self.assertRaisesRegex(Denied,'invalid_approval_set'):read(approvals=self.approvals)
            with self.assertRaisesRegex(Denied,'goal_mismatch'):read(json.dumps([self.app,dict(self.ui,label='Other::Preview')]))
            later.assert_not_called()

    def test_order_and_drifts(self):
        self.cycles('research01-01','research01-02-view','research01-02-test')
        def verify():return self.e.research_report(*self.root,self.tasks,self.approvals)
        with patch('vmhand.handoff.deliver',return_value=self.report) as collect,patch('vmhand.study.result',return_value=dict(status='verified')):
            result=verify();self.assertEqual(result['status'],'contracts_verified')
            self.assertEqual(result['goal_satisfaction'],'not_assessed')
            collect.side_effect=[dict(self.report,dispatched=False),dict(self.report,dispatched=0)]
            with self.assertRaisesRegex(Denied,'ledger_changed'):verify()
            collect.side_effect=None
            os.utime(queue.paths(self.e,'lab','research01-02-test')[4],(1600000000,1600000000))
            with self.assertRaisesRegex(Denied,'research_order_unverified'):verify()

    def test_receipt_replacement_with_same_time_and_content(self):
        self.cycles('research01-01',tasks=json.dumps([self.app]))
        path=queue.paths(self.e,'lab','research01-01')[4]
        original=path.stat();raw=path.read_bytes()
        calls=[]
        def swap(*args):
            if calls:
                tmp=path.with_suffix('.new');tmp.write_bytes(raw)
                os.utime(tmp,ns=(original.st_atime_ns,original.st_mtime_ns));os.replace(tmp,path)
                self.assertEqual(path.stat().st_mtime_ns,original.st_mtime_ns)
                self.assertNotEqual(path.stat().st_ino,original.st_ino)
            calls.append(True);return self.report
        with patch('vmhand.handoff.deliver',side_effect=swap),self.assertRaisesRegex(Denied,'ledger_changed'):
            self.e.research_report(*self.root,json.dumps([self.app]),'{}')

    def test_route_and_raw_receipt_substitutions(self):
        plan=self.e.plan_research(*self.root,self.tasks)
        for routes in (plan['routes'][::-1],plan['routes'][:-1]):
            with self.assertRaises(Denied):dossier._collect(self.e,dict(plan,routes=routes),json.loads(self.approvals))
        self.cycles('research01-01','research01-02-view','research01-02-test')
        retired=queue.paths(self.e,'lab','research01-01')[4]
        stamp=retired.stat().st_mtime_ns
        retired.write_bytes(b'X'+retired.read_bytes()[1:]);os.utime(retired,ns=(stamp,stamp))
        with patch('vmhand.handoff.deliver',return_value=self.report),self.assertRaisesRegex(Denied,'request_conflict'):
            self.e.research_report(*self.root,self.tasks,self.approvals)

    def test_recovery_requires_challenge_and_exact_probe(self):
        form=dict(kind='form',intent='Use form',target_sha256='c'*64,archive_sha256='a'*64,marker_sha256='d'*64)
        tasks=json.dumps([form,dict(kind='restore_check',intent='Check restoration')])
        with self.assertRaisesRegex(Denied,'invalid_restore_link'):
            self.e.research_report(*self.root,tasks,'{}',through=1)
        self.cycles('research01-01','research01-02',tasks=tasks)
        prior=dict(self.report,form=dict(target_sha256='c'*64),recovery=dict(challenge='a'*64),
                   post_restore=dict(probe_id='research01-02',probe_summary='b'*64,watched_folder='absent'))
        after=dict(self.report,summary_sha256='b'*64)
        def verify():
            with patch('vmhand.handoff.deliver',side_effect=[prior,after]*2):
                return self.e.research_report(*self.root,tasks,'{}')
        self.assertEqual(verify()['status'],'contracts_verified')
        after['summary_sha256']='d'*64
        with self.assertRaisesRegex(Denied,'invalid_restore_link'):verify()
        prior['recovery'].clear()
        with self.assertRaisesRegex(Denied,'invalid_restore_link'):verify()
