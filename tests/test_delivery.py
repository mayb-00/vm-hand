from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from vmhand.delivery import report
from vmhand.policy import Denied


class DeliveryTests(TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.engine = e = Mock()
        self.path = root/'lab.project01.finish'
        e.paths.return_value = self.path.with_suffix('.jsonl'),root/'lab.hold'
        e.experiment_status.return_value = dict(status='verified',expected_output_matched=True,
                                                stop_requested=False,report_sha256='a'*64)
        self.enterContext(patch('vmhand.workspace.verify',return_value=({'files':1,'archive_bytes':100},'b'*64)))
        self.audit = dict(verified=2,results=[dict(action='checkpoint',stage='verified'),
                                             dict(action='cold_restore',stage='cold_verified')])
        e.reconcile.side_effect=lambda vm,ids: (self.audit if len(ids)==2 else
            dict(verified=9,held=False,results=[{'request_id':i} for i in ids]))
        self.rows = [dict(stage='reserved',vm='lab',experiment_id='project01',anchor=3,protected=2,preserved=4,
                          safety_request='project01-save',restore_request='project01-return',
                          report_sha256='a'*64,dispatched=False),
                     dict(stage='rescue_verified',request_id='project01-save'),
                     dict(stage='complete',ok=True,current=3,safety=5,guest='not_tested')]

    def show(self,n):
        if n:
            self.path.write_text(''.join(json.dumps(r)+'\n' for r in self.rows[:n]),encoding='ascii')
        return report(self.engine,'lab','project01')

    def test_separate_partial_and_cold_states_and_summary_digest(self):
        for n,expected in enumerate(('not_recorded','review','review','cold_verified')):
            result = self.show(n)
            self.assertEqual(result['recovery']['status'],expected)
            self.assertEqual(result['review_required'],expected=='review')
            checksum = result.pop('summary_sha256')
            self.assertEqual(checksum,sha256(json.dumps(result,sort_keys=True,separators=(',',':')).encode()).hexdigest())
        self.engine.apply.assert_not_called()
        self.engine.inspect.assert_not_called()

    def test_cold_challenge_binds_summary_and_rejects_invalid_fields(self):
        legacy=self.show(3)['summary_sha256']
        self.rows[-1]['challenge']='a'*64
        first=self.show(3)
        self.assertEqual(first['recovery']['challenge'],'a'*64)
        self.assertNotEqual(legacy,first['summary_sha256'])
        self.rows[-1]['challenge']='b'*64
        self.assertNotEqual(first['summary_sha256'],self.show(3)['summary_sha256'])
        for value in (None,[],1,'a'*63,'F'*64,'b'*64+'\n'):
            self.rows[-1]['challenge']=value
            with self.assertRaisesRegex(Denied,'invalid_finish'):self.show(3)

    def test_dedicated_signin_needs_independent_evidence(self):
        from vmhand.delivery import login
        e=self.engine
        e.paths.side_effect=lambda vm,key: (self.path.parent/(key+'.jsonl'),None)
        status=dict(execution='interactive',input_desktop_verified=True,console_before='unlocked',console_after='unlocked')
        check=lambda:login(e,'lab','project01',status)
        self.assertEqual(check()['status'],'not_recorded')
        marker=self.path.parent/'project01-signin.display'
        rows=[dict(stage='reserved',action='dedicated_signin'),dict(stage='dispatched'),
              dict(stage='submitted',login='not_tested')]
        marker.write_text(''.join(json.dumps(r)+'\n' for r in rows))
        with self.assertRaisesRegex(Denied,'incomplete_login_evidence'):
            check()
        for key in ['project01-seat','project01-logon']:
            e.paths('lab',key)[0].touch()
        seat=dict(scope='bound',stage='verified',action='tools_session',session=dict(console='no_user'))
        facts=dict(scope='bound',stage='verified',action='tools_inventory',inventory=dict(explorer=0,logon_ui=1))
        e.receipt.side_effect=lambda vm,key:seat if key.endswith('-seat') else facts
        self.assertEqual(check()['status'],'observed_transition')
        seat['session']['console']='unlocked'
        with self.assertRaisesRegex(Denied,'invalid_login_evidence'):
            check()

    def test_mismatched_output_and_lost_recovery_receipts(self):
        self.audit['verified']=1
        with self.assertRaisesRegex(Denied,'finish_unconfirmed'):
            self.show(3)
        self.rows[0]['report_sha256']='c'*64
        with self.assertRaisesRegex(Denied,'experiment_mismatch'):
            self.show(3)
