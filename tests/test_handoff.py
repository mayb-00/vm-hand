import hashlib
import json
import unittest
from unittest.mock import Mock
from vmhand.handoff import deliver
from vmhand.policy import Denied


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.e=e=Mock()
        self.state=dict(next_step='deliver',mode='dedicated',report=dict(
            experiment=dict(status='verified',expected_output_matched=True,recorded_final_power='off',
                            report_sha256='c'*64,report_bytes=100,verified_steps=10),
            archive_sha256='a'*64,summary_sha256='b'*64,validation='expected_sha256',review_required=False,
            console_login=dict(status='observed_transition'),recovery=dict(status='cold_verified')))
        e.follow_goal.return_value=self.state
        e.form_result.return_value=dict(marker_sha256='d'*64,report_sha256='c'*64,review_required=False)
        e.verify_restoration.return_value=dict(original_summary='b'*64,watched_folder='absent')

    def run_goal(self):
        return deliver(self.e,'lab','original01','测试空输入','recheck01','d'*64)

    def test_generic_contract_does_not_claim_form_or_probe(self):
        args=(self.e,'lab','original01','测试空输入')
        self.assertEqual(deliver(*args)['scope'],'output_contract_only')
        self.e.form_result.assert_not_called()
        self.assertEqual(deliver(*args,expected_marker='d'*64)['scope'],'utf16_form')
        with self.assertRaisesRegex(Denied,'form_assertion_failed'):
            deliver(*args,expected_marker='a'*64)
        with self.assertRaisesRegex(Denied,'marker_approval_required'):
            deliver(*args,probe_id='recheck01')

    def test_retains_proof_without_goal_or_machine_details(self):
        result=self.run_goal()
        self.assertNotIn('测试空输入',str(result))
        self.assertEqual(result['whole_disk'],'not_tested')
        self.assertEqual(result['current_power'],'not_tested')
        self.assertEqual(result['post_restore']['watched_folder'],'absent')
        digest=result.pop('handoff_sha256')
        self.assertEqual(digest,hashlib.sha256(json.dumps(result,sort_keys=True,separators=(',',':')).encode()).hexdigest())
        self.e.apply.assert_not_called();self.e.inspect.assert_not_called()

    def test_boolean_aliases_never_validate(self):
        report=self.state['report']
        for record,key,value in ((report,'review_required',0),(report['experiment'],'expected_output_matched',1),
                                 (self.e.form_result.return_value,'review_required',0)):
            old=record[key];record[key]=value
            with self.assertRaises(Denied):self.run_goal()
            record[key]=old
        probe=self.e.verify_restoration.return_value
        self.e.verify_restoration.side_effect=[dict(probe,dispatched=False),dict(probe,dispatched=0)]
        with self.assertRaisesRegex(Denied,'ledger_changed'):self.run_goal()

    def test_never_upgrades_unknown_or_stale_evidence(self):
        self.e.verify_restoration.return_value['original_summary']='f'*64
        with self.assertRaises(Denied):self.run_goal()
        self.e.verify_restoration.return_value['original_summary']='b'*64
        self.e.form_result.return_value['review_required']=True
        with self.assertRaises(Denied):self.run_goal()
        self.e.form_result.return_value['review_required']=False
        self.e.follow_goal.side_effect=[self.state,dict(next_step='review')]
        with self.assertRaisesRegex(Denied,'ledger_changed'):self.run_goal()
        self.e.follow_goal.side_effect=None
        self.e.follow_goal.return_value=dict(next_step='wait_experiment')
        self.assertEqual(self.run_goal()['status'],'not_delivered')
        self.e.apply.assert_not_called()
