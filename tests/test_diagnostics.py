import json
from unittest import TestCase
from unittest.mock import Mock, call

from vmhand.diagnostics import diagnose
from vmhand.policy import Denied


class DiagnosticsTests(TestCase):
    def check(self, cause, status, receipt=None, next_step='experiment_status'):
        engine = Mock(spec_set=['experiment_status', 'receipt'])
        engine.experiment_status.return_value = dict(status, inventory='PRIVATE')
        calls = [call.experiment_status('lab', 'project01')]
        if receipt is not None:
            calls.append(call.receipt('lab', 'project01-batch'))
            if isinstance(receipt, Exception):
                engine.receipt.side_effect = receipt
            else:
                engine.receipt.return_value = dict(receipt, session='PRIVATE')
        result = diagnose(engine, 'lab', 'project01')
        self.assertEqual(engine.mock_calls, calls)
        self.assertEqual(result['cause'], cause)
        self.assertEqual(result['next_step'], next_step)
        self.assertIs(result['dispatched'], False)
        self.assertIs(result['retry_authorized'], False)
        self.assertEqual(result['current_power'], 'not_tested')
        self.assertNotIn('PRIVATE', json.dumps(result))
        return result

    def review(self, cause, receipt, reason='check_original_receipt'):
        status = dict(status='review', next_receipt='project01-batch', reason=reason)
        return self.check(cause, status, receipt, 'receipt')

    def test_dedicated_preflight_failure_precedes_missing_before(self):
        e=Mock(spec_set=['experiment_status','receipt'])
        e.experiment_status.return_value=dict(status='review',execution='interactive',verified_steps=1,
            next_receipt='project01-before',reason='operator_ended_early')
        seat=dict(scope='bound',action='tools_session',stage='unconfirmed',held=False)
        for evidence,key in [([seat],'seat'),([dict(seat,stage='verified'),dict(seat,action='tools_inventory')],'logon')]:
            e.receipt.side_effect=evidence
            result=diagnose(e,'lab','project01')
            self.assertEqual(result['cause'],'unconfirmed')
            self.assertEqual(result['request_id'],'project01-'+key)
            self.assertFalse(result['retry_authorized'])

    def test_active_and_stop_request_are_not_retirement(self):
        status = dict(status='incomplete', next_receipt='project01-batch', expected_output_matched=False)
        self.check('active_incomplete', status)
        self.check('stop_requested', dict(status, stop_requested=True))
        self.check('stopped', dict(status, status='review', reason='operator_stopped', stop_requested=True))
        for state in ('available', 'requested', 'reserved', 'closed', 'stop_requested'):
            self.check(state, dict(status=state))

    def test_explicit_reviews_and_completion(self):
        for reason in ('console_not_idle', 'console_not_unlocked', 'shell_not_ready'):
            self.check(reason, dict(status='review', reason=reason, next_receipt='project01-before'))
        self.check('output_mismatch', dict(status='review', reason='unexpected_report', report_sha256='PRIVATE'))
        self.check('verified', dict(status='verified', expected_output_matched=True), next_step='experiment_report')
        self.check('review_required', dict(status='review', reason='PRIVATE'))

    def test_missing_or_unreadable_evidence_never_implies_failure(self):
        self.check('controller_incomplete', dict(status='review', reason='operator_ended_early'))
        self.check('controller_incomplete', dict(status='review', reason='check_original_receipt', next_receipt='PRIVATE'))
        result = self.review('no_receipt', Denied('no_receipt'), 'operator_ended_early')
        self.assertNotIn('failure', result)
        self.assertNotIn('held', result)
        for error in (Denied('incomplete_receipt'), Denied('PRIVATE'), OSError('PRIVATE')):
            self.review('receipt_unavailable', error)

    def test_only_bound_step_verified_not_whole_experiment(self):
        receipt = dict(stage='verified', held=False, scope='bound', action='workspace_batch')
        self.review('step_verified_controller_incomplete', receipt, 'operator_ended_early')
        self.review('receipt_not_bound', dict(receipt, scope='legacy'))
        result = self.review('held', dict(receipt, held=True))
        self.assertEqual(result['stage'], 'verified')
        self.assertTrue(result['held'])

    def test_receipt_stage_and_action_specific_failure_codes(self):
        receipt = dict(stage='unconfirmed', scope='bound', action='workspace_batch', held=False,
                       failure='batch_start_unconfirmed')
        for held in (False, True):
            result = self.review('held' if held else 'unconfirmed', dict(receipt, held=held))
            self.assertEqual(result['failure'], 'batch_start_unconfirmed')
            self.assertEqual(result['stage'], 'unconfirmed')
        for failure in ('batch_check_86', 'PRIVATE'):
            self.assertNotIn('failure', self.review('unconfirmed', dict(receipt, failure=failure)))
        for stage in ('reserved', 'blocked', 'dispatched'):
            self.assertNotIn('failure', self.review(stage, dict(receipt, stage=stage)))
