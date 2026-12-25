import json
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import Mock, patch

from vmhand import experiment
from vmhand.policy import Denied


class ExperimentReview(TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = root/'lab.project01.cycle'
        self.e = Mock()
        self.e.paths.return_value = root/'lab.project01.jsonl', root/'lab.hold'
        self.enterContext(patch('vmhand.workspace.verify', return_value=({'files':2, 'archive_bytes':4096}, 'a'*64)))
        ids = ['project01'+suffix for _, suffix in experiment.STEPS]
        self.rows = [dict(stage='reserved', vm='lab', actions=[a for a, _ in experiment.STEPS], request_ids=ids,
                          dispatched=False, files=2, archive_bytes=4096, sha256='a'*64, expected_report='b'*64)]
        receipts = {}
        for (action, _), request in zip(experiment.STEPS, ids):
            row = dict(vm='lab', action=action, request_id=request, stage='verified', scope='bound', held=False)
            if action == 'tools_session':
                row['session'] = dict(console='no_user', tools_token='admin_enabled')
            if action == 'tools_inventory':
                row['inventory'] = dict(processes=71)
            self.rows.append(row)
            receipts[request] = dict(row, held=True)
            if action == 'workspace_batch':
                report = dict(row, report_sha256='b'*64, report_bytes=14, exit_code=0)
                self.rows.append(dict(stage='output_verified', report=report))
                self.e.job_result.return_value = dict(report, held=True)
        self.rows.append(dict(stage='complete'))
        self.e.receipt.side_effect = lambda vm, request: receipts[request]

    def review(self, rows):
        self.path.write_text(''.join(json.dumps(row)+'\n' for row in rows), encoding='ascii')
        return experiment.inspect(self.e, 'lab', 'project01')

    def test_every_prefix_is_incomplete_until_terminal(self):
        for n in range(1, len(self.rows)):
            self.assertEqual(self.review(self.rows[:n])['status'], 'incomplete')
        result = self.review(self.rows)
        self.assertEqual(result['status'], 'verified')
        self.assertEqual(result['verified_steps'], 9)
        self.assertEqual(result['current_power'], 'not_tested')
        self.assertEqual(result['report_bytes'], 14)
        self.e.inspect.assert_not_called()
        self.e.call.assert_not_called()

    def test_review_is_bound_to_next_expected_request(self):
        rows = self.rows[:3]+[dict(stage='review', request_id='project01-session')]
        self.assertEqual(self.review(rows)['status'], 'review')
        rows[-1]['request_id'] = 'project01-clear'
        with self.assertRaises(Denied):
            self.review(rows)

    def test_reject_drift_and_extra_data(self):
        for i, replacement in ((0, dict(files=True)), (0, dict(expected_report='c'*64)),
                               (1, dict(scope='legacy')), (2, dict(private='secret')), (7, dict(report={})),
                               (-1, dict(stage='reserved'))):
            rows = self.rows.copy()
            rows[i] = dict(rows[i], **replacement)
            with self.assertRaises(Denied):
                self.review(rows)
        with self.assertRaises(Denied):
            self.review(self.rows + [dict(stage='complete')])
        with patch('vmhand.experiment.read', side_effect=[self.path.read_bytes(), b'changed']):
            with self.assertRaises(Denied):
                experiment.inspect(self.e, 'lab', 'project01')
