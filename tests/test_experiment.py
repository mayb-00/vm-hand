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

    def test_separate_incident_reader_never_fabricates_completion(self):
        import runpy
        from vmhand import mission
        recover=runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/recover_report.py'))['recover']
        target=self.e.policy.target.return_value
        target.actions=();target.name='lab';target.vmx=self.path.with_suffix('.vmx')
        raw=mission.offer(target,'project01','f'*32,1900000000,mission.fingerprint('Measure'),'a'*64,'batch','b'*64)
        for suffix in ('.offer','.requested','.retired'):
            self.path.with_suffix(suffix).write_bytes(raw)
        self.e.experiment_status.side_effect=lambda vm,key:experiment.inspect(self.e,vm,key)
        self.e.reconcile.return_value=dict(status='receipts_verified',verified=9,held=False,results=[])
        def check():return recover(self.e,'lab','project01','Measure')
        for n in range(1,len(self.rows)-1):
            self.review(self.rows[:n])
            with self.assertRaises(Denied):check()
        self.review(self.rows)
        with self.assertRaises(Denied):check()
        original=self.review(self.rows[:-1]);data=self.path.read_bytes()
        result=check()
        self.assertEqual(result['original'],original)
        self.assertFalse(result['completion_recorded'])
        self.assertTrue(result['review_required'])
        self.assertEqual(self.path.read_bytes(),data)
        for flag in ('.stop','.finish'):
            path=self.path.with_suffix(flag);path.touch()
            with self.assertRaises(Denied):check()
            path.unlink()
        self.e.reconcile.return_value['held']=True
        with self.assertRaises(Denied):check()
        self.e.apply.assert_not_called()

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

    def test_retirement_without_completion_is_review_not_an_active_task(self):
        self.path.with_suffix('.retired').touch()
        self.assertEqual(self.review(self.rows[:2])['reason'],'operator_ended_early')
        self.path.with_suffix('.stop').touch()
        self.assertEqual(self.review(self.rows[:2])['reason'],'operator_stopped')
        self.assertEqual(self.review(self.rows)['status'],'verified')

    def test_report_mismatch_must_be_terminal_and_independently_rechecked(self):
        rows = self.rows[:7]+[dict(stage='output_mismatch',request_id='project01-batch')]
        self.e.job_result.return_value.update(verified=True,report_sha256='c'*64)
        result = self.review(rows)
        self.assertEqual(result['reason'],'unexpected_report')
        self.assertFalse(result['expected_output_matched'])
        self.assertEqual(result['next_receipt'],'project01-batch')
        with self.assertRaises(Denied):
            self.review(rows+[self.rows[8]])
        self.e.job_result.return_value.update(report_sha256='b'*64)
        with self.assertRaises(Denied):
            self.review(rows)

    def test_environment_contract_does_not_replace_hash_approval(self):
        from hashlib import sha256
        import struct
        from vmhand import environment
        self.e.policy.state=self.path.parent
        self.e.policy.target.return_value.name='lab'
        values=[26300,2,4021,1610,80000,42000,1]
        raw=b'VHE2'+struct.pack('<7I',*values)
        report=self.path.with_suffix('.report')
        report.write_bytes(raw)
        self.rows[0]['expected_report']=environment.CONTRACT
        self.rows[7]['report'].update(report_bytes=32,report_sha256=sha256(raw).hexdigest())
        self.e.job_result.return_value=dict(self.rows[7]['report'],held=False)
        with self.assertRaises(Denied):
            self.review(self.rows)
        self.rows[7]['stage']='environment_verified'
        result=self.review(self.rows)
        self.assertEqual(result['environment']['physical_memory_mib'],4021)
        self.assertEqual(result['environment']['internet'],'not_tested')
        report.write_bytes(raw[:-1]+b'x')
        with self.assertRaisesRegex(Denied,'report_mismatch'):
            self.review(self.rows)
        for i, bad in enumerate([12000,0,0,4050,100,81000,2]):
            with self.assertRaises(Denied):
                environment.decode(b'VHE2'+struct.pack('<7I',*(values[:i]+[bad]+values[i+1:])))
        for data in (raw[:-1],raw+b'!',b'VEH2'+raw[4:]):
            with self.assertRaises(Denied):
                environment.decode(data)

    def test_software_measurements_are_bounded_and_versioned(self):
        from vmhand.environment import decode
        import struct
        head=b'VHE3'+struct.pack('<7I',26300,2,4010,2460,80000,30000,1)
        good=head+b'VHS1'+struct.pack('<4I',4,3,23,5)
        self.assertEqual(decode(good)['software_counts']['auto_win32_services'],23)
        for bad in (head,good+b'x',good[:-1],good.replace(b'VHS1',b'VHS2'),good[:-4]+bytes([255])*4):
            with self.assertRaises(Denied):
                decode(bad)

    def test_interactive_evidence_requires_trial_and_matching_unlocked_states(self):
        from vmhand.experiment import INTERACTIVE
        header = dict(self.rows[0],actions=[a for a,_ in INTERACTIVE],
                      request_ids=['project01'+s for _,s in INTERACTIVE])
        rows=[header]
        records={}
        for action,suffix in INTERACTIVE:
            request='project01'+suffix
            row=dict(action=action,request_id=request,vm='lab',scope='bound',held=False,stage='verified')
            if action=='tools_session':
                row['session']=dict(console='unlocked',tools_token='admin_enabled')
            if action=='tools_inventory':
                row['inventory']=dict(explorer=1,logon_ui=0)
            records[request]=row
            rows.append(row)
            if action=='workspace_run':
                report=dict(row,report_sha256='b'*64,report_bytes=14,exit_code=0)
                rows.append(dict(stage='output_verified',report=report))
                self.e.job_result.return_value=report
        rows.append(dict(stage='complete'))
        self.e.receipt.side_effect=lambda vm,key: records[key]
        result=self.review(rows)
        self.assertEqual(result['verified_steps'],10)
        self.assertTrue(result['input_desktop_verified'])
        from vmhand import controls
        from hashlib import sha256
        self.e.policy.state=self.path.parent
        self.e.policy.target.return_value.name='lab'
        raw=b'VHC1\n1 0 12 button 1 0\n'
        path=self.path.with_suffix('.report')
        path.write_bytes(raw)
        header['expected_report']=controls.CONTRACT
        report.update(report_bytes=len(raw),report_sha256=sha256(raw).hexdigest())
        with self.assertRaises(Denied):
            self.review(rows)
        rows[8]['stage']='controls_verified'
        self.assertEqual(self.review(rows)['controls'][0]['control_id'],12)
        path.write_bytes(raw.replace(b'12',b'13'))
        with self.assertRaisesRegex(Denied,'report_mismatch'):
            self.review(rows)
        path.write_bytes(raw)
        header['expected_report']=controls.AUTOMATION
        with self.assertRaisesRegex(Denied,'unexpected_report'):self.review(rows)
        raw=b'VHU1\n0 -1 50032 1 0 0 0 0\n1 0 50004 1 0 1 0 0\n'
        path.write_bytes(raw)
        report.update(report_bytes=len(raw),report_sha256=sha256(raw).hexdigest())
        result=self.review(rows)
        self.assertNotIn('controls',result)
        self.assertTrue(result['automation'][1]['value_available'])
        self.assertEqual(result['contract'],controls.AUTOMATION)
        header['expected_report']=controls.VISUAL
        raw=b'VHV1 480 320 96\n'+b'0123456789abcdef01234567\n'*16
        path.write_bytes(raw);report.update(report_bytes=len(raw),report_sha256=sha256(raw).hexdigest())
        self.assertEqual(self.review(rows)['status'],'verified')
        raw=b'VHD1 overlap\n';path.write_bytes(raw);report.update(report_bytes=len(raw),report_sha256=sha256(raw).hexdigest())
        with self.assertRaises(Denied):self.review(rows)
        rows[8]['stage']='render_unavailable'
        declined=self.review(rows)
        self.assertEqual(declined['visual'],dict(unavailable='overlap',action_authorized=False))
        self.assertEqual((declined['status'],declined['recorded_final_power']),('review','off'))
        self.assertFalse(declined['expected_output_matched'] or declined['retry_authorized'])
        for bad in (b'VHD1 unknown\n',b'VHD1 focus extra\n',b'VHD1 focus\n\n'):
            with self.assertRaises(Denied):controls.decode_visual(bad)
        with self.assertRaises(Denied):
            self.review(rows[:4]+rows[5:])
        for state in ('no_user','locked','unknown'):
            rows[2]['session']['console']=state
            self.assertEqual(self.review(rows[:3])['reason'],'console_not_unlocked')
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
