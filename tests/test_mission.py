from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock,patch

from vmhand import mission,queue
from vmhand.policy import Denied


class MissionTests(TestCase):
    goal='核对窗口设置并还原。'

    def setUp(self):
        root=Path(self.enterContext(TemporaryDirectory())).resolve()
        self.e=e=Mock()
        self.target=e.policy.target.return_value=SimpleNamespace(name='lab',vmx=root/'lab.vmx',experiment='example01',actions=())
        e.paths.side_effect=lambda vm,key:(root/(vm+'.'+key+'.jsonl'),root/(vm+'.hold'))
        self.args=(e,'lab','example01')
        self.invitation,self.start,self.stop,self.cycle,self.retired,self.hold=queue.paths(*self.args)
        self.raw=mission.offer(self.target,'example01','e'*32,2000000000,mission.fingerprint(self.goal),'d'*64,'dedicated','c'*64)
        queue.write(self.invitation,self.raw)
        self.enterContext(patch('vmhand.workspace.verify',return_value=({},'d'*64)))

    def test_different_goal_identity_mode_and_malformed_bytes(self):
        for text in ['\ufeffTest','\udfff','\x00',' test','test\n','\u200btest','a'*513,3]:
            with self.assertRaises(Denied):
                mission.fingerprint(text)
        self.assertNotEqual(mission.fingerprint('é'),mission.fingerprint('e\u0301'))
        for raw in [self.raw+b'x',self.raw.replace(b'dedicated',b'interactive'),self.raw.replace(b'd'*64,b'b'*64),
                    self.raw[:-1],self.raw.replace(b'c'*64,b'a'*64)]:
            with self.assertRaises(Denied):
                mission.parse(self.target,'example01',raw)
        with self.assertRaises(Denied):
            mission.parse(self.target,'example02',self.raw)
        with patch('time.time',return_value=2000000000),self.assertRaisesRegex(Denied,'not_available'):
            mission.follow(*self.args,self.goal,submit=True)
        self.assertFalse(self.start.exists())

    def test_retired_incomplete_never_reactivates(self):
        queue.write(self.start,self.raw);queue.write(self.retired,self.raw);self.cycle.touch()
        self.e.experiment_status.return_value={'status':'review','reason':'check_original_receipt'}
        self.e.diagnose.return_value={'cause':'unconfirmed','retry_authorized':False}
        with patch('vmhand.queue.signal',side_effect=AssertionError('replay')):
            result=mission.follow(*self.args,self.goal,submit=True)
            self.assertEqual(result['next_step'],'review')
            self.assertEqual(result['diagnosis']['cause'],'unconfirmed')
            self.assertFalse(result['retry_authorized'])
        self.e.apply.assert_not_called()

    def test_reconnect_needs_bound_report_and_login(self):
        queue.write(self.start,self.raw);queue.write(self.retired,self.raw);self.cycle.touch()
        self.e.experiment_status.return_value={'status':'verified'}
        report=self.e.experiment_report.return_value=dict(archive_sha256='d'*64,review_required=False,
            experiment=dict(execution='interactive',report_sha256='c'*64))
        with self.assertRaisesRegex(Denied,'mission_mismatch'):
            mission.follow(*self.args,self.goal)
        report['console_login']={'status':'observed_transition'}
        self.assertEqual(mission.follow(*self.args,self.goal)['next_step'],'deliver')
        self.retired.unlink()
        self.assertEqual(mission.follow(*self.args,self.goal)['reason'],'operator_retirement_not_observed')
        queue.write(self.retired,self.raw)
        report['review_required']=True
        self.assertEqual(mission.follow(*self.args,self.goal)['next_step'],'review')
        report['archive_sha256']='f'*64
        with self.assertRaises(Denied):
            mission.follow(*self.args,self.goal)
        self.start.write_bytes(self.raw[:-1])
        with self.assertRaisesRegex(Denied,'request_conflict'):
            mission.follow(*self.args,self.goal)
        self.e.apply.assert_not_called()
