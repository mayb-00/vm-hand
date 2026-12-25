import os
from pathlib import Path
import tempfile
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

from vmhand.policy import Denied
from vmhand.watch import Listener, until


class WatchTests(TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.engine = Mock()
        self.engine.paths.return_value = self.folder/'lab.project01.jsonl', self.folder/'lab.hold'
        self.engine.policy.target.return_value.experiment = 'project01'
        self.engine.experiment_status.return_value = dict(status='incomplete',dispatched=False)
        (self.folder/'lab.project01.offer').touch()

    def test_timeout_not_an_action_or_a_success(self):
        with patch('vmhand.watch.Listener') as start:
            watch = start.return_value
            watch.notified.return_value=False
            result = until(self.engine,'lab','project01',10)
            self.assertFalse(result['operator_retired'])
            self.assertEqual(result['status'],'incomplete')
            watch.close.assert_called_once_with(watch.handle)
            self.engine.run_experiment.assert_not_called()
            self.engine.apply.assert_not_called()

    def test_stop_or_retirement_before_first_wait(self):
        for suffix in ('stop','retired'):
            with patch('vmhand.watch.Listener') as start:
                marker = self.folder/('lab.project01.'+suffix)
                marker.touch()
                result = until(self.engine,'lab','project01',5)
                self.assertEqual(result['operator_retired'],suffix=='retired')
                start.return_value.notified.assert_not_called()
                marker.unlink()

    def test_invalid_deadlines_and_no_invitation(self):
        for invalid in (None,False,True,0,1.1,121):
            with self.assertRaisesRegex(Denied,'invalid_timeout'):
                until(self.engine,'lab','project01',invalid)
        (self.folder/'lab.project01.offer').unlink()
        with self.assertRaisesRegex(Denied,'offer_required'):
            until(self.engine,'lab','project01',1)

    @skipUnless(os.name=='nt','Windows directory notifications')
    def test_real_notification_and_rearm(self):
        listener=Listener(self.folder)
        try:
            for filename in ('unrelated','lab.project01.retired'):
                (self.folder/filename).touch()
                self.assertTrue(listener.notified(2000))
        finally:
            listener.close(listener.handle)
