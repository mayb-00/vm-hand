import unittest
from unittest.mock import Mock, patch
from vmhand.desktop import Desktop, message_ok
from vmhand.policy import Denied


class DesktopTests(unittest.TestCase):
    def test_requires_named_guest_not_hard_operation(self):
        text = 'Are you sure you want to shut down the guest operating system in "lab-xyz"?'
        self.assertTrue(message_ok('lab-xyz', text))
        for bad in (text.replace('lab-xyz', 'lab-xyz2'), text.replace('lab-xyz', 'another-lab-xyz'),
                    text.replace('guest', 'host'), text.replace('shut down', 'power off'),
                    text + ' Force shutdown', text + ' Reset', text + ' Delete files', 'OK', ''):
            self.assertFalse(message_ok('lab-xyz', bad))

    def test_confirmation_change_never_posts(self):
        d = Mock()
        d.prepare.return_value = Mock(), 8
        d.confirmation.side_effect = [(12, 13), (12, 14)]
        with patch('vmhand.desktop.time.sleep'), self.assertRaises(Denied):
            Desktop.shutdown(d)
        d.post.assert_not_called()

    def test_recheck_before_menu_activation(self):
        d = Mock()
        d.prepare.return_value = Mock(side_effect=Denied('changed')), 8
        with self.assertRaises(Denied):
            Desktop.shutdown(d)
        d.move.assert_not_called()
        d.post.assert_not_called()

    def test_only_one_confirmation(self):
        d = Mock()
        d.prepare.return_value = Mock(), 8
        d.confirmation.return_value = 12, 13
        with patch('vmhand.desktop.time.sleep'):
            Desktop.shutdown(d)
        d.post.assert_called_once_with(13, 0xf5, 0, 0)
        self.assertEqual(d.guard.call_count, 2)
