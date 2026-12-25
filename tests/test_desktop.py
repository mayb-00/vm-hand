import unittest
from unittest.mock import Mock, patch
from vmhand.desktop import Desktop, message_ok, toolbar_point
from vmhand.policy import Denied


class DesktopTests(unittest.TestCase):
    def test_physical_hit_and_restore_caller_context(self):
        u = Mock()
        switch = Mock(side_effect=[1, 2, 1, 2])
        hit = Mock(side_effect=[7, 8])
        calls = {'GetWindowDpiAwarenessContext': lambda _: 2,
                 'GetAwarenessFromDpiAwarenessContext': lambda ctx: ctx,
                 'SetThreadDpiAwarenessContext': switch, 'WindowFromPoint': hit}

        def bounds(bar, rect):
            rect._obj.right, rect._obj.bottom = 336, 43
            return True

        u.GetClientRect.side_effect = bounds
        with patch('vmhand.desktop.bind', side_effect=lambda u, name, *a: calls[name]), \
                patch('vmhand.desktop.locate', return_value=(165, 0, 50, 39)):
            self.assertEqual(toolbar_point(u, 7), (7, 190 | (19 << 16)))
            with self.assertRaisesRegex(Denied, 'menu_occluded'):
                toolbar_point(u, 7)
            self.assertEqual([a.args[0] for a in switch.call_args_list], [2, 1, 2, 1])
            calls['GetWindowDpiAwarenessContext'] = lambda _: 1
            with self.assertRaisesRegex(Denied, 'unsupported_dpi_context'):
                toolbar_point(u, 7)
            self.assertEqual(switch.call_count, 4)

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
