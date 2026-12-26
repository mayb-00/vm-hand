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

    @unittest.skipUnless(__import__('os').name == 'nt', 'Windows DPI context')
    def test_start_retains_receiver_dpi_through_post_and_restores_on_failure(self):
        import ctypes as c
        from vmhand.panel import bind
        from vmhand.workstation import Workstation
        query = bind(c.windll.user32, 'GetThreadDpiAwarenessContext', c.c_void_p)
        awareness = bind(c.windll.user32, 'GetAwarenessFromDpiAwarenessContext', c.c_int, c.c_void_p)
        switch = bind(c.windll.user32, 'SetThreadDpiAwarenessContext', c.c_void_p, c.c_void_p)
        original = switch(-1)
        self.assertTrue(original)
        try:
            backend = Mock()
            backend.vmrun.return_value = b'Total running VMs: 0'
            backend.status.return_value = {'power':'off'}
            vm = Mock(min_free_mib=8192)
            with patch('vmhand.desktop.Desktop') as gui, patch('vmhand.panel.verify_config'), \
                    patch('vmhand.saved.require_cold'), patch('vmhand.workstation.available_mib',return_value=9200):
                def start():
                    self.assertEqual(awareness(query()), 2)
                    raise Denied('unexpected_menu')
                gui.return_value.start.side_effect = start
                with self.assertRaisesRegex(Denied, 'unexpected_menu'):
                    Workstation.desktop_start(backend,vm,execute=True)
                self.assertEqual(awareness(query()), 0)
                gui.return_value.close.assert_called_once()
        finally:
            switch(original)

    @unittest.skipUnless(__import__('os').name == 'nt', 'Windows DPI context')
    def test_cold_readiness_checks_toolbar_without_dispatch(self):
        import ctypes as c
        from vmhand.panel import bind
        from vmhand.workstation import Workstation
        query=bind(c.windll.user32,'GetThreadDpiAwarenessContext',c.c_void_p)
        original=query()
        for denied in (False,True):
            backend=Mock();backend.vmrun.return_value=b'Total running VMs: 0'
            backend.status.return_value={'power':'off'}
            ui=Mock();ui.frame=1;ui.visible.return_value=[2];ui.cls.return_value='wui.unibar.Toolbar'
            ui.verify.return_value=[]
            if denied:ui.verify.side_effect=Denied('foreground_changed')
            ui.entry.side_effect=lambda:Desktop.entry(ui)
            with patch('vmhand.desktop.Desktop',return_value=ui),patch('vmhand.desktop.toolbar_point') as point, \
                    patch('vmhand.panel.verify_config'),patch('vmhand.saved.require_cold'), \
                    patch('vmhand.workstation.available_mib',return_value=9200):
                def observe():Workstation.desktop_start(backend,Mock(min_free_mib=8192),execute=False,resume=False)
                if denied:
                    with self.assertRaisesRegex(Denied,'foreground_changed'):observe()
                    point.assert_not_called()
                else:
                    observe();point.assert_called_once_with(ui.u,2)
                ui.entry.assert_called_once();ui.verify.assert_called_once();ui.close.assert_called_once()
                ui.start.assert_not_called();ui.post.assert_not_called();ui.move.assert_not_called()
                ui.u.SetForegroundWindow.assert_not_called();ui.u.PostMessageW.assert_not_called()
                backend.vmrun.assert_called_once_with('list');self.assertEqual(query(),original)

    def test_start_up_guest_is_not_power_on_or_firmware(self):
        for change in ('none', 'selection', 'disabled', 'identity'):
            d = Mock()
            d.open_power.return_value = 7, 8, {7: 9, 8: 10}
            d.menus.return_value = {7: 9, 8: 10}
            d.selected.side_effect = [[0], [0], [0], [5 if change == 'selection' else 0]]
            d.label.side_effect = lambda menu, index: 'Power' if menu == 7 else {
                0:'Start Up Guest', 1:'Shut Down Guest', 5:'Power On', 6:'Power Off', 10:'Power On to Firmware'}[index]
            d.u.GetMenuItemID.side_effect = lambda m, i: {0:10424 if change=='identity' else 10420,
                                                          1:10421, 5:10424, 6:10425, 10:10428}[i]
            d.u.GetMenuState.side_effect = lambda m, i, mode: int(i in (1,6) or (i==0 and change=='disabled'))
            if change == 'none':
                Desktop.start(d)
                d.move.assert_called_once_with(10,13,0x1c0001)
            else:
                with self.assertRaises(Denied):
                    Desktop.start(d)
                d.move.assert_not_called()

    def test_idle_open_never_includes_a_power_flag(self):
        from vmhand.workstation import Workstation
        from pathlib import Path
        backend = Mock()
        backend.vmrun.return_value = b'Total running VMs: 0'
        backend.status.return_value = {'power':'off'}
        vm = Mock(min_free_mib=8192, vmx=Path('demo.vmx'))
        with patch('vmhand.desktop.Desktop') as gui, patch('vmhand.panel.verify_config'), \
             patch('vmhand.saved.require_cold'), patch('vmhand.workstation.available_mib',return_value=9200), \
             patch('vmhand.workstation.run') as launch, patch('vmhand.workstation.os.name','nt'):
            ui = gui.return_value
            ui.name = 'demo'
            ui.verify.return_value = []
            ui.front.return_value = ui.frame
            ui.text.return_value = 'demo - VMware Workstation'
            Workstation.desktop_open(backend,vm,execute=False)
            launch.assert_not_called()
            Workstation.desktop_open(backend,vm,execute=True)
            launch.assert_called_once_with(backend.policy.binary.return_value,['demo.vmx'],5,gui=True)
            ui.front.return_value = None
            with self.assertRaisesRegex(Denied, 'foreground_changed'):
                Workstation.desktop_open(backend,vm,execute=True)
            ui.start.assert_not_called()

    def test_resume_requires_exact_saved_menu_and_stable_selection(self):
        for bad in ('cold', 'power_off', 'firmware', 'none'):
            d = Mock()
            d.open_power.return_value = 7, 8, {7:9, 8:10}
            d.menus.return_value = {7:9, 8:10}
            d.selected.side_effect = [[0], [0], [0], [6 if bad=='power_off' else 0]]
            d.label.side_effect = lambda m, i: 'Power' if m==7 else {
                0:'Start Up Guest' if bad=='cold' else 'Resume Guest', 1:'Shut Down Guest',
                5:'Resume', 6:'Power Off', 10:'Power On to Firmware'}[i]
            d.u.GetMenuItemID.side_effect = lambda m, i: {0:10420, 1:10421, 5:10424, 6:10425, 10:10428}[i]
            d.u.GetMenuState.side_effect = lambda m, i, mode: int(i==1 or (i==10 and bad!='firmware'))
            if bad=='none':
                Desktop.start(d, resume=True)
                d.move.assert_called_once_with(10,13,0x1c0001)
            else:
                with self.assertRaises(Denied):
                    Desktop.start(d, resume=True)
                d.move.assert_not_called()

    def test_only_one_confirmation(self):
        d = Mock()
        d.prepare.return_value = Mock(), 8
        d.confirmation.return_value = 12, 13
        with patch('vmhand.desktop.time.sleep'):
            Desktop.shutdown(d)
        d.post.assert_called_once_with(13, 0xf5, 0, 0)
        self.assertEqual(d.guard.call_count, 2)
