from unittest import TestCase
from unittest.mock import Mock, patch

from vmhand import link
from vmhand.policy import Denied


class LinkTests(TestCase):
    def test_directional_guide_does_not_open_menus(self):
        from vmhand.guide import suggest
        engine = Mock()
        engine.policy.target.return_value.actions = ('link_down',)
        engine.inspect.return_value = dict(power='running', held=False)
        plan = suggest(engine, 'lab', 'link_down')
        self.assertFalse(plan['reverse_allowed'])
        self.assertEqual(plan['next_call'], dict(tool='plan', arguments=dict(vm='lab', action='link_down')))
        self.assertEqual(suggest(engine, 'lab', 'link_up')['reason'], 'not_allowed')
        engine.inspect.return_value['power'] = 'off'
        self.assertEqual(suggest(engine, 'lab', 'link_down')['reason'], 'running_guest_required')
        engine.backend.desktop_link.assert_not_called()

    def test_exclusive_nat_only(self):
        valid = {'slot':0, 'mode':'nat', 'start_connected':'unspecified'}
        with patch('vmhand.network.inspect') as read:
            for adapters in [[], [dict(valid,mode='bridged')], [valid,valid], [dict(valid,slot=1)]]:
                read.return_value = dict(adapters=adapters)
                with self.assertRaises(Denied):
                    link.configuration(Mock())
            read.return_value = dict(adapters=[valid])
            self.assertEqual(link.configuration(Mock()),'unspecified')

    def test_exact_menu_identity(self):
        d = Mock()
        d.open_vm.return_value = 1,101
        d.menus.side_effect = lambda n: {i:100+i for i in range(1,n+1)}
        d.selected.side_effect = [[0],[1],[0],[1],[1],[1],[0]]
        d.u.GetSubMenu.side_effect = lambda menu, index: menu+1
        d.u.GetMenuItemCount.side_effect = lambda menu: 3 if menu == 2 else 2
        d.u.GetMenuItemID.side_effect = lambda menu, index: 10442+index
        d.u.GetMenuState.return_value = 0
        d.label.side_effect = lambda menu, index: {(1,1):'Removable Devices',(2,1):'Network Adapter',
            (3,0):'Disconnect',(3,1):'Settings...'}.get((menu,index),'other')
        review, popup = link.inspect_menu(d)
        self.assertEqual((review(),popup),('Disconnect',103))
        d.selected.side_effect = [[1],[1],[0]]
        d.u.GetMenuItemID.side_effect = lambda menu, index: 10443
        with self.assertRaisesRegex(Denied,'adapter_control_changed'):
            review()

    def test_no_toggle_on_stale_or_already_reached_state(self):
        for action, expected, other in [('link_up','Connect','Disconnect'),('link_down','Disconnect','Connect')]:
            for initial, second, actual, execute, clicks, ok in [
                    (expected,expected,other,False,0,True), (expected,expected,other,True,1,True),
                    (other,other,other,True,0,False), (expected,other,other,True,0,False),
                    (expected,expected,expected,True,1,False)]:
                d = Mock()
                with patch('vmhand.link.inspect_menu', side_effect=[(Mock(side_effect=[initial,second]),9),
                          (Mock(return_value=actual),10)]), patch('vmhand.link.dismiss'),patch('vmhand.link.time.sleep'):
                    if ok:
                        link.change(d,action,execute)
                    else:
                        with self.assertRaises(Denied):
                            link.change(d,action,execute)
                self.assertEqual(d.move.call_count,clicks)
