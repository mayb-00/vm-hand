from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

from vmhand.desktop import Desktop
from vmhand.policy import Denied


class DisplayTests(unittest.TestCase):
    def test_one_witnessed_transition_never_retries(self):
        display = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/display.py'))
        move = display['transition']
        a, b, c = ('a'*64, 'b'*64, 'c'*64)
        for before, after, observed, sends in [(a,a,[a],0), ('bad',b,[a],0), (a,b,[c],0), (a,b,[a,c],1)]:
            send = Mock()
            with self.assertRaises(Denied):
                move(Mock(side_effect=observed),send,before,after)
            self.assertEqual(send.call_count,sends)
        send = Mock()
        move(Mock(side_effect=[a,b]),send,a,b)
        send.assert_called_once_with()
        self.assertEqual(set(display['KEYS']),{'space','backspace','sample-6'})

    def test_attention_drift_before_dispatch(self):
        for drift in (False,True):
            d=Mock();d.open_vm.return_value=(9,10);d.menus.return_value={9:10}
            d.selected.side_effect=[[],[0],[1],[2],[4],[5] if drift else [4]]
            d.u.GetMenuItemCount.return_value=14
            d.u.GetMenuItemID.side_effect=lambda menu,i:{2:10402,4:10403,5:10404,8:10406}[i]
            d.label.side_effect=lambda menu,i:{2:'Pause',4:'Send Ctrl+Alt+Del',5:'Grab Input',8:'Capture Screen'}[i]
            d.u.GetMenuState.return_value=0
            if drift:
                with self.assertRaises(Denied):
                    Desktop.attention(d)
            else:
                Desktop.attention(d)
            self.assertEqual([call.args[1] for call in d.move.call_args_list],[40]*4+([] if drift else [13]))
