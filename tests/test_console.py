import runpy
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from vmhand.policy import Denied

open_page=runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/console.py'))['open_page']


class LoginPageTests(TestCase):
    def setUp(self):
        self.d=d=Mock(pid=77,frame=1)
        d.name='Synthetic'
        d.owner.return_value=77
        d.open_vm.return_value=(9,10)
        d.menus.return_value={9:10}
        d.selected.return_value=[13]
        d.label.return_value='Settings...'
        d.u.GetMenuItemCount.return_value=14
        d.u.GetMenuItemID.return_value=10410
        d.u.GetMenuState.return_value=0
        d.u.GetWindow.return_value=1
        d.front.return_value=2
        d.cls.side_effect={2:'#32770',3:'SysTabControl32',4:'SysListView32',5:'Button',6:'Button',7:'Edit'}.__getitem__
        d.visible.return_value=[3,4,5,6,7]
        d.u.GetDlgCtrlID.side_effect={3:1000,4:31435,5:31398,6:1000,7:123}.__getitem__
        d.u.IsWindowEnabled.return_value=True
        self.labels={2:'Virtual Machine Settings',5:'Autologin',6:'&Activate'}
        d.text.side_effect=self.labels.__getitem__
        self.tab=0
        self.index=0
        def option(h,label,ordinal,guard,select=False):
            self.assertIn((h,label,ordinal,select),[(3,'Options',2,True),(4,'Autologin',11,False)])
            guard()
            self.tab=1
        def send(h,msg,key,data,flags,ms,out):
            out._obj.value={(3,0x130b):self.tab,(4,0x1004):12,(4,0x100c):self.index}[h,msg]
            return 1
        def post(h,msg,key,data):
            self.assertEqual((h,msg,key,data),(4,0x100,0x28,0x1500001))
            self.index+=1
        d.u.SendMessageTimeoutW.side_effect=send
        d.post.side_effect=post
        self.enterContext(patch.dict(open_page.__globals__,option=option,time=Mock()))

    def test_only_options_navigation_no_enable_or_account_access(self):
        self.assertEqual(open_page(self.d),dict(page='Autologin',configured=False,
                         account_dialog_opened=False,credentials_accessed=False,settings_applied=False))
        self.assertEqual(self.index,10)
        self.assertEqual(self.d.move.call_count,2)

    def test_stop_on_changed_settings_identity(self):
        self.d.u.GetMenuItemID.return_value=10425
        with self.assertRaisesRegex(Denied,'settings_changed'):
            open_page(self.d)
        self.assertEqual(self.d.move.call_count,1)
        self.d.post.assert_not_called()

    def test_unexpected_dialog_or_ambiguous_action_is_not_disabled(self):
        self.labels[6]='OK'
        with self.assertRaisesRegex(Denied,'unsupported_login_action'):
            open_page(self.d)
        self.assertEqual(self.index,10)
