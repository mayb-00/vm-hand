"""Open only the vendor Autologin settings page for a trusted local operator.

No account dialog, credentials, policy changes, confirmation or guest input.
"""
import argparse
import ctypes as c
from ctypes import wintypes as w
import json
import os
from pathlib import Path
import time
from uuid import UUID

from vmhand.desktop import Desktop
from vmhand.engine import Engine
from vmhand.msaa import Variant
from vmhand.panel import bind, verify_config
from vmhand.policy import Denied, load, require
from vmhand.workstation import parse_list


def option(hwnd, label, ordinal, guard, select=False):
    # IAccessible, OBJID_CLIENT. Never query a field or a value on the account dialog.
    acc, auto = c.WinDLL('oleacc'), c.WinDLL('oleaut32')
    obj = c.c_void_p()
    iid = UUID('618736e0-3c3d-11cf-810c-00aa00389b71').bytes_le
    get = bind(acc,'AccessibleObjectFromWindow',c.c_long,w.HWND,w.DWORD,c.c_void_p,c.c_void_p)
    require(get(hwnd,0xfffffffc,iid,c.byref(obj))==0 and obj.value,'options_unavailable')
    table = c.cast(obj,c.POINTER(c.POINTER(c.c_void_p))).contents
    def call(slot,*types):
        return c.WINFUNCTYPE(c.c_long,c.c_void_p,*types)(table[slot])
    try:
        count = c.c_long()
        require(call(8,c.c_void_p)(obj,c.byref(count))==0 and ordinal<=count.value<=32,'options_layout')
        matches=[]
        for index in range(1,count.value+1):
            value = c.c_void_p()
            try:
                child = Variant(vt=3,value=index)
                require(call(10,Variant,c.c_void_p)(obj,child,c.byref(value))==0 and value.value,'options_label')
                size=bind(auto,'SysStringLen',c.c_uint,c.c_void_p)(value)
                require(0<size<=256,'options_label')
                if c.wstring_at(value,size).replace('&','')==label:
                    matches.append(index)
            finally:
                if value.value:
                    bind(auto,'SysFreeString',None,c.c_void_p)(value)
        require(matches==[ordinal],'options_layout')
        if select:
            require((label,ordinal)==('Options',2),'invalid_selection')
            guard()
            require(call(21,c.c_long,Variant)(obj,3,Variant(vt=3,value=ordinal))==0,'tab_selection_failed')
    finally:
        call(2)(obj)


def open_page(d):
    u=d.u
    menu,top=d.open_vm()
    d.move(top,0x26,0x1480001)
    d.guard()
    require(d.menus(1)=={menu:top} and u.GetMenuItemCount(menu)==14 and d.selected(menu)==[13]
            and d.label(menu,13)=='Settings...' and u.GetMenuItemID(menu,13)==10410
            and not u.GetMenuState(menu,13,1024)&3,'settings_changed')
    d.move(top,13,0x1c0001)
    time.sleep(1.1)
    dialog=d.front()
    def guard():
        d.verify(dialog)
        require(d.cls(dialog)=='#32770' and d.owner(dialog)==d.pid and u.GetWindow(dialog,4)==d.frame
                and d.text(dialog) in ('Virtual Machine Settings',d.name+' - Virtual Machine Settings'),
                'settings_dialog_changed')
    def find(cls,idx):
        guard()
        matches=[h for h in d.visible(dialog) if d.cls(h)==cls and u.GetDlgCtrlID(h)==idx]
        require(len(matches)==1 and u.IsWindowEnabled(matches[0]),'control_not_unique')
        return matches[0]
    def query(h,msg,key=0,data=0):
        result=c.c_ssize_t()
        require(d.owner(h)==d.pid and u.SendMessageTimeoutW(h,msg,key,data,3,400,c.byref(result)), 'control_timeout')
        return result.value
    tab=find('SysTabControl32',1000)
    require(query(tab,0x130b)==0,'settings_not_initial')
    option(tab,'Options',2,guard,True)
    time.sleep(.65)
    choices=find('SysListView32',31435)
    option(choices,'Autologin',11,guard)
    for index in range(11):
        require(find('SysTabControl32',1000)==tab and query(tab,0x130b)==1 and
                find('SysListView32',31435)==choices and query(choices,0x1004)==12 and
                query(choices,0x100c,-1,2)==query(choices,0x100c,-1,1)==index,'options_changed')
        if index<10:
            d.post(choices,0x100,0x28,0x1500001)
            time.sleep(.18)
    time.sleep(.5)
    d.guard()
    require(d.text(find('Button',31398)).replace('&','')=='Autologin','page_not_verified')
    # Only read the verb. The status text may contain the account name.
    verb=d.text(find('Button',1000)).replace('&','')
    require(verb in ('Activate','Enable','Disable','Deactivate'),'unsupported_login_action')
    guard()
    return dict(page='Autologin', configured=verb in ('Disable','Deactivate'),
                account_dialog_opened=False, credentials_accessed=False, settings_applied=False)


def main():
    cli=argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('--config',type=Path,required=True)
    cli.add_argument('--baseline',type=int,required=True)
    cli.add_argument('--open-settings',action='store_true')
    cli.add_argument('vm')
    args=cli.parse_args()
    try:
        require(os.name=='nt' and c.sizeof(c.c_void_p)==8,'windows_x64_required')
        policy=load(args.config)
        vm=policy.target(args.vm)
        require(len(policy.targets)==1 and not vm.actions and not vm.experiment and vm.pipe,'dedicated_readonly_policy')
        engine=Engine(policy)
        def guard():
            policy.current()
            state=engine.inspect(args.vm)
            require(not state['held'] and state['power']=='running' and state['host_available_mib']>=3072,'review_state')
            raw=engine.backend.vmrun('list')
            require(len(raw.splitlines())==2 and parse_list(raw,vm.vmx),'dedicated_guest_required')
            require(engine.baseline_check(args.vm,args.baseline)['current'],'baseline_changed')
            verify_config(vm)
        guard()
        if not args.open_settings:
            print(json.dumps(dict(vm=args.vm,settings_opened=False,login='not_tested')))
            return
        ole=c.WinDLL('ole32')
        require(ole.CoInitializeEx(None,2) in (0,1),'apartment_unavailable')
        try:
            dpi=bind(c.windll.user32,'SetThreadDpiAwarenessContext',c.c_void_p,c.c_void_p)
            old=dpi(-4)
            require(old,'dpi_unavailable')
            try:
                desktop=Desktop(policy.binary('vmware'),vm.vmx.stem,guard)
                try:
                    print(json.dumps(open_page(desktop)))
                finally:
                    desktop.close()
            finally:
                dpi(old)
        finally:
            ole.CoUninitialize()
    except Denied as exc:
        cli.exit(1,f'{exc}: inspect the original window; no fallback.\n')
    except Exception:
        cli.exit(1,'Inspect the original window; no fallback.\n')


if __name__=='__main__':
    main()
