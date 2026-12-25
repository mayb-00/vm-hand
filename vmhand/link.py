"""English Workstation NAT adapter, exact menu identity, no host network configuration."""
import ctypes as c
from ctypes import wintypes as w
import time

from . import network
from .policy import require


class ThreadInfo(c.Structure):
    _fields_ = [('size', w.DWORD), ('flags', w.DWORD), ('active', w.HWND), ('focus', w.HWND),
                ('capture', w.HWND), ('menu', w.HWND), ('move', w.HWND), ('caret', w.HWND), ('rect', w.RECT)]


def configuration(vm):
    rows = network.inspect(vm.vmx).get('adapters', [])
    require(len(rows) == 1 and rows[0]['mode'] == 'nat' and rows[0]['slot'] == 0, 'single_nat_required')
    return rows[0]['start_connected']


def dismiss(d):
    info = ThreadInfo()
    info.size = c.sizeof(info)
    thread = d.u.GetWindowThreadProcessId(d.frame, None)
    require(thread and d.u.GetGUIThreadInfo(thread, c.byref(info)) and info.active == d.frame and info.menu
            and d.cls(info.menu) == 'unibar.menuMessageWindow' and d.owner(info.menu) == d.pid, 'menu_owner_changed')
    d.post(info.menu, 0x1f, 0, 0)  # WM_CANCELMODE on the validated menu owner only
    time.sleep(.5)
    d.menus(0)


def inspect_menu(d):
    main, top = d.open_vm()
    u = d.u
    for i in (0, 1):
        d.move(top, 0x28, 0x1500001)
        require(d.menus(1) == {main:top} and d.selected(main) == [i], 'device_menu_changed')
    d.move(top, 0x27, 0x14d0001)
    devices = u.GetSubMenu(main, 1)
    menus = d.menus(2)
    require(menus.get(main) == top and devices in menus and d.selected(devices) == [0] and
            u.GetMenuItemCount(devices) == 3 and
            [i for i in range(3) if d.label(devices, i) == 'Network Adapter'] == [1], 'unsupported_devices')
    d.move(menus[devices], 0x28, 0x1500001)
    require(d.selected(devices) == [1], 'adapter_not_selected')
    d.move(menus[devices], 0x27, 0x14d0001)
    adapter = u.GetSubMenu(devices, 1)
    entries = d.menus(3)
    require(adapter in entries and all(entries.get(k) == v for k,v in menus.items()), 'adapter_menu_changed')

    def review():
        require(d.menus(3) == entries and d.selected(main) == [1] and d.selected(devices) == [1] and
                d.selected(adapter) == [0] and d.label(main, 1) == 'Removable Devices' and
                d.label(devices, 1) == 'Network Adapter' and u.GetSubMenu(main, 1) == devices and
                u.GetSubMenu(devices, 1) == adapter, 'adapter_menu_changed')
        require(u.GetMenuItemCount(adapter) == 2 and d.label(adapter, 1) == 'Settings...' and
                u.GetMenuItemID(adapter, 1) == 10443 and u.GetMenuItemID(adapter, 0) == 10442 and
                not u.GetMenuState(adapter, 0, 1024) & 3, 'adapter_control_changed')
        label = d.label(adapter, 0)
        require(label in ('Connect', 'Disconnect'), 'unsupported_adapter_action')
        return label

    return review, entries[adapter]


def change(d, action, execute):
    require(action in ('link_up', 'link_down'), 'invalid_link_action')
    expected = 'Connect' if action == 'link_up' else 'Disconnect'
    review, popup = inspect_menu(d)
    initial = review()
    if not execute or initial != expected:
        dismiss(d)
        require(initial == expected, 'link_already_at_goal')
        return
    d.guard()
    require(review() == expected, 'link_changed')
    d.move(popup, 13, 0x1c0001)
    time.sleep(1)
    d.menus(0)
    d.guard()
    after, _ = inspect_menu(d)
    observed = after()
    dismiss(d)
    require(observed != expected, 'link_not_verified')
    d.guard()
