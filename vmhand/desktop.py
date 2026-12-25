"""English Workstation interactive soft shutdown. No global input, images or hard-off fallback."""
import ctypes as c
from ctypes import wintypes as w
import os
import re
from pathlib import Path
import time

from .msaa import locate
from .panel import bind
from .policy import require


def message_ok(name, body):
    text = ' '.join(body.lower().split())
    return (bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{2,63}', name)) and
            len(text) <= 350 and text.startswith('are you sure') and
            'shut down' in text and 'guest' in text and
            bool(re.search(r'(?<![\w.-])' + re.escape(name.lower()) + r'(?![\w.-])', text)) and
            not any(token in text for token in ('power off', 'force', 'reset', 'suspend', 'delete', 'restart')))


def toolbar_point(u, bar):
    # IAccessible returns physical screen pixels. PostMessage needs client pixels
    # in the receiving toolbar's own coordinate space, not the Python process's.
    context = bind(u, 'GetWindowDpiAwarenessContext', c.c_void_p, w.HWND)(bar)
    awareness = bind(u, 'GetAwarenessFromDpiAwarenessContext', c.c_int, c.c_void_p)
    require(context and awareness(context) == 2, 'unsupported_dpi_context')
    switch = bind(u, 'SetThreadDpiAwarenessContext', c.c_void_p, c.c_void_p)
    previous = switch(context)
    require(previous, 'dpi_switch_failed')
    try:
        x, y, width, height = locate(bar)
        require(10 <= width <= 256 and 10 <= height <= 128, 'menu_bounds')
        point = w.POINT(x + width // 2, y + height // 2)
        window = bind(u, 'WindowFromPoint', w.HWND, w.POINT)
        rect = w.RECT()
        require(window(point) == bar and u.ScreenToClient(bar, c.byref(point)) and
                u.GetClientRect(bar, c.byref(rect)) and
                0 <= point.x < min(32768, rect.right) and 0 <= point.y < min(32768, rect.bottom), 'menu_occluded')
        return bar, point.x | (point.y << 16)
    finally:
        require(switch(previous), 'dpi_restore_failed')


class Desktop:
    def __init__(self, exe, name, guard, *, home=False):
        require(os.name == 'nt' and c.sizeof(c.c_void_p) == 8, 'windows_x64_required')
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{2,63}', name), 'unsupported_display_name')
        self.name, self.guard = name, guard
        u = self.u = c.WinDLL('user32', use_last_error=True)
        self.kernel = c.WinDLL('kernel32', use_last_error=True)
        self.front = bind(u, 'GetForegroundWindow', w.HWND)
        self.frame = self.front()
        require(self.frame and self.cls(self.frame) == 'VMUIFrame', 'needs_workstation_foreground')
        self.pid = self.owner(self.frame)
        k = self.kernel
        self.process = bind(k, 'OpenProcess', w.HANDLE, w.DWORD, w.BOOL, w.DWORD)(0x101000, False, self.pid)
        require(self.process, 'gui_owner_unknown')
        try:
            buf = c.create_unicode_buffer(32768)
            size = w.DWORD(len(buf))
            image = bind(k, 'QueryFullProcessImageNameW', w.BOOL, w.HANDLE, w.DWORD, w.LPWSTR, c.c_void_p)
            require(image(self.process, 0, buf, c.byref(size)) and Path(buf.value) == exe, 'gui_owner_unknown')
            self.verify(home=home)
        except BaseException:
            self.close()
            raise

    def close(self):
        bind(self.kernel, 'CloseHandle', w.BOOL, w.HANDLE)(self.process)

    def cls(self, hwnd):
        buf = c.create_unicode_buffer(128)
        require(self.u.GetClassNameW(hwnd, buf, len(buf)), 'window_changed')
        return buf.value

    def owner(self, hwnd):
        pid = w.DWORD()
        require(self.u.GetWindowThreadProcessId(hwnd, c.byref(pid)), 'window_changed')
        return pid.value

    def visible(self, parent=None):
        windows = []
        callback = c.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
        pid = w.DWORD()

        @callback
        def visit(h, _):
            if self.u.IsWindowVisible(h) and self.u.GetWindowThreadProcessId(h, c.byref(pid)) and pid.value == self.pid:
                windows.append(h)
            return len(windows) <= 256

        if parent is None:
            require(self.u.EnumWindows(visit, 0), 'enumeration_failed')
        else:
            self.u.EnumChildWindows(parent, visit, 0)
        require(len(windows) <= 256, 'window_limit')
        return windows

    def text(self, hwnd):
        buf = c.create_unicode_buffer(1024)
        n = c.c_size_t()
        require(self.owner(hwnd) == self.pid and self.u.SendMessageTimeoutW(hwnd, 13, len(buf), buf, 3, 400,
                c.byref(n)) and 0 < n.value < len(buf) - 1, 'text_unavailable')
        return buf.value

    def verify(self, dialog=None, *, home=False):
        wait = bind(self.kernel, 'WaitForSingleObject', w.DWORD, w.HANDLE, w.DWORD)
        require(wait(self.process, 0) == 258, 'gui_replaced')
        frame = self.frame
        require(self.front() == (dialog or frame) and self.owner(frame) == self.pid and
                self.cls(frame) == 'VMUIFrame' and not self.u.IsIconic(frame) and
                bool(self.u.IsWindowEnabled(frame)) == (dialog is None), 'foreground_changed')
        expected = 'VMware Workstation' if home else self.name + ' - VMware Workstation'
        require(self.text(frame) == expected, 'active_vm_mismatch')
        top = self.visible()
        require([h for h in top if self.cls(h) == 'VMUIFrame'] == [frame] and
                [h for h in top if self.cls(h) == '#32770'] == ([dialog] if dialog else []), 'dialog_changed')
        return top

    def entry(self):
        require(not any(self.cls(h) == '#32768' for h in self.verify()), 'menu_already_open')
        bars = [h for h in self.visible(self.frame) if self.cls(h) == 'wui.unibar.Toolbar']
        require(len(bars) == 1, 'missing_toolbar')
        return toolbar_point(self.u, bars[0])

    def post(self, h, msg, key, data):
        require(self.owner(h) == self.pid and self.u.PostMessageW(h, msg, key, data), 'post_failed')

    def menus(self, count):
        result = {}
        for h in self.verify():
            if self.cls(h) == '#32768':
                handle = c.c_size_t()
                require(self.u.SendMessageTimeoutW(h, 0x1e1, 0, 0, 3, 400, c.byref(handle)) and
                        handle.value and handle.value not in result, 'menu_changed')
                result[handle.value] = h
        require(len(result) == count, 'menu_changed')
        return result

    def label(self, menu, index):
        buf = c.create_unicode_buffer(128)
        require(0 < self.u.GetMenuStringW(menu, index, buf, len(buf), 1024) < 127, 'menu_label')
        return buf.value.replace('&', '').split('\t')[0].strip()

    def selected(self, menu):
        count = self.u.GetMenuItemCount(menu)
        require(2 <= count <= 128, 'menu_changed')
        return [i for i in range(count) if self.u.GetMenuState(menu, i, 1024) & 128]

    def move(self, hwnd, key, scan):
        self.verify()
        require(self.cls(hwnd) == '#32768', 'not_menu')
        self.post(hwnd, 0x100, key, scan)
        time.sleep(.45)

    def open_vm(self):
        bar, point = self.entry()
        self.guard()
        require((bar, point) == self.entry(), 'menu_moved')
        for msg, down in ((0x200, 0), (0x201, 1), (0x202, 0)):
            self.post(bar, msg, down, point)
        time.sleep(.55)
        (m, top), = self.menus(1).items()
        require([self.label(m, i) for i in (0, 1, 7)] == ['Power', 'Removable Devices', 'Snapshot']
                and not self.selected(m), 'unexpected_menu')
        return m, top

    def attention(self):
        """Send the vendor's secure attention command only to the verified VM."""
        m, top = self.open_vm()

        def review(selected):
            require(self.menus(1) == {m: top} and self.u.GetMenuItemCount(m) == 14 and
                    self.selected(m) == selected, 'attention_menu_changed')
            for index, name, ident in ((2, 'Pause', 10402), (4, 'Send Ctrl+Alt+Del', 10403),
                                       (5, 'Grab Input', 10404), (8, 'Capture Screen', 10406)):
                require(self.label(m, index) == name and self.u.GetMenuItemID(m, index) == ident,
                        'attention_menu_changed')
            require(not self.u.GetMenuState(m, 4, 1024) & 3, 'attention_disabled')

        review([])
        for pos in (0, 1, 2, 4):
            self.move(top, 0x28, 0x1500001)
            review([pos])
        self.guard()
        review([4])
        self.move(top, 13, 0x1c0001)

    def open_power(self):
        m, top = self.open_vm()
        self.move(top, 0x28, 0x1500001)
        require(self.menus(1) == {m: top} and self.selected(m) == [0] and self.label(m, 0) == 'Power', 'power_menu')
        self.move(top, 0x27, 0x14d0001)
        sub = self.u.GetSubMenu(m, 0)
        items = self.menus(2)
        require(items.get(m) == top and sub in items and self.selected(sub) == [0], 'submenu_changed')
        return m, sub, items

    def start(self, *, resume=False):
        m, sub, items = self.open_power()

        def review():
            require(self.menus(2) == items and self.selected(m) == [0] and self.selected(sub) == [0] and
                    self.label(m, 0) == 'Power', 'power_menu_changed')
            for index, name, ident, enabled in ((0, 'Resume Guest' if resume else 'Start Up Guest', 10420, True),
                                                (1, 'Shut Down Guest', 10421, False),
                                                (5, 'Resume' if resume else 'Power On', 10424, True),
                                                (6, 'Power Off', 10425, resume),
                                                (10, 'Power On to Firmware', 10428, not resume)):
                require(self.label(sub, index) == name and self.u.GetMenuItemID(sub, index) == ident and
                        bool(self.u.GetMenuState(sub, index, 1024) & 3) != enabled, 'cold_menu_unverified')
        review()
        self.guard()
        review()
        self.move(items[sub], 13, 0x1c0001)

    def prepare(self):
        m, sub, items = self.open_power()
        self.move(items[sub], 0x28, 0x1500001)

        def review():
            require(self.menus(2) == items and self.selected(m) == [0] and self.selected(sub) == [1] and
                    self.label(m, 0) == 'Power' and self.label(sub, 1) == 'Shut Down Guest' and
                    self.label(sub, 6) == 'Power Off' and self.u.GetMenuItemID(sub, 1) == 10421 and
                    self.u.GetMenuItemID(sub, 6) == 10425 and not self.u.GetMenuState(sub, 1, 1024) & 3,
                    'soft_action_unverified')
        review()
        return review, items[sub]

    def confirmation(self):
        h = self.front()
        require(h and self.cls(h) == '#32770' and self.u.GetWindow(h, 4) == self.frame and
                self.u.IsWindowEnabled(h), 'unexpected_confirmation')
        self.verify(h)
        buttons, bodies = {}, []
        for child in self.visible(h):
            if self.cls(child) == 'VMwareStaticLink':
                bodies.append(self.text(child))
            if self.cls(child) == 'Button':
                key = self.text(child).replace('&', '').lower().strip()
                require(key not in buttons, 'ambiguous_button')
                buttons[key] = child
        require(len(bodies) == 1 and message_ok(self.name, bodies[0]) and
                set(buttons) == {'shut down', 'cancel', 'do not show this message again'}, 'confirmation_mismatch')
        b = buttons['shut down']
        checked = c.c_size_t()
        require(self.u.SendMessageTimeoutW(buttons['do not show this message again'], 240, 0, 0, 3, 400,
                c.byref(checked)) and checked.value == 0 and self.u.GetDlgCtrlID(b) == 7001 and
                self.u.GetParent(b) == h and self.u.IsWindowEnabled(b), 'confirmation_changed')
        return h, b

    def shutdown(self):
        review, popup = self.prepare()
        self.guard()
        review()
        self.move(popup, 13, 0x1c0001)
        time.sleep(.6)
        h, b = self.confirmation()
        self.guard()
        require(self.confirmation() == (h, b), 'confirmation_changed')
        self.post(b, 0xf5, 0, 0)
