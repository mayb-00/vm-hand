"""Read just the VM menu entry on a pre-validated Workstation toolbar, Windows x64."""
import ctypes as c
from ctypes import wintypes as w
from uuid import UUID

from .panel import bind
from .policy import require


class Variant(c.Structure):
    _fields_ = [('vt', c.c_uint16), ('reserved', c.c_uint16 * 3),
                ('value', c.c_int64), ('extra', c.c_int64)]


def locate(toolbar):
    require(c.sizeof(c.c_void_p) == 8 and c.sizeof(Variant) == 24, 'windows_x64_required')
    ole = c.WinDLL('ole32')
    auto = c.WinDLL('oleaut32')
    acc = c.WinDLL('oleacc')
    hr = ole.CoInitializeEx(None, 2)
    require(hr in (0, 1), 'apartment_unavailable')
    try:
        obj = c.c_void_p()
        # IID_IAccessible, OBJID_CLIENT
        iid = UUID('618736e0-3c3d-11cf-810c-00aa00389b71').bytes_le
        get = bind(acc, 'AccessibleObjectFromWindow', c.c_long, w.HWND, w.DWORD, c.c_void_p, c.c_void_p)
        require(get(toolbar, 0xfffffffc, iid, c.byref(obj)) == 0 and obj.value, 'msaa_unavailable')
        table = c.cast(obj, c.POINTER(c.POINTER(c.c_void_p))).contents

        def call(index, *types):
            return c.WINFUNCTYPE(c.c_long, c.c_void_p, *types)(table[index])

        try:
            number = c.c_long()
            require(call(8, c.c_void_p)(obj, c.byref(number)) == 0 and 1 <= number.value <= 32, 'toolbar_layout')
            matches = []
            for index in range(1, number.value + 1):
                child = Variant(vt=3, value=index)
                text = c.c_void_p()
                try:
                    require(call(10, Variant, c.c_void_p)(obj, child, c.byref(text)) == 0 and text.value,
                            'toolbar_label')
                    n = bind(auto, 'SysStringLen', c.c_uint, c.c_void_p)(text)
                    require(n <= 128, 'toolbar_label')
                    if c.wstring_at(text, n).replace('&', '') == 'VM':
                        matches.append(child)
                finally:
                    if text.value:
                        bind(auto, 'SysFreeString', None, c.c_void_p)(text)
            require(len(matches) == 1, 'vm_menu_ambiguous')
            child = matches[0]
            for index, expected in ((13, 12), (14, 0)):  # ROLE_SYSTEM_MENUITEM, normal
                value = Variant()
                try:
                    require(call(index, Variant, c.c_void_p)(obj, child, c.byref(value)) == 0 and
                            value.vt == 3 and value.value == expected, 'vm_menu_disabled')
                finally:
                    auto.VariantClear(c.byref(value))
            bounds = [c.c_long() for _ in range(4)]
            location = call(22, *([c.c_void_p] * 4), Variant)
            require(location(obj, *(c.byref(v) for v in bounds), child) == 0, 'vm_menu_location')
            x, y, width, height = (v.value for v in bounds)
            hit = Variant()
            try:
                test = call(24, c.c_long, c.c_long, c.c_void_p)  # IAccessible::accHitTest
                require(test(obj, x + width // 2, y + height // 2, c.byref(hit)) == 0 and
                        hit.vt == 3 and hit.value == child.value, 'vm_menu_hit_mismatch')
            finally:
                auto.VariantClear(c.byref(hit))
            return x, y, width, height
        finally:
            call(2)(obj)
    finally:
        ole.CoUninitialize()
