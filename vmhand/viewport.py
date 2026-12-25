"""Read-only Workstation client discovery. No default or inferred console class.

The caller supplies direct child classes in order, excluding VMUIFrame. Bounds
are physical screen pixels, right/bottom exclusive. Hit tests sample visibility;
they cannot certify every pixel or identify a guest framebuffer inside the client.
"""
import ctypes as c
import io
from pathlib import Path
import re
from ctypes import wintypes as w
from dataclasses import dataclass

from .desktop import Desktop
from .panel import bind
from .policy import digest, require
from .screen import normalize


@dataclass(frozen=True)
class Window:
    hwnd: int
    parent: int
    pid: int
    cls: str
    visible: bool
    rect: tuple[int, int, int, int]


@dataclass(frozen=True)
class Viewport:
    path: tuple[Window, ...]  # frame through leaf, including intermediate identities

    @property
    def hwnd(self):
        return self.path[-1].hwnd

    @property
    def rect(self):
        return self.path[-1].rect

    def probes(self):
        left, top, right, bottom = self.rect
        return tuple((x, y) for y in (top, (top + bottom) // 2, bottom - 1)
                     for x in (left, (left + right) // 2, right - 1))


def _chain(classes):
    require(isinstance(classes, (tuple, list)) and 1 <= len(classes) <= 256 and
            all(isinstance(s, str) and s.strip() and len(s) <= 256 and '\x00' not in s
                for s in classes), 'viewport_classes')
    return tuple(classes)


def select(frame, pid, classes, windows, *, worker=None):
    """Pure selection over the frame and descendants; never rank by area or hits."""
    classes = _chain(classes)
    nodes = tuple(windows)
    by_handle = {node.hwnd: node for node in nodes}
    require(len(by_handle) == len(nodes) and all(h > 0 for h in by_handle), 'viewport_identity')
    root = by_handle.get(frame)
    require(root and root.visible and root.cls == 'VMUIFrame' and root.pid == pid and pid > 0
            and not root.parent, 'viewport_frame')
    paths = {frame: (root,)}
    for cls in classes:
        paths = {n.hwnd: paths[n.parent] + (n,) for n in nodes
                 if n.visible and n.parent in paths and n.cls == cls}
    require(paths, 'viewport_missing')
    require(len(paths) == 1, 'viewport_ambiguous')
    path, = paths.values()
    if worker is not None:
        require(type(worker) is int and worker > 0 and worker != pid and
                classes[-2:] == ('VMware.GuestWindow', 'MKSEmbedded') and
                all(n.pid == pid for n in path[:-1]) and path[-1].pid == worker and
                path[-1].rect == path[-2].rect, 'viewport_identity')
    else:
        require(all(n.pid == pid for n in path), 'viewport_identity')
    for i, node in enumerate(path):
        require(len(node.rect) == 4 and all(type(v) is int and -(2**31) <= v < 2**31
                                           for v in node.rect), 'viewport_bounds')
        l, t, r, b = node.rect
        require(r - l >= 3 and b - t >= 3, 'viewport_bounds')
        if i:
            left, top, right, bottom = path[i - 1].rect
            require(left <= l and top <= t and r <= right and b <= bottom, 'viewport_clipped')
    return Viewport(path)


def validate(first, second, first_hits, second_hits):
    """Pure stability check. Hits are HWNDs in Viewport.probes() order."""
    require(first == second, 'viewport_changed')
    expected = (first.hwnd,) * len(first.probes())
    require(tuple(first_hits) == expected == tuple(second_hits), 'viewport_occluded')
    return first


def _windows(desktop):
    u = desktop.u
    visible = bind(u, 'IsWindowVisible', w.BOOL, w.HWND)
    ancestor = bind(u, 'GetAncestor', w.HWND, w.HWND, w.UINT)
    bind(u, 'GetWindowThreadProcessId', w.DWORD, w.HWND, c.POINTER(w.DWORD))
    bounds = bind(u, 'GetClientRect', w.BOOL, w.HWND, c.POINTER(w.RECT))
    screen = bind(u, 'ClientToScreen', w.BOOL, w.HWND, c.POINTER(w.POINT))
    name = bind(u, 'GetClassNameW', c.c_int, w.HWND, w.LPWSTR, c.c_int)
    # Unlike Desktop.visible, retain foreign children until ambiguity is ruled out.
    handles = [desktop.frame]
    callback = c.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)

    @callback
    def visit(hwnd, _):
        handles.append(hwnd)
        return len(handles) <= 257

    # EnumChildWindows' return value is documented as unused.
    bind(u, 'EnumChildWindows', w.BOOL, w.HWND, callback, w.LPARAM)(desktop.frame, visit, 0)
    require(len(handles) <= 257, 'window_limit')
    for hwnd in handles:
        if not visible(hwnd):
            continue
        require(ancestor(hwnd, 2) == desktop.frame, 'viewport_frame')  # GA_ROOT
        buf = c.create_unicode_buffer(258)
        require(0 < name(hwnd, buf, len(buf)) < len(buf) - 1, 'window_changed')
        rect = w.RECT()
        require(bounds(hwnd, c.byref(rect)), 'viewport_bounds')
        start, end = w.POINT(rect.left, rect.top), w.POINT(rect.right, rect.bottom)
        require(screen(hwnd, c.byref(start)) and screen(hwnd, c.byref(end)), 'viewport_bounds')
        # GA_PARENT excludes owners. The verified frame is the traversal root.
        parent = 0 if hwnd == desktop.frame else ancestor(hwnd, 1)
        require((hwnd == desktop.frame or parent) and visible(hwnd), 'window_changed')
        yield Window(hwnd, parent, desktop.owner(hwnd), buf.value, True,
                     (start.x, start.y, end.x, end.y))


def discover(desktop: Desktop, classes, *, worker=None) -> Viewport:
    """Borrow a validated Windows x64 Desktop; do not close or activate it."""
    classes = _chain(classes)
    switch = bind(desktop.u, 'SetThreadDpiAwarenessContext', c.c_void_p, c.c_void_p)
    hit = bind(desktop.u, 'WindowFromPoint', w.HWND, w.POINT)

    def verify():
        require(not any(desktop.cls(h) == '#32768' for h in desktop.verify()), 'menu_already_open')

    def observe():
        view = select(desktop.frame, desktop.pid, classes, _windows(desktop), worker=worker)
        return view, tuple(hit(w.POINT(x, y)) for x, y in view.probes())

    previous = switch(-4)  # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
    require(previous, 'dpi_switch_failed')
    try:
        verify()
        first, before = observe()
        verify()
        second, after = observe()
        verify()
        return validate(first, second, before, after)
    finally:
        require(switch(previous), 'dpi_restore_failed')


def console(desktop, binary, expected):
    """Bind an embedded VMX child to an already verified Workstation frame."""
    desktop.verify()
    nodes = tuple(_windows(desktop))
    leaves = [n for n in nodes if n.cls == 'MKSEmbedded']
    require(len(leaves) == 1, 'viewport_ambiguous')
    leaf = leaves[0]
    by_id = {n.hwnd: n for n in nodes}
    guest = by_id.get(leaf.parent)
    atl = guest and by_id.get(guest.parent)
    require(atl and re.fullmatch(r'ATL:[A-F0-9]{16}', atl.cls), 'viewport_identity')
    classes = ('VMUIView', 'AtlAxWin140', atl.cls, 'VMware.GuestWindow', 'MKSEmbedded')
    k = desktop.kernel
    proc = bind(k, 'OpenProcess', w.HANDLE, w.DWORD, w.BOOL, w.DWORD)(0x101000, False, leaf.pid)
    require(proc, 'viewport_identity')
    try:
        size = w.DWORD(32768)
        buf = c.create_unicode_buffer(size.value)
        query = bind(k, 'QueryFullProcessImageNameW', w.BOOL, w.HANDLE, w.DWORD, w.LPWSTR, c.c_void_p)
        require(query(proc, 0, buf, c.byref(size)) and Path(buf.value) == binary and
                binary.name.lower() == 'vmware-vmx.exe' and digest(binary) == expected, 'viewport_identity')
        view = discover(desktop, classes, worker=leaf.pid)
        require(view.hwnd == leaf.hwnd and k.WaitForSingleObject(w.HANDLE(proc), 0) == 258, 'viewport_changed')
        return view
    finally:
        bind(k, 'CloseHandle', w.BOOL, w.HANDLE)(proc)


def capture(desktop, binary, expected):
    """Return a private PNG to the local operator. Never capture the host desktop."""
    from PIL import ImageGrab
    desktop.guard()
    before = console(desktop, binary, expected)
    left, top, right, bottom = before.rect
    size = (right-left, bottom-top)
    require(0 < size[0] <= 8192 and 0 < size[1] <= 8192 and size[0]*size[1] <= 16777216,
            'viewport_bounds')
    with ImageGrab.grab(window=before.hwnd) as image:
        require(before == console(desktop, binary, expected) and image.size == size, 'viewport_changed')
        desktop.guard()
        with io.BytesIO() as output:
            image.save(output, format='PNG')
            return normalize(output.getvalue())
