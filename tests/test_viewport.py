import unittest
from dataclasses import replace
from unittest.mock import Mock, patch

from vmhand.policy import Denied
from vmhand.viewport import Window, discover, select, validate


CHAIN = ('Pane', 'Surface')
FRAME = Window(10, 0, 42, 'VMUIFrame', True, (-1000, 0, 200, 800))
PANE = Window(11, 10, 42, 'Pane', True, (-950, 50, 100, 750))
LEAF = Window(12, 11, 42, 'Surface', True, (-900, 100, 0, 700))
TREE = (FRAME, PANE, LEAF)


class ViewportTests(unittest.TestCase):
    def test_worker_only_for_verified_leaf(self):
        chain = ('VMware.GuestWindow', 'MKSEmbedded')
        parent = replace(PANE, cls=chain[0])
        child = replace(LEAF, cls=chain[1], pid=77, rect=PANE.rect)
        tree = (FRAME, parent, child)
        self.assertEqual(select(10,42,chain,tree,worker=77).hwnd,12)
        for worker in (None, 42, 78, True):
            with self.assertRaises(Denied):
                select(10,42,chain,tree,worker=worker)
        with self.assertRaises(Denied):
            select(10,42,chain,(FRAME,parent,replace(child,rect=LEAF.rect)),worker=77)

    def test_exact_chain_and_physical_probes(self):
        view = select(10, 42, CHAIN, [LEAF, FRAME, PANE, replace(LEAF, hwnd=13, visible=False)])
        self.assertEqual(view.path, TREE)
        self.assertEqual(view.rect, LEAF.rect)
        self.assertEqual(view.probes(), tuple((x, y) for y in (100, 400, 699) for x in (-900, -450, -1)))
        self.assertEqual(validate(view, view, [12] * 9, [12] * 9), view)

    def test_no_default_suffix_or_fuzzy_match(self):
        for chain in (None, (), 'Surface', ('',), ('Pane', 'Surface\0'), ('Surface',),
                      ('Pane', 'surface'), ('Pane', 'Surf*'), ('VMUIFrame', *CHAIN)):
            with self.subTest(chain=chain), self.assertRaises(Denied):
                select(10, 42, chain, TREE)

    def test_wrong_frame_parent_pid_visibility_and_duplicate_handle(self):
        for i, changes in ((0, {'hwnd': 20}), (0, {'cls': 'Other'}), (1, {'parent': 20}),
                           (2, {'parent': 10}), (2, {'hwnd': 11})):
            nodes = list(TREE)
            nodes[i] = replace(nodes[i], **changes)
            with self.assertRaises(Denied):
                select(10, 42, CHAIN, nodes)
        for node in TREE:
            for changes in ({'pid': 43}, {'visible': False}):
                with self.assertRaises(Denied):
                    select(10, 42, CHAIN, [replace(n, **changes) if n is node else n for n in TREE])

    def test_reject_empty_tiny_inverted_and_clipped_clients(self):
        for rect in ((0, 100, 0, 700), (-1, 100, 0, 700), (-900, 700, 0, 100),
                     (-951, 100, 0, 700), (-900, 100, 101, 700), (-900, 100, 0, 751)):
            with self.subTest(rect=rect), self.assertRaises(Denied):
                select(10, 42, CHAIN, (FRAME, PANE, replace(LEAF, rect=rect)))
        with self.assertRaisesRegex(Denied, 'viewport_clipped'):
            select(10, 42, CHAIN, (FRAME, replace(PANE, rect=(-1001, 50, 100, 750)), LEAF))

    def test_ambiguity_precedes_geometry_and_owner_filtering(self):
        for other in (replace(LEAF, hwnd=13, rect=(0, 0, 0, 0)), replace(LEAF, hwnd=13, pid=43)):
            with self.assertRaisesRegex(Denied, 'viewport_ambiguous'):
                select(10, 42, CHAIN, (*TREE, other))
        with self.assertRaisesRegex(Denied, 'viewport_ambiguous'):
            select(10, 42, CHAIN, (*TREE, replace(PANE, hwnd=14), replace(LEAF, hwnd=15, parent=14)))

    def test_hit_evidence_required_both_times(self):
        view = select(10, 42, CHAIN, TREE)
        good = [12] * 9
        for bad in (good[:-1], [None] + good[1:], good[:-1] + [11], good[:4] + [13] + good[5:]):
            for pair in ((good, bad), (bad, good)):
                with self.assertRaisesRegex(Denied, 'viewport_occluded'):
                    validate(view, view, *pair)

    def test_replacement_or_movement_even_with_same_leaf_hits(self):
        first = select(10, 42, CHAIN, TREE)
        for nodes in ((FRAME, replace(PANE, hwnd=14), replace(LEAF, parent=14)),
                      (FRAME, PANE, replace(LEAF, rect=(-899, 100, 0, 700)))):
            with self.assertRaisesRegex(Denied, 'viewport_changed'):
                validate(first, select(10, 42, CHAIN, nodes), [12] * 9, [12] * 9)

    def test_discovery_rechecks_desktop_and_restores_dpi(self):
        d = Mock(frame=10, pid=42)
        d.verify.return_value = [10]
        d.cls.return_value = 'VMUIFrame'
        switch = Mock(side_effect=[5, 4] * 3)
        hit = Mock(return_value=12)
        calls = {'SetThreadDpiAwarenessContext': switch, 'WindowFromPoint': hit}
        with patch('vmhand.viewport.bind', side_effect=lambda u, name, *args: calls[name]), \
                patch('vmhand.viewport._windows', return_value=TREE):
            self.assertEqual(discover(d, list(CHAIN)).hwnd, 12)
            self.assertEqual(d.verify.call_count, 3)
            self.assertEqual(hit.call_count, 18)
            hit.return_value = 11
            with self.assertRaisesRegex(Denied, 'viewport_occluded'):
                discover(d, CHAIN)
            d.cls.return_value = '#32768'
            with self.assertRaisesRegex(Denied, 'menu_already_open'):
                discover(d, CHAIN)
        self.assertEqual([call.args[0] for call in switch.call_args_list], [-4, 5] * 3)
        d.post.assert_not_called()
        d.close.assert_not_called()
