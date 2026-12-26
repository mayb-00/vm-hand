import runpy
from pathlib import Path
import unittest
from unittest.mock import Mock

from vmhand.policy import Denied

SIGN = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/signin.py'))


class SignInTests(unittest.TestCase):
    def exercise(self, sequence, sample=False, fail=None):
        child = Mock()
        child.wait.return_value = 60
        self.signals, self.frames = [], []
        def witness(n):
            self.frames.append(n)
            if fail == n:
                raise Denied('unconfirmed')
        SIGN['gated'](child, [0,1,2], Mock(side_effect=sequence), self.signals.append, witness, sample)

    def test_rehearsal_never_enters(self):
        self.exercise([0]*6+[2], sample=True)
        self.assertEqual(self.frames,[0,1,2,3,2,1,0])
        self.assertEqual(len(self.signals),6)
        with self.assertRaises(Denied):
            self.exercise([0,1], sample=True)
        self.assertEqual(len(self.signals),1)

    def test_submit_only_after_last_mask(self):
        self.exercise([0,0,0,1])
        self.assertEqual(self.frames,[0,1,2,3])
        with self.assertRaises(Denied):
            self.exercise([0,0,1],fail=2)
        self.assertEqual(len(self.signals),2)
        for seq in ([1],[2],[258],[0,2],[0]*25):
            with self.assertRaises(Denied):
                self.exercise(seq)

    def test_consent_is_not_inferred(self):
        for value in (None,1,'yes',False):
            with self.assertRaisesRegex(Denied,'hid_consent_required'):
                SIGN['run'](None,None,None,None,None,None,None,None,sample=False,dedicated_hid_consent=value)

    def test_synthetic_mask_and_caret(self):
        try:
            from PIL import Image,ImageDraw
        except ImportError:
            self.skipTest('optional console image backend')
        empty=Image.new('RGB',(350,61),'navy')
        masked=empty.copy();draw=ImageDraw.Draw(masked)
        draw.rectangle((39,25,44,30),fill='white')
        draw.line((47,19,47,38),fill='white')
        check=SIGN['verify_field']
        check(masked,empty,masked,1)
        with self.assertRaises(Denied):
            check(masked,empty,masked,2)
        drift=masked.copy();ImageDraw.Draw(drift).rectangle((270,0,340,60),fill='red')
        with self.assertRaises(Denied):
            check(drift,empty,masked,1)
