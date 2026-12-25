from unittest import TestCase
from vmhand import vitals
from vmhand.policy import Denied


class Vitals(TestCase):
    def run_trial(self, fault=None):
        now = 0
        guards = []

        def sleep(seconds):
            nonlocal now
            now += 4 if fault == 'pause' and now == 2 else seconds

        def link(frame):
            self.assertRegex(frame, rb'^VS1 [a-f0-9]{32}\n\Z')
            ms = now*1000
            if now == 3:
                if fault == 'reverse':
                    ms = 0
                if fault == 'drift':
                    ms += 2000
            session = b'b' if fault == 'replace' and now == 3 else b'a'
            gap = 4000 if fault == 'gap' and now == 4 else min(ms, 500)
            flags = b'UY' if now != 5 else b'UN'
            return frame[:-1] + b' %s %d %d %d %s\n' % (session*16, ms, 1+ms//500, gap, flags)

        data = vitals.observe(link, 900, lambda: 3071 if fault == 'memory' and now == 3 else 4096,
                              lambda: guards.append(now), lambda: now, sleep)
        self.assertEqual(guards[-1], 900)
        return data

    def test_overlap_without_disclosing_ids(self):
        data = self.run_trial()
        self.assertEqual(data['polls'], 901)
        self.assertEqual(data['guest_span_ms'], 900000)
        self.assertEqual(data['changes'], ['network_available'])
        self.assertEqual(data['last']['console_default_input'], 'unknown')
        self.assertNotIn('a'*16, str(data))

    def test_never_stitch_windows(self):
        for fault in ['reverse', 'drift', 'replace', 'gap', 'pause', 'memory']:
            with self.subTest(fault=fault), self.assertRaises(Denied):
                self.run_trial(fault)

    def test_reject_impossible_timing_or_text(self):
        for data in [b'0 0 0 YY', b'1 2 0 NY', b'1000 1 0 YY', b'500 2 500 NN\nmore',
                     b'500 2 500 XX', b'1200001 2 500 NY', b'1 1 1 YY extra']:
            with self.assertRaises(Denied):
                vitals.sample(lambda frame: frame[:-1] + b' '+b'a'*16+b' '+data+b'\n')
