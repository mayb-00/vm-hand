import unittest

from vmhand.installation import assess


ABSENT = dict(registered=False, version=None, binary_verified=False)
PRESENT = dict(registered=True, version='37.12.456', binary_verified=True)
UPDATED = dict(PRESENT, version='255.255.65535')


class InstallationTests(unittest.TestCase):
    def check(self, code, result, status, before=ABSENT, after=PRESENT,
              running=False, rebooted=False):
        evidence = before.copy(), after.copy()
        report = assess(code, before, after, running, rebooted)
        self.assertEqual((before, after), evidence)
        self.assertEqual(set(report), {'result', 'status', 'next_step'})
        self.assertEqual(report['result'], result)
        self.assertEqual(report['status'], status)
        self.assertIs(type(report['next_step']), str)
        self.assertTrue(report['next_step'].strip())
        for snapshot in evidence:
            if snapshot['version']:
                self.assertNotIn(snapshot['version'], str(report))

    def test_verified_transition_only(self):
        self.check(0, 'success', 'installed')
        self.check(0, 'success', 'installed', after=dict(PRESENT, version='0.0.0'))
        for after in (PRESENT, UPDATED):
            self.check(0, 'success', 'already_present', PRESENT, after)
        for partial in (dict(PRESENT, version=None), dict(PRESENT, binary_verified=False),
                        dict(ABSENT, registered=True), dict(ABSENT, version='1.2.3'),
                        dict(ABSENT, binary_verified=True)):
            self.check(0, 'success', 'inconsistent', after=partial)
            self.check(0, 'success', 'inconsistent', before=partial)
        for before in (ABSENT, PRESENT):
            self.check(0, 'success', 'inconsistent', before, ABSENT)

    def test_process_state(self):
        self.check(None, 'no_exit', 'pending', running=True)
        self.check(None, 'no_exit', 'inconsistent')
        self.check(None, 'no_exit', 'inconsistent', running=True, rebooted=True)
        self.check(0, 'success', 'inconsistent', running=True)
        self.check(1603, 'fatal_error', 'inconsistent', running=True)

    def test_reboot_is_a_gate_not_confirmation(self):
        for code, result in ((3010, 'reboot_required'), (1641, 'reboot_initiated')):
            for after in (ABSENT, PRESENT):
                self.check(code, result, result, after=after)
            self.check(code, result, 'installed', rebooted=True)
            self.check(code, result, 'already_present', PRESENT, UPDATED, rebooted=True)
            self.check(code, result, 'inconsistent', after=ABSENT, rebooted=True)
            self.check(code, result, 'inconsistent', after=dict(ABSENT, binary_verified=True))

    def test_non_success_never_confirms_changes(self):
        for code, result in ((1602, 'cancelled'), (1618, 'installer_busy'),
                             (1603, 'fatal_error'), (4294967295, 'unknown')):
            for snapshot in (ABSENT, PRESENT):
                self.check(code, result, result, snapshot, snapshot)
            for before, after in ((ABSENT, PRESENT), (PRESENT, UPDATED), (PRESENT, ABSENT)):
                self.check(code, result, 'inconsistent', before, after, rebooted=True)
        self.assertEqual(assess(4294967295, ABSENT, ABSENT, False),
                         assess(999, ABSENT, ABSENT, False))

    def test_closed_snapshot_schema(self):
        class Mapping(dict):
            pass

        class Text(str):
            pass

        bad = [None, [], Mapping(PRESENT), {}, dict(PRESENT, extra='private'),
               dict(PRESENT, registered=1), dict(ABSENT, binary_verified=0),
               {Text(k): v for k, v in PRESENT.items()}]
        for key in PRESENT:
            bad.append({k: v for k, v in PRESENT.items() if k != key})
        for version in (True, 123, Text('1.2.3'), '', '1.2', '1.2.3.4', '1.2.3\n',
                        ' 1.2.3', '+1.2.3', '1.02.3', '１.2.3', '1.2.-1', '1.2.3-beta',
                        '256.0.0', '1.256.0', '1.2.65536', '9' * 10000, 'private'):
            bad.append(dict(PRESENT, version=version))
        for snapshot in bad:
            for before, after in ((snapshot, PRESENT), (ABSENT, snapshot)):
                with self.assertRaises(ValueError) as caught:
                    assess(None, before, after, True)
                self.assertNotIn('private', str(caught.exception))

    def test_no_scalar_coercion(self):
        class Code(int):
            pass

        for code in (Code(0), False, True, 0.0, '0', -1, 2**32, []):
            with self.assertRaises(ValueError):
                assess(code, ABSENT, PRESENT, False)
        for flag in (0, 1, None, 'false', []):
            with self.assertRaises(ValueError):
                assess(0, ABSENT, PRESENT, flag)
            with self.assertRaises(ValueError):
                assess(0, ABSENT, PRESENT, False, flag)
