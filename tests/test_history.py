import tempfile
from pathlib import Path
import unittest

from vmhand import history


def row(second, body):
    return f'2024-01-01T10:12:{second:02}.123Z -I test-vmx.0 private-data: {body}\n'.encode()


class History(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.vm = root/'demo.vmx'
        self.vm.touch()
        self.prior = root/'vmware-0.log'
        self.log = root/'vmware.log'

    def test_advisory_only(self):
        self.prior.write_bytes(row(1, 'PM Suspending... (to S1 (x))') + row(3, 'VMX exit'))
        self.log.write_bytes(row(4, 'PM Resuming... (from S1 (x))') + row(5, 'guest has requested ...') +
                             row(6, 'VMX exit') + row(9, 'private secret'))
        result = history.inspect(self.vm)
        self.assertEqual(result, {'status': 'markers_only', 'segments': [
            ['sleep_s1', 'worker_exit'], ['wake_s1', 'guest_request', 'worker_exit']]})
        self.assertNotIn('private', str(result))

    def test_missing_and_broken_order(self):
        self.assertEqual(history.inspect(self.vm)['status'], 'unavailable')
        self.prior.write_bytes(row(10, 'VMX exit'))
        self.log.write_bytes(row(1, 'heartbeat timeout'))
        self.assertEqual(history.inspect(self.vm)['status'], 'unverified')
        self.prior.unlink()
        self.log.write_bytes(row(10, 'VMX exit') + row(1, 'heartbeat timeout'))
        self.assertEqual(history.inspect(self.vm)['status'], 'unverified')

    def test_bounds_and_false_hints(self):
        self.log.write_bytes(row(2, 'VMX exit') * 65)
        self.assertEqual(history.inspect(self.vm)['status'], 'unverified')
        self.log.write_bytes(row(2, 'VMX exit') + b'x'*history.LIMIT + b'\n' + row(3, 'PM Suspending... (to S12)') +
                             b'guest has requested\n' + row(4, 'heartbeat timeout'))
        self.assertEqual(history.inspect(self.vm)['segments'], [['heartbeat_timeout']])
