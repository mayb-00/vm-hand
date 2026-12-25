import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vmhand import network
from vmhand.policy import Denied


class Network(unittest.TestCase):
    def test_redaction_and_order(self):
        rows = b'''ethernet3.present="TRUE"
ethernet3.connectionType = "custom"
ethernet3.vnet = "PRIVATE"
ethernet3.startConnected = "FALSE"
ethernet1.present = "FALSE"
ethernet0.present = "TRUE"
ethernet0.connectionType = "NAT"
ethernet0.generatedAddress = "PRIVATE"
'''
        with TemporaryDirectory() as root:
            path = Path(root).resolve() / 'test.vmx'
            path.write_bytes(rows)
            result = network.inspect(path)
            self.assertEqual(result['status'], 'configuration_only')
            self.assertEqual(result['adapters'], [dict(slot=0, mode='nat', start_connected='unspecified'),
                                                  dict(slot=3, mode='custom', start_connected='no')])
            self.assertEqual(result['live_link'], 'not_tested')
            self.assertEqual(result['internet'], 'not_tested')
            self.assertNotIn('private', json.dumps(result).lower())
            path.write_bytes(rows + b'ETHERNET0.present = "false"')
            self.assertNotIn('adapters', network.inspect(path))

    def test_incomplete_or_ambiguous(self):
        for bad in [b'', b'\0', b'ethernet0.present=1', b'ethernet10.present="true"',
                    b'ethernet1.connectionType="bridged"', b'ethernet0.present="true"\nethernet0.startConnected="yes"',
                    b'ethernet0.present="true"\nethernet0.PRESENT="true"', b'x'*(network.LIMIT+1)]:
            with self.assertRaises(Denied):
                network.parse(bad)

    def test_mode_and_start_not_assumed(self):
        self.assertEqual(network.parse(b'ethernet0.present="false"'), [])
        for mode, expected in [('bridged','bridged'), ('hostonly','host_only'), ('future','unknown')]:
            data = b'ethernet2.present="true"\nethernet2.startconnected="TRUE"\nethernet2.connectiontype="%s"' % mode.encode()
            self.assertEqual(network.parse(data), [dict(slot=2, mode=expected, start_connected='yes')])
