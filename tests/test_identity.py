import ctypes
import runpy
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from vmhand.policy import Denied


forward = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/identity.py'))['forward']


class Identity(TestCase):
    def test_private_channel_and_bad_nonces(self):
        for valid in (True, False):
            child = Mock()
            child.poll.return_value = None
            frames = [b'VU', b'1 ready\nVU1 ready\n']
            wire = Mock()

            def send(handle, msg, size, written, options):
                self.assertEqual(msg, b'VU1 '+b'a'*32+b'\n')
                written._obj.value = size
                frames.append(b'VU1 '+(b'a' if valid else b'b')*32+b' TEFCXGRlbW8=\n')
                return True

            def read(handle, buf, limit, received, options):
                data = frames.pop(0)
                ctypes.memmove(buf, data, len(data))
                received._obj.value = len(data)
                return True

            wire.write.side_effect = send
            wire.read.side_effect = read
            with patch('secrets.token_hex', return_value='a'*32):
                if valid:
                    self.assertTrue(forward(wire, child, lambda: None))
                    child.stdin.write.assert_called_once_with(b'TEFCXGRlbW8=\n')
                    child.stdin.close.assert_called_once()
                else:
                    with self.assertRaises(Denied):
                        forward(wire, child, lambda: None)
                    child.stdin.write.assert_not_called()
            self.assertEqual(wire.write.call_count, 1)

    def test_cancelled_window_gets_no_data(self):
        child, wire = Mock(), Mock()
        child.poll.return_value = 10
        self.assertFalse(forward(wire, child, self.fail))
        child.stdin.write.assert_not_called()
        wire.read.assert_not_called()
        wire.write.assert_not_called()
