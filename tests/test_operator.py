import os
from pathlib import Path
import subprocess
import tempfile
from unittest import TestCase, skipUnless


class OperatorTests(TestCase):
    @skipUnless(os.name == 'nt', 'Windows DPAPI')
    def test_private_user_store_and_build(self):
        script = Path(__file__).resolve().parents[1]/'operator'/'build.ps1'
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as work:
            out = Path(work).resolve()/'build'
            subprocess.run(['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
                            str(script), '-Output', str(out)], timeout=40, check=True)
            self.assertEqual({entry.name for entry in out.iterdir()}, {'StoreChecks.exe', 'VMHand.Local.exe', 'VMHand.Mks.exe', 'FixedTrial.exe'})
            image = (out/'FixedTrial.exe').read_bytes()
            self.assertTrue(image.startswith(b'MZ'))
            self.assertEqual((out/'VMHand.Local.exe').read_bytes().count(image), 1)
            # Invalid arguments cannot prompt, load VMware, or create a credential.
            self.assertEqual(subprocess.run([out/'VMHand.Local.exe'], timeout=10).returncode, 2)
            self.assertEqual(subprocess.run([out/'VMHand.Mks.exe'], timeout=10).returncode, 65)
