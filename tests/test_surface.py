import ctypes
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == 'nt', 'Windows native controls')
class SurfaceTest(unittest.TestCase):
    def test_build_and_separate_process(self):
        script = Path(__file__).resolve().parents[1]/'guest/surface.ps1'
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/'pack'
            cmd = ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                   '-File', str(script), '-Output']
            subprocess.run([*cmd, str(out)], check=True, timeout=40)
            self.assertEqual({p.name for p in out.iterdir()}, {'SurfaceDemo.exe', 'Experiment.exe', 'approved.sha256'})
            self.assertEqual((out/'approved.sha256').read_text(), sha256((out/'SurfaceDemo.exe').read_bytes()).hexdigest())
            if not ctypes.windll.shell32.IsUserAnAdmin():
                fixture = Path(tmp)/'fixture'
                subprocess.run([*cmd, str(fixture), '-Fixture'], check=True, timeout=40)
                self.assertEqual((fixture/'report.bin').read_bytes(), b'ORCHID 42\n')
                uia = Path(tmp)/'uia'
                subprocess.run([*cmd,str(uia),'-Fixture','-Automation'], check=True, timeout=40)
                self.assertEqual((uia/'report.bin').read_bytes(), b'ORCHID 42\n')
