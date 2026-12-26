"""Exercise the visual collector's actual report boundary without a desktop or target."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FAKE = r'''
namespace VmHand.Sdk {
    sealed class NativeSurface : System.IDisposable {
        readonly string scenario;
        public NativeSurface(string target,string approved) { scenario=approved; }
        public void DiscoverWindow(int ms) { if(scenario=="discovery") throw new Exception(); }
        public string RenderBoundary { get { return "uniform"; } }
        public string PublicGrid() {
            if(scenario.StartsWith("reject")) throw new Exception("not for publication");
            return "grid-stub\n";
        }
        public void CloseAndVerify() {
            File.AppendAllText("visits", File.Exists("report.bin") ? "late" : "close");
            if(scenario.EndsWith("fail")) throw new Exception("close failure");
        }
        public void Dispose() {
            File.AppendAllText("visits",File.Exists("report.bin") ? "early" : "dispose");
            if(scenario.Contains("broken")) throw new Exception("dispose failure");
        }
    }
}
'''


@unittest.skipUnless(os.name == 'nt', 'Windows Framework collector')
class VisualExit(unittest.TestCase):
    def test_visual_exit_matrix(self):
        compiler = Path(os.environ['SystemRoot']) / 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            # Only replace the job wrapper. Run the product Main and its full exception handling.
            source = (ROOT / 'guest/Discover.cs').read_text(encoding='utf8')
            main = source[source.index('internal static class Discover {'):]
            code = 'using System; using System.IO; using System.Text; using VmHand.Sdk;\n'
            code += 'static class DisposableScope { internal static void Enter() {} }\n'
            (root / 'Collector.cs').write_text(code + FAKE + main, encoding='utf8')
            subprocess.run([compiler, '/nologo', '/warnaserror+', '/define:SURFACE_VISUAL',
                            '/platform:x64', 'Collector.cs'], cwd=root, check=True, timeout=30)
            for scenario, rc, result in [('grid', 0, b'grid-stub\n'), ('reject', 0, b'VHD1 uniform\n'),
                                         ('grid-fail', 11, None), ('reject-fail', 12, None),
                                         ('grid-broken', 7, None), ('reject-broken', 7, None),
                                         ('reject-broken-fail', 7, None), ('grid-broken-fail', 7, None),
                                         ('discovery', 7, None)]:
                with self.subTest(scenario=scenario):
                    work = root / scenario
                    work.mkdir()
                    (work / 'approved.sha256').write_text(scenario, encoding='ascii')
                    proc = subprocess.run([root / 'Collector.exe'], cwd=work, capture_output=True, timeout=10)
                    self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (rc, b'', b''))
                    self.assertEqual((work / 'visits').read_bytes(),
                                     b'dispose' if scenario == 'discovery' else b'closedispose')
                    report = work / 'report.bin'
                    self.assertEqual(report.read_bytes() if report.exists() else None, result)
