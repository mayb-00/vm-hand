import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest


# Exercise preflight independently of the build account's privileges. The test
# assembly has no process launcher; even a validation regression cannot run a CLI.
MOCK = r'''using System;
using System.IO;
using System.Reflection;
using System.Text;
class CommandResult {
    public int ExitCode = 23;
    public static CommandResult Run(string image, string args, int timeout) {
        File.WriteAllText("called",image+"\n"+args+"\n"+timeout);
        foreach (string path in new string[] {image,"tool.tsv"}) {
            try { using (File.OpenWrite(path)) return null; }
            catch (IOException) { }
        }
        if (timeout==99) throw new TimeoutException();
        return new CommandResult();
    }
    public void Collect() {
        Outputs.Collect(BitConverter.GetBytes(ExitCode),Encoding.ASCII.GetBytes("out"),new byte[0]);
    }
}
class Fixture {
    static int Main() {
        try {
            typeof(ToolPlan).GetMethod("Execute",BindingFlags.Static|BindingFlags.NonPublic).Invoke(null,null);
            return 0;
        } catch (TargetInvocationException) { return 7; }
    }
}'''


@unittest.skipUnless(os.name == 'nt', 'Windows .NET Framework compiler')
class ToolPlanTests(unittest.TestCase):
    def test_compile_and_validate_with_mock(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        guest = Path(__file__).resolve().parents[1] / 'guest'
        csc = Path(os.environ['SystemRoot']) / 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        compile_cmd = [csc, '/nologo', '/langversion:5', '/platform:x64',
                       '/out:' + str(root / 'Experiment.exe')]
        sources = [guest / 'ToolPlan.cs', guest / 'Outputs.cs']
        subprocess.run([*compile_cmd, *sources, guest / 'CommandResult.cs'], check=True, timeout=30)
        stub = root / 'Mock.cs'
        stub.write_text(MOCK, encoding='ascii')
        subprocess.run([*compile_cmd, '/main:Fixture', *sources, stub], check=True, timeout=30)

        image = root / 'Demo.exe'
        image.write_bytes(b'non-executable fixture')
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        head = f'tool\tDemo.exe\t{digest}\t30000\t23\n'
        plan = head + 'arg\tcheck\narg\t--json\n'
        called, report = root / 'called', root / 'report.bin'

        def run(data, code, launched=False):
            called.unlink(missing_ok=True)
            report.unlink(missing_ok=True)
            (root / 'tool.tsv').write_bytes(data if isinstance(data, bytes) else data.encode())
            proc = subprocess.run([root / 'Experiment.exe'], cwd=root, timeout=10)
            self.assertEqual(proc.returncode, code)
            self.assertEqual(called.exists(), launched)
            self.assertEqual(report.exists(), code == 0)

        for data, args in [(head, ''), (plan.replace('\n', '\r\n'), 'check --json'),
                           (head + 'arg\t-v\n' * 8, ' '.join(['-v'] * 8))]:
            run(data, 0, True)
            self.assertEqual(called.read_text(), f'{image}\n{args}\n30000')
            self.assertEqual(report.read_bytes(), struct.pack('<4sIIII3sI', b'VHO1', 3, 4, 23, 3, b'out', 0))
        for data in [head.replace('30000', '99'), head.replace('\t23\n', '\t255\n')]:
            run(data, 7, True)

        bad = ['', '\ufeff' + plan, plan.rstrip(), plan + '\n', plan + head,
               plan.replace('\n', '\r\n', 1), plan.encode() + b'arg\t\xff\n',
               head + 'arg\t-v\n' * 9, head + 'arg\t-v\textra\n', head + 'env\tinfo\n',
               head.replace(digest, digest.upper()), head.replace(digest, '0' * 64),
               head.replace('tool', 'run'), head.replace('23\n', '23\textra\n')]
        bad.extend(head.replace('30000', t) for t in ('0', '01', '-1', '30001', '1\x00', '9' * 2100))
        bad.extend(head.replace('\t23\n', f'\t{x}\n') for x in ('-1', '023', '+1', '256'))
        bad.extend(head.replace('Demo.exe', name) for name in
                   ('demo.exe', './Demo.exe', r'.\Demo.exe', str(image), 'Demo.exe:stream.exe', 'NUL.exe'))
        bad.extend(plan.replace('--json', value) for value in
                   ('', '-v -q', '--password', '--token=abc', 'secret', '@file', '%TEMP%',
                    r'C:\Windows', '../x', '|', '>out', '&', '"info"', '--json\x00', 'іnfo'))
        for name in ('cmd.exe', 'powershell.exe', 'wscript.exe'):
            (root / name).write_bytes(image.read_bytes())
            bad.append(head.replace('Demo.exe', name))
        for data in bad:
            with self.subTest(case=repr(data)[:160]):
                run(data, 7)
