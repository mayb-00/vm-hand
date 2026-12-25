import os
import subprocess
from unittest import skipUnless
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock

from vmhand.outputs import collect, split
from vmhand.policy import Denied


def pack(*parts):
    return b'VHO1' + len(parts).to_bytes(4,'little') + b''.join(len(p).to_bytes(4,'little')+p for p in parts)


class OutputTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.engine = Mock()
        self.engine.policy.state = self.root
        self.engine.policy.target.return_value.name = 'lab'
        self.data = pack(b'private text',b'',bytes(range(256)))
        self.path = self.root/'lab.results01.report'
        self.path.write_bytes(self.data)
        self.status = dict(status='verified',expected_output_matched=True, report_bytes=len(self.data),
                           report_sha256=sha256(self.data).hexdigest())
        self.engine.experiment_status.return_value=self.status

    @skipUnless(os.name == 'nt', 'Windows SDK fixture')
    def test_sdk_concurrent_binary_streams_exit_code_and_limit(self):
        guest = Path(__file__).resolve().parents[1]/'guest'
        source = self.root/'Fixture.cs'
        exe = self.root/'Fixture.exe'
        source.write_text('''using System;
using System.IO;
class Fixture {
    static int Main(string[] args) {
        if (args.Length == 1) {
            byte[] block = new byte[256];
            for (int i=0;i<256;i++) block[i] = (byte)i;
            var error = Console.OpenStandardError();
            for (int i=0;i<512;i++) error.Write(block,0,block.Length);
            var output = Console.OpenStandardOutput();
            for (int i=0;i<(args[0]=="limit" ? 2049 : 513);i++) output.Write(block,0,block.Length);
            return 42;
        }
        string file = typeof(Fixture).Assembly.Location;
        try { CommandResult.Run(file,"limit",10000); return 2; }
        catch (InvalidDataException) { }
        CommandResult.Run(file,"streams",10000).Collect();
        return 0;
    }
}''', encoding='ascii')
        csc = Path(os.environ['SystemRoot'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        subprocess.run([csc, '/nologo', '/out:'+str(exe), source, guest/'Outputs.cs', guest/'CommandResult.cs'],
                       cwd=self.root, check=True, timeout=30)
        subprocess.run([exe], cwd=self.root, check=True, timeout=30)
        block = bytes(range(256))
        self.assertEqual((self.root/'report.bin').read_bytes(), pack((42).to_bytes(4,'little'),block*513,block*512))

    def test_local_manifest_and_exclusive_export(self):
        info=collect(self.engine,'lab','results01')
        self.assertEqual([row['bytes'] for row in info['outputs']],[12,0,256])
        self.assertNotIn('private text',str(info))
        dest=self.path.with_suffix('.outputs')
        self.assertFalse(dest.exists())
        self.assertTrue(collect(self.engine,'lab','results01',export=True)['exported'])
        self.assertEqual([p.read_bytes() for p in sorted(dest.iterdir())],split(self.data))
        with self.assertRaisesRegex(Denied,'export_conflict'):
            collect(self.engine,'lab','results01',export=True)

    def test_changed_report_or_receipts_refused_before_export(self):
        self.engine.experiment_status.side_effect=[self.status, dict(self.status,status='review')]
        with self.assertRaisesRegex(Denied,'ledger_changed'):
            collect(self.engine,'lab','results01',export=True)
        self.engine.experiment_status.side_effect=None
        self.path.write_bytes(self.data[:-1]+b'x')
        with self.assertRaisesRegex(Denied,'report_mismatch'):
            collect(self.engine,'lab','results01',export=True)
        self.assertFalse(self.path.with_suffix('.outputs').exists())

    def test_strict_counts_truncation_overflow_and_trailing_bytes(self):
        self.assertEqual(len(split(pack(*([b'']*32)))),32)
        for data in [pack(),pack(*([b'']*33)),self.data+b'x',pack(bytes(1048576)),
                     pack(b'')[:8]+b'\xff'*4]+[self.data[:n] for n in range(len(self.data))]:
            with self.assertRaises(Denied):
                split(data)
