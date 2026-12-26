import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from vmhand.forms import decode,plan
from vmhand.policy import Denied


BASE=b'VHF2\n0\n5\n2\n3\n4\n1\n-\n0 0 0 0 0 0 0 0\n'


class Cohort(unittest.TestCase):
    def test_counts_are_an_expectation_not_sent_to_the_target(self):
        args=('b'*64,'Text','Count','Length','Ready')
        for name,row in [('zero',b'1 1 0 1 0 1 0 1\n'),('delayed-helper',b'2 2 1 2 1 2 0 2\n')]:
            draft=plan(*args,cohort=name)
            self.assertEqual(draft['expected_report_sha256'],hashlib.sha256(BASE+row).hexdigest())
            self.assertEqual(draft['form_tsv'],plan(*args)['form_tsv'][:-1]+'\tjob\n')
            result=decode(BASE+row)['process_cohort']
            self.assertEqual(result['pattern'],name)
            self.assertEqual(result['samples'][-1]['active'],0)
        for bad in ['kill','unknown',True,[]]:
            with self.assertRaisesRegex(Denied,'invalid_cohort'):plan(*args,cohort=bad)

    def test_inconsistent_samples_do_not_imply_clean_exit(self):
        self.assertEqual(decode(BASE+b'2 2 1 2 1 2 1 2\n')['process_cohort']['pattern'],'other')
        for row in (b'',b'1 1 1 1 0 1 0 1',b'02 2 1 2 1 2 0 2',b'1 1 0 1 1 2 0 2',
                    b'2 2 1 2 0 1 0 1',b'2 2 1 2 ? ? 0 2',b'0 1 0 1 0 1 0 1',b'1 1 0 1 0 1 0 99999'):
            with self.assertRaises(Denied):decode(BASE+row+b'\n')
        with self.assertRaises(Denied):decode(BASE.replace(b'VHF2',b'VHF1')+b'1 1 0 1 0 1 0 1\n')

    @unittest.skipUnless(os.name=='nt','Windows counters')
    def test_real_job_observes_own_synthetic_descendant_until_natural_exit(self):
        code=r'''
using System;
using System.Diagnostics;
using System.Threading;
class Demo {
    static void Main(string[] args) {
        if(args.Length!=0) {Thread.Sleep(2800);return;}
        using(var job=new ProcessCounts())
        using(var child=Process.Start(new ProcessStartInfo(typeof(Demo).Assembly.Location,"child") {UseShellExecute=false})) {
            if(job.Sample()!="1 1" || job.AfterExit()!=" 1 1 1 1 0 1" || !child.HasExited || child.ExitCode!=0)
                throw new Exception("unexpected job accounting");
        }
    }
}
'''
        root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        src=root/'Demo.cs';src.write_text(code,encoding='ascii');exe=root/'Demo.exe'
        counter=Path(__file__).resolve().parents[1]/'guest'/'ProcessCounts.cs'
        compiler=Path(os.environ['WINDIR'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        subprocess.run([compiler,'/nologo','/platform:x64','/warnaserror+','/out:'+str(exe),src,counter],
                       cwd=root,timeout=30,check=True)
        subprocess.run([exe],cwd=root,timeout=15,check=True)
