import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

from vmhand.installation import ROUNDTRIP, EXPECTED, EXTENDED, EXTENDED_EXPECTED, decode_roundtrip, installation_result
from vmhand.policy import Denied


class MsiTests(unittest.TestCase):
    def test_counts_are_not_process_success(self):
        self.assertEqual(EXPECTED,'5a3fe919b1d4f1dc15a1cbd10fc7d92fc5ac77534cec5d970f3f00604d4069ee')
        evidence=decode_roundtrip(ROUNDTRIP)
        self.assertEqual(evidence['during']['uninstall'],{'added':1,'removed':0})
        self.assertEqual(evidence['outcome'],'matched')
        residual=decode_roundtrip(ROUNDTRIP[:-2]+b'1\n')
        self.assertEqual(residual['outcome'],'unexpected_changes')
        self.assertEqual(residual['after']['run_once']['removed'],1)
        for raw in [b'VHM1 review 1 -1 -1\n',b'VHM1 review 2 3010 -1\n',b'VHM1 review 3 0 -1\n',
                    b'VHM1 review 4 0 1618\n',b'VHM1 review 5 0 0\n']:
            self.assertEqual(decode_roundtrip(raw)['product_state'],'unconfirmed')
        for raw in [b'VHM1 review 2 0 -1\n',b'VHM1 review 1 0 0\n',b'VHM1 review 4 -1 1603\n',
                    b'VHM1 review 4 0 0\n',b'VHM1 review 2 9999999999 -1\n',ROUNDTRIP[:-1],
                    ROUNDTRIP+b'\n',ROUNDTRIP[:-2]+b'65537\n',ROUNDTRIP.replace(b' 1 ',b' 01 ')]:
            with self.subTest(raw=raw),self.assertRaises(Denied):
                decode_roundtrip(raw)

    def test_launch_extension_and_nonzero_or_unavailable_evidence(self):
        self.assertEqual(EXTENDED_EXPECTED,'0e73507c86bd0439adeedb16e7ed8a6c9abff8597f021aff30c92c755c11371e')
        self.assertEqual(decode_roundtrip(EXTENDED)['outcome'],'matched')
        self.assertEqual(decode_roundtrip(b'VHM2 review 5 0 0\n')['outcome'],'review')
        def wire(*values):
            data=EXTENDED.split()
            for index,value in values:data[19+index]=str(value).encode()
            return b' '.join(data)+b'\n'
        changed=decode_roundtrip(wire((2,1),(11,1),(4,1),(13,1)))
        self.assertEqual(changed['outcome'],'unexpected_changes')
        self.assertEqual(changed['launch_changes']['baseline_to_installed']['accessible_root_tasks']['enabled'],1)
        self.assertEqual(changed['launch_changes']['installed_to_removed']['user_startup']['removed'],1)
        for bad in (wire((0,1)),wire((2,16385)),wire((0,1),(2,16384),(9,1)),
                    EXTENDED.replace(b'VHM2',b'VHM1'),ROUNDTRIP.replace(b'VHM1',b'VHM2')):
            with self.assertRaises(Denied):decode_roundtrip(bad)

    def test_use_review_reports_only_fixed_pre_removal_boundaries(self):
        old=b'VHM3 review 3 0 -1'
        self.assertNotIn('last_boundary',decode_roundtrip(old+b'\n'))
        for name in 'initial_identity open_image subsystem job_setup start pipes exit_wait stdout_eof stderr_eof cohort final_identity'.split():
            raw=old+b' '+name.encode()+b'\n'
            result=decode_roundtrip(raw)
            self.assertEqual(result['last_boundary'],name)
            self.assertEqual(result['outcome'],'review');self.assertIsNone(result['remove_exit'])
            for invalid in (raw.replace(b'VHM3',b'VHM2'),raw.replace(b'3 0 -1',b'5 0 0'),raw+b'\n',
                            raw.replace(b'3 0 -1',b'3 0 0'),old+b' error\n',raw[:-1]+b' extra\n'):
                with self.assertRaises(Denied):decode_roundtrip(invalid)

    def test_installed_use_requires_verified_business_output_and_empty_job(self):
        from vmhand.installation import use_contract
        raw=use_contract('a'*64)
        self.assertEqual(decode_roundtrip(raw)['use']['job_total'],1)
        self.assertEqual(decode_roundtrip(b'VHM3 review 3 0 -1\n')['outcome'],'review')
        for bad in (b'VHM3 review 5 0 0'+raw[-72:],raw.replace(b'VHM3',b'VHM2'),raw[:-1],raw+b'\n',raw[:-72]+b' 0 1 1 '+raw[-65:],
                    raw.replace(b'a'*64,b'A'*64),EXTENDED.replace(b'VHM2',b'VHM3')):
            with self.assertRaises(Denied):decode_roundtrip(bad)
        for digest in (True,'b'*63,'0'*65,'A'*64):
            with self.assertRaises(Denied):use_contract(digest)

    def test_mismatch_can_be_reviewed_but_never_retried(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        e=Mock();e.policy.state=root;e.policy.target.return_value.name='lab'
        raw=b'VHM1 review 2 1603 -1\n';path=root/'lab.example01.report';path.write_bytes(raw)
        binding=dict(report_bytes=len(raw),report_sha256=hashlib.sha256(raw).hexdigest())
        e.experiment_status.return_value=dict(**binding,execution='interactive',input_desktop_verified=True,
            status='review',reason='unexpected_report',stop_requested=False)
        e.job_result.return_value=dict(**binding,verified=True,held=False)
        import json,zipfile
        e.paths.return_value=(root/'lab.example01.jsonl',root/'lab.hold')
        archive=root/'lab.example01.input.zip'
        with zipfile.ZipFile(archive,'w') as z:
            z.writestr('Experiment.exe',b'collector')
            z.writestr('Reviewed.msi',b'fixture')
            z.writestr('product.tsv',hashlib.sha256(b'fixture').hexdigest()+'\tx'*7+'\n')
        cycle=root/'lab.example01.cycle'
        header=dict(sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),expected_report='b'*64)
        cycle.write_text(json.dumps(header)+'\n')
        with self.assertRaisesRegex(Denied,'msi_contract_required'):
            installation_result(e,'lab','example01')
        header['expected_report']=EXTENDED_EXPECTED
        cycle.write_text(json.dumps(header)+'\n')
        with self.assertRaisesRegex(Denied,'msi_contract_required'):
            installation_result(e,'lab','example01')
        header['expected_report']=EXPECTED
        cycle.write_text(json.dumps(header)+'\n')
        response=installation_result(e,'lab','example01')
        self.assertTrue(response['review_required'])
        self.assertFalse(response['retry_authorized'])
        self.assertEqual(response['install_exit'],1603)
        e.apply.assert_not_called()
        path.write_bytes(ROUNDTRIP)
        with self.assertRaisesRegex(Denied,'report_mismatch'):
            installation_result(e,'lab','example01')
        from vmhand.installation import use_contract
        with zipfile.ZipFile(archive,'w') as z:
            z.writestr('Experiment.exe',b'collector');z.writestr('Reviewed.msi',b'fixture')
            codes=''.join('\t{00000000-0000-0000-0000-00000000000%d}'%n for n in range(1,4))
            z.writestr('product.tsv',hashlib.sha256(b'fixture').hexdigest()+codes+'\t1.0.0\tLab01234567\tSample.exe\t'+'d'*64+'\t'+'a'*64+'\n')
        header.update(sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),expected_report=hashlib.sha256(use_contract('a'*64)).hexdigest())
        cycle.write_text(json.dumps(header)+'\n')
        for char in 'ab':
            raw=use_contract(char*64);path.write_bytes(raw)
            binding=dict(report_bytes=len(raw),report_sha256=hashlib.sha256(raw).hexdigest())
            e.experiment_status.return_value.update(binding,status='verified')
            e.job_result.return_value.update(binding)
            if char=='a':self.assertEqual(installation_result(e,'lab','example01')['use']['image_sha256'],'d'*64)
            else:
                with self.assertRaisesRegex(Denied,'business_output_mismatch'):installation_result(e,'lab','example01')

    @unittest.skipUnless(os.name=='nt','Windows .NET Framework compiler')
    def test_gui_parent_and_synthetic_stdio_child_only(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        guest=Path(__file__).resolve().parents[1]/'guest'
        csc=Path(os.environ['SystemRoot'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        # Only the launch path and anonymous non-terminating job. No installer or product entry point.
        code=(guest/'MsiRoundtrip.cs').read_text()
        pipes=code[code.index('    static readonly Stopwatch Clock'):code.index('    // Do not depend')]
        run=code[code.index('    static bool RunApproved'):code.index('#elif EXTENDED_LAUNCH')]
        self.assertIn('counts.Sample()',run);self.assertNotIn('msiexec',pipes+run)
        run=run.replace('Check(counts.Sample()=="0 1");','string sample=counts.Sample(); boundary+=" "+sample;Check(sample=="0 1");')
        src=root/'Test.cs';child=root/'Child.exe';parent=root/'Parent.exe'
        src.write_text('''using System;
class Child {
    static int Main() {
        if(Console.OpenStandardInput().ReadByte()!=-1) return 9;
        using(var output=Console.OpenStandardOutput()) output.WriteByte(42);
        return 0;
    }
}''',encoding='ascii')
        subprocess.run([csc,'/nologo','/target:winexe','/out:'+str(child),src],cwd=root,check=True,timeout=15)
        subprocess.run([csc,'/nologo','/target:exe','/out:'+str(root/'Console.exe'),src],cwd=root,check=True,timeout=15)
        src.write_text('''using System;
using System.IO;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
class Parent {
    static void Check(bool ok) {if(!ok) throw new InvalidDataException();}
    static string Hash(Stream data) {
        using(var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(data)).Replace("-","").ToLowerInvariant();
    }
'''+pipes+run+'''
    static int Main() {
        var f=new string[9];f[8]="'''+hashlib.sha256(b'*').hexdigest()+'''";
        try {
            using(var image=File.OpenRead("Child.exe")) RequireGui(image);
            using(var image=File.OpenRead("Console.exe")) {
                try { RequireGui(image);return 3; } catch(InvalidDataException) {}
            }
            using(var counts=new ProcessCounts()) {
                bool ok=RunApproved(f,Path.GetFullPath("Child.exe"),Environment.CurrentDirectory,counts);
                return ok && boundary=="cohort 0 1" ? 0 : 1;
            }
        } catch {File.WriteAllText("boundary",boundary);return 2;}
    }
}''',encoding='ascii')
        subprocess.run([csc,'/nologo','/platform:x64','/target:winexe','/out:'+str(parent),src,guest/'ProcessCounts.cs'],cwd=root,check=True,timeout=15)
        result=subprocess.run([parent],cwd=root,timeout=10)
        self.assertEqual(result.returncode,0,(root/'boundary').read_text() if (root/'boundary').exists() else None)

    @unittest.skipUnless(os.name=='nt','Windows .NET Framework compiler')
    def test_compile_and_parse_only_never_install_on_host(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        guest=Path(__file__).resolve().parents[1]/'guest'
        subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
                        guest/'msi.ps1','-Output',root/'out'],check=True,timeout=20)
        subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
                        guest/'msi.ps1','-Output',root/'extended','-LaunchChanges'],check=True,timeout=20)
        spec=root/'product.tsv';spec.write_bytes(b'not a product')
        command=['powershell.exe','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',guest/'msi.ps1',
                 '-Output',root/'usage','-UseReviewedProduct',spec,'-ProductSha256']
        sha=hashlib.sha256(spec.read_bytes()).hexdigest()
        approval=['-ApproveVerifiedRemoval',sha]
        for extra in ([sha]+approval,['a'*64,'-LaunchChanges','-ApproveVerifiedRemoval','a'*64],
                      [sha,'-LaunchChanges'],[sha,'-LaunchChanges','-ApproveVerifiedRemoval','a'*64]):
            self.assertNotEqual(subprocess.run(command+extra,capture_output=True,timeout=20).returncode,0)
            self.assertFalse((root/'usage').exists())
        subprocess.run(command+[sha,'-LaunchChanges']+approval,check=True,timeout=20)
        source=root/'ParserTest.cs'
        source.write_text('''using System;
using System.IO;
using System.Text;
class ParserTest {
    static int Main() {
        string good=new string('a',64)+"\\t";
        for(int i=0;i<3;i++) good+=Guid.NewGuid().ToString("B").ToUpperInvariant()+"\\t";
        good+="1.0.0\\tLab01234567\\tsample.txt\\t"+new string('b',64)+"\\n";
        if(MsiRoundtrip.Parse(Encoding.ASCII.GetBytes(good)).Length!=8) return 1;
        foreach(string bad in new[]{good+"\\n",good.Replace("sample.txt","..\\\\x.txt"),good.Replace("Lab","..\\\\"),
                 good.Replace("1.0.0","1.0.0.1"),good.Replace("sample.txt","sample.exe"),good.Replace("1.0.0","256.0.0")}) {
            try { MsiRoundtrip.Parse(Encoding.ASCII.GetBytes(bad));return 2; } catch(InvalidDataException) {}
        }
        return 0;
    }
}''',encoding='ascii')
        csc=Path(os.environ['SystemRoot'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        subprocess.run([csc,'/nologo','/main:ParserTest','/out:'+str(root/'ParserTest.exe'),source,
                        guest/'MsiRoundtrip.cs',guest/'ChangeCounts.cs',guest/'Vitals.cs'],check=True,timeout=15)
        subprocess.run([root/'ParserTest.exe'],cwd=root,check=True,timeout=5)
        source.write_text('''using System;
using System.IO;
class ParserTest {
    class Fragment : MemoryStream {
        public Fragment(int n) : base(new byte[n]) {}
        public override int Read(byte[] bytes,int off,int n) {return base.Read(bytes,off,Math.Min(n,3));}
    }
    static int Main() {
        if(MsiRoundtrip.ReadOutput(new Fragment(0))!="") return 1;
        if(MsiRoundtrip.ReadOutput(new Fragment(4096))!="'''+hashlib.sha256(bytes(4096)).hexdigest()+'''") return 2;
        try { MsiRoundtrip.ReadOutput(new Fragment(4097));return 3; } catch(InvalidDataException) {}
        try { MsiRoundtrip.Parse(File.ReadAllBytes("product.tsv"));return 4; } catch(InvalidDataException) {}
        return 0;
    }
}''',encoding='ascii')
        codes=''.join('\t{00000000-0000-0000-0000-00000000000%d}'%n for n in range(1,4))
        spec.write_bytes(('0'*64+codes+'\t1.0.0\tLab01234567\tSample.exe\t'+'d'*64+'\t'+'a'*64+'\n').encode())
        subprocess.run([csc,'/nologo','/main:ParserTest','/define:USE_PRODUCT;EXTENDED_LAUNCH','/r:Microsoft.CSharp.dll',
                        '/out:'+str(root/'PipeTest.exe'),source,guest/'MsiRoundtrip.cs',guest/'ChangeCounts.cs',
                        guest/'ProcessCounts.cs',guest/'LaunchCounts.cs',guest/'Vitals.cs'],check=True,timeout=15)
        subprocess.run([root/'PipeTest.exe'],cwd=root,check=True,timeout=5)
