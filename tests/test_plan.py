import os
from pathlib import Path
import subprocess
import tempfile
import unittest


FIRST = 'window\tApp.exe\t'+'a'*64+'\tApp\tTitle\n'
LAST = 'expect\t104\tDone\n'
CAPTURE = 'capture\t104\t已完成\n'
ACTIONS = 'choose\t109\t1\tPlain\nfill\t101\tinput\nselect\t102\tCheck\ninvoke\t103\tRun\n'


@unittest.skipUnless(os.name=='nt','Windows .NET Framework guest compiler')
class PlanTests(unittest.TestCase):
    def test_build_and_preflight_without_application(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        script = Path(__file__).resolve().parents[1]/'guest/plan.ps1'
        command = ['powershell.exe','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
                   '-File', str(script), '-Output', str(folder/'runner')]
        subprocess.run(command, check=True, timeout=30)
        self.assertEqual([p.name for p in (folder/'runner').iterdir()],['Experiment.exe'])
        source = folder/'Check.cs'
        source.write_text('''using System;
using System.Reflection;
using System.IO;
class Check {
    static int Main(string[] paths) {
        var file = Assembly.LoadFile(paths[0]);
        var method = file.GetType("SurfacePlan").GetMethod("Parse",BindingFlags.NonPublic | BindingFlags.Static);
        int valid = Int32.Parse(paths[1]);
        for(int i=2;i<paths.Length;i++) {
            bool accepted = true;
            try {
                method.Invoke(null,new object[]{paths[i]});
            } catch(TargetInvocationException e) {
                if (!(e.InnerException is InvalidDataException)) throw;
                accepted = false;
            }
            if (accepted != (i-2 < valid)) {
                Console.Error.WriteLine("Unexpected acceptance={0}: {1}",accepted,paths[i]);
                return 1;
            }
        }
        return 0;
    }
}''',encoding='ascii')
        checker = folder/'check.exe'
        csc = Path(os.environ['SystemRoot'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        subprocess.run([csc,'/nologo','/platform:x64','/out:'+str(checker),source],check=True,timeout=30)
        valid = FIRST+ACTIONS+LAST
        pinned = 'projection\tTarget.exe\t'+'a'*64+'\t'+'b'*64+'\n'
        probe = 'probe-field\tSearch\tVMHand-abc123\n'
        radio='radio-roundtrip\tScale\t2\t0\tSmall\tMedium\tLarge\n'
        accepted = [pinned+radio,pinned+probe,pinned+LAST,valid,valid.replace('\n','\r\n'),FIRST+LAST,FIRST+CAPTURE*9+LAST,
                    FIRST+LAST+CAPTURE+ACTIONS+LAST]
        rejected = [FIRST+radio,pinned+radio+LAST,pinned+radio.replace('Small','Large'),
                    pinned+radio.replace('2','3'),pinned+radio.replace('2','0'),FIRST+probe,pinned+probe+LAST,pinned+probe.replace('VMHand-',''),
                    pinned+probe.replace('abc123','a'*25),pinned.replace('Target.exe','Else.exe')+LAST,pinned.replace('b'*64,'b'*63)+LAST,
                    FIRST,FIRST+LAST.rstrip(),FIRST+ACTIONS*6+LAST,FIRST+ACTIONS,
                    FIRST+'exec\t1\tNot supported\n'+LAST,FIRST+LAST.replace('104','0104'),
                    FIRST+LAST.replace('104','65536'),valid.replace('109\t1','109\t64'),
                    valid.replace('109\t1','109\t01'),valid.replace('Plain','X\tY'),
                    valid.replace('Plain','X\x00Y'),valid.replace('Title','T'*257),
                    valid.replace('a'*64,'A'*64),FIRST+LAST+CAPTURE,FIRST+CAPTURE*10+LAST,
                    FIRST+LAST*11,FIRST+ACTIONS+'capture\t101\tLabel\n'+LAST,
                    FIRST+'capture\t0\tBad\n'+LAST,FIRST+'capture\t1\tBad\textra\n'+LAST,
                    FIRST+'capture\t1\t\n'+LAST,FIRST.replace('\n','\r\n')+LAST,
                    '\ufeff'+valid,valid.encode().replace(b'Plain',b'\xff')]
        rejected.extend(valid.replace('Plain',value) for value in
                        ['  ','e\u0301','X\u2028Y','X\u2029Y','X\u200bY','X\U000e0001Y'])
        rejected.extend(valid.replace('App.exe',name) for name in
                        ['../App.exe',r'..\App.exe',r'C:\App.exe','C:App.exe','App:other.exe',
                         'App.com','App.exe.','App.exe ','.exe','NUL.exe','com1.x.exe','EXPERIMENT.EXE'])
        paths=[]
        for n,case in enumerate(accepted+rejected):
            path = folder/f'{n}.tsv'
            path.write_bytes(case if isinstance(case,bytes) else case.encode('utf8'))
            paths.append(path)
        subprocess.run([checker,folder/'runner/Experiment.exe',str(len(accepted)),*paths],check=True,timeout=10)

    def test_report_and_preflight_with_fake_surface(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        stub = folder/'Fake.cs'
        stub.write_text('''using System;
using System.IO;
namespace VmHand.Sdk {
    sealed class NativeSurface : IDisposable {
        string label;
        public NativeSurface(string exe,string hash) { File.WriteAllText("launched",exe); }
        public void WaitWindow(string name,string title,int ms) {}
        public void DiscoverWindow(int ms) {}
        public string DescribeControls() { return "1 0 104 label 1 0\\n"; }
        public void RadioRoundTrip(string label,string[] options,int original,int trial) {
            if (label!="Scale" || options.Length!=2 || options[0]!="Auto" || original!=0 || trial!=1) throw new Exception();
        }
        public void RoundTripField(string name,string sample,string projection) {
            if(name!="Search" || sample!="VMHand-"+projection.Substring(0,12)) throw new Exception();
        }
        public void ProbeField(string label,string sample) {
            if (label!="Search" || sample!="VMHand-abc123") throw new Exception();
        }
        public void FillEmpty(int id,string text) {}
        public void Choose(int id,int index,string text) {}
        public void Select(int id,string text) {}
        public void Invoke(int id,string text) {}
        public void WaitLabel(int id,string text,int ms) { label=text; }
        public string ReadLabel(int id) { return id==105 ? "changed" : label; }
        public void CloseAndVerify() {}
        public void Dispose() {}
    }
}''',encoding='ascii')
        runner = folder/'Plan.exe'
        source = Path(__file__).resolve().parents[1]/'guest/SurfacePlan.cs'
        csc = Path(os.environ['SystemRoot'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        subprocess.run([csc,'/nologo','/out:'+str(runner),source,stub],check=True,timeout=30)
        from hashlib import sha256
        digest=sha256(b'VHC1\n1 0 104 label 1 0\n').hexdigest()
        first='projection\tTarget.exe\t'+'a'*64+'\t'
        for n,(rows,launched,expected) in enumerate([
                (first+digest+'\nradio-roundtrip\tScale\t0\t1\tAuto\tSmall\n',True,'radio-restored\n'),
                (first+digest+'\nprobe-field\tSearch\tVMHand-abc123\n',True,'field-verified\n'),
                (first+digest+'\nfield-roundtrip\tSearch\tVMHand-'+digest[:12]+'\n',True,'field-restored\n'),
                (first+digest+'\nfield-roundtrip\tSearch\tVMHand-abc123\n',False,None),
                (first+digest+'\nfield-roundtrip\tSearch\tVMHand-'+digest[:12]+'\n'+LAST,False,None),
                (first+digest+'\n'+LAST,True,'Done\n'),
                (first+'b'*64+'\n'+LAST,True,None),
                (ACTIONS+CAPTURE,False,None),
                (ACTIONS+'capture\t105\tReady\n'+LAST,True,None),
                ('expect\t104\tReady\n'+LAST,True,'Done\n'),
                (CAPTURE+'expect\t104\tReady\ncapture\t104\tCafé\n'+LAST,True,'已完成\nCafé\nDone\n')]):
            with self.subTest(rows=rows):
                work = folder/str(n)
                work.mkdir()
                (work/'surface.tsv').write_bytes((rows if rows.startswith('projection\t') else FIRST+rows).encode('utf8'))
                proc = subprocess.run([runner],cwd=work,timeout=10)
                self.assertEqual((work/'launched').exists(),launched)
                self.assertEqual(proc.returncode,7 if expected is None else 0)
                report = work/'report.bin'
                if expected is None:
                    self.assertFalse(report.exists())
                else:
                    self.assertEqual(report.read_bytes(),expected.encode('utf8'))
