import os
from pathlib import Path
import subprocess
import tempfile
import unittest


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
        for(int i=1;i<paths.Length;i++) {
            try {
                method.Invoke(null,new object[]{paths[i]});
                if (i>2) return i;
            } catch(TargetInvocationException e) {
                if(i<=2 || !(e.InnerException is InvalidDataException)) return 1;
            }
        }
        return 0;
    }
}''',encoding='ascii')
        checker = folder/'check.exe'
        csc = Path(os.environ['SystemRoot'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        subprocess.run([csc,'/nologo','/platform:x64','/out:'+str(checker),source],check=True,timeout=30)
        first = 'window\tApp.exe\t'+'a'*64+'\tApp\tTitle\n'
        last = 'expect\t104\tDone\n'
        valid = first+'choose\t109\t1\tPlain\nfill\t101\tinput\nselect\t102\tCheck\ninvoke\t103\tRun\n'+last
        cases = [valid,valid.replace('\n','\r\n'),first,first+last.rstrip(),first+last*24,first+'invoke\t101\tRun\n',
                 first+'exec\t1\tNot supported\n'+last,first+last.replace('104','0104'),first+last.replace('104','65536'),
                 valid.replace('109\t1','109\t64'),valid.replace('Plain','X\tY'),valid.replace('Plain','X\x00Y'),
                 valid.replace('Title','T'*257),valid.replace('a'*64,'Z'*64)]
        paths=[]
        for n,case in enumerate(cases):
            path = folder/f'{n}.tsv'
            path.write_bytes(case.encode('utf8'))
            paths.append(path)
        subprocess.run([checker,folder/'runner/Experiment.exe',*paths],check=True,timeout=10)
