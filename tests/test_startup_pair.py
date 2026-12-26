import os
import subprocess
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(os.name=='nt','Windows compiler required')
class StartupPairTests(unittest.TestCase):
    def test_passive_phase_guards_without_opening_windows(self):
        guest=Path(__file__).resolve().parents[1]/'guest'
        compiler=Path(os.environ['SystemRoot'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);src=root/'Synthetic.cs';exe=src.with_suffix('.exe')
            src.write_text('''using System;
using Pair=VmHand.Sdk.NativeSurface.StartupPair;
class Tests {
    static void Reject(Action f) {
        try { f(); } catch(InvalidOperationException) { return; }
        throw new Exception("unexpected acceptance");
    }
    static void Main() {
        IntPtr a=(IntPtr)4,b=(IntPtr)7,c=(IntPtr)9;
        foreach(string cls in new[]{"HwndWrapper[Demo]", "WindowsForms10.Window.8.app.1"}) {
            var pair=new Pair();pair.Missing();
            if(pair.Ready(a,cls,10,false,true)) throw new Exception();
            Reject(()=>pair.Observe(a,cls,a,cls,10));
            Reject(()=>pair.Observe(a,cls,b,"Edit",10));
            Reject(()=>pair.Observe(a,"Button",b,"Button",10));
            pair.Observe(a,cls,b,cls,10);pair.Observe(a,cls,b,cls,10);
            Reject(()=>pair.Observe(a,cls,c,cls,10));
            Reject(()=>pair.Observe(c,cls,b,cls,10));
            Reject(()=>pair.Observe(a,cls,b,cls,11));
            Reject(()=>pair.Missing());
            Reject(()=>pair.Ready(a,cls+"2",10,false,true));
            Reject(()=>pair.Ready(b,cls,10,false,true));
            Reject(()=>pair.Ready(a,cls,11,false,true));
            Reject(()=>pair.Ready(a,cls,10,true,true));
            if(pair.Ready(a,cls,10,false,false) || !pair.Ready(a,cls,10,false,true)) throw new Exception();
            Reject(()=>pair.Observe(a,cls,b,cls,10));
            Reject(()=>pair.Ready(a,cls,10,true,true));
        }
    }
}''',encoding='ascii')
            subprocess.run([compiler,'/nologo','/platform:x64','/define:REQUIRE_OWNED_STARTUP','/out:'+str(exe),
                            src,guest/'NativeSurface.cs'],check=True,timeout=30,cwd=tmp)
            subprocess.run([exe],check=True,timeout=5,cwd=tmp)
