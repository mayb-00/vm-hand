"""Only self-spawned synthetic processes; never attach to an existing application."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name=='nt','Windows job objects')
class DisposableScopeTests(unittest.TestCase):
    def test_nested_child_is_gone_on_exit_and_watchdog(self):
        import ctypes as c
        from ctypes import wintypes as w
        k=c.WinDLL('kernel32',use_last_error=True)
        k.OpenProcess.restype=w.HANDLE
        k.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD]
        k.WaitForSingleObject.argtypes=[w.HANDLE,w.DWORD]
        k.CloseHandle.argtypes=[w.HANDLE]
        source=Path(__file__).resolve().parents[1]/'guest'/'Discover.cs'
        scope=source.read_text(encoding='utf8').split('internal static class Discover {')[0]
        self.assertIn('Thread.Sleep(33000);',scope)
        scope=scope.replace('using VmHand.Sdk;','').replace('Thread.Sleep(33000);','Thread.Sleep(3000);')
        fixture=scope+r'''
class Test {
    static int Main(string[] args) {
        if(args[0]=="child") {Thread.Sleep(8000);return 3;}
        DisposableScope.Enter();
        using(var proc=System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
            typeof(Test).Assembly.Location,"child"){UseShellExecute=false})) {
            Console.WriteLine(proc.Id);Console.Out.Flush();
            if(Console.ReadLine()!="go")return 2;
            if(args[0]=="stall")Thread.Sleep(8000);
        }
        return 0;
    }
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src=Path(tmp)/'Test.cs';src.write_text(fixture,encoding='utf8')
            exe=src.with_suffix('.exe')
            compiler=Path(os.environ['WINDIR'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
            subprocess.run([compiler,'/nologo','/platform:x64','/define:SURFACE_CHECKBOX','/out:'+str(exe),src],
                           check=True,timeout=30,cwd=tmp)
            for mode,code in [('exit',0),('stall',9)]:
                with subprocess.Popen([exe,mode],stdin=subprocess.PIPE,stdout=subprocess.PIPE,cwd=tmp) as proc:
                    pid=int(proc.stdout.readline())
                    handle=k.OpenProcess(0x100000,False,pid)
                    self.assertTrue(handle)
                    try:
                        self.assertEqual(k.WaitForSingleObject(handle,0),258)
                        proc.stdin.write(b'go\n');proc.stdin.flush()
                        self.assertEqual(proc.wait(timeout=10),code)
                        self.assertEqual(k.WaitForSingleObject(handle,1500),0)
                    finally:
                        k.CloseHandle(handle)
