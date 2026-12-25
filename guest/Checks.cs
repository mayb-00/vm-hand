using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;

namespace VmHand {
    internal sealed class Checks {
        static int clicks;
        static IntPtr Handle;
        delegate IntPtr Callback(IntPtr h, uint m, IntPtr w, IntPtr l);
        static Callback callback = WndProc;
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        struct WindowClass {
            public uint style;
            public Callback proc;
            public int extra, windowExtra;
            public IntPtr instance, icon, cursor, brush, menu;
            public string name;
        }
        [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern ushort RegisterClass(ref WindowClass data);
        [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern IntPtr DefWindowProc(IntPtr h, uint m, IntPtr w, IntPtr l);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] static extern IntPtr GetModuleHandle(string name);
        [DllImport("user32.dll", CharSet=CharSet.Unicode)]
        static extern IntPtr CreateWindowEx(int ex, string cls, string text, int style, int x, int y,
            int width, int height, IntPtr parent, IntPtr id, IntPtr module, IntPtr param);
        [DllImport("user32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern IntPtr CreateDesktop(string name, IntPtr device, IntPtr mode, int flags, int access, IntPtr security);
        [DllImport("user32.dll", SetLastError=true)] static extern bool SetThreadDesktop(IntPtr desktop);
        [DllImport("user32.dll")] static extern bool EnableWindow(IntPtr h, bool enable);
        [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern bool SetWindowText(IntPtr h, string text);
        static IntPtr WndProc(IntPtr h, uint m, IntPtr w, IntPtr l) {
            if (m == 0x111 && l != IntPtr.Zero && (w.ToInt64() & 65535) == 2) clicks++;
            return DefWindowProc(h,m,w,l);
        }
        static int index;
        static void Check(bool ok) { index++; if (!ok) throw new Exception("Guest fixture failed"); }
        static void Windows() {
            var wc = new WindowClass { name="VMHandCheck", proc=callback, instance=GetModuleHandle(null) };
            Check(RegisterClass(ref wc) != 0);
            Handle = CreateWindowEx(0, wc.name, "Fixture", 0x10000000, 0, 0, 200, 180, IntPtr.Zero, IntPtr.Zero, wc.instance, IntPtr.Zero);
            Check(Handle != IntPtr.Zero);
            int pid = Process.GetCurrentProcess().Id;
            IntPtr cancel = CreateWindowEx(0, "Button", "Cancel", 0x50000000, 10, 10, 100, 30, Handle, (IntPtr)2, IntPtr.Zero, IntPtr.Zero);
            IntPtr ok = CreateWindowEx(0, "Button", "OK", 0x50000000, 10, 50, 100, 30, Handle, (IntPtr)1, IntPtr.Zero, IntPtr.Zero);
            Check(!Panel.SendCancel(pid, Handle, ok));
            Check(!Panel.SendCancel(pid + 1, Handle, cancel));
            EnableWindow(cancel, false);
            Check(!Panel.SendCancel(pid, Handle, cancel));
            EnableWindow(cancel, true);
            SetWindowText(cancel, "Continue");
            Check(!Panel.SendCancel(pid, Handle, cancel));
            SetWindowText(cancel, "&Cancel");
            Check(clicks == 0);
            Check(Panel.CancelButton(pid, Handle, cancel));
            Check(Panel.SendCancel(pid, Handle, cancel));
            Check(clicks == 1);
        }
        static void Protocol() {
            Check(Batch.Valid("testpack",new string('a',64)) && !Batch.Valid("testpack --x",new string('a',64)) &&
                  !Batch.Valid("testpack",new string('a',64)+"\n"));
            const string probe=@"LAB\Tester";
            Check(ConsoleState.Classify(1,-1,"",null,null)==0 && ConsoleState.Classify(0,2,"",null,null)==0);
            Check(ConsoleState.Classify(0,0,"Tester","LAB",probe)==2);
            Check(ConsoleState.Classify(0,1,"tester","lab",probe)==3);
            Check(ConsoleState.Classify(1,0,"",null,null)==1 && ConsoleState.Classify(0,1,"",null,null)==1);
            Check(ConsoleState.Classify(4,1,"Tester","LAB",probe)==0 && ConsoleState.Classify(4,1,"",null,null)==0);
            Check(ConsoleState.Classify(1,1,"Tester","LAB",probe)==0 && ConsoleState.Classify(0,-1,"Tester","LAB",probe)==0);
            for (int flag=0;flag<=1;flag++) {
                Check(ConsoleState.Classify(0,flag,"Other","LAB",probe)==0);
                Check(ConsoleState.Classify(0,flag,"Tester","OTHER",probe)==0);
                Check(ConsoleState.Classify(0,flag,null,"LAB",probe)==0);
                Check(ConsoleState.Classify(0,flag,"Tester",null,probe)==0);
                Check(ConsoleState.Classify(0,flag,"Tester","",probe)==0);
                Check(ConsoleState.Classify(0,flag,"Tester","LAB",null)==0);
                Check(ConsoleState.Classify(0,flag,"Tester","LAB","Tester")==0);
            }
            var vitals=new Vitals();vitals.Tick(0);vitals.Tick(499);vitals.Tick(505);vitals.Tick(4505);
            Func<char> yes=delegate { return 'Y'; };Func<char> unknown=delegate { return 'U'; };
            string request="VS1 "+new string('a',32);
            Check(vitals.Reply(request,yes,unknown).EndsWith(" 4505 3 4000 YU",StringComparison.Ordinal));
            Check(vitals.Reply(request+"\n",yes,unknown)==null && vitals.Reply("ping",yes,unknown)==null);
            int attempts = 0; long now = 0;
            string prefix = "VH1 " + new string('1', 32) + " ";
            CheckPanel check = delegate(bool cancel, ref string instance) {
                if (!cancel) { instance = "fixture"; return "cancel-available"; }
                Check(instance == "fixture"); attempts++; return "cancelled";
            };
            var read = new Session(false, check, delegate {return now;});
            Check(read.Reply(prefix+"inspect") == prefix+"cancel-available");
            Check(read.Reply(prefix+"cancel "+new string('a',32)) == prefix+"denied");
            var s = new Session(true, check, delegate {return now;});
            Check(s.Reply(prefix+"ping") == prefix+"ready");
            Check(s.Reply(prefix+"click OK") == null && s.Reply(prefix+"inspect\n") == null);
            string first = s.Reply(prefix+"inspect").Split(' ')[3];
            now = 90000;
            Check(s.Reply(prefix+"cancel "+first) == prefix+"denied");
            string second = s.Reply(prefix+"inspect").Split(' ')[3];
            string third = s.Reply(prefix+"inspect").Split(' ')[3];
            Check(s.Reply(prefix+"cancel "+second) == prefix+"denied" && attempts==0);
            Check(s.Reply(prefix+"cancel "+third) == prefix+"cancelled");
            Check(s.Reply(prefix+"cancel "+third) == prefix+"denied");
            Check(s.Reply(prefix+"receipt "+third) == prefix+"cancelled");
            Check(s.Reply(prefix+"inspect") == prefix+"cancel-available" && attempts==1);
            var fault = new Session(true,delegate(bool cancel,ref string instance) {
                if (cancel) throw new InvalidOperationException(); return "cancel-available";
            },delegate {return now;});
            string id=fault.Reply(prefix+"inspect").Split(' ')[3];
            Check(fault.Reply(prefix+"cancel "+id)==prefix+"unconfirmed");
            Check(fault.Reply(prefix+"receipt "+id)==prefix+"unconfirmed");
            Check(fault.Reply(prefix+"cancel "+id)==prefix+"denied");
        }
        static void ProjectTest() {
            foreach (string bad in new string[]{"../file","a\\b","report.bin","NUL.txt","C:/data",".git/info","a//b"})
                Check(!Project.ValidName(bad));
            string parent=Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            string output=Path.Combine(parent,"fixture-"+Guid.NewGuid().ToString("N")+".bin");
            byte[] data;
            using (var buf=new MemoryStream()) {
                using (var zip=new ZipArchive(buf,ZipArchiveMode.Create,true)) {
                    using (var file=zip.CreateEntry("Experiment.exe",CompressionLevel.NoCompression).Open())
                    using (var source=File.OpenRead(Assembly.GetExecutingAssembly().Location)) source.CopyTo(file);
                    using (var file=zip.CreateEntry("input/test.bin",CompressionLevel.NoCompression).Open()) file.WriteByte(41);
                }
                data=buf.ToArray();
            }
            Project.Execute(data,Project.Hash(data),parent,output);
            Check(File.ReadAllBytes(output)[0]==42);File.Delete(output);
        }
        static int Main(string[] args) {
            if (args.Length==0 && Path.GetFileName(Assembly.GetExecutingAssembly().Location)=="Experiment.exe") {
                var bytes=File.ReadAllBytes(Path.Combine("input","test.bin"));
                if (bytes.Length!=1 || bytes[0]!=41) return 9;
                using (var output=File.Open("report.bin",FileMode.CreateNew)) output.WriteByte((byte)(bytes[0]+1));
                return 0;
            }
            if (args.Length == 0) {
                ProjectTest();
                string challenge="VU1 "+new string('a',32);
                Check(IdentityOnce.Reply(challenge,@"LAB\demo", "LAB")==challenge+" TEFCXGRlbW8=");
                Check(IdentityOnce.Reply(challenge,@"OTHER\demo", "LAB")==null);
                Check(IdentityOnce.Reply(challenge,"LAB\\test\n", "LAB")==null);
                Check(IdentityOnce.Reply(challenge+"1",@"LAB\demo", "LAB")==null);
                int calls = 0;
                Func<uint,uint> simulate = delegate(uint flags) {
                    calls++;
                    Check(flags == (calls == 1 ? 0x80000001U : 0x80000000U));
                    return 0x80000000U;
                };
                try {
                    using (var scope = new JobScope(simulate)) throw new OperationCanceledException();
                } catch (OperationCanceledException) { Check(calls == 2); }
                bool denied = false;
                try { new JobScope(delegate(uint flags) { return 0; }); }
                catch (InvalidOperationException) { denied = true; }
                Check(denied);
            }
            if (args.Length == 1 && args[0] == "--worker") return Worker.Run(false);
            if (args.Length == 1 && args[0] == "--worker-framed") return Worker.Run(true);
            if (args.Length == 1 && args[0] == "--fixture-job") {
                var jobs = new Jobs(Worker.Execute);
                string line;
                while ((line = Console.ReadLine()) != null) Console.WriteLine(jobs.Reply(line) ?? "invalid");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--verify-local-publisher") return Panel.Publisher() ? 0 : 1;
            if (args.Length == 1 && args[0] == "--fixture-wire") {
                bool done=false;
                var s = new Session(true, delegate(bool cancel, ref string instance) {
                    if (done) return "absent";
                    if (cancel && instance == "synthetic") {done=true; return "cancelled";}
                    instance="synthetic"; return "cancel-available";
                }, delegate {return 1;});
                for(int i=0; i<16; i++) {
                    string input=Console.ReadLine(); if(input==null) break;
                    Console.WriteLine(s.Reply(input));
                }
                return 0;
            }
            if (args.Length==1 && args[0]=="--private-form") return LabForm.PrivateRun(Trial.Cycle) ? 0 : 1;
            Protocol();
            Console.WriteLine("Session checks passed");
            IntPtr desktop=CreateDesktop("VMHand_"+Guid.NewGuid().ToString("N"),IntPtr.Zero,IntPtr.Zero,0,0x01FF,IntPtr.Zero);
            if (desktop==IntPtr.Zero) { Console.WriteLine("CreateDesktop error: "+Marshal.GetLastWin32Error()); return 2; }
            if (!SetThreadDesktop(desktop)) { Console.WriteLine("SetThreadDesktop error: "+Marshal.GetLastWin32Error()); return 2; }
            try {
                Windows();
                int runs=0;
                Action count=delegate { runs++; };
                for (int i=1;i<=3;i++) Check(!LabForm.Exercise(count,i) && runs==0);
                Check(!LabForm.Exercise(delegate { throw new InvalidOperationException(); },0));
                Check(LabForm.Exercise(count,0) && runs==1);
            }
            catch (Exception error) { Console.WriteLine(error.GetType().Name+" check="+index); return 1; }
            // Process exit releases the isolated desktop and its windows as one fixture.
            Console.WriteLine("Private desktop button checks passed");return 0;
        }
    }
}
