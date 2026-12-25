using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Security.AccessControl;
using System.Text;
using System.Text.RegularExpressions;

namespace VmHand {
    // Only lower the current Tools identity. Never obtain a token from another process,
    // create an account, set a logon policy or register a persistent task.
    internal static class Batch {
        [StructLayout(LayoutKind.Sequential)]
        struct Startup {
            public int size;
            public IntPtr reserved,desktop,title;
            public int x,y,width,height,columns,rows,fill,flags;
            public short show,reservedSize;
            public IntPtr extra,input,output,error;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct ChildInfo { public IntPtr process,thread; public int pid,tid; }
        [DllImport("advapi32.dll")] static extern bool SaferCreateLevel(int scope,int level,int flags,out IntPtr handle,IntPtr reserved);
        [DllImport("advapi32.dll")] static extern bool SaferComputeTokenFromLevel(IntPtr level,IntPtr original,out IntPtr reduced,int flags,IntPtr reserved);
        [DllImport("advapi32.dll")] static extern bool SaferCloseLevel(IntPtr level);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode)] static extern bool CreateProcessAsUser(IntPtr token,string app,StringBuilder command,
            IntPtr processAttributes,IntPtr threadAttributes,bool inherit,uint flags,IntPtr environment,string folder,ref Startup startup,out ChildInfo info);
        [StructLayout(LayoutKind.Sequential)]
        struct Security { public int length; public IntPtr descriptor; public int inherit; }
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr CreateWindowStation(string name,int flags,int access,ref Security security);
        [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
        [DllImport("user32.dll")] static extern bool SetProcessWindowStation(IntPtr station);
        [DllImport("user32.dll")] static extern bool CloseWindowStation(IntPtr station);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr CreateDesktop(string name,IntPtr device,IntPtr mode,int flags,int access,ref Security security);
        [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr desktop);
        [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint id);
        [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool GetUserObjectInformation(IntPtr obj,int index,StringBuilder name,int size,out int needed);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool CreateProcess(string app,StringBuilder command,
            IntPtr processAttributes,IntPtr threadAttributes,bool inherit,uint flags,IntPtr environment,string folder,ref Startup startup,out ChildInfo info);
        [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle,uint ms);
        [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr process,out int result);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        static readonly IntPtr Null=IntPtr.Zero;
        internal static bool Valid(string key,string sha) {
            return Regex.IsMatch(key,@"\A[a-z][a-z0-9_-]{7,39}\z") && Regex.IsMatch(sha,@"\A[a-f0-9]{64}\z");
        }
        static bool Eligible(WindowsIdentity me) {
            return !me.IsSystem && !me.IsAnonymous && me.IsAuthenticated && me.User!=null && me.User.IsAccountSid();
        }
        static bool Ordinary(WindowsIdentity me) {
            return Eligible(me) && !new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator);
        }
        internal static int Launch(WindowsIdentity me,string key,string sha,bool test=false) {
            string path=typeof(Batch).Assembly.Location;
            if (!Eligible(me) || (!test && !Valid(key,sha)) ||
                !Regex.IsMatch(path,@"\AC:\\Windows\\Temp\\vmhand-[0-9a-f]{32}\.exe\z",RegexOptions.CultureInvariant|RegexOptions.IgnoreCase)) return 86;
            string name="VMHand_"+Guid.NewGuid().ToString("N");
            string args=(test ? "--batch-test-child" : "--batch-child "+key+" "+sha)+" "+name;
            if (new FileInfo(path).Length>65536 || (File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0) return 86;
            const int User=2, NormalUser=0x20000, Open=1;
            IntPtr level;
            if (!SaferCreateLevel(User,NormalUser,Open,out level,Null)) return 87;
            try {
                IntPtr reduced;
                // NULL selects only this process token. Flags zero: retain application control.
                if (!SaferComputeTokenFromLevel(level,Null,out reduced,0,Null) || reduced==Null) return 88;
                try {
                    using (var check=new WindowsIdentity(reduced)) {
                        if (!Ordinary(check) || !check.User.Equals(me.User)) return 93;
                    }
                    return Stage(me.User,reduced,name,path,args,test,key,sha);
                } finally { CloseHandle(reduced); }
            } finally { SaferCloseLevel(level); }
        }
        // The original Tools file is owned by the transfer identity. Give the reduced
        // worker its own read-pinned executable instead of changing permissions on that file.
        static int Stage(SecurityIdentifier user,IntPtr reduced,string name,string source,string args,bool test,string key,string sha) {
            string path=Path.Combine(Path.GetDirectoryName(source),name+".exe");
            if (!path.StartsWith(@"C:\Windows\Temp\",StringComparison.OrdinalIgnoreCase)) return 86;
            var acl=new FileSecurity();
            acl.SetAccessRuleProtection(true,false);
            acl.AddAccessRule(new FileSystemAccessRule(user,FileSystemRights.FullControl,AccessControlType.Allow));
            byte[] expected=File.ReadAllBytes(source);
            string archive=Path.ChangeExtension(path,".zip");
            byte[] payload=test ? null : Project.Input(key,sha);
            int result;
            using (var file=Pin(path,expected,acl))
            using (var data=test ? null : Pin(archive,payload,acl)) {
                var command=new StringBuilder("\""+path+"\" "+args);
                result=Isolate(user,reduced,name,path,command,test);
            }
            if (result!=90) {
                File.Delete(path);
                if (!test) File.Delete(archive);
                if (File.Exists(path) || (!test && File.Exists(archive))) return 91;
            }
            return result;
        }
        static FileStream Pin(string path,byte[] bytes,FileSecurity acl) {
            using (var output=new FileStream(path,FileMode.CreateNew,FileSystemRights.Write,FileShare.None,4096,FileOptions.None,acl)) {
                output.Write(bytes,0,bytes.Length);output.Flush(true);
            }
            var pin=File.OpenRead(path);
            try {
                if (pin.Length!=bytes.Length || Project.Hash(File.ReadAllBytes(path))!=Project.Hash(bytes)) throw new IOException();
                return pin;
            } catch { pin.Dispose();throw; }
        }
        static string Address(string name) { return name+"_Station\\"+name; }
        static int Isolate(SecurityIdentifier user,IntPtr reduced,string name,string path,StringBuilder command,bool test) {
            // Create-only objects for this process. Do not change access to an existing station or desktop.
            var sd=new RawSecurityDescriptor("D:P(A;;GA;;;"+user.Value+")");
            byte[] data=new byte[sd.BinaryLength];sd.GetBinaryForm(data,0);
            var pin=GCHandle.Alloc(data,GCHandleType.Pinned);
            try {
                var security=new Security { length=Marshal.SizeOf(typeof(Security)),descriptor=pin.AddrOfPinnedObject() };
                IntPtr previous=GetProcessWindowStation();
                if (previous==Null) return 92;
                IntPtr station=CreateWindowStation(name+"_Station",1,0x37f,ref security);
                if (station==Null) return 92;
                try {
                    if (!SetProcessWindowStation(station)) return 92;
                    IntPtr desktop;
                    try { desktop=CreateDesktop(name,Null,Null,0,0x7f,ref security); }
                    finally { if (!SetProcessWindowStation(previous)) throw new InvalidOperationException(); }
                    if (desktop==Null) return 92;
                    try {
                        var startup=new Startup { size=Marshal.SizeOf(typeof(Startup)), desktop=Marshal.StringToHGlobalUni(Address(name)) };
                        try {
                            ChildInfo child;
                            if (!CreateProcessAsUser(reduced,path,command,Null,Null,false,0,Null,Environment.SystemDirectory,ref startup,out child)) return 89;
                            int code=Wait(child,62000);
                            if (test) {
                                if (code>=140 && code<=157) return code;
                                if (code==unchecked((int)0xc0000142)) return 134;
                                if (code==unchecked((int)0xc0000022)) return 135;
                                if (code==unchecked((int)0xe0434352)) return 136;
                                if (code==80 || code==82) return 137;
                                if (code==unchecked((int)0xc0000005)) return 138;
                            }
                            return code==128 || code==90 || code==92 || code==93 || code==94 || (test && (code==132 || code==133)) ? code : 91;
                        } finally { Marshal.FreeHGlobal(startup.desktop); }
                    } finally { CloseDesktop(desktop); }
                } finally { CloseWindowStation(station); }
            } finally { pin.Free(); }
        }
        static int Wait(ChildInfo child,uint timeout) {
            try {
                int code;
                if (WaitForSingleObject(child.process,timeout)!=0) return 90;
                return GetExitCodeProcess(child.process,out code) ? code : 91;
            } finally { CloseHandle(child.thread);CloseHandle(child.process); }
        }
        static bool Private(string expected) {
            if (!Regex.IsMatch(expected,@"\AVMHand_[a-f0-9]{32}\z")) return false;
            var name=new StringBuilder(64);int needed;
            if (Environment.UserInteractive || !GetUserObjectInformation(GetProcessWindowStation(),2,name,128,out needed) ||
                name.ToString()!=expected+"_Station") return false;
            name.Clear();
            return GetUserObjectInformation(GetThreadDesktop(GetCurrentThreadId()),2,name,128,out needed) && name.ToString()==expected;
        }
        internal static bool Execute(string program,string root,string desktop) {
            using (var me=WindowsIdentity.GetCurrent()) if (!Ordinary(me) || !Private(desktop)) return false;
            var startup=new Startup { size=Marshal.SizeOf(typeof(Startup)),desktop=Marshal.StringToHGlobalUni(Address(desktop)) };
            try {
                ChildInfo child;
                return CreateProcess(program,new StringBuilder("\""+program+"\""),Null,Null,false,0,Null,root,ref startup,out child) && Wait(child,45000)==0;
            } finally { Marshal.FreeHGlobal(startup.desktop); }
        }
        internal static int Child(WindowsIdentity me,string key,string sha,string desktop,bool test=false) {
            if (!Ordinary(me) || (!test && !Valid(key,sha))) return 93;
            if (!Private(desktop)) return 92;
            try {
                if (test) {
                    try { Trial.Cycle(); } catch { return 132; }
                    return LabForm.Exercise(Trial.Cycle,0) ? 128 : LabForm.Diagnostic;
                }
                return Project.Run(key,sha,desktop)==119 ? 128 : 94;
            } catch { return 94; }
        }
    }
}
