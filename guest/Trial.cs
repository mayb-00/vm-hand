using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;

namespace VmHand {
    // Fixed modes, no host-supplied paths or payloads. --window serves VS1 on COM1.
    // Runs only a fixed synthetic I/O test and returns a small status code.
    internal static class Trial {
        internal static int Code(bool interactive,char desktop,char network) {
            int d="UNY".IndexOf(desktop), n="UNY".IndexOf(network);
            if (d<0 || n<0) throw new InvalidOperationException();
            return 100+(interactive ? 9 : 0)+d*3+n;
        }
        internal static void Cycle() {
            byte[] input=new byte[4096];
            using (var rng=RandomNumberGenerator.Create()) rng.GetBytes(input);
            var dir=new DirectoryInfo(Path.GetTempPath());
            if (dir.FullName.StartsWith(@"\\") || new DriveInfo(dir.Root.FullName).DriveType!=DriveType.Fixed)
                throw new IOException();
            for (var p=dir;p!=null;p=p.Parent)
                if (!p.Exists || (p.Attributes & FileAttributes.ReparsePoint)!=0) throw new IOException();
            string path=Path.Combine(dir.FullName,"vmhand-"+Guid.NewGuid().ToString("N")+".bin");
            using (var file=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None,4096,FileOptions.DeleteOnClose)) {
                file.Write(input,0,input.Length);file.Flush(true);file.Position=0;
                foreach (byte b in input) if (file.ReadByte()!=b) throw new IOException();
                if (file.ReadByte()!=-1) throw new IOException();
            }
            if (File.Exists(path)) throw new IOException();
        }
        static int Main(string[] args) {
            try {
                const string bios=@"HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\BIOS";
                bool window=args.Length==1 && args[0]=="--window";
                bool form=args.Length==1 && args[0]=="--form";
                bool project=args.Length==3 && args[0]=="--project";
                bool diagnose=args.Length==1 && args[0]=="--batch-test";
                bool testChild=args.Length==2 && args[0]=="--batch-test-child";
                bool batch=args.Length==3 && args[0]=="--batch";
                bool child=args.Length==4 && args[0]=="--batch-child";
                bool session=args.Length==1 && args[0]=="--console-state";
                if ((!window && !form && !project && !session && !diagnose && !testChild && !batch && !child && args.Length!=0) || !Environment.Is64BitProcess ||
                    Registry.GetValue(bios,"SystemManufacturer","") as string!="VMware, Inc." ||
                    !((Registry.GetValue(bios,"SystemProductName","") as string)??"").StartsWith("VMware",StringComparison.OrdinalIgnoreCase)) return 80;
                using (var me=WindowsIdentity.GetCurrent()) {
                    // Launch the probe as the enrolled account; never accept an account name from the caller.
                    if (session) return ConsoleState.Observe(me);
                    if (diagnose) return Batch.Launch(me,null,null,true);
                    if (testChild) return Batch.Child(me,null,null,args[1],true);
                    if (batch) return Batch.Launch(me,args[1],args[2]);
                    if (child) return Batch.Child(me,args[1],args[2],args[3]);
                    if (me.IsSystem || me.IsAnonymous || new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator)) return 81;
                }
                if (!Environment.UserInteractive || Vitals.Desktop()!='Y') return 83;
                if (project) {
                    int result;
                    using (JobScope scope=JobScope.Enter()) result=Project.Run(args[1],args[2]);
                    return Environment.UserInteractive && Vitals.Desktop()=='Y' ? result : 83;
                }
                if (form) {
                    if (!LabForm.PrivateRun(Cycle)) return 85;
                    return Vitals.Desktop()=='Y' ? 118 : 83;
                }
                Cycle();
                if (window) {
                    using (JobScope scope=JobScope.Enter()) {
                        if (Vitals.Serve(true)!=0) return 84;
                    }
                }
                return Code(Environment.UserInteractive,Vitals.Desktop(),Vitals.Link());
            } catch { return 82; }
        }
    }
}
