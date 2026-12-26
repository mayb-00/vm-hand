using System;
using System.IO;
using System.Text;
using VmHand.Sdk;
#if SURFACE_CHECKBOX || REQUIRE_OWNED_STARTUP || SURFACE_VISUAL
using System.Runtime.InteropServices;
using System.Threading;

// Dedicated disposable runner only. No named job, inherited handles, external PID or breakaway.
internal static class DisposableScope {
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr attributes,string name);
    [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job,int kind,byte[] data,int size);
    [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool TerminateJobObject(IntPtr job,uint code);
    internal static void Enter() {
        // x64 JOBOBJECT_EXTENDED_LIMIT_INFORMATION: LimitFlags at byte 16.
        if(IntPtr.Size!=8) throw new PlatformNotSupportedException();
        IntPtr job=CreateJobObject(IntPtr.Zero,null);
        byte[] limits=new byte[144];
        Buffer.BlockCopy(BitConverter.GetBytes(0x2000),0,limits,16,4); // KILL_ON_JOB_CLOSE
        if(job==IntPtr.Zero || !SetInformationJobObject(job,9,limits,limits.Length) ||
            !AssignProcessToJobObject(job,GetCurrentProcess())) throw new InvalidOperationException();
        // Keep the sole handle until process exit. The target starts only after assignment.
        var watchdog=new Thread(delegate() {
            Thread.Sleep(33000);
            if(!TerminateJobObject(job,9)) Environment.Exit(9);
        });
        watchdog.IsBackground=true;watchdog.Start();
    }
}
#endif

// Structural survey by default; separate opt-in build for a disposable checkbox test.
internal static class Discover {
    [MTAThread]
    internal static int Main() {
        try {
            string approved=File.ReadAllText("approved.sha256");
#if SURFACE_CHECKBOX
            var raw=File.ReadAllBytes("checkbox.tsv");
            if(raw.Length>512) return 3;
            string spec=new UTF8Encoding(false,true).GetString(raw);
            var match=System.Text.RegularExpressions.Regex.Match(spec,
                @"\AVHT1\t([a-f0-9]{64})\t([a-f0-9]{64})\t([1-9][0-9]{0,2})\t([^\p{C}\p{Zl}\p{Zp}]{1,100})\n\z");
            string groupName=null;
            if(!match.Success) {
                match=System.Text.RegularExpressions.Regex.Match(spec,
                    @"\AVHT2\t([a-f0-9]{64})\t([a-f0-9]{64})\t([^:\p{C}\p{Zl}\p{Zp}]{1,97})\t([^:\p{C}\p{Zl}\p{Zp}]{1,97})\n\z");
                if(!match.Success) return 3;
                groupName=match.Groups[3].Value;
                if(groupName!=groupName.Trim() || !groupName.IsNormalized() ||
                    groupName.Length+match.Groups[4].Value.Length>98) return 3;
            }
            if(match.Groups[1].Value!=approved) return 3;
            string label=match.Groups[4].Value;
            int index=groupName!=null ? -1 : Int32.Parse(match.Groups[3].Value,System.Globalization.CultureInfo.InvariantCulture);
            if(index>127 || label!=label.Trim() || !label.IsNormalized()) return 3;
#endif
#if SURFACE_CHECKBOX || REQUIRE_OWNED_STARTUP || SURFACE_VISUAL
            DisposableScope.Enter();
#endif
            string tree;
            using (var window=new NativeSurface("Target.exe",approved)) {
                window.DiscoverWindow(9000);
#if SURFACE_VISUAL
                bool rejected=false,closeFailed=false;
#endif
                try {
#if SURFACE_CHECKBOX
                    window.VerifyCheckbox(match.Groups[2].Value,index,label,groupName);
                    tree=groupName==null ? "checkbox-off-on-off\n" : "group-checkbox-off-on-off\n";
#elif SURFACE_VISUAL
                    try { tree=window.PublicGrid(); }
                    catch { rejected=true;tree="VHD1 "+window.RenderBoundary+"\n"; }
                    // Publication still requires a guarded close and confirmed zero exit.
#elif SURFACE_UIA
                    tree="VHU1\n"+window.DescribeAutomation(); // Stable samples twice on one MTA.
#else
                    tree=window.DescribeControls();
                    if (tree.Length==0 || tree!=window.DescribeControls()) return 4;
                    tree="VHC1\n"+tree;
#endif
                } finally {
#if SURFACE_VISUAL
                    try { window.CloseAndVerify(); } catch { closeFailed=true; }
#else
                    window.CloseAndVerify();
#endif
                }
#if SURFACE_VISUAL
                // Local diagnostics only. Project accepts neither nonzero code nor partial evidence.
                if(closeFailed) return rejected ? 12 : 11;
#endif
            }
            using (var output=new FileStream("report.bin",FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                byte[] bytes=Encoding.ASCII.GetBytes(tree);
                output.Write(bytes,0,bytes.Length);
            }
            return 0;
        } catch { return 7; }
    }
}
