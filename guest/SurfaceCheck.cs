using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using VmHand.Sdk;
internal static class SurfaceCheck {
#if SURFACE_FIXTURE
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr CreateDesktop(string name,IntPtr device,IntPtr mode,int flags,int access,IntPtr security);
    [DllImport("user32.dll")] static extern bool SetThreadDesktop(IntPtr h);
#endif
    static void Reject(Action command) {
        try { command(); } catch (InvalidOperationException) { return; }
        throw new Exception("Unexpected acceptance");
    }
    static void CheckDescription(string description) {
        string[] lines=description.Split('\n');
        if (lines.Length>129 || lines[lines.Length-1]!="") throw new Exception("Invalid control count");
        int required=0;
        for (int i=0;i<lines.Length-1;i++) {
            string[] fields=lines[i].Split(' ');
            if (!System.Text.RegularExpressions.Regex.IsMatch(lines[i],
                @"\A[0-9]+ [0-9]+ -?[0-9]+ (button|checkbox|radio|group|label|static|edit|combo|list|tree|listview|tabs|other) [01] [01]\z") ||
                int.Parse(fields[0])!=i+1 || int.Parse(fields[1])>i || fields[2]=="105")
                throw new Exception("Unexpected control row");
            bool duplicate=false;
            for (int j=0;j<lines.Length-1;j++) if (i!=j) {
                string[] other=lines[j].Split(' ');
                if (fields[1]==other[1] && fields[2]==other[2]) duplicate=true;
            }
            if (duplicate!=(fields[5]=="1")) throw new Exception("Incorrect duplicate flag");
            switch (lines[i].Substring(fields[0].Length+1)) {
                case "0 101 edit 1 0": required|=1;break;
                case "0 102 checkbox 1 0": required|=2;break;
                case "0 103 button 1 0": required|=4;break;
                case "0 104 label 1 0": required|=8;break;
                case "0 109 combo 1 0": required|=16;break;
            }
        }
        if (required!=31) throw new Exception("Missing demo controls");
    }
    internal static int Main() {
#if SURFACE_FIXTURE
        var station=CreateDesktop("VMHand_"+Guid.NewGuid().ToString("N"),IntPtr.Zero,IntPtr.Zero,0,0x1ff,IntPtr.Zero);
        if (station==IntPtr.Zero || !SetThreadDesktop(station)) return 2;
#endif
        try {
            var sha=File.ReadAllText("approved.sha256");
            Reject(delegate { using (new NativeSurface("SurfaceDemo.exe",new string('0',64))) { } });
            Reject(delegate { using (new NativeSurface("../SurfaceDemo.exe",sha)) { } });
            using (var window=new NativeSurface("SurfaceDemo.exe",sha)) {
                Reject(delegate { window.DescribeControls(); });
#if SURFACE_FIXTURE
                window.DiscoverWindow(5000);
#else
                window.WaitWindow("SurfaceDemo","Case converter",5000);
#endif
                try {
#if SURFACE_UIA
                    string tree=window.DescribeAutomation();
                    if (!tree.StartsWith("0 -1 ",StringComparison.Ordinal) || !UiaProjection.HasClientPattern(tree) ||
                        tree.Contains("Ready") || tree.Contains("Convert")) return 7;
#endif
                    string description=window.DescribeControls();
                    CheckDescription(description);
                    if (description!=window.DescribeControls()) return 6;
                    if (window.ReadLabel(104)!="Ready" || window.ControlIds("Edit").Length!=2) return 3;
                    Reject(delegate { window.ProbeField("Ready","VMHand-Check"); });
                    Reject(delegate { window.ProbeField("Search & check","private"); });
                    var radios=new[]{"Auto","Small","Large"};
                    Reject(delegate { window.RadioRoundTrip("Scale",radios,1,2); });
                    Reject(delegate { window.RadioRoundTrip("Scale",new[]{"Auto","Small"},0,1); });
#if SURFACE_INTERACTIVE
                    // The host's non-input desktop can spawn additional input-indicator windows.
                    // Never adapt Guard to accept them; exercise real selection on the interactive path.
                    window.RadioRoundTrip("Scale",radios,0,1);
#endif
                    window.ProbeField("Search & check","VMHand-Example42");
                    Reject(delegate { window.ProbeField("Search & check","VMHand-Overwrite"); });
                    Reject(delegate { window.FillEmpty(105,"private"); });
                    Reject(delegate { window.Invoke(106,"Convert"); });
                    Reject(delegate { window.Invoke(107,"Convert"); });
                    Reject(delegate { window.Invoke(103,"Other"); });
                    Reject(delegate { window.Invoke(102,"Uppercase"); });
                    if (window.ControlIds("ComboBox").Length!=1) return 5;
                    Reject(delegate { window.Choose(109,0,"Other"); });
                    Reject(delegate { window.Choose(109,0,"Missing"); });
                    Reject(delegate { window.Choose(109,0,"Plain"); });
                    window.Choose(109,1,"Plain");
                    Reject(delegate { window.Choose(109,1,"Plain"); });
                    window.FillEmpty(101,"Orchid 42");
                    Reject(delegate { window.FillEmpty(101,"Replace"); });
                    window.Select(102,"Uppercase");
                    Reject(delegate { window.Select(102,"Uppercase"); });
                    window.Invoke(103,"Convert");
                    window.WaitLabel(104,"ORCHID 42",2000);
                    CheckDescription(window.DescribeControls());
                }
#if SURFACE_FIXTURE
                catch(Exception failure) {
                    Console.WriteLine(failure.GetType().Name);Console.WriteLine(failure.StackTrace);throw;
                }
#endif
                finally { window.CloseAndVerify(); }
                Reject(delegate { window.ReadLabel(104); });
                Reject(delegate { window.DescribeControls(); });
            }
            using (var output=new FileStream("report.bin",FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                byte[] data=Encoding.ASCII.GetBytes("ORCHID 42\n");output.Write(data,0,data.Length);output.Flush(true);
            }
            return 0;
        } catch (Exception error) {
#if SURFACE_FIXTURE
            Console.WriteLine(error.GetType().Name);Console.WriteLine(error.StackTrace);
#else
            GC.KeepAlive(error);
#endif
            return 4;
        }
    }
}
