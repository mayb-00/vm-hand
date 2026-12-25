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
    static int Main() {
#if SURFACE_FIXTURE
        var station=CreateDesktop("VMHand_"+Guid.NewGuid().ToString("N"),IntPtr.Zero,IntPtr.Zero,0,0x1ff,IntPtr.Zero);
        if (station==IntPtr.Zero || !SetThreadDesktop(station)) return 2;
#endif
        try {
            var sha=File.ReadAllText("approved.sha256");
            Reject(delegate { using (new NativeSurface("SurfaceDemo.exe",new string('0',64))) { } });
            Reject(delegate { using (new NativeSurface("../SurfaceDemo.exe",sha)) { } });
            using (var window=new NativeSurface("SurfaceDemo.exe",sha)) {
                window.WaitWindow("SurfaceDemo","Case converter",5000);
                try {
                    if (window.ReadLabel(104)!="Ready" || window.ControlIds("Edit").Length!=1) return 3;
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
                } finally { window.CloseAndVerify(); }
                Reject(delegate { window.ReadLabel(104); });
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
