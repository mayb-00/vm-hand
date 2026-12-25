using System;
using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Principal;

// No paths, account identifiers, adapter names, addresses or network requests.
static class EnvironmentReport {
    [StructLayout(LayoutKind.Sequential)]
    struct Memory {
        internal uint Length, Load;
        internal ulong Total, Available, Page, FreePage, Virtual, FreeVirtual, Extended;
    }
    [DllImport("kernel32.dll")] static extern bool GlobalMemoryStatusEx(ref Memory memory);
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct VersionInfo {
        internal uint Size, Major, Minor, Build, Platform;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=128)] internal string ServicePack;
    }
    [DllImport("ntdll.dll")] static extern int RtlGetVersion(ref VersionInfo version);
    internal static int Main(string[] args) {
        if (args.Length!=0 || !Environment.Is64BitProcess) return 2;
        using (var id = WindowsIdentity.GetCurrent()) {
            if (id.IsSystem || id.IsAnonymous || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator)) return 3;
        }
        Memory memory = new Memory(); memory.Length = (uint)Marshal.SizeOf(typeof(Memory));
        VersionInfo os = new VersionInfo(); os.Size = (uint)Marshal.SizeOf(typeof(VersionInfo));
        if (!GlobalMemoryStatusEx(ref memory) || RtlGetVersion(ref os)!=0 || os.Major!=10 || os.Minor!=0) return 4;
        var disk = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory));
        if (disk.DriveType != DriveType.Fixed) return 5;
        bool link = NetworkInterface.GetIsNetworkAvailable();
        using (var file = new FileStream("report.bin", FileMode.CreateNew, FileAccess.Write, FileShare.None))
        using (var writer = new BinaryWriter(file)) {
#if SOFTWARE_SURVEY
            writer.Write(new byte[]{86,72,69,51}); // VHE3
#else
            writer.Write(new byte[]{86,72,69,50}); // VHE2
#endif
            writer.Write(os.Build);
            writer.Write(Environment.ProcessorCount);
            writer.Write(checked((uint)(memory.Total >> 20)));
            writer.Write(checked((uint)(memory.Available >> 20)));
            writer.Write(checked((uint)(disk.TotalSize >> 20)));
            writer.Write(checked((uint)(disk.AvailableFreeSpace >> 20)));
            writer.Write(link ? 1 : 0);
#if SOFTWARE_SURVEY
            writer.Write(SoftwareSurvey.Sample());
#endif
            writer.Flush(); file.Flush(true);
        }
        return 0;
    }
}
