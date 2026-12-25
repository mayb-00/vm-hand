using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace VmHand {
    // Windows 10+ x64 local console only. No desktop handles, user strings or session IDs leave this worker.
    internal static class ConsoleState {
        [DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
        [DllImport("wtsapi32.dll")] static extern bool WTSQuerySessionInformationW(IntPtr server,uint id,int field,out IntPtr data,out int size);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr data);

        internal static int Classify(int state,int flags,bool present) {
            if (state!=0 && state!=1) return 0; // WTSActive or WTSConnected
            if (!present) return 1;
            if (state!=0) return 0;
            return flags==0 ? 2 : flags==1 ? 3 : 0;
        }
        static int Read(uint id) {
            IntPtr data;int length;
            if (id==UInt32.MaxValue || !WTSQuerySessionInformationW(IntPtr.Zero,id,5,out data,out length)) return 0;
            bool present;
            try {
                if (length<2 || length%2!=0 || data==IntPtr.Zero) return 0;
                present=Marshal.ReadInt16(data)!=0; // WTSUserName: test presence only
            } finally { WTSFreeMemory(data); }
            if (!WTSQuerySessionInformationW(IntPtr.Zero,id,25,out data,out length)) return 0;
            try {
                // WTSINFOEXW: level 1 union aligned to 8 on Win64. Ignore all trailing fields.
                if (length<20 || data==IntPtr.Zero || Marshal.ReadInt32(data)!=1 || (uint)Marshal.ReadInt32(data,8)!=id) return 0;
                return Classify(Marshal.ReadInt32(data,12),Marshal.ReadInt32(data,16),present);
            } finally { WTSFreeMemory(data); }
        }
        internal static int Observe(WindowsIdentity identity) {
            if (identity.IsSystem || identity.IsAnonymous || !identity.IsAuthenticated) return 81;
            int offset=new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ? 4 : 0;
            object version=Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion","CurrentMajorVersionNumber",null);
            if (!Environment.Is64BitProcess || !(version is int) || (int)version<10) return 120+offset;
            uint console=WTSGetActiveConsoleSessionId();
            int state=Read(console);
            if (state!=Read(console) || console!=WTSGetActiveConsoleSessionId()) state=0;
            return 120+offset+state;
        }
    }
}
