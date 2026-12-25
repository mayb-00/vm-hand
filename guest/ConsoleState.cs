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

        internal static int Classify(int state,int flags,string user,string domain,string probe) {
            if (state!=0 && state!=1) return 0; // WTSActive or WTSConnected
            if (flags!=0 && flags!=1) return 0;
            if (user==String.Empty) return 1;
            if (state!=0 || String.IsNullOrWhiteSpace(user) || String.IsNullOrWhiteSpace(domain) ||
                user.Contains("\\") || domain.Contains("\\") ||
                !String.Equals(domain+@"\"+user,probe,StringComparison.OrdinalIgnoreCase)) return 0;
            return flags==0 ? 2 : flags==1 ? 3 : 0;
        }
        // Distinguish a valid empty WTSUserName from a failed or malformed query.
        static string QueryName(uint id,int field) {
            IntPtr data;int length;
            if (!WTSQuerySessionInformationW(IntPtr.Zero,id,field,out data,out length)) return null;
            try {
                if (data==IntPtr.Zero || length<2 || length%2!=0 || Marshal.ReadInt16(data,length-2)!=0) return null;
                string value=Marshal.PtrToStringUni(data,length/2-1);
                return value.IndexOf('\0')<0 ? value : null;
            } finally { WTSFreeMemory(data); }
        }
        static int Read(uint id,WindowsIdentity identity) {
            if (id==UInt32.MaxValue) return 0;
            string user=QueryName(id,5); // WTSUserName
            if (user==null) return 0;
            string domain=null,probe=null;
            if (user.Length!=0) {
                domain=QueryName(id,7); // WTSDomainName
                try { probe=identity.Name; }
                catch (SystemException) { return 0; } // Token name lookup failed: unknown.
            }
            IntPtr data;int length;
            if (!WTSQuerySessionInformationW(IntPtr.Zero,id,25,out data,out length)) return 0;
            try {
                // WTSINFOEXW: level 1 union aligned to 8 on Win64. Ignore all trailing fields.
                if (length<20 || data==IntPtr.Zero || Marshal.ReadInt32(data)!=1 || (uint)Marshal.ReadInt32(data,8)!=id) return 0;
                return Classify(Marshal.ReadInt32(data,12),Marshal.ReadInt32(data,16),user,domain,probe);
            } finally { WTSFreeMemory(data); }
        }
        internal static int Observe(WindowsIdentity identity) {
            if (identity.IsSystem || identity.IsAnonymous || !identity.IsAuthenticated) return 81;
            int offset=new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ? 4 : 0;
            object version=Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion","CurrentMajorVersionNumber",null);
            if (!Environment.Is64BitProcess || !(version is int) || (int)version<10) return 120+offset;
            uint console=WTSGetActiveConsoleSessionId();
            int state=Read(console,identity);
            if (state!=Read(console,identity) || console!=WTSGetActiveConsoleSessionId()) state=0;
            return 120+offset+state;
        }
    }
}
