using System;
using System.Diagnostics;
using System.Globalization;
using System.IO.Ports;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace VmHand {
    // Dedicated observational session: no desktop switch, no outbound packets, no credentials.
    internal sealed class Vitals {
        [DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
        [DllImport("user32.dll")] static extern IntPtr OpenInputDesktop(uint flags,bool inherit,uint access);
        [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr handle);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool GetUserObjectInformation(IntPtr obj,int index,StringBuilder name,int size,out int needed);
        readonly string session=Guid.NewGuid().ToString("N").Substring(0,16);
        long last, gap;
        int samples;
        internal void Tick(long ms) {
            if (ms<last || ms>1200000) throw new InvalidOperationException();
            if (samples!=0 && ms-last<500) return;
            gap=Math.Max(gap,ms-last);last=ms;samples++;
        }
        [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
        [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint thread);
        [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
        static char Named(IntPtr obj,string wanted) {
            int length;var name=new StringBuilder(64);
            if (obj==IntPtr.Zero || !GetUserObjectInformation(obj,2,name,128,out length)) return 'U';
            return String.Equals(name.ToString(),wanted,StringComparison.OrdinalIgnoreCase) ? 'Y' : 'N';
        }
        internal static char Desktop() {
            uint id=WTSGetActiveConsoleSessionId();
            if (id==0xffffffff) return 'U';
            using (var process=Process.GetCurrentProcess()) if (id==0 || process.SessionId!=id) return 'N';
            IntPtr desk=OpenInputDesktop(0,false,1);
            if (desk==IntPtr.Zero) return 'U';
            try {
                char station=Named(GetProcessWindowStation(),"WinSta0");
                char thread=Named(GetThreadDesktop(GetCurrentThreadId()),"Default");
                char input=Named(desk,"Default");
                if (WTSGetActiveConsoleSessionId()!=id) return 'U';
                return station!='Y' ? station : thread!='Y' ? thread : input;
            } finally { CloseDesktop(desk); }
        }
        internal static char Link() {
            try { return NetworkInterface.GetIsNetworkAvailable() ? 'Y' : 'N'; }
            catch (NetworkInformationException) { return 'U'; }
        }
        internal string Reply(string line,Func<char> desktop,Func<char> link) {
            if (line==null || !Regex.IsMatch(line,@"\AVS1 [a-f0-9]{32}\z")) return null;
            return String.Format(CultureInfo.InvariantCulture,"{0} {1} {2} {3} {4} {5}{6}",
                line,session,last,samples,gap,desktop(),link());
        }
        internal static int Serve(bool trial=false) {
            var probe=new Vitals();
            using (var port=new SerialPort("COM1",115200,Parity.None,8,StopBits.One)) {
                port.ReadTimeout=250;port.WriteTimeout=1500;port.NewLine="\n";port.Open();
                if (!trial) Console.WriteLine("Status only: up to 20 min. Close to end. No network requests.");
                var clock=Stopwatch.StartNew();var line=new StringBuilder();
                for (int bytes=0;bytes<65536;) {
                    long t=clock.ElapsedMilliseconds;
                    if (t>=(trial ? 965000 : 1200000)) return trial && probe.gap>=4000 ? 6 : 0;
                    probe.Tick(t);
                    int ch;
                    try { ch=port.ReadByte(); } catch (TimeoutException) { continue; }
                    bytes++;
                    if (ch==10) {
                        string result=probe.Reply(line.ToString(),Desktop,Link);
                        if (result!=null) port.WriteLine(result);
                        line.Clear();
                    } else if (ch>=32 && ch<=126 && line.Length<96) line.Append((char)ch);
                    else return 6;
                }
            }
            return trial ? 6 : 0;
        }
    }
}
