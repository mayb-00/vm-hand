using System;
using System.Diagnostics;
using System.IO.Ports;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace VmHand {
    internal static class IdentityOnce {
        internal static string Reply(string challenge, string name, string machine) {
            if (!Regex.IsMatch(challenge,@"\AVU1 [a-f0-9]{32}\z") ||
                !name.StartsWith(machine+"\\", StringComparison.OrdinalIgnoreCase) ||
                !Regex.IsMatch(name,@"\A[A-Za-z0-9_-]{1,15}\\[\p{L}\p{M}\p{Nd}_. -]{1,20}\z")) return null;
            return challenge+" "+Convert.ToBase64String(Encoding.UTF8.GetBytes(name));
        }
        internal static int Run() {
            using (var me=WindowsIdentity.GetCurrent()) {
                if (!Panel.InLab() || me.IsSystem || me.IsAnonymous || me.User==null ||
                    !me.User.IsAccountSid() || new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator)) return 4;
                string account=me.Name;
                if (Reply("VU1 "+new string('a',32),account,Environment.MachineName)==null) return 5;
                using (var port=new SerialPort("COM1",115200,Parity.None,8,StopBits.One)) {
                    port.ReadTimeout=400; port.WriteTimeout=1500; port.NewLine="\n"; port.Open();
                    Console.WriteLine("Waiting for local VM Hand. Never enter a password here.");
                    var timer=Stopwatch.StartNew();
                    var line=new StringBuilder();
                    int total=0;
                    while (timer.ElapsedMilliseconds<300000 && total<512) {
                        int ch;
                        try { ch=port.ReadByte(); } catch (TimeoutException) { port.WriteLine("VU1 ready"); continue; }
                        total++;
                        if (ch==10) {
                            string reply=Reply(line.ToString(),account,Environment.MachineName);
                            if (reply==null) return 6;
                            port.WriteLine(reply);
                            System.Threading.Thread.Sleep(350);
                            return 0;
                        }
                        if (ch<32 || ch>126 || line.Length>=36) return 6;
                        line.Append((char)ch);
                    }
                }
            }
            return 7;
        }
    }
}
