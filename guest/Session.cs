using System;
using System.Diagnostics;
using System.IO.Ports;
using System.Text;
using System.Text.RegularExpressions;

namespace VmHand {
    internal delegate string CheckPanel(bool cancel, ref string instance);

    // The transport accepts no free-form commands, paths, UI selectors or keystrokes.
    internal sealed class Session {
        readonly bool allowed;
        readonly CheckPanel review;
        readonly Func<long> now;
        string instance, ticket, consumed, outcome;
        long expiry;

        internal Session(bool allowCancel, CheckPanel check, Func<long> clock) {
            allowed = allowCancel; review = check; now = clock;
        }

        internal string Reply(string wire) {
            if (wire == null || wire.Length > 96) return null;
            var m = Regex.Match(wire, @"\AVH1 ([a-f0-9]{32}) (ping|inspect|cancel [a-f0-9]{32}|receipt [a-f0-9]{32})\z");
            if (!m.Success) return null;
            string prefix = "VH1 " + m.Groups[1].Value + " ";
            string verb = m.Groups[2].Value;
            if (verb == "ping") return prefix + "ready";
            if (verb.StartsWith("receipt ", StringComparison.Ordinal))
                return prefix + (consumed == verb.Substring(8) ? outcome : "not-recorded");
            if (verb == "inspect") {
                ticket = instance = null;
                string result = review(false, ref instance);
                if (result != "cancel-available" || !allowed || consumed != null) return prefix + result;
                expiry = now() + 90000;
                ticket = Guid.NewGuid().ToString("N");
                return prefix + result + " " + ticket;
            }
            if (!allowed || consumed != null || ticket == null || ticket != verb.Substring(7) || now() >= expiry)
                return prefix + "denied";
            consumed = ticket;
            ticket = null;
            outcome = "unconfirmed";
            try { outcome = review(true, ref instance); } catch { /* check receipt; never repeat */ }
            return prefix + outcome;
        }
    }

    internal static class Program {
        static int Serve(bool allowed, bool runJob) {
            var timer = Stopwatch.StartNew();
            Jobs jobs = runJob ? new Jobs(Worker.Execute) : null;
            var session = new Session(allowed, Panel.Review, delegate { return timer.ElapsedMilliseconds; });
            using (var port = new SerialPort("COM1", 115200, Parity.None, 8, StopBits.One)) {
                port.ReadTimeout = 500;
                port.WriteTimeout = 2000;
                port.NewLine = "\n";
                port.Open();
                Console.WriteLine("VM Hand ready on COM1 (15 min max). Close this window to end.");
                Console.WriteLine(runJob ? "One 64 KiB file verification worker permitted." :
                    allowed ? "One verified Sysprep Cancel permitted." : "Read only.");
                var line = new StringBuilder();
                bool discard = false;
                int requests = 0, bytes = 0;
                int limit = runJob ? 640 : 96;
                while (timer.ElapsedMilliseconds < 900000 && requests < (runJob ? 800 : 64) && bytes < (runJob ? 262144 : 16384)) {
                    int b;
                    try { b = port.ReadByte(); } catch (TimeoutException) { continue; }
                    bytes++;
                    if (b == 10) {
                        if (!discard && line.Length != 0) {
                            requests++;
                            string wire = line.ToString();
                            string result = (runJob && wire.StartsWith("VJ1 ", StringComparison.Ordinal)) ?
                                jobs.Reply(wire) : session.Reply(wire);
                            if (result != null) {
                                string state = result.Split(' ')[2];
                                if (state != "received" && state != "data") Console.WriteLine(state);
                                port.WriteLine(result);
                            }
                        }
                        line.Clear(); discard = false;
                    } else if (line.Length >= limit || b < 32 || b > 126) discard = true;
                    else if (!discard) line.Append((char)b);
                }
            }
            return 0;
        }

        static int Main(string[] args) {
            try {
                if (args.Length == 1 && args[0] == "--worker-framed") return Worker.Run(true);
                if (args.Length > 0) return 2;
                if (!Panel.InLab()) { Console.WriteLine("Not a supported VMware guest."); return 3; }
                Console.WriteLine("VM Hand | Windows guest | no screenshots, no network, no installation");
                string stamp = null;
                Console.WriteLine("Sysprep inspection: " + Panel.Review(false, ref stamp));
                Console.WriteLine("R = read-only COM1 session   C = permit one verified Sysprep Cancel");
                Console.WriteLine("J = one file round trip, at most 64 KiB, own worker only, no Cancel");
                Console.WriteLine("J requires a non-elevated guest. Requests guest system awake for this session only (15 min).");
                Console.WriteLine("S = 20 min read-only session: timer, active default input desktop and network availability flags.");
                Console.WriteLine("U = send only this local account name once to the host enrollment window. No password.");
                Console.WriteLine("Use only with a dedicated local VM Hand pipe. Any other key exits.");
                var key = Console.ReadKey(true).Key;
                if (key == ConsoleKey.U) return IdentityOnce.Run();
                if (key == ConsoleKey.S) return Vitals.Serve();
                if (key != ConsoleKey.R && key != ConsoleKey.C && key != ConsoleKey.J) return 0;
                if (key == ConsoleKey.J) {
                    using (JobScope scope = JobScope.Enter()) return Serve(false, true);
                }
                return Serve(key == ConsoleKey.C, false);
            } catch {
                Console.WriteLine("Session stopped. Verify guest, COM1 and permissions. No retry.");
                return 1;
            }
        }
    }
}
