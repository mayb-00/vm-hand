// Compile x64 with the in-box .NET Framework compiler. Never run Sysprep here.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace VmHand {
    internal static class Native {
        internal delegate bool Visit(IntPtr hwnd, IntPtr data);
        [DllImport("user32.dll")] internal static extern bool EnumWindows(Visit visit, IntPtr data);
        [DllImport("user32.dll")] internal static extern bool EnumChildWindows(IntPtr root, Visit visit, IntPtr data);
        [DllImport("user32.dll")] internal static extern uint GetWindowThreadProcessId(IntPtr window, out int pid);
        [DllImport("user32.dll")] internal static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll")] internal static extern bool IsWindowEnabled(IntPtr window);
        [DllImport("user32.dll")] internal static extern bool IsWindow(IntPtr window);
        [DllImport("user32.dll")] internal static extern IntPtr GetParent(IntPtr window);
        [DllImport("user32.dll")] internal static extern int GetDlgCtrlID(IntPtr window);
        [DllImport("user32.dll")] internal static extern IntPtr GetDlgItem(IntPtr window, int id);
        [DllImport("user32.dll", CharSet=CharSet.Unicode)]
        internal static extern int GetClassName(IntPtr window, StringBuilder name, int limit);
        [DllImport("user32.dll", EntryPoint="SendMessageTimeoutW", CharSet=CharSet.Unicode)]
        internal static extern IntPtr Text(IntPtr window, uint message, UIntPtr size, StringBuilder text,
            uint flags, uint timeout, out UIntPtr result);
        [DllImport("user32.dll", EntryPoint="SendMessageTimeoutW")]
        internal static extern IntPtr Click(IntPtr window, uint message, UIntPtr w, IntPtr l,
            uint flags, uint timeout, out UIntPtr result);
        internal static string Class(IntPtr h) {
            var name = new StringBuilder(80);
            return GetClassName(h, name, name.Capacity) == 0 ? "" : name.ToString();
        }
        internal static bool Owned(IntPtr h, int expected) {
            int id;
            return h != IntPtr.Zero && GetWindowThreadProcessId(h, out id) != 0 && id == expected;
        }
    }

    internal static class Panel {
        static readonly string Expected = Path.Combine(Environment.SystemDirectory, "Sysprep", "Sysprep.exe");

        internal static bool InLab() {
            const string key = @"HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\BIOS";
            string vendor = Registry.GetValue(key, "SystemManufacturer", "") as string;
            string model = Registry.GetValue(key, "SystemProductName", "") as string;
            return Environment.Is64BitProcess && Environment.UserInteractive && vendor == "VMware, Inc."
                && model != null && model.StartsWith("VMware", StringComparison.OrdinalIgnoreCase);
        }

        internal static bool Publisher() {
            // Windows components may be catalog-signed rather than individually signed.
            var ps = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            const string code = "$ErrorActionPreference='Stop'; " +
                @"Import-Module ($PSHOME+'\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1'); " +
                "$s=Get-AuthenticodeSignature -LiteralPath " +
                "([IO.Path]::Combine([Environment]::SystemDirectory,'Sysprep','Sysprep.exe'));" +
                "if($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo(" +
                "[Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -ne 'Microsoft Windows'){exit 2}; exit 0";
            var info = new ProcessStartInfo(ps, "-NoLogo -NoProfile -NonInteractive -Command \"" + code + "\"");
            info.UseShellExecute = false;
            info.CreateNoWindow = true;
            info.WorkingDirectory = Environment.SystemDirectory;
            using (Process check = Process.Start(info)) {
                return check != null && check.WaitForExit(12000) && check.ExitCode == 0;
            }
        }

        internal static bool CancelButton(int pid, IntPtr dialog, IntPtr cancel) {
            if (!Native.Owned(dialog, pid) || !Native.Owned(cancel, pid) ||
                Native.GetParent(cancel) != dialog || Native.GetDlgCtrlID(cancel) != 2 ||
                Native.GetDlgItem(dialog, 2) != cancel || Native.Class(cancel) != "Button" ||
                !Native.IsWindowVisible(dialog) || !Native.IsWindowEnabled(dialog) ||
                !Native.IsWindowVisible(cancel) || !Native.IsWindowEnabled(cancel)) return false;
            var label = new StringBuilder(48);
            UIntPtr count;
            if (Native.Text(cancel, 13, (UIntPtr)48, label, 3, 400, out count) == IntPtr.Zero ||
                count.ToUInt64() != (ulong)label.Length) return false;
            return label.ToString().Replace("&", "") == "Cancel";
        }

        internal static bool SendCancel(int pid, IntPtr dialog, IntPtr cancel) {
            if (!CancelButton(pid, dialog, cancel)) return false;
            UIntPtr result;
            // BM_CLICK only. Never fall back to Enter, WM_CLOSE, process kill or an OK action.
            return Native.Click(cancel, 0x00F5, UIntPtr.Zero, IntPtr.Zero, 3, 1500, out result) != IntPtr.Zero;
        }

        static List<IntPtr> Visible(int pid) {
            var windows = new List<IntPtr>();
            bool complete = Native.EnumWindows(delegate(IntPtr h, IntPtr unused) {
                if (Native.Owned(h, pid) && Native.IsWindowVisible(h)) windows.Add(h);
                return windows.Count <= 8;
            }, IntPtr.Zero);
            if (!complete) throw new InvalidOperationException();
            return windows;
        }

        static bool Unique(Process target) {
            Process[] all = Process.GetProcessesByName("sysprep");
            try {
                return all.Length == 1 && !target.HasExited && all[0].Id == target.Id &&
                    all[0].StartTime == target.StartTime && all[0].SessionId == Process.GetCurrentProcess().SessionId &&
                    String.Equals(target.MainModule.FileName, Expected, StringComparison.OrdinalIgnoreCase);
            } finally { foreach (var p in all) p.Dispose(); }
        }

        static bool Match(Process p, IntPtr dialog, IntPtr button) {
            if (!Unique(p)) return false;
            var windows = Visible(p.Id);
            if (windows.Count != 1 || windows[0] != dialog || Native.Class(dialog) != "#32770") return false;
            int combos = 0, cancelIds = 0, checks = 0;
            Native.EnumChildWindows(dialog, delegate(IntPtr child, IntPtr unused) {
                if (!Native.Owned(child, p.Id) || !Native.IsWindowVisible(child)) return true;
                string cls = Native.Class(child);
                if (cls == "ComboBox") combos++;
                if (cls == "Button" && Native.GetDlgCtrlID(child) == 2) cancelIds++;
                if (cls == "Button" && child != button && Native.GetDlgCtrlID(child) != 1) checks++;
                return true;
            }, IntPtr.Zero);
            return combos == 2 && checks >= 1 && cancelIds == 1 &&
                Native.Owned(Native.GetDlgItem(dialog, 1), p.Id) && CancelButton(p.Id, dialog, button);
        }

        internal static string Review(bool cancel, ref string instance) {
            if (!InLab()) return "not-lab";
            Process[] all = Process.GetProcessesByName("sysprep");
            try {
                if (all.Length == 0) return "absent";
                if (all.Length != 1) return "ambiguous";
                Process p = all[0];
                IntPtr pinned = p.Handle;
                if (pinned == IntPtr.Zero || !Unique(p)) return "identity-mismatch";
                using (var file = File.Open(Expected, FileMode.Open, FileAccess.Read, FileShare.Read)) {
                    if (!Publisher() || !Unique(p)) return "publisher-unverified";
                    var windows = Visible(p.Id);
                    if (windows.Count != 1) return "window-mismatch";
                    IntPtr dialog = windows[0], button = Native.GetDlgItem(dialog, 2);
                    if (!Match(p, dialog, button)) return "layout-mismatch";
                    string signature = p.Id + ":" + p.StartTime.ToUniversalTime().Ticks + ":" + dialog + ":" + button;
                    if (!cancel) { instance = signature; return "cancel-available"; }
                    if (instance != signature) return "changed";
                    Thread.Sleep(250);
                    if (!Match(p, dialog, button)) return "changed";
                    if (!SendCancel(p.Id, dialog, button)) return "unconfirmed";
                    if (!p.WaitForExit(5000) || Native.IsWindow(dialog)) return "unconfirmed";
                    Thread.Sleep(500);
                    var after = Process.GetProcessesByName("sysprep");
                    try { return after.Length == 0 ? "cancelled" : "reopened"; }
                    finally { foreach (var a in after) a.Dispose(); }
                }
            } finally { foreach (var p in all) p.Dispose(); }
        }
    }
}
