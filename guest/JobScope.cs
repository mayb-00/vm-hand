using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace VmHand {
    // One opt-in guest job session. No changes to the machine power plan.
    internal sealed class JobScope : IDisposable {
        const uint Continuous = 0x80000000;
        const uint SystemRequired = 1;
        readonly Func<uint,uint> set;
        readonly uint previous;
        readonly int thread;
        bool disposed;

        [DllImport("kernel32.dll")]
        static extern uint SetThreadExecutionState(uint flags);

        internal static bool InLab() {
            const string key = @"HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\BIOS";
            string vendor = Registry.GetValue(key, "SystemManufacturer", "") as string;
            string model = Registry.GetValue(key, "SystemProductName", "") as string;
            return Environment.Is64BitProcess && Environment.UserInteractive && vendor == "VMware, Inc."
                && model != null && model.StartsWith("VMware", StringComparison.OrdinalIgnoreCase);
        }

        internal static JobScope Enter() {
            using (WindowsIdentity current = WindowsIdentity.GetCurrent()) {
                if (!InLab() || current.IsSystem || current.IsAnonymous ||
                    new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new InvalidOperationException("ordinary guest session required");
            }
            return new JobScope(SetThreadExecutionState);
        }

        internal JobScope(Func<uint,uint> update) {
            thread = Environment.CurrentManagedThreadId;
            set = update;
            previous = set(Continuous | SystemRequired);
            if (previous == 0) throw new InvalidOperationException("execution state unavailable");
        }

        public void Dispose() {
            if (disposed) return;
            if (thread != Environment.CurrentManagedThreadId) throw new InvalidOperationException();
            disposed = true;
            if (set(Continuous | (previous & 0x43)) == 0) throw new InvalidOperationException();
        }
    }
}
