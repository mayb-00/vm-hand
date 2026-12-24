using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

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

        internal static JobScope Enter() {
            using (WindowsIdentity current = WindowsIdentity.GetCurrent()) {
                if (!Panel.InLab() || current.IsSystem || current.IsAnonymous ||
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
