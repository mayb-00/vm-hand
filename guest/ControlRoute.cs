using System;
using System.Runtime.InteropServices;
using System.Text;

namespace VmHand {
    // Capability supplied by the creator of a private window, never discovered by title.
    // All controls must be direct children owned by this thread and process.
    internal sealed class ControlRoute {
        [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
        [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
        [DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr h,int type);
        [DllImport("user32.dll")] static extern IntPtr GetLastActivePopup(IntPtr h);
        [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
        [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr h);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder s,int size);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder s,int size);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowLong(IntPtr h,int index);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr h,uint id,IntPtr w,IntPtr l);
        readonly IntPtr root, choice, submit, result;
        bool used;
        internal int Diagnostic { get; private set; }
        internal ControlRoute(IntPtr window, IntPtr option, IntPtr apply, IntPtr status) {
            root=window; choice=option; submit=apply; result=status;
        }
        bool Match(IntPtr h,string cls,string label) {
            uint pid;
            if (h==IntPtr.Zero || GetWindowThreadProcessId(h,out pid)!=GetCurrentThreadId() ||
                pid!=GetCurrentProcessId()) { Diagnostic=151;return false; }
            // IsWindowVisible includes ancestors up to the desktop. An isolated station
            // can be invisible even with WS_VISIBLE on every window in our own tree.
            if ((GetWindowLong(h,-16)&0x10000000)==0 || (Environment.UserInteractive && !IsWindowVisible(h))) {
                Diagnostic=152;return false;
            }
            if (!IsWindowEnabled(h)) { Diagnostic=153;return false; }
            var s=new StringBuilder(128);
            if (GetClassName(h,s,s.Capacity)!=cls.Length || s.ToString()!=cls) { Diagnostic=154;return false; }
            s.Clear();
            if (GetWindowText(h,s,s.Capacity)!=label.Length || s.ToString()!=label) { Diagnostic=155;return false; }
            return true;
        }
        bool State(bool selected,string status) {
            Diagnostic=selected ? (status=="Ready" ? 147 : 148) : 143;
            if (!Match(root,"VMHandLabForm","File check")) return false;
            if (GetWindow(root,4)!=IntPtr.Zero) { Diagnostic=156;return false; }
            if (GetLastActivePopup(root)!=root) { Diagnostic=157;return false; }
            if (choice==submit || choice==result || submit==result) return false;
            if (!selected) Diagnostic=144;
            int mask=0;
            for (IntPtr h=GetWindow(root,5);h!=IntPtr.Zero;h=GetWindow(h,2)) {
                int bit=h==choice ? 1 : h==submit ? 2 : h==result ? 4 : 0;
                if (bit==0 || (mask & bit)!=0 || GetDlgCtrlID(h)!=200+bit) return false;
                mask|=bit;
            }
            if (!selected) Diagnostic=145;
            return mask==7 && Match(choice,"Button","Verify readback") && (GetWindowLong(choice,-16)&15)==3 &&
                Match(submit,"Button","Run file check") && (GetWindowLong(submit,-16)&15)==0 &&
                Match(result,"Static",status) && (GetWindowLong(result,-16)&31)==0 &&
                SendMessage(choice,0xf0,IntPtr.Zero,IntPtr.Zero)==(selected ? (IntPtr)1 : IntPtr.Zero);
        }
        internal bool Run(Func<bool> guard) {
            if (used) return false;
            used=true;
            if (!guard() || !State(false,"Ready")) return false;
            SendMessage(choice,0xf5,IntPtr.Zero,IntPtr.Zero);
            if (!guard() || !State(true,"Ready")) return false;
            SendMessage(submit,0xf5,IntPtr.Zero,IntPtr.Zero);
            return guard() && State(true,"Verified");
        }
    }
}
