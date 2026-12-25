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
        internal ControlRoute(IntPtr window, IntPtr option, IntPtr apply, IntPtr status) {
            root=window; choice=option; submit=apply; result=status;
        }
        static bool Match(IntPtr h,string cls,string label) {
            uint pid;
            if (h==IntPtr.Zero || GetWindowThreadProcessId(h,out pid)!=GetCurrentThreadId() ||
                pid!=GetCurrentProcessId() || !IsWindowVisible(h) || !IsWindowEnabled(h)) return false;
            var s=new StringBuilder(128);
            return GetClassName(h,s,s.Capacity)==cls.Length && s.ToString()==cls &&
                GetWindowText(h,s,s.Capacity)==label.Length && s.ToString()==label;
        }
        bool State(bool selected,string status) {
            if (!Match(root,"VMHandLabForm","File check") || GetWindow(root,4)!=IntPtr.Zero ||
                GetLastActivePopup(root)!=root || choice==submit || choice==result || submit==result) return false;
            int mask=0;
            for (IntPtr h=GetWindow(root,5);h!=IntPtr.Zero;h=GetWindow(h,2)) {
                int bit=h==choice ? 1 : h==submit ? 2 : h==result ? 4 : 0;
                if (bit==0 || (mask & bit)!=0 || GetDlgCtrlID(h)!=200+bit) return false;
                mask|=bit;
            }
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
