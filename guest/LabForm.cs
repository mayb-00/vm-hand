using System;
using System.Runtime.InteropServices;

namespace VmHand {
    // Dedicated thread and non-input desktop. No global focus, keyboard or mouse events.
    internal static class LabForm {
        delegate IntPtr Callback(IntPtr h,uint msg,IntPtr w,IntPtr l);
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
        struct WindowClass {
            public uint style;
            public Callback proc;
            public int extra,instanceExtra;
            public IntPtr instance,icon,cursor,brush,menu;
            public string name;
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern IntPtr GetModuleHandle(string name);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern ushort RegisterClass(ref WindowClass data);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr DefWindowProc(IntPtr h,uint msg,IntPtr w,IntPtr l);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr CreateWindowEx(int ex,string cls,string text,int style,
            int x,int y,int width,int height,IntPtr parent,IntPtr id,IntPtr module,IntPtr param);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool SetWindowText(IntPtr h,string text);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr CreateDesktop(string name,IntPtr device,IntPtr mode,int flags,int access,IntPtr security);
        [DllImport("user32.dll")] static extern bool SetThreadDesktop(IntPtr desktop);
        [DllImport("user32.dll")] static extern bool DestroyWindow(IntPtr h);
        [DllImport("user32.dll")] static extern uint IsDlgButtonChecked(IntPtr h,int id);
        static readonly Callback callback=Proc;
        static IntPtr root,choice,submit,status;
        static Action task;
        static int attempts;
        internal static int Diagnostic { get; private set; }
        [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h,int command);
        static IntPtr Proc(IntPtr h,uint msg,IntPtr w,IntPtr l) {
            if (msg==0x111 && h==root && l==submit && w==(IntPtr)202 && IsDlgButtonChecked(root,201)==1) {
                try {
                    if (++attempts==1) { task(); SetWindowText(status,"Verified"); }
                } catch { SetWindowText(status,"Failed"); }
                return IntPtr.Zero;
            }
            return DefWindowProc(h,msg,w,l);
        }
        [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
        [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint thread);
        [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr desktop);
        // Return to the borrowed thread desktop before the independent postcondition.
        internal static bool PrivateRun(Action work) {
            IntPtr desktop=CreateDesktop("VMHand_"+Guid.NewGuid().ToString("N"),IntPtr.Zero,IntPtr.Zero,0,0x01ff,IntPtr.Zero);
            if (desktop==IntPtr.Zero) return false;
            IntPtr saved=GetThreadDesktop(GetCurrentThreadId());
            bool ok=false;
            try {
                if (saved==IntPtr.Zero || !SetThreadDesktop(desktop)) return false;
                try { ok=Exercise(work,0); }
                finally {
                    if (!SetThreadDesktop(saved) || GetThreadDesktop(GetCurrentThreadId())!=saved) ok=false;
                }
            } finally { if (!CloseDesktop(desktop)) ok=false; }
            return ok;
        }
        internal static bool Exercise(Action work,int fault) {
            Diagnostic=140;
            var wc=new WindowClass {name="VMHandLabForm",proc=callback,instance=GetModuleHandle(null)};
            if (root==IntPtr.Zero && RegisterClass(ref wc)==0) return false;
            Diagnostic=141;
            root=CreateWindowEx(0,wc.name,"File check",0x10c00000,0,0,360,230,IntPtr.Zero,IntPtr.Zero,wc.instance,IntPtr.Zero);
            if (root==IntPtr.Zero) return false;
            bool ok=false;
            Diagnostic=142;
            try {
                choice=CreateWindowEx(0,"Button","Verify readback",0x50000003,10,10,210,28,root,(IntPtr)201,IntPtr.Zero,IntPtr.Zero);
                submit=CreateWindowEx(0,"Button","Run file check",0x50000000,10,50,210,28,root,(IntPtr)202,IntPtr.Zero,IntPtr.Zero);
                status=CreateWindowEx(0,"Static","Ready",0x50000000,10,90,210,28,root,(IntPtr)204,IntPtr.Zero,IntPtr.Zero);
#if FIXTURE
                if (fault==1) CreateWindowEx(0,"Button","Run file check",0x50000000,10,130,210,28,root,(IntPtr)202,IntPtr.Zero,IntPtr.Zero);
#endif
                if (choice==IntPtr.Zero || submit==IntPtr.Zero || status==IntPtr.Zero) return false;
                ShowWindow(root,4); // SW_SHOWNOACTIVATE, this fixture's private desktop only
                var route=new ControlRoute(root,choice,submit,status);
                int step=0; attempts=0; task=work;
                Func<bool> guard=delegate {
                    step++;
#if FIXTURE
                    if (step==2 && fault==2) SetWindowText(submit,"Delete");
                    if (step==2 && fault==3) return false;
#endif
                    return true;
                };
                bool verified=route.Run(guard);
                Diagnostic=verified ? 149 : route.Diagnostic;
                ok=!route.Run(guard) && verified && attempts==1 && step==3;

            } finally {
                task=null;
                if (!DestroyWindow(root)) { Diagnostic=150;ok=false; }

            }
            return ok;
        }
    }
}
