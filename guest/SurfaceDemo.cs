// A small independent desktop program for integration tests. No automation interface.
using System;
using System.Runtime.InteropServices;
using System.Text;
internal static class SurfaceDemo {
    delegate IntPtr Callback(IntPtr h,uint msg,IntPtr w,IntPtr l);
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct WindowClass {
        public uint style;public Callback proc;public int extra,instanceExtra;
        public IntPtr instance,icon,cursor,brush,menu;public string name;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern IntPtr GetModuleHandle(string name);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern ushort RegisterClass(ref WindowClass wc);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr CreateWindowEx(int ex,string cls,string name,int style,int x,int y,int width,int height,IntPtr parent,IntPtr id,IntPtr module,IntPtr data);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr DefWindowProc(IntPtr h,uint msg,IntPtr w,IntPtr l);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder s,int size);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool SetWindowText(IntPtr h,string value);
    [DllImport("user32.dll")] static extern uint IsDlgButtonChecked(IntPtr h,int id);
    [DllImport("user32.dll")] static extern UIntPtr SetTimer(IntPtr h,UIntPtr id,uint ms,IntPtr callback);
    [DllImport("user32.dll")] static extern void PostQuitMessage(int code);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetMessage(IntPtr data,IntPtr h,uint first,uint last);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr DispatchMessage(IntPtr data);
    [DllImport("user32.dll")] static extern bool TranslateMessage(IntPtr data);
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h,int mode);
    static readonly Callback callback=Proc;
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr h,uint msg,IntPtr w,string text);
    static IntPtr root,entry,run,status,mode;
    static bool chosen;
    static bool timedOut;
    static IntPtr Proc(IntPtr h,uint msg,IntPtr w,IntPtr l) {
        if (msg==0x111 && h==root && w==(IntPtr)(0x10000|109) && l==mode) {
            chosen=SendMessage(mode,0x147,IntPtr.Zero,null)==(IntPtr)1;
            return IntPtr.Zero;
        }
        if (msg==0x111 && h==root && w==(IntPtr)103 && l==run && chosen) {
            var text=new StringBuilder(256);GetWindowText(entry,text,256);
            if (IsDlgButtonChecked(root,102)==1) SetWindowText(status,text.ToString().ToUpperInvariant());
            return IntPtr.Zero;
        }
        if (msg==0x113 && h==root) { timedOut=true;PostQuitMessage(4); }
        if (msg==2) PostQuitMessage(0);
        return DefWindowProc(h,msg,w,l);
    }
    static IntPtr Add(string cls,string label,int kind,int id,int top) {
        var h=CreateWindowEx(0,cls,label,0x50000000|kind,12,top,280,24,root,(IntPtr)id,GetModuleHandle(null),IntPtr.Zero);
        if (h==IntPtr.Zero) throw new InvalidOperationException();return h;
    }
    static int Main() {
        var wc=new WindowClass {name="SurfaceDemo",proc=callback,instance=GetModuleHandle(null)};
        if (RegisterClass(ref wc)==0) return 1;
        root=CreateWindowEx(0,wc.name,"Case converter",0xc80000,0,0,340,535,IntPtr.Zero,IntPtr.Zero,wc.instance,IntPtr.Zero);
        if (root==IntPtr.Zero) return 2;
        entry=Add("Edit","",0,101,12);Add("Button","Uppercase",3,102,44);
        run=Add("Button","Convert",0,103,76);status=Add("Static","Ready",0,104,108);
        Add("Edit","",32,105,140);Add("Button","Convert",0,106,172);Add("Button","Convert",0,106,204);
        Add("Button","Convert",0x08000000,107,236);Add("Button","Convert",0x1000000,108,268);
        mode=Add("ComboBox","",3,109,299);
        Add("Static","&Search && check",0,110,328);Add("Edit","",0,111,355);
        Add("Static","Scale",0,112,384);
        var initial=Add("Button","&Auto",9|0x20000,113,413);
        Add("Button","Small",9,114,442);Add("Button","Large",9,115,471);
        SendMessage(initial,0xf1,(IntPtr)1,null);
        foreach (string option in new string[]{"Other","Plain","Other"})
            if (SendMessage(mode,0x143,IntPtr.Zero,option).ToInt64()<0) return 5;
        if (SetTimer(root,(UIntPtr)1,15000,IntPtr.Zero)==UIntPtr.Zero) return 4;
        ShowWindow(root,4);
        IntPtr data=Marshal.AllocHGlobal(64);
        try {
            int code;
            while ((code=GetMessage(data,IntPtr.Zero,0,0))>0) { TranslateMessage(data);DispatchMessage(data); }
            return timedOut ? 4 : code<0 ? 3 : 0;
        } finally { Marshal.FreeHGlobal(data); }
    }
}
