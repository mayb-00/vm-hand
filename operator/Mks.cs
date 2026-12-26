using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace VmHand.Operator {
    // Console executable only. Parent must start in a NEW, hidden, non-shared console.
    // VMware key stays off argv. Opt-in guest sign-in emits observable HID arguments.
    internal static class Mks {
        internal static string Command(string verb) {
            if (verb=="mks-query") return "MKS query";
            if (verb=="mks-space") return "MKS sendKeyEvent 2883591 0";
            if (verb=="mks-back") return "MKS sendKeyEvent 2752519 0";
            if (verb=="mks-digit") return "MKS sendKeyEvent 2293767 0";
            return null;
        }
        [DllImport("kernel32.dll")] static extern IntPtr GetConsoleWindow();
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
        [DllImport("kernel32.dll")] static extern uint GetConsoleProcessList([Out] int[] ids,int count);
        [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int kind);
        [DllImport("kernel32.dll")] static extern bool GetConsoleMode(IntPtr handle,out uint mode);
        [DllImport("kernel32.dll")] static extern bool GetNumberOfConsoleInputEvents(IntPtr handle,out uint count);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool ReadConsoleOutputCharacterW(IntPtr handle,[Out] char[] data,int size,int coord,out int read);
        [DllImport("kernel32.dll")] static extern bool WriteConsoleInputW(IntPtr handle,Input[] events,int count,out int sent);
        [StructLayout(LayoutKind.Explicit,Size=20)] internal struct Input {
            [FieldOffset(0)] internal ushort Kind;
            [FieldOffset(4)] internal int Down;
            [FieldOffset(8)] internal ushort Repeat;
            [FieldOffset(10)] internal ushort Vk;
            [FieldOffset(14)] internal ushort Unicode;
        }
        internal static Input[] Sequence(byte[] key) {
            LocalStore.Check(key.Length>1 && key.Length<=1025 && Array.IndexOf(key,(byte)0)==key.Length-1);
            char[] text=new UTF8Encoding(false,true).GetChars(key,0,key.Length-1);
            try {
                LocalStore.Check(text.Length<=256 && Array.TrueForAll(text,ch=>ch>=32 && ch<=126));
                var events=new Input[2*(text.Length+1)];
                for (int i=0;i<events.Length;i++) {
                    bool end=i/2==text.Length;
                    events[i]=new Input {Kind=1,Down=1-i%2,Repeat=1,Vk=(ushort)(end ? 13 : 0),Unicode=end ? (ushort)13 : text[i/2]};
                }
                return events;
            } finally { Array.Clear(text,0,text.Length); }
        }
        static void Exclusive(int child) {
            int[] ids=new int[3];IntPtr window=GetConsoleWindow();
            LocalStore.Check(window!=IntPtr.Zero && !IsWindowVisible(window) && GetConsoleProcessList(ids,3)==(child==0 ? 1 : 2) &&
                Array.IndexOf(ids,Process.GetCurrentProcess().Id)>=0 && (child==0 || Array.IndexOf(ids,child)>=0));
        }
        static bool Prompt(IntPtr input) {
            uint mode,count;int read;
            if (!GetConsoleMode(input,out mode) || (mode&4)!=0) return false;
            var text=new char[4096];
            try {
                return GetNumberOfConsoleInputEvents(input,out count) && count==0 &&
                    ReadConsoleOutputCharacterW(GetStdHandle(-11),text,text.Length,0,out read) &&
                    new string(text,0,read).Trim() == "Encrypted virtual machine password:";
            } finally { Array.Clear(text,0,text.Length); }
        }
        internal static int InvokeCommand(string command,string vmx,string root,string binary,string expected) {
            LocalStore.Check(command!=null && LocalStore.Local(vmx,false)==vmx && !vmx.Contains("\"") &&
                LocalStore.Local(binary,false)==binary && Path.GetFileName(binary)=="vmcli.exe");
            using (var locked=File.OpenRead(binary)) {
                LocalStore.Check(LocalStore.Hash(binary)==expected);
                var start=new ProcessStartInfo(binary,"\""+vmx+"\" "+command) {
                    WorkingDirectory=Path.GetDirectoryName(binary),UseShellExecute=false
                };
                Exclusive(0);IntPtr input=GetStdHandle(-10);
                using (var child=Process.Start(start)) {
                    var clock=Stopwatch.StartNew();
                    while (!child.HasExited && clock.ElapsedMilliseconds<8000 && !Prompt(input)) Thread.Sleep(80);
                    if (child.HasExited) return 63;
                    Exclusive(child.Id);if (!Prompt(input)) return 64;
                    byte[] key=new LocalStore(root,vmx,false).Read();Input[] events=null;
                    try {
                        events=Sequence(key);int sent;Exclusive(child.Id);
                        LocalStore.Check(!child.HasExited && Prompt(input) && WriteConsoleInputW(input,events,events.Length,out sent) && sent==events.Length);
                    } finally { Array.Clear(key,0,key.Length);if (events!=null) Array.Clear(events,0,events.Length); }
                    if (!child.WaitForExit(20000)) return 62;
                    return child.ExitCode==0 ? 60 : 61;
                }
            }
        }
#if MKS_EXE
        static int Main(string[] args) {
            try {
                LocalStore.Check(args.Length==6 && (Command(args[0])!=null || SignIn.Valid(args[0])));Exclusive(0);
                Permit.Consume(args[2],args[1],args[0],args[5],typeof(Mks).Assembly.Location,args[4]);
                if (SignIn.Valid(args[0])) return SignIn.Run(args);
                return InvokeCommand(Command(args[0]),args[1],args[2],args[3],args[4]);
            } catch {return 65;}
        }
#endif
    }
}
