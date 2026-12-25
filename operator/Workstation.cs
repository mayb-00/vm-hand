using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace VmHand.Operator {
    // VMware open-vm-tools/lib/include/vix.h. x64 ABI, fixed argument lists for the three variadic calls.
    internal sealed class Workstation : IDisposable {
        const string Lib="vix.dll";
        [DllImport("kernel32.dll")] static extern bool SetDefaultDllDirectories(uint flags);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern IntPtr LoadLibraryEx(string path, IntPtr file, uint flags);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern IntPtr GetModuleHandle(string path);
        [DllImport(Lib)] static extern int VixHost_Connect(int version,int type,IntPtr host,int port,IntPtr user,IntPtr password,int flags,int properties,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern void VixHost_Disconnect(int host);
        [DllImport(Lib)] static extern void Vix_ReleaseHandle(int handle);
        [DllImport(Lib)] static extern int Vix_GetHandleType(int handle);
        [DllImport(Lib)] static extern ulong VixJob_CheckCompletion(int job,out int complete);
        [DllImport(Lib)] static extern ulong VixJob_GetError(int job);
        [DllImport(Lib)] static extern ulong VixJob_Wait(int job,int prop,out int handle,int end);
        [DllImport(Lib)] static extern ulong VixPropertyList_AllocPropertyList(int host,out int properties,int key,IntPtr secret,int end);
        [DllImport(Lib)] static extern int VixHost_OpenVM(int host,byte[] vmx,int flags,int properties,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern ulong Vix_GetProperties(int vm,int key,out int value,int end);
        int host;
        readonly byte[] vmx;
        internal Workstation(string dll,string hash,string path) {
            LocalStore.Check(Environment.Is64BitProcess && Path.GetFileName(dll)==Lib && LocalStore.Hash(dll)==hash);
            LocalStore.Check(SetDefaultDllDirectories(0x800) && GetModuleHandle(Lib)==IntPtr.Zero);
            IntPtr module=LoadLibraryEx(dll,IntPtr.Zero,0x900);
            LocalStore.Check(module!=IntPtr.Zero && GetModuleHandle(Lib)==module);
            vmx=Encoding.UTF8.GetBytes(LocalStore.Local(path,false)+"\0");
            host=Finish(VixHost_Connect(-1,3,IntPtr.Zero,0,IntPtr.Zero,IntPtr.Zero,0,0,IntPtr.Zero,IntPtr.Zero),2);
        }
        static int Finish(int job,int kind) {
            LocalStore.Check(job!=0);
            try {
                var timer=Stopwatch.StartNew();
                for (;;) {
                    int done;
                    LocalStore.Check(VixJob_CheckCompletion(job,out done)==0);
                    if (done!=0) break;
                    LocalStore.Check(timer.ElapsedMilliseconds<18000); Thread.Sleep(80);
                }
                int result;
                LocalStore.Check(VixJob_GetError(job)==0);
                LocalStore.Check(VixJob_Wait(job,3010,out result,0)==0 && result!=0 && Vix_GetHandleType(result)==kind);
                return result;
            } finally { Vix_ReleaseHandle(job); }
        }
        internal int Power(byte[] secret) {
            int props=0,vm=0;
            var pin=GCHandle.Alloc(secret,GCHandleType.Pinned);
            try {
                LocalStore.Check(VixPropertyList_AllocPropertyList(host,out props,7001,pin.AddrOfPinnedObject(),0)==0 && props!=0);
                vm=Finish(VixHost_OpenVM(host,vmx,0,props,IntPtr.Zero,IntPtr.Zero),3);
                int power;
                LocalStore.Check(Vix_GetProperties(vm,129,out power,0)==0 && power!=0);
                return power;
            } finally {
                if (vm!=0) Vix_ReleaseHandle(vm);
                if (props!=0) Vix_ReleaseHandle(props);
                pin.Free();
            }
        }
        public void Dispose() { if (host!=0) { VixHost_Disconnect(host);host=0; } }
    }
}
