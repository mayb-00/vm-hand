using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace VmHand.Operator {
    // VMware open-vm-tools/lib/include/vix.h. x64 ABI, fixed argument lists for the three variadic calls.
    internal sealed partial class Workstation : IDisposable {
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
        [DllImport(Lib)] static extern ulong VixVM_GetNumRootSnapshots(int vm,out int count);
        [DllImport(Lib)] static extern ulong VixVM_GetRootSnapshot(int vm,int index,out int snapshot);
        [DllImport(Lib)] static extern ulong VixSnapshot_GetNumChildren(int snapshot,out int count);
        [DllImport(Lib)] static extern ulong VixSnapshot_GetChild(int snapshot,int index,out int child);
        [DllImport(Lib)] static extern int VixVM_LoginInGuest(int vm,byte[] user,IntPtr password,int flags,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern int VixVM_LogoutFromGuest(int vm,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern int VixVM_PowerOff(int vm,int options,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern int VixVM_WaitForToolsInGuest(int vm,int seconds,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern int VixVM_FileExistsInGuest(int vm,byte[] path,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern int VixVM_DeleteFileInGuest(int vm,byte[] path,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern int VixVM_CopyFileFromHostToGuest(int vm,byte[] from,byte[] to,int options,int props,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern int VixVM_CopyFileFromGuestToHost(int vm,byte[] from,byte[] to,int options,int props,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern int VixVM_RunProgramInGuest(int vm,byte[] program,byte[] arguments,int flags,int props,IntPtr callback,IntPtr data);
        [DllImport(Lib,EntryPoint="VixJob_Wait")] static extern ulong WaitForExitCode(int job,int prop,ref long code,int end);
        [DllImport(Lib)] static extern int VixVM_GetFileInfoInGuest(int vm,byte[] path,IntPtr callback,IntPtr data);
        [DllImport(Lib,EntryPoint="VixJob_Wait")] static extern ulong WaitForSize(int job,int property,out long size,int attributes,out int flags,int end);
        sealed class Transfer : ITrial, IWorkspace {
            readonly int vm;
            static readonly IntPtr Null=IntPtr.Zero;
            readonly bool window,form,session,test;
            readonly string project;
            internal Transfer(int handle,bool observe=false,bool controls=false,string run=null,bool sessionProbe=false,bool batchTest=false) {
                LocalStore.Check(!batchTest || (!sessionProbe && !observe && !controls && run==null));
                test=batchTest;
                LocalStore.Check(!sessionProbe || (!observe && !controls && run==null));
                project=run;session=sessionProbe;
                LocalStore.Check(!(observe && controls));
                vm=handle;window=observe;form=controls;
            }
            static byte[] PathBytes(string path) { return Encoding.UTF8.GetBytes(path+"\0"); }
            public bool Exists(string name) {
                return Finish(VixVM_FileExistsInGuest(vm,PathBytes(name),Null,Null),-1)==1;
            }
            public void Send(string local,string remote) {
                Finish(VixVM_CopyFileFromHostToGuest(vm,PathBytes(local),PathBytes(remote),0,0,Null,Null),0);
            }
            public void Fetch(string remote,string local) {
                Finish(VixVM_CopyFileFromGuestToHost(vm,PathBytes(remote),PathBytes(local),0,0,Null,Null),0);
            }
            public long Size(string name) {
                return Finish(VixVM_GetFileInfoInGuest(vm,PathBytes(name),Null,Null),-3);
            }
            public int RunFixed(string name) {
                if (window) {
                    using (var signal=Console.OpenStandardOutput()) { signal.WriteByte(83);signal.Flush(); }
                }
                byte[] args=test ? PathBytes("--batch-test") : session ? PathBytes("--console-state") : window ? PathBytes("--window") : form ? PathBytes("--form") : null;
                if (project!=null) {
                    string[] spec=project.Split(':');
                    bool batch=spec[0]=="workspace-batch";
                    LocalStore.Check((batch || spec[0]=="workspace-run") && Workspace.Valid(project,spec[1]+"-"+spec[0].Substring(10)));
                    args=PathBytes((batch ? "--batch " : "--project ")+spec[1]+" "+spec[2]);
                }
                int job=VixVM_RunProgramInGuest(vm,PathBytes(name),args,0,0,Null,Null);
                return Finish(job,-2,window ? 1000000 : project!=null || test ? 75000 : 18000);
            }
            public void Remove(string name) { Finish(VixVM_DeleteFileInGuest(vm,PathBytes(name),Null,Null),0); }
        }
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
        internal sealed class JobFailure : Exception {
            internal readonly int Code;
            internal JobFailure(ulong error) { Code=(int)(error&65535); }
        }
        static int Finish(int job,int kind,int timeoutMs=18000,int inventoryVM=0) {
            LocalStore.Check(job!=0);
            try {
                var timer=Stopwatch.StartNew();
                for (;;) {
                    int done;
                    LocalStore.Check(VixJob_CheckCompletion(job,out done)==0);
                    if (done!=0) break;
                    LocalStore.Check(timer.ElapsedMilliseconds<timeoutMs); Thread.Sleep(timeoutMs>18000 ? 500 : 80);
                }
                int result;
                ulong error=VixJob_GetError(job);
                if (error!=0) throw new JobFailure(error);
                if (kind==0) return 0;
                if (kind==-4) { LocalStore.Check(inventoryVM!=0);Inventory(inventoryVM,job);return 54; }
                if (kind==-3) {
                    long length;int flags;
                    LocalStore.Check(WaitForSize(job,3061,out length,3054,out flags,0)==0 && flags==0);
                    return checked((int)length);
                }
                if (kind==-2) {
                    long exit=0;
                    LocalStore.Check(WaitForExitCode(job,3018,ref exit,0)==0);
                    return checked((int)exit);
                }
                if (kind==-1) {
                    LocalStore.Check(VixJob_Wait(job,3011,out result,0)==0 && (result==0 || result==1));
                    return result;
                }
                LocalStore.Check(VixJob_Wait(job,3010,out result,0)==0 && result!=0 && Vix_GetHandleType(result)==kind);
                return result;
            } finally { Vix_ReleaseHandle(job); }
        }
        static int Count(int parent,bool root,int budget) {
            int count;
            ulong code=root ? VixVM_GetNumRootSnapshots(parent,out count) : VixSnapshot_GetNumChildren(parent,out count);
            LocalStore.Check(code==0 && count>=0 && count<=budget);
            int total=count;
            for (int i=0;i<count;i++) {
                int child;
                code=root ? VixVM_GetRootSnapshot(parent,i,out child) : VixSnapshot_GetChild(parent,i,out child);
                LocalStore.Check(code==0 && child!=0);
                try {
                    LocalStore.Check(Vix_GetHandleType(child)==7);
                    total+=Count(child,false,budget-total);
                } finally { Vix_ReleaseHandle(child); }
            }
            return total;
        }
        internal int Power(byte[] secret) { return Query(secret,false); }
        internal int Soft(byte[] secret,bool execute) {
            return Query(secret,false,delegate(int vm) {
                const int FromGuest=0x0004;
                Finish(VixVM_WaitForToolsInGuest(vm,12,IntPtr.Zero,IntPtr.Zero),0);
                int power;
                LocalStore.Check(Vix_GetProperties(vm,129,out power,0)==0);
                if (execute) {
                    LocalStore.Check((power & ~64)==8);
                    Finish(VixVM_PowerOff(vm,FromGuest,IntPtr.Zero,IntPtr.Zero),0,90000);
                }
            });
        }
        internal int CheckGuest(byte[] secret, byte[] pair, string trialFolder=null, bool program=false, bool window=false, bool form=false, string workspace=null, bool inventory=false, bool session=false, bool batchTest=false) {
            int result=0;
            int cut=Array.IndexOf(pair,(byte)10);
            LocalStore.Check(cut>0 && cut<=128 && cut<pair.Length-2 && pair[pair.Length-1]==0);
            byte[] user=new byte[cut+1];
            Buffer.BlockCopy(pair,0,user,0,cut);
            var pin=GCHandle.Alloc(pair,GCHandleType.Pinned);
            try {
                Query(secret,false,delegate(int handle) {
                    bool probe=program && trialFolder==null;
                    if (trialFolder!=null || probe) Finish(VixVM_WaitForToolsInGuest(handle,12,IntPtr.Zero,IntPtr.Zero),0);
                    // A Tools service session is not the signed-in user's desktop. Never fall back.
                    bool interactiveFiles=Workspace.Interactive(workspace);
                    bool project=workspace!=null && workspace.StartsWith("workspace-run:",StringComparison.Ordinal);
                    bool batch=workspace!=null && workspace.StartsWith("workspace-batch:",StringComparison.Ordinal);
                    const int RequireInteractiveEnvironment=0x08;
                    Finish(VixVM_LoginInGuest(handle,user,IntPtr.Add(pin.AddrOfPinnedObject(),cut+1),
                        program || project || interactiveFiles ? RequireInteractiveEnvironment : 0,IntPtr.Zero,IntPtr.Zero),0);
                    try {
                        if (probe) result=66;
                        else if (batchTest) result=Exchange.ProgramTrial(new Transfer(handle,batchTest:true),trialFolder,diagnostic:true);
                        else if (session) result=Exchange.ProgramTrial(new Transfer(handle,sessionProbe:true),trialFolder,true);
                        else if (inventory) result=Finish(VixVM_ListProcessesInGuest(handle,0,IntPtr.Zero,IntPtr.Zero),-4,18000,handle);
                        else if (workspace!=null) {
                            using (var input=Console.OpenStandardInput()) using (var output=Console.OpenStandardOutput())
                                result=Workspace.Exchange(new Transfer(handle,run:project || batch ? workspace : null),trialFolder,Workspace.Normalize(workspace),input,output);
                        } else if (program) result=Exchange.ProgramTrial(new Transfer(handle,window,form),trialFolder);
                        else if (trialFolder!=null) Exchange.Run(new Transfer(handle),trialFolder);
                    } finally { Finish(VixVM_LogoutFromGuest(handle,IntPtr.Zero,IntPtr.Zero),0); }
                });
                return result;
            } finally { pin.Free(); Array.Clear(user,0,user.Length); }
        }
        internal int Query(byte[] secret,bool facts,Action<int> check=null,bool cold=false,bool boot=false) {
            int props=0,vm=0;
            var pin=GCHandle.Alloc(secret,GCHandleType.Pinned);
            try {
                LocalStore.Check(VixPropertyList_AllocPropertyList(host,out props,7001,pin.AddrOfPinnedObject(),0)==0 && props!=0);
                vm=Finish(VixHost_OpenVM(host,vmx,0,props,IntPtr.Zero,IntPtr.Zero),3);
                int power;
                LocalStore.Check(Vix_GetProperties(vm,129,out power,0)==0 && power!=0);
                if (check!=null) {
                    LocalStore.Check(cold ? power==2 : (power & 8)!=0);
                    check(vm);
                    if (cold) LocalStore.Check(Vix_GetProperties(vm,129,out power,0)==0 &&
                        (boot ? (power & 8)!=0 && (power & 0xbb7)==0 : power==2));
                }
                if (!facts) return power;
                int tools,after;
                LocalStore.Check(Vix_GetProperties(vm,152,out tools,0)==0);
                int count=Count(vm,true,128);
                LocalStore.Check(Vix_GetProperties(vm,129,out after,0)==0 && after==power);
                return Facts.Encode(power,tools,count);
            } finally {
                if (vm!=0) Vix_ReleaseHandle(vm);
                if (props!=0) Vix_ReleaseHandle(props);
                pin.Free();
            }
        }
        public void Dispose() { if (host!=0) { VixHost_Disconnect(host);host=0; } }
    }
}
