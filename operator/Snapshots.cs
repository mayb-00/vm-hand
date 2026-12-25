using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace VmHand.Operator {
    internal sealed partial class Workstation {
        [DllImport(Lib,EntryPoint="Vix_GetProperties")] static extern ulong GetLabel(int snapshot,int property,out IntPtr text,int end);
        [DllImport(Lib)] static extern void Vix_FreeBuffer(IntPtr text);
        [DllImport(Lib)] static extern int VixVM_PowerOn(int vm,int options,int properties,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern int VixVM_CreateSnapshot(int vm,byte[] name,IntPtr description,int flags,int props,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern ulong VixVM_GetCurrentSnapshot(int vm,out int current);

        [DllImport(Lib)] static extern ulong VixSnapshot_GetParent(int snapshot,out int parent);
        [DllImport(Lib)] static extern int VixVM_RevertToSnapshot(int vm,int snapshot,int options,int props,IntPtr callback,IntPtr data);

        internal void RestoreChild(byte[] secret,string expected,string anchor,string safety) {
            LocalStore.Check(anchor!=safety);
            string first=Sha(Encoding.ASCII.GetBytes("vmhand-"+anchor));
            string last=Sha(Encoding.ASCII.GetBytes("vmhand-"+safety));
            Query(secret,false,delegate(int vm) {
                LocalStore.Check(Manifest(vm)==expected);
                int current=0,parent=0;
                try {
                    int state;
                    LocalStore.Check(VixVM_GetCurrentSnapshot(vm,out current)==0 && LabelHash(current)==last &&
                        Vix_GetProperties(current,4205,out state,0)==0 && state==2);
                    LocalStore.Check(VixSnapshot_GetParent(current,out parent)==0 && LabelHash(parent)==first &&
                        Vix_GetProperties(parent,4205,out state,0)==0 && state==2);
                    LocalStore.Check(Manifest(vm)==expected && Vix_GetProperties(vm,129,out state,0)==0 && state==2);
                    const int SuppressPowerOn=0x0080;
                    Finish(VixVM_RevertToSnapshot(vm,parent,SuppressPowerOn,0,IntPtr.Zero,IntPtr.Zero),0,120000);
                    LocalStore.Check(Current(vm)==first);
                } finally {
                    if (parent!=0) Vix_ReleaseHandle(parent);
                    if (current!=0) Vix_ReleaseHandle(current);
                }
            },true);
        }

        static string LabelHash(int snapshot) {
            IntPtr text=IntPtr.Zero;
            try {
                LocalStore.Check(Vix_GetHandleType(snapshot)==7 && GetLabel(snapshot,4200,out text,0)==0 && text!=IntPtr.Zero);
                int n=0;
                while (n<=1024 && Marshal.ReadByte(text,n)!=0) n++;
                LocalStore.Check(n>0 && n<=1024);
                var bytes=new byte[n];Marshal.Copy(text,bytes,0,n);
                try { return Sha(bytes); } finally { Array.Clear(bytes,0,n); }
            } finally { if (text!=IntPtr.Zero) Vix_FreeBuffer(text); }
        }
        static string Sha(byte[] bytes) {
            using (var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();
        }
        static string Current(int vm) {
            int current;
            LocalStore.Check(VixVM_GetCurrentSnapshot(vm,out current)==0 && current!=0);
            try { return LabelHash(current); } finally { Vix_ReleaseHandle(current); }
        }
        static void Walk(int node,bool root,string parent,SortedDictionary<string,string> tree) {
            int count;
            ulong code=root ? VixVM_GetNumRootSnapshots(node,out count) : VixSnapshot_GetNumChildren(node,out count);
            LocalStore.Check(code==0 && count>=0 && count<=128-tree.Count);
            for (int i=0;i<count;i++) {
                int child;
                code=root ? VixVM_GetRootSnapshot(node,i,out child) : VixSnapshot_GetChild(node,i,out child);
                LocalStore.Check(code==0 && child!=0 && tree.Count<128);
                try {
                    string key=LabelHash(child);tree.Add(key,parent);
                    Walk(child,false,key,tree);
                } finally { Vix_ReleaseHandle(child); }
            }
        }
        static string Manifest(int vm) {
            var tree=new SortedDictionary<string,string>(StringComparer.Ordinal);
            Walk(vm,true,"-",tree);
            LocalStore.Check(tree.Count>0);
            string current=Current(vm);LocalStore.Check(tree.ContainsKey(current));
            var text=new StringBuilder("VHS1 "+current+"\n");
            foreach (var pair in tree) text.Append(pair.Key+" "+pair.Value+"\n");
            return Sha(Encoding.ASCII.GetBytes(text.ToString()));
        }
        internal void Cold(byte[] secret,string verb,string request,string expected) {
            Query(secret,false,delegate(int vm) {
                string before=Manifest(vm);
                LocalStore.Check(before==expected);
                if (verb=="cold-start") {
                    const int LaunchGui=0x0200;
                    Finish(VixVM_PowerOn(vm,LaunchGui,0,IntPtr.Zero,IntPtr.Zero),0,90000);
                } else if (verb=="cold-create") {
                    string name="vmhand-"+request;
                    int result=Finish(VixVM_CreateSnapshot(vm,Encoding.ASCII.GetBytes(name+"\0"),IntPtr.Zero,0,0,
                        IntPtr.Zero,IntPtr.Zero),7,90000);
                    try {
                        string label=Sha(Encoding.ASCII.GetBytes(name));
                        LocalStore.Check(LabelHash(result)==label && Current(vm)==label && Manifest(vm)!=before);
                    } finally { Vix_ReleaseHandle(result); }
                } else LocalStore.Check(verb=="cold-list" && before==Manifest(vm));
            },true,verb=="cold-start");
        }
    }
}
