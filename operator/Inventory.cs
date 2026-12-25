using System;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace VmHand.Operator {
    internal sealed partial class Workstation {
        [DllImport(Lib)] static extern int VixVM_ListProcessesInGuest(int vm,int options,IntPtr callback,IntPtr data);
        [DllImport(Lib)] static extern int VixJob_GetNumProperties(int job,int property);
        [DllImport(Lib,EntryPoint="VixJob_GetNthProperties")]
        static extern ulong ReadItemName(int job,int index,int property,out IntPtr text,int end);

        // Read only item names, never process owner, command line, or executable arguments.
        static void Inventory(int vm,int job) {
            int cpu,memory;
            LocalStore.Check(Vix_GetProperties(vm,101,out cpu,0)==0 && cpu>0 && cpu<=1024);
            LocalStore.Check(Vix_GetProperties(vm,106,out memory,0)==0 && memory>0 && memory<=16777216);
            int count=VixJob_GetNumProperties(job,3035);
            LocalStore.Check(count>0 && count<=16384);
            string[] known={"explorer.exe","logonui.exe","vmtoolsd.exe","msiexec.exe","sihost.exe"};
            int[] counts=new int[known.Length];
            for (int i=0;i<count;i++) {
                IntPtr text=IntPtr.Zero;
                try {
                    LocalStore.Check(ReadItemName(job,i,3035,out text,0)==0 && text!=IntPtr.Zero);
                    int n=0;
                    while (n<=4096 && Marshal.ReadByte(text,n)!=0) n++;
                    LocalStore.Check(n<=4096);
                    if (n==0) continue;
                    byte[] bytes=new byte[n];Marshal.Copy(text,bytes,0,n);
                    string name;
                    try { name=new UTF8Encoding(false,true).GetString(bytes); }
                    finally { Array.Clear(bytes,0,n); }
                    int last=Math.Max(name.LastIndexOf('\\'),name.LastIndexOf('/'));
                    if (last>=0) name=name.Substring(last+1);
                    for (int k=0;k<known.Length;k++)
                        if (string.Equals(known[k],name,StringComparison.OrdinalIgnoreCase)) counts[k]++;
                } finally { if (text!=IntPtr.Zero) Vix_FreeBuffer(text); }
            }
            var line=new StringBuilder();line.AppendFormat(CultureInfo.InvariantCulture,"VHI1 {0} {1} {2}",cpu,memory,count);
            foreach (int n in counts) line.AppendFormat(CultureInfo.InvariantCulture," {0}",n);
            byte[] output=Encoding.ASCII.GetBytes(line.Append('\n').ToString());
            using (var pipe=Console.OpenStandardOutput()) { pipe.Write(output,0,output.Length);pipe.Flush(); }
        }
    }
}
