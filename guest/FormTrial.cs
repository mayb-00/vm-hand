// Discover a reviewed standard Win32 transformation form by public captions, not IDs.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace VmHand.Sdk {
    public sealed partial class NativeSurface {
        IntPtr UniqueCaption(string cls,string caption) {
            Guard();IntPtr found=Zero;
            foreach (var h in Windows(root)) {
                if (Class(h)!=cls) continue;
                int style=GetWindowLong(h,-16);
                if (cls=="Button" ? ((style&15)>1 || (style&0xc0)!=0) : (style&31)>2) continue;
                if (VisibleLabel(Text(h),cls=="Static" ? style : 0)!=caption) continue;
                Check(found==Zero);found=h;
            }
            Check(found!=Zero && Find(GetDlgCtrlID(found),cls)==found);
            return found;
        }
        IntPtr[] Resolve(string[] plan) {
            var label=UniqueCaption("Static",plan[1]);var edit=LabeledEdit(plan[1]);
            var button=UniqueCaption("Button",plan[2]);var output=UniqueCaption("Static",plan[3]);
            var value=GetWindow(output,2);
            Check(GetWindow(label,2)==edit && Owned(value) && Find(GetDlgCtrlID(value),"Static")==value &&
                  (GetWindowLong(value,-16)&31)<=2);
            var nodes=new[]{label,edit,button,output,value};Check(new HashSet<IntPtr>(nodes).Count==nodes.Length);
            Guard();return nodes;
        }
        void Recheck(string[] plan,IntPtr[] nodes) {
            var observed=Resolve(plan);
            for(int i=0;i<nodes.Length;i++) Check(nodes[i]==observed[i]);
        }
        internal string Measure(string[] plan) {
            string tree=DescribeControls();Check(tree.Length>0 && tree==DescribeControls());
            var nodes=Resolve(plan);string prior="",answer=plan[4];
            var edit=nodes[1];var button=nodes[2];var value=nodes[4];
            var report=new StringBuilder(plan.Length==7 ? "VHF2\n" : "VHF1\n");
            // Each case must change the displayed result. Never trust a pre-existing answer.
            foreach(string sample in new[]{"","paper","e\u0301","\u7a97\u53e3\u6d4b","\U0001F331ab","A"}) {
                Recheck(plan,nodes);Check(Text(edit)==prior && Text(value)==answer && tree==DescribeControls());
                if(sample.Length>0) {
                    var data=Marshal.StringToHGlobalUni(sample);
                    try { Check(Send(edit,12,0,data)!=Zero); } finally { Marshal.FreeHGlobal(data); }
                }
                Recheck(plan,nodes);Check(Text(edit)==sample && Text(value)==answer);
                Send(button,0xf5,0,Zero);
                var clock=Stopwatch.StartNew();string next;
                do {
                    Thread.Sleep(50);Guard();next=Text(value);
                    if (next!=answer) break;
                } while(clock.ElapsedMilliseconds<1200);
                Check(next!=answer && Regex.IsMatch(next,@"\A(0|[1-9][0-9]{0,3})\z"));
                Thread.Sleep(100);Recheck(plan,nodes);
                Check(Text(edit)==sample && Text(value)==next && tree==DescribeControls());
                report.Append(next).Append('\n');answer=next;prior=sample;
            }
            return report.ToString();
        }
    }
}

internal static class FormTrial {
    static void Require(bool ok) { if(!ok) throw new InvalidDataException(); }
    internal static string[] Parse(byte[] data) {
        Require(data.Length<=2048);
        var line=new UTF8Encoding(false,true).GetString(data);
        Require(line.EndsWith("\n",StringComparison.Ordinal));var row=line.Substring(0,line.Length-1).Split('\t');
        Require((row.Length==6 || (row.Length==7 && row[6]=="job")) && Regex.IsMatch(row[0],@"\A[0-9a-f]{64}\z"));
        foreach(var field in row) Require(field.Length>0 && field.Length<=100 && field.Trim()==field &&
            !Regex.IsMatch(field,@"[\p{C}\p{Zl}\p{Zp}]") && field.IsNormalized());
        Require(row[1]!=row[3] && !Regex.IsMatch(row[4],@"\A[0-9]+\z") &&
                (row[5]=="-" || Regex.IsMatch(row[5],@"\AVMHand-Lab-[A-Za-z0-9]{1,32}\z")));
        return row;
    }
    static string Watch(string leaf,bool before) {
        if(leaf=="-") return "-";
        var home=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        Require(Path.IsPathRooted(home) && !home.StartsWith(@"\\") && new DriveInfo(Path.GetPathRoot(home)).DriveType==DriveType.Fixed);
        for(var d=new DirectoryInfo(home);d!=null;d=d.Parent) Require(d.Exists && (d.Attributes&FileAttributes.ReparsePoint)==0);
        string[] entries=Directory.GetFileSystemEntries(home,leaf);
        if(before) { Require(entries.Length==0);return "-"; }
        if(entries.Length==0) return "-";
        Require(entries.Length==1);
        for(int depth=0;depth<3;depth++) {
            string path=entries[0];var attr=File.GetAttributes(path);Require((attr&FileAttributes.ReparsePoint)==0);
            if((attr&FileAttributes.Directory)==0) {
                Require(depth>0 && String.Equals(Path.GetExtension(path),".txt",StringComparison.OrdinalIgnoreCase));
                using(var f=File.OpenRead(path)) using(var hash=System.Security.Cryptography.SHA256.Create()) {
                    Require(f.Length<=65536);return BitConverter.ToString(hash.ComputeHash(f)).Replace("-","").ToLowerInvariant();
                }
            }
            using(var items=Directory.EnumerateFileSystemEntries(path).GetEnumerator()) {
                Require(items.MoveNext());entries[0]=items.Current;Require(!items.MoveNext());
            }
        }
        throw new InvalidDataException();
    }
    static int Main() {
        try {
            Require(new FileInfo("form.tsv").Length<=2048);var plan=Parse(File.ReadAllBytes("form.tsv"));
            Watch(plan[5],true);var before=ChangeCounts.Capture();string evidence;
            string counts="";
            using(var job=plan.Length==7 ? new ProcessCounts() : null)
            using(var app=new VmHand.Sdk.NativeSurface("Target.exe",plan[0])) {
                app.DiscoverWindow(8500);evidence=app.Measure(plan);
                if(job!=null) counts=job.Sample();
                app.CloseAndVerify();
                if(job!=null) counts+=job.AfterExit()+"\n";
            }
            var marker=Watch(plan[5],false);var delta=before.Delta(ChangeCounts.Capture());
            Require(Watch(plan[5],false)==marker);
            byte[] raw=Encoding.ASCII.GetBytes(evidence+marker+"\n"+delta+"\n"+counts);
            using(var output=new FileStream("report.bin",FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                output.Write(raw,0,raw.Length);output.Flush(true);
            }
            return 0;
        } catch { return 7; }
    }
}
