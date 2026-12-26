// Visible aggregate registration changes, not persistence attribution. No command/definition access.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

internal sealed class LaunchCounts {
    readonly Dictionary<string,bool> tasks=new Dictionary<string,bool>(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> user=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> common=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    readonly string userRoot,commonRoot;
    static void Check(bool ok) { if(!ok) throw new InvalidDataException(); }
    static string ReadFolder(Environment.SpecialFolder which,HashSet<string> entries) {
        string path=Environment.GetFolderPath(which,Environment.SpecialFolderOption.DoNotVerify);
        Check(Path.IsPathRooted(path) && !path.StartsWith(@"\\") && new DriveInfo(Path.GetPathRoot(path)).DriveType==DriveType.Fixed);
        for(var dir=new DirectoryInfo(path);dir!=null;dir=dir.Parent)
            Check(dir.Exists && (dir.Attributes&FileAttributes.ReparsePoint)==0);
        foreach(string item in Directory.EnumerateFileSystemEntries(path))
            Check(entries.Count<16384 && entries.Add(Path.GetFileName(item)));
        return path;
    }
    static void Release(object value) {
        if(value!=null && Marshal.IsComObject(value)) Marshal.ReleaseComObject(value);
    }
    LaunchCounts() {
        userRoot=ReadFolder(Environment.SpecialFolder.Startup,user);
        commonRoot=ReadFolder(Environment.SpecialFolder.CommonStartup,common);
        dynamic service=null,root=null,items=null;
        try {
            service=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service",true));
            service.Connect();root=service.GetFolder(@"\");items=root.GetTasks(1);
            int count=items.Count;Check(count>=0 && count<=16384);
            for(int i=1;i<=count;i++) {
                dynamic task=items[i];
                try {
                    string name=task.Name;bool enabled=task.Enabled;
                    Check(!String.IsNullOrEmpty(name) && name.Length<=512);tasks.Add(name,enabled);
                } finally { Release((object)task); }
            }
            Check(items.Count==count);
        } finally { Release((object)items);Release((object)root);Release((object)service); }
    }
    internal static LaunchCounts Capture() {
        LaunchCounts value=null;
        var worker=new Thread(delegate() {
            try {
                var first=new LaunchCounts();var second=new LaunchCounts();
                if(first.Delta(second)=="0 0 0 0 0 0 0 0") value=second;
            } catch(Exception) { value=null; }
        });
        worker.IsBackground=true;worker.SetApartmentState(ApartmentState.MTA);worker.Start();
        return worker.Join(2000) ? value : null;
    }
    static void Compare(List<int> counts,HashSet<string> previous,HashSet<string> current) {
        int shared=0;
        foreach(string name in previous) if(current.Contains(name)) shared++;
        counts.Add(current.Count-shared);counts.Add(previous.Count-shared);
    }
    internal string Delta(LaunchCounts next) {
        Check(userRoot==next.userRoot && commonRoot==next.commonRoot);
        int found=0,on=0,off=0;
        foreach(var entry in tasks) {
            bool enabled;
            if(!next.tasks.TryGetValue(entry.Key,out enabled)) continue;
            found++;
            if(enabled!=entry.Value) { if(enabled) on++;else off++; }
        }
        var counts=new List<int>{next.tasks.Count-found,tasks.Count-found,on,off};
        Compare(counts,user,next.user);Compare(counts,common,next.common);
        return String.Join(" ",counts.ConvertAll(n=>n.ToString(CultureInfo.InvariantCulture)));
    }
}
