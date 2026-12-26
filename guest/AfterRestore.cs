// Read-only post-restore observation, never delete or open a file in the watched folder.
using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

internal static class AfterRestore {
    static bool Absent(string name) {
        if(!Environment.UserInteractive || VmHand.Vitals.Desktop()!='Y') throw new InvalidDataException();
        var home=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if(!Path.IsPathRooted(home) || home.StartsWith(@"\\") || new DriveInfo(Path.GetPathRoot(home)).DriveType!=DriveType.Fixed)
            throw new InvalidDataException();
        for(var d=new DirectoryInfo(home);d!=null;d=d.Parent)
            if(!d.Exists || (d.Attributes&FileAttributes.ReparsePoint)!=0) throw new InvalidDataException();
        return Directory.GetFileSystemEntries(home,name).Length==0;
    }
    internal static int Main() {
        try {
            if(new FileInfo("follow.tsv").Length>128) return 7;
            string spec=File.ReadAllText("follow.tsv",Encoding.ASCII);
            var match=Regex.Match(spec,@"\A([0-9a-f]{64})\t(VMHand-Lab-[A-Za-z0-9]{1,32})\n\z");
            if(!match.Success) return 7;
            string leaf=match.Groups[2].Value;
            bool first=Absent(leaf);Thread.Sleep(300);bool second=Absent(leaf);
            var bytes=Encoding.ASCII.GetBytes("VHA1 "+match.Groups[1].Value+" "+(first&&second ? "absent" : "review")+"\n");
            using(var f=new FileStream("report.bin",FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                f.Write(bytes,0,bytes.Length);f.Flush(true);
            }
            return 0;
        } catch { return 7; }
    }
}
