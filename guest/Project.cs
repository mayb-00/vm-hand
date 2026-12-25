using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace VmHand {
    // Single operator-reviewed project in a trusted, disposable guest. Never a host command line.
    internal static class Project {
        const int Limit=16*1024*1024;
        internal const int ResultLimit=1024*1024;
        static void Check(bool condition) { if (!condition) throw new InvalidDataException(); }
        internal static string Hash(byte[] bytes) {
            using (var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();
        }
        static void Local(string path) {
            var file=new FileInfo(path);
            Check(file.Exists && (file.Attributes & FileAttributes.ReparsePoint)==0);
            var root=file.Directory.Root;
            Check(!path.StartsWith(@"\\") && new DriveInfo(root.FullName).DriveType==DriveType.Fixed);
            for (var d=file.Directory;d!=null;d=d.Parent) Check(d.Exists && (d.Attributes & FileAttributes.ReparsePoint)==0);
        }
        static byte[] Read(string path,int limit) {
            Local(path);
            using (var f=File.OpenRead(path)) using (var reader=new BinaryReader(f)) {
                Check(f.Length>0 && f.Length<=limit);
                var bytes=reader.ReadBytes((int)f.Length);Check(bytes.Length==f.Length);return bytes;
            }
        }
        static void Save(string path,byte[] bytes) {
            using (var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                f.Write(bytes,0,bytes.Length);f.Flush(true);
            }
        }
        internal static bool ValidName(string name) {
            if (name.Length>180 || name.Equals("report.bin",StringComparison.OrdinalIgnoreCase)) return false;
            var parts=name.Split('/');
            if (parts.Length>9) return false;
            foreach (var p in parts) {
                if (!Regex.IsMatch(p,@"\A[A-Za-z0-9_][-A-Za-z0-9_. ]{0,79}\z") || p.EndsWith(".") || p.EndsWith(" ") ||
                    Regex.IsMatch(p.Split('.')[0].TrimEnd(),@"\A(con|prn|aux|nul|com[0-9]|lpt[0-9])\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant)) return false;
            }
            return true;
        }
        internal static void Execute(byte[] data,string checksum,string parent,string output,string desktop=null) {
            Check(data.Length<=Limit && Hash(data)==checksum && !File.Exists(output) && !Directory.Exists(output));
            string root=Path.Combine(parent,"vhw-"+Guid.NewGuid().ToString("N"));
            string program=Path.Combine(root,"Experiment.exe"),report=Path.Combine(root,"report.bin");
            var files=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            var dirs=new List<string>();
            Check(!Directory.Exists(root) && !File.Exists(root));
            for (var d=new DirectoryInfo(parent);d!=null;d=d.Parent) Check(d.Exists && (d.Attributes & FileAttributes.ReparsePoint)==0);
            Directory.CreateDirectory(root);dirs.Add(root);
            using (var zip=new ZipArchive(new MemoryStream(data,false),ZipArchiveMode.Read)) {
                Check(zip.Entries.Count>0 && zip.Entries.Count<=256);
                int total=0;
                foreach (var entry in zip.Entries) {
                    Check(ValidName(entry.FullName) && entry.Length<=Limit-total && entry.CompressedLength<=Limit);
                    string path=Path.Combine(root,entry.FullName.Replace('/','\\'));
                    Check(Path.GetFullPath(path)==path && path.Length<255 && !files.ContainsKey(path));
                    string dir=root;
                    string[] parts=entry.FullName.Split('/');
                    for (int i=0;i<parts.Length-1;i++) {
                        dir=Path.Combine(dir,parts[i]);
                        if (!Directory.Exists(dir)) { Directory.CreateDirectory(dir);dirs.Add(dir); }
                        Check((File.GetAttributes(dir)&FileAttributes.ReparsePoint)==0);
                    }
                    using (var reader=new BinaryReader(entry.Open())) {
                        byte[] bytes=reader.ReadBytes((int)entry.Length);
                        Check(bytes.Length==entry.Length && reader.BaseStream.ReadByte()==-1);
                        total+=bytes.Length;files.Add(path,Hash(bytes));Save(path,bytes);
                    }
                }
            }
            Check(files.ContainsKey(program) && Hash(Read(program,Limit))==files[program]);
            if (desktop!=null) Check(Batch.Execute(program,root,desktop));
            else {
                var start=new ProcessStartInfo(program) { WorkingDirectory=root,UseShellExecute=false };
                using (var child=Process.Start(start)) Check(child!=null && child.WaitForExit(45000) && child.ExitCode==0);
            }
            byte[] result=Read(report,ResultLimit);
            foreach (var item in files) {
                Local(item.Key);
                using (var f=File.OpenRead(item.Key)) using (var reader=new BinaryReader(f)) {
                    Check(f.Length<=Limit && Hash(reader.ReadBytes((int)f.Length))==item.Value);
                }
            }
            Save(output,result);
            Check(Hash(Read(output,ResultLimit))==Hash(result));
            File.Delete(report);
            foreach (var path in files.Keys) File.Delete(path);
            dirs.Reverse();foreach (var dir in dirs) Directory.Delete(dir,false);
        }
        static string Stem(string key,string checksum) {
            Check(Batch.Valid(key,checksum));
            return @"C:\Windows\Temp\vmhand-"+key+"-"+checksum.Substring(0,16);
        }
        internal static byte[] Input(string key,string checksum) {
            var bytes=Read(Stem(key,checksum)+".zip",Limit);
            Check(Hash(bytes)==checksum);
            return bytes;
        }
        internal static int Run(string key,string checksum,string desktop=null) {
            string stem=Stem(key,checksum);
            if (desktop!=null) Check(typeof(Project).Assembly.Location==@"C:\Windows\Temp\"+desktop+".exe");
            string source=desktop==null ? stem+".zip" : Path.ChangeExtension(typeof(Project).Assembly.Location,".zip");
            Execute(Read(source,Limit),checksum,Path.GetTempPath(),stem+".report",desktop);
            return 119;
        }
    }
}
