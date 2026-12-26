// Only reviewed, self-contained, per-user packages in disposable interactive labs.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

#if USE_PRODUCT && !EXTENDED_LAUNCH
#error Installed use requires extended launch evidence
#endif
internal static class MsiRoundtrip {
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiEnumProductsEx(string product,string sid,uint contexts,uint index,StringBuilder id,out uint context,StringBuilder user,ref uint size);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiGetProductInfoEx(string product,string sid,uint context,string property,StringBuilder value,ref uint size);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern int MsiGetComponentPathEx(string product,string component,string sid,uint context,StringBuilder file,ref uint size);
    [DllImport("advapi32.dll")] static extern bool GetTokenInformation(IntPtr token,int kind,out int value,int size,out int length);
    static void Check(bool condition) { if(!condition) throw new InvalidDataException(); }
    static string Hash(Stream stream) {
        using(var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","").ToLowerInvariant();
    }
    internal static string[] Parse(byte[] bytes) {
        Check(bytes.Length<=512 && Array.TrueForAll(bytes,x=>x<128));
        string line=Encoding.ASCII.GetString(bytes);Check(line.EndsWith("\n",StringComparison.Ordinal));
        var f=line.Substring(0,line.Length-1).Split('\t');
#if USE_PRODUCT
        Check(f.Length==9 && f[6]=="Sample.exe" && Regex.IsMatch(f[8],@"\A[0-9a-f]{64}\z"));
        using(var input=new MemoryStream(bytes))
        using(var pin=typeof(MsiRoundtrip).Assembly.GetManifestResourceStream("ReviewedProduct"+Hash(input)))
            Check(pin!=null && pin.Length==bytes.Length && Hash(pin)==Hash(new MemoryStream(bytes)));
#else
        Check(f.Length==8 && Regex.IsMatch(f[6],@"\Asample[0-9]{0,8}\.txt\z"));
#endif
        foreach(int i in new[]{0,7}) Check(Regex.IsMatch(f[i],@"\A[0-9a-f]{64}\z"));
        for(int i=1;i<=3;i++) {
            Guid id;Check(Guid.TryParseExact(f[i],"B",out id) && id!=Guid.Empty && id.ToString("B").ToUpperInvariant()==f[i]);
            for(int j=1;j<i;j++) Check(f[i]!=f[j]);
        }
        Version version;Check(Version.TryParse(f[4],out version) && version.Build>=0 && version.Revision<0 && version.ToString()==f[4]
            && version.Major<=255 && version.Minor<=255 && version.Build<=65535);
        Check(Regex.IsMatch(f[5],@"\ALab[A-Za-z0-9]{8,40}\z"));
        return f;
    }
    static string User() {
        Check(Environment.Is64BitProcess && Environment.UserInteractive && VmHand.Vitals.Desktop()=='Y');
        using(var id=WindowsIdentity.GetCurrent()) {
            int value,size;
            Check(id.IsAuthenticated && !id.IsSystem && !id.IsAnonymous && id.User.IsAccountSid() &&
                !new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator) &&
                GetTokenInformation(id.Token,20,out value,4,out size) && size==4 && value==0);
            return id.User.Value;
        }
    }
    static string Property(string code,string key) {
        var text=new StringBuilder(256);uint size=256;
        Check(MsiGetProductInfoEx(code,null,2,key,text,ref size)==0 && size==text.Length);return text.ToString();
    }
    static void Observe(string[] f,string user,string folder,bool installed) {
        Check(user==User());
        var code=new StringBuilder(39);var sid=new StringBuilder(256);uint context,size=256;
        uint result=MsiEnumProductsEx(f[1],null,7,0,code,out context,sid,ref size);
        if(installed) {
            Check(result==0 && context==2 && code.ToString()==f[1] && sid.ToString()==user);
            size=256;Check(MsiEnumProductsEx(f[1],null,7,1,code,out context,sid,ref size)==259);
            Check(Property(f[1],"VersionString")==f[4] && Property(f[1],"PackageCode")==f[2]);
        } else Check(result==259);
        string data=Path.GetDirectoryName(folder);
        for(var dir=new DirectoryInfo(data);dir!=null;dir=dir.Parent) Check(dir.Exists && (dir.Attributes&FileAttributes.ReparsePoint)==0);
        Check(Directory.GetFileSystemEntries(data,f[5]).Length==(installed?1:0));
        if(installed) {
            Check((File.GetAttributes(folder)&FileAttributes.ReparsePoint)==0 && Directory.GetFileSystemEntries(folder).Length==1);
            var file=Path.Combine(folder,f[6]);var actual=new StringBuilder(512);size=512;
            Check(MsiGetComponentPathEx(f[1],f[3],null,2,actual,ref size)==3 && String.Equals(actual.ToString(),file,StringComparison.OrdinalIgnoreCase));
            Check((File.GetAttributes(file)&FileAttributes.ReparsePoint)==0);
            using(var stream=File.OpenRead(file)) Check(stream.Length>0 && stream.Length<=1048576 && Hash(stream)==f[7]);
        }
    }
    static int Execute(string args) {
        var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"msiexec.exe"),args+" /qn /norestart") { UseShellExecute=false,WorkingDirectory=Environment.SystemDirectory };
        int wait=17000;
#if USE_PRODUCT
        wait=Budget(args.StartsWith("/i",StringComparison.Ordinal)?17000:39000,17000);
#endif
        using(var process=Process.Start(info)) { Check(process!=null && process.WaitForExit(wait));return process.ExitCode; }
    }
#if USE_PRODUCT
    const string Header="VHM3";
    static readonly Stopwatch Clock=Stopwatch.StartNew();
    static int Budget(int deadline,int limit) {
        long left=deadline-Clock.ElapsedMilliseconds;Check(left>0);return (int)Math.Min(left,limit);
    }
    internal static string ReadOutput(Stream pipe) {
        var bytes=new byte[4097];int n=0;
        while(n<bytes.Length) {
            int got=pipe.Read(bytes,n,bytes.Length-n);
            if(got==0) {
                if(n==0) return "";
                using(var data=new MemoryStream(bytes,0,n)) return Hash(data);
            }
            n+=got;
        }
        throw new InvalidDataException(); // EOF unconfirmed
    }
    // Fixed observation boundaries, never exception data. Only used for phase 3 review.
    static string boundary="initial_identity";
    sealed class Reader {
        readonly System.Threading.Thread thread;
        string value;
        internal Reader(Stream pipe) {
            thread=new System.Threading.Thread(delegate() {
                try { value=ReadOutput(pipe); } catch { /* EOF unconfirmed */ }
            });
            thread.IsBackground=true;thread.Start();
        }
        internal string Finish(int wait) {
            Check(thread.Join(wait) && value!=null);return value;
        }
    }
    // Console subsystem launches may introduce an extra process into the job.
    // This checks only the subsystem of an already reviewed and pinned PE, not PE validity.
    internal static void RequireGui(Stream image) {
        var reader=new BinaryReader(image,Encoding.ASCII,true);
        image.Position=0;Check(reader.ReadUInt16()==0x5a4d);
        image.Position=60;int pe=reader.ReadInt32();Check(pe>=64 && pe<=image.Length-94);
        image.Position=pe;Check(reader.ReadUInt32()==0x4550);
        image.Position=pe+20;Check(reader.ReadUInt16()>=70);
        image.Position=pe+24;int magic=reader.ReadUInt16();Check(magic==0x10b || magic==0x20b);
        image.Position=pe+24+68;Check(reader.ReadUInt16()==2);
    }
    // Do not depend on inherited console handles in a GUI runner. Never kill on timeout.
    static bool Use(string[] f,string user,string folder) {
        if(Clock.ElapsedMilliseconds>=18000) return false;
        boundary="open_image";
        string path=Path.Combine(folder,f[6]);
        using(var image=File.OpenRead(path)) {
            Check(image.Length<=1048576 && Hash(image)==f[7]);Observe(f,user,folder,true);
            boundary="subsystem";RequireGui(image);
            boundary="job_setup";
            using(var counts=new ProcessCounts()) return RunApproved(f,path,folder,counts);
        }
    }
    static bool RunApproved(string[] f,string path,string folder,ProcessCounts counts) {
            boundary="start";
            var info=new ProcessStartInfo(path) {UseShellExecute=false,WorkingDirectory=folder,
                RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true};
            Budget(18500,1);
            using(var child=Process.Start(info)) {
                Check(child!=null);
                boundary="pipes";
                child.StandardInput.BaseStream.Close(); // no StreamWriter preamble
                var output=new Reader(child.StandardOutput.BaseStream);
                var error=new Reader(child.StandardError.BaseStream);
                boundary="exit_wait";
                Check(child.WaitForExit(Budget(21500,3000)));
                boundary="stdout_eof";
                string digest=output.Finish(Budget(22000,500));
                boundary="stderr_eof";
                string stderr=error.Finish(Budget(22000,500));
                boundary="cohort";
                System.Threading.Thread.Sleep(250);
                Check(counts.Sample()=="0 1");
                return child.ExitCode==0 && digest==f[8] && stderr=="";
            }
    }
#elif EXTENDED_LAUNCH
    const string Header="VHM2";
#else
    const string Header="VHM1";
#endif
    static int Main() {
#if USE_PRODUCT
        using(var file=new FileStream("report.bin",FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
            WriteReport(file,Collect());
        }
#else
        string result=Collect();
        using(var file=new FileStream("report.bin",FileMode.CreateNew,FileAccess.Write,FileShare.None)) WriteReport(file,result);
#endif
        return 0; // collector exit, not installation success; compare the entire approved result
    }
    static void WriteReport(FileStream file,string result) {
        var bytes=Encoding.ASCII.GetBytes(result);file.Write(bytes,0,bytes.Length);file.Flush(true);
    }
    static string Collect() {
        int phase=0,install=-1,remove=-1;string result;
        try {
#if USE_PRODUCT
            Clock.Restart();
#endif
            string user=User();
            foreach(var hive in new[]{Registry.CurrentUser,Registry.LocalMachine}) using(var key=hive.OpenSubKey(@"Software\Policies\Microsoft\Windows\Installer"))
                Check(key==null || Object.Equals(key.GetValue("AlwaysInstallElevated",0),0));
            Check(new FileInfo("product.tsv").Length<=512);
            var f=Parse(File.ReadAllBytes("product.tsv"));
            string path=Path.GetFullPath("Reviewed.msi");
            Check(!path.StartsWith(@"\\") && (File.GetAttributes(path)&FileAttributes.ReparsePoint)==0);
            string data=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            Check(Path.IsPathRooted(data) && !data.StartsWith(@"\\") && new DriveInfo(Path.GetPathRoot(data)).DriveType==DriveType.Fixed);
            string folder=Path.Combine(data,f[5]);
            using(var pin=File.OpenRead(path)) {
                Check(pin.Length>0 && pin.Length<=16*1024*1024 && Hash(pin)==f[0]);
                phase=1;Observe(f,user,folder,false);var before=ChangeCounts.Capture();Observe(f,user,folder,false);
#if EXTENDED_LAUNCH
                var entry=LaunchCounts.Capture();Check(entry!=null);Observe(f,user,folder,false);
#endif
                phase=2;install=Execute("/i \""+path+"\"");Check(install==0);
                phase=3;Observe(f,user,folder,true);
                ChangeCounts during=null;
#if EXTENDED_LAUNCH
                LaunchCounts installed=null;
#endif
                try {
                    during=ChangeCounts.Capture();
#if EXTENDED_LAUNCH
                    installed=LaunchCounts.Capture();
#endif
                } catch(Exception) { during=null; }
#if USE_PRODUCT
                // False: no start or confirmed exit + EOFs + empty cohort, but no business match.
                // An exception does not establish safe removal; keep phase 3 for operator review.
                bool used=during!=null && installed!=null && Use(f,user,folder);
                boundary="final_identity";
#endif
                // A telemetry failure must not suppress approved removal of a still verified product.
                Observe(f,user,folder,true);
                phase=4;remove=Execute("/x "+f[1]);Check(remove==0);
                phase=5;Observe(f,user,folder,false);var after=ChangeCounts.Capture();Observe(f,user,folder,false);
                Check(during!=null);
                result=Header+" 0 0 "+before.Delta(during)+" "+before.Delta(after);
#if EXTENDED_LAUNCH
                Check(installed!=null);
                var removed=LaunchCounts.Capture();Check(removed!=null);Observe(f,user,folder,false);
                result+=" "+entry.Delta(installed)+" "+installed.Delta(removed)+" "+entry.Delta(removed);
#endif
#if USE_PRODUCT
                Check(used && Clock.ElapsedMilliseconds<43000);
                result+=" 0 0 1 "+f[8]; // exit, job active/total after exit, stdout digest
#endif
                result+="\n";
            }
        } catch {
            string detail="";
#if USE_PRODUCT
            if(phase==3) detail=" "+boundary;
#endif
            result=String.Format(CultureInfo.InvariantCulture,Header+" review {0} {1} {2}{3}\n",phase,install,remove,detail);
        }
        return result;
    }
}
