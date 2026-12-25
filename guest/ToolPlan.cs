// Compile as Experiment.exe with CommandResult.cs and Outputs.cs. Project supplies
// the reviewed archive and enclosing job. A timeout does not prove cleanup.
// tool<TAB>leaf.exe<TAB>lowercase-sha256<TAB>timeout-ms<TAB>expected-exit
// followed by zero to eight arg<TAB>literal rows. LF or CRLF, final newline.
using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

static class ToolPlan {
    static void Check(bool ok) { if (!ok) throw new InvalidDataException(); }

    [DllImport("advapi32.dll")]
    static extern bool GetTokenInformation(IntPtr token, int kind, out int value, int size, out int length);

    static void RequireStandardAccount() {
        using (var me=WindowsIdentity.GetCurrent()) {
            int elevation, length;
            Check(me.IsAuthenticated && !me.IsSystem && !me.IsAnonymous && me.User.IsAccountSid() &&
                  !new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator));
            // TokenElevation, not membership in a linked administrator token.
            if (!GetTokenInformation(me.Token,20,out elevation,4,out length) || length!=4 || elevation!=0)
                throw new UnauthorizedAccessException();
        }
    }

    static int Number(string text,int min,int max) {
        int n;
        Check(Int32.TryParse(text,NumberStyles.None,CultureInfo.InvariantCulture,out n) &&
              n>=min && n<=max && n.ToString(CultureInfo.InvariantCulture)==text);
        return n;
    }

    // Closed vocabulary: no arbitrary strings, paths, response files or option values.
    static bool Literal(string value) {
        switch (value) {
            case "-h": case "-V": case "-v": case "-q":
            case "--help": case "--version": case "--verbose": case "--quiet":
            case "--json": case "--no-color": case "--self-test": case "--dry-run":
            case "help": case "version": case "info": case "status": case "check":
            case "self-test": case "test": case "list": case "json": case "text":
                return true;
            default: return false;
        }
    }

    static void CheckName(string name) {
        Check(Regex.IsMatch(name,@"\A[A-Za-z0-9_][-A-Za-z0-9_.]{0,70}\.exe\z") && !name.Contains(".."));
        Check(!Regex.IsMatch(name,@"\A(?:con|prn|aux|nul|com[0-9]|lpt[0-9]|experiment|cmd|command|powershell|powershell_ise|pwsh|wscript|cscript|mshta|rundll32|bash|sh|wsl)\.",
                             RegexOptions.IgnoreCase|RegexOptions.CultureInvariant));
    }

    static FileStream OpenLeaf(string folder,string name) {
        string path=Path.Combine(folder,name);
        Check(Path.GetFullPath(path)==path && Array.IndexOf(Directory.GetFiles(folder),path)>=0 &&
              (File.GetAttributes(path)&FileAttributes.ReparsePoint)==0);
        return File.OpenRead(path); // deny writes and deletion through collection
    }

    static void Execute() {
        string folder=Path.GetDirectoryName(typeof(ToolPlan).Assembly.Location);
        Check(folder==Environment.CurrentDirectory && !folder.StartsWith(@"\\",StringComparison.Ordinal) &&
              new DriveInfo(Path.GetPathRoot(folder)).DriveType==DriveType.Fixed);
        for (var dir=new DirectoryInfo(folder);dir!=null;dir=dir.Parent)
            Check(dir.Exists && (dir.Attributes&FileAttributes.ReparsePoint)==0);
        using (var manifest=OpenLeaf(folder,"tool.tsv"))
        using (var reader=new BinaryReader(manifest)) {
            Check(manifest.Length>0 && manifest.Length<=2048);
            byte[] bytes=reader.ReadBytes((int)manifest.Length);
            Check(bytes.Length==manifest.Length);
            string text=new UTF8Encoding(false,true).GetString(bytes);
            if (text.Contains("\r")) {
                Check(!Regex.IsMatch(text,@"(?<!\r)\n|\r(?!\n)"));
                text=text.Replace("\r\n","\n");
            }
            string[] rows=text.Split('\n');
            Check(rows.Length>=2 && rows.Length<=10 && rows[rows.Length-1]=="");
            string[] head=rows[0].Split('\t');
            Check(head.Length==5 && head[0]=="tool" && Regex.IsMatch(head[2],@"\A[0-9a-f]{64}\z"));
            CheckName(head[1]);
            int timeout=Number(head[3],1,30000), expected=Number(head[4],0,255);
            var args=new string[rows.Length-2];
            for (int i=0;i<args.Length;i++) {
                string[] row=rows[i+1].Split('\t');
                Check(row.Length==2 && row[0]=="arg" && Literal(row[1]));
                args[i]=row[1];
            }
            using (var image=OpenLeaf(folder,head[1]))
            using (var sha=SHA256.Create()) {
                Check(image.Length>0 && image.Length<=16*1024*1024 &&
                      BitConverter.ToString(sha.ComputeHash(image)).Replace("-","").ToLowerInvariant()==head[2]);
                var result=CommandResult.Run(image.Name,String.Join(" ",args),timeout);
                Check(result.ExitCode==expected);
                result.Collect();
            }
        }
    }

    static int Main(string[] args) {
        try {
            Check(args.Length==0);
            RequireStandardAccount();
            Execute();
            return 0;
        } catch (UnauthorizedAccessException) { return 8; }
        catch { return 7; }
    }
}
