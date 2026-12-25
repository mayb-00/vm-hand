// One immutable operator-reviewed native workflow. Compile with NativeSurface.cs.
using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using VmHand.Sdk;

static class SurfacePlan {
    static void Check(bool ok) { if (!ok) throw new InvalidDataException(); }
    static int Number(string value, int min, int max) {
        int n;
        Check(Int32.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out n)
              && n>=min && n<=max && n.ToString(CultureInfo.InvariantCulture)==value);
        return n;
    }
    static string[][] Parse(string path) {
        var utf8 = new UTF8Encoding(false,true);
        Check(new FileInfo(path).Length<=32768);
        var text=utf8.GetString(File.ReadAllBytes(path)).Replace("\r\n","\n");
        Check(text.EndsWith("\n",StringComparison.Ordinal));
        var lines=text.Substring(0,text.Length-1).Split('\n');
        Check(lines.Length>=2 && lines.Length<=24);
        var plan=new string[lines.Length][];
        for (int i=0;i<lines.Length;i++) {
            var row=plan[i]=lines[i].Split('\t');
            foreach (string cell in row) Check(cell.Length>0 && cell.Length<=256 && !Regex.IsMatch(cell,@"[\p{Cc}\p{Cf}]"));
            if (i==0) {
                Check(row.Length==5 && row[0]=="window" && Regex.IsMatch(row[2],@"\A[0-9a-f]{64}\z"));
                continue;
            }
            Check(row.Length==(row[0]=="choose" ? 4 : 3));
            Number(row[1],1,65535);
            switch(row[0]) {
                case "choose": Number(row[2],0,63);break;
                case "fill": case "select": case "invoke": case "expect": break;
                default: throw new InvalidDataException();
            }
        }
        Check(plan[plan.Length-1][0]=="expect");
        return plan;
    }
    static int Main(string[] args) {
        try {
            Check(args.Length==0);
            var plan=Parse("surface.tsv");var head=plan[0];
            string result=null;
            using (var app=new NativeSurface(head[1],head[2])) {
                app.WaitWindow(head[3],head[4],5000);
                // On identity loss, never attempt a fallback close or input.
                for (int i=1;i<plan.Length;i++) {
                    var r=plan[i];int id=Number(r[1],1,65535);
                    switch(r[0]) {
                        case "fill": app.FillEmpty(id,r[2]);break;
                        case "choose": app.Choose(id,Number(r[2],0,63),r[3]);break;
                        case "select": app.Select(id,r[2]);break;
                        case "invoke": app.Invoke(id,r[2]);break;
                        case "expect":
                            app.WaitLabel(id,r[2],1000);result=app.ReadLabel(id);Check(result==r[2]);break;
                    }
                }
                app.CloseAndVerify();
            }
            byte[] data=new UTF8Encoding(false,true).GetBytes(result+"\n");
            using (var output=new FileStream("report.bin",FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                output.Write(data,0,data.Length);output.Flush(true);
            }
            return 0;
        } catch { return 7; }
    }
}
