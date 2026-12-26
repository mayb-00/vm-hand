// One immutable operator-reviewed native workflow. Compile with NativeSurface.cs.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using VmHand.Sdk;

static class SurfacePlan {
    const int WindowWaitMs=5000, LabelWaitMs=1000, TotalWaitMs=15000;
    static readonly Encoding Utf8=new UTF8Encoding(false,true);
    sealed class Step {
        public string Kind, Value, Label;
        public int Id, Index;
        public string[] Options;
    }
    sealed class Plan {
        public string[] Window;
        public Step[] Steps;
    }
    static void Check(bool ok) { if (!ok) throw new InvalidDataException(); }
    static int Number(string value, int min, int max) {
        int n;
        Check(Int32.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out n)
              && n>=min && n<=max && n.ToString(CultureInfo.InvariantCulture)==value);
        return n;
    }
    static void CheckExe(string name) {
        // A leaf in the runner directory, never a path, stream, device or the runner itself.
        Check(Regex.IsMatch(name,@"\A[A-Za-z0-9_][-A-Za-z0-9_.]{0,70}\.exe\z"));
        Check(!Regex.IsMatch(name,@"\A(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])\.",
                             RegexOptions.IgnoreCase | RegexOptions.CultureInvariant));
        Check(!String.Equals(name,"Experiment.exe",StringComparison.OrdinalIgnoreCase));
    }
    static Plan Parse(string path) {
        Check(new FileInfo(path).Length<=32768);
        byte[] bytes=File.ReadAllBytes(path);
        Check(bytes.Length<=32768);
        string text;
        try { text=Utf8.GetString(bytes); }
        catch (DecoderFallbackException e) { throw new InvalidDataException("Invalid UTF-8",e); }
        if (text.Contains("\r")) {
            Check(!Regex.IsMatch(text,@"(?<!\r)\n|\r(?!\n)"));
            text=text.Replace("\r\n","\n");
        }
        Check(text.EndsWith("\n",StringComparison.Ordinal));
        var lines=text.Substring(0,text.Length-1).Split('\n');
        Check(lines.Length>=2 && lines.Length<=24);
        var plan=new Plan { Steps=new Step[lines.Length-1] };
        int waits=WindowWaitMs;
        var roles=new Dictionary<int,string>();
        for (int i=0;i<lines.Length;i++) {
            var row=lines[i].Split('\t');
            foreach (string cell in row) {
                Check(cell.Length<=256 && !String.IsNullOrWhiteSpace(cell) && cell.IsNormalized());
                for (int j=0;j<cell.Length;j++) {
                    var category=CharUnicodeInfo.GetUnicodeCategory(cell,j);
                    Check(category!=UnicodeCategory.Control && category!=UnicodeCategory.Format &&
                          category!=UnicodeCategory.LineSeparator && category!=UnicodeCategory.ParagraphSeparator);
                    if (Char.IsHighSurrogate(cell[j])) j++;
                }
            }
            if (i==0) {
                Check((row.Length==5 && row[0]=="window") ||
                      (row.Length==4 && row[0]=="projection" && row[1]=="Target.exe" &&
                       Regex.IsMatch(row[3],@"\A[0-9a-f]{64}\z")));
                Check(Regex.IsMatch(row[2],@"\A[0-9a-f]{64}\z"));
                CheckExe(row[1]);
                plan.Window=row;
                continue;
            }
            if (row[0]=="radio-roundtrip") {
                Check(lines.Length==2 && plan.Window[0]=="projection" && row.Length>=6 && row.Length<=12);
                var labels=new string[row.Length-4];Array.Copy(row,4,labels,0,labels.Length);
                int original=Number(row[2],0,labels.Length-1),trial=Number(row[3],0,labels.Length-1);
                Check(original!=trial && new HashSet<string>(labels).Count==labels.Length);
                plan.Steps[0]=new Step { Kind=row[0],Label=row[1],Options=labels,Id=original,Index=trial };
                return plan;
            }
            if (row[0]=="probe-field" || row[0]=="field-roundtrip") {
                Check(lines.Length==2 && plan.Window[0]=="projection" && row.Length==3 && row[1].Length<=100 &&
                      Regex.IsMatch(row[2],@"\AVMHand-[A-Za-z0-9]{1,24}\z"));
                if(row[0]=="field-roundtrip") Check(row[1]==row[1].Trim() && row[2]=="VMHand-"+plan.Window[3].Substring(0,12));
                plan.Steps[0]=new Step { Kind=row[0],Label=row[1],Value=row[2] };
                return plan;
            }
            Check(row.Length==(row[0]=="choose" ? 4 : 3));
            var step=new Step { Kind=row[0], Id=Number(row[1],1,65535), Value=row[row.Length-1] };
            string role=step.Kind;
            switch(step.Kind) {
                case "choose": step.Index=Number(row[2],0,63);break;
                case "fill": case "select": case "invoke": break;
                case "capture": case "expect":
                    waits+=LabelWaitMs;
                    Check(waits<=TotalWaitMs);
                    role="label";
                    break;
                default: throw new InvalidDataException();
            }
            // A control may be revisited, but not repurposed as a different control type.
            string previous;
            Check(!roles.TryGetValue(step.Id,out previous) || previous==role);
            roles[step.Id]=role;
            plan.Steps[i-1]=step;
        }
        Check(plan.Steps[plan.Steps.Length-1].Kind=="expect");
        return plan;
    }
    internal static int Main(string[] args) {
        try {
            Check(args.Length==0);
            var plan=Parse("surface.tsv");var head=plan.Window;
            var result=new StringBuilder();
            using (var app=new NativeSurface(head[1],head[2])) {
                if (head[0]=="projection") {
                    app.DiscoverWindow(WindowWaitMs);
                    var description=app.DescribeControls();
                    Check(description.Length>0 && description==app.DescribeControls());
                    using (var hash=System.Security.Cryptography.SHA256.Create()) {
                        var digest=hash.ComputeHash(Encoding.ASCII.GetBytes("VHC1\n"+description));
                        Check(BitConverter.ToString(digest).Replace("-","").ToLowerInvariant()==head[3]);
                    }
                } else app.WaitWindow(head[3],head[4],WindowWaitMs);
                // On identity loss, never attempt a fallback close or input.
                foreach (var step in plan.Steps) {
                    switch(step.Kind) {
                        case "radio-roundtrip":
                            app.RadioRoundTrip(step.Label,step.Options,step.Id,step.Index);
                            result.Append("radio-restored\n");break;
                        case "field-roundtrip":
                            app.RoundTripField(step.Label,step.Value,head[3]);
                            result.Append("field-restored\n");break;
                        case "probe-field":
                            app.ProbeField(step.Label,step.Value);
                            result.Append("field-verified\n");break;
                        case "fill": app.FillEmpty(step.Id,step.Value);break;
                        case "choose": app.Choose(step.Id,step.Index,step.Value);break;
                        case "select": app.Select(step.Id,step.Value);break;
                        case "invoke": app.Invoke(step.Id,step.Value);break;
                        case "capture": case "expect":
                            app.WaitLabel(step.Id,step.Value,LabelWaitMs);
                            string label=app.ReadLabel(step.Id);
                            Check(label==step.Value);
                            if (step.Kind=="capture" || step==plan.Steps[plan.Steps.Length-1])
                                result.Append(label).Append('\n');
                            break;
                    }
                }
                app.CloseAndVerify();
            }
            byte[] data=Utf8.GetBytes(result.ToString());
            using (var output=new FileStream("report.bin",FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                output.Write(data,0,data.Length);output.Flush(true);
            }
            return 0;
        } catch { return 7; }
    }
}
