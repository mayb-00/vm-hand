using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace VmHand.Operator {
    // Operator-provisioned in the existing current-user-only directory. No creation API here.
    internal static class Permit {
        internal static void Consume(string root,string vmx,string verb,string request,string helper,string library) {
            bool cold=Regex.IsMatch(verb,@"\Acold-(list|create|start):[a-f0-9]{64}\z") ||
                Regex.IsMatch(verb,@"\Acold-restore:[a-f0-9]{64}:[a-z][a-z0-9_-]{7,47}:[a-z][a-z0-9_-]{7,47}\z");
            bool power=verb=="tools-ready" || verb=="soft-shutdown";
            bool mks=Mks.Command(verb)!=null;
            LocalStore.Check(Regex.IsMatch(request,@"\A[a-z][a-z0-9_-]{7,47}\z") &&
                (cold || power || mks || SignIn.Valid(verb) || Workspace.Valid(verb,request) || verb=="guest-batch-test" || verb=="guest-session" || verb=="guest-desktop-check" || verb=="guest-inventory" || verb=="guest-form" || verb=="guest-window" || verb=="guest-trial" || verb=="guest-transfer"));
            // Validates the directory ACL, ownership and fixed disk before opening the ticket.
            var machine=new LocalStore(root,vmx,false);
            LocalStore.Check(machine.Exists() && (cold || power || mks || new LocalStore(root,vmx,false,true).Exists()));
            string name=Path.Combine(root,"permit-"+request);
            string used=name+".spent";
            LocalStore.Local(name,false);
            LocalStore.Check(!File.Exists(used));
            File.Move(name,used); // Atomic no-replace claim. Failures never put the ticket back.
            using (var stream=new FileStream(LocalStore.Local(used,false),FileMode.Open,FileAccess.Read,FileShare.None)) {
                LocalStore.Check(stream.Length>0 && stream.Length<=4096);
                byte[] bytes=new byte[(int)stream.Length];
                LocalStore.Check(stream.Read(bytes,0,bytes.Length)==bytes.Length);
                string[] fields=new UTF8Encoding(false,true).GetString(bytes).Split('\n');
                LocalStore.Check(fields.Length==9 && fields[0]=="VH-ONCE-1" && fields[1]==request &&
                    fields[2]==verb && fields[3]==vmx && fields[4]==LocalStore.Hash(vmx) &&
                    fields[5]==LocalStore.Hash(helper) && fields[6]==library && fields[8]=="");
                long issued=Int64.Parse(fields[7],NumberStyles.None,CultureInfo.InvariantCulture);
                long now=(DateTime.UtcNow.Ticks-621355968000000000L)/10000000L;
                LocalStore.Check(issued<=now && issued>=now-120);
            }
        }
    }
}
