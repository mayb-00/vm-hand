using System;
using System.IO;
using System.Security;
using System.Text;

namespace VmHand.Operator {
    internal static class Checks {
        sealed class Fake : ITrial {
            internal bool program;
            public int RunFixed(string path) {
                LocalStore.Check(program && path==name && trace=="?S?F");trace+="R";
                if (fault=="timeout") throw new IOException();
                if (fault=="replaced") payload[0]^=1;
                return 117;
            }
            internal string fault,trace="",name;
            byte[] payload;
            public bool Exists(string path) {
                LocalStore.Check(System.Text.RegularExpressions.Regex.IsMatch(path,@"\AC:\\Windows\\Temp\\vmhand-[0-9a-f]{32}\."+(program ? "exe" : "bin")+@"\z"));
                if (name==null) name=path;
                LocalStore.Check(path==name);trace+="?";
                return fault=="busy" || payload!=null;
            }
            public void Send(string local,string remote) {
                LocalStore.Check(remote==name && payload==null);trace+="S";
                payload=File.ReadAllBytes(local);
                LocalStore.Check(program ? payload[0]=='M' && payload[1]=='Z' : payload.Length==4096);
                if (fault=="lost") throw new IOException();
            }
            public void Fetch(string remote,string local) {
                LocalStore.Check(remote==name && !File.Exists(local));trace+="F";
                if (fault=="corrupt") payload[0]^=1;
                File.WriteAllBytes(local,payload);
            }
            public void Remove(string path) {
                LocalStore.Check(path==name);trace+="D";
                if (fault!="kept") payload=null;
            }
        }
        static void Trials(string folder) {
            foreach (string fault in new string[]{"ok","timeout","replaced","corrupt"}) {
                string sub=Path.Combine(folder,"exe-"+fault);Directory.CreateDirectory(sub);
                var fake=new Fake { fault=fault,program=true };int result=0;
                try { result=Exchange.ProgramTrial(fake,sub); }
                catch (InvalidOperationException) { }
                catch (IOException) { }
                LocalStore.Check(result==(fault=="ok" ? 117 : 0));
                string trace=fault=="ok" ? "?S?FR?FD?" : fault=="timeout" ? "?S?FR" : fault=="corrupt" ? "?S?F" : "?S?FR?F";
                LocalStore.Check(fake.trace==trace);
                Directory.Delete(sub,true);
            }
            foreach (string fault in new string[]{"ok","busy","lost","corrupt","kept"}) {
                string sub=Path.Combine(folder,fault);Directory.CreateDirectory(sub);
                var fake=new Fake { fault=fault }; bool complete=false;
                try { Exchange.Run(fake,sub);complete=true; }
                catch (InvalidOperationException) { }
                catch (IOException) { }
                LocalStore.Check(complete==(fault=="ok"));
                string trace=fault=="busy" ? "?" : fault=="lost" ? "?S" : fault=="corrupt" ? "?S?F" : "?S?FD?";
                LocalStore.Check(fake.trace==trace && (Directory.GetFiles(sub).Length==0)==complete);
                Directory.Delete(sub,true);
            }
        }
        static int Main(string[] args) {
            if (args.Length!=1) return 2;
            var observed=new System.Collections.Generic.HashSet<int>();
            foreach (int power in new int[] { 0x808, 8, 2, 32 })
                foreach (int tools in new int[] { 1, 2, 4 })
                    for (int n=0;n<=128;n++) {
                        int code=Facts.Encode(power,tools,n);
                        LocalStore.Check((code & 255)==n && observed.Add(code));
                        LocalStore.Check(Facts.Encode(power|64,tools,n)==code);
                    }
            LocalStore.Check(observed.Count==1548);
            string folder=Path.Combine(Path.GetFullPath(args[0]),"fixture-"+Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            Trials(folder);
            string vm=Path.Combine(folder,"fixture.vmx");
            string other=Path.Combine(folder,"other.vmx");
            File.WriteAllText(vm,"synthetic");File.WriteAllText(other,"different synthetic");
            string root=Path.Combine(folder,"local");
            var store=new LocalStore(root,vm,true);
            string text="synthetic-临时-"+Guid.NewGuid().ToString("N");
            using (var sec=new SecureString()) {
                foreach (char ch in text) sec.AppendChar(ch);
                byte[] bytes=LocalStore.Encode(sec);
                LocalStore.Check(Encoding.UTF8.GetString(bytes)==text+"\0");
                store.Save(bytes);
                bool refused=false;
                try { store.Save(bytes); } catch (InvalidOperationException) { refused=true; }
                LocalStore.Check(refused && store.Exists() && !new LocalStore(root,other,false).Exists());
                var copy=new LocalStore(root,vm,false).Read();
                LocalStore.Check(Encoding.UTF8.GetString(copy)==text+"\0");
                Array.Clear(copy,0,copy.Length);Array.Clear(bytes,0,bytes.Length);
            }
            var guest=new LocalStore(root,vm,false,true);
            LocalStore.Check(!guest.Exists());
            var pair=Encoding.UTF8.GetBytes("LAB\\fixture\n"+text+"\0");
            guest.Save(pair);
            LocalStore.Check(guest.Exists() && store.Exists());
            long now=(DateTime.UtcNow.Ticks-621355968000000000L)/10000000L;
            foreach (string id in new string[]{"valid000", "expired0", "future00", "changed0", "otherjob"}) {
                string filePath=Path.Combine(root,"permit-"+id);
                string verb=id=="otherjob" ? "guest-transfer" : "guest-trial";
                long issued=id=="expired0" ? now-121 : id=="future00" ? now+600 : now;
                string data=String.Join("\n","VH-ONCE-1",id,verb,vm,LocalStore.Hash(vm),LocalStore.Hash(vm),"fixture",issued.ToString(System.Globalization.CultureInfo.InvariantCulture),"");
                File.WriteAllText(filePath,data,new UTF8Encoding(false));
                bool accepted=false;
                try { Permit.Consume(root,vm,"guest-trial",id,id=="changed0" ? other : vm,"fixture");accepted=true; }
                catch (InvalidOperationException) { }
                LocalStore.Check(accepted==(id=="valid000") && File.Exists(filePath+".spent"));
                File.WriteAllText(filePath,data);
                bool again=false;
                try { Permit.Consume(root,vm,"guest-trial",id,vm,"fixture");again=true; } catch (InvalidOperationException) { }
                LocalStore.Check(!again);File.Delete(filePath);File.Delete(filePath+".spent");
            }
            guest.Forget();
            LocalStore.Check(!guest.Exists() && store.Exists());
            Array.Clear(pair,0,pair.Length);
            string file=Directory.GetFiles(root)[0];
            byte[] body=File.ReadAllBytes(file);
            LocalStore.Check(!Encoding.UTF8.GetString(body).Contains(text));
            body[body.Length-1]^=1;File.WriteAllBytes(file,body);
            bool blocked=false;
            try { store.Read(); } catch (System.Security.Cryptography.CryptographicException) { blocked=true; }
            LocalStore.Check(blocked);
            store.Forget();Directory.Delete(root);File.Delete(vm);File.Delete(other);Directory.Delete(folder);
            Console.WriteLine("Synthetic current-user protection, isolation, duplicate refusal, damage and revocation passed");
            return 0;
        }
    }
}
