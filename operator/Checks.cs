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
        sealed class Archive : IWorkspace {
            internal byte[] data;
            internal string name;
            internal long overrideSize;
            internal int removed;
            public bool Exists(string path) {
                if (name==null) name=path;
                LocalStore.Check(name==path && path.StartsWith(@"C:\Windows\Temp\vmhand-project01-") && path.EndsWith(".zip"));
                return data!=null;
            }
            public long Size(string path) { LocalStore.Check(Exists(path));return overrideSize>0 ? overrideSize : data.Length; }
            public void Send(string local,string remote) { LocalStore.Check(!Exists(remote));data=File.ReadAllBytes(local); }
            public void Fetch(string remote,string local) { LocalStore.Check(Exists(remote));File.WriteAllBytes(local,data); }
            public void Remove(string path) { LocalStore.Check(Exists(path));removed++;data=null; }
        }
        sealed class AppWorkspace : ITrial,IWorkspace {
            readonly System.Collections.Generic.Dictionary<string,byte[]> items=new System.Collections.Generic.Dictionary<string,byte[]>();
            readonly string report;
            internal int calls,exit=119;
            internal AppWorkspace(string sha,byte[] archive) {
                string stem=@"C:\Windows\Temp\vmhand-project01-"+sha.Substring(0,16);
                items.Add(stem+".zip",archive);report=stem+".report";
            }
            public bool Exists(string path) { return items.ContainsKey(path); }
            public long Size(string path) { return items[path].Length; }
            public void Send(string local,string remote) { items.Add(remote, File.ReadAllBytes(local)); }
            public void Fetch(string remote,string local) { File.WriteAllBytes(local,items[remote]); }
            public void Remove(string path) { LocalStore.Check(items.Remove(path)); }
            public int RunFixed(string name) {
                LocalStore.Check(name.EndsWith(".exe") && Exists(name));calls++;
                items.Add(report,new byte[]{42});return exit;
            }
        }
        static void TestWorkspace(string folder) {
            byte[] bytes=new byte[131073];new Random(7).NextBytes(bytes);
            string sample=Path.Combine(folder,"sample");File.WriteAllBytes(sample,bytes);
            string suffix=":project01:"+LocalStore.Hash(sample);File.Delete(sample);
            var job=new AppWorkspace(suffix.Split(':')[2],bytes);
            var resultStream=new MemoryStream();
            LocalStore.Check(Workspace.Valid("desktop-push"+suffix,"project01-push") &&
                Workspace.Normalize("desktop-push"+suffix)=="workspace-push"+suffix &&
                !Workspace.Valid("desktop-batch"+suffix,"project01-batch") &&
                !Workspace.Valid("desktop-run"+suffix,"project01-run"));
            LocalStore.Check(Workspace.Valid("workspace-run"+suffix,"project01-run") &&
                !Workspace.Valid("workspace-run"+suffix,"project01-clear"));
            LocalStore.Check(Workspace.Exchange(job,folder,"workspace-run"+suffix,Stream.Null,resultStream)==55 &&
                job.calls==1 && resultStream.Length==1 && resultStream.ToArray()[0]==42);
            File.WriteAllBytes(sample,resultStream.ToArray());
            string delete="workspace-clear"+suffix+":"+LocalStore.Hash(sample);File.Delete(sample);
            LocalStore.Check(Workspace.Valid(delete,"project01-clear") &&
                Workspace.Exchange(job,folder,delete,Stream.Null,Stream.Null)==53 && job.calls==1);
            var batch=new AppWorkspace(suffix.Split(':')[2],bytes) { exit=128 };
            LocalStore.Check(Workspace.Valid("workspace-batch"+suffix,"project01-batch") &&
                !Workspace.Valid("workspace-batch"+suffix,"project01-run") &&
                Workspace.Exchange(batch,folder,"workspace-batch"+suffix,Stream.Null,Stream.Null)==56 &&
                Workspace.Exchange(batch,folder,delete,Stream.Null,Stream.Null)==53 && batch.calls==1);
            var api=new Archive();
            foreach (string step in new string[]{"push","conflict","huge","corrupt","pull","clear"}) {
                string sub=Path.Combine(folder,"archive-"+step);Directory.CreateDirectory(sub);
                string verb="workspace-"+(step=="conflict" ? "push" : step=="huge" || step=="corrupt" ? "clear" : step)+suffix;
                LocalStore.Check(!Workspace.Valid(verb,"different01-"+step));
                int code=0;var output=new MemoryStream();
                if (step=="huge") api.overrideSize=Workspace.Limit+1;
                if (step=="corrupt") api.data[0]^=1;
                try { code=Workspace.Exchange(api,sub,verb,new MemoryStream(bytes),output); }
                catch (InvalidOperationException) { }
                if (step=="corrupt") api.data[0]^=1;
                api.overrideSize=0;
                LocalStore.Check(code==(step=="push" ? 51 : step=="pull" ? 52 : step=="clear" ? 53 : 0));
                LocalStore.Check(api.removed==(step=="clear" ? 1 : 0));
                if (step=="pull") LocalStore.Check(Convert.ToBase64String(bytes)==Convert.ToBase64String(output.ToArray()));
                Directory.Delete(sub,true);
            }
        }
        static void Trials(string folder) {
            TestWorkspace(folder);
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
            LocalStore.Check(SignIn.Valid("mks-signin:"+new string('a',32)) && !SignIn.Valid("mks-signin") &&
                SignIn.Usage(65)==260 && SignIn.Usage(97)==4 && SignIn.Usage(33)==286 && SignIn.Usage(63)==312 &&
                SignIn.Command(SignIn.Usage(54))==Mks.Command("mks-digit") && SignIn.Command(42)==Mks.Command("mks-back"));
            var seen=new System.Collections.Generic.HashSet<int>();
            for(byte c=32;c<=126;c++)LocalStore.Check(seen.Add(SignIn.Usage(c)));
            var sample=Mks.Sequence(new byte[]{65,33,0});
            LocalStore.Check(sample.Length==6 && sample[0].Unicode==65 && sample[1].Down==0 && sample[4].Vk==13);
            LocalStore.Check(Mks.Command("mks-query")=="MKS query" && Mks.Command("mks-space")=="MKS sendKeyEvent 2883591 0" &&
                Mks.Command("mks-space ")==null && Mks.Command("mks-type")==null && Mks.Command(null)==null);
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
