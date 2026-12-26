using System;
using System.IO;
using System.Text.RegularExpressions;

namespace VmHand.Operator {
    internal interface IWorkspace : ITransfer {
        long Size(string name);
    }
    internal static class Workspace {
        internal const int Limit=16*1024*1024;
        internal static bool Interactive(string verb) {
            return verb!=null && Regex.IsMatch(verb,@"\Adesktop-(push|pull|clear):");
        }
        internal static string Normalize(string verb) {
            return Interactive(verb) ? "workspace-"+verb.Substring(8) : verb;
        }
        internal static bool Valid(string verb,string request) {
            verb=Normalize(verb);
            var m=Regex.Match(verb,@"\Aworkspace-(push|pull|clear|run|batch):([a-z][a-z0-9_-]{7,39}):[a-f0-9]{64}(:[a-f0-9]{64})?\z");
            return m.Success && (!m.Groups[3].Success || m.Groups[1].Value=="clear") &&
                request==m.Groups[2].Value+"-"+m.Groups[1].Value;
        }
        static string Receive(IWorkspace api,string remote,string folder,string filename) {
            LocalStore.Check(api.Exists(remote));
            long size=api.Size(remote);
            string local=Path.Combine(folder,filename);
            LocalStore.Check(size>0 && size<=1024*1024 && !File.Exists(local) && !Directory.Exists(local));
            api.Fetch(remote,local);
            LocalStore.Check(new FileInfo(LocalStore.Local(local,false)).Length==size && api.Size(remote)==size);
            return local;
        }
        internal static int Exchange(IWorkspace api,string folder,string verb,Stream input,Stream output) {
            string[] fields=verb.Split(':');
            LocalStore.Check((fields.Length==3 || fields.Length==4) && Valid(verb,fields[1]+"-"+fields[0].Substring(10)));
            string remote=@"C:\Windows\Temp\vmhand-"+fields[1]+"-"+fields[2].Substring(0,16)+".zip";
            string send=Path.Combine(LocalStore.Local(folder,true),"original.bin");
            string copy=Path.Combine(folder,"returned.bin");
            bool push=fields[0]=="workspace-push", pull=fields[0]=="workspace-pull";
            if (push) {
                LocalStore.Check(!api.Exists(remote));
                byte[] buffer=new byte[65536];
                using (var file=new FileStream(send,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                    int n;
                    while ((n=input.Read(buffer,0,buffer.Length))>0) {
                        LocalStore.Check(file.Position+n<=Limit);file.Write(buffer,0,n);
                    }
                    LocalStore.Check(file.Position>0); file.Flush(true);
                }
                LocalStore.Check(LocalStore.Hash(send)==fields[2] && !api.Exists(remote));
                api.Send(send,remote);
            }
            LocalStore.Check(api.Exists(remote));
            long size=api.Size(remote);
            LocalStore.Check(size>0 && size<=Limit && !File.Exists(copy) && !Directory.Exists(copy));
            api.Fetch(remote,copy);
            LocalStore.Check(new FileInfo(LocalStore.Local(copy,false)).Length==size &&
                LocalStore.Hash(copy)==fields[2] && api.Size(remote)==size);
            string report=Path.ChangeExtension(remote,".report");
            bool batch=fields[0]=="workspace-batch";
            if (fields[0]=="workspace-run" || batch) {
                LocalStore.Check(!api.Exists(report) && api is ITrial);
                int exit=VmHand.Operator.Exchange.ProgramTrial((ITrial)api,folder,batch:batch);
                if (batch && exit>=86 && exit<=94) { File.Delete(copy);return exit; }
                LocalStore.Check(exit==(batch ? 128 : 119));
                string result=Receive(api,report,folder,"report.bin");
                string again=Receive(api,report,folder,"verify.bin");
                LocalStore.Check(LocalStore.Hash(result)==LocalStore.Hash(again));
                using (var file=File.OpenRead(result)) file.CopyTo(output);
                output.Flush();File.Delete(again);File.Delete(result);File.Delete(copy);
                return batch ? 56 : 55;
            }
            if (pull) {
                using (var file=File.OpenRead(copy)) file.CopyTo(output);
                output.Flush();
            } else if (!push) {
                if (fields.Length==4) {
                    string result=Receive(api,report,folder,"verified.bin");
                    LocalStore.Check(LocalStore.Hash(result)==fields[3]);
                    api.Remove(report);LocalStore.Check(!api.Exists(report));File.Delete(result);
                }
                api.Remove(remote);LocalStore.Check(!api.Exists(remote));
            }
            File.Delete(copy);
            if (push) File.Delete(send);
            return push ? 51 : pull ? 52 : 53;
        }
    }
}
