using System;
using System.IO;
using System.Text.RegularExpressions;

namespace VmHand.Operator {
    internal interface IWorkspace : ITransfer {
        long Size(string name);
    }
    internal static class Workspace {
        internal const int Limit=16*1024*1024;
        internal static bool Valid(string verb,string request) {
            var m=Regex.Match(verb,@"\Aworkspace-(push|pull|clear):([a-z][a-z0-9_-]{7,39}):[a-f0-9]{64}\z");
            return m.Success && request==m.Groups[2].Value+"-"+m.Groups[1].Value;
        }
        internal static int Exchange(IWorkspace api,string folder,string verb,Stream input,Stream output) {
            string[] fields=verb.Split(':');
            LocalStore.Check(fields.Length==3 && Valid(verb,fields[1]+"-"+fields[0].Substring(10)));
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
            if (pull) {
                using (var file=File.OpenRead(copy)) file.CopyTo(output);
                output.Flush();
            } else if (!push) {
                api.Remove(remote);LocalStore.Check(!api.Exists(remote));
            }
            File.Delete(copy);
            if (push) File.Delete(send);
            return push ? 51 : pull ? 52 : 53;
        }
    }
}
