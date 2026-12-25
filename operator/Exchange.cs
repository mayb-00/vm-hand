using System;
using System.IO;
using System.Security.Cryptography;

namespace VmHand.Operator {
    // Local-only trial; neither endpoint nor file contents are supplied by the caller.
    internal interface ITransfer {
        bool Exists(string name);
        void Send(string local,string remote);
        void Fetch(string remote,string local);
        void Remove(string name);
    }
    internal interface ITrial : ITransfer {
        int RunFixed(string name);
    }
    internal static class Exchange {
        internal static int ProgramTrial(ITrial api,string folder,bool session=false,bool batch=false,bool diagnostic=false) {
            LocalStore.Local(folder,true);
            string id="vmhand-"+Guid.NewGuid().ToString("N");
            string remote=@"C:\Windows\Temp\"+id+".exe";
            string source=Path.Combine(folder,id+".out");
            string output=Path.Combine(folder,id+".in");
            long size;
            int result=0;
            using (var resource=typeof(Exchange).Assembly.GetManifestResourceStream("VMHand.FixedTrial")) {
                LocalStore.Check(resource!=null && resource.Length>0 && resource.Length<=65536);
                size=resource.Length;
                using (var file=new FileStream(source,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                    resource.CopyTo(file); file.Flush(true);
                }
            }
            string expected=LocalStore.Hash(source);
            LocalStore.Check(!api.Exists(remote));
            api.Send(source,remote);
            for (int pass=0;pass<2;pass++) {
                string copy=output+pass;
                LocalStore.Check(api.Exists(remote) && !File.Exists(copy) && !Directory.Exists(copy));
                api.Fetch(remote,copy);
                LocalStore.Check(new FileInfo(LocalStore.Local(copy,false)).Length==size &&
                    LocalStore.Hash(copy)==expected && LocalStore.Hash(source)==expected);
                File.Delete(copy);
                if (pass==0) {
                    int code=api.RunFixed(remote);
                    LocalStore.Check((code>=80 && code<=85) || (diagnostic && code>=132 && code<=157) ||
                        (batch || diagnostic ? code==128 || (code>=86 && code<=94) :
                         session ? code>=120 && code<=127 : code>=109 && code<=119));
                    result=code;
                }
            }
            api.Remove(remote);LocalStore.Check(!api.Exists(remote));
            File.Delete(source);LocalStore.Check(!File.Exists(source));
            return result;
        }
        internal static void Run(ITransfer api, string folder) {
            LocalStore.Local(folder,true);
            string id="vmhand-"+Guid.NewGuid().ToString("N");
            string remote=@"C:\Windows\Temp\"+id+".bin";
            string source=Path.Combine(folder,id+".out");
            string output=Path.Combine(folder,id+".in");
            byte[] data=new byte[4096];
            using (var rng=RandomNumberGenerator.Create()) rng.GetBytes(data);
            using (var file=new FileStream(source,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                file.Write(data,0,data.Length); file.Flush(true);
            }
            string expected=LocalStore.Hash(source);
            LocalStore.Check(!api.Exists(remote));
            api.Send(source,remote);
            LocalStore.Check(api.Exists(remote) && !File.Exists(output) && !Directory.Exists(output));
            api.Fetch(remote,output);
            LocalStore.Check(new FileInfo(LocalStore.Local(output,false)).Length==data.Length &&
                LocalStore.Hash(output)==expected && LocalStore.Hash(source)==expected);
            api.Remove(remote);
            LocalStore.Check(!api.Exists(remote));
            // Uncertain transfers are intentionally retained for operator review, never retried.
            File.Delete(output); File.Delete(source);
            LocalStore.Check(!File.Exists(source) && !File.Exists(output));
        }
    }
}
