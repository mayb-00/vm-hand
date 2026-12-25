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
    internal static class Exchange {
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
