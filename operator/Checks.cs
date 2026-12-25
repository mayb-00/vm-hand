using System;
using System.IO;
using System.Security;
using System.Text;

namespace VmHand.Operator {
    internal static class Checks {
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
            string vm=Path.Combine(folder,"fixture.vmx");
            string other=Path.Combine(folder,"other.vmx");
            File.WriteAllText(vm,"synthetic");File.WriteAllText(other,"synthetic");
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
