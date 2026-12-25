using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace VmHand.Operator {
    internal sealed class LocalStore {
        readonly string file;
        readonly byte[] scope;
        readonly SecurityIdentifier sid = WindowsIdentity.GetCurrent().User;
        internal static void Check(bool ok) { if (!ok) throw new InvalidOperationException(); }
        internal static string Local(string path, bool directory) {
            string full = Path.GetFullPath(path);
            Check(full == path && !full.StartsWith(@"\\") && full.IndexOf(':', 2) < 0 &&
                  new DriveInfo(Path.GetPathRoot(full)).DriveType == DriveType.Fixed);
            if (!directory) Check(File.Exists(full) && (File.GetAttributes(full) & FileAttributes.ReparsePoint) == 0);
            for (DirectoryInfo d = new DirectoryInfo(directory ? full : Path.GetDirectoryName(full)); d != null; d=d.Parent)
                Check(d.Exists && (d.Attributes & FileAttributes.ReparsePoint) == 0);
            return full;
        }
        internal static string Hash(string path) {
            using (var sha = SHA256.Create()) using (var stream = File.OpenRead(Local(path,false)))
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
        }
        internal LocalStore(string root, string vmx, bool create, bool guest=false) {
            Check(Path.GetFullPath(root) == root);
            Local(Path.GetDirectoryName(root),true);
            if (!Directory.Exists(root)) {
                Check(create);
                var acl = new DirectorySecurity();
                acl.SetOwner(sid);
                acl.SetAccessRuleProtection(true,false);
                acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                Directory.CreateDirectory(root,acl);
            }
            Local(root,true);
            Verify(Directory.GetAccessControl(root));
            using (var sha=SHA256.Create()) scope = sha.ComputeHash(Encoding.UTF8.GetBytes(
                (guest ? "VMHand/v1/guest\0" : "VMHand/v1/vmware\0") + Environment.MachineName + "\0" + Local(vmx,false).ToUpperInvariant()));
            file = Path.Combine(root, BitConverter.ToString(scope,0,16).Replace("-","") + ".dpapi");
        }
        void Verify(FileSystemSecurity acl) {
            Check(sid.Equals(acl.GetOwner(typeof(SecurityIdentifier))));
            var rules=acl.GetAccessRules(true,true,typeof(SecurityIdentifier));
            Check(rules.Count>0);
            foreach (FileSystemAccessRule rule in rules) Check(sid.Equals(rule.IdentityReference));
        }
        internal bool Exists() {
            if (!File.Exists(file)) return false;
            Local(file,false); Verify(File.GetAccessControl(file)); return true;
        }
        internal void Forget() { Check(Exists()); File.Delete(file); Check(!File.Exists(file)); }
        internal byte[] Read() {
            Check(Exists());
            byte[] blob;
            using (var f = File.Open(file,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                Check(f.Length >= 16 && f.Length <= 8192);
                blob = new byte[(int)f.Length];
                Check(f.Read(blob,0,blob.Length)==blob.Length);
            }
            byte[] clear=ProtectedData.Unprotect(blob,scope,DataProtectionScope.CurrentUser);
            if (clear.Length < 2 || clear.Length > 1280 || Array.IndexOf(clear,(byte)0) != clear.Length-1) {
                Array.Clear(clear,0,clear.Length); throw new InvalidDataException();
            }
            return clear;
        }
        internal void Save(byte[] clear) {
            Check(!Exists());
            var blob = ProtectedData.Protect(clear,scope,DataProtectionScope.CurrentUser);
            // Elevated test runners can assign the Administrators group as the default
            // owner even inside a private directory. Bind the file at creation too.
            var acl=new FileSecurity();
            acl.SetOwner(sid);
            acl.SetAccessRuleProtection(true,false);
            acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,AccessControlType.Allow));
            using (var f = new FileStream(file,FileMode.CreateNew,FileSystemRights.Write,FileShare.None,4096,FileOptions.None,acl)) {
                f.Write(blob,0,blob.Length); f.Flush(true);
            }
            var copy=Read();
            try {
                Check(copy.Length==clear.Length);
                int diff=0;
                for (int i=0;i<copy.Length;i++) diff |= copy[i]^clear[i];
                Check(diff==0);
            } finally { Array.Clear(copy,0,copy.Length); }
        }
        internal static byte[] Encode(SecureString secure) {
            Check(secure.Length>0 && secure.Length<=256);
            char[] chars=new char[secure.Length];
            IntPtr ptr=Marshal.SecureStringToGlobalAllocUnicode(secure);
            try {
                Marshal.Copy(ptr,chars,0,chars.Length);
                Check(Array.IndexOf(chars,'\0')<0);
                var utf=new UTF8Encoding(false,true);
                var bytes=new byte[utf.GetByteCount(chars)+1];
                utf.GetBytes(chars,0,chars.Length,bytes,0);
                return bytes;
            } finally { Array.Clear(chars,0,chars.Length); Marshal.ZeroFreeGlobalAllocUnicode(ptr); }
        }
    }
}
