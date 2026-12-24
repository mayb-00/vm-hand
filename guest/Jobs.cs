using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading;

namespace VmHand {
    // Offline worker. Its only input is a bounded byte stream. It never loads that data as code.
    internal static class Worker {
        internal const int Limit = 65536;
        internal static string Digest(byte[] bytes) {
            using (var sha=SHA256.Create()) {
                return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
            }
        }
        static byte[] Read(Stream input) {
            using (var result = new MemoryStream()) {
                byte[] buffer = new byte[4096];
                int size;
                while ((size = input.Read(buffer, 0, buffer.Length)) > 0) {
                    if (result.Length + size > Limit) throw new InvalidDataException();
                    result.Write(buffer, 0, size);
                }
                if (result.Length == 0) throw new InvalidDataException();
                return result.ToArray();
            }
        }
        internal static int Run(bool framed) {
            try {
                Stream input = Console.OpenStandardInput();
                if (framed) {
                    // Framework Process may flush a UTF-8 preamble when creating
                    // StandardInput. Only interpret it BEFORE our binary marker.
                    int first = input.ReadByte();
                    if (first == 0xef) {
                        if (input.ReadByte() != 0xbb || input.ReadByte() != 0xbf) return 6;
                        first = input.ReadByte();
                    }
                    if (first != 'V' || input.ReadByte() != 'J' || input.ReadByte() != 1) return 6;
                }
                byte[] bytes = Read(input);
                var dir = new DirectoryInfo(Path.GetTempPath());
                if (dir.FullName.StartsWith(@"\\") || new DriveInfo(dir.Root.FullName).DriveType != DriveType.Fixed) return 2;
                for (var p = dir; p != null; p = p.Parent)
                    if (!p.Exists || (p.Attributes & FileAttributes.ReparsePoint) != 0) return 2;
                var name = Path.Combine(dir.FullName,"vmhand-" + Guid.NewGuid().ToString("N") + ".bin");
                byte[] copy;
                using (var file = new FileStream(name, FileMode.CreateNew, FileAccess.ReadWrite,
                        FileShare.None, 4096, FileOptions.DeleteOnClose)) {
                    file.Write(bytes, 0, bytes.Length);
                    file.Flush(true);
                    file.Position = 0;
                    copy = Read(file);
                    if (Digest(bytes) != Digest(copy)) return 3;
                }
                if (File.Exists(name)) return 4;
                Console.OpenStandardOutput().Write(copy, 0, copy.Length);
                return 0;
            } catch { return 5; }
        }
        internal static byte[] Execute(byte[] input) {
            if (input.Length == 0 || input.Length > Limit) throw new InvalidDataException();
            string path = Assembly.GetExecutingAssembly().Location;
            var start = new ProcessStartInfo(path, "--worker-framed");
            start.UseShellExecute = false;
            start.WorkingDirectory = Path.GetDirectoryName(path);
            start.RedirectStandardInput = true;
            start.RedirectStandardOutput = true;
            start.CreateNoWindow = true;
            using (var child = Process.Start(start)) {
                byte[] result = null;
                var exchange = new Thread(delegate() {
                    try {
                        using (Stream stdin = child.StandardInput.BaseStream) {
                            stdin.Write(new byte[] { 86, 74, 1 },0,3);
                            stdin.Write(input,0,input.Length);
                        }
                        result = Read(child.StandardOutput.BaseStream);
                    } catch { result = null; }
                });
                exchange.IsBackground = true;
                exchange.Start();
                if (!exchange.Join(10000) || !child.WaitForExit(3000) || child.ExitCode != 0 ||
                    result == null || result.Length != input.Length || Digest(result) != Digest(input))
                    throw new InvalidDataException();
                return result;
            }
        }
    }

    // Only one named job in this protocol: transfer -> independent file round trip -> read back.
    internal sealed class Jobs {
        const int Block = 384;
        readonly Func<byte[],byte[]> execute;
        readonly string session = Guid.NewGuid().ToString("N");
        string active, hash;
        byte[] input, output;
        int used;
        string phase = "empty";
        internal Jobs(Func<byte[],byte[]> run) { execute = run; }
        internal string Reply(string wire) {
            if (wire == null || wire.Length > 640) return null;
            var match = Regex.Match(wire, @"\AVJ1 ([a-f0-9]{32}) ([-A-Za-z0-9+/= ]{1,600})\z");
            if (!match.Success) return null;
            string prefix = "VJ1 " + match.Groups[1].Value + " ";
            string[] parts = match.Groups[2].Value.Split(' ');
            if (parts.Length == 1 && parts[0] == "status") return prefix + "ready " + session + " " + phase;
            if (parts.Length < 3 || parts[1] != session || !Regex.IsMatch(parts[2], @"\A[a-f0-9]{32}\z"))
                return prefix + "denied";
            if (parts[0] == "begin" && parts.Length == 5 && phase == "empty" &&
                Regex.IsMatch(parts[3], @"\A[1-9][0-9]{0,4}\z") && Regex.IsMatch(parts[4], @"\A[a-f0-9]{64}\z")) {
                int length = Int32.Parse(parts[3], CultureInfo.InvariantCulture);
                if (length > Worker.Limit) return prefix + "denied";
                active = parts[2]; hash = parts[4]; input = new byte[length]; phase = "receiving";
                return prefix + "accepted";
            }
            if (active != parts[2]) return prefix + "denied";
            if (parts[0] == "receipt" && parts.Length == 3) return prefix + phase;
            if (parts[0] == "put" && parts.Length == 5 && phase == "receiving" &&
                parts[3] == used.ToString(CultureInfo.InvariantCulture)) {
                byte[] chunk;
                try { chunk = Convert.FromBase64String(parts[4]); }
                catch (FormatException) { return prefix + "denied"; }
                if (chunk.Length == 0 || chunk.Length != Math.Min(Block,input.Length-used) ||
                    Convert.ToBase64String(chunk) != parts[4]) return prefix + "denied";
                Buffer.BlockCopy(chunk,0,input,used,chunk.Length);
                used += chunk.Length;
                return prefix + "received " + used.ToString(CultureInfo.InvariantCulture);
            }
            if (parts[0] == "run" && parts.Length == 3 && phase == "receiving" && used == input.Length) {
                phase = "unconfirmed"; // consume before executing, even on timeout or lost response
                try {
                    if (Worker.Digest(input) != hash) return prefix + phase;
                    output = execute(input);
                    if (output.Length == used && Worker.Digest(output) == hash) phase = "verified";
                } catch { output = null; }
                finally { input = null; }
                return prefix + phase;
            }
            if (parts[0] == "get" && parts.Length == 4 && phase == "verified" &&
                Regex.IsMatch(parts[3], @"\A(0|[1-9][0-9]{0,4})\z")) {
                int offset = Int32.Parse(parts[3], CultureInfo.InvariantCulture);
                if (offset < used && offset % Block == 0)
                    return prefix + "data " + parts[3] + " " + Convert.ToBase64String(output,offset,Math.Min(used-offset,Block));
            }
            return prefix + "denied";
        }
    }
}
