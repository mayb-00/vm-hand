using System;
using System.Diagnostics;
using System.IO;
using System.Threading;

// Only for trusted, reviewed projects. Arguments are compiled in, never supplied via MCP.
public sealed class CommandResult {
    public readonly int ExitCode;
    public readonly byte[] Output, Error;
    CommandResult(int code, byte[] output, byte[] error) {
        ExitCode = code; Output = output; Error = error;
    }
    sealed class Pipe {
        internal byte[] Data;
        internal bool Failed;
        internal Thread Start(Stream source) {
            var worker = new Thread(delegate() {
                try {
                    using (var bytes = new MemoryStream()) {
                        byte[] block = new byte[8192];
                        int read;
                        while ((read = source.Read(block,0,block.Length)) != 0) {
                            if (bytes.Length + read > 512*1024) Failed = true;
                            if (!Failed) bytes.Write(block,0,read);
                        }
                        Data = bytes.ToArray();
                    }
                } catch { Failed = true; }
            });
            worker.IsBackground = true;
            worker.Start();
            return worker;
        }
    }
    public static CommandResult Run(string image, string arguments, int milliseconds) {
        if (milliseconds < 1 || milliseconds > 30000 || String.IsNullOrEmpty(image) ||
            Path.GetFullPath(image) != image || !image.EndsWith(".exe",StringComparison.OrdinalIgnoreCase) ||
            !File.Exists(image) || arguments == null || arguments.IndexOf('\0') >= 0)
            throw new ArgumentException();
        var start = new ProcessStartInfo(image,arguments) {
            UseShellExecute=false, CreateNoWindow=true, RedirectStandardOutput=true,
            RedirectStandardError=true, RedirectStandardInput=true, WorkingDirectory=Environment.CurrentDirectory
        };
        using (Process child = Process.Start(start)) {
            var output = new Pipe(); var error = new Pipe();
            Thread a = output.Start(child.StandardOutput.BaseStream);
            Thread b = error.Start(child.StandardError.BaseStream);
            child.StandardInput.Close();
            if (!child.WaitForExit(milliseconds) || !a.Join(1000) || !b.Join(1000)) throw new TimeoutException();
            if (output.Failed || error.Failed) throw new InvalidDataException();
            return new CommandResult(child.ExitCode,output.Data,error.Data);
        }
    }
    public void Collect() {
        Outputs.Collect(BitConverter.GetBytes(ExitCode), Output, Error);
    }
}
