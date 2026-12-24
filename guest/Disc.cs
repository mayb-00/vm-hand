using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

namespace VmHand {
    public static class Disc {
        public static void Save(object image, long length, string destination) {
            if (length < 40960 || length > 4194304 || length % 2048 != 0) throw new InvalidDataException();
            var stream = (IStream)image;
            var buffer = new byte[65536];
            IntPtr count = Marshal.AllocHGlobal(4);
            try {
                using (var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None)) {
                    while (length > 0) {
                        int wanted = (int)Math.Min(length, buffer.Length);
                        stream.Read(buffer, wanted, count);
                        int got = Marshal.ReadInt32(count);
                        if (got <= 0 || got > wanted) throw new EndOfStreamException();
                        output.Write(buffer, 0, got);
                        length -= got;
                    }
                    output.Flush(true);
                }
            } finally { Marshal.FreeHGlobal(count); }
        }
    }
}
