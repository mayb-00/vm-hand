using System;
using System.IO;
using System.Text;

// Compile into the reviewed Experiment.exe. Slots are positional, not guest paths.
public static class Outputs {
    public static void Collect(params byte[][] slots) {
        if (slots == null || slots.Length < 1 || slots.Length > 32) throw new InvalidDataException();
        long size = 8;
        foreach (byte[] part in slots) {
            if (part == null || (size += 4L + part.Length) > 1048576) throw new InvalidDataException();
        }
        using (var file = new FileStream("report.bin", FileMode.CreateNew, FileAccess.Write, FileShare.None))
        using (var writer = new BinaryWriter(file)) {
            writer.Write(Encoding.ASCII.GetBytes("VHO1"));
            writer.Write(slots.Length);
            foreach (byte[] part in slots) {
                writer.Write(part.Length);
                writer.Write(part);
            }
            writer.Flush();
            file.Flush(true);
        }
    }
}
