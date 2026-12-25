using System;
using System.IO;
using Microsoft.Win32;

public static class SoftwareSurvey
{
    private const string Uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string Services = @"SYSTEM\CurrentControlSet\Services";
    private const string Run = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const int MaxEntries = 16384;

    internal static int Bounded(int count)
    {
        if (count < 0 || count > MaxEntries) throw new InvalidDataException();
        return count;
    }

    private static string[] ValueNames(RegistryKey key)
    {
        Bounded(key.ValueCount);
        string[] names = key.GetValueNames();
        Bounded(names.Length);
        return names;
    }

    private static bool Contains(string[] names, string name)
    {
        foreach (string candidate in names)
            if (String.Equals(candidate, name, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static void RequireText(RegistryValueKind kind)
    {
        if (kind != RegistryValueKind.String && kind != RegistryValueKind.ExpandString)
            throw new InvalidDataException();
    }

    internal static bool HasDisplayName(RegistryValueKind kind, object value)
    {
        RequireText(kind);
        if (!(value is string)) throw new InvalidDataException();
        return !String.IsNullOrWhiteSpace((string)value);
    }

    internal static int Dword(RegistryValueKind kind, object value)
    {
        if (kind != RegistryValueKind.DWord || !(value is int)) throw new InvalidDataException();
        return (int)value;
    }

    private static int? ReadDword(RegistryKey key, string[] names, string name)
    {
        if (!Contains(names, name)) return null;
        return Dword(key.GetValueKind(name), key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames));
    }

    internal static bool AutoWin32(int? start, int? type)
    {
        // SERVICE_WIN32_OWN_PROCESS or SERVICE_WIN32_SHARE_PROCESS, possibly with modifiers.
        return start == 2 && (type.GetValueOrDefault() & 0x30) != 0;
    }

    private static bool Matches(RegistryKey key, bool service)
    {
        // Check presence separately: GetValue alone can return its default on a read failure.
        string[] names = ValueNames(key);
        if (service)
            return AutoWin32(ReadDword(key, names, "Start"), ReadDword(key, names, "Type"));
        if (!Contains(names, "DisplayName")) return false;
        return HasDisplayName(key.GetValueKind("DisplayName"),
            key.GetValue("DisplayName", null, RegistryValueOptions.DoNotExpandEnvironmentNames));
    }

    private static int CountEntries(RegistryKey machine, bool service)
    {
        using (RegistryKey parent = machine.OpenSubKey(service ? Services : Uninstall, false))
        {
            if (parent == null)
            {
                if (service) throw new InvalidDataException();
                return 0;
            }
            Bounded(parent.SubKeyCount);
            string[] names = parent.GetSubKeyNames();
            Bounded(names.Length);
            int count = 0;
            foreach (string name in names)
            {
                using (RegistryKey entry = parent.OpenSubKey(name, false))
                {
                    if (entry == null) throw new InvalidDataException();
                    if (Matches(entry, service)) ++count;
                }
            }
            return count;
        }
    }

    private static int CountRun(RegistryKey machine)
    {
        using (RegistryKey key = machine.OpenSubKey(Run, false))
        {
            if (key == null) return 0;
            string[] names = ValueNames(key);
            foreach (string name in names) RequireText(key.GetValueKind(name));
            return names.Length;
        }
    }

    internal static byte[] Encode(int uninstall64, int uninstall32, int services, int run64, int run32)
    {
        using (MemoryStream stream = new MemoryStream(20))
        using (BinaryWriter writer = new BinaryWriter(stream))
        {
            writer.Write(new byte[] { 86, 72, 83, 49 }); // VHS1
            writer.Write((uint)Bounded(uninstall64));
            writer.Write((uint)Bounded(uninstall32));
            writer.Write((uint)Bounded(services));
            writer.Write((uint)(Bounded(run64) + Bounded(run32)));
            return stream.ToArray();
        }
    }

    public static byte[] Sample()
    {
        int uninstall64 = 0, run64 = 0;
        int services;
        bool has64 = Environment.Is64BitOperatingSystem;
        if (has64)
        {
            using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            {
                uninstall64 = CountEntries(machine, false);
                run64 = CountRun(machine);
            }
        }
        // SYSTEM is shared by both views. On 32-bit Windows only the 32-bit view exists.
        using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32))
        {
            services = CountEntries(machine, true);
            return Encode(uninstall64, CountEntries(machine, false), services, run64, CountRun(machine));
        }
    }
}
