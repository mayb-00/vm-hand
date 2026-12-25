import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).parent.parent / 'guest' / 'SoftwareSurvey.cs'

# Compile into the same assembly to exercise internal helpers without invoking Sample.
HARNESS = r'''
using System;
using System.IO;
using Microsoft.Win32;

static class SurveyChecks
{
    static void Check(bool condition)
    {
        if (!condition) throw new Exception("Unexpected helper result");
    }

    static void Reject(Action call)
    {
        try { call(); }
        catch (InvalidDataException) { return; }
        throw new Exception("Expected invalid data");
    }

    static void Main()
    {
        Func<byte[]> signature = SoftwareSurvey.Sample;
        Check(signature != null);
        Check(SoftwareSurvey.HasDisplayName(RegistryValueKind.String, "Example"));
        Check(SoftwareSurvey.HasDisplayName(RegistryValueKind.ExpandString, "%Example%"));
        Check(!SoftwareSurvey.HasDisplayName(RegistryValueKind.String, "  "));
        Reject(() => SoftwareSurvey.HasDisplayName(RegistryValueKind.MultiString, "Example"));
        Reject(() => SoftwareSurvey.HasDisplayName(RegistryValueKind.String, null));
        Check(SoftwareSurvey.Dword(RegistryValueKind.DWord, 2) == 2);
        Reject(() => SoftwareSurvey.Dword(RegistryValueKind.QWord, 2));
        Reject(() => SoftwareSurvey.Dword(RegistryValueKind.DWord, "2"));
        Check(SoftwareSurvey.AutoWin32(2, 0x10));
        Check(SoftwareSurvey.AutoWin32(2, 0x20));
        Check(SoftwareSurvey.AutoWin32(2, 0x110));
        Check(!SoftwareSurvey.AutoWin32(3, 0x10));
        Check(!SoftwareSurvey.AutoWin32(2, 1));
        Check(!SoftwareSurvey.AutoWin32(2, null));
        Check(!SoftwareSurvey.AutoWin32(null, 0x20));
        Reject(() => SoftwareSurvey.Encode(-1, 0, 0, 0, 0));
        Reject(() => SoftwareSurvey.Encode(0, 0, 0, 0, 16385));
        byte[] data = SoftwareSurvey.Encode(257, 513, 1027, 16384, 16384);
        Console.OpenStandardOutput().Write(data, 0, data.Length);
    }
}
'''


def compiler():
    if os.name == 'nt':
        root = Path(os.environ['SystemRoot']) / 'Microsoft.NET'
        for framework in ('Framework64', 'Framework'):
            candidate = root / framework / 'v4.0.30319' / 'csc.exe'
            if candidate.is_file():
                return str(candidate)
    return shutil.which('csc')


class SoftwareSurveyTests(unittest.TestCase):
    def test_compile_and_synthetic_helpers(self):
        csc = compiler()
        if not csc:
            self.skipTest('csc unavailable')
        with tempfile.TemporaryDirectory() as folder:
            harness = Path(folder) / 'SurveyChecks.cs'
            harness.write_text(HARNESS, encoding='ascii')
            exe = harness.with_suffix('.exe')
            subprocess.run([csc, '-nologo', '-langversion:5', '-target:exe',
                            f'-out:{exe}', str(SOURCE), str(harness)], check=True)
            runner = []
            if os.name != 'nt':
                mono = shutil.which('mono')
                if not mono:
                    self.skipTest('compiled successfully; mono unavailable')
                runner.append(mono)
            data = subprocess.check_output([*runner, str(exe)], timeout=15)
            self.assertEqual(data, struct.pack('<4s4I', b'VHS1', 257, 513, 1027, 32768))
