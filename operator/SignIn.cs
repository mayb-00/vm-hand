using System;
using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Threading;

namespace VmHand.Operator {
    // Dedicated, disposable account only. The OS can audit each HID argument.
    // Never pass the Windows credential itself to the command line or the gate.
    internal static class SignIn {
        const string Plain="abcdefghijklmnopqrstuvwxyz1234567890\r\0\b\t -=[]\\\0;'`,./";
        const string Shift="ABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()     _+{}|\0:\"~<>?";
        internal static bool Valid(string verb) {
            return verb!=null && Regex.IsMatch(verb,@"\Amks-(signin|rehearse):[a-f0-9]{32}\z");
        }
        internal static int Usage(byte b) {
            LocalStore.Check(b>=32 && b<=126);
            int index=Plain.IndexOf((char)b);
            if (index>=0) return index+4;
            index=Shift.IndexOf((char)b);LocalStore.Check(index>=0);
            return (index+4)|256;
        }
        internal static string Command(int code) {
            return "MKS sendKeyEvent "+(((code&255)<<16)|7).ToString(CultureInfo.InvariantCulture)+((code&256)!=0 ? " 2" : " 0");
        }
        internal static int Run(string[] args) {
            bool sample=args[0].StartsWith("mks-rehearse:",StringComparison.Ordinal);
            string id="Local\\VMHand-"+args[0].Split(':')[1];
            using(var ready=EventWaitHandle.OpenExisting(id+"-ready"))
            using(var proceed=EventWaitHandle.OpenExisting(id+"-proceed"))
            using(var submit=EventWaitHandle.OpenExisting(id+"-submit")) {
                byte[] pair=sample ? new byte[]{1,10,54,53,52,0} : new LocalStore(args[2],args[1],false,true).Read();
                try {
                    int first=Array.IndexOf(pair,(byte)10)+1,end=pair.Length-1;
                    LocalStore.Check(first>1 && first<=129 && end>first && end-first<=24 && pair[end]==0);
                    for(int i=first;i<end;i++) Usage(pair[i]); // reject unsupported layout before any key
                    var timer=Stopwatch.StartNew();
                    for(int i=0;i<(sample ? 6 : end-first+1);i++) {
                        bool enter=!sample && i==end-first;
                        int code=enter ? 40 : sample && i>=3 ? 42 : Usage(pair[first+i]);
                        LocalStore.Check((enter ? submit : ready).Set() && proceed.WaitOne(6000) && timer.ElapsedMilliseconds<90000);
                        Console.Clear();
                        int result=Mks.InvokeCommand(Command(code),args[1],args[2],args[3],args[4]);
                        if (result!=60) return result;
                    }
                    return 60;
                } finally { Array.Clear(pair,0,pair.Length); }
            }
        }
    }
}
