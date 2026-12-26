using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;

// Name sets never leave the guest. Aggregate shared WOW64 views by logical hive and name.
internal sealed class ChangeCounts {
    const string Base=@"Software\Microsoft\Windows\CurrentVersion\";
    readonly HashSet<string>[] groups=new HashSet<string>[4];
    void Sample(RegistryHive hive,RegistryView view,string path,int group) {
        using (var h=RegistryKey.OpenBaseKey(hive,view)) using (var k=h.OpenSubKey(path,false)) {
            if (k==null) { if (group==0) throw new InvalidDataException();return; }
            bool values=group>=2;
            int size=values?k.ValueCount:k.SubKeyCount;
            if (size>16384) throw new InvalidDataException();
            string[] names=values?k.GetValueNames():k.GetSubKeyNames();
            if (names.Length!=size || (values?k.ValueCount:k.SubKeyCount)!=size) throw new InvalidDataException();
            foreach (string s in names) groups[group].Add((hive==RegistryHive.CurrentUser?"u:":"m:")+s);
        }
    }
    ChangeCounts() {
        for(int i=0;i<groups.Length;i++) groups[i]=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Sample(RegistryHive.LocalMachine,RegistryView.Registry64,@"SYSTEM\CurrentControlSet\Services",0);
        foreach(var view in new[]{RegistryView.Registry64,RegistryView.Registry32})
            foreach(var hive in new[]{RegistryHive.LocalMachine,RegistryHive.CurrentUser}) {
                Sample(hive,view,Base+"Uninstall",1);
                Sample(hive,view,Base+"Run",2);
                Sample(hive,view,Base+"RunOnce",3);
            }
    }
    internal static ChangeCounts Capture() {
        var a=new ChangeCounts();var b=new ChangeCounts();
        for(int i=0;i<a.groups.Length;i++) if(!a.groups[i].SetEquals(b.groups[i])) throw new InvalidDataException();
        return a;
    }
    internal string Delta(ChangeCounts after) {
        var result=new List<string>();
        for(int i=0;i<groups.Length;i++) {
            int common=0;
            foreach(string key in groups[i]) if(after.groups[i].Contains(key)) common++;
            result.Add((after.groups[i].Count-common).ToString(CultureInfo.InvariantCulture));
            result.Add((groups[i].Count-common).ToString(CultureInfo.InvariantCulture));
        }
        return String.Join(" ",result);
    }
}
