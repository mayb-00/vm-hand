// Aggregate job counters only. Never enumerate, attach to, or terminate another process.
using System;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

internal sealed class ProcessCounts : IDisposable {
    [StructLayout(LayoutKind.Explicit,Size=48)]
    struct Accounting {
        [FieldOffset(36)] public uint Total;
        [FieldOffset(40)] public uint Active;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateJobObject(IntPtr attributes,string name);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(SafeFileHandle job,IntPtr process);
    [DllImport("kernel32.dll")] static extern bool QueryInformationJobObject(SafeFileHandle job,int kind,out Accounting data,uint size,out uint returned);
    readonly SafeFileHandle job;
    uint previous;
    internal ProcessCounts() {
        job=CreateJobObject(IntPtr.Zero,null);
        if(job.IsInvalid || !AssignProcessToJobObject(job,GetCurrentProcess()) || Sample()!="0 0") {
            job.Dispose();throw new InvalidOperationException();
        }
    }
    internal string Sample() {
        Accounting info;uint size;
        if(!QueryInformationJobObject(job,1,out info,48,out size) || size!=48 || info.Active<1 ||
           info.Total<info.Active || info.Total<previous || info.Total>65537) throw new InvalidOperationException();
        previous=info.Total;
        return String.Format(CultureInfo.InvariantCulture,"{0} {1}",info.Active-1,info.Total-1);
    }
    internal string AfterExit() {
        var clock=Stopwatch.StartNew();string result="";
        foreach(int ms in new[]{250,1000,5000}) {
            while(clock.ElapsedMilliseconds<ms) Thread.Sleep(10);
            result+=" "+Sample();
            if(clock.ElapsedMilliseconds>ms+300) throw new TimeoutException();
        }
        return result;
    }
    public void Dispose() { job.Dispose(); }
}
