import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / 'guest' / 'UiaProjection.cs'

# The entry point only constructs synthetic nodes. No HWND or live UIA calls.
FIXTURE = r'''
using System;
using VmHand.Sdk;
using System.Windows.Automation;

sealed class Fake : UiaProjection.Node {
    internal Fake child, sibling;
    internal int id, pid=17, role;
    internal string label;
    internal override bool Named(string value) {
        if(secret || disabled) throw new Exception("invalid name read");
        return label==value;
    }
    internal bool secret, disabled, stale, missingToggle;
    internal Fake(int id) { this.id=id; }
    internal override int ProcessId { get { return pid; } }
    internal override int[] Identity { get { return new int[] { 918273, id }; } }
    internal override bool Password { get { return secret; } }
    internal override int TypeId { get {
        if (secret) throw new Exception("password metadata read");
        if (stale) throw new InvalidOperationException();
        return role!=0 ? role : id==0 ? 50032 : 50000;
    } }
    internal override bool Enabled { get { return !disabled; } }
    internal override bool InvokeAvailable { get { return id==1; } }
    internal override bool ValueAvailable { get { return id==2; } }
    internal override bool ToggleAvailable { get { return !missingToggle && (id==3 || role==50002); } }
    internal override bool SelectionAvailable { get { return id==0; } }
    internal override UiaProjection.Node First() {
        if (secret) throw new Exception("password descent");
        return child;
    }
    internal override UiaProjection.Node Next() {
        if (id==0) throw new Exception("root sibling traversal");
        return sibling;
    }
    static Fake Tree() {
        return new Fake(0) { child=new Fake(1) {
            child=new Fake(2) { disabled=true },
            sibling=new Fake(4) { secret=true, sibling=new Fake(3) }
        } };
    }
    static void Reject(Fake first, Fake second) {
        int pass=0;
        try { UiaProjection.Stable(delegate { return pass++==0 ? first : second; },17); }
        catch (InvalidOperationException) { return; }
        throw new Exception("unexpected acceptance");
    }
    static void TestTransitions() {
        for(int expire=1;expire<=3;expire++) {
            int calls=0,writes=0;
            try {
                UiaProjection.Sequence(delegate(ToggleState expected) {return delegate {writes++;};},
                    delegate {},delegate {if(++calls==expire) throw new TimeoutException();});
                throw new Exception("late acceptance");
            } catch(TimeoutException) {if(writes!=expire-1) throw new Exception("late mutation");}
        }
        for(int fail=-1;fail<8;fail++) {
            int reads=0, changes=0;
            ToggleState state=ToggleState.Off;
            try {
                UiaProjection.Sequence(delegate(ToggleState expected) {
                    if(reads++==fail) throw new InvalidOperationException();
                    if(state!=expected) throw new Exception("bad transition");
                    return delegate {
                        if(++changes+5==fail) throw new InvalidOperationException();
                        state=state==ToggleState.Off ? ToggleState.On : ToggleState.Off;
                    };
                },delegate {});
                if(fail!=-1 || reads!=6 || changes!=2 || state!=ToggleState.Off) throw new Exception("bad result");
            } catch(InvalidOperationException) {
                if(fail<0 || changes!=(fail<6 ? fail/2 : fail-5)) throw new Exception("retry or late toggle");
            }
        }
    }
    static void TestGroups() {
        for(int i=0;i<8;i++) {
            var target=new Fake(7){role=50002,label="Preview"};
            var pane=new Fake(6){role=50033,child=target};
            var group=new Fake(5){role=50026,label="Paper",child=pane};
            var decoy=new Fake(2){role=50026,label="Draft",child=new Fake(3){role=50002,label="Preview"},sibling=group};
            if(i==1) decoy.label="Paper";
            if(i==2) target.sibling=new Fake(8){role=50002,label="Preview"};
            if(i==3) pane.role=50026;
            if(i==4) group.disabled=true;
            if(i==5) target.secret=true;
            if(i==6) target.label="preview";
            if(i==7) target.sibling=new Fake(8){role=50002,label="Preview",missingToggle=true};
            var sample=new UiaProjection.Sample{groupName="Paper",controlName="Preview"};
            try { sample.Visit(new Fake(0){child=decoy},17,-1,0); }
            catch(InvalidOperationException) { if(i==1 || i==2 || i==7) continue; throw; }
            if(i==1 || i==2 || i==7 || (i==0 ? sample.checkbox!=target : sample.checkbox!=null)) throw new Exception("selection");
            if(sample.rows.ToString().Contains("Paper")) throw new Exception("name leak");
        }
    }
    static void Main() {
        TestGroups();
        TestTransitions();
        var culture=(System.Globalization.CultureInfo)System.Globalization.CultureInfo.InvariantCulture.Clone();
        culture.NumberFormat.NegativeSign="NEG";
        System.Threading.Thread.CurrentThread.CurrentCulture=culture;
        string rows=UiaProjection.Stable(Tree,17);
        if (rows!="0 -1 50032 1 0 0 0 1\n1 0 50000 1 1 0 0 0\n2 1 50000 0 0 1 0 0\n3 0 50000 1 0 0 1 0\n")
            throw new Exception("unexpected projection");
        if (!UiaProjection.HasClientPattern(rows)) throw new Exception("missing client");
        string chrome="0 -1 50032 1 0 0 0 0\n1 0 50037 1 0 0 0 0\n2 1 50000 1 1 0 0 0\n";
        if (UiaProjection.HasClientPattern(chrome) || UiaProjection.HasClientPattern(chrome+"3 0 50000 0 1 0 0 0\n"))
            throw new Exception("title bar or disabled control counted");
        Fake f=Tree(); f.child.sibling.id=90; Reject(Tree(),f);
        f=Tree(); f.id=99; f.child=null; Reject(new Fake(98),f);
        f=Tree(); f.child.disabled=true; Reject(Tree(),f);
        f=Tree(); f.child.pid=18; Reject(f,f);
        f=Tree(); f.child.stale=true; Reject(f,f);
        f=Tree(); f.secret=true; Reject(f,f);
        f=Tree(); f.child.sibling=f.child; Reject(f,f);
        f=Tree(); Reject(f,null);
        f=new Fake(0); Fake tail=f;
        for (int i=1;i<=13;i++) tail=tail.child=new Fake(i);
        Reject(f,f);
        f=new Fake(0); tail=f.child=new Fake(1);
        for (int i=2;i<128;i++) {
            if(i>=126) UiaProjection.Stable(delegate { return f; },17);
            tail=tail.sibling=new Fake(i) { secret=true };
        }
        UiaProjection.Stable(delegate { return f; },17);
        int passes=0,ticks=0;
        try {
            UiaProjection.Stable(delegate {passes++;return f;},17,delegate {
                if(passes==2 && ++ticks==5) throw new TimeoutException();
            });
            throw new Exception("truncated sample accepted");
        } catch(TimeoutException) {if(passes!=2) throw new Exception();}
        tail.sibling=new Fake(128);
        Reject(f,f);
    }
}
'''


@unittest.skipUnless(os.name == 'nt', 'Requires Windows .NET Framework')
class UiaTest(unittest.TestCase):
    def test_compile_and_synthetic_projection(self):
        framework = Path(os.environ['WINDIR']) / 'Microsoft.NET' / 'Framework' / 'v4.0.30319'
        refs = [f'/reference:{framework / "WPF" / (name + ".dll")}'
                for name in ('UIAutomationClient', 'UIAutomationTypes', 'WindowsBase')]
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / 'Synthetic.cs'
            fixture.write_text(FIXTURE, encoding='ascii')
            exe = Path(tmp) / 'Synthetic.exe'
            subprocess.run([str(framework / 'csc.exe'), '/nologo', '/langversion:5',
                            '/target:exe', '/define:SURFACE_CHECKBOX', f'/out:{exe}', *refs, str(SOURCE), str(fixture)],
                           cwd=tmp, check=True, timeout=30)
            subprocess.run([str(exe)], cwd=tmp, check=True, timeout=10)
