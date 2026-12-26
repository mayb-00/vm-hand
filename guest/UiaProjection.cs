using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Automation;

namespace VmHand.Sdk {
    internal static class UiaProjection {
        const int MaxNodes=128, MaxDepth=12;
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window,out int owner);
        [DllImport("user32.dll")] static extern bool IsChild(IntPtr parent,IntPtr window);

        static void Check(bool valid) {
            if (!valid) throw new InvalidOperationException("UIA projection not confirmed");
        }
        static void Owned(IntPtr window,int pid) {
            int owner;
            Check(window!=IntPtr.Zero && pid>0 && GetWindowThreadProcessId(window,out owner)!=0 && owner==pid);
        }

        // Keep the traversal independent of live UIA for synthetic tests.
        internal abstract class Node {
            internal abstract int ProcessId { get; }
            internal abstract int[] Identity { get; }
            internal abstract bool Password { get; }
            internal abstract int TypeId { get; }
            internal abstract bool Enabled { get; }
            internal abstract bool InvokeAvailable { get; }
            internal abstract bool ValueAvailable { get; }
#if SURFACE_CHECKBOX
            internal abstract bool Named(string value);
#endif
            internal abstract bool ToggleAvailable { get; }
            internal abstract bool SelectionAvailable { get; }
            internal abstract Node First();
            internal abstract Node Next();
        }

        sealed class Control : Node {
            readonly AutomationElement element;
            readonly IntPtr root;
            readonly int pid;
            internal Control(AutomationElement element,IntPtr root,int pid,bool top) {
                this.element=element;this.root=root;this.pid=pid;
                Check(element!=null && ProcessId==pid);
                // Virtual control-view children need not have their own HWND.
                // Root HWND, per-element PID and both ancestry samples remain mandatory.
                int handle=top ? Read<int>(AutomationElement.NativeWindowHandleProperty) : element.Current.NativeWindowHandle;
                if (top) Check(handle!=0 && handle==unchecked((int)root.ToInt64()));
                else if (handle!=0) {
                    var window=new IntPtr(handle);
                    Owned(window,pid);Check(IsChild(root,window));
                }
                // The root is pinned by HWND. Descendants are already filtered by ControlViewWalker.
            }
            T Read<T>(AutomationProperty property) {
                // Do not turn unsupported or missing properties into default values.
                object value=element.GetCurrentPropertyValue(property,true);
                Check(value is T);return (T)value;
            }
#if SURFACE_CHECKBOX
            internal override bool Named(string value) {
                return Read<string>(AutomationElement.NameProperty)==value;
            }
            internal void ConfirmGroup(string value) {
                Check(ProcessId==pid && TypeId==ControlType.Group.Id && Enabled &&
                    !Read<bool>(AutomationElement.IsPasswordProperty) &&
                    !Read<bool>(AutomationElement.IsOffscreenProperty) && Named(value));
            }
            internal TogglePattern Confirm(string label,ToggleState expected) {
                Check(ProcessId==pid && TypeId==ControlType.CheckBox.Id && Enabled &&
                    !Read<bool>(AutomationElement.IsPasswordProperty) &&
                    !Read<bool>(AutomationElement.IsOffscreenProperty) &&
                    Read<string>(AutomationElement.NameProperty)==label);
                var pattern=element.GetCurrentPattern(TogglePattern.Pattern) as TogglePattern;
                Check(pattern!=null && pattern.Current.ToggleState==expected);
                return pattern;
            }
#endif
            internal override int ProcessId { get { return Read<int>(AutomationElement.ProcessIdProperty); } }
            internal override int[] Identity { get { return element.GetRuntimeId(); } }
            internal override bool Password { get {
                object flag=element.GetCurrentPropertyValue(AutomationElement.IsPasswordProperty,true);
                if (flag is bool) return (bool)flag;
                Check(flag==AutomationElement.NotSupported);
                // Some Win32 containers omit IsPassword. Keep only known non-input roles;
                // never publish an ambiguous edit, custom element, or value provider.
                int type=TypeId;
                return ValueAvailable || !(type==ControlType.Window.Id || type==ControlType.Pane.Id ||
                    type==ControlType.Group.Id || type==ControlType.Button.Id || type==ControlType.CheckBox.Id ||
                    type==ControlType.RadioButton.Id || type==ControlType.Text.Id || type==ControlType.TitleBar.Id);
            } }
            internal override int TypeId { get { return Read<ControlType>(AutomationElement.ControlTypeProperty).Id; } }
            internal override bool Enabled { get { return Read<bool>(AutomationElement.IsEnabledProperty); } }
            bool Supports(AutomationPattern pattern) {
                object instance;
                return element.TryGetCurrentPattern(pattern,out instance) && instance!=null;
            }
            internal override bool InvokeAvailable { get { return Supports(InvokePattern.Pattern); } }
            internal override bool ValueAvailable { get { return Supports(ValuePattern.Pattern); } }
            internal override bool ToggleAvailable { get { return Supports(TogglePattern.Pattern); } }
            internal override bool SelectionAvailable { get { return Supports(SelectionPattern.Pattern); } }
            Node Wrap(AutomationElement child) { return child==null ? null : new Control(child,root,pid,false); }
            internal override Node First() { return Wrap(TreeWalker.ControlViewWalker.GetFirstChild(element)); }
            internal override Node Next() { return Wrap(TreeWalker.ControlViewWalker.GetNextSibling(element)); }
        }

        internal sealed class Sample {
            readonly HashSet<string> seen=new HashSet<string>();
            internal readonly List<string> identities=new List<string>();
            internal readonly StringBuilder rows=new StringBuilder();
#if SURFACE_CHECKBOX
            readonly List<bool> container=new List<bool>();
            readonly List<bool> inGroup=new List<bool>();
            internal string groupName,controlName;
            internal Node checkbox,group;
            internal int selected=-1,groupIndex=-1;
#endif
            readonly Action checkpoint;
            internal Sample(Action checkpoint=null) { this.checkpoint=checkpoint ?? delegate {}; }
            int count;
            static int Bit(bool flag) { return flag ? 1 : 0; }
            internal void Visit(Node node,int pid,int parent,int depth) {
                checkpoint();
                Check(node!=null && depth<=MaxDepth && identities.Count<MaxNodes && node.ProcessId==pid);
                int[] id=node.Identity;
                Check(id!=null && id.Length>0 && id.Length<=64);
                string key=String.Join(",",Array.ConvertAll(id,n=>n.ToString(CultureInfo.InvariantCulture)));
                Check(seen.Add(key));
                checkpoint();bool password=node.Password;checkpoint();
                identities.Add(parent.ToString(CultureInfo.InvariantCulture)+(password ? "p" : ":")+key);
                if (password) { Check(depth!=0);return; }
                int index=count++, type=node.TypeId;
                Check(type>=50000 && type<=50040);
                bool enabled=node.Enabled, toggle=node.ToggleAvailable;
#if SURFACE_CHECKBOX
                bool active=enabled && (index==0 ? type==ControlType.Window.Id : container[parent]);
                container.Add(active && (index==0 || type==ControlType.Group.Id || type==ControlType.Pane.Id));
                bool inside=index>0 && inGroup[parent];
                if(groupName!=null && type==ControlType.Group.Id) {
                    inside=active && node.Named(groupName);
                    if(inside) {
                        Check(groupIndex<0);groupIndex=index;group=node;
                    }
                }
                inGroup.Add(inside);
                if(active && index>0 && type==ControlType.CheckBox.Id &&
                   (groupName==null ? toggle : inside && node.Named(controlName))) {
                    Check(toggle && selected<0);selected=index;checkbox=node;
                }
#endif
                // Preorder, zero-based; root parent -1. No provider strings in the wire format.
                rows.AppendFormat(CultureInfo.InvariantCulture,"{0} {1} {2} {3} {4} {5} {6} {7}\n",
                    index,parent,type,Bit(enabled),Bit(node.InvokeAvailable),Bit(node.ValueAvailable),
                    Bit(toggle),Bit(node.SelectionAvailable));
                checkpoint();
                for (Node child=node.First();child!=null;child=child.Next()) {
                    Visit(child,pid,index,depth+1);checkpoint();
                }
                checkpoint();
            }
        }

#if SURFACE_CHECKBOX
        // Synchronous on the runner MTA. Never leave a detached worker able to toggle later.
        internal static void Sequence(Func<ToggleState,Action> confirm,Action settle,Action checkpoint=null) {
            if(checkpoint==null) checkpoint=Deadline(12000);
            foreach(ToggleState state in new[]{ToggleState.Off,ToggleState.On}) {
                confirm(state);settle();
                Action change=confirm(state);
                checkpoint();change();settle();
            }
            confirm(ToggleState.Off);settle();confirm(ToggleState.Off);checkpoint();
        }
        internal static void VerifyCheckbox(IntPtr root,int pid,string digest,int index,string label,Action guard,string groupName=null) {
            Sample pinned=null;
            Action checkpoint=Deadline(12000);
            Sequence(delegate(ToggleState expected) {
                guard();Owned(root,pid);
                var current=new Sample(checkpoint) {groupName=groupName,controlName=label};
                current.Visit(new Control(AutomationElement.FromHandle(root),root,pid,true),pid,-1,0);
                Check(current.checkbox!=null && (groupName==null ? current.selected==index : current.group!=null && index==-1));
                if(pinned==null) {
                    byte[] bytes=Encoding.ASCII.GetBytes("VHU1\n"+current.rows.ToString());
                    using(var hash=System.Security.Cryptography.SHA256.Create())
                        Check(BitConverter.ToString(hash.ComputeHash(bytes)).Replace("-","").ToLowerInvariant()==digest);
                    pinned=current;
                } else {
                    Check(pinned.selected==current.selected && pinned.groupIndex==current.groupIndex);
                    Check(pinned.rows.Equals(current.rows) && pinned.identities.Count==current.identities.Count);
                    for(int i=0;i<pinned.identities.Count;i++) Check(pinned.identities[i]==current.identities[i]);
                }
                if(groupName!=null) ((Control)current.group).ConfirmGroup(groupName);
                var pattern=((Control)current.checkbox).Confirm(label,expected);
                guard();return pattern.Toggle;
            },delegate {checkpoint();System.Threading.Thread.Sleep(120);checkpoint();},checkpoint);
        }
#endif
        static Action Deadline(int ms) {
            var clock=System.Diagnostics.Stopwatch.StartNew();
            return delegate { Check(clock.ElapsedMilliseconds<ms); };
        }
        internal static string Stable(Func<Node> open,int pid,Action checkpoint=null) {
            Check(pid>0);
            // Both observations share one budget. Never publish a truncated prefix.
            if(checkpoint==null) checkpoint=Deadline(5000);
            checkpoint();var a=new Sample(checkpoint);a.Visit(open(),pid,-1,0);
            checkpoint();var b=new Sample(checkpoint);b.Visit(open(),pid,-1,0);
            Check(a.identities.Count==b.identities.Count && a.rows.Equals(b.rows));
            for (int i=0;i<a.identities.Count;i++) Check(a.identities[i]==b.identities[i]);
            checkpoint();return a.rows.ToString();
        }
        // Only accepts our own stable projection. Chrome and descendants of title bars
        // never count as evidence of an accessible application control.
        internal static bool HasClientPattern(string rows) {
            var chrome=new List<bool>();bool found=false;
            foreach (string row in rows.TrimEnd('\n').Split('\n')) {
                string[] fields=row.Split(' ');
                Check(fields.Length==8 && chrome.Count<MaxNodes);
                int index=Int32.Parse(fields[0],CultureInfo.InvariantCulture);
                int parent=Int32.Parse(fields[1],CultureInfo.InvariantCulture);
                int type=Int32.Parse(fields[2],CultureInfo.InvariantCulture);
                Check(index==chrome.Count && (index==0 ? parent==-1 : parent>=0 && parent<index));
                bool border=type==50037 || type==50010 || (index!=0 && chrome[parent]);
                chrome.Add(border);
                if (index>0 && !border && fields[3]=="1")
                    for (int i=4;i<8;i++) if (fields[i]=="1") found=true;
            }
            return found;
        }
        internal static string Describe(IntPtr root,int pid) {
            try {
                string rows=Stable(delegate {
                    Owned(root,pid);
                    return new Control(AutomationElement.FromHandle(root),root,pid,true);
                },pid);
                Owned(root,pid);return rows;
            } catch (Exception) {
                // Provider exceptions can contain private UI text.
                throw new InvalidOperationException("UIA projection not confirmed");
            }
        }
    }
}
