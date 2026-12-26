// Compile into a reviewed Experiment.exe. No process attachment or host input API.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace VmHand.Sdk {
    public sealed partial class NativeSurface : IDisposable {
        delegate bool Visit(IntPtr h,IntPtr context);
        [DllImport("user32.dll",SetLastError=true)] static extern bool EnumDesktopWindows(IntPtr desktop,Visit visit,IntPtr context);
        [DllImport("kernel32.dll")] static extern void SetLastError(uint code);
        [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent,Visit visit,IntPtr context);
        [DllImport("user32.dll")] static extern IntPtr GetParent(IntPtr h);
        [DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr h,int mode);
        [DllImport("user32.dll")] static extern IntPtr GetLastActivePopup(IntPtr h);
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out int pid);
        [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
        [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr h);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder name,int size);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowLong(IntPtr h,int index);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr SendMessageTimeout(IntPtr h,uint message,IntPtr w,IntPtr l,uint flags,uint ms,out IntPtr result);
        [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint tid);
        [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
        [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool GetUserObjectInformation(IntPtr h,int index,StringBuilder name,int size,out int needed);
        [StructLayout(LayoutKind.Sequential)]
        struct Startup {
            public int size;public IntPtr reserved,desktop,title;
            public int x,y,width,height,columns,rows,fill,flags;
            public short show,reservedSize;public IntPtr extra,input,output,error;
        }
        [StructLayout(LayoutKind.Sequential)] struct Child { public IntPtr process,thread;public int pid,tid; }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool CreateProcess(string image,StringBuilder command,
            IntPtr processAttributes,IntPtr threadAttributes,bool inherit,uint flags,IntPtr environment,string folder,ref Startup startup,out Child child);
        [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle,uint ms);
        [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr handle,out int exit);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        static readonly IntPtr Zero=IntPtr.Zero;
        readonly int pid;
        IntPtr process,root;
        string rootClass,rootTitle;
        bool closed;
        static void Check(bool ok) { if (!ok) throw new InvalidOperationException("Native surface not confirmed"); }
        static string Name(IntPtr handle) {
            var buffer=new StringBuilder(80);int needed;
            Check(GetUserObjectInformation(handle,2,buffer,160,out needed));return buffer.ToString();
        }
        public NativeSurface(string file,string expectedHash) {
            Check(Regex.IsMatch(file,@"\A[A-Za-z0-9_][-A-Za-z0-9_.]{0,70}\.exe\z") && Regex.IsMatch(expectedHash,@"\A[0-9a-f]{64}\z"));
            using (var who=WindowsIdentity.GetCurrent()) Check(who.IsAuthenticated && !who.IsSystem && !who.IsAnonymous &&
                !new WindowsPrincipal(who).IsInRole(WindowsBuiltInRole.Administrator));
            string desk=Name(GetThreadDesktop(GetCurrentThreadId())), station=Name(GetProcessWindowStation());
            string folder=Path.GetDirectoryName(typeof(NativeSurface).Assembly.Location);
            string path=Path.Combine(folder,file);
#if SURFACE_FIXTURE
            Check(file=="SurfaceDemo.exe");
#elif SURFACE_INTERACTIVE
            Check(Environment.UserInteractive && desk=="Default" && station=="WinSta0" && VmHand.Vitals.Desktop()=='Y');
#else
            Check(!Environment.UserInteractive && Regex.IsMatch(desk,@"\AVMHand_[a-f0-9]{32}\z") && station==desk+"_Station");
#endif
            Check(!folder.StartsWith(@"\\") && Path.GetFullPath(path)==path && !path.Equals(typeof(NativeSurface).Assembly.Location,StringComparison.OrdinalIgnoreCase));
            for (var d=new DirectoryInfo(folder);d!=null;d=d.Parent) Check((d.Attributes&FileAttributes.ReparsePoint)==0);
            Check((File.GetAttributes(path)&FileAttributes.ReparsePoint)==0);
            using (var pin=File.OpenRead(path)) using (var sha=SHA256.Create()) {
                Check(pin.Length>0 && pin.Length<=16777216 && BitConverter.ToString(sha.ComputeHash(pin)).Replace("-","").ToLowerInvariant()==expectedHash);
                var start=new Startup { size=Marshal.SizeOf(typeof(Startup)),desktop=Marshal.StringToHGlobalUni(station+"\\"+desk) };
                try {
                    Child child;
                    Check(CreateProcess(path,new StringBuilder("\""+path+"\""),Zero,Zero,false,0,Zero,folder,ref start,out child));
                    process=child.process;pid=child.pid;CloseHandle(child.thread);
                } finally { Marshal.FreeHGlobal(start.desktop); }
            }
        }
        bool Owned(IntPtr h) { int owner;return h!=Zero && GetWindowThreadProcessId(h,out owner)!=0 && owner==pid; }
        void Live() {
#if SURFACE_INTERACTIVE
            Check(VmHand.Vitals.Desktop()=='Y');
#endif
            Check(!closed && process!=Zero && WaitForSingleObject(process,0)==258);
        }
        static string Class(IntPtr h) {
            var buf=new StringBuilder(128);int length=GetClassName(h,buf,128);Check(length>0 && length<127);return buf.ToString();
        }
        static bool Shown(IntPtr h) { return (GetWindowLong(h,-16)&0x10000000)!=0; }
        IntPtr Send(IntPtr h,uint msg,int w,IntPtr l) {
            Live();IntPtr result=Zero;
            Check(Owned(h) && SendMessageTimeout(h,msg,(IntPtr)w,l,msg==16 ? 3u : 0x23u,500,out result)!=Zero);
            return result;
        }
        string Text(IntPtr h) {
            IntPtr data=Marshal.AllocHGlobal(1026);
            try {
                int n=(int)Send(h,13,513,data);
                Check(n>=0 && n<512 && (int)Send(h,14,0,Zero)==n);
                return Marshal.PtrToStringUni(data,n);
            } finally { Marshal.FreeHGlobal(data); }
        }
        List<IntPtr> Windows(IntPtr parent) {
            Live();var list=new List<IntPtr>();
            Visit visit=delegate(IntPtr h,IntPtr unused) {
                if (Owned(h) && Shown(h) && (parent==Zero || GetParent(h)==parent)) list.Add(h);
                return list.Count<=128;
            };
            if (parent==Zero) {
                IntPtr desktop=GetThreadDesktop(GetCurrentThreadId());Check(desktop!=Zero);
                SetLastError(0);
                bool enumerated=EnumDesktopWindows(desktop,visit,Zero);
                Check(enumerated || (Marshal.GetLastWin32Error()==0 && list.Count==0));
            } else EnumChildWindows(parent,visit,Zero);
            Check(list.Count<=128);Live();return list;
        }
        void Guard() {
#if REQUIRE_OWNED_STARTUP
            Check(startup.Ready(root,Class(root),RootThread(root),IsWindow(startup.Popup),GetForegroundWindow()==root));
#endif
            var wins=Windows(Zero);
            Check(wins.Count==1);
            Check(wins[0]==root && Class(root)==rootClass && GetWindow(root,4)==Zero);
            Check(IsWindowEnabled(root));
            Check(GetLastActivePopup(root)==root);
            Check(Text(root)==rootTitle);
        }
#if REQUIRE_OWNED_STARTUP
        // Passive, disposable startup contract only. No messages, titles, or UIA on the owned window.
        [DllImport("user32.dll")] static extern bool IsWindow(IntPtr window);
        readonly StartupPair startup=new StartupPair();
        uint RootThread(IntPtr h) {
            Live();int owner;uint thread=GetWindowThreadProcessId(h,out owner);
            Check(thread!=0 && owner==pid && GetWindow(h,4)==Zero);return thread;
        }
        internal sealed class StartupPair {
            IntPtr main,child;
            uint mainThread;
            internal IntPtr Popup { get { return child; } }
            string mainClass,childClass;
            bool ended;
            static int Family(string cls) {
                if(cls.StartsWith("HwndWrapper[",StringComparison.Ordinal)) return 1;
                if(cls.StartsWith("WindowsForms10.Window.",StringComparison.Ordinal)) return 2;
                return 0;
            }
            internal void Observe(IntPtr owner,string name,IntPtr popup,string other,uint thread) {
                Check(thread!=0 && !ended && owner!=Zero && popup!=Zero && owner!=popup && Family(name)!=0 && Family(name)==Family(other));
                if(main!=Zero) Check(main==owner && mainThread==thread && mainClass==name && child==popup && childClass==other);
                main=owner;mainClass=name;mainThread=thread;child=popup;childClass=other;
            }
            internal bool Ready(IntPtr owner,string name,uint thread,bool popupExists,bool active) {
                if(main==Zero) return false;
                Check(main==owner && mainThread==thread && mainClass==name && !popupExists);
                ended=true;return active;
            }
            internal void Missing() { Check(main==Zero); }
        }
#endif
        // Discovery is limited to the launched process. Never publish window identity.
        public void DiscoverWindow(int timeoutMs) {
            Check(root==Zero && timeoutMs>=1 && timeoutMs<=10000);
            var clock=Stopwatch.StartNew();IntPtr candidate=Zero;
            string cls=null,title=null;long since=0;
            do {
                var wins=Windows(Zero);
#if REQUIRE_OWNED_STARTUP
                Check(wins.Count<=2);
                if(wins.Count==2) {
                    var owner=wins[0];var popup=wins[1];
                    if(GetWindow(owner,4)!=Zero) { owner=wins[1];popup=wins[0]; }
                    Check(Owned(owner) && Owned(popup) && GetWindow(owner,4)==Zero && GetWindow(popup,4)==owner);
                    startup.Observe(owner,Class(owner),popup,Class(popup),RootThread(owner));
                    candidate=Zero;Thread.Sleep(80);continue;
                }
                if(wins.Count==0) startup.Missing();
                else if(!startup.Ready(wins[0],Class(wins[0]),RootThread(wins[0]),IsWindow(startup.Popup),GetForegroundWindow()==wins[0])) {
                    candidate=Zero;Thread.Sleep(80);continue;
                }
#else
                Check(wins.Count<=1);
#endif
                if (wins.Count==1 && GetWindow(wins[0],4)==Zero && IsWindowEnabled(wins[0]) &&
                    GetLastActivePopup(wins[0])==wins[0]) {
                    IntPtr h=wins[0];string c=Class(h);
                    Check(c.IndexOf("edit",StringComparison.OrdinalIgnoreCase)<0 && (GetWindowLong(h,-16)&0x40000000)==0);
                    string t=Text(h);
                    if (candidate!=h || cls!=c || title!=t) {
                        candidate=h;cls=c;title=t;since=clock.ElapsedMilliseconds;
                    } else if (clock.ElapsedMilliseconds-since>=600) {
                        root=h;rootClass=cls;rootTitle=title;
                        try {
                            Guard();
#if REQUIRE_OWNED_STARTUP
                            Check(GetForegroundWindow()==root);
#endif
                            Check(clock.ElapsedMilliseconds<timeoutMs);return;
                        }
                        catch { root=Zero;rootClass=null;rootTitle=null;throw; }
                    }
                } else candidate=Zero;
                Thread.Sleep(80);
            } while (clock.ElapsedMilliseconds<timeoutMs);
            throw new TimeoutException();
        }
        public void WaitWindow(string cls,string title,int timeoutMs) {
            Check(root==Zero && cls.Length>0 && title.Length>0 && timeoutMs>=1 && timeoutMs<=10000);
            var clock=Stopwatch.StartNew();
            do {
                var wins=Windows(Zero);
                if (wins.Count>0) {
                    Check(wins.Count==1);root=wins[0];rootClass=cls;rootTitle=title;Guard();return;
                }
                Thread.Sleep(40);
            } while (clock.ElapsedMilliseconds<timeoutMs);
            throw new TimeoutException();
        }
        [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
#if SURFACE_UIA
#if SURFACE_CHECKBOX
        public void VerifyCheckbox(string projection,int index,string label,string groupName=null) {
            var clock=Stopwatch.StartNew();
            Action guard=delegate {
                Guard();Check(GetForegroundWindow()==root && clock.ElapsedMilliseconds<12000);
            };
            guard();UiaProjection.VerifyCheckbox(root,pid,projection,index,label,guard,groupName);guard();
        }
#endif
        [DllImport("user32.dll")] static extern bool SetThreadDesktop(IntPtr desktop);
        // The caller must already have selected this exact window using WaitWindow.
        public string DescribeAutomation() {
            Guard();var window=root;string rows=null;
            IntPtr desk=GetThreadDesktop(GetCurrentThreadId());Check(desk!=Zero);
            Thread worker=new Thread(delegate() {
                try {
                    Check(SetThreadDesktop(desk));
                    rows=UiaProjection.Describe(window,pid);
                }
                catch (Exception) { rows=null; }
            });
            worker.IsBackground=true;
            worker.SetApartmentState(ApartmentState.MTA);
            worker.Start();
            if (!worker.Join(5000)) throw new TimeoutException("UIA provider timeout");
            Guard();Check(window==root && rows!=null);return rows;
        }
#endif
        // Keep identity and native metadata private, including for drift checks.
        struct ControlNode {
            public IntPtr handle;
            public int parent,id,style;
            public string cls,role;
            public bool enabled;
        }
        static string Role(string cls,int style) {
            switch (cls.ToUpperInvariant()) {
                case "BUTTON":
                    switch (style&15) {
                        case 2: case 3: case 5: case 6: return "checkbox";
                        case 4: case 9: return "radio";
                        case 7: return "group";
                        default: return "button";
                    }
                case "STATIC": return (style&31)<=2 ? "label" : "static";
                case "EDIT": return "edit";
                case "COMBOBOX": return "combo";
                case "LISTBOX": return "list";
                case "SYSTREEVIEW32": return "tree";
                case "SYSLISTVIEW32": return "listview";
                case "SYSTABCONTROL32": return "tabs";
                default: return "other";
            }
        }
        void ScanChildren(IntPtr parent,int index,int depth,bool enabled,List<ControlNode> rows,HashSet<IntPtr> seen) {
            // GW_CHILD / GW_HWNDNEXT: pre-order in sibling Z order. Bound even hidden siblings.
            for (var h=GetWindow(parent,5);h!=Zero;h=GetWindow(h,2)) {
                Check(seen.Add(h) && seen.Count<=128 && Owned(h) && GetParent(h)==parent);
                int style=GetWindowLong(h,-16);
                Check((style&0x40000000)!=0); // WS_CHILD
                if ((style&0x10000000)==0) continue;
                Check(depth<=8);
                string cls=Class(h),role=Role(cls,style);
                // Omit the whole password subtree. Also check dynamically masked standard edits.
                if ((style&32)!=0 && cls.IndexOf("edit",StringComparison.OrdinalIgnoreCase)>=0) continue;
                if (role=="edit" && Send(h,0xd2,0,Zero)!=Zero) continue;
                var node=new ControlNode { handle=h,parent=index,id=GetDlgCtrlID(h),style=style,
                    cls=cls,role=role,enabled=enabled && IsWindowEnabled(h) };
                Check(Owned(h) && GetParent(h)==parent && GetWindowLong(h,-16)==style);
                rows.Add(node);
                ScanChildren(h,rows.Count,depth+1,node.enabled,rows,seen);
            }
        }
        List<ControlNode> SampleControls() {
            var rows=new List<ControlNode>();
            ScanChildren(root,0,1,true,rows,new HashSet<IntPtr>());
            Guard();return rows;
        }
        // LF-terminated ASCII: index parent id role enabled duplicate. Root=0, flags=0/1.
        // Duplicate means another reported sibling has this ID, regardless of role or state.
        public string DescribeControls() {
            Guard();var rows=SampleControls();var again=SampleControls();
            Check(rows.Count==again.Count);
            var result=new StringBuilder();
            for (int i=0;i<rows.Count;i++) {
                var node=rows[i];Check(node.Equals(again[i]));
                bool duplicate=rows.Exists(delegate(ControlNode other) {
                    return other.handle!=node.handle && other.parent==node.parent && other.id==node.id;
                });
                result.AppendFormat(System.Globalization.CultureInfo.InvariantCulture,"{0} {1} {2} {3} {4} {5}\n",
                    i+1,node.parent,node.id,node.role,node.enabled ? 1 : 0,duplicate ? 1 : 0);
            }
            return result.ToString();
        }
        // No labels, values or window titles are returned by discovery.
        public int[] ControlIds(string cls) {
            Check(cls=="Static" || cls=="Button" || cls=="Edit" || cls=="ComboBox");Guard();var ids=new List<int>();
            foreach (var h in Windows(root)) if (Class(h)==cls && IsWindowEnabled(h) &&
                !(cls=="Edit" && (GetWindowLong(h,-16)&32)!=0)) ids.Add(GetDlgCtrlID(h));
            Guard();return ids.ToArray();
        }
        IntPtr Find(int id,string cls) {
            Guard();Check(id>0 && id<=65535);IntPtr match=Zero;
            foreach (var h in Windows(root)) if (GetDlgCtrlID(h)==id) { Check(match==Zero);match=h; }
            Check(match!=Zero && Owned(match) && Class(match)==cls && GetParent(match)==root && IsWindowEnabled(match));
            return match;
        }
        int Option(int id,IntPtr h,string label) {
            Check(Find(id,"ComboBox")==h && (GetWindowLong(h,-16)&0x33)==3 && Send(h,0x157,0,Zero)==Zero);
            int count=(int)Send(h,0x146,0,Zero), found;
            Check(count>0 && count<=64);
            // Standard case-insensitive full-string search wraps. A second match is ambiguous.
            // Never copy an item using CB_GETLBTEXT (unbounded destination).
            IntPtr data=Marshal.StringToHGlobalUni(label);
            try {
                found=(int)Send(h,0x158,-1,data);
                Check(found>=0 && found<count && (int)Send(h,0x158,found,data)==found);
            } finally { Marshal.FreeHGlobal(data); }
            Check(found>=0 && Find(id,"ComboBox")==h && (int)Send(h,0x146,0,Zero)==count);
            return found;
        }
        public void Choose(int id,int expectedIndex,string label) {
            Check(!String.IsNullOrEmpty(label) && label.Length<=256 && !Regex.IsMatch(label,@"[\x00-\x1f\x7f]"));
            IntPtr h=Find(id,"ComboBox");int index=Option(id,h,label);
            Check(index==expectedIndex && (int)Send(h,0x147,0,Zero)!=index && Option(id,h,label)==index);
            Check((int)Send(h,0x14e,index,Zero)==index && Option(id,h,label)==index && (int)Send(h,0x147,0,Zero)==index);
            Send(root,0x111,0x10000|id,h);
            Check(Option(id,h,label)==index && (int)Send(h,0x147,0,Zero)==index);
        }
        public string ReadLabel(int id) {
            IntPtr h=Find(id,"Static");Check((GetWindowLong(h,-16)&31)<=2);
            string value=Text(h);Check(Find(id,"Static")==h && Text(h)==value);return value;
        }
        static string VisibleLabel(string raw,int style) {
            if ((style&0x80)!=0) return raw; // SS_NOPREFIX
            var result=new StringBuilder();
            for (int i=0;i<raw.Length;i++) {
                if (raw[i]=='&') { i++;Check(i<raw.Length); }
                result.Append(raw[i]);
            }
            return result.ToString();
        }
        IntPtr LabeledEdit(string label) {
            Guard();IntPtr caption=Zero;
            foreach (var h in Windows(root)) {
                if (Class(h)!="Static" || (GetWindowLong(h,-16)&31)>2) continue;
                if (VisibleLabel(Text(h),GetWindowLong(h,-16))==label) { Check(caption==Zero);caption=h; }
            }
            Check(caption!=Zero && IsWindowEnabled(caption));
            var edit=GetWindow(caption,2); // Immediate next sibling, not the next arbitrary edit.
            Check(Owned(edit) && GetParent(edit)==root && Shown(edit) && Class(edit)=="Edit");
            Check(Find(GetDlgCtrlID(edit),"Edit")==edit && GetWindow(caption,2)==edit);
            Check((GetWindowLong(edit,-16)&0x824)==0 && Send(edit,0xd2,0,Zero)==Zero);
            Guard();return edit;
        }
        IntPtr[] RadioGroup(string caption,string[] options,int selected,IntPtr[] expected) {
            Guard();IntPtr label=Zero;
            foreach(var h in Windows(root)) if(Class(h)=="Static" && (GetWindowLong(h,-16)&31)<=2 &&
                VisibleLabel(Text(h),GetWindowLong(h,-16))==caption) { Check(label==Zero);label=h; }
            Check(label!=Zero && IsWindowEnabled(label));
            var buttons=new IntPtr[options.Length];IntPtr previous=label;
            for(int i=0;i<buttons.Length;i++) {
                var h=GetWindow(previous,2);
                Check(Owned(h) && Shown(h) && Find(GetDlgCtrlID(h),"Button")==h && (expected==null || h==expected[i]));
                int style=GetWindowLong(h,-16);int kind=style&15;
                Check((kind==4 || kind==9) && (style&0xc0)==0 && VisibleLabel(Text(h),0)==options[i] &&
                    Send(h,0xf0,0,Zero)==(IntPtr)(i==selected?1:0));
                buttons[i]=h;previous=h;
            }
            var next=GetWindow(previous,2);
            Check(next==Zero || Role(Class(next),GetWindowLong(next,-16))!="radio");
            Guard();return buttons;
        }
        public void RadioRoundTrip(string caption,string[] options,int original,int trial) {
            Check(options.Length>=2 && options.Length<=8 && original>=0 && trial>=0 && original!=trial &&
                  original<options.Length && trial<options.Length && new HashSet<string>(options).Count==options.Length);
            var controls=RadioGroup(caption,options,original,null);
            foreach(int index in new[]{trial,original}) {
                RadioGroup(caption,options,index==trial?original:trial,controls);
                Send(controls[index],0xf5,0,Zero);Thread.Sleep(150);
                RadioGroup(caption,options,index,controls);
            }
        }
        public void ProbeField(string label,string sample) {
            Check(!String.IsNullOrWhiteSpace(label) && label.Length<=100 &&
                Regex.IsMatch(sample,@"\AVMHand-[A-Za-z0-9]{1,24}\z"));
            IntPtr edit=LabeledEdit(label);int id=GetDlgCtrlID(edit);
            Check(LabeledEdit(label)==edit);
            FillVerified(id,sample,edit);
            Thread.Sleep(200);
            Check(LabeledEdit(label)==edit && Text(edit)==sample);
        }
        public void RoundTripField(string label,string sample,string projection) {
#if !SURFACE_INTERACTIVE
            throw new InvalidOperationException();
#else
            Check(!String.IsNullOrWhiteSpace(label) && label.Length<=100 && label.Trim()==label &&
                  Regex.IsMatch(sample,@"\AVMHand-[a-f0-9]{12}\z") && sample=="VMHand-"+projection.Substring(0,12));
            var clock=Stopwatch.StartNew();
            var pinned=SampleControls();
            IntPtr edit=LabeledEdit(label);
            int i=pinned.FindIndex(n=>n.handle==edit);
            Check(i>0 && pinned[i-1].parent==0 && pinned[i-1].role=="label" && pinned[i-1].enabled &&
                  pinned[i].parent==0 && pinned[i].role=="edit" && pinned[i].enabled);
            IntPtr caption=pinned[i-1].handle;
            Action<string> confirm=delegate(string expected) {
                Guard();Check(GetForegroundWindow()==root);
                var current=SampleControls();Check(current.Count==pinned.Count);
                for(int j=0;j<current.Count;j++) Check(current[j].Equals(pinned[j]));
                using(var hash=System.Security.Cryptography.SHA256.Create()) {
                    var digest=hash.ComputeHash(Encoding.ASCII.GetBytes("VHC1\n"+DescribeControls()));
                    Check(BitConverter.ToString(digest).Replace("-","").ToLowerInvariant()==projection);
                }
                Check(LabeledEdit(label)==edit && GetWindow(caption,2)==edit &&
                      VisibleLabel(Text(caption),GetWindowLong(caption,-16))==label &&
                      (GetWindowLong(edit,-16)&0x824)==0 && Send(edit,0xd2,0,Zero)==Zero &&
                      (int)Send(edit,14,0,Zero)==expected.Length && (expected.Length==0 || Text(edit)==expected));
                Guard();Check(GetForegroundWindow()==root && clock.ElapsedMilliseconds<12000);
            };
            string prior="";
            foreach(string next in new[]{sample,""}) {
                confirm(prior);Thread.Sleep(100);confirm(prior);
                IntPtr data=Marshal.StringToHGlobalUni(next);
                try { Check(Send(edit,12,0,data)!=Zero); } finally { Marshal.FreeHGlobal(data); }
                Thread.Sleep(150);prior=next;
            }
            confirm("");Thread.Sleep(100);confirm("");
#endif
        }
        public void FillEmpty(int id,string value) { FillVerified(id,value,Zero); }
        void FillVerified(int id,string value,IntPtr required) {
            Check(value.Length>0 && value.Length<=256 && !Regex.IsMatch(value,@"[\x00-\x1f\x7f]"));
            var h=Find(id,"Edit");Check(required==Zero || required==h);
            for (int pass=0;pass<2;pass++) Check(Find(id,"Edit")==h && (GetWindowLong(h,-16)&0x820)==0 &&
                Send(h,0xd2,0,Zero)==Zero && Text(h)=="");
            IntPtr data=Marshal.StringToHGlobalUni(value);
            try { Check(Send(h,12,0,data)!=Zero); } finally { Marshal.FreeHGlobal(data); }
            Check(Find(id,"Edit")==h && (GetWindowLong(h,-16)&0x820)==0 && Text(h)==value);
        }
        IntPtr Button(int id,string label,bool checkbox) {
            var h=Find(id,"Button");int kind=GetWindowLong(h,-16)&15;
            Check(label.Length>0 && (checkbox ? kind==3 : kind==0 || kind==1) && Text(h)==label);return h;
        }
        public void Select(int id,string label) {
            var h=Button(id,label,true);Check(Send(h,0xf0,0,Zero)==Zero && Button(id,label,true)==h);
            Send(h,0xf5,0,Zero);Check(Button(id,label,true)==h && Send(h,0xf0,0,Zero)==(IntPtr)1);
        }
        public void Invoke(int id,string label) {
            var h=Button(id,label,false);Check(Button(id,label,false)==h);Send(h,0xf5,0,Zero);
        }
        public void WaitLabel(int id,string expected,int timeoutMs) {
            Check(timeoutMs>0 && timeoutMs<=10000);var clock=Stopwatch.StartNew();
            do { if (ReadLabel(id)==expected) return;Thread.Sleep(40); } while (clock.ElapsedMilliseconds<timeoutMs);
            throw new TimeoutException();
        }
        public void CloseAndVerify() {
            Guard();Send(root,16,0,Zero);closed=true;
            int result;Check(WaitForSingleObject(process,5000)==0 && GetExitCodeProcess(process,out result) && result==0);
        }
        public void Dispose() { if (process!=Zero) { CloseHandle(process);process=Zero; } }
    }
}
