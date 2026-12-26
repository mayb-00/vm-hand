using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace VmHand.Operator {
    internal static class Entry {
        static int Enroll(Workstation api,LocalStore store,string target) {
            LocalStore.Check(!store.Exists());
            var box=new PasswordBox { MaxLength=256, Height=36, FontSize=18, Padding=new Thickness(6), Margin=new Thickness(0,6,0,14) };
            var main=new Window { Title="VM Hand · 本机授权", Width=550, SizeToContent=SizeToContent.Height,
                WindowStartupLocation=WindowStartupLocation.CenterScreen, ResizeMode=ResizeMode.NoResize,
                FontFamily=new FontFamily("Microsoft YaHei UI"), FontSize=14, Background=Brushes.White };
            var panel=new StackPanel { Margin=new Thickness(24) };
            main.Content=panel;
            panel.Children.Add(new TextBlock { Text="VMware 虚拟机加密密码", FontSize=21, FontWeight=FontWeights.SemiBold });
            panel.Children.Add(new TextBlock { Text=target, TextWrapping=TextWrapping.Wrap, Margin=new Thickness(0,8,0,12) });
            panel.Children.Add(new TextBlock { Text="仅输入这台虚拟机的 VMware 加密密码。\n请勿填写微软邮箱密码、Windows 登录密码或 PIN。", TextWrapping=TextWrapping.Wrap });
            panel.Children.Add(box);
            var hint=new TextBlock { Text="仅验证一次电源状态。成功后使用当前 Windows 用户的 DPAPI 加密保存，供此虚拟机后续只读查询。可通过本机工具撤销。", TextWrapping=TextWrapping.Wrap };
            panel.Children.Add(hint);
            var row=new StackPanel { Orientation=Orientation.Horizontal, HorizontalAlignment=HorizontalAlignment.Right, Margin=new Thickness(0,20,0,0) };
            var exit=new Button { Content="取消", IsCancel=true, Width=88, Height=34 };
            var save=new Button { Content="验证并加密保存", Width=148, Height=34, Margin=new Thickness(10,0,0,0) };
            row.Children.Add(exit); row.Children.Add(save); panel.Children.Add(row);
            int result=10;
            var timer=new DispatcherTimer { Interval=TimeSpan.FromMinutes(10) };
            timer.Tick+=delegate { main.Close(); };
            main.ContentRendered+=delegate { box.Focus(); timer.Start(); };
            save.Click+=delegate {
                if (!save.IsEnabled) return;
                timer.Stop(); save.IsEnabled=false; box.IsEnabled=false; exit.Content="关闭";
                byte[] secret=null;
                try {
                    result=11;
                    using (var secure=box.SecurePassword) { box.Clear(); secret=LocalStore.Encode(secure); }
                    api.Power(secret);
                    result=12;
                    store.Save(secret);
                    result=0;
                    hint.Text="已验证电源状态并加密保存，已回读核对。可以关闭此窗口。";
                } catch {
                    hint.Text=result==12 ? "保存或回读未确认，请关闭窗口，不要重复提交。" : "没有完成电源状态验证，未保存密码。请关闭窗口。";
                } finally {
                    if (secret!=null) Array.Clear(secret,0,secret.Length);
                    box.Clear(); timer.Interval=TimeSpan.FromSeconds(15); timer.Start();
                }
            };
            main.Closed+=delegate { box.Clear(); timer.Stop(); };
            main.ShowDialog(); return result;
        }
        [STAThread] static int Main(string[] args) {
            try {
                if (args.Length!=5 && args.Length!=6) return 2;
                string verb=args[0],path=args[1],root=args[2];
                bool ticket=args.Length==6;
                if (ticket) Permit.Consume(root,path,verb,args[5],System.Reflection.Assembly.GetExecutingAssembly().Location,args[4]);
                if (ticket && (verb=="tools-ready" || verb=="soft-shutdown")) {
                    using (var api=new Workstation(args[3],args[4],path)) {
                        byte[] key=new LocalStore(root,path,false).Read();
                        try {
                            int power=api.Soft(key,verb=="soft-shutdown");
                            if (verb=="tools-ready" && (power & ~64)!=8) return 0x56500000 | (power & 65535);
                        }
                        finally { Array.Clear(key,0,key.Length); }
                    }
                    return verb=="tools-ready" ? 43 : 44;
                }
                if (ticket && verb.StartsWith("cold-",StringComparison.Ordinal)) {
                    var fields=verb.Split(':');
                    using (var api=new Workstation(args[3],args[4],path)) {
                        byte[] key=new LocalStore(root,path,false).Read();
                        try {
                            if (fields[0]=="cold-restore") {
                                api.RestoreChild(key,fields[1],fields[2],fields[3]);
                                return 46;
                            }
                            api.Cold(key,fields[0],args[5],fields[1]);
                        }
                        finally { Array.Clear(key,0,key.Length); }
                    }
                    return fields[0]=="cold-start" ? 45 : fields[0]=="cold-create" ? 42 : 41;
                }
                if (ticket && verb=="guest-desktop-check") {
                    byte[] key=null,pair=null;
                    try {
                        using (var api=new Workstation(args[3],args[4],path)) {
                            key=new LocalStore(root,path,false).Read();
                            pair=new LocalStore(root,path,false,true).Read();
                            return api.CheckGuest(key,pair,program:true);
                        }
                    } catch (Workstation.JobFailure failure) { return 0x56500000 | failure.Code; }
                    finally {
                        if (key!=null) Array.Clear(key,0,key.Length);
                        if (pair!=null) Array.Clear(pair,0,pair.Length);
                    }
                }
                if (verb=="guest-enroll") return GuestEntry.Show(path,root,args[3],args[4]);
                if (verb=="forget" || verb=="guest-forget") {
                    bool local=verb=="guest-forget";
                    var old=new LocalStore(root,path,false,local);
                    string prompt=local ? "删除保存的来宾账户和密码？不会更改 Windows 账户。" : "删除本机保存的 VMware 凭据？不会更改虚拟机密码。";
                    if (MessageBox.Show(prompt+"\n"+path,"VM Hand · 撤销",
                        MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes) return 10;
                    old.Forget(); return 0;
                }
                bool window=verb=="guest-window";
                bool form=verb=="guest-form";
                bool workspace=ticket && Workspace.Valid(verb,args[5]);
                bool inventory=ticket && verb=="guest-inventory";
                bool session=ticket && verb=="guest-session";
                bool batchTest=ticket && verb=="guest-batch-test";
                if (verb=="guest-transfer" || verb=="guest-trial" || window || form || workspace || inventory || session || batchTest) {
                    bool program=verb=="guest-trial" || window || form;
                    string question=program ? "仅本次使用两份凭据，连接已登录的交互环境并运行一次内置测试？\n必须使用现有交互环境，失败时不改用服务会话。\n"+
                        "通过 VMware Tools 发送固定的 VM Hand 测试程序，回读校验后运行。普通权限下验证 4096 字节临时文件，并返回交互环境、输入桌面与网络可用标志。不会解锁桌面、安装软件或访问外网。完成后复核并删除测试程序，退出 API 会话。失败可能留下临时文件。" :
                        "仅本次使用此虚拟机的两份凭据，验证 VMware Tools 文件往返？\n"+
                        "登录一次，在来宾 Windows 临时目录新建 4096 字节随机文件，回收核验后仅删除本次文件并退出 API 会话。失败可能留下临时文件。不会启动程序或解锁桌面。";
                    if (window) question+="\n\n另在来宾运行约 16 分钟的 COM1 只读计时检查。期间仅请求来宾防空闲睡眠，返回计时、桌面和网络标志；不改变电源计划。请勿同时使用串口。";
                    if (form) question=question.Replace("与网络可用标志","标志")+
                        "\n另在来宾独立的非输入桌面，操作自建测试窗的复选框和执行按钮，核验文件测试结果后关闭。不会操作其他程序。";
                    var confirmation=System.Diagnostics.Stopwatch.StartNew();
                    if (!ticket && MessageBox.Show(question+"\n请在 60 秒内确认。\n"+path,window ? "VM Hand · 一次双端计时验证" : program ? "VM Hand · 交互环境验证" : "VM Hand · 一次文件验证",
                        MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes) return 10;
                    if (confirmation.ElapsedMilliseconds>=60000) return 10;
                    int outcome;
                    var machine=new LocalStore(root,path,false);
                    var account=new LocalStore(root,path,false,true);
                    LocalStore.Check(machine.Exists() && account.Exists());
                    string folder=Path.Combine(root,"trial-"+Guid.NewGuid().ToString("N"));
                    Directory.CreateDirectory(folder);
                    byte[] key=null,pair=null;
                    try {
                        using (var api=new Workstation(args[3],args[4],path)) {
                            key=machine.Read(); pair=account.Read();
                            outcome=api.CheckGuest(key,pair,folder,program,window,form,workspace ? verb : null,inventory,session,batchTest);
                        }
                    } finally {
                        if (key!=null) Array.Clear(key,0,key.Length);
                        if (pair!=null) Array.Clear(pair,0,pair.Length);
                    }
                    Directory.Delete(folder,false); return program || workspace || inventory || session || batchTest ? outcome : 31;
                }
                if (verb!="enroll" && verb!="power" && verb!="host-check" && verb!="facts") return 2;
                if (verb=="facts" && MessageBox.Show("仅本次使用已保存的 VMware 凭据，读取电源、Tools 状态与快照总数？\n不会读取名称、登录来宾或改变快照。\n"+path,
                    "VM Hand · 一次只读核验",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes) return 10;
                using (var api = new Workstation(args[3],args[4],path)) {
                    if (verb=="host-check") return 0;
                    var store=new LocalStore(root,path,verb=="enroll");
                    if (verb=="enroll") return Enroll(api,store,path);
                    byte[] clear=store.Read();
                    try {
                        if (verb=="facts") return api.Query(clear,true);
                        int power=api.Power(clear);
                        if ((power&8)!=0) return 21;
                        if ((power&2)!=0) return 22;
                        if ((power&32)!=0) return 23;
                        return 24;
                    } finally { Array.Clear(clear,0,clear.Length); }
                }
            } catch { return 3; }
        }
    }
}
