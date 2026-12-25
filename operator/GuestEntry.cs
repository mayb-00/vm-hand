using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace VmHand.Operator {
    internal static class GuestEntry {
        // Only the local broker writes a single bounded, base64-encoded account label.
        // No password on the serial link, standard input, command line, or public API.
        internal static string Receive(Stream input) {
            var wire=new StringBuilder();
            for (;;) {
                int b=input.ReadByte();
                if (b==10) break;
                LocalStore.Check(b>=33 && b<=126 && wire.Length<160);
                wire.Append((char)b);
            }
            var data=Convert.FromBase64String(wire.ToString());
            try {
                LocalStore.Check(Convert.ToBase64String(data)==wire.ToString());
                string name=new UTF8Encoding(false,true).GetString(data);
                LocalStore.Check(Regex.IsMatch(name,@"\A[A-Za-z0-9_-]{1,15}\\[\p{L}\p{M}\p{Nd}_. -]{1,20}\z"));
                return name;
            } finally { Array.Clear(data,0,data.Length); }
        }
        internal static int Show(string path,string root,string dll,string hash) {
            var vm=new LocalStore(root,path,false);
            var guest=new LocalStore(root,path,false,true);
            LocalStore.Check(vm.Exists() && !guest.Exists());
            string account=null;
            var main=new Window { Title="VM Hand · 来宾账户登记", Width=560, SizeToContent=SizeToContent.Height,
                WindowStartupLocation=WindowStartupLocation.CenterScreen, ResizeMode=ResizeMode.NoResize,
                FontFamily=new FontFamily("Microsoft YaHei UI"), FontSize=14, Background=Brushes.White };
            var panel=new StackPanel { Margin=new Thickness(24) };
            main.Content=panel;
            panel.Children.Add(new TextBlock { Text="Windows 本地账户", FontSize=21, FontWeight=FontWeights.SemiBold });
            panel.Children.Add(new TextBlock { Text=path, TextWrapping=TextWrapping.Wrap, Margin=new Thickness(0,8,0,14) });
            var label=new TextBlock { Text="等待来宾光盘 PANEL.EXE 的 U 模式…", FontWeight=FontWeights.SemiBold,TextWrapping=TextWrapping.Wrap };
            panel.Children.Add(label);
            panel.Children.Add(new TextBlock { Text="来宾 Windows 登录密码（不是 VMware 密码或 PIN）", Margin=new Thickness(0,14,0,0) });
            var box=new PasswordBox { IsEnabled=false,MaxLength=256, Height=36, FontSize=18, Padding=new Thickness(6), Margin=new Thickness(0,6,0,12) };
            panel.Children.Add(box);
            var hint=new TextBlock { Text="请先在虚拟机中登录并按 U。确认自动填入的账户后，在此输入密码。\n仅本次使用已保存的 VMware 凭据，通过 Tools 验证一次并退出 API 会话。验证成功后，用户名和密码将单独以 Windows DPAPI 加密保存。不会注销桌面或开启自动登录。", TextWrapping=TextWrapping.Wrap };
            panel.Children.Add(hint);
            var row=new StackPanel { Orientation=Orientation.Horizontal, HorizontalAlignment=HorizontalAlignment.Right, Margin=new Thickness(0,20,0,0) };
            var exit=new Button { Content="取消", IsCancel=true, Width=88, Height=34 };
            var save=new Button { Content="验证并加密保存", IsEnabled=false,Width=148, Height=34, Margin=new Thickness(10,0,0,0) };
            row.Children.Add(exit); row.Children.Add(save); panel.Children.Add(row);
            int result=10;
            var timer=new DispatcherTimer { Interval=TimeSpan.FromMinutes(15) };
            timer.Tick+=delegate { main.Close(); };
            var reader=new Thread(delegate() {
                string received=null;
                try { received=Receive(Console.OpenStandardInput()); } catch { }
                try { main.Dispatcher.BeginInvoke(new Action(delegate {
                    if (!main.IsVisible) return;
                    if (received==null) { label.Text="未收到有效的本地账户名，请关闭窗口。";return; }
                    account=received; label.Text="已读取："+account;box.IsEnabled=save.IsEnabled=true;
                    main.Activate();box.Focus();
                })); } catch { }
            });
            reader.IsBackground=true;
            main.Loaded+=delegate { timer.Start(); reader.Start(); };
            save.Click+=delegate {
                if (!save.IsEnabled || account==null) return;
                timer.Stop(); save.IsEnabled=false; box.IsEnabled=false; exit.Content="关闭";
                byte[] password=null,pair=null,key=null;
                try {
                    result=11;
                    using (var secure=box.SecurePassword) { box.Clear(); password=LocalStore.Encode(secure); }
                    int size=Encoding.UTF8.GetByteCount(account);pair=new byte[size+1+password.Length];
                    Encoding.UTF8.GetBytes(account,0,account.Length,pair,0);pair[size]=10;
                    Buffer.BlockCopy(password,0,pair,size+1,password.Length);Array.Clear(password,0,password.Length);
                    LocalStore.Check(!guest.Exists());
                    using (var api=new Workstation(dll,hash,path)) {
                        key=vm.Read(); api.CheckGuest(key,pair);
                    }
                    result=12;guest.Save(pair);result=0;
                    hint.Text="验证成功，已加密保存并回读。可以关闭此窗口。";
                } catch {
                    hint.Text=result==12 ? "保存或回读未确认，请关闭窗口，不要重复提交。" : "来宾认证未确认，未保存。请关闭窗口，不要重复提交。";
                } finally {
                    foreach (var bytes in new byte[][] { password,pair,key }) if (bytes!=null) Array.Clear(bytes,0,bytes.Length);
                    box.Clear();timer.Interval=TimeSpan.FromSeconds(25);timer.Start();
                }
            };
            main.Closed+=delegate { box.Clear();timer.Stop(); };
            main.ShowDialog();return result;
        }
    }
}
