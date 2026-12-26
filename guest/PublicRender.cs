// Only for reviewed public, disposable, custom-painted single-window targets.
#if !SURFACE_VISUAL || !SURFACE_INTERACTIVE || SURFACE_UIA || SURFACE_CHECKBOX || REQUIRE_OWNED_STARTUP
#error Public rendering is a standalone disposable survey
#endif
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace VmHand.Sdk {
    public sealed partial class NativeSurface {
        [StructLayout(LayoutKind.Sequential)] struct Box { internal int left,top,right,bottom; }
        [StructLayout(LayoutKind.Sequential)] struct Origin { internal int x,y; }
        [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr h,out Box rect);
        [DllImport("user32.dll")] static extern bool ClientToScreen(IntPtr h,ref Origin origin);
        [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h,out Box rect);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
        [DllImport("user32.dll")] static extern bool IsIconic(IntPtr h);
        [DllImport("user32.dll")] static extern uint GetDpiForWindow(IntPtr h);
        [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
        [DllImport("user32.dll")] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
        [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr h,IntPtr dc,uint flags);

        struct Bounds { internal int x,y,width,height; internal uint dpi; }
        Bounds Frame() {
            Guard();Check(GetForegroundWindow()==root && IsWindowVisible(root) && !IsIconic(root));
            Check(GetWindow(root,5)==Zero); // no child HWND, even hidden
            Box r;Origin p=new Origin();
            Check(GetClientRect(root,out r) && r.left==0 && r.top==0 && ClientToScreen(root,ref p));
            Check(r.right>=48 && r.right<=1600 && r.bottom>=32 && r.bottom<=1000);
            long right=(long)p.x+r.right,bottom=(long)p.y+r.bottom;
            Check(p.x>=0 && p.y>=0 && right<=GetSystemMetrics(0) && bottom<=GetSystemMetrics(1));
            int count=0;
            for(IntPtr h=GetWindow(root,3);h!=Zero;h=GetWindow(h,3)) {
                Check(++count<=256);
                if(!IsWindowVisible(h) || IsIconic(h)) continue;
                Box other;Check(GetWindowRect(h,out other));
                Check(other.right<=p.x || other.left>=right || other.bottom<=p.y || other.top>=bottom);
            }
            uint dpi=GetDpiForWindow(root);Check(dpi>=96 && dpi<=384 && Owned(root) && GetForegroundWindow()==root);
            return new Bounds{x=p.x,y=p.y,width=r.right,height=r.bottom,dpi=dpi};
        }
        string Render(Bounds frame,Color background) {
            using(var bitmap=new Bitmap(frame.width,frame.height,PixelFormat.Format32bppRgb)) {
                using(var graphics=Graphics.FromImage(bitmap)) {
                    graphics.Clear(background);
                    IntPtr dc=graphics.GetHdc();
                    try {
                        Check(frame.Equals(Frame()));
                        Check(PrintWindow(root,dc,1)); // PW_CLIENTONLY. Never fall back to desktop pixels.
                    } finally { graphics.ReleaseHdc(dc); }
                }
                Check(frame.Equals(Frame()));
                var grid=new StringBuilder();
                for(int y=0;y<16;y++) {
                    for(int x=0;x<24;x++) {
                        Color c=bitmap.GetPixel((2*x+1)*frame.width/48,(2*y+1)*frame.height/32);
                        grid.Append("0123456789abcdef"[(77*c.R+150*c.G+29*c.B)>>12]);
                    }
                    grid.Append('\n');
                }
                return grid.ToString();
            }
        }
        internal string PublicGrid() {
            IntPtr prior=SetThreadDpiAwarenessContext((IntPtr)(-4));Check(prior!=Zero);
            try {
                Bounds frame=Frame();string grid=Render(frame,Color.Black);
                Thread.Sleep(180);
                Check(grid==Render(frame,Color.White) && grid.TrimEnd('\n').Replace("\n","").Trim(grid[0]).Length>0);
                return String.Format(CultureInfo.InvariantCulture,"VHV1 {0} {1} {2}\n{3}",frame.width,frame.height,frame.dpi,grid);
            } finally { Check(SetThreadDpiAwarenessContext(prior)!=Zero); }
        }
    }
}
