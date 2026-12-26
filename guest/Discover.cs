using System;
using System.IO;
using System.Text;
using VmHand.Sdk;

// Read-only structural survey of one approved, safely closable, fresh GUI.
internal static class Discover {
    internal static int Main() {
        try {
            using (var window=new NativeSurface("Target.exe",File.ReadAllText("approved.sha256"))) {
                window.DiscoverWindow(9000);
                string tree;
                try {
#if SURFACE_UIA
                    tree="VHU1\n"+window.DescribeAutomation(); // Stable samples twice on one MTA.
#else
                    tree=window.DescribeControls();
                    if (tree.Length==0 || tree!=window.DescribeControls()) return 4;
                    tree="VHC1\n"+tree;
#endif
                } finally { window.CloseAndVerify(); }
                using (var output=new FileStream("report.bin",FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                    byte[] bytes=Encoding.ASCII.GetBytes(tree);
                    output.Write(bytes,0,bytes.Length);
                }
                return 0;
            }
        } catch { return 7; }
    }
}
