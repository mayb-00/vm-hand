"""Real GDI+ memory buffers and visual comparison, never a desktop or window."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FAKE = r'''
        static readonly IntPtr Zero=IntPtr.Zero;
        static readonly IntPtr root=(IntPtr)42;
        static void Check(bool ok) { if(!ok) throw new InvalidOperationException(); }
        static string sample;
        static int calls,context;
        static IntPtr SetThreadDpiAwarenessContext(IntPtr newContext) {
            if(sample=="entry" || (sample=="restore" && newContext==(IntPtr)19))return Zero;
            int old=context;context=newContext.ToInt32();return (IntPtr)old;
        }
        Bounds Frame() {
            Check(context==-4);
            return new Bounds{x=sample=="moved" && calls==1 ? 2 : 1,y=2,width=384,height=224,dpi=96};
        }
        static bool PrintWindow(IntPtr handle,IntPtr dc,uint flags) {
            Check(handle==root && flags==1 && ++calls<=2);
            if(sample=="failure")return false;
            using(var g=Graphics.FromHdc(dc)) {
                if(sample=="sparse") {
                    g.FillRectangle(Brushes.White,0,0,384,224);
                    for(int x=0;x<384;x+=16)g.FillRectangle(Brushes.Black,x,0,1,224);
                    return true;
                }
                int red=sample=="subbin" && calls==2 ? 66 : 65;
                if(sample=="redbit" && calls==2)red=64;
                int green=sample=="greenbit" && calls==2 ? 64 : 65;
                int blue=sample=="bluebit" && calls==2 ? 64 : 65;
                using(var left=new SolidBrush(Color.FromArgb(red,green,blue)))g.FillRectangle(left,0,0,192,224);
                using(var right=new SolidBrush(Color.FromArgb(192,192,192))) {
                    g.FillRectangle(right,192,0,192,223);
                    g.FillRectangle(right,192,223,sample=="hole"?191:192,1);
                }
                if(sample=="corner" && calls==2)g.FillRectangle(Brushes.Black,0,0,1,1);
            }
            return true;
        }
        static int Main() {
            string row=new string('4',12)+new string('c',12)+"\n";
            string expected="VHV1 384 224 96\n"+String.Concat(System.Linq.Enumerable.Repeat(row,16));
            foreach(string name in new[]{"stable","subbin","redbit","greenbit","bluebit","corner","hole","sparse","entry","failure","moved","restore"}) {
                context=19;sample=name;calls=0;
                var window=new NativeSurface();string grid=null;
                try { grid=window.PublicGrid(); if(name!="stable")return 13; }
                catch(InvalidOperationException) {
                    string wanted=name=="entry"?"dpi":name=="failure"?"render":name=="sparse"?"uniform":
                                  name=="moved" ? "geometry" : name=="restore" ? "dpi" : "unstable";
                    if(window.RenderBoundary!=wanted) return 10;
                }
                if(context!=(name=="restore"?-4:19) || calls!=(name=="entry"?0:name=="failure" || name=="moved"?1:2))return 11;
                if(grid!=(name=="stable"?expected:null))return 12;
                Console.WriteLine(name);
            }
            return 0;
        }
'''


@unittest.skipUnless(os.name == 'nt', 'Windows GDI+ memory DC')
class RenderAlgorithm(unittest.TestCase):
    def test_two_memory_draws(self):
        compiler = Path(os.environ['SystemRoot']) / 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        source = (ROOT / 'guest/PublicRender.cs').read_text(encoding='utf8')
        # No user32 imports remain. Keep the production Bounds, Render and PublicGrid methods.
        text = (source[:source.index('[StructLayout')] + FAKE +
                source[source.index('struct Bounds'):source.index('Bounds Frame()')] +
                source[source.index('void Stable('):])
        self.assertNotIn('DllImport', text)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'Render.cs').write_text(text, encoding='utf8')
            subprocess.run([compiler, '/nologo', '/warnaserror+', '/platform:x64',
                            '/define:SURFACE_VISUAL;SURFACE_INTERACTIVE', '/r:System.Drawing.dll',
                            'Render.cs'], cwd=root, timeout=30, check=True)
            proc = subprocess.run([root / 'Render.exe'], cwd=root, capture_output=True, timeout=15)
            self.assertEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
            self.assertEqual(proc.stdout.split(), b'stable subbin redbit greenbit bluebit corner hole sparse entry failure moved restore'.split())
