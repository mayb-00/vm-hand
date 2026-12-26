"""Optional operator-side console bootstrap for an approved interactive invitation."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import os
import runpy
import time
import tomllib

from vmhand.desktop import Desktop
from vmhand.engine import Engine
from vmhand.panel import verify_config
from vmhand.policy import checked_path, digest, require
from vmhand.setup import verify_publisher
from vmhand.viewport import console, discover
from vmhand.workstation import parse_list


class Dedicated:
    def __init__(self, cycle, path, approved):
        require(cycle.interactive and cycle.experiment, 'interactive_required')
        self.cycle=cycle
        self.path=checked_path(str(path))
        with self.path.open('rb') as f:
            raw=f.read(4097)
        require(len(raw)<=4096 and sha256(raw).hexdigest()==approved,'console_profile_changed')
        self.approved=approved
        spec=tomllib.loads(raw.decode('utf-8-sig'))
        require(set(spec)=={'vm','layout','width','height','helper','helper_sha256','cli_sha256',
                            'empty','empty_sha256','masked','masked_sha256','clock','clock_sha256'},'invalid_console_profile')
        require(spec['vm']==cycle.vm and spec['layout']=='en-US' and all(type(spec[k]) is int and 480<=spec[k]<=8192
                for k in ('width','height')) and spec['width']*spec['height']<=16777216,'invalid_console_profile')
        self.size=spec['width'],spec['height']
        self.helper=checked_path(spec['helper'])
        self.cli=checked_path(str(cycle.engine.policy.root/'vmcli.exe'))
        self.hashes=spec['helper_sha256'],spec['cli_sha256']
        require(self.helper.name=='VMHand.Mks.exe' and self.hashes==(digest(self.helper),digest(self.cli)),'binary_changed')
        verify_publisher(self.cli)
        from PIL import Image,ImageGrab
        from io import BytesIO
        self.templates={}
        for k in ('empty','masked','clock'):
            with checked_path(spec[k]).open('rb') as f:
                data=f.read(262145)
            require(len(data)<=262144 and sha256(data).hexdigest()==spec[k+'_sha256'],'console_reference_changed')
            with Image.open(BytesIO(data),formats=['PNG']) as image:
                require(image.size==((300,round(300*self.size[1]/self.size[0])) if k=='clock' else (350,61)),
                        'console_reference_size')
                self.templates[k]=image.convert('RGB')
        self.sign=runpy.run_path(str(Path(__file__).with_name('signin.py')))
        self.check(self.templates['empty'],0)
        self.check(self.templates['masked'],1)

    def check(self,img,n):
        self.sign['verify_field'](img,self.templates['empty'],self.templates['masked'],n)

    def preview(self):
        c=self.cycle
        require(digest(self.path)==self.approved and self.hashes==(digest(self.helper),digest(self.cli)), 'console_profile_changed')
        for suffix in ('-seat','-logon','-signin'):
            key=c.key+suffix
            journal,_=c.engine.paths(c.vm,key)
            ticket=c.target.broker.vault/('permit-'+key)
            require(not any(os.path.lexists(f) for f in (journal,journal.with_suffix('.display'),
                    journal.with_suffix('.recovery'),ticket,ticket.with_suffix('.spent'))),'not_fresh')

    def __call__(self,issue):
        from PIL import ImageGrab,ImageChops,ImageFilter,ImageStat
        from vmhand.panel import bind
        import ctypes as ct
        self.preview()
        c=self.cycle;e=c.engine;v=c.target
        for action,suffix in [('tools_session','-seat'),('tools_inventory','-logon')]:
            key=c.key+suffix
            c.guard('running');issue(e,c.vm,action,key)
            ticket=v.broker.vault/('permit-'+key)
            try:
                c.guard('running')
                r=e.call('apply',vm=c.vm,action=action,request_id=key)
            finally:
                if ticket.exists():ticket.rename(ticket.with_suffix('.spent'))
            require(r.get('ok') and not r.get('prior') and r['stage']=='verified' and not r['held'] and
                    ticket.with_suffix('.spent').is_file(),'console_precheck')
            if action=='tools_session':
                require(r['session']['console']=='no_user','fresh_console_required')
            else:
                facts=r['inventory']
                require(facts['explorer']==0 and facts['logon_ui']==1,'logon_required')
        def guard():
            c.check_stop();e.policy.current()
            state=e.inspect(c.vm)
            require(state['power']=='running' and state['host_available_mib']>=3072 and
                    e.baseline_check(c.vm,v.broker.baseline)['current'] and digest(self.path)==self.approved,'console_changed')
            raw=e.backend.vmrun('list')
            require(len(raw.splitlines())==2 and parse_list(raw,v.vmx),'dedicated_guest_required')
            verify_config(v)
        guard()
        d=Desktop(e.policy.binary('vmware'),v.vmx.stem,guard)
        try:
            view=console(d,e.policy.root/'x64/vmware-vmx.exe',e.policy.hashes['vmx'])
            chain=tuple(node.cls for node in view.path[1:])
            def frame():
                guard()
                worker=view.path[-1].pid
                require(discover(d,chain,worker=worker)==view,'console_changed')
                im=ImageGrab.grab(window=view.hwnd)
                require(im.size==self.size and discover(d,chain,worker=worker)==view,'console_changed')
                return im
            def witness(n):
                time.sleep(.25)
                im=frame();x,y=im.width//2,im.height//2
                self.check(im.crop((x-175,y+33,x+175,y+94)).convert('RGB'),n)
            img=frame();img.thumbnail((300,200))
            delta=ImageChops.difference(img.filter(ImageFilter.GaussianBlur(2)),self.templates['clock'])
            require(sum(ImageStat.Stat(delta).mean)<8,'clock_not_confirmed')
            switch=bind(d.u,'SetThreadDpiAwarenessContext',ct.c_void_p,ct.c_void_p)
            old=switch(-4);require(old,'dpi_unavailable')
            try:
                c.guard('running');d.attention()
            finally:switch(old)
            time.sleep(2);witness(0)
            readonly=Engine(replace(e.policy,targets={c.vm:replace(v,actions=(),broker=None,experiment=None)}))
            self.sign['run'](readonly,c.vm,c.key+'-signin',self.helper,self.cli,v.broker.vault,self.hashes,witness,
                             sample=False,dedicated_hid_consent=True)
        finally:d.close()
        # One bounded warm-up, not a series of credential attempts. The regular cycle
        # must independently establish unlocked WTS, Explorer, and WinSta0/Default.
        for _ in range(30):
            c.guard('running');time.sleep(1)
