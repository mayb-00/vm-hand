"""Local, single-use dedicated-lab console sign-in. Not imported by MCP."""
import ctypes as c
from ctypes import wintypes as w
from hashlib import sha256
import os
from pathlib import Path
import secrets
import subprocess
import time

from vmhand.engine import append
from vmhand.panel import bind
from vmhand.policy import checked_path, digest, require
from vmhand.setup import verify_publisher


def verify_field(image, empty, masked, count):
    from PIL import ImageChops, ImageStat
    require(0 <= count <= 24 and image.size == empty.size == masked.size == (350,61), 'field_geometry')
    expected = masked if count else empty
    diff = ImageChops.difference(image, expected)
    if not count:
        require(sum(ImageStat.Stat(diff).mean) < 1.5, 'empty_field_required')
        return
    for box in ((0,0,350,16), (0,42,350,61), (260,16,350,42), (0,16,36,42)):
        require(sum(ImageStat.Stat(diff.crop(box)).mean) < 3, 'field_changed')
    # US English Windows 11 lab profile. Discard the vertical caret; count the masked glyphs only.
    runs=[]
    for x in range(36,260):
        h=sum(min(image.getpixel((x,y)))>160 for y in range(17,42))
        if 1 <= h <= 8:
            if not runs or x>runs[-1][-1]+1:
                runs.append([])
            runs[-1].append(x)
        else:
            require(h==0 or h>=15, 'field_changed')
    require(len(runs)==count and all(4<=len(r)<=8 for r in runs) and runs[0][0] in (38,39,40) and
            all(7<=b[0]-a[0]<=11 for a,b in zip(runs,runs[1:])), 'mask_not_confirmed')


def gated(child, handles, wait, signal, witness, sample):
    count=0
    limit=time.monotonic()+95
    while time.monotonic()<limit:
        which=wait(child, handles, 30000)
        if which==2:
            require(child.wait(timeout=2)==60 and sample and count==6, 'console_not_confirmed')
            witness(0)
            return
        require(which in (0,1), 'console_not_confirmed')
        submit=which==1
        require((not submit and count<(6 if sample else 24)) or
                (submit and not sample and 1<=count<=24), 'unexpected_transition')
        witness(6-count if sample and count>3 else count)
        signal(handles[2])
        if submit:
            require(child.wait(timeout=28)==60, 'submission_not_confirmed')
            return
        count+=1
    raise TimeoutError()


def run(engine, vm, request, helper, cli, vault, hashes, witness, *, sample=True, dedicated_hid_consent=False):
    require(sample or dedicated_hid_consent is True, 'hid_consent_required')
    target=engine.policy.target(vm)
    require(len(engine.policy.targets)==1 and not target.actions and not target.experiment, 'dedicated_required')
    helper=checked_path(str(helper));cli=checked_path(str(cli));vault=checked_path(str(vault),True)
    require(cli==engine.policy.root/'vmcli.exe' and helper.name=='VMHand.Mks.exe', 'binary_mismatch')
    verify_publisher(cli)
    require(hashes==(digest(helper),digest(cli)), 'binary_mismatch')
    journal,hold=engine.paths(vm,request)
    record=journal.with_suffix('.display');ticket=vault/('permit-'+request);spent=ticket.with_suffix('.spent')
    require(not any(os.path.lexists(f) for f in (journal,hold,record,ticket,spent,journal.with_suffix('.recovery'))),'not_fresh')
    witness(0)
    k=c.WinDLL('kernel32',use_last_error=True)
    create=bind(k,'CreateEventW',w.HANDLE,c.c_void_p,w.BOOL,w.BOOL,w.LPCWSTR)
    close=bind(k,'CloseHandle',w.BOOL,w.HANDLE)
    send=bind(k,'SetEvent',w.BOOL,w.HANDLE)
    wait=bind(k,'WaitForMultipleObjects',w.DWORD,w.DWORD,c.POINTER(w.HANDLE),w.BOOL,w.DWORD)
    token=secrets.token_hex(16);handles=[]
    verb=('mks-rehearse:' if sample else 'mks-signin:')+token
    def next_event(child, hs, ms):
        return wait(3,(w.HANDLE*3)(hs[0],hs[1],int(child._handle)),False,ms)
    def release(h):
        require(send(h),'gate_unavailable')
    try:
        for suffix in ('ready','submit','proceed'):
            c.set_last_error(0)
            h=create(None,False,False,'Local\\VMHand-'+token+'-'+suffix)
            require(h and c.get_last_error()!=183,'gate_unavailable');handles.append(h)
        with hold.open('x',encoding='ascii') as lock:
            append(lock,dict(request_id=request))
        identity=digest(hold);vmhash=digest(target.vmx)
        def check(n):
            require(digest(hold)==identity and digest(target.vmx)==vmhash, 'identity_changed')
            witness(n)
        with record.open('x',encoding='ascii') as log:
            append(log,dict(stage='reserved',action='rehearsal' if sample else 'dedicated_signin'))
            data='\n'.join(['VH-ONCE-1',request,verb,str(target.vmx),vmhash,*hashes,str(int(time.time())),'']).encode()
            require(data.count(b'\n')==8 and len(data)<=4096,'invalid_target')
            with ticket.open('xb') as out:
                out.write(data);out.flush();os.fsync(out.fileno())
            try:
                check(0);require(hashes==(digest(helper),digest(cli)), 'binary_mismatch')
                si=subprocess.STARTUPINFO();si.dwFlags=subprocess.STARTF_USESHOWWINDOW;si.wShowWindow=0
                append(log,dict(stage='dispatched'))
                child=subprocess.Popen([helper,verb,target.vmx,vault,cli,hashes[1],request],startupinfo=si,
                                       creationflags=subprocess.CREATE_NEW_CONSOLE)
                gated(child,handles,next_event,release,check,sample)
                require(spent.is_file(),'permit_unconfirmed')
                append(log,dict(stage='placeholder_restored' if sample else 'submitted',login='not_tested'))
            finally:
                if ticket.exists():ticket.rename(spent)
        require(digest(hold)==identity,'hold_changed');hold.unlink()
    finally:
        for h in handles:close(h)
