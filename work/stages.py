"""Read this Steam build's mission load state and frame counter. No writes or thread suspension."""
import ctypes as c,time,pathlib,hashlib,sys,datetime
from ctypes import wintypes as w
game=pathlib.Path(r'D:\SteamLibrary\steamapps\common\OP2\game.exe')
from switch import hashes
if hashlib.sha256(game.read_bytes()).hexdigest() not in hashes.values():raise SystemExit('Unrecognised game build')
k=c.WinDLL("kernel32",use_last_error=True)
def api(name,result,*args):
    f=getattr(k,name);f.argtypes=args;f.restype=result;return f
D,P,Q=w.DWORD,c.c_void_p,c.c_uint64
op=api('OpenProcess',P,D,w.BOOL,D)
path=api('QueryFullProcessImageNameW',w.BOOL,P,D,P,P)
read=api('ReadProcessMemory',w.BOOL,P,P,P,c.c_size_t,P)
io=api('GetProcessIoCounters',w.BOOL,P,P)
cpu=api('GetProcessTimes',w.BOOL,P,P,P,P,P)
enum=api('K32EnumProcessModules',w.BOOL,P,P,D,P)
close=api('CloseHandle',w.BOOL,P)
wait=api('WaitForSingleObject',D,P,D)
getpid=int(sys.argv[1])
h=op(0x100000|0x400|0x10,False,getpid)
buf=c.create_unicode_buffer(1024)
if not h or not path(h,0,buf,c.byref(D(1024))) or pathlib.Path(buf.value)!=game:raise SystemExit('No OP2')
base=P()
if not enum(h,c.byref(base),8,c.byref(D())):raise SystemExit('no module')
b=base.value
def number(addr,t=D):
    n=t()
    return n.value if read(h,addr,c.byref(n),c.sizeof(n),None) else 0
cnt=(Q*6)()
log=pathlib.Path(sys.argv[2]+'.frames')
last=None;t0=time.perf_counter(); prev=0
def first_pending(root):
    def status(n,ptr):
        if ptr and not number(ptr+12,c.c_ubyte) and (s:=number(ptr+8))!=4:
            return f'{n}/{number(ptr,Q)-b:x}/{s}'
    for off in (0x828,0x830):
        if pending:=status(hex(off),number(root+off,Q)):return pending
    n=number(root+0x848,c.c_short)
    for off in (0x1228,0x1230):
        arr=number(root+off,Q)
        if arr:
            for i in range(min(96,n)):
                if pending:=status(f'{off:x}.{i}',number(arr+8*i,Q)):return pending
    for off in (0x838,0x24b0,0x24c8,0x24b8,0x24d0,0x24c0,0x24d8):
        if pending:=status(hex(off),number(root+off,Q)):return pending
    return 'tail/%x/%d'%(number(root+0x260,Q)-b,number(root+0x268))
with log.open('x',buffering=1) as f,log.with_suffix('.loads').open('x',buffering=1) as detail,log.with_suffix('.cpu').open('x',buffering=1) as usage,log.with_suffix('.sub').open('x',buffering=1) as sub:
    print(datetime.datetime.now().isoformat(),getpid,file=f)
    while wait(h,0)==258 and time.perf_counter()-t0<600:
        if log.with_suffix('.stop').exists():break
        tick=number(b+0xb2ead8)
        obj=number(b+0xf4f108,Q)
        state=number(obj+0x1210) if obj and number(obj,Q)==b+0x7952a0 else -1
        io(h,c.byref(cnt))
        now=time.perf_counter()-t0
        if state==15:
            slots=[]
            first=number(obj+0x60,Q)
            if first:
                vt=number(first,Q)-b
                substate=first_pending(first) if vt==0x7a1a60 and number(first+8)==3 else '-'
                print(round(now,4),tick,hex(vt),substate,cnt[0],cnt[3],number(b+0x108f65c),file=sub)
            for off in (0x60,0x88,0x11f8,0xd0,0xc0,0xc8,0x25a0):
                if (off==0x88 and not number(obj+0x268c,c.c_ubyte)) or (off==0xd0 and not number(obj+0x2688,c.c_ubyte)):continue
                ptr=number(obj+off,Q)
                if ptr:
                    val=number(ptr+8)
                    if val!=4 and not number(ptr+12,c.c_ubyte):slots.append('%x:%d'%(off,val))
            print(round(now,4),tick,' '.join(slots) or '-',file=detail)
        key=(state,cnt[0],cnt[3])
        if last!=key or now-prev>=.25:
            print(round(now,4),tick,state,cnt[0],cnt[3],file=f)
            if not last or state != last[0]:
                created,exited,kernel,user=Q(),Q(),Q(),Q()
                if cpu(h,c.byref(created),c.byref(exited),c.byref(kernel),c.byref(user)):
                    print(round(now,4),state,kernel.value+user.value,number(b+0xc696cc),number(b+0x108f65c),file=usage)
            prev=now
        last=key
        time.sleep(.0015 if 0<=state<=22 else .003)
close(h)
