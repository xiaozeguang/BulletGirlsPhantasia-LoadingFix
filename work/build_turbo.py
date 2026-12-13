"""OP2 4736596. Bounded polling of the current unfinished loader, only within the map initializer."""
import pathlib,hashlib,struct,sys
here=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(here/'libs'))
import capstone,pefile
data=(here/'game.batch.exe').read_bytes()
assert hashlib.sha256(data).hexdigest()=='39220a978cd6869b7a0f2c54c8972e4dd1974b454ef2f4247ed55848048c2d3a'
pe=pefile.PE(data=data,fast_load=True)
pos=pe.get_offset_from_rva
buf=bytearray(data)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
def dis(a,z):
    return list(md.disasm_lite(bytes(buf[pos(a):pos(z)]),a))
def i32(x):return struct.pack('<i',x)
begin=0xe9dff;end=0xe9eb0;exit_ip=0xee147
for ip,n,op,arg in dis(0xe8530,0xee19f):
    if op.startswith('j') and arg.startswith('0x') and not begin<=ip<end:assert not begin<=int(arg,16)<end
# The status predicate is a leaf that reads [+0xC] or [+8]==4 and leaves RCX intact.
assert buf[pos(0x1d0400):pos(0x1d0411)]==bytes.fromhex('80 79 0c 00 74 03 b0 01 c3 83 79 08 04 0f 94 c0 c3')
code=bytearray();labels={};refs=[]
def addr():return begin+len(code)
def emit(x):code.extend(bytes.fromhex(x) if isinstance(x,str) else x)
def mark(name):labels[name]=addr()
def rel(op,dest):
    emit(op);emit(i32(dest-addr()-4))
def short(op,name):
    emit(op);refs.append((len(code),name));emit('00')
def check(off,target):
    emit('48 8b 4b 60' if off==0x60 else bytes.fromhex('48 8b 8b')+i32(off))
    rel('e8',0x1d0400);emit('84 c0');short('74',target)
def optional(flag,skip):
    emit('80 bb');emit(i32(flag));emit('00');short('74',skip)
# Same order, same conditional flags as the original.
check(0x60,'update')
optional(0x268c,'next_a');check(0x88,'update')
mark('next_a');check(0x11f8,'update')
optional(0x2688,'next_b');check(0xd0,'load')
mark('next_b');check(0xc0,'load')
rel('e9',end)
# Each slow path returns through the original function epilogue. RSI and RDI
# are saved by that function. Advance one manager only, never invoke the
# post-load path after it becomes ready, and yield if still pending.
for entry,fn in [('update',0x1d0380),('load',0x1d03a0)]:
    mark(entry);emit('48 8b f1 bf 10 00 00 00')
    mark(entry+'_loop');emit('48 8b ce');rel('e8',fn)
    emit('ff cf');short('74','leave')
    emit('48 8b ce');rel('e8',0x1d0400);emit('84 c0');short('74',entry+'_loop')
    short('eb','leave')
mark('leave');rel('e9',exit_ip)
for idx,name in refs:
    disp=labels[name]-(begin+idx+1)
    assert -128<=disp<=127
    code[idx]=disp&255
assert addr()<=end
emit('90 '*(end-addr()))
buf[pos(begin):pos(end)]=code
for at,target in [(0xe9ed7,'load'),(0xe9f80,'load'),(0xea318,'update'),(0xeab45,'update')]:
    # Only terminal calls immediately returning to the shared epilogue.
    fn=0x1d0380 if target=='update' else 0x1d03a0
    assert dis(at,at+10)==[(at,5,'call',hex(fn)),(at+5,5,'jmp',hex(exit_ip))]
    buf[pos(at):pos(at+5)]=b'\xe9'+i32(labels[target]-(at+5))
assert dis(0xebc7e,0xebc81)==[(0xebc7e,3,'cmp','edi, 0x10')]
buf[pos(0xebc80)]=96
assert len(buf)==len(data)
instructions={a:(n,op,arg) for a,n,op,arg in dis(begin,end)}
for a,(n,op,arg) in instructions.items():
    if op!='nop':print('%x'%a,op,arg)
    if op.startswith('j'):assert int(arg,16) in [end,exit_ip] or int(arg,16) in instructions
def case(enabled,unfinished,ticks,entry=begin):
    ip=entry;rcx=0x60;run=[]
    for i in range(260):
        if ip in [end,exit_ip]:return ip,run
        n,op,arg=instructions[ip];ip+=n
        if op=='mov' and arg.startswith('rcx, qword ptr [rbx + '):rcx=int(arg.split(' + ')[1][:-1],16)
        elif op=='cmp' and arg.startswith('byte ptr [rbx + '):zero=int(arg.split(' + ')[1].split(']')[0],16) not in enabled
        elif op=='call' and arg=='0x1d0400':ready=rcx not in unfinished or len(run)>=ticks
        elif op=='test' and arg=='al, al':zero=not ready
        elif op=='je':
            if zero:ip=int(arg,16)
        elif op=='jmp':ip=int(arg,16)
        elif op=='call' and arg in ('0x1d0380','0x1d03a0'):
            run.append((rcx,int(arg,16)));rcx=None
        elif op=='mov' and arg=='rsi, rcx':rsi=rcx
        elif op=='mov' and arg=='rcx, rsi':rcx=rsi
        elif op=='mov' and arg=='edi, 0x10':edi=16
        elif op=='dec' and arg=='edi':edi-=1;zero=edi==0
        else:raise AssertionError((ip,op,arg))
    raise AssertionError('budget exceeded')
checks=0;ordered=[0x60,0x88,0x11f8,0xd0,0xc0]
for flags in [set(),{0x268c},{0x2688},{0x268c,0x2688}]:
    for mask in range(32):
        pending={x for i,x in enumerate(ordered) if mask&(1<<i)}
        todo=[x for x in ordered if x in pending and (x!=0x88 or 0x268c in flags) and (x!=0xd0 or 0x2688 in flags)]
        for t in [1,2,8,15,16,17,100]:
            dst,run=case(flags,pending,t)
            if todo:assert dst==exit_ip and run==[(todo[0],0x1d0380 if todo[0] in ordered[:3] else 0x1d03a0)]*min(t,16)
            else:assert dst==end and run==[]
            checks+=1
for target,fn in [('load',0x1d03a0),('update',0x1d0380)]:
    for t in range(1,33):
        assert case(set(),{0x60},t,labels[target])==(exit_ip,[(0x60,fn)]*min(t,16))
        checks+=1
print(checks,'flow checks; v2 to v3 changed bytes',sum(a!=b for a,b in zip(data,buf)))
print(hashlib.sha256(buf).hexdigest())
out=here/'game.turbo.exe'
if out.exists():assert out.read_bytes()==buf
else:
    with out.open('xb') as f:f.write(buf)
