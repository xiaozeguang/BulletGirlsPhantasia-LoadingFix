import sys,struct,re,pathlib,bisect
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent/'libs'))
import pefile, capstone
game=pathlib.Path(r'D:\SteamLibrary\steamapps\common\OP2\game.exe')
p=pefile.PE(str(game),fast_load=True)
p.parse_data_directories(directories=[1,3])
img=p.get_memory_mapped_image()
b=p.OPTIONAL_HEADER.ImageBase
imp={i.address-b:(i.name or b'#').decode() for d in p.DIRECTORY_ENTRY_IMPORT for i in d.imports}
starts=[f.struct.BeginAddress for f in p.DIRECTORY_ENTRY_EXCEPTION]
ends=[f.struct.EndAddress for f in p.DIRECTORY_ENTRY_EXCEPTION]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
def fn(r):
    idx=bisect.bisect_right(starts,r)-1
    if idx>=0 and ends[idx]>r:return starts[idx],ends[idx]
    return r,r+0x60
def label(r):
    if r in imp:return imp[r]
    if img[r:r+2]==b'\xff\x25' and (t:=rel(r+2)) in imp:return imp[t]
    s=re.match(rb'[\x20-\x7e]{4,}',img[r:r+76])
    if s and r>=0x6ce000:return s.group().decode()
    return ''
def rel(i):
    return i+4+struct.unpack_from('<i',img,i)[0]
def show(a,z=None):
    if z is None:a,z=fn(a)
    for addr,n,op,arg in md.disasm_lite(img[a:z],a):
        s=re.search(r'rip ([-+]) (0x[a-f0-9]+|\d+)',arg)
        if s:
            target=addr+n+int(''.join(s.groups()),0)
            arg+='    # %x %s'%(target,label(target))
        if op in ('call','jmp') and arg.startswith('0x'):arg+=' '+label(int(arg,16))
        print('%07x %-8s %s'%(addr,op,arg))
def xref(r):
    refs=[]
    for m in re.finditer(rb'\xe8|\xe9|\xff[\x15\x25]|[\x8d\x8b\x89\xff\x3b\x39\x8a\x88][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',img,):
        i=m.end()
        if i>0x6cd84f:break
        if rel(i)==r:refs.append(m.start())
    return refs
def hexs(seq):return ' '.join('%x'%q for q in seq)
def calls():
    wanted={r:s for r,s in imp.items() if re.search('Sleep|WaitFor|ReadFile|timeBegin|QueryPerformance|MapView|ThreadPriority|ReadFileEx|GetOverlapped|SetFilePointer|SwitchToThread',s)}
    targets={}
    for m in re.finditer(rb'\xff[\x15\x25]',img[:0x6cd850]):
        if (r:=rel(m.end())) in wanted:targets.setdefault(r,[]).append(m.start())
    for r,s in wanted.items():print('%x'%r,s,hexs(targets.get(r,[])))
if __name__=='__main__':
    for arg in sys.argv[1:]:
        if arg=='calls':calls()
        elif arg.startswith('x'):print(arg,hexs(xref(int(arg[1:],16))))
        elif arg.startswith('f'):print(arg,hexs(fn(int(arg[1:],16))))
        else:show(*[int(u,16) for u in arg.split('-')])
