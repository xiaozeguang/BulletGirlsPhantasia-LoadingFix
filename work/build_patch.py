"""OP2 build 4736596. Coalesce inactive non-type-10 map entries only."""
from look import p,img,game,md
import hashlib,struct,pathlib
here=pathlib.Path(__file__).resolve().parent
original=game.read_bytes()
stock='217c5d7a14fcc15686a32ed067759f03ed3a5e1ff04fecf12b42fb26e2b572d8'
def sha(x):return hashlib.sha256(x).hexdigest()
if sha(original)!=stock:raise SystemExit('Requires the exact stock executable')
def expect(r,code):
    x=bytes.fromhex(code)
    if img[r:r+len(x)]!=x:raise ValueError(hex(r))
    return x
# The active flag getter leaves RCX = entry list on BOTH paths. The counter
# operation does not touch RCX. The original state setter is one store.
expect(0xe61e0,'48 63 c2 48 c1 e0 06 0f b6 84 08 f9 8d 00 00 c3')
expect(0xe6170,'0f bf 81 f0 8d 01 00 c3')
expect(0xe6a20,'89 91 10 12 00 00 c3')
before=expect(0xea77a,'0f 84 26 03 00 00')
tail=expect(0xeac58,'48 8b 8f d0 00 00 00 ff 87 d8 00 00 00 e8 06 b5 ff ff 39 87 d8 00 00 00 ba 16 00 00 00 b9 14 00 00 00 0f 4c d1 48 8b cf e8 9b bd ff ff e9 bd 34 00 00')
def rel(next_ip,target):return struct.pack('<i',target-next_ip)
# State 20: type 10 was already diverted at EA76D. Only the false flag branch
# can go straight to advancing the list. Keep active loads and waits intact.
skip=bytes.fromhex('0f 84')+rel(0xea780,0xeac58)
new=bytearray()
def emit(hexstr):new.extend(bytes.fromhex(hexstr))
def branch(op,target):
    emit(op)
    new.extend(rel(0xeac58+len(new)+4,target))
emit('ff 87 d8 00 00 00')             # inc dword ptr [rdi+d8]
branch('e8',0xe6170)                  # signed count from the same list
emit('39 87 d8 00 00 00')             # cmp [rdi+d8],eax
emit('ba 16 00 00 00')                # edx = 22 (done)
emit('7d 0f')                         # jge store
emit('80 bf 10 12 00 00 14')          # still in state 20? (inactive)
branch('0f 84',0xea6f2)               # next index, same stack, no recursion
emit('b2 14')                         # original state 21 -> 20 next frame
emit('89 97 10 12 00 00')             # store dword state
branch('e9',0xee147)                  # original epilogue
assert len(new)==len(tail)
patched=bytearray(original)
for r,was,now in [(0xea77a,before,skip),(0xeac58,tail,new)]:
    i=p.get_offset_from_rva(r)
    assert len(was)==len(now) and patched[i:i+len(was)]==was
    patched[i:i+len(was)]=now
    for a,l,op,arg in md.disasm_lite(bytes(now),r):print('%x'%a,op,arg)
assert len(patched)==len(original)
off=p.get_offset_from_rva(0xeac58)
ins={a:(l,op,arg) for a,l,op,arg in md.disasm_lite(bytes(patched[off:off+50]),0xeac58)}
assert len(ins)==10
# Run the branch logic of the disassembled fragment for every valid cursor
# through the map array and both fall-in states, checking all destinations.
def simulate(idx,count,state):
    ip=0xeac58;edx=None;stored=False
    while ip in ins:
        n,op,arg=ins[ip];ip+=n
        if op=='inc' and arg=='dword ptr [rdi + 0xd8]':idx+=1
        elif op=='call' and arg=='0xe6170':eax=count
        elif op=='cmp' and arg=='dword ptr [rdi + 0xd8], eax':ge=idx>=eax
        elif op=='mov' and arg=='edx, 0x16':edx=22
        elif op=='jge':
            if ge:ip=int(arg,16)
        elif op=='cmp' and arg=='byte ptr [rdi + 0x1210], 0x14':eq=state==20
        elif op=='je':
            if eq:ip=int(arg,16)
        elif op=='mov' and arg=='dl, 0x14':edx=(edx & ~255)|20
        elif op=='mov' and arg=='dword ptr [rdi + 0x1210], edx':state=edx;stored=True
        elif op=='jmp':ip=int(arg,16)
        else:raise RuntimeError((ip,op,arg))
    return idx,state,stored,ip
checks=0
for size in range(1,1025):
    for idx in {0,size//2,max(size-2,0),size-1}:
        for state in (20,21):
            cont=state==20 and idx+1<size
            assert simulate(idx,size,state)==(idx+1,20 if idx+1<size else 22,not cont,0xea6f2 if cont else 0xee147)
            checks+=1
print('Logic tests',checks,'changed bytes',sum(a!=b for a,b in zip(patched,original)))
print('patched',sha(patched))
for name,blob in [('game.stock.exe',original),('game.fast.exe',patched)]:
    file=here/name
    if file.exists():
        if file.read_bytes()!=blob:raise RuntimeError('Refuse overwrite '+name)
    else:
        with file.open('xb') as f:f.write(blob)
