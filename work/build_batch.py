"""Bound the existing state-10 update loop to 16 calls per frame."""
import pathlib,hashlib,struct,sys
sys.path.insert(0,str(pathlib.Path(__file__).parent/'libs'))
import capstone,pefile
here=pathlib.Path(__file__).resolve().parent
old=(here/'game.fast.exe').read_bytes()
assert hashlib.sha256(old).hexdigest()=='db16dc6080809e34c8000d986bfaad59f94a0b453d768ad2d390112a68cd74ef'
pe=pefile.PE(data=old,fast_load=True)
pos=pe.get_offset_from_rva
base=0xebc35
orig=old[pos(base):pos(0xebc8b)]
assert orig==bytes.fromhex('48 8b 0d 2c 03 e9 00 48 85 c9 0f 84 02 25 00 00 e8 b6 7b 14 00 84 c0 74 29 48 8b 5d 80 48 8b 93 a0 25 00 00 48 8b 8b 80 26 00 00 e8 9b a8 ff ff ba 17 00 00 00 48 8b cb e8 ae ad ff ff e9 d0 24 00 00 e8 e4 73 14 00 b9 10 00 00 00 e8 6a ac f6 ff e9 bc 24 00 00')
new=bytearray(old)
# EDI is saved on entry and restored at EE167. Use it for a per-frame
# call budget. Re-read the manager and run the original ready check each time.
new[pos(base):pos(0xebc45)]=(bytes.fromhex('31 ff 66 90 48 8b 0d')+
    struct.pack('<i',0xf7bf68-0xebc40)+bytes.fromhex('48 85 c9 74 41'))
# Replace only the local Sleep(16) block with a bounded branch to EBC39.
# On budget exhaustion return to the normal frame loop. No changes to
# 233060, the ready flag, transition to 23, frame sync, or any shared sleep.
new[pos(0xebc7c):pos(0xebc86)]=bytes.fromhex('ff c7 83 ff 10 7c b6 0f 1f 00')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
instructions={}
for a,n,op,arg in md.disasm_lite(bytes(new[pos(base):pos(0xebc8b)]),base):
    print('%x'%a,op,arg)
    instructions[a]=(n,op,arg)
assert instructions[0xebc39][2]=='rcx, qword ptr [rip + 0xe90328]'
assert instructions[0xebc43][2]=='0xebc86'
assert instructions[0xebc81][2]=='0xebc39'
assert len(old)==len(new)
assert old[pos(0xebc45):pos(0xebc7c)]==new[pos(0xebc45):pos(0xebc7c)]
assert old[pos(0xebc86):]==new[pos(0xebc86):]
def test(ready_after,disappears_at=-1):
    ip=base;calls=0
    for _ in range(360):
        if ip==0xebc4e:return calls,'complete'
        if ip==0xee147:return calls,'yield'
        n,op,arg=instructions[ip];ip+=n
        if op=='xor' and arg=='edi, edi':edi=0
        elif op=='mov':present=calls!=disappears_at
        elif op=='test':zero=not (present if arg=='rcx, rcx' else ready)
        elif op=='je':
            if zero:ip=int(arg,16)
        elif op=='call' and arg=='0x233800':ready=calls>=ready_after
        elif op=='call' and arg=='0x233060':calls+=1
        elif op=='inc' and arg=='edi':edi+=1
        elif op=='cmp' and arg=='edi, 0x10':less=edi<16
        elif op=='jl':
            if less:ip=int(arg,16)
        elif op=='jmp':ip=int(arg,16)
        elif op=='nop':pass
        else:raise AssertionError((op,arg))
    raise AssertionError('loop budget')
for step in range(65):
    assert test(step)==(min(16,step),'complete' if step<16 else 'yield')
    assert test(99,step)==(min(16,step),'yield')
print('branch checks',130,'v1 -> v2 changed bytes',sum(a!=b for a,b in zip(old,new)))
print(hashlib.sha256(new).hexdigest())
out=here/'game.batch.exe'
if out.exists():assert out.read_bytes()==new
else:
    with out.open('xb') as f:f.write(new)
