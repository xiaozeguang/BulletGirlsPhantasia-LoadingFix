"""OP2 v6. Select the engine's own non-waiting presentation path only on map load."""
from build_burst import Code, WORK, pefile, capstone, FRAME, LOADING_FRAME, MAP
import hashlib,struct
V5='c1300c888e96f2b584e887cde3bfffa092e31f168790649383b1f346b8fd9387'
SITE=0x4ae714
TEST=0x6cd910
VT=0x7952a0
LAST=LOADING_FRAME+4
USED=LAST+4
TOTAL=USED+4
def selector(limit=8):
    # Leaf helper, no stack adjustment. Called with edx=0 and rcx=VSync.
    # The caller tests ZF. Its other inputs and the renderer dispatch are retained.
    c=Code(TEST)
    c.emit('41 b1 01 38 53 38')          # r9b=1, cmp byte [rbx+38],dl
    c.jump(0x74,'done')                   # already using the non-waiting path
    c.rel('44 8b 15',LOADING_FRAME)
    c.emit('45 85 d2')
    c.jump(0x74,'normal')
    c.rel('44 8b 1d',FRAME)
    c.emit('41 8d 43 01 44 29 d0 83 f8 01')
    c.jump(0x77,'normal')                 # no recent map update
    c.rel('4c 8b 15',MAP)
    c.emit('4d 85 d2')
    c.jump(0x74,'normal')
    c.rel('48 8d 05',VT)
    c.emit('49 39 02')
    c.jump(0x75,'normal')
    c.emit('41 83 ba 10 12 00 00 16')     # still in 0..22
    c.jump(0x77,'normal')
    c.rel('44 3b 1d',LAST)
    c.jump(0x74,'budget')
    c.rel('44 89 1d',LAST)
    c.rel('89 15',USED)
    c.label('budget')
    c.rel('8b 05',USED)
    c.emit('83 f8 %02x'%limit)
    c.jump(0x73,'normal')
    c.rel('ff 05',USED)
    c.rel('ff 05',TOTAL)
    c.emit('31 c0 c3')                    # non-waiting path
    c.label('normal')
    c.emit('83 c8 01')                    # normal path
    c.label('done')
    c.emit('c3')
    return c.assemble()
def build(source):
    assert hashlib.sha256(source).hexdigest()==V5
    out=bytearray(source)
    pe=pefile.PE(data=source,fast_load=True)
    text,_,data=pe.sections[:3]
    assert text.VirtualAddress+text.Misc_VirtualSize<=TEST
    assert data.VirtualAddress+data.Misc_VirtualSize==LAST
    assert TOTAL+4<=pe.sections[3].VirtualAddress
    code=selector()
    assert TEST+len(code)<=text.VirtualAddress+text.SizeOfRawData
    off=pe.get_offset_from_rva(TEST)
    assert not any(source[off:off+len(code)])
    out[off:off+len(code)]=code
    for sec,size in ((text,TEST+len(code)-text.VirtualAddress),(data,TOTAL+4-data.VirtualAddress)):
        struct.pack_into('<I',out,sec.get_field_absolute_offset('Misc_VirtualSize'),size)
    p=pe.get_offset_from_rva(SITE)
    assert source[p-2:p+11]==bytes.fromhex('33 d2 38 53 38 74 0d 41 b1 01 45 33 c0')
    out[p:p+8]=b'\xe8'+struct.pack('<i',TEST-SITE-5)+bytes.fromhex('74 0b 90')
    assert len(out)==len(source)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    seq=list(md.disasm_lite(out[p:p+0x25],SITE))
    assert seq[0][3]==hex(TEST) and seq[1][3]=='0x4ae726'
    assert [arg for a,n,op,arg in seq if op=='call']==[hex(TEST),'0x302900','0x302810','0x35e7a0']
    return bytes(out)
if __name__=='__main__':
    result=build((WORK/'game.burst.exe').read_bytes())
    target=WORK/'game.loadsync.exe'
    if target.exists():assert result==target.read_bytes()
    else:
        with target.open('xb') as f:f.write(result)
    print(len(selector()),hashlib.sha256(result).hexdigest())
