"""Exercise the local OP2 gate on synthetic map states without starting the game."""
from build_loadsync import *
from verify_speed import Decoder,kernel32
from verify_burst import verify
from ctypes import wintypes as w
import ctypes as c
def check(exe):
    pe=pefile.PE(data=exe,fast_load=True)
    def offset(a):return pe.get_offset_from_rva(a)
    # Test the real selector from an isolated call site with two simple return values.
    tmp=bytearray(exe)
    tmp[offset(SITE)-9:offset(SITE)]=bytes.fromhex('53 48 83 ec 20 48 89 cb 90')
    for addr,ret in [(0x4ae71c,0),(0x4ae726,1)]:
        tmp[offset(addr):offset(addr)+9]=bytes([0xb0,ret])+bytes.fromhex('48 83 c4 20 5b c3 90')
    dep=Decoder(bytes(tmp))
    try:
        def slot(addr,kind=c.c_uint32):
            p=dep.address+addr
            if not kernel32.VirtualProtect(p,c.sizeof(kind),4,c.byref(w.DWORD())):raise c.WinError()
            return kind.from_address(p)
        tick=slot(FRAME);mark=slot(LOADING_FRAME);pointer=slot(MAP,c.c_void_p)
        total=slot(TOTAL);used=slot(USED)
        obj=c.create_string_buffer(0x1220);render=c.create_string_buffer(0x50)
        entry=c.WINFUNCTYPE(c.c_ubyte,c.c_void_p,c.c_uint32)(dep.address+SITE-9)
        checks=0
        for valid in range(3):
            pointer.value=None if valid==0 else c.addressof(obj)
            struct.pack_into('<Q',obj,0,dep.address+VT if valid==2 else dep.address+VT+8)
            for stage in list(range(30))+[0xffffffff]:
                struct.pack_into('<I',obj,0x1210,stage)
                for marker in [0,200,201,202,203]:
                    for vs in [0,1]:
                        tick.value=201;mark.value=marker;used.value=0;render[0x38]=bytes([vs])
                        fast=(valid==2 and stage<=22 and marker in [201,202] and vs==1)
                        old=total.value
                        for i in range(10):
                            expect=int(not vs or (fast and i<8))
                            assert entry(render,0)==expect,(valid,stage,marker,vs,i)
                            checks+=1
                        assert total.value-old==(8 if fast else 0)
        tick.value=555;mark.value=556;struct.pack_into('<I',obj,0x1210,15)
        assert entry(render,0)==1 and used.value==1
        print(checks,'selector checks passed including null, stale, battle and frame budgets')
    finally:dep.close()
if __name__=='__main__':
    data=(WORK/'game.loadsync.exe').read_bytes()
    assert data==build((WORK/'game.burst.exe').read_bytes())
    check(data)
    verify(data)
    print('Original v5 wrapper tests passed.')
