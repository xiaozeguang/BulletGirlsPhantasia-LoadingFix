"""Exercise the actual x64 wrappers against synthetic map and CRI callbacks."""

import ctypes as c
from ctypes import wintypes as w
import struct

from build_burst import (
    Code, CRI_UPDATE, FILESYSTEM_LIMIT, FRAME, LOADING_FRAME, MAP, MAP_UPDATE,
    STEP_LIMIT, WORK, build, pefile,
)
from verify_speed import Decoder, kernel32


def verify(executable):
    pe = pefile.PE(data=executable)
    unwind = [entry.struct for entry in pe.DIRECTORY_ENTRY_EXCEPTION]
    map_rva, cri_rva = (entry.BeginAddress for entry in unwind[-2:])
    assert all(left.EndAddress <= right.BeginAddress for left, right in zip(unwind[-3:], unwind[-2:]))

    # The fake map step can stay pending, advance, oscillate, or clear the
    # global receiver during its invocation. It returns a recognizable value.
    fake_map = Code(MAP_UPDATE)
    fake_map.emit('ff 81 14 12 00 00 8b 81 18 12 00 00 85 c0')
    fake_map.jump(0x74, 'return')
    fake_map.emit('83 f8 01')
    fake_map.jump(0x74, 'advance')
    fake_map.emit('83 f8 02')
    fake_map.jump(0x74, 'cycle')
    fake_map.emit('31 c0')
    fake_map.rel('48 89 05', MAP)
    fake_map.jump(0xEB, 'return')
    fake_map.label('advance')
    fake_map.emit('ff 81 10 12 00 00')
    fake_map.jump(0xEB, 'return')
    fake_map.label('cycle')
    fake_map.emit('83 b1 10 12 00 00 01')
    fake_map.label('return')
    fake_map.emit('b8 78 56 34 12 c3')
    fake_cri = Code(CRI_UPDATE)
    fake_cri.rel('ff 05', LOADING_FRAME + 4)
    fake_cri.emit('c3')

    fixture = bytearray(executable)
    for stub in (fake_map, fake_cri):
        offset = pe.get_offset_from_rva(stub.start)
        contents = stub.assemble()
        fixture[offset:offset + len(contents)] = contents

    mapped = Decoder(bytes(fixture))
    try:
        def writable(rva, kind):
            address = mapped.address + rva
            if not kernel32.VirtualProtect(address, c.sizeof(kind), 0x04, c.byref(w.DWORD())):
                raise c.WinError(c.get_last_error())
            return kind.from_address(address)

        map_global = writable(MAP, c.c_void_p)
        frame = writable(FRAME, c.c_uint32)
        marker = writable(LOADING_FRAME, c.c_uint32)
        visits = writable(LOADING_FRAME + 4, c.c_uint32)
        update_map = c.WINFUNCTYPE(c.c_uint64, c.c_void_p)(mapped.address + map_rva)
        update_cri = c.WINFUNCTYPE(None)(mapped.address + cri_rva)
        obj = c.create_string_buffer(0x1220)

        frame.value = 900
        for stage, mode, current, expected in [(15, 0, True, (15, 1)), (19, 1, True, (23, 4)),
                                                  (20, 2, True, (20, STEP_LIMIT)), (20, 2, False, (21, 1)),
                                                  (28, 0, True, (28, 1)), (15, 3, True, (15, 1))]:
            map_global.value = c.addressof(obj) if current else None
            marker.value = 0
            struct.pack_into('<3I', obj, 0x1210, stage, 0, mode)
            assert update_map(obj) == 0x12345678
            assert struct.unpack_from('<2I', obj, 0x1210) == expected
            assert marker.value == (901 if current and stage <= 22 else 0)

        for seen, expected in [(0, 1), (901, FILESYSTEM_LIMIT), (900, FILESYSTEM_LIMIT), (899, 1), (902, 1)]:
            marker.value = seen
            visits.value = 0
            update_cri()
            assert visits.value == expected, (seen, visits.value)
    finally:
        mapped.close()


if __name__ == '__main__':
    v5 = (WORK / 'game.burst.exe').read_bytes()
    assert v5 == build((WORK / 'game.speed.exe').read_bytes())
    verify(v5)
    print('Native checks passed for 6 map scenarios and 5 CRI schedules.')
