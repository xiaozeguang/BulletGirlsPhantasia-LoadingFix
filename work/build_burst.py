"""Batch ready map steps and the CRI filesystem callback for local OP2 v5."""

import hashlib
import struct

from build_speed import WORK, capstone, pefile

SPEED_SHA = '26609c2be5766abff53c42484fd966e9099cffebf15e1237307091acc649b011'
MAP_UPDATE = 0xE8530
MAP_VTABLE_ENTRY = 0x795300
FRAME = 0xB2EAD8
MAP = 0xF4F108
LOADING_FRAME = 0x108F650
CRI_UPDATE = 0x65DAC
CRI_REGISTER = 0x66618
TEXT_SLACK = 0x6CD850
STEP_LIMIT = 64
FILESYSTEM_LIMIT = 8


class Code:
    def __init__(self, start):
        self.start = start
        self.data = bytearray()
        self.labels = {}
        self.branches = []

    @property
    def end(self):
        return self.start + len(self.data)

    def emit(self, hex_bytes):
        self.data.extend(bytes.fromhex(hex_bytes))

    def rel(self, hex_bytes, target):
        self.emit(hex_bytes)
        self.data.extend(struct.pack('<i', target - self.end - 4))

    def label(self, name):
        self.labels[name] = self.end

    def jump(self, opcode, name):
        self.branches.append((len(self.data) + 1, name))
        self.data.extend((opcode, 0))

    def assemble(self):
        for operand, label in self.branches:
            disp = self.labels[label] - (self.start + operand + 1)
            struct.pack_into('<b', self.data, operand, disp)
        return bytes(self.data)


def map_update(start):
    code = Code(start)
    code.emit('53 56 57 48 83 ec 20')   # push rbx/rsi/rdi, sub rsp,0x20
    code.emit('48 8b d9')               # mov rbx,rcx
    code.emit(f'be {STEP_LIMIT:02x} 00 00 00')  # mov esi,step_limit
    code.label('step')
    code.emit('8b bb 10 12 00 00')     # mov edi,[rbx+0x1210]
    code.emit('83 ff 16')               # cmp edi,22
    code.jump(0x77, 'original')         # ja
    code.rel('48 3b 1d', MAP)           # cmp rbx,[rip+map]
    code.jump(0x75, 'original')         # jne
    code.rel('8b 05', FRAME)            # mov eax,[rip+frame]
    code.emit('ff c0')                  # inc eax
    code.rel('89 05', LOADING_FRAME)    # mov [rip+loading_frame],eax
    code.emit('48 8b cb')               # mov rcx,rbx
    code.rel('e8', MAP_UPDATE)
    code.emit('4c 8b d0')               # mov r10,rax

    # The game still runs its frame normally when a phase stays pending.
    # The receiver must still be the current map before reading its state.
    code.rel('48 3b 1d', MAP)
    code.jump(0x75, 'restore_result')
    code.emit('8b 83 10 12 00 00')      # mov eax,[rbx+0x1210]
    code.emit('39 f8')                  # cmp eax,edi
    code.jump(0x74, 'restore_result')   # je
    code.emit('83 f8 16')               # cmp eax,22
    code.jump(0x77, 'restore_result')
    code.emit('ff ce')                  # dec esi
    code.jump(0x75, 'step')
    code.label('restore_result')
    code.emit('49 8b c2')               # mov rax,r10
    code.jump(0xEB, 'leave')

    code.label('original')
    code.emit('48 8b cb')
    code.rel('e8', MAP_UPDATE)
    code.label('leave')
    code.emit('48 83 c4 20 5f 5e 5b c3')
    return code.assemble()


def filesystem_update(start):
    code = Code(start)
    code.emit('48 83 ec 28')            # standard Win64 shadow space, plus local count
    code.rel('8b 15', LOADING_FRAME)    # mov edx,[rip+loading_frame]
    code.emit('85 d2')                  # test edx,edx
    code.jump(0x74, 'normal')
    code.rel('8b 05', FRAME)
    code.emit('ff c0 29 d0 83 f8 01')  # frame + 1 - last_load_frame <= 1
    code.jump(0x77, 'normal')
    code.emit(f'c6 44 24 20 {FILESYSTEM_LIMIT:02x}')
    code.label('batch')
    code.rel('e8', CRI_UPDATE)
    code.emit('fe 4c 24 20')            # dec byte ptr [rsp+0x20]
    code.jump(0x75, 'batch')
    code.jump(0xEB, 'return')
    code.label('normal')
    code.rel('e8', CRI_UPDATE)
    code.label('return')
    code.emit('48 83 c4 28 c3')
    return code.assemble()


def build(source):
    assert hashlib.sha256(source).hexdigest() == SPEED_SHA
    pe = pefile.PE(data=source, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXCEPTION'],
                                           pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_BASERELOC']])
    output = bytearray(source)
    text, _, data, pdata, *_ = pe.sections
    assert (text.Name[:5], data.Name[:5], pdata.Name[:6]) == (b'.text', b'.data', b'.pdata')
    assert data.VirtualAddress + data.Misc_VirtualSize <= LOADING_FRAME < pdata.VirtualAddress - 4

    def write(rva, before, after):
        assert len(before) == len(after)
        offset = pe.get_offset_from_rva(rva)
        assert output[offset:offset + len(before)] == before, hex(rva)
        output[offset:offset + len(after)] = after

    map_rva = TEXT_SLACK
    map_bytes = map_update(map_rva)
    cri_rva = (map_rva + len(map_bytes) + 15) & -16
    cri_bytes = filesystem_update(cri_rva)
    unwind_rva = (cri_rva + len(cri_bytes) + 3) & -4
    map_unwind = bytes.fromhex('01 07 04 00 07 32 03 70 02 60 01 30')
    end = unwind_rva + len(map_unwind)
    assert text.VirtualAddress + text.Misc_VirtualSize <= map_rva
    assert end <= text.VirtualAddress + text.SizeOfRawData
    for rva, blob in [(map_rva, map_bytes), (cri_rva, cri_bytes), (unwind_rva, map_unwind)]:
        write(rva, bytes(len(blob)), blob)

    write(0xE85AB, bytes.fromhex('b9 04 00 00 00 e8 3b e3 f6 ff'), b'\x90' * 10)
    assert any(reloc.rva == MAP_VTABLE_ENTRY and reloc.type == 10
               for page in pe.DIRECTORY_ENTRY_BASERELOC for reloc in page.entries)
    base = pe.OPTIONAL_HEADER.ImageBase
    write(MAP_VTABLE_ENTRY, struct.pack('<Q', base + MAP_UPDATE), struct.pack('<Q', base + map_rva))
    site = CRI_REGISTER
    write(site, b'\x48\x8d\x0d' + struct.pack('<i', CRI_UPDATE - site - 7),
          b'\x48\x8d\x0d' + struct.pack('<i', cri_rva - site - 7))

    # The filesystem wrapper has the same stack prologue as the original
    # callback. The map wrapper has its own unwind record for its saved registers.
    exceptions = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    original_cri = next(item.struct for item in pe.DIRECTORY_ENTRY_EXCEPTION if item.struct.BeginAddress == CRI_UPDATE)
    assert pe.get_data(original_cri.UnwindData, 6) == bytes.fromhex('01 04 01 00 04 42')
    last = pe.DIRECTORY_ENTRY_EXCEPTION[-1].struct
    assert last.EndAddress < map_rva
    records = struct.pack('<6I', map_rva, map_rva + len(map_bytes), unwind_rva,
                          cri_rva, cri_rva + len(cri_bytes), original_cri.UnwindData)
    assert exceptions.VirtualAddress == pdata.VirtualAddress
    assert exceptions.Size == pdata.Misc_VirtualSize
    assert exceptions.Size + len(records) <= pdata.SizeOfRawData
    write(exceptions.VirtualAddress + exceptions.Size, bytes(len(records)), records)

    for section, length in ((text, end - text.VirtualAddress), (data, LOADING_FRAME + 4 - data.VirtualAddress),
                            (pdata, exceptions.Size + len(records))):
        struct.pack_into('<I', output, section.get_field_absolute_offset('Misc_VirtualSize'), length)
    struct.pack_into('<I', output, exceptions.get_field_absolute_offset('Size'), exceptions.Size + len(records))

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, blob, expected_calls in [(map_rva, map_bytes, {MAP_UPDATE}), (cri_rva, cri_bytes, {CRI_UPDATE})]:
        decoded = list(md.disasm_lite(blob, start))
        assert decoded[-1][0] + decoded[-1][1] == start + len(blob)
        boundaries = {addr for addr, _, _, _ in decoded}
        assert {int(arg, 16) for _, _, op, arg in decoded if op == 'call'} == expected_calls
        assert all(int(arg, 16) in boundaries for _, _, op, arg in decoded if op.startswith('j'))
    return bytes(output)


if __name__ == '__main__':
    result = build((WORK / 'game.speed.exe').read_bytes())
    destination = WORK / 'game.burst.exe'
    if destination.exists():
        assert destination.read_bytes() == result
    else:
        with destination.open('xb') as stream:
            stream.write(result)
    print('v5 SHA-256', hashlib.sha256(result).hexdigest())
