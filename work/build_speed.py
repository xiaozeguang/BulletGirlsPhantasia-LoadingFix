"""Build the local OP2 v4 loading patch on top of the measured v3 build."""

import hashlib
from pathlib import Path
import struct
import sys

WORK = Path(__file__).resolve().parent
sys.path.insert(0, str(WORK / 'libs'))
import capstone
import pefile

TURBO_SHA = 'e4b93a5fac2eb791374292e7b547e7fec4d02ca693cdc7dfce1800230b66143d'
DECODER = 0xB4CD4
MATCH_COPY = 0xB4E63
LITERAL_STORE = 0xB4EDD
NEXT_TOKEN = 0xB4EDF
BATCH_LIMIT = 64
FINAL_QUEUE_LIMIT = 384


def match_copy():
    code = bytearray()
    labels = {'next_token': NEXT_TOKEN - MATCH_COPY}
    branches = []

    def emit(hex_bytes):
        code.extend(bytes.fromhex(hex_bytes))

    def label(name):
        labels[name] = len(code)

    def jump(opcode, target):
        code.append(opcode)
        branches.append((len(code), target))
        code.append(0)

    # RDX is the exclusive end of the unwritten output, EBX is the length,
    # and EDI holds the encoded distance minus three. Keep the original
    # stack, bit buffer registers, input pointer and output bounds intact.
    emit('8d 4f 03')                 # lea ecx,[rdi+3]
    label('prepare')
    emit('83 fb 08')                 # cmp ebx,8
    jump(0x72, 'tail')              # jb
    emit('83 f9 08')                 # cmp ecx,8
    jump(0x73, 'vector_check')      # jae

    # Copy one complete period before doubling the distance. Both distances
    # refer to the same periodic bytes once the intervening period exists.
    emit('8b f9 29 cb')              # mov edi,ecx / sub ebx,ecx
    label('seed')
    emit('8a 44 0a ff 48 ff ca 88 02 ff cf')
    jump(0x75, 'seed')              # jne
    emit('01 c9')                   # add ecx,ecx
    jump(0xEB, 'prepare')

    label('vector_check')
    emit('83 f9 10')                 # cmp ecx,16
    jump(0x72, 'word_check')
    emit('83 fb 10')                 # cmp ebx,16
    jump(0x72, 'word_check')
    label('vectors')
    emit('f3 0f 6f 44 0a f0')        # movdqu xmm0,[rdx+rcx-16]
    emit('48 83 ea 10')              # sub rdx,16
    emit('f3 0f 7f 02')              # movdqu [rdx],xmm0
    emit('83 eb 10 83 fb 10')        # sub ebx,16 / cmp ebx,16
    jump(0x73, 'vectors')

    label('word_check')
    emit('83 fb 08')
    jump(0x72, 'tail')
    label('words')
    emit('48 8b 44 0a f8')           # mov rax,[rdx+rcx-8]
    emit('48 83 ea 08 48 89 02')     # sub rdx,8 / mov [rdx],rax
    emit('83 eb 08 83 fb 08')       # sub ebx,8 / cmp ebx,8
    jump(0x73, 'words')

    label('tail')
    emit('85 db')                    # test ebx,ebx
    jump(0x74, 'next_token')
    label('bytes')
    emit('8a 44 0a ff 48 ff ca 88 02 ff cb')
    jump(0x75, 'bytes')
    jump(0xEB, 'next_token')

    for operand, target in branches:
        displacement = labels[target] - operand - 1
        code[operand:operand + 1] = displacement.to_bytes(1, 'little', signed=True)

    size = LITERAL_STORE - MATCH_COPY
    assert len(code) <= size
    return bytes(code).ljust(size, b'\x90')


def build(source):
    assert hashlib.sha256(source).hexdigest() == TURBO_SHA
    pe = pefile.PE(data=source, fast_load=True)
    image = pe.get_memory_mapped_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for addr, _, op, arg in md.disasm_lite(image[DECODER:0xB4F0B], DECODER):
        if op.startswith('j') and arg.startswith('0x') and not MATCH_COPY <= addr < LITERAL_STORE:
            assert not MATCH_COPY < int(arg, 16) < LITERAL_STORE

    assert image[MATCH_COPY: MATCH_COPY + 8] == bytes.fromhex('8D 4F 03 8B C3 48 03 CA')
    assert image[LITERAL_STORE: NEXT_TOKEN] == bytes.fromhex('88 02')
    patch = match_copy()
    instructions = list(md.disasm_lite(patch, MATCH_COPY))
    assert instructions[-1][0] + instructions[-1][1] == LITERAL_STORE
    boundaries = {addr for addr, _, _, _ in instructions} | {NEXT_TOKEN}
    for _, _, op, arg in instructions:
        if op.startswith('j'):
            assert int(arg, 16) in boundaries
    output = bytearray(source)
    offset = pe.get_offset_from_rva(MATCH_COPY)
    output[offset:offset + len(patch)] = patch

    # Keep all v3 resource readiness checks and frame exits. Raise only the
    # maximum number of steps for the already-batched load callbacks.
    for site in (0xE9E66, 0xE9E88):
        assert image[site:site + 5] == bytes.fromhex('bf 10 00 00 00')
        offset = pe.get_offset_from_rva(site)
        struct.pack_into('<I', output, offset + 1, BATCH_LIMIT)

    site, resume, loop = 0xEBC7E, 0xEBC86, 0xEBC39
    assert image[site:resume] == bytes.fromhex('83 ff 60 7c b6 0f 1f 00')
    for addr, _, op, arg in md.disasm_lite(image[0xEBC35:0xEBC8B], 0xEBC35):
        if op.startswith('j') and arg.startswith('0x'):
            assert not site < int(arg, 16) < resume
    branch = b'\x81\xff' + struct.pack('<I', FINAL_QUEUE_LIMIT) + b'\x7c' + struct.pack('<b', loop - resume)
    assert list(md.disasm_lite(branch, site)) == [
        (site, 6, 'cmp', f'edi, {FINAL_QUEUE_LIMIT:#x}'), (site + 6, 2, 'jl', hex(loop)),
    ]
    offset = pe.get_offset_from_rva(site)
    output[offset:offset + len(branch)] = branch
    return bytes(output)


if __name__ == '__main__':
    source = (WORK / 'game.turbo.exe').read_bytes()
    output = build(source)
    destination = WORK / 'game.speed.exe'
    if destination.exists():
        assert destination.read_bytes() == output
    else:
        with destination.open('xb') as stream:
            stream.write(output)
    print('v4 SHA-256', hashlib.sha256(output).hexdigest())
