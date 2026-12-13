"""Compare the actual v3 and v4 decoder routines on OP2's installed CPK data."""

import argparse
import ctypes as c
from ctypes import wintypes as w
import struct
from time import perf_counter

from build_speed import DECODER, WORK, build, pefile
from index_cpk import index, root


kernel32 = c.WinDLL('kernel32', use_last_error=True)
kernel32.VirtualAlloc.argtypes = (c.c_void_p, c.c_size_t, w.DWORD, w.DWORD)
kernel32.VirtualAlloc.restype = c.c_void_p
kernel32.VirtualProtect.argtypes = (c.c_void_p, c.c_size_t, w.DWORD, c.POINTER(w.DWORD))
kernel32.VirtualProtect.restype = w.BOOL
kernel32.VirtualFree.argtypes = (c.c_void_p, c.c_size_t, w.DWORD)
kernel32.VirtualFree.restype = w.BOOL
kernel32.FlushInstructionCache.argtypes = (c.c_void_p, c.c_void_p, c.c_size_t)
kernel32.FlushInstructionCache.restype = w.BOOL
kernel32.GetCurrentProcess.restype = c.c_void_p

decoder_type = c.WINFUNCTYPE(c.c_int, c.c_uint, c.c_void_p, c.c_int, c.c_void_p, c.c_int)
memcmp = c.CDLL('msvcrt').memcmp
memcmp.argtypes = (c.c_void_p, c.c_void_p, c.c_size_t)
memcmp.restype = c.c_int


class Decoder:
    def __init__(self, executable):
        # This routine only calls its own instructions and reads the bit mask
        # table through a RIP-relative address. The game entry point is unused.
        image = pefile.PE(data=executable, fast_load=True).get_memory_mapped_image()
        self.address = kernel32.VirtualAlloc(None, len(image), 0x3000, 0x04)
        if not self.address:
            raise c.WinError(c.get_last_error())
        try:
            c.memmove(self.address, image, len(image))
            if not kernel32.VirtualProtect(self.address, len(image), 0x20, c.byref(w.DWORD())):
                raise c.WinError(c.get_last_error())
            if not kernel32.FlushInstructionCache(kernel32.GetCurrentProcess(), self.address, len(image)):
                raise c.WinError(c.get_last_error())
            self.decode = decoder_type(self.address + DECODER)
        except BaseException:
            self.close()
            raise

    def close(self):
        kernel32.VirtualFree(self.address, 0, 0x8000)


def verify(old, new, packs, limit):
    total_count = total_output = 0
    totals = [0.0, 0.0]
    guard = b'\xfa' * 16
    for path in packs:
        header, entries, _ = index(path)
        entries = sorted((entry for entry in entries if entry['FileSize'] < entry['ExtractSize']),
                         key=lambda entry: entry['FileOffset'])
        if not entries:
            continue
        max_output = max(entry['ExtractSize'] for entry in entries)
        buffers = [c.create_string_buffer(max_output + len(guard) * 2) for _ in range(2)]
        pointers = [c.addressof(buffer) + len(guard) for buffer in buffers]
        elapsed = [0.0, 0.0]
        size = count = 0
        with path.open('rb') as stream:
            for entry in entries:
                stream.seek(header['TocOffset'] + entry['FileOffset'])
                compressed = stream.read(entry['FileSize'])
                name = (path.name, entry['FileName'])
                if len(compressed) != entry['FileSize'] or compressed[:8] != b'CRILAYLA':
                    raise ValueError(('Unexpected compressed entry', name))
                output_size, input_size = struct.unpack_from('<II', compressed, 8)
                if output_size + 256 != entry['ExtractSize'] or input_size + 272 != len(compressed):
                    raise ValueError(('Invalid sizes', name))

                # Touch the same pages before timing each implementation.
                for pointer in pointers:
                    c.memset(pointer, 0x55, output_size)
                    c.memmove(pointer - len(guard), guard, len(guard))
                    c.memmove(pointer + output_size, guard, len(guard))

                packed = c.c_char_p(compressed)
                payload = c.cast(packed, c.c_void_p).value + 16
                for version in (count % 2, 1 - count % 2):
                    start = perf_counter()
                    result = (old, new)[version].decode(0, payload, input_size, pointers[version], output_size)
                    elapsed[version] += perf_counter() - start
                    if result != output_size:
                        raise ValueError(('Decoded size', name, version, result, output_size))
                if memcmp(*pointers, output_size):
                    raise ValueError(('Decoded data differs', name))
                for pointer in pointers:
                    if c.string_at(pointer - len(guard), len(guard)) != guard:
                        raise ValueError(('Prefix overwritten', name))
                    if c.string_at(pointer + output_size, len(guard)) != guard:
                        raise ValueError(('Suffix overwritten', name))
                size += output_size + 256
                count += 1
                if limit and count >= limit:
                    break

        print(f'{path.name:<20} {count:>5} {size / 2**20:>8.1f} MiB '
              f'v3 {elapsed[0]:8.3f} s  v4 {elapsed[1]:8.3f} s', flush=True)
        total_count += count
        total_output += size
        totals = [prior + current for prior, current in zip(totals, elapsed)]

    if not total_count:
        raise SystemExit('No compressed entries tested.')
    print(f'Matched {total_count:,} entries / {total_output / 2**30:.3f} GiB. '
          f'Decode time v3 {totals[0]:.3f} s, v4 {totals[1]:.3f} s '
          f'({1 - totals[1] / totals[0]:+.1%} time saved).')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('packs', nargs='*', help='CPK filenames. Default tests all packs.')
    parser.add_argument('--limit', type=int, default=0, help='Maximum entries per pack.')
    args = parser.parse_args()
    paths = [root / pack for pack in args.packs] if args.packs else sorted(root.glob('*.cpk'))
    turbo = (WORK / 'game.turbo.exe').read_bytes()
    speed = (WORK / 'game.speed.exe').read_bytes()
    assert speed == build(turbo)
    baseline = Decoder(turbo)
    try:
        candidate = Decoder(speed)
        try:
            verify(baseline, candidate, paths, args.limit)
        finally:
            candidate.close()
    finally:
        baseline.close()
