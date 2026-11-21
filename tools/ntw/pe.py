"""Tiny PE reader for Napoleon.exe (Vanilla): u32(va), f32(va), ptrs_to(value)."""
import struct
EXE = "/mnt/d/Program Files (x86)/Steam/steamapps/common/Napoleon Total War - Vanilla/Napoleon.exe"
f = open(EXE, "rb").read()
_pe = struct.unpack_from("<I", f, 0x3c)[0]
_n = struct.unpack_from("<H", f, _pe + 6)[0]
_opt = struct.unpack_from("<H", f, _pe + 20)[0]
base = struct.unpack_from("<I", f, _pe + 52)[0]
_sec = _pe + 24 + _opt
secs = [struct.unpack_from("<8sIIII", f, _sec + 40 * i) for i in range(_n)]


def off(va):
    for _, vs, rva, rs, ro in secs:
        if rva <= va - base < rva + rs:
            return ro + va - base - rva


def va(o):
    for _, vs, rva, rs, ro in secs:
        if ro <= o < ro + rs:
            return base + rva + o - ro


def u32(a):
    return struct.unpack_from("<I", f, off(a))[0]


def f32(a):
    return struct.unpack_from("<f", f, off(a))[0]


def ptrs_to(v, limit=20):
    p = struct.pack("<I", v)
    out, j = [], f.find(p)
    while j != -1 and len(out) < limit:
        out.append(va(j))
        j = f.find(p, j + 1)
    return out
