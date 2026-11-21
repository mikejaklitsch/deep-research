"""Shared PE helpers for eu5.exe 1.4.9: sections, .pdata function starts, RVA/offset maps."""
import bisect, functools, struct
import numpy as np
EXE = '/home/mjaklitsch/ghidra_proj149/eu5_149.exe'
BASE = 0x140000000

@functools.lru_cache(None)
def image():
    f = open(EXE, 'rb').read()
    pe = struct.unpack_from('<I', f, 0x3c)[0]; opt = pe + 24
    nsec = struct.unpack_from('<H', f, pe + 6)[0]; optsz = struct.unpack_from('<H', f, pe + 20)[0]
    secs = {}
    for i in range(nsec):
        n, vs, va, rs, ro = struct.unpack_from('<8sIIII', f, opt + optsz + 40 * i)
        secs[n.rstrip(b'\0').decode()] = (va, vs, ro, rs)
    exc_rva, exc_sz = struct.unpack_from('<II', f, opt + 112 + 3 * 8)
    return f, secs, exc_rva, exc_sz

def off(rva):
    f, secs, *_ = image()
    for va, vs, ro, rs in secs.values():
        if va <= rva < va + rs: return rva - va + ro
    return None

def rva_of_off(o):
    f, secs, *_ = image()
    for va, vs, ro, rs in secs.values():
        if ro <= o < ro + rs: return o - ro + va
    return None

@functools.lru_cache(None)
def funcs():
    f, secs, exc_rva, exc_sz = image()
    o = off(exc_rva)
    a = np.frombuffer(f, dtype='<u4', count=exc_sz // 4, offset=o).reshape(-1, 3)
    a = a[np.argsort(a[:, 0])]
    return a  # begin, end, unwind (RVA)

def func_of(rva):
    a = funcs(); i = int(np.searchsorted(a[:, 0], rva, side='right')) - 1
    if i < 0: return None
    b, e, u = (int(x) for x in a[i])
    # chained unwind info: walk to the primary entry
    f = image()[0]
    for _ in range(8):
        uo = off(u & ~1)
        if uo is None: break
        flags = f[uo] >> 3; ncodes = f[uo + 2]
        if not flags & 4: break  # UNW_FLAG_CHAININFO
        p = uo + 4 + ((ncodes + 1) & ~1) * 2
        b, e2, u = struct.unpack_from('<III', f, p)
    return b if b <= rva else int(a[i][0])

def cstr(rva, n=200):
    f = image()[0]; o = off(rva)
    return f[o:o + n].split(b'\0')[0].decode('latin1') if o is not None else None
