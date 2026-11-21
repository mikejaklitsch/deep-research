#!/usr/bin/env python3
"""Find RIP-relative references (disp32) to addresses or strings in eu5.exe .text; print hit, containing function.
usage: xref.py 0x14fc20300 "GameStateTick.ForceSerial" ...   (a string arg is looked up in .rdata first)"""
import sys
import numpy as np
sys.path.insert(0, __import__('os').path.dirname(__file__))
from eupe import image, off, rva_of_off, func_of, BASE

def find_string(s):
    f = image()[0]; b = s.encode() + b'\0'; out = []; i = f.find(b)
    while i >= 0:
        out.append(rva_of_off(i)); i = f.find(b, i + 1)
    return out

def scan(targets):
    f, secs, *_ = image()
    va, vs, ro, rs = secs['.text']
    t = np.frombuffer(f, dtype=np.uint8, count=rs, offset=ro).astype(np.int64)
    tg = np.array(sorted(targets), dtype=np.int64); hits = []
    CH = 1 << 24
    for s in range(0, rs - 4, CH):
        e = min(s + CH, rs - 4)
        d = t[s:e] | (t[s+1:e+1] << 8) | (t[s+2:e+2] << 16) | (t[s+3:e+3] << 24)
        d = np.where(d >= 1 << 31, d - (1 << 32), d)
        pos = np.arange(s, e, dtype=np.int64) + va
        for extra in (4, 5, 8):  # disp at end of insn, or followed by imm8 / imm32
            tgt = pos + extra + d
            m = np.isin(tgt, tg)
            for p in np.nonzero(m)[0]: hits.append((int(pos[p]), int(tgt[p]), extra))
    return hits

if __name__ == '__main__':
    targets = {}
    for a in sys.argv[1:]:
        if a.startswith('0x'):
            r = int(a, 16); r = r - BASE if r >= BASE else r; targets[r] = a
        else:
            for r in find_string(a): targets[r] = repr(a)
    for site, tgt, extra in scan(targets):
        fn = func_of(site)
        print(f'{targets[tgt]:30s} site 0x{BASE+site:x} (+{extra}) func 0x{BASE+fn:x}' if fn is not None else f'{targets[tgt]} site 0x{BASE+site:x}')
