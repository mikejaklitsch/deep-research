#!/usr/bin/env python3
"""Disassemble eu5.exe around an address. usage: disasm.py 0x14456aad3 [-b BEFORE] [-n COUNT]
RIP-relative targets are annotated with strings when they point at text."""
import sys, argparse, re
sys.path.insert(0, __import__('os').path.dirname(__file__))
from eupe import image, off, BASE, cstr
import capstone
ap = argparse.ArgumentParser(); ap.add_argument('addr'); ap.add_argument('-b', type=int, default=40); ap.add_argument('-n', type=int, default=30)
a = ap.parse_args(); r = int(a.addr, 16) - BASE
f = image()[0]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
start = r - a.b
for back in range(0, 16):  # resync: pick a start that decodes through r
    s = start - back; o = off(s); ins = list(md.disasm(f[o:o + a.b + 400], BASE + s))
    if any(i.address == BASE + r for i in ins): break
n = 0
for i in ins:
    if i.address < BASE + r - a.b: continue
    note = ''
    m = re.search(r'\[rip ([+-]) 0x([0-9a-f]+)\]', i.op_str)
    if m:
        t = i.address + i.size + (int(m.group(2), 16) * (1 if m.group(1) == '+' else -1))
        s = cstr(t - BASE, 60)
        note = f'  ; 0x{t:x}' + (f' "{s}"' if s and len(s) >= 3 and s.isprintable() else '')
    print(f'{"=>" if i.address == BASE + r else "  "} {i.address:x}: {i.mnemonic} {i.op_str}{note}')
    n += 1
    if n > a.n + a.b // 3: break
