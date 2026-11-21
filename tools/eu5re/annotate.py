#!/usr/bin/env python3
"""Annotate decompiled C: every 0x14xxxxxxx global becomes /*NAI.DEFINE*/ or /*"string"*/ inline.
Writes <name>.ann.c next to each f_*.c that is newer than its .ann.c. usage: annotate.py DIR | FILE"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(__file__))
from eupe import cstr, BASE
D = json.load(open(os.path.join(os.path.dirname(__file__), 'defines_149.json')))
DI = {int(k, 16): v for k, v in D.items()}
_M = os.path.join(os.path.dirname(__file__), 'modifier_globals.json')
if os.path.exists(_M):
    DI.update({int(k, 16): 'modifier ' + v for k, v in json.load(open(_M)).items() if int(k, 16) not in DI})
pat = re.compile(r'\b((?:_?[A-Za-z]+_|[a-z]*Ram0*)(14[0-9a-f]{7}))\b')
def note(a):
    if a in DI: return DI[a]
    for o in (8, 16):  # second word of a 16-byte define
        if a - o in DI: return DI[a - o] + f'+{o}'
    s = cstr(a - BASE, 80)
    if s and len(s) >= 3 and all(32 <= ord(c) < 127 for c in s): return '"' + s + '"'
    return None
def ann(path):
    out = path[:-2] + '.ann.c'
    if os.path.exists(out) and os.path.getmtime(out) >= os.path.getmtime(path): return
    s = open(path).read()
    s = pat.sub(lambda m: m.group(1) + (f'/*{n}*/' if (n := note(int(m.group(2), 16))) else ''), s)
    open(out, 'w').write(s)
p = sys.argv[1]
if os.path.isdir(p):
    for fn in os.listdir(p):
        if fn.startswith('f_') and fn.endswith('.c') and not fn.endswith('.ann.c'): ann(os.path.join(p, fn))
else: ann(p)
