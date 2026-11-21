#!/usr/bin/env python3
"""Map define globals to names. Each CDefineRegistryHelper class has a method
  mov rcx,rdx; lea rdx,[NS]; lea r8,[NAME]; lea r9,[ADDR]; jmp ...
Writes defines_149.json {"0x14fb7f418": "NAI.AI_BUILDING_PROFIT_MARGIN_THRESHOLD", ...}.
usage: defines.py            (build)   defines.py NAME|0xADDR ...   (look up)"""
import json, os, re, struct, sys
sys.path.insert(0, os.path.dirname(__file__))
from eupe import image, BASE, cstr
OUT = os.path.join(os.path.dirname(__file__), 'defines_149.json')

def build():
    f, secs, *_ = image(); va, vs, ro, rs = secs['.text']
    t = f[ro:ro + rs]; m = {}
    for mt in re.finditer(rb'\x48(?:\x8b\xca|\x89\xd1)\x48\x8d\x15(....)\x4c\x8d\x05(....)\x4c\x8d\x0d(....)\xe9', t, re.S):
        p = va + mt.start()
        ns = p + 10 + struct.unpack('<i', mt.group(1))[0]
        nm = p + 17 + struct.unpack('<i', mt.group(2))[0]
        ad = p + 24 + struct.unpack('<i', mt.group(3))[0]
        m[hex(BASE + ad)] = f'{cstr(ns)}.{cstr(nm)}'
    json.dump(m, open(OUT, 'w'), indent=0); return m

if __name__ == '__main__':
    m = json.load(open(OUT)) if os.path.exists(OUT) and len(sys.argv) > 1 else build()
    if len(sys.argv) == 1: print(len(m), 'defines ->', OUT)
    for q in sys.argv[1:]:
        for a, n in m.items():
            if q.lower() == a or q.upper() in n: print(a, n)
