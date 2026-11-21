#!/usr/bin/env python3
"""Name the globals that hold modifier type ids (registrar 0x144cca9c0; other registrars are tagged): every `lea rax, "<name>"` ... `call <registrar>` then
`mov word ptr [rip+X], ax` in .text. Writes modifier_globals.json {global hex: name}. usage: modnames.py"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from eupe import image, BASE, cstr
import capstone
f, secs, *_ = image()
va, vs, ro, rs = secs['.text']
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.skipdata = True
out, last, calls = {}, None, {}
for i in md.disasm(f[ro:ro + rs], BASE + va):
    m, op = i.mnemonic, i.op_str
    if m == 'lea' and '[rip + ' in op:
        t = i.address + i.size + int(op.split('[rip + ')[1].rstrip(']'), 16)
        s = cstr(t - BASE, 80)
        last = s if s and len(s) >= 3 and s.replace('_', '').isalnum() else last
    elif m == 'call':
        prev_call = op
    elif m == 'mov' and op.startswith('word ptr [rip + ') and op.endswith('], ax') and last:
        g = i.address + i.size + int(op.split('[rip + ')[1].split(']')[0], 16)
        out[f'{g:x}'] = last if prev_call == '0x144cca9c0' else f'{last} (id from {prev_call})'
        calls[prev_call] = calls.get(prev_call, 0) + 1
        last = None
json.dump(out, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'modifier_globals.json'), 'w'), indent=0)
print(len(out), 'globals; registrars', sorted(calls.items(), key=lambda kv: -kv[1])[:4])
