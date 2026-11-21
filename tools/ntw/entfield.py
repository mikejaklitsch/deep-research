"""entfield.py exe ptr_off field_off... : linear-sweep .text; after each 'mov REG, [X + ptr_off]' (load of a pointer such as
the soldier's battle entity at +0x1e8), print reads '[REG + field_off]' within the next 16 instructions while REG is not
overwritten. --calls: also functions the pointer is passed to (as this or pushed). Example: python3 re/entfield.py Napoleon.exe 0x1e8 0x34 0x38 0x3c"""
import re
import sys

import capstone
import pefile

pe = pefile.PE(sys.argv[1], fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.startswith(b'.text'))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.skipdata = True
ptr = sys.argv[2]
CALLS = "--calls" in sys.argv
fields = [a for a in sys.argv[3:] if a != "--calls"]
ins = list(md.disasm(text.get_data(), base + text.VirtualAddress))
pat = re.compile(r"^(e[a-ds][xip]|e[sd]i), dword ptr \[.*\+ " + ptr + r"\]$")
for k, i in enumerate(ins):
    if i.mnemonic != "mov":
        continue
    m = pat.match(i.op_str)
    if not m:
        continue
    reg = m.group(1)
    for j in ins[k + 1:k + 17]:
        for f in fields:
            if f"[{reg} + {f}]" in j.op_str:
                print(f"{i.address:08x} {i.op_str:40s} -> {j.address:08x} {j.mnemonic} {j.op_str}")
        ops = j.op_str.split(",")
        if ops and ops[0].strip() == reg and j.mnemonic not in ("cmp", "test", "push"):
            break
        if j.mnemonic in ("ret", "jmp", "call"):
            break


def calls_with(reg_ins_k, reg):
    """call targets that get REG as this (ecx) or as a pushed argument within 16 instructions"""
    out = []
    holders = {reg}
    pushed = False
    for j in ins[reg_ins_k + 1:reg_ins_k + 17]:
        ops = [o.strip() for o in j.op_str.split(",")]
        if j.mnemonic == "mov" and len(ops) == 2 and ops[1] in holders:
            holders.add(ops[0])
        if j.mnemonic == "push" and ops[0] in holders:
            pushed = True
        if j.mnemonic == "call":
            if ("ecx" in holders or pushed) and ops[0].startswith("0x"):
                out.append(int(ops[0], 16))
            break
        if j.mnemonic in ("ret", "jmp"):
            break
    return out


if CALLS:
    # second pass: functions the pointer is handed to; print their reads of the fields in the first 40 instructions
    addr_k = {i.address: k for k, i in enumerate(ins)}
    seen = set()
    for k, i in enumerate(ins):
        if i.mnemonic != "mov":
            continue
        m = pat.match(i.op_str)
        if not m:
            continue
        for tgt in calls_with(k, m.group(1)):
            if tgt in seen or tgt not in addr_k:
                continue
            seen.add(tgt)
            for j in ins[addr_k[tgt]:addr_k[tgt] + 40]:
                if any(f"+ {f}]" in j.op_str for f in fields):
                    print(f"call {tgt:08x} (from {i.address:08x}) -> {j.address:08x} {j.mnemonic} {j.op_str}")
                if j.mnemonic == "ret":
                    break
