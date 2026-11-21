"""Direct callers of a function in Napoleon.exe (E8 rel32 calls), with the few instructions before each call.

    python3 tools/callers.py 0x7ee750 [0x7fd9e0 ...] [--before 3]
"""
import re
import struct
import sys

import capstone
import pefile

pe = pefile.PE("/home/mjaklitsch/ghidra_ntw/Napoleon.exe", fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
txt = next(s for s in pe.sections if s.Name.startswith(b".text"))
data = txt.get_data()
va0 = base + txt.VirtualAddress
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
args = [a for a in sys.argv[1:] if not a.startswith("--")]
nb = int(sys.argv[sys.argv.index("--before") + 1]) if "--before" in sys.argv else 3
targets = [int(a, 16) for a in args if a.startswith("0x")]


def before(p, n):
    """The n instructions ending at offset p, by trying start points back up to 40 bytes and keeping a clean run."""
    for back in range(n * 2, 41):
        ins = list(md.disasm(data[p - back:p], va0 + p - back))
        if ins and ins[-1].address + ins[-1].size == va0 + p and sum(i.size for i in ins) == back:
            return ins[-n:]
    return []


for tgt in targets:
    print(f"== callers of {tgt:08x}")
    for m in re.finditer(b"\xe8", data):
        p = m.start()
        if p + 5 > len(data):
            continue
        rel = struct.unpack_from("<i", data, p + 1)[0]
        if va0 + p + 5 + rel != tgt:
            continue
        pre = "; ".join(f"{i.mnemonic} {i.op_str}" for i in before(p, nb))
        print(f"  {va0 + p:08x}  {pre}")
