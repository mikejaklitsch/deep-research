"""Find instructions in Napoleon.exe .text that match a regex on their disassembly, from a byte pattern hint.

    python3 tools/bytescan.py "34, 0xdf|34\\], 0xffffffdf" 80 83     # and [reg+0x34] with ~0x20, opcodes 80/83
Arguments: regex on "mnemonic op_str", then one or more opcode bytes (hex) the instruction starts with.
"""
import re
import sys

import capstone
import pefile

pe = pefile.PE("/home/mjaklitsch/ghidra_ntw/Napoleon.exe", fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
txt = next(s for s in pe.sections if s.Name.startswith(b".text"))
data = txt.get_data()
va0 = base + txt.VirtualAddress
rx = re.compile(sys.argv[1])
ops = [int(x, 16) for x in sys.argv[2:]]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
for op in ops:
    for m in re.finditer(re.escape(bytes([op])), data):
        p = m.start()
        for ins in md.disasm(data[p:p + 16], va0 + p, count=1):
            s = f"{ins.mnemonic} {ins.op_str}"
            if rx.search(s):
                print(f"{ins.address:08x} {s}")
