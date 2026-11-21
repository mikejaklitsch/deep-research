"""opsearch.py exe needle... : linear-sweep disassemble .text, print instructions whose operands contain any needle (e.g. 0x280cc)."""
import sys, pefile, capstone
pe = pefile.PE(sys.argv[1], fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.startswith(b'.text'))
code = text.get_data(); va = base + text.VirtualAddress
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.skipdata = True
needles = sys.argv[2:]
for i in md.disasm(code, va):
    if any(n in i.op_str for n in needles):
        print(f"{i.address:08x}  {i.mnemonic:6} {i.op_str}")
