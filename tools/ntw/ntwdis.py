"""Disassemble Napoleon.exe at a VA range: dis.py exe start end"""
import sys, pefile, capstone
pe = pefile.PE(sys.argv[1], fast_load=True)
start, end = int(sys.argv[2], 16), int(sys.argv[3], 16)
code = pe.get_memory_mapped_image()[start - pe.OPTIONAL_HEADER.ImageBase: end - pe.OPTIONAL_HEADER.ImageBase]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
strs = {}
img = pe.get_memory_mapped_image()
def s_at(va):
    o = va - pe.OPTIONAL_HEADER.ImageBase
    if 0 <= o < len(img):
        b = img[o:o+60].split(b'\0')[0]
        if len(b) >= 4 and all(32 <= c < 127 for c in b): return b.decode()
for i in md.disasm(code, start):
    note = ''
    for tok in i.op_str.replace('[', ' ').replace(']', ' ').replace(',', ' ').split():
        if tok.startswith('0x') and len(tok) >= 8:
            s = s_at(int(tok, 16))
            if s: note = f'   ; "{s}"'
    print(f"{i.address:08x}  {i.mnemonic:6} {i.op_str}{note}")
