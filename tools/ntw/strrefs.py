"""Find code that references given strings in Napoleon.exe (32-bit): scans for the string's VA as a 4-byte immediate."""
import sys, struct, pefile
pe = pefile.PE(sys.argv[1], fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
text = next(s for s in pe.sections if s.Name.startswith(b'.text'))
tstart, tend = text.PointerToRawData, text.PointerToRawData + text.SizeOfRawData
def off2va(off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return base + s.VirtualAddress + off - s.PointerToRawData
for target in sys.argv[2:]:
    pat = target.encode() + b'\0'
    i = data.find(pat)
    while i != -1:
        if data[i-1] == 0:
            va = off2va(i)
            imm = struct.pack('<I', va)
            refs = []
            j = data.find(imm, tstart, tend)
            while j != -1 and len(refs) < 15:
                refs.append(hex(off2va(j)))
                j = data.find(imm, j + 1, tend)
            print(f"{target!r} @ {hex(va)} refs: {refs}")
        i = data.find(pat, i + 1)
