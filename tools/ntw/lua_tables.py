"""Dump luaL_Reg-style {char* name, fn} tables (>=3 entries) from Napoleon.exe data sections."""
import sys, struct, pefile
pe = pefile.PE(sys.argv[1], fast_load=True)
img = pe.get_memory_mapped_image(); base = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.startswith(b'.text'))
tlo, thi = base + text.VirtualAddress, base + text.VirtualAddress + text.Misc_VirtualSize
def cstr(va):
    o = va - base
    if 0 <= o < len(img) - 1:
        b = img[o:o+64].split(b'\0')[0]
        if 2 <= len(b) < 64 and all(c == 95 or 48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122 for c in b): return b.decode()
for s in pe.sections:
    if s.Name.startswith(b'.text'): continue
    lo = s.VirtualAddress; hi = lo + s.Misc_VirtualSize
    o = lo
    while o < hi - 8:
        run = []
        k = o
        while k < hi - 8:
            n, f = struct.unpack_from('<II', img, k)
            name = cstr(n)
            if name and tlo <= f < thi: run.append((name, f)); k += 8
            else: break
        if len(run) >= 3:
            print(f"== table @ {hex(base+o)} ({len(run)})")
            for name, f in run: print(f"   {name} {hex(f)}")
            o = k
        else:
            o += 4
