"""vtdecomp.py 0xVTABLE N [0xVTABLE N ...] : list the first N entries of each vtable in Napoleon.exe (Vanilla) and
decompile every entry not already in ~/ghidra_ntw/out (one Ghidra run). Prints 'vtable+off -> func' lines."""
import struct, subprocess, sys
from pathlib import Path
EXE = "/mnt/d/Program Files (x86)/Steam/steamapps/common/Napoleon Total War - Vanilla/Napoleon.exe"
OUT = Path.home() / "ghidra_ntw/out"
f = open(EXE, "rb").read()
pe = struct.unpack_from("<I", f, 0x3c)[0]; n = struct.unpack_from("<H", f, pe + 6)[0]; opt = struct.unpack_from("<H", f, pe + 20)[0]
base = struct.unpack_from("<I", f, pe + 52)[0]; sec = pe + 24 + opt
secs = [struct.unpack_from("<8sIIII", f, sec + 40 * i) for i in range(n)]
def off(va):
    for _, vs, rva, rs, ro in secs:
        if rva <= va - base < rva + rs: return ro + va - base - rva
todo = []
a = sys.argv[1:]
for vt, cnt in zip(a[::2], a[1::2]):
    vt = int(vt, 16)
    for i in range(int(cnt)):
        fn = struct.unpack_from("<I", f, off(vt + 4 * i))[0]
        print(f"{vt:#x}+{4 * i:#x} -> {fn:#x}")
        if not (OUT / f"f_{fn:x}.c").exists() and fn not in todo: todo.append(fn)
if todo:
    subprocess.run(["timeout", "280", str(Path.home() / "tools/ghidra_12.1.4_PUBLIC/support/analyzeHeadless"),
                    str(Path.home() / "ghidra_ntw"), "ntw", "-process", "Napoleon.exe", "-noanalysis", "-readOnly",
                    "-scriptPath", str(Path.home() / "tools/gscripts"), "-postScript", "DecompileAt.java", str(OUT)]
                   + [hex(x) for x in todo], capture_output=True)
    print(f"decompiled {len(todo)}")
