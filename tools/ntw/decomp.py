"""decomp.py 0xADDR ... : decompile functions at the given addresses into ~/ghidra_ntw/out (skip ones already there)
and print the paths.
decomp.py --in 0xADDR ... : decompile the function containing each address (any address inside it); prints
"addr -> entry path"."""
import re
import subprocess
import sys
from pathlib import Path
OUT = Path.home() / "ghidra_ntw/out"
HEADLESS = [str(Path.home() / "tools/ghidra_12.1.4_PUBLIC/support/analyzeHeadless"), str(Path.home() / "ghidra_ntw"),
            "ntw", "-process", "Napoleon.exe", "-noanalysis", "-readOnly", "-scriptPath", str(Path.home() / "tools/gscripts")]
if sys.argv[1:2] == ["--in"]:
    r = subprocess.run(["timeout", "280"] + HEADLESS + ["-postScript", "DecompileContaining.java", str(OUT)] + sys.argv[2:],
                       capture_output=True, text=True)
    for l in r.stdout.splitlines():
        m = re.search(r"(0x[0-9a-fA-F]+) -> (\S+) (\S+)", l)
        if m:
            print(m.group(1), "->", m.group(2), OUT / m.group(3))
        elif "no function" in l:
            print(l.split("> ", 1)[-1])
    sys.exit()
todo = [int(a, 16) for a in sys.argv[1:] if not (OUT / f"f_{int(a, 16):x}.c").exists()]
if todo:
    subprocess.run(["timeout", "280"] + HEADLESS + ["-postScript", "DecompileAt.java", str(OUT)] + [hex(x) for x in todo],
                   capture_output=True)
for a in sys.argv[1:]:
    p = OUT / f"f_{int(a, 16):x}.c"
    print(p, "ok" if p.exists() else "MISSING")
