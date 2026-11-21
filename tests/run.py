"""Run every tests/test_*.py function named test_*, then the duplicate-code check. Exit 1 on any failure.
    python tests/run.py [substring]      (venv: ~/.local/share/rekit/venv/bin/python)"""
import ast, importlib.util, sys, time, traceback
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Duplicate check: these capabilities belong to one module each (PLAN.md, T0a).
OWNERS = {
    "pefile import": ({"pe.py"}, lambda n, src: any(isinstance(x, (ast.Import, ast.ImportFrom)) and
                      "pefile" in ast.unparse(x) for x in ast.walk(n))),
    "capstone.Cs(": ({"disasm.py"}, lambda n, src: "Cs(" in src and "capstone" in src),
    "PE header parse": ({"pe.py"}, lambda n, src: "0x3c" in src.lower() and "unpack" in src),
    "analyzeHeadless": ({"ghidra.py"}, lambda n, src: "analyzeHeadless" in src),
}


def dup_check():
    bad = []
    for f in sorted((ROOT / "rekit").rglob("*.py")):
        src = f.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for what, (owners, hit) in OWNERS.items():
            if f.name not in owners and hit(tree, src):
                bad.append(f"{f.relative_to(ROOT)}: {what} belongs only in {', '.join(sorted(owners))}")
    return bad


def main():
    flt = sys.argv[1] if len(sys.argv) > 1 else ""
    fails = n = 0
    for f in sorted((ROOT / "tests").glob("test_*.py")):
        spec = importlib.util.spec_from_file_location(f.stem, f)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        for name in [x for x in dir(m) if x.startswith("test_") and flt in f"{f.stem}.{x}"]:
            n += 1
            t0 = time.time()
            try:
                getattr(m, name)()
                print(f"ok   {f.stem}.{name} ({time.time() - t0:.1f}s)")
            except NotImplementedError as e:
                print(f"TODO {f.stem}.{name}: not implemented ({e})")
                fails += 1
            except Exception:
                fails += 1
                print(f"FAIL {f.stem}.{name}\n{traceback.format_exc(limit=3)}")
    d = dup_check()
    for line in d:
        print("DUP  " + line)
    print(f"{n - fails}/{n} tests passed, {len(d)} duplicate findings")
    sys.exit(1 if fails or d else 0)


if __name__ == "__main__":
    main()
