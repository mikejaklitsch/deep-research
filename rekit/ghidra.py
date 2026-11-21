"""Ghidra headless for every target. The only module that calls analyzeHeadless. CONTRACT STUB (task T4).

Ghidra install and JDK: GHIDRA_HOME (default ~/tools/ghidra_12.1.4_PUBLIC); scripts in <root>/ghidra_scripts/.
Project, program, output dir, lock and MAXMEM come from the target's [ghidra] table. Sessions are -readOnly unless
write=True; writers hold the target's lock file (flock) when one is set. One JVM per call: batch addresses.
"""


def headless_cmd(t, script, args, write=False):
    """The argv list for one analyzeHeadless run of `script` with `args` on target t (no side effects)."""
    raise NotImplementedError("T4")


def run(t, script, args, write=False, timeout=900, keep=r"\.java>|ERROR"):
    """Run one headless session; returns (returncode, lines of the log matching `keep`)."""
    raise NotImplementedError("T4")


def decompile(t, addrs, containing=False, out=None, skip_existing=True):
    """Decompile the function at (or containing) each VA into out (default t.ghidra out) as f_<entry hex>.c.
    Returns {requested va: Path or None}. Existing files are not redone when skip_existing."""
    raise NotImplementedError("T4")


def decompile_tree(t, roots, depth=1, max_funcs=50, out=None):
    """DecompileTree.java: roots plus callees breadth first; appends calls.tsv in out. Returns [Path] written."""
    raise NotImplementedError("T4")


def decompile_typed(t, addrs, fields_tsv, sigs_tsv, out=None):
    """DecompileTyped.java in a read-only session: struct layouts applied, nothing saved. Returns [Path]."""
    raise NotImplementedError("T4")


def xrefs(t, addrs):
    """XrefsTo.java (needs an analyzed program): [(target va, from va, ref type, containing function va or None)]."""
    raise NotImplementedError("T4")


def blocks(t, addrs, out_file):
    """BlockStarts.java: basic blocks and call sites of each function into out_file. Returns out_file."""
    raise NotImplementedError("T4")


def export_functions(t, out_file):
    """ExportFunctions.java: every function with size and callees into out_file. Returns out_file."""
    raise NotImplementedError("T4")


def find_vtable(t, mangled, n=20):
    """FindVtable.java: vtable slots of an MSVC RTTI class name (.?AVName@@). Returns [(slot, function va)]."""
    raise NotImplementedError("T4")


def import_exe(exe, name, plugin="", analyze=None):
    """rk target add: copy exe to ~/ghidra_<name>/, fingerprint it, import headless (-noanalysis when the exe is over
    100 MB unless analyze=True), export functions for x86, write targets/<name>.toml. Returns the Target."""
    raise NotImplementedError("T4")


def add_cli(sub):
    """rk ghidra decompile ADDR... [--containing] [--out DIR] [--force] | tree DEPTH MAX ADDR... | typed ADDR...
       | xrefs ADDR... | blocks OUT ADDR... | export OUT | vtable NAME [N];  rk target-add EXE NAME [--plugin P]"""
    pass
