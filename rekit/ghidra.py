"""Ghidra headless for every target. The only module that calls analyzeHeadless.

Ghidra install and JDK: GHIDRA_HOME (default ~/tools/ghidra_12.1.4_PUBLIC); scripts in <root>/ghidra_scripts/.
Project, program, output dir, lock and MAXMEM come from the target's [ghidra] table. Sessions are -readOnly unless
write=True; every session holds the target's lock file (flock) when one is set, because a shared project (NTW) is
also opened by other tools that take the same lock. One JVM per call: batch addresses.

Environment: GHIDRA_HOME; RK_GHIDRA_MAXMEM overrides the target's maxmem; RK_GHIDRA_PROJECTS is where
`import_exe` creates ghidra_<name>/ (default ~). The full log of the last session is work/<target>/ghidra.log.
The heap is set through GHIDRA_HEADLESS_MAXMEM: Ghidra 12's analyzeHeadless ignores a MAXMEM variable (2G default).
"""
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from . import target as T
from .target import ROOT

SCRIPTS = ROOT / "ghidra_scripts"
BIG_EXE = 100 * 1024 * 1024          # import_exe: above this, -noanalysis unless analyze=True
LOCKED = re.compile(r"LockException|Unable to lock project|[Pp]roject is (?:locked|in use)")
LOCK_RETRIES, LOCK_WAIT = 4, 30


def _headless():
    home = Path(os.path.expanduser(os.environ.get("GHIDRA_HOME", "~/tools/ghidra_12.1.4_PUBLIC")))
    return str(home / "support" / "analyzeHeadless")


def _maxmem(t=None):
    return os.environ.get("RK_GHIDRA_MAXMEM") or (t.ghidra.get("maxmem") if t else None) or "8G"


def _hx(va):
    return f"0x{va:x}"


def headless_cmd(t, script, args, write=False):
    """The argv list for one analyzeHeadless run of `script` with `args` on target t (no side effects)."""
    g = t.ghidra
    lock = t.gpath("lock")
    cmd = ["flock", str(lock)] if lock else []
    cmd += ["env", f"GHIDRA_HEADLESS_MAXMEM={_maxmem(t)}", _headless(), str(t.gpath("project_dir")), g["project_name"],
            "-process", g["program"], "-noanalysis"]
    if not write:
        cmd.append("-readOnly")
    return cmd + ["-scriptPath", str(SCRIPTS), "-postScript", script] + [str(a) for a in args]


def _exec(cmd, cwd, timeout, log_file):
    """Run cmd in its own process group (so a timeout also kills the JVM under flock); returns (rc, output)."""
    p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         errors="replace", start_new_session=True)
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        raise RuntimeError(f"Ghidra session timed out after {timeout} s: {' '.join(cmd[:12])} ...")
    if log_file:
        Path(log_file).write_text(out, encoding="utf-8")
    return p.returncode, out


def _session(cmd, cwd, timeout, keep, log_file):
    """One headless session; when Ghidra reports the project locked by another session, wait and retry."""
    for i in range(LOCK_RETRIES + 1):
        rc, out = _exec(cmd, cwd, timeout, log_file)
        if not LOCKED.search(out):
            break
        if i == LOCK_RETRIES:
            raise RuntimeError(f"Ghidra project still locked after {LOCK_RETRIES} retries (log: {log_file})")
        print(f"rk ghidra: project locked, retry in {LOCK_WAIT} s", file=sys.stderr)
        time.sleep(LOCK_WAIT)
    k = re.compile(keep)
    return rc, [l.rstrip() for l in out.splitlines() if k.search(l)]


def run(t, script, args, write=False, timeout=900, keep=r"\.java>|ERROR"):
    """Run one headless session; returns (returncode, lines of the log matching `keep`)."""
    return _session(headless_cmd(t, script, args, write), t.gpath("project_dir"), timeout, keep,
                    t.work_dir() / "ghidra.log")


def _run_ok(t, script, args, **kw):
    rc, lines = run(t, script, args, **kw)
    if rc != 0:
        raise RuntimeError(f"{script} exited {rc} (log: {t.work_dir() / 'ghidra.log'}): " + " | ".join(lines[-3:]))
    return lines


def _msg(line):
    """The script's message from a log line 'INFO  Script.java> message (GhidraScript)'."""
    m = re.search(r"\.java> (.*?)\s*(?:\(GhidraScript\))?\s*$", line)
    return m.group(1) if m else line


def _out(t, out, key="out"):
    d = Path(out) if out else t.gpath(key)
    if d is None:
        raise ValueError(f"target {t.name} has no ghidra.{key}; pass an output dir")
    d = d.resolve()
    d.mkdir(parents=True, exist_ok=True)
    return d


def decompile(t, addrs, containing=False, out=None, skip_existing=True):
    """Decompile the function at (or containing) each VA into out (default t.ghidra out) as f_<entry hex>.c.
    Returns {requested va: Path or None}. Existing files are not redone when skip_existing."""
    out = _out(t, out)
    res, todo = {}, []
    if containing and skip_existing:
        from .pe import for_target
        pe = for_target(t)
    for va in dict.fromkeys(addrs):
        entry = (pe.func_of(va) if containing and skip_existing else va)
        f = out / f"f_{entry:x}.c" if entry is not None else None
        if skip_existing and f is not None and f.exists():
            res[va] = f
        else:
            todo.append(va)
    if not todo:
        return res
    script = "DecompileContaining.java" if containing else "DecompileAt.java"
    lines = _run_ok(t, script, [str(out)] + [_hx(a) for a in todo])
    got = {}
    for l in map(_msg, lines):
        if containing and (m := re.match(r"(0x[0-9a-fA-F]+) -> (?!no function)\S+ (f_\S+\.c) ", l)):
            got[int(m.group(1), 16)] = out / m.group(2)
        elif not containing and (m := re.match(r"wrote (0x[0-9a-fA-F]+) ", l)):
            got[int(m.group(1), 16)] = out / f"f_{int(m.group(1), 16):x}.c"
    for va in todo:
        res[va] = got.get(va)
    return res


def decompile_tree(t, roots, depth=1, max_funcs=50, out=None):
    """DecompileTree.java: roots plus callees breadth first; appends calls.tsv in out. Returns [Path] written."""
    out = _out(t, out)
    before = set(out.glob("f_*.c"))
    _run_ok(t, "DecompileTree.java", [str(out), depth, max_funcs] + [_hx(a) for a in roots],
            keep=r"decompiled|FAILED|no function|ERROR")
    return sorted(set(out.glob("f_*.c")) - before)


def decompile_typed(t, addrs, fields_tsv, sigs_tsv, out=None):
    """DecompileTyped.java in a read-only session: struct layouts applied, nothing saved. Returns [Path]."""
    out = _out(t, out, "typed_out")
    _run_ok(t, "DecompileTyped.java", [str(out), str(Path(fields_tsv).resolve()), str(Path(sigs_tsv).resolve())]
            + [_hx(a) for a in addrs], keep=r"DecompileTyped.java> (structs|no function)|ERROR|skip")
    return [p for p in (out / f"f_{a:x}.c" for a in dict.fromkeys(addrs)) if p.exists()]


XREF = re.compile(r"XREF (0x[0-9a-fA-F]+) <- ([0-9a-fA-F]+) (\S+) in (?:.*@([0-9a-fA-F]+)|\?)")


def xrefs(t, addrs):
    """XrefsTo.java (needs an analyzed program): [(target va, from va, ref type, containing function va or None)]."""
    if not t.ghidra.get("analyzed"):
        print(f"rk ghidra: {t.name} is not analyzed; XrefsTo sees only references made so far", file=sys.stderr)
    res = []
    for l in _run_ok(t, "XrefsTo.java", [_hx(a) for a in addrs], keep=r"XREF|ERROR"):
        if m := XREF.search(l):
            res.append((int(m.group(1), 16), int(m.group(2), 16), m.group(3),
                        int(m.group(4), 16) if m.group(4) else None))
    return res


def blocks(t, addrs, out_file):
    """BlockStarts.java: basic blocks and call sites of each function into out_file. Returns out_file."""
    out_file = Path(out_file).resolve()
    out_file.parent.mkdir(parents=True, exist_ok=True)
    _run_ok(t, "BlockStarts.java", [str(out_file)] + [_hx(a) for a in addrs])
    return out_file


def export_functions(t, out_file):
    """ExportFunctions.java: every function with size and callees into out_file. Returns out_file."""
    out_file = Path(out_file).resolve()
    out_file.parent.mkdir(parents=True, exist_ok=True)
    _run_ok(t, "ExportFunctions.java", [str(out_file)])
    return out_file


def find_vtable(t, mangled, n=20):
    """FindVtable.java: vtable slots of an MSVC RTTI class name (.?AVName@@). Returns [(slot, function va)].
    The script reads x64 RTTI only. With several vtables (multiple inheritance), the one at COL offset 0 is used."""
    from .pe import for_target
    if for_target(t).bits != 64:
        raise ValueError("FindVtable.java reads x64 RTTI only")
    off, tables = None, {}
    for l in map(_msg, _run_ok(t, "FindVtable.java", [mangled, n])):
        if m := re.match(r"COL 0x[0-9a-f]+ offset=(-?\d+)", l):
            off = int(m.group(1))
        elif l.startswith("VTABLE") and off not in tables:
            tables[off] = [(int(s), int(v, 16)) for s, v in re.findall(r"\[(\d+)\](0x[0-9a-f]+)", l)]
    return tables.get(0) or next(iter(tables.values()), [])


# ---- target add ----------------------------------------------------------------------------------------------------
def _tpath(p):
    """A path for a target file: '~/...' when under home."""
    p, home = Path(p).resolve(), Path.home().resolve()
    return f"~/{p.relative_to(home)}" if p.is_relative_to(home) else str(p)


def _toml(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return hex(v)
    if isinstance(v, list):
        return "[" + ", ".join(_toml(x) for x in v) + "]"
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def import_exe(exe, name, plugin="", analyze=None):
    """rk target add: copy exe to ~/ghidra_<name>/, fingerprint it, import headless (-noanalysis when the exe is over
    100 MB unless analyze=True), export functions for x86, write targets/<name>.toml. Returns the Target."""
    from .pe import PE
    exe = Path(exe).resolve()
    tfile = T.targets_dir() / f"{name}.toml"
    if tfile.exists():
        raise ValueError(f"target {name} exists: {tfile}")
    pe = PE(exe)
    if analyze is None:
        analyze = exe.stat().st_size <= BIG_EXE
    proj = Path(os.path.expanduser(os.environ.get("RK_GHIDRA_PROJECTS", "~"))) / f"ghidra_{name}"
    proj.mkdir(parents=True, exist_ok=True)
    copy = proj / exe.name
    if not copy.exists():
        shutil.copy2(exe, copy)
    pname = re.sub(r"[^A-Za-z0-9_-]", "_", name)
    funcs = proj / "functions.txt" if pe.bits == 32 else None
    cmd = ["env", f"GHIDRA_HEADLESS_MAXMEM={_maxmem()}", _headless(), str(proj), pname, "-import", str(copy),
           "-scriptPath", str(SCRIPTS)]
    if not analyze:
        cmd.append("-noanalysis")
    if funcs:
        cmd += ["-postScript", "ExportFunctions.java", str(funcs)]
    rc, lines = _session(cmd, proj, 3600, r"\.java>|ERROR|REPORT", proj / "import.log")
    if rc != 0 or not any("Import succeeded" in l for l in lines):
        raise RuntimeError(f"import failed (rc {rc}, log {proj / 'import.log'}): " + " | ".join(lines[-3:]))
    ghidra = {"project_dir": _tpath(proj), "project_name": pname, "program": copy.name,
              "out": _tpath(proj / "out"), "analyzed": bool(analyze),
              "maxmem": "12G" if exe.stat().st_size > BIG_EXE else "8G"}
    data = {"functions": _tpath(funcs)} if funcs else {}
    lines = [f"# Added by rk target-add from {exe}", f"name = {_toml(name)}", f"game = {_toml(plugin)}",
             f"plugin = {_toml(plugin)}", f"exe = {_toml(_tpath(copy))}", f"md5 = {_toml(pe.md5)}",
             f"module_size = {_toml(pe.size_of_image)}", f"process = {_toml(exe.name)}", "", "[ghidra]"]
    lines += [f"{k} = {_toml(v)}" for k, v in ghidra.items()] + ["", "[data]"]
    lines += [f"{k} = {_toml(v)}" for k, v in data.items()] + ["notes = []", ""]
    tfile.parent.mkdir(parents=True, exist_ok=True)
    tfile.write_text("\n".join(lines), encoding="utf-8")
    return T.load(name)


# ---- CLI -----------------------------------------------------------------------------------------------------------
def add_cli(sub):
    """rk ghidra decompile ADDR... [--containing] [--out DIR] [--force] | tree DEPTH MAX ADDR... | typed ADDR...
       | xrefs ADDR... | blocks OUT ADDR... | export OUT | vtable NAME [N];  rk target-add EXE NAME [--plugin P]"""
    from .cli import hexaddr, fmt

    def tg(a):
        return T.load(a.target)

    p = sub.add_parser("ghidra", help="Ghidra headless: decompile, tree, typed, xrefs, blocks, export, vtable") \
        .add_subparsers(dest="cmd", required=True)

    def c_decompile(a):
        for va, f in decompile(tg(a), [hexaddr(x) for x in a.addrs], a.containing, a.out, not a.force).items():
            print(fmt(va), f if f else "none")
    c = p.add_parser("decompile", help="function at (or containing) each address -> OUT/f_<entry>.c")
    c.add_argument("addrs", nargs="+")
    c.add_argument("--containing", action="store_true", help="the function containing each address")
    c.add_argument("--out", help="output dir (default the target's ghidra.out)")
    c.add_argument("--force", action="store_true", help="redo files that exist")
    c.set_defaults(func=c_decompile)

    def c_tree(a):
        for f in decompile_tree(tg(a), [hexaddr(x) for x in a.addrs], a.depth, a.max, a.out):
            print(f)
    c = p.add_parser("tree", help="roots and callees breadth first; appends calls.tsv")
    c.add_argument("depth", type=int)
    c.add_argument("max", type=int)
    c.add_argument("addrs", nargs="+")
    c.add_argument("--out")
    c.set_defaults(func=c_tree)

    def c_typed(a):
        t = tg(a)
        fd = t.data_path("fields")
        fields, sigs = a.fields or (fd and fd / "fields.tsv"), a.sigs or (fd and fd / "sigs.tsv")
        if not fields or not sigs:
            raise ValueError("pass --fields and --sigs (the target has no data.fields)")
        addrs = [hexaddr(x) for x in a.addrs]
        if a.file:
            addrs += [hexaddr(x) for x in open(a.file).read().split()]
        for f in decompile_typed(t, addrs, fields, sigs, a.out):
            print(f)
    c = p.add_parser("typed", help="decompile with struct layouts applied (read-only, nothing saved)")
    c.add_argument("addrs", nargs="*")
    c.add_argument("--file", help="more addresses, one hex address per line")
    c.add_argument("--fields", help="fields.tsv (default <data.fields>/fields.tsv)")
    c.add_argument("--sigs", help="sigs.tsv (default <data.fields>/sigs.tsv)")
    c.add_argument("--out", help="output dir (default the target's ghidra.typed_out)")
    c.set_defaults(func=c_typed)

    def c_xrefs(a):
        for to, frm, kind, fn in xrefs(tg(a), [hexaddr(x) for x in a.addrs]):
            print(fmt(to), fmt(frm), kind, fmt(fn) if fn is not None else "?")
    c = p.add_parser("xrefs", help="references to each address: target from type function (analyzed programs)")
    c.add_argument("addrs", nargs="+")
    c.set_defaults(func=c_xrefs)

    def c_blocks(a):
        print(blocks(tg(a), [hexaddr(x) for x in a.addrs], a.out_file))
    c = p.add_parser("blocks", help="basic blocks and call sites of each function into OUT")
    c.add_argument("out_file")
    c.add_argument("addrs", nargs="+")
    c.set_defaults(func=c_blocks)

    def c_export(a):
        print(export_functions(tg(a), a.out_file))
    c = p.add_parser("export", help="every function: entry size name flag callees... into OUT")
    c.add_argument("out_file")
    c.set_defaults(func=c_export)

    def c_vtable(a):
        for slot, va in find_vtable(tg(a), a.name, a.n):
            print(slot, fmt(va))
    c = p.add_parser("vtable", help="vtable slots of an MSVC RTTI class name (.?AVName@@), x64")
    c.add_argument("name")
    c.add_argument("n", type=int, nargs="?", default=20)
    c.set_defaults(func=c_vtable)

    def c_target_add(a):
        t = import_exe(a.exe, a.name, a.plugin, a.analyze)
        print(t.file)
    c = sub.add_parser("target-add", help="copy an exe, fingerprint it, import it into Ghidra, write targets/NAME.toml")
    c.add_argument("exe")
    c.add_argument("name")
    c.add_argument("--plugin", default="")
    g = c.add_mutually_exclusive_group()
    g.add_argument("--analyze", dest="analyze", action="store_true", default=None, help="full analysis even if big")
    g.add_argument("--no-analyze", dest="analyze", action="store_false", help="import with -noanalysis")
    c.set_defaults(func=c_target_add)
