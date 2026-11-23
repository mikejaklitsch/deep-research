"""rekit MCP server (T13): the pe, disasm and ghidra modules as tools, one target per call.

    ~/.local/share/rekit/venv/bin/python mcp/server.py        # stdio transport

Every tool takes the target name first (rekit.target.names()) and returns plain text. Errors come back as text
starting with "error:" instead of failing the call. Nothing is written to stdout here: stdout carries the protocol.
"""
import functools
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp.server.fastmcp import FastMCP  # noqa: E402

from rekit import annotate, disasm, ghidra, nav, scan, symbols  # noqa: E402
from rekit import match as matcher  # noqa: E402
from rekit import target as T  # noqa: E402
from rekit.cli import fmt, hexaddr  # noqa: E402
from rekit.judge import core as judge_core  # noqa: E402
from rekit.judge.cases import split as judge_split_cases  # noqa: E402
from rekit.judge import replay as judge_replay  # noqa: E402
from rekit.judge import rec as judge_rec  # noqa: E402
from rekit.judge import retwidth  # noqa: E402
from rekit import rtti as rtti_mod  # noqa: E402
from rekit.pe import for_target  # noqa: E402
from rekit.plugins import eu5 as eu5_plugin  # noqa: E402
from rekit.plugins import ntw as ntw_plugin  # noqa: E402
from rekit.judge import seen as judge_seen  # noqa: E402
from rekit.judge import sentinel as judge_sentinel  # noqa: E402
from rekit.judge import stats as judge_stats  # noqa: E402
from rekit import bench as bench_mod  # noqa: E402
from rekit.emu import for_target as emu_for  # noqa: E402

mcp = FastMCP("rekit", log_level="WARNING")


def tool(fn):
    """Register fn as an MCP tool; the known error types become an 'error:' text result."""
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (ValueError, KeyError, FileNotFoundError, RuntimeError) as e:
            return f"error: {e}"
    mcp.tool()(wrapper)
    return wrapper


def _target(name):
    """The loaded target for name. T.load exits the process on an unknown name, so check first."""
    if name not in T.names():
        raise ValueError(f"unknown target {name!r}; known: {', '.join(T.names())}")
    return T.load(name)


def _pe(name):
    return for_target(_target(name))


def _va(addr):
    return hexaddr(addr)


_indexes = {}


def _index(name):
    """The nav.Index for a target, built once per server process."""
    if name not in _indexes:
        _indexes[name] = nav.Index(_target(name))
    return _indexes[name]


def _fn(f):
    return fmt(f) if f is not None else "none"


def _mark(r):
    """Two spaces and the verify note for a hit that is not an instruction operand (same text as rk scan refs)."""
    return f"  {r.note}" if r.verified is False else ""


@tool
def targets() -> str:
    """List the known targets, with whether each game executable exists on disk."""
    rows = []
    for t in T.all_targets():
        ok = "exe ok" if t.exe.exists() else "EXE MISSING"
        rows.append(f"{t.name} {t.plugin} {ok} {t.exe}")
    return "\n".join(rows)


@tool
def pe_info(target: str) -> str:
    """Executable facts for a target: path, bitness, image base, size, md5 and the section table."""
    pe = _pe(target)
    lines = [pe.path, f"bits {pe.bits} base {fmt(pe.base)} size_of_image 0x{pe.size_of_image:x} md5 {pe.md5}"]
    for s in pe.sections:
        lines.append(f"{s.name:8s} {fmt(pe.base + s.rva)} vsize 0x{s.vsize:x} raw 0x{s.raw_size:x}"
                     f"{' X' if s.executable else ''}")
    return "\n".join(lines)


@tool
def func_of(target: str, addr: str) -> str:
    """The entry address of the function that contains addr, or 'none'."""
    va = _va(addr)
    f = _pe(target).func_of(va)
    return f"{fmt(va)} {fmt(f) if f is not None else 'none'}"


@tool
def cstr(target: str, addr: str, n: int = 200) -> str:
    """The NUL-terminated string at addr (at most n bytes), as a Python repr."""
    va = _va(addr)
    return f"{fmt(va)} {_pe(target).cstr(va, n)!r}"


@tool
def find(target: str, text: str, limit: int = 100) -> str:
    """Addresses of a C string (whole, NUL-terminated), or of raw bytes when text is 'hex:<bytes>'."""
    pe = _pe(target)
    hits = pe.find(bytes.fromhex(text[4:])) if text.startswith("hex:") else pe.find_cstr(text)
    return "\n".join(fmt(va) for va in hits[:limit]) or "no matches"


@tool
def ptrs_to(target: str, addr: str, limit: int = 20) -> str:
    """Addresses where the value addr is stored as a pointer."""
    va = _va(addr)
    hits = _pe(target).ptrs_to(va, limit=limit)
    return f"{fmt(va)} " + (" ".join(fmt(v) for v in hits) or "no pointers")


@tool
def read(target: str, addr: str, n: int) -> str:
    """n raw bytes at addr as space-separated hex."""
    return _pe(target).read(_va(addr), n).hex(" ")


@tool
def dis_around(target: str, addr: str, before: int = 40, count: int = 30) -> str:
    """Disassembly around addr; addr is marked with '=>'."""
    va = _va(addr)
    return disasm.render(disasm.around(_pe(target), va, before=before, count=count), mark=va)


@tool
def dis_span(target: str, start: str, end: str) -> str:
    """Disassembly of every instruction in [start, end)."""
    return disasm.render(disasm.span(_pe(target), _va(start), _va(end)))


@tool
def dis_before(target: str, addr: str, n: int = 6) -> str:
    """The n instructions ending with the one at addr; addr is marked with '=>'."""
    va = _va(addr)
    return disasm.render(disasm.before(_pe(target), va, n=n), mark=va)


@tool
def decompile(target: str, addrs: list[str], containing: bool = False) -> str:
    """Ghidra C for each address (the function at it, or containing it when containing is true). Slow: one Ghidra
    session per call, so batch addresses."""
    t = _target(target)
    vas = [_va(a) for a in addrs]
    paths = ghidra.decompile(t, vas, containing=containing)
    parts = []
    for va in vas:
        p = paths.get(va)
        if p is None:
            parts.append(f"== {fmt(va)}: no function\n")
        else:
            parts.append(f"== {fmt(va)} ({p.name})\n{p.read_text(encoding='utf-8', errors='replace')}")
    return "\n".join(parts)


@tool
def xrefs(target: str, addrs: list[str]) -> str:
    """Every reference to each address: 'target <- from type in function'. Needs the Ghidra project."""
    rows = ghidra.xrefs(_target(target), [_va(a) for a in addrs])
    return "\n".join(f"{fmt(to)} <- {fmt(frm)} {kind} in {fmt(fn) if fn is not None else '?'}"
                     for to, frm, kind, fn in rows) or "no references"


# ---- T13.1: scan, nav, annotate, symbols, match, judge ------------------------------------------------------------


@tool
def refs(target: str, addr: str, strict: bool = False) -> str:
    """Code references to one address (rip-relative, absolute, call and jump sites), with the containing function.
    A hit that is not an instruction operand is marked [unverified: ...]; strict hides those hits."""
    va = _va(addr)
    pe = _pe(target)
    rs = scan.verify_all(pe, scan.refs(pe, [va]))
    return "\n".join(f"{fmt(va)} site {fmt(r.site)} {r.kind} func {_fn(r.func)}{_mark(r)}"
                     for r in rs if not (strict and r.verified is False)) or "no references"


@tool
def callers(target: str, addr: str, jumps: bool = True) -> str:
    """E8 calls (and E9 jumps when jumps is true) to one address, with the containing function of each site."""
    va = _va(addr)
    rs = scan.callers(_pe(target), [va], jumps=jumps)
    return "\n".join(f"{fmt(r.target)} {r.kind} {fmt(r.site)} func {_fn(r.func)}" for r in rs) or "no callers"


@tool
def ptrs(target: str, addr: str) -> str:
    """Pointer-size slots outside code that hold addr, with the start of the vtable-like run each one sits in."""
    va = _va(addr)
    rows = scan.pointer_refs(_pe(target), va)
    return "\n".join(f"{fmt(va)} at {fmt(slot)} run {fmt(run)} slot +0x{slot - run:x}"
                     for slot, run in rows) or "no pointers"


@tool
def ops(target: str, value: str) -> str:
    """Instructions that use value as an immediate or displacement operand."""
    lines = scan.operand_search(_pe(target), value=_va(value))
    return "\n".join(f"{fmt(l.address)}  {l.mnemonic} {l.op_str}".rstrip() for l in lines) or "no instructions"


@tool
def offset(target: str, off: str, any_use: bool = False) -> str:
    """Instructions using [reg + off]: the writes to it, or every use when any_use is true; each with its function."""
    pe = _pe(target)
    lines = scan.offset_scan(pe, _va(off), writes_only=not any_use)
    return "\n".join(f"{fmt(l.address)}  {l.mnemonic} {l.op_str}".rstrip() + f"  func {_fn(pe.func_of(l.address))}"
                     for l in lines) or "no instructions"


@tool
def nav_known(target: str, query: str) -> str:
    """Lines already written about an address (e.g. 0x7ee750) or about words in the notes."""
    return nav.known_cmd(_index(target), [query]) or "nothing known"


@tool
def nav_card(target: str, addr: str) -> str:
    """One navigator card for the function at addr: name, size, mark, label, callees and notes."""
    return nav.card(_index(target), _va(addr))


@tool
def nav_show(target: str, addr: str, full: bool = False, part: int = 0) -> str:
    """Known notes, then the decompiled C of the function at addr with callees labelled (part N for long functions)."""
    ix = _index(target)
    a = _va(addr)
    return (nav.known_block(ix, a) + "\n" + nav.show(ix, a, full=full, part=part or None)).strip()


@tool
def nav_search(target: str, pattern: str, limit: int = 200) -> str:
    """Regex search over labels, names and decompiled C; each hit gives the function address."""
    return nav.search(_index(target), pattern, limit=limit) or "no matches"


@tool
def annotate_body(target: str, path: str) -> str:
    """Card view of one decompiled C file on disk (callees labelled, magic numbers named). Nothing is written."""
    t = _target(target)
    ann = annotate.for_target(t)
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return "\n".join(ann.body(ann.callees(text)))


@tool
def symbol_get(target: str, addr: str) -> str:
    """The symbol recorded at addr: label, mark, anchors and what verified it."""
    va = _va(addr)
    s = symbols.for_target(_target(target)).get(va)
    if s is None:
        raise KeyError(f"no symbol at {fmt(va)}")
    return f"{fmt(va)}\t{s.text}\t{s.mark}\t{','.join(s.anchors)}\t{s.verified_by}"


@tool
def symbol_list(target: str, grep: str = "") -> str:
    """Every symbol of a target as 'addr<TAB>label', optionally only labels containing grep (case-insensitive)."""
    syms = symbols.for_target(_target(target))
    rows = [f"{fmt(va)}\t{s.text}" for va, s in sorted(syms.by_addr.items())
            if not grep or grep.lower() in s.text.lower()]
    return "\n".join(rows) or "no symbols"


@tool
def match(addr: str, from_target: str, to_target: str, top: int = 5) -> str:
    """Best matches in to_target for the function at addr in from_target (cross-build matcher; about 15 s)."""
    ta, tb = _target(from_target), _target(to_target)
    va = _va(addr)
    rows = matcher.match(for_target(ta), va, for_target(tb), top, ta.work_dir(), tb.work_dir())
    return "\n".join(f"{fmt(vb)} {sc:.4f} {why}" for vb, sc, why in rows) or "no matches"


@tool
def judge_run(target: str, addr: str) -> str:
    """Replay judge for one function: runs its saved cases against the kernel for that address (EU5 kernels)."""
    t = _target(target)
    cases = t.data_path("cases")
    kernels = t.data_path("kernels")
    if not cases or not kernels:
        raise ValueError("target has no [data] cases or kernels folder")
    va = _va(addr)
    res = judge_core.run_cases(cases, kernels, for_target(t), addr=f"{va:x}")
    if not res:
        return f"no cases for {fmt(va)}"
    return "\n".join(judge_core.line(e) for e in res.values())


@tool
def width(target: str, addr: str) -> str:
    """Return width of the function at addr: u8 (AL only), u32 (all of EAX) or ? (unclear)."""
    va = _va(addr)
    return f"{va:x} {retwidth.width(_pe(target), va)}"


# ---- T13.2: rtti, nav graph, replay, rec spec, scan ports, eu5 define and modifier lookups ------------------------------


def _limited(rows, limit, empty):
    shown = rows[:limit]
    if len(rows) > limit:
        shown.append(f"... {len(rows) - limit} more; narrow the filter")
    return "\n".join(shown) or empty


@tool
def rtti_classes(target: str, grep: str = "", limit: int = 200) -> str:
    """MSVC RTTI class keys with their vtable VAs, only keys containing grep (case-insensitive), at most limit rows."""
    t = _target(target)
    rows = [f"{name} " + " ".join(fmt(v) for v in vts)
            for name, vts in rtti_mod.classes(for_target(t), t.work_dir() / "rtti.json").items()
            if grep.lower() in name.lower()]
    return _limited(rows, limit, "no classes")


@tool
def rtti_vtable(target: str, name: str) -> str:
    """Vtable VAs of one RTTI class and the function VAs in each vtable's slots."""
    t = _target(target)
    rows = rtti_mod.vtable(for_target(t), name, t.work_dir() / "rtti.json")
    if not rows:
        raise KeyError(f"no vtable for class {name!r}")
    return "\n".join(f"{fmt(vt)} " + " ".join(fmt(s) for s in slots) for vt, slots in rows)


@tool
def rtti_owners(target: str, addr: str) -> str:
    """Vtable slots that hold the function at addr: 'class vtable VA slot index'."""
    va = _va(addr)
    t = _target(target)
    rows = rtti_mod.owners(for_target(t), va, t.work_dir() / "rtti.json")
    return "\n".join(f"{n} vtable {fmt(vt)} slot {k}" for n, vt, k in rows) or "no vtable slot holds it"


@tool
def nav_tree(target: str, addr: str, depth: int = 3) -> str:
    """Call tree below the function at addr, one line each; a function already printed is marked (above)."""
    return nav.tree(_index(target), _va(addr), depth)


@tool
def nav_callers(target: str, addr: str) -> str:
    """Functions that call the function at addr, labelled from the navigator index."""
    return nav.callers(_index(target), _va(addr))


@tool
def nav_refs(target: str, addr: str) -> str:
    """Every mention of the function at addr in the notes and mention files: file:line: text."""
    return nav.refs(_index(target), _va(addr))


@tool
def replay(target: str, addr: str, case_dirs: list[str], split: str = "dev") -> str:
    """Replay a function's recorded NTW cases through its registered kernel and give the verdict (PASS, missing_input
    or FAIL). case_dirs are recording folders, e.g. ~/ntw-ai-bridge/runs/rec/<folder>. split 'held' and 'all' need
    REPLAY_LEAD=1 in the server environment, as the CLI does."""
    if split not in ("dev", "held", "all"):
        raise ValueError("split must be dev, held or all")
    if split != "dev" and os.environ.get("REPLAY_LEAD") != "1":
        raise ValueError("held-out cases are for the lead's acceptance run only (REPLAY_LEAD=1)")
    t = _target(target)
    try:
        out = judge_replay.replay(t, addr, case_dirs, split=split)
    except SystemExit as e:              # the replay raises SystemExit for an unregistered address or no cases
        raise ValueError(str(e)) from e
    fk = out["fail_kinds"]
    lines = [f"{out['fn']} {split}: {out['pass']}/{out['cases']} pass {judge_replay.verdict(out)}"
             + (f"; fails {fk}" if fk else "")
             + (f"; blocks run {out['blocks_run']}/{out['blocks']}" if out["blocks"] else "")]
    if out["blocks_never_run"]:
        lines.append("blocks never run: " + " ".join(out["blocks_never_run"][:12]))
    for f in out["fails"]:
        lines.append(f"case {f['case']['id']}: " + "; ".join(f"{k} {d}" for k, d in f["problems"][:3]))
    return "\n".join(lines)


@tool
def rec_spec(target: str, addrs: list[str], callees: bool = False) -> str:
    """Recorder spec text for the functions at addrs, built from their Ghidra decompiles. Nothing is written by this
    tool except the module's own caches."""
    return judge_rec.spec(_target(target), [_va(a) for a in addrs], callees=callees) or "no spec"


@tool
def entfield(target: str, ptr: str, fields: list[str], calls: bool = False) -> str:
    """32-bit NTW: reads of [REG + field] within 16 instructions after each load of [X + ptr] (ptr is an offset such as
    0x1e8). calls also lists the functions the pointer is passed to, with their field reads."""
    return "\n".join(scan.entfield(_pe(target), _va(ptr), [_va(f) for f in fields], calls=calls)) or "no matches"


@tool
def luareg(target: str) -> str:
    """luaL_Reg-style name and function tables in the data sections: each run of name and function pairs."""
    return "\n".join(scan.lua_tables(_pe(target))) or "no tables"


@tool
def eu5_define(target: str, grep: str = "") -> str:
    """EU5 define values as 'VA<TAB>NAMESPACE.NAME' from the define registrations, only names containing grep."""
    d = eu5_plugin.defines(_pe(target))
    rows = [f"{va}\t{name}" for va, name in sorted(d.items(), key=lambda kv: int(kv[0], 16))
            if grep.lower() in name.lower()]
    return _limited(rows, 500, "no defines")


@tool
def eu5_modifier_global(target: str, grep: str = "") -> str:
    """EU5 modifier id globals as 'VA<TAB>name' from the registrar calls, only names containing grep."""
    g = eu5_plugin.modifier_globals(_pe(target))
    rows = [f"0x{va}\t{name}" for va, name in sorted(g.items(), key=lambda kv: int(kv[0], 16))
            if grep.lower() in name.lower()]
    return _limited(rows, 500, "no modifier globals")


# ---- T13.3: eu5 card, ntw anim and kv readers, judge seen / sentinel hits / stats, bench fstrings -----------------


@tool
def eu5_card(target: str, addr: str) -> str:
    """EU5 lambda card for one address: LAMBDA line, captured p values, labelled callees and the decompiled body.
    Starts a Ghidra decompile when the function has none yet."""
    return eu5_plugin.card_text(_target(target), [_va(addr)]).rstrip()


@tool
def ntw_anim(target: str, anim_id: str) -> str:
    """NTW animation name for an id (hex like 0x1fa or decimal like 506), from the table next to RIDER_ATTACK_BLOCKED_1."""
    key = int(anim_id, 0)
    names = ntw_plugin.anim_table(_pe(target))
    if key not in names:
        raise ValueError(f"no animation id {key}")
    return f"{key} 0x{key:x} {names[key]}"


@tool
def ntw_kvmap(target: str, start: str, end: str) -> str:
    """Name to slot offset pairs in one kv block builder, scanned over [start, end): 'name 0xoff' lines."""
    return "\n".join(ntw_plugin.kvmap(_pe(target), _va(start), _va(end))) or "no slots"


@tool
def ntw_kvrefs(target: str, map_path: str, mind: int = 3, limit: int = 100) -> str:
    """Functions ranked by the distinct kv constants they touch, using a kv map file of 'name 0xoff' lines (the
    kvmap output). Rows: 'address count names'; at least mind distinct names per row."""
    slots = ntw_plugin.slot_dict(Path(map_path))
    return _limited(ntw_plugin.kvrefs(_pe(target), slots, mind=mind), limit, "no functions")


@tool
def seen(target: str, addr: str, rec: str, paths: list[str] = []) -> str:
    """Values the recorded inputs took across one function's cases. rec is comma-separated recording folders. With no
    paths: each entry path with its distinct-value count (few = a likely gate). With paths: each one's value counts."""
    return judge_seen.text(_target(target), f"{_va(addr):x}", rec, paths).rstrip()


@tool
def sentinel_hits(target: str, rec_dir: str) -> str:
    """Sentinel trap hits in one recording folder: 'function block count' rows from ai_sentinel.txt. The target is
    checked for its name only; the hits come from the folder."""
    _target(target)
    rows = judge_sentinel.hits(rec_dir)
    return "\n".join(f"{fn} {b} {n}" for fn, b, n in rows) or "no sentinel hits"


@tool
def haiku_stats(target: str, paths: list[str], since: int = 0) -> str:
    """Translation pass totals per recorder era over kloop log files (runs 14 and up are the new recorder). Only
    runs numbered since or higher count. The target is checked for its name only."""
    _target(target)
    return "\n".join(judge_stats.haiku_lines(judge_stats.haiku(paths, since=since)))


@tool
def fstrings(target: str, addrs: list[str]) -> str:
    """For each address: the function containing it and its distinct printable strings referenced inside it."""
    return "\n".join(bench_mod.fstrings(_pe(target), [_va(a) for a in addrs]))


# ---- T14: eu5 defines, modifier globals, define value and hidden defines (rk eu5 ...) --------------------------------


@tool
def eu5_defines(target: str, grep: str = "") -> str:
    """EU5 define values as 'VA<TAB>NAMESPACE.NAME', only names containing grep (capped at 200 lines)."""
    return _limited(eu5_plugin.defines_text(_pe(target), grep), 200, "no defines")


@tool
def eu5_modifier(target: str, key: str) -> str:
    """EU5 modifier id global as '0xVA<TAB>name' for an address (0x...) or for the names containing key."""
    return _limited(eu5_plugin.modifier_text(_pe(target), key, _target(target)), 200, "no match")


@tool
def eu5_define_value(target: str, ns: str, name: str) -> str:
    """Where a define's value lives: its globals with ref counts and up to 12 functions each (then '... (+N more)'), then the vtable slots (capped at 200 lines)."""
    return _limited(eu5_plugin.define_value_text(_pe(target), ns, name, full=False), 200, "no define value")


@tool
def eu5_hidden_defines(target: str) -> str:
    """Defines the engine registers that no vanilla defines file declares, as 'NAMESPACE.NAME' (capped at 200 lines)."""
    game = _target(target).data_path("vanilla_game")
    return _limited(eu5_plugin.hidden_defines(_pe(target), game), 200, "no hidden defines")


# ---- N10: the static decode flow (rk ghidra tree, annotate files, nav unread and label, scan anyrefs and grep, emu call,
# judge split) ------------------------------------------------------------------------------------------------------


@tool
def ghidra_tree(target: str, addrs: list[str], depth: int = 1, max_funcs: int = 50, out: str = "") -> str:
    """Ghidra C for the roots and their callees, breadth first to depth, at most max_funcs functions, in one Ghidra
    session. Writes f_*.c and calls.tsv into out (default the target's ghidra out folder). Returns the new files."""
    paths = ghidra.decompile_tree(_target(target), [_va(a) for a in addrs], depth, max_funcs, out or None)
    return _limited([str(p) for p in paths], 200, "no new files")


@tool
def annotate_files(target: str, paths: list[str], force: bool = False) -> str:
    """Write <name>.ann.c beside each decompiled f_*.c file, or beside each f_*.c in a folder (callees and globals
    labelled). Skips a file whose .ann.c is newer unless force is true. Returns the written paths."""
    ann = annotate.for_target(_target(target))
    rows = []
    for p in paths:
        if os.path.isdir(p):
            rows.append(f"{ann.tree(p, force)} files in {p}")
        else:
            rows.append(ann.file(p, force))
    return _limited(rows, 200, "nothing to annotate")


@tool
def nav_unread(target: str, addr: str, depth: int = 4, all_funcs: bool = False) -> str:
    """Functions in the call tree below addr that have no notes yet (mark S, D or U), biggest first. all_funcs also
    lists helpers with more than 30 callers."""
    return _limited(nav.unread(_index(target), _va(addr), depth, all_funcs).splitlines(), 200, "nothing unread")


@tool
def nav_label(target: str, addr: str, text: str) -> str:
    """Add or replace the curated label of the function at addr in the target's labels file (this writes that file).
    Returns the line written."""
    return nav.set_label(_index(target), _va(addr), text)


@tool
def anyrefs(target: str, addrs: list[str], strict: bool = False) -> str:
    """Every reference to each address: calls and jumps, code references, and stored pointers with their section.
    Code references that are not instruction operands are marked [unverified: ...]; strict hides them."""
    pe = _pe(target)
    rows = []
    for x in addrs:
        t = _va(x)
        for r in scan.callers(pe, [t]):
            rows.append(f"{fmt(t)} {r.kind} {fmt(r.site)} func {_fn(r.func)}")
        for r in scan.verify_all(pe, scan.refs(pe, [t])):
            if not (strict and r.verified is False):
                rows.append(f"{fmt(t)} {r.kind} {fmt(r.site)} func {_fn(r.func)}{_mark(r)}")
        for va in pe.ptrs_to(t):
            rows.append(f"{fmt(t)} ptr {fmt(va)} {pe.section_of(va).name}")
    return _limited(rows, 200, "no references")


@tool
def scan_grep(target: str, regex: str, opcodes: list[str]) -> str:
    """Instructions whose 'mnemonic op_str' matches regex, found through the hex opcode bytes they start with (for
    example ['c3']). Rows: 'address mnemonic operands'; capped at 200 lines."""
    rows = scan.operand_search(_pe(target), regex=regex, opcodes=[int(x, 16) for x in opcodes])
    return _limited([f"{fmt(l.address)}  {l.mnemonic} {l.op_str}".rstrip() for l in rows], 200, "no matches")


@tool
def emu_call(target: str, addr: str, args: list[str] = [], conv: str = "cdecl", limit: int = 5_000_000) -> str:
    """Run the function at addr on the exe image with integer args (decimal or 0x hex). Returns the raw return value
    and the value masked to the bitness. conv: cdecl, stdcall, thiscall or fastcall (x64 is always Win64)."""
    if conv not in ("cdecl", "stdcall", "thiscall", "fastcall"):
        raise ValueError(f"unknown calling convention {conv!r}")
    x = emu_for(_target(target))
    r = x.call(_va(addr), *(int(v, 0) for v in args), conv=conv, limit=limit)
    return f"{r} {fmt(r & x.mask)}"


@tool
def judge_split(target: str, captures: list[str], cases: str = "") -> str:
    """Split capture jsonl files into cases/<addr>.jsonl and update index.json in the cases folder. The folder is cases
    when given, else the target's [data] cases, which this writes. Returns 'addr rows' lines."""
    d = Path(cases) if cases else _target(target).data_path("cases")
    if not d:
        raise ValueError("no cases folder: pass cases or set [data] cases in the target")
    rows = sorted(judge_split_cases(captures, d).items())
    return _limited([f"{a} {n}" for a, n in rows], 200, "no rows")


if __name__ == "__main__":
    mcp.run()
