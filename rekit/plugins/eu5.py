"""EU5 plugin: define names, modifier id globals and fixed-point magic constants for rekit.annotate.

    defines(pe)          {"0x14fb7f418": "NAI.AI_BUILDING_PROFIT_MARGIN_THRESHOLD"}   1.4.3+ registrar pattern
    modifier_globals(pe) {"14fb2d3e1": "Accept (id from 0x140b14990)"}                  modifier id globals
    register(ann, t)     fills ann.global_hooks and ann.magic; the two tables are cached in work/<target>/

Ported from tools/eu5re/defines.py and tools/eu5re/modnames.py (goldens: tests/golden/t5b/README.md). modnames.py
decoded with capstone; here the instruction boundary and length come from rekit.scan.containing.
"""
import ast
import json
import os
import re
import sys

from .. import annotate as A
from .. import bench as B
from .. import ghidra as G
from .. import nav as NAV
from .. import pe as PE
from .. import disasm as D
from .. import rtti as RT
from .. import scan as SC

REGISTRAR = 0x144CCA9C0      # the registrar whose id globals are not tagged
MAGIC = {
    # Fixed-point magic constants as card.py named them (2^30 fixed point, 1e5 scaled values).
    "0x29f16b11c6d1e109": "/1e5 (magic)", "-0x29f16b11c6d1e109": "/1e5 (magic)", "0xa7c5ac471b48": "/1e5 (magic)",
    "0xc340": "from_1e5 half", "0xb504f333": "mul_1e5 overflow guard", "0x16a09e667": "mul_1e5 overflow guard",
    "0x7fffffffdfffffff": "div_fx reciprocal", "0x40000000": "1.0", "-0x40000000": "-1.0", "0x20000000": "0.5",
    "0x30d4000000000": "from_1e5 range limit", "-0x30d4000000000": "from_1e5 range limit",
    "0x7fffffffffffffff": "I64_MAX", "-0x8000000000000000": "I64_MIN", "0x14fb292c8": "null object",
}

# Define registrar setup: lea rdx,[ns]; lea r8,[name]; lea r9,[addr]; jmp (the 1.4.3+ layout). Offsets of the three
# disp32 fields from the match start: 6, 13 and 20; each instruction ends 4, 7 and 10 bytes after its field.
DEFINE_RE = re.compile(rb"\x48(?:\x8b\xca|\x89\xd1)\x48\x8d\x15(....)\x4c\x8d\x05(....)\x4c\x8d\x0d(....)\xe9", re.S)
LEA_RE = re.compile(rb"[\x40-\x4f]?\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")   # lea reg, [rip+d]
MOV_W_RE = re.compile(rb"\x66\x89\x05")                                        # mov word ptr [rip+d], ax
CALL_RE = re.compile(rb"\xe8")                                                  # call rel32
CALL_IND_RE = re.compile(rb"\xff\x15")                                          # call qword ptr [rip+d]


def defines(pe):
    """{hex VA of the define's value: 'NAMESPACE.NAME'} from the CDefineRegistryHelper registrations in .text."""
    sec = pe.text()
    t = bytes(pe.bytes_of(sec))
    out = {}
    for m in DEFINE_RE.finditer(t):
        p = pe.base + sec.rva + m.start()
        ns = p + 10 + pe.s32(p + 6)
        nm = p + 17 + pe.s32(p + 13)
        ad = p + 24 + pe.s32(p + 20)
        out[f"0x{ad:x}"] = f"{pe.cstr(ns)}.{pe.cstr(nm)}"
    return out


def _events(pe):
    """(VA, kind, value) of every lea rip, mov word ptr [rip], ax and call in .text, in address order. A call's value is
    its operand as modnames.py printed it: '0x<target>' for E8, 'qword ptr [rip + 0x<d>]' for FF 15.
    Candidates are byte matches; each is kept only when rekit.scan decodes an instruction of that kind starting there."""
    sec = pe.text()
    t = bytes(pe.bytes_of(sec))
    base = pe.base + sec.rva
    ev = []
    for rx, kind, mnem in ((LEA_RE, "lea", "lea"), (MOV_W_RE, "mov", "mov"), (CALL_RE, "call", "call"),
                           (CALL_IND_RE, "call", "call")):
        for m in rx.finditer(t):
            va = base + m.start()
            ins = SC.containing(pe, va)
            if not ins or ins[0] != va or ins[2] != mnem:
                continue
            end = va + ins[1]
            if kind == "call" and t[m.start()] == 0xE8:
                ev.append((va, kind, f"0x{pe.s32(va + 1) + va + 5:x}"))
            elif kind == "call":
                d = pe.s32(end - 4)
                ev.append((va, kind, f"qword ptr [rip + 0x{d:x}]" if d >= 0 else f"qword ptr [rip - 0x{-d:x}]"))
            else:
                ev.append((va, kind, end + pe.s32(end - 4)))
    ev.sort()
    return ev


def modifier_globals(pe):
    """{hex VA of a modifier id global: name} for the globals a registrar call stores ax into (modnames.py rules):
    the last rip-relative lea string before the store names it; the last direct call before it is the registrar."""
    last, prev, out = None, None, {}
    for va, kind, target in _events(pe):
        if kind == "lea":
            s = pe.cstr(target, 80)
            # ASCII only: a lea into code or binary data gives latin1 'letters' that modnames.py never named
            last = s if s and len(s) >= 3 and s.isascii() and s.replace("_", "").isalnum() else last
        elif kind == "call":
            prev = target
        elif last:
            out[f"{target:x}"] = last if prev == f"0x{REGISTRAR:x}" else f"{last} (id from {prev})"
            last = None
    return out


def define_hook(table):
    """Note for a global: its define, or the second or third word of a 16-byte define ('NAI.X+8')."""
    def hook(va):
        if va in table:
            return table[va]
        for o in (8, 16):
            if va - o in table:
                return table[va - o] + f"+{o}"
        return None
    return hook


def _cached(t, name, compute):
    """compute(pe) for target t, kept in work/<target>/<name>.json; the cache is used only for the same md5."""
    f = t.work_dir() / f"{name}.json"
    if f.exists():
        c = json.loads(f.read_text(encoding="utf-8"))
        if t.md5 and c.get("md5") == t.md5:
            return c["data"]
    data = compute(PE.for_target(t))
    f.write_text(json.dumps({"md5": t.md5, "data": data}, indent=0), encoding="utf-8")
    return data


def register(ann, t):
    table = {int(k, 16): v for k, v in _cached(t, "defines", defines).items()}
    for k, v in _cached(t, "modifier_globals", modifier_globals).items():
        table.setdefault(int(k, 16), "modifier " + v)
    ann.global_hooks.append(define_hook(table))
    ann.magic.update(MAGIC)


# ---- hidden defines and define value globals (T5b; pp re/hidden_defines.py, re/define_value.py) ----------------------
REG_CLASS = re.compile(r"CDefineRegistryHelper_([A-Za-z0-9_]+)@NDefines")
DEF_TOKEN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\{)?|(\{)|(\})")


def vanilla_defines(game):
    """{'NS.NAME': file} for every define in a defines/ .txt under the vanilla game folder (first file wins)."""
    out = {}
    for p in game.rglob("*.txt"):
        if "defines" not in p.parts:
            continue
        txt = re.sub(r"#[^\n]*", "", p.read_text(encoding="utf-8-sig", errors="replace"))
        depth, cur = 0, None
        for name, brace, ob, cb in DEF_TOKEN.findall(txt):
            if name:
                if brace:
                    if depth == 0:
                        cur = name
                    elif depth == 1 and cur:
                        out.setdefault(f"{cur}.{name}", str(p))
                    depth += 1
                elif depth == 1 and cur:
                    out.setdefault(f"{cur}.{name}", str(p))
            elif ob:
                depth += 1
            elif cb:
                depth -= 1
                if depth == 0:
                    cur = None
    return out


def _split_define(s, known):
    """(namespace, name) of a registered class suffix: a vanilla namespace prefix, else the N<Words> shape."""
    for ns in known:
        if s.startswith(ns) and len(s) > len(ns) and (s[len(ns)].isupper() or s[len(ns)].isdigit()):
            return ns, s[len(ns):]
    m = re.match(r"(N(?:[A-Z][a-z0-9]+)+)([A-Z0-9_].*)", s)
    return (m.group(1), m.group(2)) if m else ("?", s)


def hidden_defines(pe, game):
    """Sorted 'NS.NAME' of the defines the engine registers (RTTI class CDefineRegistryHelper_<NS><NAME>) that no
    vanilla defines file under `game` declares."""
    vanilla = vanilla_defines(game)
    known = sorted({k.split(".")[0] for k in vanilla}, key=len, reverse=True)
    reg = {m.group(1) for k in RT.classes(pe) if (m := REG_CLASS.fullmatch(k))}
    registered = {".".join(_split_define(s, known)) for s in reg}
    return sorted(registered - set(vanilla))


def define_value_map(pe, game):
    """{value VA hex: ['NS.NAME', ...]} for the pre-1.4.1 registry (define_value_map.py): in each CDefineRegistryHelper_
    <NS><NAME> class, the .data globals that its first 8 vtable methods touch (up to ret or int3) hold the define's
    value. Names are the RTTI class names, split with the namespaces of the vanilla defines files under `game`."""
    known = sorted({k.split(".")[0] for k in vanilla_defines(game)}, key=len, reverse=True)
    out = {}
    for vt, key, slots in RT.index(pe):
        m = REG_CLASS.fullmatch(key)
        if not m:
            continue
        name = ".".join(_split_define(m.group(1), known))
        for fn in slots[:8]:
            for ln in D.decode(pe, fn, 160):
                if "rip" in ln.op_str and ln.target is not None:
                    s = pe.section_of(ln.target)
                    if s and s.name == ".data":
                        out.setdefault(f"0x{ln.target:x}", set()).add(name)
                if ln.mnemonic in ("ret", "int3"):
                    break
    return {k: sorted(v) for k, v in out.items()}


def define_value(pe, ns, name):
    """Where a define's VALUE lives (define_value.py): for the first 8 slots of each vtable of the class
    CDefineRegistryHelper_<NS><NAME>, every RIP-relative operand up to ret or int3, then the functions that reference
    those addresses. Returns {"vtables": {vt: [[slot, fn, [operand VA, ...]], ...]},
    "globals": {operand VA: {"refs": n, "funcs": [function VA, ...]}}}, all as hex strings."""
    vtables, ops = {}, set()
    for vt, slots in RT.vtable(pe, f"CDefineRegistryHelper_{ns}{name}@NDefines"):
        rows = []
        for k, fn in enumerate(slots[:8]):
            gl = []
            for ln in D.decode(pe, fn, 160):
                if "rip" in ln.op_str and ln.target is not None:
                    gl.append(ln.target)
                if ln.mnemonic in ("ret", "int3"):
                    break
            rows.append([k, f"0x{fn:x}", [f"0x{g:x}" for g in gl]])
            ops.update(gl)
        vtables[f"0x{vt:x}"] = rows
    refs = {f"0x{g:x}": {"refs": 0, "funcs": set()} for g in ops}
    for r in SC.refs(pe, sorted(ops)):
        g = refs[f"0x{r.target:x}"]
        g["refs"] += 1
        if r.func:
            g["funcs"].add(f"0x{r.func:x}")
    for g in refs.values():
        g["funcs"] = sorted(g["funcs"])
    return {"vtables": vtables, "globals": dict(sorted(refs.items()))}


# ---- lambda card (T7d; old tools/eu5re/card.py) ---------------------------------------------------------------------
CARD_NOTE = ("NOTE: Ghidra splits stack arrays. A local declared right after an array can be one of its slots:\n"
             "  alStack_170[3] and lStack_158 are the same slot (0x170 - 0x158 = 0x18 = 3 * 8). Writes to it set that p.\n")
USED = {0: "p0", 1: "p0", 2: "p0 p1 p2 p3", 3: "p0 p1 p2", 4: "p0 p1 p2 p3", 5: "p0 p1 p2 p3 p4"}
CARD_CALL_RE = re.compile(r"FUN_(1[0-9a-f]{8})")


def _cases(t):
    """The case index {hex addr: [[kind, [p...]], ...]} from index.json in the target's [data] cases dir, or {}."""
    d = t.data_path("cases")
    p = d / "index.json" if d else None
    return json.loads(p.read_text(encoding="utf-8")) if p and p.exists() else {}


def _decompiled(t, a):
    """Raw Ghidra text of f_<a>.c; one Ghidra session when it is missing, unless RK_SKIP_GHIDRA is set. None if absent."""
    f = t.gpath("out") / f"f_{a:x}.c"
    if not f.exists() and not os.environ.get("RK_SKIP_GHIDRA"):
        G.decompile(t, [a])
    return f.read_text(encoding="utf-8", errors="replace") if f.exists() else None


def card(t, addr, cases=None):
    """Card block for one lambda (no header): LAMBDA line, captured p values, labelled callees, decompile body.
    cases defaults to _cases(t)."""
    cases = _cases(t) if cases is None else cases
    a = f"{addr:x}"
    rows = [(k, [int(v) for v in p]) for k, p in cases.get(a, [])]
    kind = rows[0][0] if rows else "?"
    L = [f"LAMBDA {a}  kind {kind}  return {USED.get(kind, '?')} (2^30 fixed point, 1.0 = 0x40000000)"]
    for _, p in rows[:4]:
        L.append("  case p: " + " ".join(f"{v / (1 << 30):.6g}" for v in p[:5]))
    raw = _decompiled(t, addr)
    if raw is None:
        return "\n".join(L + [f"(no decompile: Ghidra wrote no f_{a}.c)"])
    ann = A.for_target(t)
    body = ann.body(ann.globals_(raw))
    for c in sorted(set(CARD_CALL_RE.findall("\n".join(body))) - {a}):
        lab = ann.symbols.label(int(c, 16))
        L.append(f"  callee {c}: {lab or 'unlabelled: call it with x.call(0x' + c + ', ...)'}")
    return "\n".join(L + body)


def card_text(t, addrs, cases=None):
    """What `rk eu5 card` prints: the NOTE once, then one card per address, each followed by a blank line. An address
    with a case file gets the LAMBDA card; any other address gets the SCORER card."""
    cases = _cases(t) if cases is None else cases
    return CARD_NOTE + "".join((card(t, a, cases) if f"{a:x}" in cases else scorer_card(t, a)) + "\n\n" for a in addrs)


# ---- scorer card (N5): a function with no case file, such as an AI scorer ---------------------------------------------
MODIFIER_PREFIX = "modifier "


def _hook_note(ann, va):
    """The plugin note for a global (define or modifier id), tried in global_hooks order as the annotate pass does."""
    for h in ann.global_hooks:
        n = h(va)
        if n is not None:
            return n
    return None


def _rip_targets(pe, a, size):
    """Operand VAs of the RIP-relative instructions in [a, a + size), in address order."""
    return [ln.target for ln in D.decode(pe, a, size) if "rip" in ln.op_str and ln.target is not None]


def breakdown_strings(pe, addrs):
    """{VA: [printable strings]} that bench.fstrings finds in each function. An AI scorer's debug breakdown text is among
    them, next to the other strings the function references."""
    out = {}
    for line in B.fstrings(pe, addrs):
        head, lst = line.split("]: ", 1)
        out[int(head.split()[0], 16)] = ast.literal_eval(lst)
    return out


def _has_calls_cache(t, pe):
    """True when the cached E8 call graph exists (nav.callers reads it); otherwise callers come from a scan."""
    return (t.work_dir() / f"calls_e8_{t.md5 or pe.md5}.npz").exists()


def scorer_card(t, addr):
    """Card for a function with no case file: size, callers, vtable slot, breakdown strings, the defines and modifier
    ids it reads, the line that tests the ai_debug global, and the part count for rk nav show."""
    pe = PE.for_target(t)
    ix = NAV.Index(t)
    a = addr
    size = ix.size.get(a, 0)
    L = [f"SCORER {a:x}  size {size} bytes"]
    if _has_calls_cache(t, pe):
        n = len(ix.callers.get(a, ()))
        cl = NAV.callers(ix, a).splitlines() if n else []
    else:
        cl = sorted({f"{r.func:08x}" for r in SC.callers(pe, [a]) if r.func})
        n = len(cl)
    L.append(f"callers ({n}):" if n else "callers: none (vtable / pointer)")
    L += ["  " + c for c in cl]
    own = RT.owners(pe, a, cache=t.work_dir() / "rtti.json")
    L.append("vtable: " + ("; ".join(f"{k} slot {s} (vtable 0x{vt:x})" for k, vt, s in own) if own else "none"))
    ss = breakdown_strings(pe, [a]).get(a, [])
    L.append("breakdown strings: " + (" | ".join(ss[:25]) if ss else "none"))
    ann = A.for_target(t, pe)
    notes = [n for n in (_hook_note(ann, va) for va in dict.fromkeys(_rip_targets(pe, a, size))) if n]
    L.append("defines read: " + (" ".join(sorted({n for n in notes if not n.startswith(MODIFIER_PREFIX)})) or "none"))
    L.append("modifier ids read: " + (" | ".join(sorted({n[len(MODIFIER_PREFIX):] for n in notes
                                                       if n.startswith(MODIFIER_PREFIX)})) or "none"))
    raw = _decompiled(t, a)                 # plain Ghidra text: the global names the gate search needs
    ai = t.data.get("ai_debug")
    hit = next(((i, l) for i, l in enumerate((raw or "").splitlines(), 1)
                if ai and re.search(rf"Ram{ai:016x}(?![0-9a-f])", l)), None)
    L.append("ai_debug gate: " + (f"line {hit[0]}: {hit[1].strip()[:200]}" if hit else "none"))
    if ix.code(a) is None:
        L.append(f"(no decompile: Ghidra wrote no f_{a:x}.c; parts unknown)")
    else:
        # nav.show annotates callee labels before it cuts parts, and the labels change the cut (braces in notes count),
        # so the count comes from its own part header rather than from split_parts on the plain text
        parts = int(re.search(r"part \d+ of (\d+)", NAV.show(ix, a, part=1)).group(1))
        L.append(f"parts: {parts} (rk nav show {a:x} --part N, N = 1..{parts})")
    return "\n".join(L)


# ---- scorer survey (N6): the functions that read the ai_debug global -------------------------------------------------
def scorer_rows(t):
    """[{va, size, mark, label, strings}] for each function that references the target's ai_debug global ([data]
    ai_debug). strings are the first breakdown strings bench.fstrings finds in the function."""
    pe = PE.for_target(t)
    ai = t.data.get("ai_debug")
    if not ai:
        raise SystemExit(f"{t.name}: no [data] ai_debug in {t.file}")
    ix = NAV.Index(t)
    readers = sorted({r.func for r in SC.refs(pe, [ai]) if r.func})
    strs = breakdown_strings(pe, readers)
    rows = []
    for a in readers:
        size = ix.size.get(a, 0)
        rows.append({"va": a, "size": size, "mark": ix.mark(a), "label": ix.label(a, 60),
                     "strings": strs.get(a, []), "kind": scorer_kind(size, a in ix.size, strs.get(a, []))})
    return rows


UTILITY_WORDS = ("utility", "estimated", "satisfaction", "score")     # breakdown strings of an AI scorer card
STUB_BYTES = 64


def scorer_kind(size, is_start, strings):
    """'scorer' when a breakdown string of the utility kind (UTILITY_WORDS, any case) is among the function's strings;
    'stub' when its size is under STUB_BYTES or it is not a function start in the function list; else 'other'."""
    if any(w in s.lower() for s in strings for w in UTILITY_WORDS):
        return "scorer"
    if size < STUB_BYTES or not is_start:
        return "stub"
    return "other"


SCORER_KINDS = ("scorer", "stub", "other")


def scorer_text(rows, grep="", kind=None):
    """One line per row: 'VA  size  mark  label  | first strings  kind'; grep (case-insensitive) keeps rows whose strings
    or label contain it; kind keeps one class of scorer_kind."""
    g = grep.lower()
    out = []
    for r in rows:
        if kind and r["kind"] != kind:
            continue
        if g and not (g in r["label"].lower() or any(g in s.lower() for s in r["strings"])):
            continue
        ss = " | ".join(r["strings"][:3])
        out.append(f"{r['va']:x}  {r['size']:6d}  {r['mark']}  {r['label']}  {ss}  {r['kind']}".rstrip())
    return out


def scorer_tasks(rows):
    """Task lines (hex, no 0x, one per line) of the scorer rows that nav does not mark K (described)."""
    return [f"{r['va']:x}" for r in rows if r["kind"] == "scorer" and r["mark"] != "K"]


# ---- text views for the CLI and MCP tools (rk eu5 defines / modifier / define-value / hidden-defines) -----------------
def defines_text(pe, grep=""):
    """'VA<TAB>NS.NAME' lines of defines(pe) by address, only names containing grep (case-insensitive)."""
    return [f"{va}\t{name}" for va, name in sorted(defines(pe).items(), key=lambda kv: int(kv[0], 16))
            if grep.lower() in name.lower()]


def modifier_text(pe, key, t=None):
    """'0xVA<TAB>name' lines of modifier_globals(pe): key is a global's address (0x...) if one matches, else the names
    containing key (case-insensitive). With the target t the table comes from the work/ cache that register() uses."""
    mg = _cached(t, "modifier_globals", modifier_globals) if t is not None else modifier_globals(pe)
    g = {int(k, 16): v for k, v in mg.items()}
    try:
        va = int(key, 16)
    except ValueError:
        va = None
    rows = [(va, g[va])] if va in g else [(k, v) for k, v in sorted(g.items()) if key.lower() in v.lower()]
    return [f"0x{k:x}\t{v}" for k, v in rows]


DEFINE_VALUE_FUNCS_SHOWN = 12


def define_value_text(pe, ns, name, full=False):
    """Lines of define_value(pe, ns, name): each global with its ref count and functions, then the vtable slots.
    Shows at most DEFINE_VALUE_FUNCS_SHOWN function addresses per global unless full is True."""
    d = define_value(pe, ns, name)
    out = []
    for va, g in d["globals"].items():
        fns = g["funcs"] if full else g["funcs"][:DEFINE_VALUE_FUNCS_SHOWN]
        more = "" if full or len(g["funcs"]) <= DEFINE_VALUE_FUNCS_SHOWN else f" ... (+{len(g['funcs']) - DEFINE_VALUE_FUNCS_SHOWN} more)"
        out.append(f"{va}\trefs {g['refs']}\tfuncs {' '.join(fns)}{more}".rstrip())
    for vt, rows in d["vtables"].items():
        out.append(f"vtable {vt}")
        for k, fn, ops in rows:
            out.append(f"  slot {k} {fn} {' '.join(ops)}".rstrip())
    return out


def add_cli(sub):
    from ..cli import hexaddr
    from .. import target as T
    p = sub.add_parser("eu5", help="EU5 views: card, defines, modifier, define-value, hidden-defines")
    s = p.add_subparsers(dest="cmd", required=True)
    c = s.add_parser("card", help="EU5 card: lambda card (kind, captured p values, callees, body) when the address has a "
                                  "case file, else scorer card (size, callers, vtable, breakdown strings, defines, gate)")
    c.add_argument("addrs", nargs="+")
    c.set_defaults(func=lambda a: print(card_text(T.load(a.target), [hexaddr(x) for x in a.addrs]), end=""))
    d = s.add_parser("defines", help="EU5 define values as 'VA<TAB>NS.NAME', names containing NAME-SUBSTRING")
    d.add_argument("grep", nargs="?", default="")
    d.set_defaults(func=lambda a: print("\n".join(defines_text(PE.for_target(T.load(a.target)), a.grep)) or "no defines"))
    m = s.add_parser("modifier", help="EU5 modifier id global by address (0x...) or by name substring")
    m.add_argument("key")
    def modifier_cmd(a):
        t = T.load(a.target)
        print("\n".join(modifier_text(PE.for_target(t), a.key, t)) or "no match")
    m.set_defaults(func=modifier_cmd)
    v = s.add_parser("define-value", help="where a define's value lives: globals with refs and functions, vtable slots")
    v.add_argument("ns")
    v.add_argument("name")
    v.add_argument("--all", action="store_true", help="list every referencing function, not the first 12 per global")
    v.set_defaults(func=lambda a: print("\n".join(define_value_text(PE.for_target(T.load(a.target)), a.ns, a.name, full=a.all))))
    sc = s.add_parser("scorers", help="AI scorers that read ai_debug: size, mark, label, breakdown strings; --tasks writes the rest")
    sc.add_argument("--grep", default="", help="keep rows whose strings or label contain WORD (case-insensitive)")
    sc.add_argument("--kind", choices=SCORER_KINDS, help="keep one class: scorer (utility breakdown strings), stub (size under "
                                                        f"{STUB_BYTES} or not a function start), other")
    sc.add_argument("--tasks", metavar="FILE", help="write the scorer rows nav does not mark K as wave task lines (hex addresses)")
    def scorers_cmd(a):
        t = T.load(a.target)
        rows = scorer_rows(t)
        print("\n".join(scorer_text(rows, a.grep, a.kind)) or "no scorers")
        print("classes: " + "  ".join(f"{k} {sum(r['kind'] == k for r in rows)}" for k in SCORER_KINDS), file=sys.stderr)
        if a.tasks:
            tasks = scorer_tasks(rows)
            with open(a.tasks, "w", encoding="utf-8") as f:
                f.write("".join(x + "\n" for x in tasks))
            print(f"{len(tasks)} tasks written to {a.tasks}")
    sc.set_defaults(func=scorers_cmd)
    h = s.add_parser("hidden-defines", help="defines the engine registers that no vanilla defines file declares")
    h.set_defaults(func=lambda a: print("\n".join(hidden_defines(PE.for_target(T.load(a.target)), T.load(a.target).data_path("vanilla_game"))) or "no hidden defines"))
