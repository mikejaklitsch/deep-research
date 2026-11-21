"""NTW plugin: kv constant slot maps, kv reads in code, and animation enum names (Napoleon.exe, 32-bit).

Each `_kv_*` table (rules, morale, fatigue) is loaded into one block of 0x60-byte slots; the value sits at slot+0x5c
and the getter 0x586430 returns this+0x5c (NTW Research/combat-re.md). A map file has one 'name 0xOFFSET' per line.

    kvmap(pe, start, end)          builder range -> ['name 0xoff']             (push "name"; lea ecx,[reg+off])
    kvannot(pe, maps, funcs, cdir) decompiled C with each FUN_00586430() replaced by KV(name), in asm order
    kvrefs(pe, slots, mind)        functions ranked by how many distinct kv constants they touch
    kvtypes(pe, slots, funcs)      per call to the morale entry adder 0x54e3c0: pushed type and the kv read before it
    kvchain(pe, slots, ptrs)       'mov R,[X+ptr]' followed within 6 instructions by a kv slot use through R
    anim_table(pe)                 {id: name} of the animation enum table holding RIDER_ATTACK_BLOCKED_1

Ported from ntw-ai-bridge re/kvmap.py, kvannot.py, kvrefs.py, kvtypes.py, kvchain.py and tools/animnames.py
(goldens: tests/golden/t5b_ntw/README.md). Output lines are the old scripts' lines.
"""
import collections
import re
import struct
from pathlib import Path

from .. import disasm as D
from .. import scan as SC

GETTER = 0x586430            # kv value getter: return this+0x5c
ADDER = 0x54e3c0             # morale entry adder (type, value)
VALUE = 0x5c                 # value offset inside a slot
LEA_SLOT = re.compile(r"ecx, \[e[a-z]{2} \+ (0x[0-9a-f]+)\]")
MEM_DISP = re.compile(r"\[e[a-z]{2} \+ (0x[0-9a-f]+)\]")
LOAD_PTR = re.compile(r"(e[a-z]{2}), dword ptr \[e[a-z]{2} \+ (0x[0-9a-f]+)\]$")


def read_map(path):
    """[(name, offset)] from a 'name 0xOFFSET' map file, in file order."""
    out = []
    for line in Path(path).read_text(encoding="latin1").splitlines():
        if line.strip():
            n, o = line.split()
            out.append((n, int(o, 16)))
    return out


def slot_dict(path):
    """{offset: name} from a map file (a later line wins, as in the old scripts)."""
    return {o: n for n, o in read_map(path)}


# ---- kvmap ---------------------------------------------------------------------------------------------------------
def kvmap(pe, start, end):
    """Name to slot offset pairs in a kv block builder: the last pushed string name, then 'lea ecx, [reg + off]'
    (or [edi]/[esi] for offset 0). -> ['name 0xoff']"""
    out, name = [], None
    for i in D.decode(pe, start, end - start):
        if i.mnemonic == "push" and i.op_str.startswith("0x") and int(i.op_str, 16) > 0x1300000:
            name = pe.cstr(int(i.op_str, 16), 120)
        m = LEA_SLOT.match(i.op_str)
        if i.mnemonic == "lea" and m and name:
            out.append(f"{name} {m.group(1)}")
            name = None
        elif i.mnemonic == "lea" and i.op_str in ("ecx, [edi]", "ecx, [esi]") and name:
            out.append(f"{name} 0x0")
            name = None
    return out


# ---- kvannot -------------------------------------------------------------------------------------------------------
def kvannot_one(pe, slots, fa, src):
    """src (decompiled C of fa) with each FUN_00586430() replaced by KV(name) in disassembly order, after a header
    line with both counts. slots: {offset: [names]}. -> text as the old script printed it"""
    names, lea = [], None
    for i in D.decode(pe, fa, 0x4000):
        m = LEA_SLOT.match(i.op_str)
        if i.mnemonic == "lea" and m:
            lea = int(m.group(1), 16)
        if i.mnemonic == "add" and i.op_str.startswith("ecx, 0x"):
            lea = int(i.op_str.split(", ")[1], 16)
        if i.mnemonic == "call" and i.op_str == f"0x{GETTER:x}":
            names.append("/".join(slots.get(lea, ["?" + hex(lea or 0)])))
        if i.mnemonic == "ret" and src.count(f"FUN_{GETTER:08x}()") <= len(names):
            break
    n = src.count(f"FUN_{GETTER:08x}()")
    for nm in names[:n]:
        src = src.replace(f"FUN_{GETTER:08x}()", f"KV({nm})", 1)
    head = f"// {fa:x}: {n} getter calls in C, {len(names)} in asm" + (
        "" if n == len(names) else "  MISMATCH: check by hand")
    return head + "\n" + src + "\n"


def kvannot(pe, maps, funcs, cdir):
    """kvannot_one for each function, reading cdir/f_<func>.c; slots from every map file in maps."""
    slots = {}
    for f in maps:
        for n, o in read_map(f):
            slots.setdefault(o, []).append(n)
    return "".join(kvannot_one(pe, slots, fa, (Path(cdir) / f"f_{fa:x}.c").read_text(encoding="utf-8"))
                   for fa in funcs)


# ---- whole .text scans (kvrefs, kvchain) ---------------------------------------------------------------------------
_TEXT = {}


def _text(pe):
    """The linear .text decode of rekit.scan (undecodable bytes skipped one at a time), kept per image."""
    if pe.path not in _TEXT:
        _TEXT[pe.path] = SC._text_insns(pe)
    return _TEXT[pe.path]


def kvrefs(pe, slots, mind=3):
    """Functions (ranges between int3/ret padding) ranked by distinct kv constants touched: [reg + slot+0x5c], or
    'lea ecx, [reg + slot]' for slots >= 0x100 (marked '(via getter)'). -> ['%08x count  names']"""
    want = {o + VALUE: n for o, n in slots.items()}
    func, hits, prev = None, collections.defaultdict(set), None
    for va, mn, op in _text(pe):
        if func is None:
            func = va
        if prev in ("int3", "ret") and mn != "int3":
            func = va
        prev = mn
        for m in MEM_DISP.finditer(op):
            d = int(m.group(1), 16)
            if d in want:
                hits[func].add(want[d])
            elif mn == "lea" and op.startswith("ecx") and d in slots and d >= 0x100:
                hits[func].add(slots[d] + "(via getter)")
    return [f"{f:08x} {len(ns):3d}  {' '.join(sorted(ns))}"
            for f, ns in sorted(hits.items(), key=lambda kv: -len(kv[1])) if len(ns) >= mind]


def kvchain(pe, slots, ptrs):
    """Reads of kv slots through a block pointer: 'mov R, dword ptr [X + p]' (p in ptrs), then within 6 instructions
    '[R + slot+0x5c]' or 'lea ..., [R + slot]'. -> ['%08x distinct  addr:name ...'] ranked by distinct names"""
    ptrs = set(ptrs)
    live, func, prev = {}, None, None
    out = collections.defaultdict(list)
    for va, mn, op in _text(pe):
        if func is None:
            func = va
        if prev in ("int3", "ret") and mn != "int3":
            func, live = va, {}
        prev = mn
        m = LOAD_PTR.match(op)
        hit = None
        for r in list(live):
            mm = re.search(r"\[" + r + r" \+ (0x[0-9a-f]+)\]", op)
            if mm:
                d = int(mm.group(1), 16)
                if mn == "lea" and d in slots:
                    hit = slots[d]
                elif d - VALUE in slots:
                    hit = slots[d - VALUE]
            live[r] -= 1
            if live[r] <= 0:
                del live[r]
        if hit:
            out[func].append((va, hit))
        if mn == "mov" and m and int(m.group(2), 16) in ptrs:
            live[m.group(1)] = 6
        elif op.split(",")[0] in live and mn in ("mov", "lea", "pop", "xor", "add", "sub"):
            live.pop(op.split(",")[0], None)
    return [f"{f:08x} {len({h for _, h in hs}):3d}  " + " ".join(f"{a:x}:{h}" for a, h in hs)
            for f, hs in sorted(out.items(), key=lambda kv: -len({h for _, h in kv[1]}))]


# ---- kvtypes -------------------------------------------------------------------------------------------------------
def kvtypes(pe, slots, funcs):
    """For each call to the adder 0x54e3c0 in each function: the last pushed type and the kv constant read by the
    getter within the 12 instructions before it ('computed' otherwise). -> ['== func', 'addr type T: source', ...]"""
    lines = []
    for fa in funcs:
        off = kv = None
        kv_at = n = 0
        pushes, out = [], []
        for i in D.decode(pe, fa, 0x3000):
            n += 1
            m = LEA_SLOT.match(i.op_str)
            if i.mnemonic == "lea" and m:
                off = int(m.group(1), 16)
            if i.mnemonic == "add" and i.op_str.startswith("ecx, 0x"):
                off = int(i.op_str.split(", ")[1], 16)
            if i.mnemonic == "call" and i.op_str == f"0x{GETTER:x}":
                kv, kv_at = slots.get(off, f"?{off:#x}" if off is not None else "?"), n
            if i.mnemonic == "push":
                pushes.append(i.op_str)
            if i.mnemonic == "call" and i.op_str == f"0x{ADDER:x}":
                t = pushes[-1] if pushes else "?"
                src = kv if kv and n - kv_at <= 12 else "computed"
                out.append(f"{i.address:x} type {t}: {src}")
                pushes = []
            if i.mnemonic == "call" and i.op_str != f"0x{ADDER:x}":
                pushes = []
            if i.mnemonic == "int3":
                break
        lines.append(f"== {fa:x}")
        lines.extend(out or [""])
    return lines


# ---- animation names -----------------------------------------------------------------------------------------------
def anim_table(pe):
    """{id: name} from the table of 24-byte entries {id, name ptr, ...} that holds RIDER_ATTACK_BLOCKED_1 (id 0x1fa):
    every entry within 3000 entries of it whose name is an upper-case identifier."""
    va = pe.find(b"RIDER_ATTACK_BLOCKED_1\x00", limit=1)[0]
    c = pe.ptrs_to(va, limit=1)[0]
    out = {}
    for k in range(-3000, 3000):
        try:
            idv, p = struct.unpack("<iI", pe.read(c + 24 * k - 4, 8))
        except ValueError:
            continue
        n = pe.cstr(p) if pe.section_of(p) is not None else None
        if n and n.replace("_", "").isalnum() and n.upper() == n:
            out[idv] = n
    return out


# ---- CLI -----------------------------------------------------------------------------------------------------------
def add_cli(sub):
    """rk ntw kvmap START END | kvannot MAP[,MAP] FUNC... [--c-dir D] | kvrefs MAP [MIN] | kvtypes MAP FUNC... |
    kvchain MAP DISP... | anim [ID...] [--grep TEXT]"""
    from ..cli import hexaddr
    from .. import target as T
    from ..pe import for_target

    def pe_of(a):
        return for_target(T.load(a.target))

    p = sub.add_parser("ntw", help="NTW kv constant maps and reads, animation names").add_subparsers(
        dest="cmd", required=True)

    def kvmap_cmd(a):
        print("\n".join(kvmap(pe_of(a), a.start, a.end)))
    c = p.add_parser("kvmap", help="name to slot offset pairs in a kv block builder [START, END)")
    c.add_argument("start", type=hexaddr)
    c.add_argument("end", type=hexaddr)
    c.set_defaults(func=kvmap_cmd)

    def kvannot_cmd(a):
        t = T.load(a.target)
        print(kvannot(for_target(t), a.maps.split(","), a.funcs, a.c_dir or t.gpath("out")), end="")
    c = p.add_parser("kvannot", help="decompiled C with getter calls replaced by KV(name)")
    c.add_argument("maps", help="map file(s), comma separated")
    c.add_argument("funcs", nargs="+", type=hexaddr)
    c.add_argument("--c-dir", help="directory of f_<addr>.c (default: the target's ghidra out)")
    c.set_defaults(func=kvannot_cmd)

    def kvrefs_cmd(a):
        print("\n".join(kvrefs(pe_of(a), slot_dict(a.map), a.min)))
    c = p.add_parser("kvrefs", help="functions ranked by distinct kv constants touched")
    c.add_argument("map")
    c.add_argument("min", nargs="?", type=int, default=3)
    c.set_defaults(func=kvrefs_cmd)

    def kvtypes_cmd(a):
        print("\n".join(kvtypes(pe_of(a), slot_dict(a.map), a.funcs)))
    c = p.add_parser("kvtypes", help="morale entry types and the kv constant read before each")
    c.add_argument("map")
    c.add_argument("funcs", nargs="+", type=hexaddr)
    c.set_defaults(func=kvtypes_cmd)

    def kvchain_cmd(a):
        print("\n".join(kvchain(pe_of(a), slot_dict(a.map), a.disps)))
    c = p.add_parser("kvchain", help="kv slot reads through a block pointer loaded from [X + DISP]")
    c.add_argument("map")
    c.add_argument("disps", nargs="+", type=hexaddr)
    c.set_defaults(func=kvchain_cmd)

    def anim_cmd(a):
        tb = anim_table(pe_of(a))
        if a.grep is not None:
            for k, v in sorted(tb.items()):
                if a.grep in v:
                    print(k, hex(k), v)
        for x in a.ids:
            k = int(x, 0)
            print(k, hex(k), tb.get(k))
    c = p.add_parser("anim", help="animation names for ids (decimal or 0x hex), or ids whose name contains --grep")
    c.add_argument("ids", nargs="*")
    c.add_argument("--grep")
    c.set_defaults(func=anim_cmd)
