"""EU5 plugin: define names, modifier id globals and fixed-point magic constants for rekit.annotate.

    defines(pe)          {"0x14fb7f418": "NAI.AI_BUILDING_PROFIT_MARGIN_THRESHOLD"}   1.4.3+ registrar pattern
    modifier_globals(pe) {"14fb2d3e1": "Accept (id from 0x140b14990)"}                  modifier id globals
    register(ann, t)     fills ann.global_hooks and ann.magic; the two tables are cached in work/<target>/

Ported from tools/eu5re/defines.py and tools/eu5re/modnames.py (goldens: tests/golden/t5b/README.md). modnames.py
decoded with capstone; here the instruction boundary and length come from rekit.scan.containing.
"""
import json
import os
import re

from .. import annotate as A
from .. import ghidra as G
from .. import pe as PE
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
    """What `rk eu5 card` prints: the NOTE once, then one card per address, each followed by a blank line."""
    return CARD_NOTE + "".join(card(t, a, cases) + "\n\n" for a in addrs)


def add_cli(sub):
    from ..cli import hexaddr
    from .. import target as T
    p = sub.add_parser("eu5", help="EU5 views: card (lambda card)")
    s = p.add_subparsers(dest="cmd", required=True)
    c = s.add_parser("card", help="EU5 lambda card: kind, captured p values, labelled callees, decompile body")
    c.add_argument("addrs", nargs="+")
    c.set_defaults(func=lambda a: print(card_text(T.load(a.target), [hexaddr(x) for x in a.addrs]), end=""))
