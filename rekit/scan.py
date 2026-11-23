"""Scanners over code bytes, x86 and x64: references, callers, pointers, operand search, offset scans.

    refs(pe, [0x14fc20300])            # x64: RIP disp32 sites; x86: imm32 / disp32 sites -> [Ref]
    string_refs(pe, "battle_script")   # [(string VA, [Ref])]
    callers(pe, [0x7ee750])            # E8 calls and E9 jumps -> [Ref] (kind "call" / "jmp")
    pointer_refs(pe, 0x8ba630)         # aligned pointers outside code, with the run of code pointers they sit in
    operand_search(pe, value=0x280cc)  # instructions whose operands show the value (byte prefilter, local decode)
    operand_search(pe, regex=r"...", opcodes=[0x80, 0x83])
    offset_scan(pe, 0x3a4, writes_only=True)

Byte prefilters run on numpy views of the code sections; candidates are then decoded locally. A hit is kept only when
its instruction lies on the linear decode boundary (see containing()), so misaligned decodes inside other
instructions are not reported. One fixed window is not enough: runs of equal-length instructions (for example ten
10-byte 'mov dword ptr [ebx + N], imm32' in a row) keep a misaligned decode out of phase, and several windows agree on
the wrong phase, so the decode starts at the nearest function (or .pdata chunk) start whenever one is known. Every address is a VA at the preferred image base.
"""
import bisect
import re
import struct
import sys
from dataclasses import dataclass, replace

import numpy as np

from . import disasm as D

DECODE_BACK = 64          # bytes decoded before a candidate when its function entry is unknown or far
ENTRY_MAX = 0x2000        # decode from the function entry when it is at most this far back
RIP_EXTRAS = (4, 5, 6, 8)  # bytes from the disp32 field to the next instruction: no imm, imm8, imm16, imm32
WRITE_MNEMONICS = ("mov", "inc", "dec", "add", "sub", "or", "and", "set", "xor", "adc", "sbb", "neg", "not", "shl",
                   "shr", "sar", "rol", "ror", "xchg", "bts", "btr", "btc", "cmpxchg", "fst", "fist")
CHUNK = 1 << 24


@dataclass(frozen=True)
class Ref:
    target: int
    site: int         # instruction byte the reference was found at (the disp/imm field, or the E8/E9 opcode)
    kind: str         # "rip+N" (x64, N bytes from the field to the next instruction), "abs" (x86), "call", "jmp"
    func: int = None  # containing function entry, when known
    verified: bool = None  # set by verify(): True when the site is this operand's field, False when it is not, None unchecked
    note: str = None       # verify()'s "[unverified: ...]" text when verified is False


# ---- byte scans ----------------------------------------------------------------------------------------------------
def _code(pe, sections=None):
    return sections or pe.code_sections()


def rel32(pe, targets, extras=(4,), sections=None):
    """Every position p in code where p + extra + s32(p) is one of targets. -> [(field VA, target, extra)]"""
    tg = np.array(sorted(set(targets)), dtype=np.int64)
    out = []
    for s in _code(pe, sections):
        va0 = pe.base + s.rva
        n = s.raw_size - 4
        for k in range(4):                               # four aligned int32 views cover every byte position
            cnt = (s.raw_size - k) // 4
            d = np.frombuffer(pe.data, dtype="<i4", count=cnt, offset=s.raw_off + k)
            for c in range(0, cnt, CHUNK):
                pos = va0 + k + 4 * np.arange(c, min(c + CHUNK, cnt), dtype=np.int64)
                v = d[c:c + CHUNK].astype(np.int64) + pos
                for e in extras:
                    m = np.isin(v + e, tg)
                    for i in np.nonzero(m)[0]:
                        if pos[i] - va0 < n:
                            out.append((int(pos[i]), int(v[i] + e), e))
    out.sort()
    return out


def abs32(pe, targets, sections=None):
    """Every position in code holding one of targets as a 4-byte value. -> [(VA, target)]"""
    out = []
    for t in sorted(set(targets)):
        out += [(va, t) for va in pe.find(struct.pack("<I", t & 0xffffffff), _code(pe, sections))]
    out.sort()
    return out


def _with_func(pe, refs):
    return [Ref(r.target, r.site, r.kind, pe.func_of(r.site)) for r in refs]


def refs(pe, targets):
    """Data and string references from code: RIP-relative disp32 on x64, absolute imm32 or disp32 on x86."""
    if pe.bits == 64:
        hits = [Ref(t, s, f"rip+{e}") for s, t, e in rel32(pe, targets, RIP_EXTRAS)]
    else:
        hits = [Ref(t, s, "abs") for s, t in abs32(pe, targets)]
    return _with_func(pe, hits)


def string_refs(pe, s):
    """[(VA of the C string s, [Ref])] for every whole NUL-terminated copy of s."""
    return [(va, refs(pe, [va])) for va in pe.find_cstr(s)]


def callers(pe, targets, jumps=True):
    """Direct E8 rel32 calls (and E9 rel32 jumps) to targets, from every code section."""
    out = []
    for f, t, _ in rel32(pe, targets, (4,)):
        op = pe.data[pe.va2off(f) - 1]
        if op == 0xE8 or (jumps and op == 0xE9):
            out.append(Ref(t, f - 1, "call" if op == 0xE8 else "jmp"))
    return _with_func(pe, out)


def caller_context(pe, site, n=3):
    """The n instructions before a call site (disasm.before, without the call itself)."""
    return D.before(pe, site, n=n + 1)[:-1]


def _entries64(pe):
    """Sorted VAs of x64 primary .pdata entries (chained unwind chunks left out)."""
    a = pe.pdata
    keep = [pe._primary(int(b), int(e), int(u)) == int(b) for b, e, u in a]
    return pe.base + a[np.array(keep, dtype=bool), 0].astype(np.int64)


def call_graph(pe):
    """Every direct E8 call and E9 jump from code to a function entry, in one sweep of the code sections.
    -> (src, dst): int64 arrays of caller entry and callee entry VAs, unique pairs, no self edges, sorted by src.
    A callee is an entry the same way callers() counts one: x64 a primary .pdata entry, or a leaf entry (16-byte
    aligned, after int3 padding); x86 a function from the target's function list. A caller is pe.func_of(site)."""
    if pe.bits == 64:
        ent = _entries64(pe)
    else:
        ent = np.array(sorted({s for s, _ in pe.functions()}), dtype=np.int64)
    src, dst = [], []
    for s in _code(pe):
        va0 = pe.base + s.rva
        arr = np.frombuffer(pe.data, dtype=np.uint8, count=s.raw_size, offset=s.raw_off)
        idx = np.nonzero((arr[:s.raw_size - 5] == 0xE8) | (arr[:s.raw_size - 5] == 0xE9))[0]
        rel = (arr[idx + 1].astype(np.int64) | (arr[idx + 2].astype(np.int64) << 8) |
               (arr[idx + 3].astype(np.int64) << 16) | (arr[idx + 4].astype(np.int64) << 24))
        rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
        tgt = va0 + idx + 5 + rel
        ok = np.isin(tgt, ent)
        if pe.bits == 64:                                # leaf functions have no .pdata entry
            t_off = tgt - va0
            inside = (t_off >= 1) & (t_off < s.raw_size)
            leaf = np.zeros_like(ok)
            ti = t_off[inside & ~ok & (tgt % 16 == 0)]
            leaf[np.nonzero(inside & ~ok & (tgt % 16 == 0))[0]] = arr[ti - 1] == 0xCC
            ok |= leaf
        src.append(va0 + idx[ok])
        dst.append(tgt[ok])
    sites = np.concatenate(src) if src else np.zeros(0, np.int64)
    dst = np.concatenate(dst) if dst else np.zeros(0, np.int64)
    callers_ = _funcs_of(pe, sites)
    m = (callers_ >= 0) & (callers_ != dst)
    pairs = np.unique(np.stack([callers_[m], dst[m]], axis=1), axis=0) if m.any() else np.zeros((0, 2), np.int64)
    return pairs[:, 0].copy(), pairs[:, 1].copy()


def _funcs_of(pe, vas):
    """pe.func_of for many VAs (-1 where None): vectorized over .pdata, per address only for leaf gaps."""
    out = np.full(len(vas), -1, dtype=np.int64)
    if pe.bits == 64 and len(pe.pdata):
        a = pe.pdata
        r = vas - pe.base
        i = np.searchsorted(a[:, 0], r, side="right") - 1
        hit = (i >= 0) & (r < a[np.maximum(i, 0), 1].astype(np.int64))
        prim = {}
        for row in np.unique(i[hit]):
            b, e, u = (int(x) for x in a[row])
            prim[row] = pe.base + pe._primary(b, e, u)
        hi = np.nonzero(hit)[0]
        rows = i[hi]
        heads = np.array([prim[x] for x in rows.tolist()], dtype=np.int64) if len(rows) else np.zeros(0, np.int64)
        out[hi] = np.where(heads <= vas[hi], heads, pe.base + a[rows, 0].astype(np.int64))
        rest = np.nonzero(~hit)[0]
    else:
        rest = np.arange(len(vas))
    for k in rest.tolist():
        f = pe.func_of(int(vas[k]))
        out[k] = -1 if f is None else f
    return out


def pointer_refs(pe, value):
    """Aligned pointer-size slots outside code holding value. -> [(slot VA, run start)]: the run start is the first
    slot of the unbroken run of pointers into the main code section that holds it (the likely vtable)."""
    t = pe.text()
    lo, hi = pe.base + t.rva, pe.base + t.rva + t.vsize
    ps = pe.ptr_size
    out = []
    for s in [x for x in pe.sections if x is not t]:
        start = pe.base + s.rva
        for va in pe.ptrs_to(value, [s]):
            if (va - start) % ps:
                continue
            j = va
            while j - ps >= start and lo <= pe.ptr(j - ps) < hi:
                j -= ps
            out.append((va, j))
    return out


# ---- local decode --------------------------------------------------------------------------------------------------
def _lite(pe, va, n):
    """(address, size, mnemonic, op_str) decoded linearly from va over n bytes (no notes: fast)."""
    return D.cs(pe.bits).disasm_lite(pe.read(va, n), va)


def _cover(pe, s, p):
    """The instruction covering byte p in a linear decode from s (undecodable bytes skipped, as skipdata does)."""
    while s <= p:
        nxt = s + 1
        for ins in _lite(pe, s, p - s + 16):
            if ins[0] <= p < ins[0] + ins[1]:
                return ins
            if ins[0] > p:
                return None
            nxt = ins[0] + ins[1] + 1
        s = nxt
    return None


_FUNC_DECODE = {}


def _from_entry(pe, f, p):
    """Instructions decoded from function entry f up to at least p, cached per function and extended on demand."""
    key = (pe.path, f)
    ins, starts, end = _FUNC_DECODE.get(key, ([], [], f))
    while end <= p:
        n = 0
        for i in _lite(pe, end, max(p - end + 16, 256)):
            ins.append(i)
            starts.append(i[0])
            end = i[0] + i[1]
            n += 1
        if not n:
            end += 1                        # skip an undecodable byte
    if len(_FUNC_DECODE) > 4096:
        _FUNC_DECODE.clear()
    _FUNC_DECODE[key] = (ins, starts, end)
    return ins, starts


_ANCHORS = {}


def _anchor(pe, p):
    """The nearest known instruction boundary at or before p: the start of the function (x86 export) or .pdata
    chunk (x64) that precedes it. pe.functions() is turned into one sorted array per image, so this is a fast
    lookup; pe.func_of is not needed here because any chunk start is a valid place to start decoding."""
    a = _ANCHORS.get(pe.path)
    if a is None:
        a = _ANCHORS[pe.path] = np.array([b for b, _ in pe.functions()], dtype=np.int64)
    k = int(np.searchsorted(a, p, side="right")) - 1
    return int(a[k]) if k >= 0 else None


def containing(pe, p):
    """(address, size, mnemonic, op_str) of the instruction that covers byte p, or None. Decodes linearly from the
    nearest function or chunk start when it is within ENTRY_MAX (cached per start), else from DECODE_BACK bytes back."""
    f = _anchor(pe, p)
    if f is None or p - f > ENTRY_MAX:
        return _cover(pe, p - DECODE_BACK, p)
    ins, starts = _from_entry(pe, f, p)
    k = bisect.bisect_right(starts, p) - 1
    return ins[k] if k >= 0 and p < ins[k][0] + ins[k][1] else None


def _found(pe, cands, keep):
    """Decode the instruction covering each candidate byte; keep(ins) filters. -> sorted unique [Line]"""
    seen = {}
    for p in cands:
        ins = containing(pe, p)
        if ins and ins[0] not in seen and keep(ins):
            seen[ins[0]] = D.decode_at(pe, ins[0])
    return [seen[a] for a in sorted(seen)]


def _byte_hits(pe, pattern):
    return pe.find(pattern, pe.code_sections())


def operand_search(pe, value=None, regex=None, opcodes=None):
    """Instructions whose 'mnemonic op_str' matches. By value: prefilter on the value's 4-byte (and on x64 8-byte)
    encoding, keep instructions that show the value as an operand number. By regex: prefilter on each opcode byte in
    opcodes, decode at that byte (and one or two prefix bytes before it), keep instructions on the decode boundary."""
    if value is not None:
        tok = re.compile(rf"(?<![0-9a-fx])0x{value:x}(?![0-9a-f])")
        cands = _byte_hits(pe, struct.pack("<I", value & 0xffffffff))
        if pe.bits == 64 and value > 0xffffffff:
            cands += _byte_hits(pe, struct.pack("<Q", value))
        return _found(pe, cands, lambda i: tok.search(i[3]) is not None)
    rx = re.compile(regex)
    out = {}
    for op in opcodes:
        for p in _byte_hits(pe, bytes([op])):
            for start in (p, p - 1, p - 2):
                for ins in _lite(pe, start, 16):
                    if ins[0] not in out and rx.search(f"{ins[2]} {ins[3]}"):
                        c = containing(pe, ins[0])
                        if c and c[0] == ins[0]:
                            out[ins[0]] = D.decode_at(pe, ins[0])
                    break
                if p - start < 2 and not _is_prefix(pe, start - 1):
                    break
    return [out[a] for a in sorted(out)]


def _is_prefix(pe, va):
    b = pe.read(va, 1)[0]
    return b in (0x66, 0x67, 0xF2, 0xF3, 0x2E, 0x3E, 0x26, 0x64, 0x65, 0x36, 0xF0) or (pe.bits == 64 and 0x40 <= b <= 0x4F)


def offset_scan(pe, off, writes_only=True):
    """Instructions using [reg + off] (reg-based memory operand with displacement off). writes_only keeps those whose
    first operand is that memory operand and whose mnemonic writes it (WRITE_MNEMONICS)."""
    mem = re.compile(rf"\[[a-z][^\]]*\+ 0x{off:x}\]")
    pat = struct.pack("<I", off) if off >= 0x80 else bytes([off])

    def keep(ins):
        ops = ins[3].split(", ")
        if not mem.search(ins[3]):
            return False
        return not writes_only or (ins[2].startswith(WRITE_MNEMONICS) and mem.search(ops[0]) is not None)
    return _found(pe, _byte_hits(pe, pat), keep)


# ---- old-script ports (tools/ntw/entfield.py, tools/ntw/lua_tables.py) ---------------------------------------------
def _text_insns(pe):
    """Every instruction of the first .text section in one linear decode, as the old entfield.py decoded it (capstone
    skipdata): an undecodable byte becomes a 1-byte 'db' and decoding resumes at the next byte.
    -> [(address, mnemonic, op_str)]"""
    t = next(s for s in pe.sections if s.name.startswith(".text"))
    p, end = pe.base + t.rva, pe.base + t.rva + t.raw_size
    out = []
    while p < end:
        ins = D.decode(pe, p, end - p)
        out += [(l.address, l.mnemonic, l.op_str) for l in ins]
        q = ins[-1].address + ins[-1].size if ins else p
        if q >= end:
            break
        out.append((q, "db", f"0x{pe.read(q, 1)[0]:x}"))
        p = q + 1
    return out


def _calls_with(ins, k, reg):
    """Call targets that get reg as this (ecx) or as a pushed argument within 16 instructions after ins[k]."""
    out, holders, pushed = [], {reg}, False
    for _, mn, op in ins[k + 1:k + 17]:
        ops = [o.strip() for o in op.split(",")]
        if mn == "mov" and len(ops) == 2 and ops[1] in holders:
            holders.add(ops[0])
        if mn == "push" and ops[0] in holders:
            pushed = True
        if mn == "call":
            if ("ecx" in holders or pushed) and ops[0].startswith("0x"):
                out.append(int(ops[0], 16))
            break
        if mn in ("ret", "jmp"):
            break
    return out


def entfield(pe, ptr_off, field_offs, calls=False):
    """Port of tools/ntw/entfield.py (32-bit only). After each 'mov REG, dword ptr [X + ptr_off]' (a load of a pointer,
    such as the soldier's battle entity at +0x1e8), print the reads '[REG + field]' within the next 16 instructions
    while REG is not overwritten. calls: also the functions the pointer is passed to (as this or pushed), with their
    reads of the fields in the first 40 instructions. -> [output line]"""
    if pe.bits != 32:
        raise ValueError("entfield is the 32-bit scanner (dword register operands)")
    ins = _text_insns(pe)
    fields = [f"0x{f:x}" for f in field_offs]
    pat = re.compile(r"^(e[a-ds][xip]|e[sd]i), dword ptr \[.*\+ " + re.escape(f"0x{ptr_off:x}") + r"\]$")
    out = []
    for k, (addr, mn, op) in enumerate(ins):
        m = pat.match(op) if mn == "mov" else None
        if not m:
            continue
        reg = m.group(1)
        for ja, jm, jo in ins[k + 1:k + 17]:
            for f in fields:
                if f"[{reg} + {f}]" in jo:
                    out.append(f"{addr:08x} {op:40s} -> {ja:08x} {jm} {jo}")
            ops = jo.split(",")
            if ops[0].strip() == reg and jm not in ("cmp", "test", "push"):
                break
            if jm in ("ret", "jmp", "call"):
                break
    if calls:
        addr_k = {a: n for n, (a, _, _) in enumerate(ins)}
        seen = set()
        for k, (addr, mn, op) in enumerate(ins):
            m = pat.match(op) if mn == "mov" else None
            if not m:
                continue
            for tgt in _calls_with(ins, k, m.group(1)):
                if tgt in seen or tgt not in addr_k:
                    continue
                seen.add(tgt)
                for ja, jm, jo in ins[addr_k[tgt]:addr_k[tgt] + 40]:
                    if any(f"+ {f}]" in jo for f in fields):
                        out.append(f"call {tgt:08x} (from {addr:08x}) -> {ja:08x} {jm} {jo}")
                    if jm == "ret":
                        break
    return out


_IDENT = frozenset(b"_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


def lua_tables(pe):
    """Port of tools/ntw/lua_tables.py: luaL_Reg-style runs of {char* name, fn} pairs in every section but .text. A run
    is at least 3 pairs whose names are C identifiers (2 to 63 chars) and whose functions lie in .text. 32 and 64 bit.
    -> [output line]"""
    t = next(s for s in pe.sections if s.name.startswith(".text"))
    tlo, thi = pe.base + t.rva, pe.base + t.rva + t.vsize
    ps = pe.ptr_size
    fmt = "<II" if ps == 4 else "<QQ"
    entry = 2 * ps

    def cname(va):
        if pe.section_of(va) is None:
            return None
        b = pe.read(va, 64).split(b"\0")[0]
        if 2 <= len(b) < 64 and all(c in _IDENT for c in b):
            return b.decode()
        return None

    out = []
    for s in pe.sections:
        if s.name.startswith(".text"):
            continue
        lo, hi = s.rva, s.rva + s.vsize
        o = lo
        while o < hi - entry:
            run, k = [], o
            while k < hi - entry:
                n, f = struct.unpack(fmt, pe.read(pe.base + k, entry))
                name = cname(n) if tlo <= f < thi else None
                if not name:
                    break
                run.append((name, f))
                k += entry
            if len(run) >= 3:
                out.append(f"== table @ {hex(pe.base + o)} ({len(run)})")
                out += [f"   {name} {hex(f)}" for name, f in run]
                o = k
            else:
                o += ps
    return out


# ---- verification of byte hits -------------------------------------------------------------------------------------
def _is_field(pe, r, ins):
    """True when the decoded instruction ins has r as an operand field. x64: the field starts at the site and the
    instruction ends N bytes after it (N from r.kind), and either a RIP-relative operand resolves to r.target or it is
    a rel32 branch (E8, E9, 0F 8x: N = 4) to r.target. x86: the instruction covers the site and shows r.target as a
    hex operand value."""
    end = ins.address + ins.size
    if not ins.address <= r.site < end:
        return False
    if r.kind.startswith("rip+"):
        n = int(r.kind[4:])
        if r.site != end - n:
            return False
        if ins.target == r.target:
            return True
        return n == 4 and re.fullmatch(r"0x[0-9a-f]+", ins.op_str) is not None and int(ins.op_str, 16) == r.target
    return re.search(rf"0x{r.target:x}(?![0-9a-f])", ins.op_str) is not None


def _covering(pe, site):
    """Decoded instructions that may cover site: the D.start_of answer (resync), then the instruction containing()
    finds in the function-entry decode. A lookup that raises (no boundary, outside the image) gives nothing."""
    looks = (lambda: D.start_of(pe, site), lambda: (containing(pe, site) or (None,))[0])
    starts = []
    for look in looks:
        try:
            starts.append(look())
        except (ValueError, IndexError):
            starts.append(None)
    out = []
    for c in dict.fromkeys(s for s in starts if s is not None):
        try:
            ins = D.decode_at(pe, c)
        except (ValueError, IndexError):
            ins = None
        if ins is not None and ins.address <= site < ins.address + ins.size:
            out.append(ins)
    return out


def verify(pe, r):
    """r with verified and note set. A hit is verified when the instruction covering r.site has r as an operand field
    (_is_field). An unverified hit is only marked, never dropped: its note names the covering instruction, or says
    that nothing decodes there."""
    cov = _covering(pe, r.site)
    if any(_is_field(pe, r, ins) for ins in cov):
        return replace(r, verified=True, note=None)
    inside = [i for i in cov if i.address < r.site]
    if inside:
        note = f"[unverified: inside {inside[0].mnemonic} at 0x{inside[0].address:x}]"
    elif cov:
        note = f"[unverified: {cov[0].mnemonic} at 0x{cov[0].address:x} has no operand field here]"
    else:
        note = "[unverified: no decode]"
    return replace(r, verified=False, note=note)


def verify_all(pe, rs):
    """verify() for each Ref in rs (the hits are kept, in order)."""
    return [verify(pe, r) for r in rs]


# ---- CLI-----------------------------------------------------------------------------------------------------------
def add_cli(sub):
    """rk scan refs X... [--strict] | callers ADDR... [-c N] [--no-jmp] | ptrs ADDR... | ops VALUE | grep RX OPCODE... |
    offset OFF [--any] | anyrefs ADDR... [--strict]"""
    from .cli import hexaddr, fmt
    from . import target as T
    from .pe import for_target

    def pe_of(a):
        return for_target(T.load(a.target))

    def fn(f):
        return fmt(f) if f is not None else "none"

    def line(l):
        return f"{fmt(l.address)}  {l.mnemonic} {l.op_str}".rstrip()

    p = sub.add_parser("scan", help="references, callers, pointers, operand and offset scans").add_subparsers(
        dest="cmd", required=True)

    def mark(r):
        return f"  {r.note}" if r.verified is False else ""

    def hidden(r, a):
        return a.strict and r.verified is False

    def summary(rows, a):
        bad = sum(1 for r in rows if r.verified is False)
        if bad:
            tail = "hidden by --strict" if a.strict else "--strict hides them"
            print(f"{bad} of {len(rows)} hits are not instruction operands; {tail}", file=sys.stderr)

    def refs_cmd(a):
        pe = pe_of(a)
        # One sweep of .text for every address item; hits are split per target, keeping site order as a
        # single-address call would. Each hit is verified as an operand field (verify); unverified ones are marked.
        addr_items = [x for x in a.items if re.fullmatch(r"0x[0-9a-fA-F]+", x)]
        by_addr = {}
        if addr_items:
            for r in verify_all(pe, refs(pe, [hexaddr(x) for x in addr_items])):
                by_addr.setdefault(r.target, []).append(r)
        rows = []
        for x in a.items:
            if re.fullmatch(r"0x[0-9a-fA-F]+", x):
                groups = [(hexaddr(x), by_addr.get(hexaddr(x), []))]
            else:
                groups = [(va, verify_all(pe, rs)) for va, rs in string_refs(pe, x)]
                if not groups:
                    print(f"{x!r} not found", flush=True)
            for va, rs in groups:
                label = fmt(va) if x.startswith("0x") else f"{fmt(va)} {x!r}"
                for r in rs:
                    rows.append(r)
                    if not hidden(r, a):
                        print(f"{label} site {fmt(r.site)} {r.kind} func {fn(r.func)}{mark(r)}")
        summary(rows, a)
    c = p.add_parser("refs", help="code references to addresses (0x...) or C strings (xref, strrefs)")
    c.add_argument("items", nargs="+")
    c.add_argument("--strict", action="store_true", help="print only hits that are instruction operands")
    c.set_defaults(func=refs_cmd)

    def callers_cmd(a):
        pe = pe_of(a)
        for r in callers(pe, [hexaddr(x) for x in a.addrs], jumps=not a.no_jmp):
            ctx = ""
            if a.c:
                ctx = "  " + "; ".join(f"{l.mnemonic} {l.op_str}".rstrip() for l in caller_context(pe, r.site, a.c))
            print(f"{fmt(r.target)} {r.kind} {fmt(r.site)} func {fn(r.func)}{ctx}")
    c = p.add_parser("callers", help="E8 calls and E9 jumps to each address (callers, callers_ctx)")
    c.add_argument("addrs", nargs="+")
    c.add_argument("-c", type=int, default=0, help="instructions of context before each call")
    c.add_argument("--no-jmp", action="store_true")
    c.set_defaults(func=callers_cmd)

    def ptrs_cmd(a):
        pe = pe_of(a)
        for x in a.addrs:
            for va, run in pointer_refs(pe, hexaddr(x)):
                print(f"{fmt(hexaddr(x))} at {fmt(va)} run {fmt(run)} slot +0x{va - run:x}")
    c = p.add_parser("ptrs", help="aligned pointers to each address outside code, with vtable run and slot (ptrrefs)")
    c.add_argument("addrs", nargs="+")
    c.set_defaults(func=ptrs_cmd)

    def ops_cmd(a):
        pe = pe_of(a)
        for x in a.values:
            for l in operand_search(pe, value=hexaddr(x)):
                print(line(l))
    c = p.add_parser("ops", help="instructions with each value as an operand (opsearch)")
    c.add_argument("values", nargs="+")
    c.set_defaults(func=ops_cmd)

    def grep_cmd(a):
        for l in operand_search(pe_of(a), regex=a.regex, opcodes=[int(x, 16) for x in a.opcodes]):
            print(line(l))
    c = p.add_parser("grep", help="instructions matching a regex on 'mnemonic op_str', by opcode bytes (bytescan)")
    c.add_argument("regex")
    c.add_argument("opcodes", nargs="+", help="hex opcode bytes the instruction starts with")
    c.set_defaults(func=grep_cmd)

    def offset_cmd(a):
        pe = pe_of(a)
        for l in offset_scan(pe, hexaddr(a.off), writes_only=not a.any):
            print(f"{line(l)}  func {fn(pe.func_of(l.address))}")
    c = p.add_parser("offset", help="[reg+OFF] writes, or any use with --any (offscan, disp_scan)")
    c.add_argument("off")
    c.add_argument("--any", action="store_true")
    c.set_defaults(func=offset_cmd)

    def anyrefs_cmd(a):
        pe = pe_of(a)
        for x in a.addrs:
            t = hexaddr(x)
            for r in callers(pe, [t]):
                print(f"{fmt(t)} {r.kind} {fmt(r.site)} func {fn(r.func)}")
            rs = verify_all(pe, refs(pe, [t]))         # the code references: verified as in scan refs
            for r in rs:
                if not hidden(r, a):
                    print(f"{fmt(t)} {r.kind} {fmt(r.site)} func {fn(r.func)}{mark(r)}")
            summary(rs, a)
            for va in pe.ptrs_to(t):
                print(f"{fmt(t)} ptr {fmt(va)} {pe.section_of(va).name}")
    c = p.add_parser("anyrefs", help="calls, jumps, code references and stored pointers (any_refs)")
    c.add_argument("addrs", nargs="+")
    c.add_argument("--strict", action="store_true", help="hide the code references that are not instruction operands")
    c.set_defaults(func=anyrefs_cmd)

    def entfield_cmd(a):
        for line_ in entfield(pe_of(a), hexaddr(a.ptr), [hexaddr(x) for x in a.fields], calls=a.calls):
            print(line_)
    c = p.add_parser("entfield", help="reads of [REG + FIELD] after each load of [X + PTR] (entfield)")
    c.add_argument("ptr")
    c.add_argument("fields", nargs="+")
    c.add_argument("--calls", action="store_true", help="also the functions the pointer is passed to")
    c.set_defaults(func=entfield_cmd)

    def luareg_cmd(a):
        for line_ in lua_tables(pe_of(a)):
            print(line_)
    c = p.add_parser("luareg", help="luaL_Reg-style name and function tables in data sections (lua_tables)")
    c.set_defaults(func=luareg_cmd)
