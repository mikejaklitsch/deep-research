"""Disassembly for x86 and x64 (capstone). The only module that builds a capstone.Cs. CONTRACT STUB (task T3).

    lines = around(pe, 0x147ec6750, before=40, count=30)    # resyncs so the target address decodes as an instruction
    lines = span(pe, 0x6d5c70, 0x6d5d10)                    # every instruction in [start, end)
    lines = before(pe, 0x7ee750, n=6)                       # the n instructions ending with the one at va
    print(render(lines, mark=0x147ec6750))

Operand notes: every RIP-relative target (x64) and every absolute immediate or displacement that lands in the image
(x86) is offered to each function in NOTE_HOOKS(pe, target_va) -> str | None; the first non-None result is the note.
The default hook gives a printable C string (pe.text_at). T5a registers symbol names by appending to NOTE_HOOKS.
"""
import functools
import re
import sys
from dataclasses import dataclass

import capstone


@dataclass
class Line:
    address: int        # VA
    size: int
    mnemonic: str
    op_str: str
    raw: bytes
    target: int = None  # resolved RIP-relative or absolute in-image operand VA, if any
    note: str = None    # from NOTE_HOOKS, e.g. '"Producing Input Goods Shortage"' or 'NAI.AI_BUILDING_PROFIT_THRESHOLD'


def string_note(pe, va):
    """Default note: the printable C string at va, quoted."""
    s = pe.text_at(va)
    return f'"{s}"' if s else None


NOTE_HOOKS = [string_note]
RIP_RE = re.compile(r"\[rip ([+-]) 0x([0-9a-f]+)\]")
HEX_RE = re.compile(r"0x([0-9a-f]+)")


@functools.lru_cache(maxsize=2)
def cs(bits):
    """Cached capstone.Cs for 32 or 64 bit, detail off. Other modules decode through decode()/decode_at()."""
    return capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32)


def _operand_target(pe, i):
    """x64: the RIP-relative address. x86: the first immediate or displacement that lies inside the image."""
    if pe.bits == 64:
        m = RIP_RE.search(i.op_str)
        if not m:
            return None
        d = int(m.group(2), 16)
        return i.address + i.size + (d if m.group(1) == "+" else -d)
    for h in HEX_RE.findall(i.op_str):
        v = int(h, 16)
        if pe.section_of(v) is not None:
            return v
    return None


def _line(pe, i):
    t = _operand_target(pe, i)
    note = None
    if t is not None:
        for hook in NOTE_HOOKS:
            note = hook(pe, t)
            if note is not None:
                break
    return Line(i.address, i.size, i.mnemonic, i.op_str, bytes(i.bytes), t, note)


def _raw(pe, va, nbytes, max_count=0):
    """capstone instructions decoded linearly from va, without notes."""
    return list(cs(pe.bits).disasm(pe.read(va, nbytes), va, max_count))


def decode(pe, va, nbytes, max_count=0):
    """Linear decode of nbytes starting at va -> [Line] (notes filled)."""
    return [_line(pe, i) for i in _raw(pe, va, nbytes, max_count)]


def decode_at(pe, va):
    """The one instruction at va -> Line, or None when it does not decode."""
    for i in _raw(pe, va, 16, 1):
        return _line(pe, i)
    return None


def resync(pe, va, back):
    """A start address at or before va - back from which linear decoding lands exactly on va. The one resync
    routine: around() and before() and scan's caller context use it. Returns None when no start within 16 extra
    bytes works."""
    for extra in range(17):
        s = va - back - extra
        for i in _raw(pe, s, back + extra + 16):
            if i.address == va:
                return s
            if i.address > va:
                break
    return None


def start_of(pe, va, back=40):
    """va when resync reaches it, else the start of the instruction that contains va (resync from up to 15 bytes
    below va, the nearest start whose instruction covers va). None when neither works."""
    if resync(pe, va, back) is not None:
        return va
    for c in range(va - 1, va - 16, -1):
        if resync(pe, c, back) is not None:
            i = decode_at(pe, c)
            if i is not None and c + i.size > va:
                return c
    return None


def _no_sync(va, back):
    return ValueError(f"0x{va:x}: no instruction boundary found {back} bytes before it")


def around(pe, va, before=40, count=30):
    """A window of count + before // 3 + 1 instructions that starts at the first instruction at or after va - before
    and always contains va (the old disasm.py window, kept so the same arguments show the same lines)."""
    s = resync(pe, va, before)
    if s is None:
        raise _no_sync(va, before)
    lines = decode(pe, s, va - s + 16 * (count + 2))
    k = next(i for i, l in enumerate(lines) if l.address == va)
    head = [l for l in lines[:k] if l.address >= va - before]
    # Window size as the old tool: count + before // 3 + 1 lines in all, counted from the first line shown.
    size = count + before // 3 + 1
    if len(head) >= size:                      # many short lines (int3 padding) before va: keep va in the window
        head = head[len(head) - size + 1:]
    return (head + lines[k:])[:size]


SPAN_MAX = 1 << 20      # bytes; a bad END (a decimal read as hex) must not decode the rest of the image


def span(pe, start, end):
    """Every instruction from start up to (not including) end. An instruction that runs past end is left out.
    ValueError unless start < end <= start + SPAN_MAX."""
    if not start < end <= start + SPAN_MAX:
        raise ValueError(f"span needs hex addresses with START < END and END - START at most {SPAN_MAX} bytes "
                         f"(got 0x{start:x} 0x{end:x}); usage: rk dis span START END")
    return [_line(pe, i) for i in _raw(pe, start, end - start)]


def before(pe, va, n=6):
    """The n instructions ending with (and including) the one at va."""
    lines = []
    for back in (6 * n, 12 * n, 24 * n):       # long instructions need a longer run back
        s = resync(pe, va, back)
        if s is None:
            continue
        lines = [l for l in decode(pe, s, va - s + 16) if l.address <= va]
        if len(lines) >= n:
            break
    if not lines:
        raise _no_sync(va, 24 * n)
    return lines[-n:]


def render(lines, mark=None):
    """Text: one line per instruction: '=> ' on the marked address else '   ', then
    '0x<addr>  <mnemonic> <op_str>' and '  ; 0x<target> <note>' when present."""
    out = []
    for l in lines:
        s = f"{'=> ' if l.address == mark else '   '}0x{l.address:x}  {l.mnemonic} {l.op_str}".rstrip()
        if l.target is not None:
            s += f"  ; 0x{l.target:x}" + (f" {l.note}" if l.note else "")
        out.append(s)
    return "\n".join(out)


def add_cli(sub):
    """rk dis around ADDR [-b BEFORE] [-n COUNT] | span START END | before ADDR... [-n N]"""
    from .cli import hexaddr, fmt
    from . import target as T
    from .pe import for_target

    def pe_of(a):
        return for_target(T.load(a.target))

    p = sub.add_parser("dis", help="disassembly: around, span, before").add_subparsers(dest="cmd", required=True)

    def shown(pe, va, show):
        """show(va); when va is not reached by resync, show the instruction that contains it (one stderr line)."""
        try:
            return show(va), va
        except ValueError:
            st = start_of(pe, va)
            if st is None or st == va:
                raise
            print(f"{fmt(va)} is inside the instruction at {fmt(st)}; showing that", file=sys.stderr)
            return show(st), st

    def around_cmd(a):
        pe = pe_of(a)
        va = hexaddr(a.addr)
        lines, st = shown(pe, va, lambda s: around(pe, s, before=a.b, count=a.n))
        print(render(lines, mark=st))
    c = p.add_parser("around", help="instructions around ADDR")
    c.add_argument("addr")
    c.add_argument("-b", type=int, default=40)
    c.add_argument("-n", type=int, default=30)
    c.set_defaults(func=around_cmd)

    def span_cmd(a):
        pe = pe_of(a)
        start = hexaddr(a.start)
        lines = span(pe, start, hexaddr(a.end))
        st = start_of(pe, start)
        if st != start:
            where = f"inside the instruction at {fmt(st)}" if st is not None else "not an instruction start"
            print(f"warning: {fmt(start)} is {where}; decoding from there anyway", file=sys.stderr)
        print(render(lines))
    c = p.add_parser("span", help="every instruction in [START, END)")
    c.add_argument("start")
    c.add_argument("end")
    c.set_defaults(func=span_cmd)

    def before_cmd(a):
        pe = pe_of(a)
        vas = [hexaddr(x) for x in a.addrs]
        # every ADDR is checked first, so a count given as a second address fails before any output
        for va in vas:
            if pe.section_of(va) is None:
                raise ValueError(f"{fmt(va)} is not in the image; usage: rk dis before [-n N] ADDR... "
                                 "(N is the -n flag, not a second address)")
        for va in vas:
            lines, st = shown(pe, va, lambda s: before(pe, s, n=a.n))
            print(f"-- {fmt(st)}")
            print(render(lines, mark=st))
    c = p.add_parser("before", help="the N instructions ending at each ADDR")
    c.add_argument("addrs", nargs="+")
    c.add_argument("-n", type=int, default=6)
    c.set_defaults(func=before_cmd)
