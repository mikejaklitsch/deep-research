"""Disassembly for x86 and x64 (capstone). The only module that builds a capstone.Cs. CONTRACT STUB (task T3).

    lines = around(pe, 0x147ec6750, before=40, count=30)    # resyncs so the target address decodes as an instruction
    lines = span(pe, 0x6d5c70, 0x6d5d10)                    # every instruction in [start, end)
    lines = before(pe, 0x7ee750, n=6)                       # the n instructions ending with the one at va
    print(render(lines, mark=0x147ec6750))

Operand notes: every RIP-relative target (x64) and every absolute immediate or displacement that lands in the image
(x86) is offered to each function in NOTE_HOOKS(pe, target_va) -> str | None; the first non-None result is the note.
The default hook gives a printable C string (pe.text_at). T5a registers symbol names by appending to NOTE_HOOKS.
"""
from dataclasses import dataclass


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
    raise NotImplementedError("T3")


NOTE_HOOKS = [string_note]


def cs(bits):
    """Cached capstone.Cs for 32 or 64 bit, detail off. Other modules decode through decode()/decode_at()."""
    raise NotImplementedError("T3")


def decode(pe, va, nbytes, max_count=0):
    """Linear decode of nbytes starting at va -> [Line] (notes filled)."""
    raise NotImplementedError("T3")


def decode_at(pe, va):
    """The one instruction at va -> Line, or None when it does not decode."""
    raise NotImplementedError("T3")


def resync(pe, va, back):
    """A start address at or before va - back from which linear decoding lands exactly on va. The one resync
    routine: around() and before() and scan's caller context use it. Returns None when no start within 16 extra
    bytes works."""
    raise NotImplementedError("T3")


def around(pe, va, before=40, count=30):
    """Instructions from about `before` bytes before va through `count` instructions after it."""
    raise NotImplementedError("T3")


def span(pe, start, end):
    """Every instruction from start up to (not including) end."""
    raise NotImplementedError("T3")


def before(pe, va, n=6):
    """The n instructions ending with (and including) the one at va."""
    raise NotImplementedError("T3")


def render(lines, mark=None):
    """Text: one line per instruction: '=> ' on the marked address else '   ', then
    '0x<addr>  <mnemonic> <op_str>' and '  ; 0x<target> <note>' when present."""
    raise NotImplementedError("T3")


def add_cli(sub):
    """rk dis around ADDR [-b BEFORE] [-n COUNT] | span START END | before ADDR... [-n N]"""
    pass
