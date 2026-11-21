"""Does a function return a byte in AL ("u8"), all of EAX ("u32") or unclear ("?")? Ghidra often types such returns
undefined4, and the judge then compares all 32 bits of EAX, whose upper bytes are leftovers (6a23d0: game 0x1c00 from
fnstsw, kernel 0; both return false). Port of ~/ntw-ai-bridge/tools/retwidth.py.

    width(pe, va)      -> "u8" when every ret's last EAX write sets only AL (mov al / xor al,al / setcc al),
                          "u32" when some path writes all of EAX, "?" when unclear (a call's result passes through,
                          or the walk back from a ret hits a jump first) or the function is unknown.
    rk retwidth ADDR...   prints "ADDR verdict" (address without 0x)

The walk is linear (instructions just before each ret), so a ret reached only by a jump from a different EAX write
can be misread; that is rare in MSVC epilogues.
"""
import functools
import re

from ..disasm import span

AL_ONLY = re.compile(r"^(mov|xor|or|and|set\w+|sub|add|inc|dec|neg|not)\s+al\b")
WRITES_EAX = re.compile(r"^(mov\w*|xor|or|and|lea|pop|sub|add|inc|dec|neg|not|imul|sbb|adc|shl|shr|sar|cwde|movzx|movsx|cmov\w+)\s+(eax|ax|ah)\b|^(cwde|cdq)$")


@functools.lru_cache(maxsize=2)
def _ends(pe):
    return dict(pe.functions())


def width(pe, va):
    start = pe.func_of(va)
    end = _ends(pe).get(start) if start is not None else None
    if end is None:
        return "?"
    ins = [f"{l.mnemonic} {l.op_str}".strip() for l in span(pe, start, end)]
    rets = [i for i, s in enumerate(ins) if s.startswith("ret")]
    if not rets:
        return "?"
    kinds = set()
    for r in rets:
        k = "?"
        for s in reversed(ins[max(0, r - 12):r]):
            if AL_ONLY.match(s):
                k = "u8"
                break
            if WRITES_EAX.match(s):
                k = "u32"
                break
            if s.startswith(("call", "jmp", "ret")) or s.startswith("j"):
                break
        kinds.add(k)
    if kinds == {"u8"}:
        return "u8"
    return "u32" if "u32" in kinds else "?"


def add_cli(sub):
    from ..cli import hexaddr
    from .. import target as T
    from ..pe import for_target

    def retwidth(a):
        pe = for_target(T.load(a.target))
        for x in a.addrs:
            va = hexaddr(x)
            print(f"{va:x} {width(pe, va)}")
    c = sub.add_parser("retwidth", help="u8 / u32 / ? verdict for the return width of each function")
    c.add_argument("addrs", nargs="+")
    c.set_defaults(func=retwidth)
