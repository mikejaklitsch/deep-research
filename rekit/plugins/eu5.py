"""EU5 plugin (minimal, T5a): wires the existing defines and modifier-global data and the fixed-point magic constants
into rekit.annotate. T5b ports the define scanners, hidden defines, modifier ids and GUI names into this module.

    register(ann, target)   fills ann.global_hooks and ann.magic
"""
import json

# Fixed-point magic constants as card.py named them (2^30 fixed point, 1e5 scaled values).
MAGIC = {
    "0x29f16b11c6d1e109": "/1e5 (magic)", "-0x29f16b11c6d1e109": "/1e5 (magic)", "0xa7c5ac471b48": "/1e5 (magic)",
    "0xc340": "from_1e5 half", "0xb504f333": "mul_1e5 overflow guard", "0x16a09e667": "mul_1e5 overflow guard",
    "0x7fffffffdfffffff": "div_fx reciprocal", "0x40000000": "1.0", "-0x40000000": "-1.0", "0x20000000": "0.5",
    "0x30d4000000000": "from_1e5 range limit", "-0x30d4000000000": "from_1e5 range limit",
    "0x7fffffffffffffff": "I64_MAX", "-0x8000000000000000": "I64_MIN", "0x14fb292c8": "null object",
}


def load_globals(defines_path=None, modifiers_path=None):
    """{va: note}: defines as NAI.NAME, then modifier id globals as 'modifier NAME' where no define is."""
    d = {}
    if defines_path and defines_path.exists():
        d = {int(k, 16): v for k, v in json.load(open(defines_path, encoding="utf-8")).items()}
    if modifiers_path and modifiers_path.exists():
        for k, v in json.load(open(modifiers_path, encoding="utf-8")).items():
            d.setdefault(int(k, 16), "modifier " + v)
    return d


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


def register(ann, t):
    ann.global_hooks.append(define_hook(load_globals(t.data_path("defines"), t.data_path("modifier_globals"))))
    ann.magic.update(MAGIC)
