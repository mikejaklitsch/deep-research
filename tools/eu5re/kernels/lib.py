"""Helpers for converter lambda kernels: the engine's fixed-point idioms, bit-exact (from SUL engine.py)."""
import os
import sys

SUL = r"C:\Users\Mjaklitsch\Documents\Paradox Interactive\Europa Universalis V\mod\.dev-mods\Specialized Urban Locations Development\tools\ai_build_sim"
if not os.path.isdir(SUL):
    SUL = "/mnt/c/Users/Mjaklitsch/Documents/Paradox Interactive/Europa Universalis V/mod/.dev-mods/Specialized Urban Locations Development/tools/ai_build_sim"
sys.path.insert(0, SUL)
from engine import FX, mul_fx, div_fx, to_1e5, mul_1e5, from_1e5, pow_fx, log2_fx  # noqa: E402,F401

I64_MAX = (1 << 63) - 1
I64_MIN = -(1 << 63)


def s64(v):
    """Wrap to a signed 64-bit int, as C does."""
    v &= (1 << 64) - 1
    return v - (1 << 64) if v >= 1 << 63 else v


def cdiv(a, b):
    """C integer division (truncates toward zero)."""
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b >= 0) else -q


M64 = (1 << 64) - 1


def u64(v):
    """Unsigned 64-bit view (C ulonglong)."""
    return v & M64


def hi_u(a, b):
    """SUB168(ZEXT816(a) * ZEXT816(b), 8): high 64 bits of the unsigned 128-bit product."""
    return ((a & M64) * (b & M64)) >> 64


def hi_s(a, b):
    """SUB168(SEXT816(a) * SEXT816(b), 8): high 64 bits of the signed 128-bit product, as unsigned."""
    return ((s64(a) * s64(b)) >> 64) & M64


def modifier_value(x, scope, modifier_global):
    """The 1e5 value of one modifier type in the scope's modifier container (scope +0x28b0): an FNV-1a hashed
    open-addressed table keyed by the ushort type id held at modifier_global; 0 (a shared zero) when absent."""
    c = x.q(scope + 0x28b0)
    key = x.w(x.g(modifier_global)) & 0xffff
    mask = x.d(c + 0x1bc) & 0xffffffff
    h = (((((key & 0xff) ^ 0x811c9dc5) * 0x1000193) & 0xffffffff) ^ (key >> 8)) * 0x1000193 & 0xffffffff
    slot = s64(h & mask) if (h & mask) < (1 << 31) else (h & mask) - (1 << 32)
    table = x.q(c + 0x1b0)
    end_i = (x.d(c + 0x1bc)) + x.b(c + 0x1c0)
    end = table + end_i * 0x18 + 0x18
    e = end
    if x.b(table + 4 + slot * 0x18) != 0:
        p, n = table + slot * 0x18, 1
        while True:
            if x.w(p + 8) & 0xffff == key:
                e = p
                break
            n += 1
            nxt = x.b(p + 0x1c)
            p += 0x18
            if not n <= nxt:
                break
    return x.q(e + 0x10) if e != end else x.q(x.g(0x14c477a68))


def good_share(x, country, good):
    """The country's share of a good (1e5): the keyed vector at (country +0x3348 object) +0x440, or 1 / 0 by the
    good's flag +0x2b0 when the country has no such object. Also returns the rate field +0x4c8 of that object
    (of the default object at 0x14fb7eb80 when absent)."""
    o = x.q(country + 0x3348)
    rate = x.q((o or x.q(x.g(0x14fb7eb80))) + 0x4c8)
    if o == 0:
        return (100000 if x.b(good + 0x2b0) else 0), rate
    return x.q(x.call(0x143aa09f0, o + 0x440, good)), rate
