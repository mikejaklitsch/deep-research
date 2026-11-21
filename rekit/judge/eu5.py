"""EU5 call-site adapters for the judge, and the EU5 memory readers the converter kernels share.

A site adapter knows one kind of captured call: how to name its case, call the real function in the emulator and
read the truth there, read the truth the capture recorded, and build the argument object a kernel's run(x, a) gets.
    lambda  a converter lambda called at 0x147f9c801; truth = the CURVE (kind, p0..p4) passed to the converter
            builder FUN_141b82b60, and the curve it built at rbp+0x108
    vcall   a virtual call fn(rcx, rdx, r8, r9) whose result is the qword at rdx; kind "v", truth [value]
"""
from ..fixedpoint import s64

BUILDER = 0x141b82b60
# CURVE slots each kind uses (kinds 6 and 7 are callback curves: the kernel names its slots in USED)
USED = {0: [0], 1: [0], 2: [0, 1, 2, 3], 3: [0, 1, 2], 4: [0, 1, 2, 3], 5: [0, 1, 2, 3, 4], "v": [0]}


def _i(s):
    return int(s, 0)


class LambdaArgs:
    """The call at 0x147f9c801: rcx lambda object, rdx rbp+0x100, r8 rbp+0x2c0 (holds s), r9 rbp, then r14, r12."""
    def __init__(self, x, r):
        self.obj = _i(r["obj"])
        self.rbp = _i(r["rbp"])
        self.out = self.rbp + 0x100
        self.param3 = self.rbp + 0x2c0
        self.s = x.q(self.param3)
        self.param4 = self.rbp
        self.stack = [_i(r["r14"]), _i(r["r12"])]


class VcallArgs:
    """A virtual call snapshot: fn(rcx, rdx, r8, r9); the result is the qword at rdx."""
    def __init__(self, x, r):
        self.obj, self.out, self.r8, self.r9 = (_i(r[k]) for k in ("rcx", "rdx", "r8", "r9"))


class Lambda:
    Args = LambdaArgs

    @staticmethod
    def addr(r):
        return "14" + r["fn"]

    @staticmethod
    def truth(x, r):
        a = LambdaArgs(x, r)

        def at_builder(c):
            cv = c.reg("r8")
            return c.b(cv + 0x80), [c.q(cv + 8 * i) for i in range(5)]
        x.call(0x140000000 + int(r["fn"], 16), a.obj, a.out, a.param3, a.param4, stack=a.stack,
               stop={BUILDER: at_builder}, peek=True)
        if not x.stopped:
            raise RuntimeError("returned without calling the converter builder")
        kind, p = x.stopped[1]
        return kind, p, [x.q(a.out + 8 + 8 * i) for i in range(5)]

    @staticmethod
    def recorded(r):
        return r["kind_in"], [int(v) for v in r["p_in"]], [int(v) for v in r["p_built"]]


class Vcall:
    Args = VcallArgs

    @staticmethod
    def addr(r):
        return r["fn"].removeprefix("0x")

    @staticmethod
    def truth(x, r):
        a = VcallArgs(x, r)
        x.call(_i(r["fn"]), a.obj, a.out, a.r8, a.r9)
        v = x.q(a.out)
        return "v", [v, 0, 0, 0, 0], [v, 0, 0, 0, 0]

    @staticmethod
    def recorded(r):
        v = int(r["value"])
        return "v", [v, 0, 0, 0, 0], [v, 0, 0, 0, 0]


SITES = {"lambda": Lambda, "vcall": Vcall}


def site(r):
    return SITES[r.get("mode") or "lambda"]


# ---- memory readers shared by the converter kernels (x: the emulator, addresses as Ghidra VAs) --------------------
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
