"""What a converter kernel gets from `from lib import *`: the fixed-point helpers and the EU5 memory readers.

The judge installs this module as `lib` before it loads a kernel, so kernel folders need no lib.py copy.
A kernel k_<addr>.py defines run(x, a): x is the emulator over the case's memory, a the site's argument object
(rekit.judge.eu5); it returns the CURVE p0..p4 (or [value] for a vcall). Optional USED names the CURVE slots a
callback-curve kernel builds. A `judge fn` kernel also gets the case specs (I64, Block, Out, Mem, Ret, ...:
rekit.judge.fn).
"""
from ..fixedpoint import (FX, I64_MAX, I64_MIN, M64, cdiv, div_fx, from_1e5, hi_s, hi_u, log2_fx,  # noqa: F401
                          mul_1e5, mul_fx, pow_fx, s64, to_1e5, u64)
from .eu5 import good_share, modifier_value  # noqa: F401
from .fn import (I32, I64, U8, Block, Code, Mem, Out, Pick, Ref, Ret, Table)  # noqa: F401  (judge fn specs)
