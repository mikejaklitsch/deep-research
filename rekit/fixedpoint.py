"""The engine's fixed-point idioms, bit-exact: 2^30 fixed point (FX), 1e5 fixed point, and C integer helpers.

One copy for every consumer: the judge's kernels (rekit.judge.kernel_lib), SUL engine.py and its lambda kernels.
Source: SUL ai_build_sim/engine.py (FX through ln_fx) and the kernel lib.py (s64 through hi_s), EU5 1.4.9.
"""

FX = 1 << 30
M64 = (1 << 64) - 1
I64_MAX = (1 << 63) - 1
I64_MIN = -(1 << 63)


# ---- C integer helpers --------------------------------------------------------------------------------------------
def s64(v):
    """Wrap to a signed 64-bit int, as C does."""
    v &= M64
    return v - (1 << 64) if v >= 1 << 63 else v


def u64(v):
    """Unsigned 64-bit view (C ulonglong)."""
    return v & M64


def cdiv(a, b):
    """C integer division (truncates toward zero)."""
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b >= 0) else -q


_cdiv = cdiv     # engine.py's name


def hi_u(a, b):
    """SUB168(ZEXT816(a) * ZEXT816(b), 8): high 64 bits of the unsigned 128-bit product."""
    return ((a & M64) * (b & M64)) >> 64


def hi_s(a, b):
    """SUB168(SEXT816(a) * SEXT816(b), 8): high 64 bits of the signed 128-bit product, as unsigned."""
    return ((s64(a) * s64(b)) >> 64) & M64


# ---- 2^30 fixed point ---------------------------------------------------------------------------------------------
def mul_fx(a, b):
    """Product of two 2^30 fixed-point numbers as the engine computes it (low parts rounded half up)."""
    ah = (a + 0x3fffffff if a < 0 else a) >> 30
    al = a - (ah << 30)
    bh = (b + 0x3fffffff if b < 0 else b) >> 30
    bl = b - (bh << 30)
    lo = al * bl
    lo = (lo + 0x20000000) >> 30 if lo + 0x20000000 >= 0 else (lo + 0x5fffffff) >> 30
    return lo + al * bh + ah * b


def div_fx(a, b):
    """Quotient a / b of two 2^30 fixed-point numbers as the engine computes it: the low 32 bits of a are divided
    with rounding, the high part through a reciprocal of b."""
    lo = a - cdiv(a, 2 ** 32) * 2 ** 32
    hi = a - lo
    out = cdiv(lo * FX + cdiv(b, 2), b)
    q, rem = cdiv(hi, b), hi - cdiv(hi, b) * b
    k = cdiv(0x7fffffffdfffffff, b)
    if rem * k == 0:
        return q * FX + out
    kb = k * b
    t = kb + 0x20000000
    num = (t >> 31) if t >= 0 else ((kb + 0x9fffffff) >> 31)
    den = (t >> 30) if t >= 0 else ((kb + 0x5fffffff) >> 30)
    return q * FX + out + cdiv(num + rem * k, den)


def _rnd30(x):
    return (x + 0x20000000) >> 30 if x + 0x20000000 >= 0 else (x + 0x5fffffff) >> 30


def _exp2_fx(y):
    """2^y for a 2^30 fixed-point y (FUN_14819b1a0 tail): a degree-5 polynomial on the fraction, shifted by the
    integer part. A negative y gives the reciprocal of 2^-y."""
    m = (-y if y < 0 else y)
    f = m & 0x3fffffff
    p = ((f * 0x1f1256 + 0x20000000) >> 30) + 0x9284f2
    p = ((p * f + 0x20000000) >> 30) + 0x3935005
    p = ((p * f + 0x20000000) >> 30) + 0xf5e72f3
    p = ((p * f + 0x20000000) >> 30) + 0x2c5ca5c0
    v = (1 << ((m >> 30) & 0x1f)) * ((((p & 0x3fffffff) * f + 0x20000000) >> 30) + (p >> 30) * f + 0x3fffff8d)
    return (2 ** 60 + v // 2) // v if y < 0 else v


def pow_fx(x, n):
    """x^n for 2^30 fixed-point x > 0 and n, as FUN_14819b1a0 computes it. A whole n uses repeated squaring.
    Otherwise the result is exp2(n x log2(x)), with log2 from a polynomial on the mantissa in [1, 2)."""
    if x == 0:
        return 0
    if n < 0:
        v = pow_fx(x, -n)
        return (v // 2 + 2 ** 60) // v
    if n & 0x3fffffff == 0:
        acc, n = FX, n >> 30
        while n:
            if n & 1:
                acc = mul_fx(acc, x)
            n >>= 1
            if n:
                x = mul_fx(x, x)
        return acc
    return _exp2_fx(mul_fx(log2_fx(x), n))


def log2_fx(x):
    """log2(x) for 2^30 fixed-point x > 0: a degree-5 polynomial on the mantissa in [1, 2) plus the exponent."""
    top = x.bit_length() - 1
    m = x >> (top - 30) if top > 29 else x << (30 - top)
    p = mul_fx(m, 0x2df3590) - 0x1aa8fabd
    p = mul_fx(p, m) + 0x6864bdc9
    p = mul_fx(p, m) - 0xe34030f8
    p = mul_fx(p, m) + 0x145de9706
    return ((top - 30) << 30) + mul_fx(p, m) - 0xb3392a12


def _sq_fx(v):
    """v * v in 2^30 fixed point, as the engine squares (the low part rounded half up)."""
    h = cdiv(v, FX)
    r = v - h * FX
    return (v + r) * h + ((r * r + 0x20000000) >> 30)


def exp_fx(u):
    """e^u in 2^30 fixed point (FUN_14818bb70): a degree-6 polynomial on the fraction, e^n by squaring
    (e = 0xadf85459), a negative u gives the reciprocal of e^-u."""
    m = -u if u < 0 else u
    n, f = m >> 30, m & 0x3fffffff
    t = (f * 0xe3cc76 + 0x20000000) >> 30
    for c in (0x23a2c2d, 0xae7ddae, 0x1ff130c3, 0x14d44):
        t = ((t + c) * f + 0x20000000) >> 30
    poly = f + t + 0x3ffffb43
    acc, base = FX, 0xadf85459
    while n:
        if n & 1:
            acc = mul_fx(acc, base)
        n >>= 1
        if n:
            base = _sq_fx(base)
    v = mul_fx(poly, acc)
    return cdiv(cdiv(v, 2) + (1 << 60), v) if u < 0 else v


LOG2_E = 0x5c5515ba


def ln_fx(v):
    """ln v in 2^30 fixed point (FUN_14818bf40): log2 v divided by log2 e."""
    return div_fx(log2_fx(v), LOG2_E)


# ---- 1e5 fixed point ----------------------------------------------------------------------------------------------
def to_1e5(x):
    """2^30 fixed point to 1e5 fixed point (rounded)."""
    h = cdiv(x, FX)
    return _rnd30((x - h * FX) * 100000) + h * 100000


def from_1e5(v, half=50000):
    """1e5 fixed point to 2^30 fixed point, as the engine converts defines and amounts (saturating)."""
    if v >= 0x30d4000000000:
        return 2 ** 63 - 1
    if v <= -0x30d4000000000:
        return -(2 ** 63)
    q = cdiv(v, 100000)
    return cdiv((v - q * 100000) * FX | half, 100000) + q * FX


def mul_1e5(a, b):
    """a x b / 1e5 in 1e5 fixed point, truncated, with the engine's split for large factors. The split's two
    products and their sum are 64-bit imul / add in the engine and wrap (FUN_1482202c0: (big % 1e5) * small / 1e5 +
    (big / 1e5) * small); a and b are signed 64-bit values."""
    if abs(a) < 0xb504f334 and abs(b) < 0xb504f334:
        return cdiv(a * b, 100000)
    big, small = (a, b) if b <= a else (b, a)
    return s64(cdiv(s64((big - cdiv(big, 100000) * 100000) * small), 100000) + s64(cdiv(big, 100000) * small))
