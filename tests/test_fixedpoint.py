"""T10a: rekit.fixedpoint, the one copy of the engine's fixed-point helpers."""
import importlib.util
import random
import sys
from pathlib import Path

from rekit import fixedpoint as F

SUL = Path("/mnt/c/Users/Mjaklitsch/Documents/Paradox Interactive/Europa Universalis V/mod/.dev-mods/"
           "Specialized Urban Locations Development/tools/ai_build_sim")


def test_identities():
    FX = F.FX
    assert F.mul_fx(FX, FX) == FX and F.mul_fx(-FX, 3 * FX) == -3 * FX
    assert F.div_fx(FX, 2 * FX) == FX // 2 and F.div_fx(3 * FX, FX) == 3 * FX
    assert F.pow_fx(2 * FX, 3 * FX) == 8 * FX and F.pow_fx(0, FX) == 0
    assert abs(F.pow_fx(4 * FX, FX // 2) - 2 * FX) < 1 << 14          # fractional power: polynomial log/exp
    assert abs(F.log2_fx(8 * FX) - 3 * FX) < 1 << 14
    assert abs(F.exp_fx(0) - FX) < 1 << 12 and abs(F.ln_fx(FX)) < 1 << 14
    assert F.to_1e5(FX) == 100000 and F.to_1e5(-FX) == -100000
    assert F.to_1e5(-FX // 2) == -49999          # the engine rounds a negative half toward zero
    assert F.from_1e5(100000) == FX and F.from_1e5(10 ** 15) == F.I64_MAX and F.from_1e5(-10 ** 15) == F.I64_MIN
    assert F.mul_1e5(200000, 300000) == 600000 and F.mul_1e5(-150000, 100000) == -150000
    assert F.s64(1 << 63) == F.I64_MIN and F.s64(-1) == -1 and F.u64(-1) == F.M64
    assert F.cdiv(-7, 2) == -3 and F.cdiv(7, -2) == -3 and F.cdiv(-7, -2) == 3
    assert F.hi_u(-1, 2) == 1 and F.hi_s(-1, 2) == F.M64 and F.hi_s(1 << 62, 8) == 2


def test_matches_sul_engine():
    """Bit-identical to the copy in SUL engine.py on 3,000 seeded inputs per helper (until engine.py imports
    rekit.fixedpoint, when this compares the module with itself)."""
    spec = importlib.util.spec_from_file_location("sul_engine_t10a", SUL / "engine.py")
    E = importlib.util.module_from_spec(spec)
    keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True     # nothing written into the SUL folder
    try:
        spec.loader.exec_module(E)
    finally:
        sys.dont_write_bytecode = keep
    R = random.Random(10)

    def v():
        return R.choice([R.randint(-4 * F.FX, 4 * F.FX), R.randint(-(1 << 44), 1 << 44), R.randint(-F.FX, F.FX) // 64])
    for _ in range(3000):
        a, b, pos = v(), v(), R.randint(1, 1 << 40)
        assert F.mul_fx(a, b) == E.mul_fx(a, b)
        if b:
            assert F.div_fx(a, b) == E.div_fx(a, b)
        assert F.log2_fx(pos) == E.log2_fx(pos) and F.ln_fx(pos) == E.ln_fx(pos)
        n = R.choice([R.randint(-3 * F.FX, 3 * F.FX), R.randint(-3, 3) * F.FX])
        assert F.pow_fx(pos, n) == E.pow_fx(pos, n)
        u = R.randint(-8 * F.FX, 8 * F.FX)
        assert F.exp_fx(u) == E.exp_fx(u)
        assert F.to_1e5(a) == E.to_1e5(a) and F.from_1e5(b) == E.from_1e5(b)
        assert F.from_1e5(b, 0xc340) == E.from_1e5(b, 0xc340)
        assert F.mul_1e5(a, b) == E.mul_1e5(a, b)


def _s64(x):
    """Signed 64-bit view of an integer, by explicit masks (the C wrap)."""
    x &= 0xFFFFFFFFFFFFFFFF
    return x - (1 << 64) if x >> 63 else x


def _tdiv(x, y):
    """C integer division, truncating toward zero, from the magnitudes."""
    q = abs(x) // abs(y)
    return q if (x >= 0) == (y >= 0) else -q


def _mul_1e5_by_the_exe(a, b):
    """mul_1e5 for a large factor, written from the exe's arithmetic (FUN_1482202c0) without the helper: the larger
    operand is big, the other small; (big % 1e5) * small is a 64-bit imul, then / 1e5; (big / 1e5) * small is a
    64-bit imul; the two are added in 64 bits."""
    big, small = (a, b) if b <= a else (b, a)
    rem = big - _tdiv(big, 100000) * 100000
    part1 = _tdiv(_s64(rem * small), 100000)
    part2 = _s64(_tdiv(big, 100000) * small)
    return _s64(part1 + part2)


# Large-factor cases (|factor| above 0xb504f333): the partial product (big / 1e5) * small overflows int64 here,
# so the engine's wrap changes the result.
LARGE_CASES = [(2 ** 62, 2 ** 20), (-(2 ** 62), 2 ** 20), (2 ** 62 + 12345, 3 ** 13), (4 * 10 ** 18, -(2 ** 25))]


def test_mul_1e5_wraps_large_factor_split():
    """(a) in-range products are unchanged by the wrap; (b) large-factor products equal the exe's wrapped values."""
    for a, b in [(200000, 300000), (-150000, 100000), (123456789, 987654), (-3, 33333)]:
        assert F.mul_1e5(a, b) == _s64(_tdiv(a * b, 100000)) == _tdiv(a * b, 100000)
    for a, b in LARGE_CASES:
        assert F.mul_1e5(a, b) == _mul_1e5_by_the_exe(a, b), (a, b)
