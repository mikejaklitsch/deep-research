"""T6b: rekit.match against the acceptance pair and the string-anchor goldens (tests/golden/t6b/README.md)."""
import re
import time
from pathlib import Path

from rekit import match as M
from rekit import target as T
from rekit.pe import for_target

G = Path(__file__).parent / "golden/t6b"


def _builds():
    ta, tb = T.load("eu5-1.4.0"), T.load("eu5-1.4.9")
    return ta, tb, for_target(ta), for_target(tb)


def _pairs():
    return [tuple(int(x, 16) for x in re.match(r"(0x\w+) (0x\w+)", l).groups())
            for l in open(G / "anchors.txt") if l.startswith("0x")]


def _anchor_lines(A, B, a, b):
    ia, ib = M.index(A), M.index(B)
    sa = M._strings_of(A, M._insns(A, a, M._size_of(A, ia, a)))
    sb = M._strings_of(B, M._insns(B, b, M._size_of(B, ib, b)))
    out = [f"0x{a:x} 0x{b:x} shared {len(sa & sb)} only_140 {len(sa - sb)} only_149 {len(sb - sa)}"]
    out += [f"  = {s!r}" for s in sorted(sa & sb)] + [f"  - {s!r}" for s in sorted(sa - sb)]
    out += [f"  + {s!r}" for s in sorted(sb - sa)]
    return out


def _top(ta, tb, A, B, a):
    t0 = time.time()
    r = M.match(A, a, B, 5, ta.work_dir(), tb.work_dir())
    print(f"  match 0x{a:x}: top 0x{r[0][0]:x} score {r[0][1]} in {time.time() - t0:.1f}s")
    return r


def test_acceptance_scorer():
    ta, tb, A, B = _builds()
    r = _top(ta, tb, A, B, 0x145671100)
    assert r[0][0] == 0x147ec6750, r
    assert r[0][1] > 2 * r[1][1], r


def test_golden_pairs():
    ta, tb, A, B = _builds()
    for a, b in _pairs():
        r = _top(ta, tb, A, B, a)
        assert r[0][0] == b, (hex(a), r)


def test_golden_anchors():
    _, _, A, B = _builds()
    want = [l.rstrip("\n") for l in open(G / "anchors.txt") if l.strip()]
    got = [l for a, b in _pairs() for l in _anchor_lines(A, B, a, b)]
    assert got == want
