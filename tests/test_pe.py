"""T1: rekit.pe against golden data captured from eupe.py (x64) and ntw pe.py + ntw_nav index (x86)."""
import json, math
from pathlib import Path
from rekit import target as T
from rekit.pe import for_target

G = Path(__file__).parent / "golden/t1"


def _g(name):
    return json.load(open(G / f"{name}.json"))


def test_x64_func_of():
    """Equal to eupe.func_of, except where eupe was wrong: it ignored a .pdata entry's end, so int3 padding and leaf
    functions (no .pdata entry) were given to the previous function. There rekit returns None for padding and the
    leaf's entry for code (20 of 407 sample addresses on 1.4.9, checked 2026-11-20)."""
    import numpy as np
    pe, g = for_target(T.load("eu5-1.4.9")), _g("eu5-1.4.9")
    bad = []
    for a, w in g["func_of"].items():
        a, got = int(a, 16), pe.func_of(int(a, 16))
        if w is None or got == int(w, 16):
            continue
        i = int(np.searchsorted(pe.pdata[:, 0], a - pe.base, side="right")) - 1
        end = pe.base + int(pe.pdata[i, 1])
        old_was_outside = a >= end
        new_ok = (got is None and pe.read(a, 1) == b"\xcc") or (got is not None and end <= got <= a)
        if not (old_was_outside and new_ok):
            bad.append((hex(a), w, got))
    assert not bad, f"{len(bad)} mismatches, first {bad[:3]}"


def test_x64_cstr():
    pe, g = for_target(T.load("eu5-1.4.9")), _g("eu5-1.4.9")
    bad = [a for a, w in g["cstr"].items() if pe.cstr(int(a, 16), 200) != w]
    assert not bad, bad[:3]


def test_x86_reads():
    pe, g = for_target(T.load("ntw-1.3.0")), _g("ntw-1.3.0")
    assert not [a for a, w in g["u32"].items() if pe.u32(int(a, 16)) != w]
    for a, w in g["f32"].items():
        v = pe.f32(int(a, 16))
        assert (w is None and math.isnan(v)) or v == w, a
    for a, w in g["ptrs_to"].items():
        assert [hex(x) for x in pe.ptrs_to(int(a, 16), limit=20)] == w, a


def test_x86_func_of():
    pe, g = for_target(T.load("ntw-1.3.0")), _g("ntw-1.3.0")
    bad = [a for a, w in g["func_of"].items() if pe.func_of(int(a, 16)) != (int(w, 16) if w else None)]
    assert not bad, bad[:3]


def test_targets_fingerprint():
    for t in T.all_targets():
        assert t.exe.exists(), t.name
    for n in ("eu5-1.4.9", "ntw-1.3.0"):
        t = T.load(n)
        assert for_target(t).md5 == t.md5, n
