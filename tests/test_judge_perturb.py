"""N9: judge run --perturb (rekit.judge.perturb): varied copies of the saved cases move WEAK verdicts.
Fixture kernel: tests/golden/fixtures/n9/k_148210eb0.py (copy of the SUL kernel, WEAK on its 6 saved cases)."""
import tempfile
import types
from pathlib import Path

from rekit import target as T
from rekit.judge import perturb as P
from rekit.judge.cases import read_rows
from rekit.judge.core import emulated_truth, judge, load_kernel
from rekit.judge.fn import thin
from rekit.pe import for_target

FIX = Path(__file__).parent / "golden/fixtures/n9"
_T = T.load("eu5-1.4.9")
CASES = _T.data_path("cases")
ADDR = "148210eb0"


def test_hardcoded_mutant_fails_only_with_perturb():
    """Acceptance 1: a mutant that hard-codes the computed p0 of a WEAK kernel passes the saved cases (WEAK) and
    FAILs (in the NEAR band) once the cases are varied; the real kernel moves WEAK -> PASS."""
    pe = for_target(_T)
    rows = list(read_rows(CASES / f"{ADDR}.jsonl"))
    src = (FIX / f"k_{ADDR}.py").read_text()
    c = emulated_truth(pe, rows[0])[1][0]
    old = "    return [p0, 0, 0, 0, 0]"
    assert src.count(old) == 1
    mpath = Path(tempfile.mkdtemp(prefix="rk-n9-")) / f"k_{ADDR}.py"
    mpath.write_text(src.replace(old, f"    return [{c}, 0, 0, 0, 0]"))
    good, bad = load_kernel(FIX / f"k_{ADDR}.py"), load_kernel(mpath)
    assert judge(rows, {ADDR: good}, pe)[ADDR]["verdict"] == "WEAK"
    assert judge(rows, {ADDR: bad}, pe)[ADDR]["verdict"] == "WEAK"
    r = P.run({ADDR: rows}, {ADDR: good}, pe, 20)[ADDR]
    assert r["verdict"] == "PASS" and r["after"]["distinct"] > 10, P.line(ADDR, r)
    r = P.run({ADDR: rows}, {ADDR: bad}, pe, 20)[ADDR]
    assert r["verdict"] == "FAIL" and r["first_fail"]["band"] == "near", P.line(ADDR, r)


def test_bands_and_thin():
    assert P.band(500000, 1000000, 8) == "near" and P.band(500000, -500000, 8) == "extreme"
    assert P.band(500000, 1 << 62, 8) == "extreme" and P.band(0, 300000, 8) == "near"
    assert P.band(7, 200, 1) == "near"
    assert thin(10, 20) and thin(40, 400) and not thin(40, 100)


def test_const_and_page_targets():
    """K2: 14821d430 returns a literal 1.0; its real output never moves, so a matching kernel is CONST and a wrong
    literal FAILs. A kernel that reads qwords the code never reads (the "page" targets) passes the saved cases and
    FAILs on the page copies. No read target is a value the run dereferences."""
    pe = for_target(_T)
    addr = "14821d430"
    rows = list(read_rows(CASES / f"{addr}.jsonl"))
    lit = types.SimpleNamespace(run=lambda x, a: [0x40000000, 0, 0, 0, 0])
    r = P.run({addr: rows}, {addr: lit}, pe, 20)[addr]
    assert r["verdict"] == "CONST", P.line(addr, r)
    wrong = types.SimpleNamespace(run=lambda x, a: [0x40000001, 0, 0, 0, 0])
    assert P.run({addr: rows}, {addr: wrong}, pe, 5)[addr]["verdict"] == "FAIL"
    tg = P.targets(pe, rows[0])
    page = [(a, v) for a, n, v, how in tg if how == "page"]
    assert page and all(v for _, v in page)
    reads = sorted(a for a, *_ in tg)
    for a, n, v, how in tg:
        if how == "read" and n == 8 and v > 0:
            assert not any(v <= b < v + P.DEREF for b in reads), hex(a)
    by_row = {(int(r["obj"], 0), int(r["rbp"], 0)): [(a, v) for a, n, v, how in P.targets(pe, r) if how == "page"]
              for r in rows}
    nosy = types.SimpleNamespace(run=lambda x, a: [0x40000000 + sum(x.q(q) - v for q, v in by_row[a.obj, a.rbp]),
                                                   0, 0, 0, 0])
    r = P.run({addr: rows}, {addr: nosy}, pe, 10)[addr]
    assert r["before"]["verdict"] == "WEAK" and r["verdict"] == "FAIL", P.line(addr, r)
    assert r["first_fail"]["how"] == "page"
