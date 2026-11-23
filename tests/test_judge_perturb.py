"""N9: judge run --perturb (rekit.judge.perturb): varied copies of the saved cases move WEAK verdicts.
Fixture kernel: tests/golden/fixtures/n9/k_148210eb0.py (copy of the SUL kernel, WEAK on its 6 saved cases)."""
import tempfile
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
