"""T10b-3 golden: rekit.judge.mutate against the old ntw-ai-bridge tools/mutate.py (commands in
golden/t10b3/mutate/README.md). Builds mutants in a scratch copy of the bridge's kernel crate; the bridge is not written."""
from pathlib import Path

from rekit import target as T
from rekit.judge import mutate

GOLD = Path(__file__).parent / "golden/t10b3/mutate"


def test_mutate_80dd80_max8():
    t = T.load("ntw-1.3.0")
    r = mutate.run(t, "80dd80", [GOLD / "cases"], max_n=8)
    line = f"{r['addr']}: {r['killed']}/{r['n']} mutants caught" + (f" ({r['broken']} did not compile)" if r["broken"] else "")
    assert line == (GOLD / "expected_max8.txt").read_text().strip(), line
    assert r["survived"] == []


def test_mutants_one_edit_each():
    src = "fn f(x: u32) -> u32 {\n    x.wrapping_add(1) < 5\n}"
    names = [n for n, _ in mutate.mutants(src)]
    assert "1 -> 2 @2" in names and "< -> <= @2" in names and ".wrapping_add( -> .wrapping_sub( @2" in names
