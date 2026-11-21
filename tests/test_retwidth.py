"""T10b-3: rekit.judge.retwidth against the golden from the old tools/retwidth.py (ntw-1.3.0, 25 functions)."""
from pathlib import Path
from rekit import target as T
from rekit.pe import for_target
from rekit.judge.retwidth import width

GOLDEN = Path(__file__).parent / "golden/t8b/retwidth.txt"


def test_retwidth_golden():
    pe = for_target(T.load("ntw-1.3.0"))
    rows = [l.split() for l in GOLDEN.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(rows) == 25, len(rows)
    bad = []
    for addr, verdict in rows:
        got = width(pe, int(addr, 16))
        if got != verdict:
            bad.append(f"{addr}: got {got}, golden {verdict}")
    assert not bad, "; ".join(bad)
