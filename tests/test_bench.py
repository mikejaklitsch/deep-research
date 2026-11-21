"""T11c: rekit.bench against goldens captured from the old offline tools (tools/frida_bench, run on its results/).
Inputs are read in place from that results folder. See tests/golden/t11c/README.md for the commands."""
import os
import tempfile
from pathlib import Path

from rekit import bench as B
from rekit import target as T
from rekit.pe import for_target

G = Path(__file__).parent / "golden/t11c"
RES = Path("/mnt/c/Users/Mjaklitsch/Documents/Paradox Interactive/Europa Universalis V/mod/.dev-mods/"
           "Specialized Urban Locations Development/tools/frida_bench/results")
CSV = RES / "profiling_roots_1338-04.csv"


def test_bench_gen():
    """bench2_gen: every harness, the due probe and meta.json equal the old output byte for byte."""
    d = Path(tempfile.mkdtemp(prefix="t11c-gen-"))
    try:
        assert B.gen(str(d)) == 23
        names = sorted(p.name for p in (G / "gen").iterdir())
        assert sorted(p.name for p in d.iterdir()) == names
        for n in names:
            assert (d / n).read_bytes() == (G / "gen" / n).read_bytes(), n
    finally:  # no recursive delete: remove the files one by one, then the folder
        for p in d.iterdir():
            os.remove(p)
        os.rmdir(d)


def test_bench_report():
    """bench4_report on the 2026-11-01 run: same table as the old script (raw bench4.json from results/)."""
    lines = B.report_lines(str(RES), str(CSV), str(RES / "bench4.json"))
    assert lines == (G / "report.txt").read_text().splitlines()


def test_bench_prof():
    """prof_systems: ms per game month per system, sorted as the old script printed them."""
    assert B.prof_lines(str(CSV)) == (G / "prof.txt").read_text().splitlines()


def test_bench_fstrings():
    """fstrings on the 1.4.9 exe (what the old pp_ai_run symlink pointed at) at the two timer functions; RVAs shifted to VAs."""
    pe = for_target(T.load("eu5-1.4.9"))
    got = B.fstrings(pe, [0x140ef21e0, 0x1497c5c60])
    assert got == (G / "fstrings.txt").read_text().splitlines(), got
