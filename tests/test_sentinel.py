"""T10b-3: rekit.judge.sentinel against the goldens from the old tools/sentinel.py (ntw-1.3.0 recordings, read in
place; build writes only into a temporary folder)."""
import tempfile
from pathlib import Path
from rekit import target as T
from rekit.judge.sentinel import build, hits, text, unreachable
from rekit.judge.seen import recording_dirs

GOLD = Path(__file__).parent / "golden/t10b3/sentinel"


def _gold(name):
    return (GOLD / name).read_text(encoding="utf-8")


def test_sentinel_cli_golden():
    t = T.load("ntw-1.3.0")
    got = "".join([
        text(t, "0057a020", "rv5before_1109_145827"),
        text(t, "0055ac60", "rv5before_1109_145827"),
        text(t, "004f1f30", "rv5before_1109_145827"),
        text(t, "0057a020", "rv5before_1109_145827,chaos60_1106_151603"),
        text(t, "7ec560", "chaos60_1106_151603"),
    ])
    assert got == _gold("sentinel_cli.txt")


def test_sentinel_build_golden():
    t = T.load("ntw-1.3.0")
    dirs = recording_dirs(t, "rv5before_1109_145827")
    un = unreachable(t.data_path("kernels_dir") / "unreachable.tsv")
    funcs = {"0057a020": dirs, "0055ac60": dirs, "004f1f30": dirs}
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "build_out.txt"
        assert build(funcs, {"004f1f30"}, out, un) == 6
        assert out.read_text(encoding="utf-8") == _gold("build_out.txt")


def test_sentinel_hits_golden():
    t = T.load("ntw-1.3.0")
    rec = recording_dirs(t, "chaos40_1110_171145")[0]
    got = "".join(f"{a} {b} {n}\n" for a, b, n in hits(rec))
    assert got == _gold("hits.txt")
