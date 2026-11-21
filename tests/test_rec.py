"""T10b-1 goldens: rekit.judge.rec against the old ntw-ai-bridge tools/rec_read.py and tools/rec_spec.py.

Goldens (tests/golden/t10b1/), made 2026-11-20 with a fresh mktemp -d per run (W):
  python3 ~/ntw-ai-bridge/tools/rec_read.py $R/spec.txt $R/ai_rec.bin $W/<run>     R = ~/ntw-ai-bridge/runs/rec/<run>
    for chaos60_1106_183819 (21 MB, 34 files) and chaos80_1110_162840 (122 MB, 102 files); then
    (cd $W/<run> && md5sum * | sort -k2) > <run>.md5, plus 7e1c40.jsonl and 7e1c40.regions of chaos60 in full.
    chaos20_1107_003346 (4 MB, cut off mid-record) makes the old tool raise struct.error.
  python3 tools/rec_spec.py [--no-blocks] 585be0 654950 757120 > spec[_noblocks]_585be0_654950_757120.txt (stderr to
    .log), run from a copy of rec_spec.py, spec_repair.py, ntw_nav.py with a copy of kernels/ beside it (the old tool
    appends to kernels/nblocks_cache.tsv; the copy kept ntw-ai-bridge untouched; all three were already cached).
Tests that may start Ghidra (spec with blocks before work/ntw-1.3.0/blocks_cache.tsv has them) skip with
RK_SKIP_GHIDRA=1.
"""
import hashlib
import io
import os
import struct
import tempfile
from pathlib import Path

from rekit import target as T
from rekit.judge import rec

GOLD = Path(__file__).parent / "golden/t10b1"
SKIP = os.environ.get("RK_SKIP_GHIDRA") == "1"
FNS = ["585be0", "654950", "757120"]


def _run(name):
    return T.load("ntw-1.3.0").data_path("recordings") / name


def _read(name):
    r = _run(name)
    out = Path(tempfile.mkdtemp(prefix="rk-t10b1-rec."))
    rec.read(r / "spec.txt", r / "ai_rec.bin", out)
    return out


def _md5s(d):
    return "".join(f"{hashlib.md5(f.read_bytes()).hexdigest()}  {f.name}\n" for f in sorted(d.iterdir()))


def test_rec_read_small():
    out = _read("chaos60_1106_183819")
    assert _md5s(out) == (GOLD / "chaos60_1106_183819.md5").read_text()
    for f in ("7e1c40.jsonl", "7e1c40.regions"):
        assert (out / f).read_bytes() == (GOLD / f).read_bytes(), f


def test_rec_read_large():
    out = _read("chaos80_1110_162840")
    assert _md5s(out) == (GOLD / "chaos80_1110_162840.md5").read_text()


def test_rec_read_truncated():
    try:
        _read("chaos20_1107_003346")
    except struct.error:
        return
    raise AssertionError("a cut-off recording must raise struct.error, as the old tool does")


def _spec(blocks):
    log = io.StringIO()
    text = rec.spec(T.load("ntw-1.3.0"), FNS, blocks=blocks, log=log)
    return text, log.getvalue()


def test_rec_spec_noblocks():
    text, log = _spec(False)
    assert text == (GOLD / "spec_noblocks_585be0_654950_757120.txt").read_text()
    assert log == (GOLD / "spec_noblocks_585be0_654950_757120.log").read_text()


def test_rec_spec_blocks():
    cache = T.load("ntw-1.3.0").work_dir() / "blocks_cache.tsv"
    if SKIP and not cache.exists():
        print("skip: RK_SKIP_GHIDRA=1 and no blocks cache")
        return
    text, log = _spec(True)
    assert text == (GOLD / "spec_585be0_654950_757120.txt").read_text()
    assert log == (GOLD / "spec_585be0_654950_757120.log").read_text()
