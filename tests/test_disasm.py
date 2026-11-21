"""T3: rekit.disasm against golden listings from the old disasm.py (x64), ntwdis.py and ctxdis.py (x86).
Every golden instruction must appear in the new output with the same address, mnemonic and operands; the window may
include extra lines at its edges. Where the old line had a note, the new Line has the same target and string."""
import re
from pathlib import Path
from rekit import target as T
from rekit.pe import for_target
from rekit import disasm as D

G = Path(__file__).parent / "golden/t3"
LINE = re.compile(r"^(?:=>|  )?\s*([0-9a-f]{6,})[: ]\s+(\S+)\s*(.*?)\s*(?:;\s*(0x[0-9a-f]+)?\s*(?:\"(.*)\")?)?$")


def parse(path):
    out = []
    for s in open(path):
        if s.startswith("--") or not s.strip():
            continue
        m = LINE.match(s.rstrip("\n"))
        assert m, f"unparsed golden line {s!r}"
        a, mn, ops, tgt, st = m.groups()
        out.append((int(a, 16), mn, ops.strip(), int(tgt, 16) if tgt else None, st))
    return out


def check(lines, golden):
    got = {l.address: l for l in lines}
    for a, mn, ops, tgt, st in golden:
        assert a in got, f"0x{a:x} missing"
        l = got[a]
        assert (l.mnemonic, l.op_str.strip()) == (mn, ops), f"0x{a:x}: {l.mnemonic} {l.op_str} != {mn} {ops}"
        if tgt is not None:
            assert l.target == tgt, f"0x{a:x}: target {l.target} != 0x{tgt:x}"
        if st:
            assert l.note and st in l.note, f"0x{a:x}: note {l.note!r} lacks {st!r}"


def test_x64_around():
    pe = for_target(T.load("eu5-1.4.9"))
    for f in sorted(G.glob("eu5_around_*.txt")):
        a = int(f.stem.split("_")[2], 16)
        b = 0 if f.stem.endswith("_b0") else (20 if len(parse(f)) < 20 else 40)
        lines = D.around(pe, a, before=b, count=60 if b == 0 else 30)
        assert any(l.address == a for l in lines), f.name
        check(lines, parse(f))
        assert "=> " in D.render(lines, mark=a)


def test_x86_span():
    pe = for_target(T.load("ntw-1.3.0"))
    for f in sorted(G.glob("ntw_span_*.txt")):
        _, _, s, e = f.stem.split("_")
        lines = D.span(pe, int(s, 16), int(e, 16))
        g = parse(f)
        assert [l.address for l in lines] == [x[0] for x in g], f.name
        check(lines, g)


def test_x86_before():
    pe = for_target(T.load("ntw-1.3.0"))
    addrs = [int(x, 16) for x in (G / "ntw_before_n6.addrs").read_text().split()]
    g = parse(G / "ntw_before_n6.txt")
    for a in addrs:
        lines = D.before(pe, a, n=6)
        assert len(lines) == 6 and lines[-1].address == a, hex(a)
        check(lines, [x for x in g if x[0] in {l.address for l in lines}])
