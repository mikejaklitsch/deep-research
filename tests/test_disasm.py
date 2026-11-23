"""T3: rekit.disasm against golden listings from the old disasm.py (x64), ntwdis.py and ctxdis.py (x86).
Every golden instruction must appear in the new output with the same address, mnemonic and operands; the window may
include extra lines at its edges. Where the old line had a note, the new Line has the same target and string."""
import re
import subprocess
import sys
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


# ---- rk dis CLI on the real eu5-1.4.9 exe (skipped when the exe is missing) -----------------------------------------
ROOT = Path(__file__).resolve().parent.parent
EU5 = "eu5-1.4.9"
START_OK = 0x147edd47f      # an instruction start that resync reaches
MID = 0x147edd47b           # inside the instruction at 0x147edd478 (the one resync finds for it)
CONTAINING = 0x147edd478


def _exe_present():
    if T.load(EU5).exe.exists():
        return True
    print(f"skipped: {T.load(EU5).exe} is missing")
    return False


def _rk(*args):
    """Run the CLI from the repo root with the same interpreter; a hang fails here (timeout) instead of blocking."""
    return subprocess.run([sys.executable, "-m", "rekit.cli", "-t", EU5, "dis", *args], cwd=ROOT,
                          capture_output=True, text=True, timeout=120)


def test_dis_before_count_is_not_an_address():
    if not _exe_present():
        return
    r = _rk("before", f"0x{START_OK:x}", "0x1c")
    assert r.returncode == 1 and r.stdout == "", (r.returncode, r.stdout)
    assert "usage: rk dis before [-n N] ADDR" in r.stderr, r.stderr
    r = _rk("before", "-n", "3", f"0x{START_OK:x}")
    assert r.returncode == 0 and r.stdout.count("\n") == 4 and f"=> 0x{START_OK:x}" in r.stdout, r.stdout  # header + 3


def test_dis_span_decimal_end_is_bounded():
    if not _exe_present():
        return
    pe = for_target(T.load(EU5))
    for end in ("16", "1000000000"):      # decimal lengths/numbers read as hex: below START, or past the bound
        r = _rk("span", f"0x{START_OK:x}", end)
        assert r.returncode == 1 and r.stdout == "" and "usage: rk dis span START END" in r.stderr, (end, r.stderr)
    try:
        D.span(pe, START_OK, START_OK + D.SPAN_MAX + 1)
    except ValueError:
        pass
    else:
        raise AssertionError("span accepted a range over SPAN_MAX")


def test_dis_contained_address_shows_containing_instruction():
    if not _exe_present():
        return
    pe = for_target(T.load(EU5))
    assert D.start_of(pe, MID) == CONTAINING
    assert D.start_of(pe, CONTAINING) == CONTAINING
    r = _rk("around", f"0x{MID:x}")
    assert r.returncode == 0, r.stderr
    assert r.stderr.strip() == f"0x{MID:x} is inside the instruction at 0x{CONTAINING:x}; showing that", r.stderr
    assert f"=> 0x{CONTAINING:x} " in r.stdout, r.stdout
    r = _rk("before", "-n", "3", f"0x{MID:x}")
    assert r.returncode == 0 and f"=> 0x{CONTAINING:x} " in r.stdout, (r.stderr, r.stdout)


def test_dis_span_mid_instruction_start_warns():
    if not _exe_present():
        return
    pe = for_target(T.load(EU5))
    r = _rk("span", f"0x{MID:x}", f"0x{MID + 10:x}")
    assert r.returncode == 0, r.stderr
    assert r.stderr.count("\n") == 1 and f"warning: 0x{MID:x} is inside the instruction at 0x{CONTAINING:x}" in r.stderr, \
        r.stderr
    assert r.stdout.rstrip("\n") == D.render(D.span(pe, MID, MID + 10)), r.stdout
    r = _rk("span", f"0x{START_OK:x}", f"0x{START_OK + 9:x}")      # a valid start: no warning, same stdout as before
    assert r.returncode == 0 and r.stderr == "", r.stderr
    assert r.stdout.rstrip("\n") == D.render(D.span(pe, START_OK, START_OK + 9)), r.stdout
