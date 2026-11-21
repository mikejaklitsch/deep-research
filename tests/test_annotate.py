"""T5a: rekit.annotate against goldens from the old tools, run on frozen copies (tests/golden/t5a/README.md).
EU5: the .ann.c pass equals tools/eu5re/annotate.py; card body and callee lines equal tools/eu5re/card.py.
NTW: callee labels equal `ntw_nav show --full` given the same label inputs (labels.tsv plus the frozen
notes-mention labels that the T7a navigator will compute)."""
import dataclasses
import re
from pathlib import Path

from rekit import annotate as A, symbols as S, target as T

G = Path(__file__).parent / "golden/t5a"
FX = Path(__file__).parent / "golden/fixtures/t5a"


def _eu5():
    t = T.load("eu5-1.4.9")
    t = dataclasses.replace(t, data=dict(t.data, labels=str(FX / "labels.tsv"), defines=str(FX / "defines_149.json"),
                                         modifier_globals=str(FX / "modifier_globals.json")))
    return A.for_target(t)


def test_eu5_ann_c():
    ann = _eu5()
    fs = sorted((FX / "eu5").glob("f_*.c"))
    assert len(fs) == 11
    bad = [f.name for f in fs if ann.globals_(f.read_text()) != (G / "eu5" / (f.stem + ".ann.c")).read_text()]
    assert not bad, bad


def _card_parts(text):
    lines = text.split("\n")
    i = next(n for n, l in enumerate(lines) if l.startswith("LAMBDA ")) + 1
    while lines[i].startswith("  case p:"):
        i += 1
    callees = []
    while lines[i].startswith("  callee "):
        callees.append(lines[i])
        i += 1
    return callees, lines[i:-2]          # card ends each lambda with a blank line, print adds the final newline


def test_eu5_card_annotations():
    ann = _eu5()
    for f in sorted((FX / "eu5").glob("f_*.c")):
        a = f.stem[2:]
        want_callees, want_body = _card_parts((G / "eu5" / f"card_{a}.txt").read_text())
        body = ann.body(ann.globals_(f.read_text()))
        callees = [f"  callee {c:x}: " + (ann.symbols.label(c) or f"unlabelled: call it with x.call(0x{c:x}, ...)")
                   for c in ann.callee_list("\n".join(body), exclude={int(a, 16)})]
        assert body == want_body, a
        assert callees == want_callees, a


def _ntw_namer(syms, lib_ranges):
    ment = {}
    for line in open(FX / "ntw_mention_labels.tsv"):
        if not line.startswith("#"):
            a, lab, known = line.rstrip("\n").split("\t")
            ment[int(a, 16)] = (lab, known == "1")

    def namer(c):
        if any(lo <= c < hi for lo, hi in lib_ranges):
            return "lib"
        lab = syms.label(c, 40)
        if lab:
            return lab
        lab, known = ment[c]
        return lab or (None if known else "U")
    return namer


def test_ntw_show_callees():
    t = T.load("ntw-1.3.0")
    syms = S.Symbols([FX / "ntw_labels.tsv"])
    ann = A.Annotator(None, syms)
    namer = _ntw_namer(syms, t.data["lib_ranges"])
    fs = sorted((FX / "ntw").glob("f_*.c"))
    assert len(fs) == 5
    for f in fs:
        assert ann.callees(f.read_text(), namer) == (G / "ntw" / f"show_full_{f.stem[2:]}.c").read_text(), f.name


def test_fixture_hashes():
    import hashlib
    for line in open(FX / "MD5SUMS"):
        h, p = line.split(None, 1)
        assert hashlib.md5((FX / p.strip()).read_bytes()).hexdigest() == h, p
