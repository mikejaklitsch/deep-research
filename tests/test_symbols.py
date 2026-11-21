"""T5a: rekit.symbols reads both old label files exactly as their old readers did (card.py labels(), ntw_nav
Index.labels), round-trips the five-column format, and registers a disasm NOTE_HOOKS name hook."""
import tempfile
from pathlib import Path

from rekit import disasm, symbols as S

FX = Path(__file__).parent / "golden/fixtures/t5a"


def _old(path):
    """What the old readers built: int address -> text after the first tab, comments skipped."""
    d = {}
    for line in open(path):
        if "\t" in line and line.strip() and not line.startswith("#"):
            a, t = line.rstrip("\n").split("\t", 1)
            d[int(a, 16)] = t
    return d


def test_old_label_files():
    for name in ("labels.tsv", "ntw_labels.tsv"):
        old, syms = _old(FX / name), S.Symbols([FX / name])
        assert len(old) == len(syms) and len(old) > 5, name
        assert all(syms.label(a) == t for a, t in old.items()), name
    ntw = S.Symbols([FX / "ntw_labels.tsv"])
    s = ntw.get(0x445670)
    assert s.mark == "?" and not s.verified and s.name.startswith("Thread-local once-init")
    assert ntw.label(0x445670, 40) == _old(FX / "ntw_labels.tsv")[0x445670][:40]


def test_new_format_round_trip():
    syms = S.Symbols([FX / "ntw_labels.tsv", FX / "labels.tsv"])
    syms.set(S.Symbol(0x141b82b60, "converter builder", "", ["str:CURVE", "1.4.0:0x14123"], "probe p_conv"))
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "symbols.tsv"
        syms.write(p)
        back = S.Symbols([p])
    assert len(back) == len(syms)
    for a, s in syms.by_addr.items():
        b = back.get(a)
        assert (b.name, b.mark, b.anchors, b.verified_by) == (s.name, s.mark, s.anchors, s.verified_by), hex(a)
    assert back.get(0x141b82b60).anchors == ["str:CURVE", "1.4.0:0x14123"]


def test_note_hook():
    syms = S.Symbols([FX / "labels.tsv"])
    n = len(disasm.NOTE_HOOKS)
    syms.install().install()
    try:
        assert len(disasm.NOTE_HOOKS) == n + 1 and disasm.NOTE_HOOKS[-1] == syms.note_hook
        assert syms.note_hook(None, 0x141b82b60).startswith("converter builder")
        assert syms.note_hook(None, 0x141b82b61) is None
    finally:
        disasm.NOTE_HOOKS.remove(syms.note_hook)
